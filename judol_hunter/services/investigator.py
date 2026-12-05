"""Deep read-only domain investigator and cross-signal Cluster Finder for Hackathon 303."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from curl_cffi import requests as curl_requests
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from judol_hunter.domain.canonical import normalize_url
from judol_hunter.domain.fingerprint import (
    calculate_cluster_score,
    extract_legal_claims,
    extract_payment_signals,
    extract_trackers_and_ads,
    favicon_mmh3,
    normalize_seed_domain,
)
from judol_hunter.domain.scoring import extract_page_content, score_page
from judol_hunter.domain.whitelist import first_non_cdn_ip, is_protected_official
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.collectors import UrlscanKeyPool
from judol_hunter.services.verifier import _DOH_ENDPOINTS, _is_public_ip, resolve_doh_with_endpoint
from judol_hunter.storage.repository import Repository

logger = logging.getLogger("judol_hunter.investigator")
_WIB = timezone(timedelta(hours=7))

_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}=[^\r\n]*$", re.M)
_FRAMEWORK_HINTS: tuple[tuple[str, str], ...] = (
    ("wp-content/", "WordPress"),
    ("laravel_session", "Laravel"),
    ("/_next/static", "Next.js"),
    ("nuxt", "Nuxt.js"),
    ("idnplay", "IDNPlay White-Label"),
    ("nexusengine", "NexusEngine White-Label"),
    ("pay4d", "Pay4D Engine"),
    ("infini88", "Infini88 Engine"),
)


def wib_now_iso() -> str:
    """Return current WIB (+07:00) timestamp matching Hackathon 303 claims.json schema."""
    return datetime.now(_WIB).replace(microsecond=0).isoformat()


async def _query_doh_records(client: httpx.AsyncClient, hostname: str, qtype: str, proxy_url: str = "") -> list[str]:
    """Query Cloudflare/Google DoH JSON endpoint for A, NS, or TXT records."""
    type_map = {"A": 1, "NS": 2, "TXT": 16}
    want_type = type_map.get(qtype.upper(), 1)
    for endpoint in _DOH_ENDPOINTS:
        try:
            resp = await client.get(
                endpoint,
                params={"name": hostname, "type": qtype.upper()},
                headers={"accept": "application/dns-json"},
                timeout=5.0,
            )
            if resp.status_code != 200:
                continue
            vals: list[str] = []
            for ans in resp.json().get("Answer", []):
                if ans.get("type") == want_type:
                    val = str(ans.get("data") or "").strip().strip('"').rstrip(".")
                    if val and val not in vals:
                        vals.append(val)
            if vals:
                return vals[:8]
        except Exception:
            continue
    return []


class DomainInvestigator:
    """Runs passive recon, read-only deep probes, cross-signal clustering, and Netra AI summary."""

    def __init__(
        self,
        *,
        repo: Repository,
        ai_judge: MultiProviderAIJudge,
        urlscan_pool: UrlscanKeyPool | None = None,
        proxy_url: str = "",
        timeout_seconds: float = 12.0,
    ) -> None:
        self._repo = repo
        self._ai = ai_judge
        self._urlscan_pool = urlscan_pool or UrlscanKeyPool()
        self._proxy_url = proxy_url.strip()
        self._timeout = timeout_seconds
        self._http: httpx.AsyncClient | None = None
        self._http_loop: asyncio.AbstractEventLoop | None = None
        self._curl: curl_requests.AsyncSession | None = None
        self._curl_loop: asyncio.AbstractEventLoop | None = None

    def load_imported_clusters(self, clusters: list[dict[str, Any]]) -> dict[str, Any]:
        """Replace persisted imported cluster data and return the stored records."""
        saved = self._repo.replace_imported_clusters(clusters)
        imported = self.get_imported_clusters()
        return {"cluster_count": saved, "clusters": imported}

    def clear_imported_clusters(self) -> int:
        """Delete all imported cluster data from persistent storage."""
        return self._repo.delete_imported_clusters()

    def get_imported_clusters(self) -> list[dict[str, Any]]:
        """Load imported cluster metadata and members from persistent storage."""
        return self._repo.list_imported_clusters()

    def _find_imported_cluster(self, seed_domain: str, cluster_key_hint: str = "") -> dict[str, Any] | None:
        clusters = self.get_imported_clusters()
        if cluster_key_hint:
            cluster = next((item for item in clusters if item.get("cluster_key") == cluster_key_hint), None)
            if cluster and seed_domain in cluster.get("domains", []):
                return cluster
            return None
        return next((item for item in clusters if seed_domain in item.get("domains", [])), None)

    def _get_http(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._http is None or self._http_loop is not loop:
            kwargs: dict[str, Any] = {
                "timeout": self._timeout,
                "limits": httpx.Limits(max_connections=32, max_keepalive_connections=12),
                "follow_redirects": True,
            }
            if self._proxy_url:
                kwargs["proxy"] = self._proxy_url
            self._http = httpx.AsyncClient(**kwargs)
            self._http_loop = loop
        return self._http

    def _get_curl(self) -> curl_requests.AsyncSession:
        loop = asyncio.get_running_loop()
        if self._curl is None or self._curl_loop is not loop:
            proxies = {"http": self._proxy_url, "https": self._proxy_url} if self._proxy_url else None
            self._curl = curl_requests.AsyncSession(
                impersonate="chrome",
                timeout=self._timeout,
                proxies=proxies,
                max_clients=24,
                max_redirects=5,
                verify=True,
            )
            self._curl_loop = loop
        return self._curl

    async def aclose(self) -> None:
        if self._http is not None:
            try:
                await self._http.aclose()
            except Exception:
                pass
            self._http = None
            self._http_loop = None
        if self._curl is not None:
            try:
                await self._curl.close()
            except Exception:
                pass
            self._curl = None
            self._curl_loop = None

    async def _fetch_page(self, url: str, doh_url: str = "", max_bytes: int = 262_144) -> dict[str, Any]:
        session = self._get_curl()
        kwargs: dict[str, Any] = {
            "headers": {"Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"},
            "stream": True,
        }
        if doh_url and not self._proxy_url:
            kwargs["doh_url"] = doh_url
        try:
            resp = await session.get(url, **kwargs)
            status = int(resp.status_code)
            final_url = str(resp.url)
            headers_dict = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
            chunks: list[bytes] = []
            total = 0
            try:
                async for ch in resp.aiter_content():
                    chunks.append(ch)
                    total += len(ch)
                    if total >= max_bytes:
                        break
            finally:
                await resp.aclose()
            body = b"".join(chunks)[:max_bytes]
            return {
                "ok": True,
                "status": status,
                "final_url": final_url,
                "headers": headers_dict,
                "bytes": body,
                "text": body.decode("utf-8", errors="ignore"),
                "error": "",
            }
        except Exception as exc:
            return {
                "ok": False,
                "status": 0,
                "final_url": url,
                "headers": {},
                "bytes": b"",
                "text": "",
                "error": f"{type(exc).__name__}: {str(exc)[:120]}",
            }

    async def _fetch_rdap(self, seed_domain: str) -> dict[str, str]:
        client = self._get_http()
        info = {"registrar": "", "abuse_email": "", "created_at": "", "updated_at": ""}
        try:
            resp = await client.get(f"https://rdap.org/domain/{seed_domain}", timeout=8.0)
            if resp.status_code != 200:
                return info
            data = resp.json()
            for ev in data.get("events", []):
                act = str(ev.get("eventAction") or "").lower()
                dt = str(ev.get("eventDate") or "")
                if act == "registration" and not info["created_at"]:
                    info["created_at"] = dt
                elif act == "last changed" and not info["updated_at"]:
                    info["updated_at"] = dt
            for ent in data.get("entities", []):
                roles = [str(r).lower() for r in ent.get("roles", [])]
                vcard = ent.get("vcardArray", [None, []])
                items = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list) else []
                fn = ""
                email = ""
                for prop in items:
                    if isinstance(prop, list) and len(prop) >= 4:
                        if prop[0] == "fn":
                            fn = str(prop[3])
                        elif prop[0] == "email":
                            email = str(prop[3])
                if "registrar" in roles and fn and not info["registrar"]:
                    info["registrar"] = fn
                if "abuse" in roles and email and not info["abuse_email"]:
                    info["abuse_email"] = email
                for sub_ent in ent.get("entities", []):
                    sub_roles = [str(r).lower() for r in sub_ent.get("roles", [])]
                    sub_vcard = sub_ent.get("vcardArray", [None, []])
                    sub_items = sub_vcard[1] if isinstance(sub_vcard, list) and len(sub_vcard) > 1 else []
                    for prop in sub_items:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                            if "abuse" in sub_roles or "abuse@" in str(prop[3]).lower():
                                info["abuse_email"] = info["abuse_email"] or str(prop[3])
        except Exception:
            pass
        return info

    async def _fetch_crtsh_sans(self, seed_domain: str) -> list[str]:
        client = self._get_http()
        sans: list[str] = []
        seen: set[str] = set()
        try:
            resp = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{seed_domain}", "output": "json"},
                timeout=10.0,
            )
            if resp.status_code != 200:
                return []
            rows = resp.json()
            if not isinstance(rows, list):
                return []
            for row in rows[:60]:
                for line in str(row.get("name_value") or "").splitlines():
                    dom = line.strip().lower().lstrip("*.")
                    if dom and "." in dom and dom not in seen:
                        seen.add(dom)
                        sans.append(dom)
                        if len(sans) >= 30:
                            return sans
        except Exception:
            pass
        return sans

    async def _fetch_urlscan_archive(self, seed_domain: str) -> dict[str, str]:
        client = self._get_http()
        headers = {"User-Agent": "judol-hunter-osint/0.3"}
        key_state = self._urlscan_pool.acquire_key()
        if key_state and key_state.api_key:
            headers["API-Key"] = key_state.api_key
        try:
            resp = await client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": f"domain:{seed_domain}", "size": 3},
                headers=headers,
                timeout=8.0,
            )
            if resp.status_code != 200:
                return {}
            results = resp.json().get("results") or []
            if not results:
                return {}
            first = results[0]
            task = first.get("task") or {}
            page = first.get("page") or {}
            uuid = str(task.get("uuid") or "")
            return {
                "permalink": f"https://urlscan.io/result/{uuid}/" if uuid else "",
                "asn": str(page.get("asn") or ""),
                "asnname": str(page.get("asnname") or ""),
                "server": str(page.get("server") or ""),
            }
        except Exception:
            return {}

    async def _fetch_favicon_hash(self, base_url: str, html: str, doh_url: str = "") -> int:
        fav_url = urljoin(base_url, "/favicon.ico")
        if html:
            tree = HTMLParser(html)
            for tag in tree.css('link[rel*="icon"]'):
                href = (tag.attributes.get("href") or "").strip()
                if href and not href.startswith("data:"):
                    fav_url = urljoin(base_url, href)
                    break
        res = await self._fetch_page(fav_url, doh_url=doh_url, max_bytes=262_144)
        raw = res["bytes"]
        if not res["ok"] or res["status"] != 200 or len(raw) < 16:
            return 0
        # Reject HTML error pages disguised as /favicon.ico.
        head_low = raw[:200].lower()
        if b"<html" in head_low or b"<!doctype" in head_low:
            return 0
        return favicon_mmh3(raw)

    async def _probe_deep_readonly(
        self,
        base_url: str,
        html: str,
        doh_url: str = "",
    ) -> dict[str, Any]:
        """Strictly read-only probes for publicly exposed .env, .git, log, dirlist, sourcemap, sql."""
        targets: list[tuple[str, str]] = [
            ("DEEP_ENV", "/.env"),
            ("DEEP_GIT", "/.git/config"),
            ("DEEP_LOG", "/storage/logs/laravel.log"),
            ("SITEMAP", "/sitemap.xml"),
            ("DEEP_DIRLIST", "/assets/"),
        ]
        # Append up to 2 script sourcemap checks if JS bundles are referenced.
        if html:
            tree = HTMLParser(html)
            script_count = 0
            for sc in tree.css("script[src]"):
                src = (sc.attributes.get("src") or "").strip()
                if ".js" in src and not src.startswith("data:"):
                    js_url = urljoin(base_url, src.split("?", 1)[0])
                    if urlsplit(js_url).hostname == urlsplit(base_url).hostname:
                        targets.append(("DEEP_SOURCEMAP", js_url + ".map"))
                        script_count += 1
                        if script_count >= 2:
                            break

        results: list[dict[str, Any]] = []
        valid_codes: list[str] = []

        async def _check_one(kind: str, path_or_url: str) -> None:
            full_url = path_or_url if path_or_url.startswith("http") else urljoin(base_url, path_or_url)
            res = await self._fetch_page(full_url, doh_url=doh_url, max_bytes=65_536)
            status = int(res["status"] or 0)
            body = res["text"] or ""
            head_low = body[:300].lower()
            is_html_soft404 = "<html" in head_low or "<!doctype" in head_low
            confirmed = False
            excerpt = ""

            if status == 200:
                if kind == "DEEP_ENV" and not is_html_soft404 and len(_ENV_LINE_RE.findall(body)) >= 2:
                    confirmed = True
                    excerpt = "\n".join(body.splitlines()[:25])
                elif kind == "DEEP_GIT" and not is_html_soft404 and ("[core]" in head_low or "[remote" in head_low):
                    confirmed = True
                    excerpt = "\n".join(body.splitlines()[:25])
                elif kind == "DEEP_LOG" and not is_html_soft404 and any(
                    tok in body[:2000].lower() for tok in ("production.", "stacktrace", "[202", ".php:")
                ):
                    confirmed = True
                    excerpt = "\n".join(body.splitlines()[-25:])
                elif kind == "DEEP_SOURCEMAP" and not is_html_soft404 and '"mappings"' in body and '"sources"' in body:
                    confirmed = True
                    excerpt = body[:400]
                elif kind == "DEEP_DIRLIST" and "index of /" in body[:1500].lower() and "<a href=" in body[:3000].lower():
                    confirmed = True
                    excerpt = body[:500]
                elif kind == "SITEMAP" and ("<urlset" in head_low or "<sitemapindex" in head_low):
                    excerpt = body[:400]

            results.append(
                {
                    "target": urlsplit(full_url).path or "/",
                    "kind": kind,
                    "status": status,
                    "confirmed": confirmed,
                    "excerpt": excerpt[:600],
                }
            )
            if confirmed and kind not in valid_codes:
                valid_codes.append(kind)

        await asyncio.gather(*(_check_one(k, p) for k, p in targets))
        return {"checks": results, "confirmed_codes": valid_codes}

    def _correlate_cluster(
        self,
        *,
        seed_domain: str,
        fav_hash: int,
        trackers: list[str],
        san_domains: list[str],
        ns_pair: str,
        origin_ip: str,
        mirror_links: list[str],
    ) -> dict[str, Any]:
        """Correlate domains sharing >=2 independent signal classes (content, cert, infra)."""
        rows = self._repo.list_domain_fingerprints(limit=600)
        tracker_set = set(trackers)
        san_set = {s.lower() for s in san_domains}
        members: dict[str, dict[str, Any]] = {}

        def _add_member(dom: str, cls_name: str, signal_label: str) -> None:
            clean = dom.lower().strip(".")
            if not clean:
                return
            entry = members.setdefault(
                clean,
                {"domain": clean, "classes": set(), "signals": []},
            )
            entry["classes"].add(cls_name)
            if signal_label not in entry["signals"]:
                entry["signals"].append(signal_label)

        for link in mirror_links:
            d = normalize_seed_domain(link)
            if d and d != seed_domain:
                _add_member(d, "konten", "Halaman link alternatif")

        for s in san_domains:
            d = normalize_seed_domain(f"https://{s}")
            if d and d != seed_domain:
                _add_member(d, "sertifikat", "SAN sertifikat TLS")

        for row in rows:
            other = str(row["root_domain"]).lower()
            if not other or other == seed_domain:
                continue
            if fav_hash and int(row["favicon_mmh3"] or 0) == fav_hash:
                _add_member(other, "konten", f"Favicon mmh3={fav_hash}")
            overlap_trk = tracker_set.intersection(row["trackers"])
            if overlap_trk:
                _add_member(other, "konten", f"Tracker {next(iter(overlap_trk))}")
            overlap_san = san_set.intersection(s.lower() for s in row["san_domains"])
            if overlap_san or other in san_set:
                _add_member(other, "sertifikat", "SAN sertifikat bersama")
            if origin_ip and row["origin_ip"] == origin_ip:
                _add_member(other, "infra", f"Origin IP {origin_ip}")
            if ns_pair and row["ns_pair"] == ns_pair:
                _add_member(other, "infra", "NS pair sama (lemah)")

        # Collect distinct signal classes verified across seed + cluster.
        all_classes: set[str] = set()
        if fav_hash or tracker_set or mirror_links:
            all_classes.add("konten")
        if san_domains:
            all_classes.add("sertifikat")
        if origin_ip or ns_pair:
            all_classes.add("infra")
        for m in members.values():
            all_classes.update(m["classes"])

        ranked_members = [
            {
                "domain": m["domain"],
                "classes": sorted(m["classes"]),
                "signals": m["signals"],
                "favicon_mmh3": fav_hash or "-",
                "tracker_id": trackers[0] if trackers else "-",
            }
            for m in sorted(
                members.values(),
                key=lambda item: (len(item["classes"]), len(item["signals"]), item["domain"]),
                reverse=True,
            )
        ]

        if fav_hash:
            cluster_key = f"fav:{fav_hash}"
        elif trackers:
            cluster_key = f"trk:{trackers[0]}"
        elif ranked_members:
            cluster_key = f"seed:{seed_domain}"
        else:
            cluster_key = f"seed:{seed_domain}"

        weak_only = all_classes == {"infra"}
        return {
            "cluster_key": cluster_key,
            "members": ranked_members[:25],
            "total_domains": 1 + len(ranked_members),
            "signal_classes": sorted(all_classes),
            "has_two_independent_classes": len(all_classes - {"infra"}) >= 2 or (len(all_classes) >= 2 and "konten" in all_classes),
            "weak_signal_only": weak_only,
        }

    async def investigate_domain(
        self,
        target: str,
        *,
        persist_db: bool = True,
        cluster_key_hint: str = "",
    ) -> dict[str, Any]:
        """Perform full read-only Hackathon 303 investigation on one normalized seed_domain."""
        seed = normalize_seed_domain(target)
        if not seed or is_protected_official(seed, ""):
            raise ValueError(f"Domain tidak valid atau dilindungi: {target!r}")
        imported_cluster = self._find_imported_cluster(seed, cluster_key_hint)
        if cluster_key_hint and imported_cluster is None:
            raise ValueError("Domain bukan anggota klaster import yang dipilih")
        start_url = f"https://{seed}/"
        found_at = wib_now_iso()
        http_client = self._get_http()
        ips, doh_url = await resolve_doh_with_endpoint(seed, proxy_url=self._proxy_url, client=http_client)
        a_records = ips or await _query_doh_records(http_client, seed, "A", self._proxy_url)
        ns_records, rdap_info, san_domains, urlscan_arc = await asyncio.gather(
            _query_doh_records(http_client, seed, "NS", self._proxy_url),
            self._fetch_rdap(seed),
            self._fetch_crtsh_sans(seed),
            self._fetch_urlscan_archive(seed),
        )
        ns_pair = ", ".join(sorted(ns.lower() for ns in ns_records)[:2])
        origin_ip = first_non_cdn_ip(a_records)
        cdn_provider = "Cloudflare" if any("cloudflare" in n.lower() for n in ns_records) or (a_records and not origin_ip) else ""

        home_res = await self._fetch_page(start_url, doh_url=doh_url)
        if (not home_res["ok"] or home_res["status"] == 0) and start_url.startswith("https://"):
            home_res = await self._fetch_page(f"http://{seed}/", doh_url=doh_url)

        html = home_res["text"] or ""
        final_url = home_res["final_url"] or start_url
        canon = normalize_url(final_url)
        parsed = extract_page_content(html, final_url, seed) if html else {
            "title": "",
            "meta_desc": "",
            "html_lang": "",
            "text": "",
            "has_sensitive_input": False,
            "outlinks": [],
        }
        analysis = score_page(canon if canon.ok else normalize_url(start_url), final_url, int(home_res["status"] or 0), parsed, has_ai=True)

        fav_hash, deep_res = await asyncio.gather(
            self._fetch_favicon_hash(final_url, html, doh_url=doh_url),
            self._probe_deep_readonly(final_url, html, doh_url=doh_url),
        )
        trackers = extract_trackers_and_ads(html)
        legal_claims = extract_legal_claims(html, parsed["text"])

        # Probe public deposit page for payment instruments (strictly read-only, no login).
        deposit_url = ""
        if html:
            tree = HTMLParser(html)
            for a_tag in tree.css("a[href]")[:150]:
                href = (a_tag.attributes.get("href") or "").strip()
                low_href = href.lower()
                if any(tok in low_href for tok in ("/deposit", "/depo", "/cashier", "/bank")):
                    cand_dep = urljoin(final_url, href)
                    if urlsplit(cand_dep).hostname == urlsplit(final_url).hostname:
                        deposit_url = cand_dep
                        break
        if not deposit_url:
            deposit_url = urljoin(final_url, "/deposit")
        dep_res = await self._fetch_page(deposit_url, doh_url=doh_url, max_bytes=160_000)
        dep_text = ""
        if dep_res["ok"] and dep_res["status"] == 200 and dep_res["text"]:
            dep_parsed = extract_page_content(dep_res["text"], deposit_url, seed)
            dep_text = dep_parsed["text"]
        payment_info = extract_payment_signals(f"{html[:25000]}\n{dep_res['text'][:40000]}", f"{parsed['text']}\n{dep_text}")

        frameworks = [label for marker, label in _FRAMEWORK_HINTS if marker in html.lower()]
        server_hdr = home_res["headers"].get("server") or urlscan_arc.get("server") or ""

        # Store fingerprint into hunter.db to strengthen future cross-domain cluster discovery.
        if persist_db:
            self._repo.upsert_domain_fingerprint(
                root_domain=seed,
                submit_url=final_url,
                favicon_mmh3=fav_hash,
                trackers=trackers["all_tracker_ids"],
                san_domains=san_domains,
                ns_pair=ns_pair,
                origin_ip=origin_ip,
            )

        mirror_links = [
            url
            for url in parsed["outlinks"]
            if normalize_seed_domain(url) and normalize_seed_domain(url) != seed
        ]
        cluster_info = self._correlate_cluster(
            seed_domain=seed,
            fav_hash=fav_hash,
            trackers=trackers["all_tracker_ids"],
            san_domains=san_domains,
            ns_pair=ns_pair,
            origin_ip=origin_ip,
            mirror_links=mirror_links,
        )
        cluster_claim = [m["domain"] for m in cluster_info["members"][:20]]

        # Build strictly evidence-backed auto claims (never hallucinate items).
        suggested_claims: list[str] = []
        if home_res["ok"] and 200 <= int(home_res["status"] or 0) < 400:
            suggested_claims.append("EVID_ACTIVE")
            if parsed["title"] and a_records:
                suggested_claims.append("EVID_BASIC")
        if any(sig.startswith("judol:") for sig in analysis.matched_signals) or analysis.heuristic_score >= 45:
            suggested_claims.append("EVID_KEYWORD")
        if frameworks or cdn_provider or rdap_info["registrar"] or server_hdr:
            suggested_claims.append("EVID_FINGERPRINT")
        if len(mirror_links) >= 2:
            suggested_claims.append("LINK_ALT")
        if cluster_info["has_two_independent_classes"]:
            suggested_claims.append("KLASTER_SIG2")
            if cluster_info["total_domains"] >= 3:
                suggested_claims.append("KLASTER_3")
            if cluster_info["total_domains"] >= 10:
                suggested_claims.append("KLASTER_10")
        elif cluster_info["total_domains"] >= 2:
            suggested_claims.append("KLASTER_SIG1")
        for deep_code in deep_res["confirmed_codes"]:
            suggested_claims.append(deep_code)
        if legal_claims:
            suggested_claims.append("LEGAL_CLAIM")
        if trackers["ad_networks"]:
            suggested_claims.append("ADS_NETWORK")
        if trackers["all_tracker_ids"] or trackers["affiliate_params"] or trackers["has_sponsored_links"]:
            suggested_claims.append("ADS_AUDIT")
        if payment_info["has_va"]:
            suggested_claims.append("PAY_VA")

        investigation: dict[str, Any] = {
            "seed_domain": seed,
            "persist_db": persist_db,
            "investigation_mode": "standard" if persist_db else "read_only_test",
            "imported_cluster": (
                {
                    "cluster_key": imported_cluster["cluster_key"],
                    "brand": imported_cluster["brand"],
                    "sheet_name": imported_cluster["sheet_name"],
                    "source_filename": imported_cluster.get("source_filename", ""),
                    "member_count": imported_cluster["domain_count"],
                    "member_domains_sample": imported_cluster.get("sample_domains", [])[:30],
                    "source": "imported",
                    "members_independently_verified": False,
                    "peer_probe_performed": False,
                }
                if imported_cluster is not None
                else None
            ),
            "target_url": final_url,
            "found_at": found_at,
            "http_status": int(home_res["status"] or 0),
            "http_headers": {
                k: home_res["headers"][k]
                for k in ("server", "content-type", "x-powered-by", "cf-ray", "location", "date")
                if k in home_res["headers"]
            },
            "page_title": parsed["title"],
            "home_excerpt": parsed["text"][:1500],
            "deposit_url": deposit_url if dep_res["status"] == 200 else "",
            "deposit_excerpt": dep_text[:1800],
            "a_records": a_records,
            "ns_records": ns_records,
            "ns_pair": ns_pair,
            "origin_ip": origin_ip,
            "cdn_provider": cdn_provider,
            "asn": urlscan_arc.get("asn", ""),
            "asnname": urlscan_arc.get("asnname", ""),
            "rdap": rdap_info,
            "urlscan_permalink": urlscan_arc.get("permalink", ""),
            "frameworks": frameworks,
            "favicon_mmh3": fav_hash,
            "trackers": trackers,
            "san_domains": san_domains,
            "mirror_links": mirror_links[:15],
            "cluster": cluster_info,
            "cluster_claim": cluster_claim,
            "deep_probes": deep_res,
            "legal_claims": legal_claims,
            "payment_candidates": payment_info["candidates"],
            "payment_flags": {
                "has_bank": payment_info["has_bank"],
                "has_ewallet": payment_info["has_ewallet"],
                "has_qris": payment_info["has_qris"],
                "has_va": payment_info["has_va"],
                "min_deposit_mentions": payment_info["min_deposit_mentions"],
            },
            "keyword_evidence": {
                "category_heuristic": analysis.category,
                "heuristic_score": analysis.heuristic_score,
                "signals": analysis.matched_signals,
            },
            "suggested_claims": list(dict.fromkeys(suggested_claims)),
            "baseline_status": {
                "dns_active": bool(a_records),
                "a_records": ", ".join(a_records[:3]),
                "http_status": int(home_res["status"] or 0),
                "safe_browsing": "Belum dicek otomatis (lengkapi bila diperlukan)",
                "checked_at": found_at,
            },
        }

        ai_summary = await self._ai.summarize_investigation_with_ai(investigation)
        investigation["ai_summary"] = ai_summary
        investigation["category_claim"] = ai_summary.get("category_suggestion") or (
            "judol" if analysis.category in ("judol", "compromised") else ("penipuan" if analysis.category == "phishing" else "ilegal_lain")
        )
        score = calculate_cluster_score(investigation["suggested_claims"])
        investigation["estimated_raw_points"] = score.raw_points
        investigation["estimated_capped_points"] = score.capped_points
        investigation["estimated_valid_codes"] = list(score.valid_codes)
        investigation["estimated_dropped_codes"] = list(score.dropped_codes)
        return investigation

    async def scan_cluster_candidates(self, limit: int = 35) -> dict[str, Any]:
        """Fingerprint a batch of queued domains concurrently and group into distinct clusters."""
        targets = await asyncio.to_thread(self._repo.list_queued_root_domains, limit)
        if not targets:
            return {"scanned": 0, "clusters": self.list_clusters()}

        sem = asyncio.Semaphore(8)

        async def _fingerprint_one(item: dict[str, str]) -> None:
            async with sem:
                dom = item["root_domain"]
                http_client = self._get_http()
                ips, doh_url = await resolve_doh_with_endpoint(dom, proxy_url=self._proxy_url, client=http_client)
                a_recs = ips or []
                origin_ip = item["origin_ip"] or first_non_cdn_ip(a_recs)
                ns_recs = await _query_doh_records(http_client, dom, "NS", self._proxy_url)
                res = await self._fetch_page(item["submit_url"], doh_url=doh_url, max_bytes=160_000)
                if not res["ok"] or res["status"] >= 400:
                    return
                fav = await self._fetch_favicon_hash(res["final_url"] or item["submit_url"], res["text"], doh_url=doh_url)
                trk = extract_trackers_and_ads(res["text"])
                await asyncio.to_thread(
                    self._repo.upsert_domain_fingerprint,
                    root_domain=dom,
                    submit_url=res["final_url"] or item["submit_url"],
                    favicon_mmh3=fav,
                    trackers=trk["all_tracker_ids"],
                    san_domains=[],
                    ns_pair=", ".join(sorted(n.lower() for n in ns_recs)[:2]),
                    origin_ip=origin_ip,
                )

        await asyncio.gather(*(_fingerprint_one(t) for t in targets))
        return {"scanned": len(targets), "clusters": await asyncio.to_thread(self.list_clusters)}

    def list_clusters(self) -> list[dict[str, Any]]:
        """Group fingerprinted domains by favicon mmh3 / tracker ID / origin IP into operator clusters."""
        rows = self._repo.list_domain_fingerprints(limit=600)
        groups: dict[str, dict[str, Any]] = {}
        for row in rows:
            fav = int(row["favicon_mmh3"] or 0)
            trks = row["trackers"] or []
            ip = row["origin_ip"] or ""
            if fav:
                ckey = f"fav:{fav}"
                label = f"Favicon mmh3={fav}"
                sig_classes = {"konten"}
            elif trks:
                ckey = f"trk:{trks[0]}"
                label = f"Tracker {trks[0]}"
                sig_classes = {"konten"}
            elif ip:
                ckey = f"ip:{ip}"
                label = f"Origin IP {ip} (perlu sinyal ke-2)"
                sig_classes = {"infra"}
            else:
                ckey = f"seed:{row['root_domain']}"
                label = f"Domain tunggal ({row['root_domain']})"
                sig_classes = set()

            if row["san_domains"]:
                sig_classes.add("sertifikat")
            if ip or row["ns_pair"]:
                sig_classes.add("infra")

            g = groups.setdefault(
                ckey,
                {
                    "cluster_key": ckey,
                    "label": label,
                    "seed_domain": row["root_domain"],
                    "domains": [],
                    "signal_classes": set(),
                },
            )
            g["domains"].append(row["root_domain"])
            g["signal_classes"].update(sig_classes)

        clusters = [
            {
                "cluster_key": g["cluster_key"],
                "label": g["label"],
                "seed_domain": g["seed_domain"],
                "domain_count": len(g["domains"]),
                "sample_domains": g["domains"][:8],
                "signal_classes": sorted(g["signal_classes"]),
            }
            for g in groups.values()
        ]
        clusters.sort(key=lambda c: (len(c["signal_classes"]), c["domain_count"]), reverse=True)
        imported = self.get_imported_clusters()
        return imported + clusters[:40]

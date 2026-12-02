"""Async HTTP verifier service with pooled DoH DNS & curl_cffi Chrome TLS sessions."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit

import httpx
from curl_cffi import requests as curl_requests

from judol_hunter.domain.canonical import normalize_url
from judol_hunter.domain.scoring import (
    extract_client_redirect,
    extract_page_content,
    score_page,
)
from judol_hunter.domain.whitelist import first_non_cdn_ip, is_protected_official


_DOH_ENDPOINTS: tuple[str, ...] = (
    "https://1.1.1.1/dns-query",
    "https://dns.google/resolve",
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


async def _fetch_doh_with_client(
    client: httpx.AsyncClient,
    hostname: str,
    endpoint: str = _DOH_ENDPOINTS[0],
) -> list[str]:
    resp = await client.get(
        endpoint,
        params={"name": hostname, "type": "A"},
        headers={"accept": "application/dns-json"},
    )
    if resp.status_code != 200:
        return []
    data = resp.json()
    ips = [
        str(ans.get("data", "")).strip()
        for ans in data.get("Answer", [])
        if ans.get("type") == 1 and _is_public_ip(str(ans.get("data", "")).strip())
    ]
    return ips[:5]


async def resolve_doh_with_endpoint(
    hostname: str,
    proxy_url: str = "",
    client: httpx.AsyncClient | None = None,
) -> tuple[list[str], str]:
    """Resolve A records over Cloudflare/Google DoH and return resolved IPs plus winning DoH URL."""
    async def _probe(c: httpx.AsyncClient) -> tuple[list[str], str]:
        for endpoint in _DOH_ENDPOINTS:
            try:
                ips = await _fetch_doh_with_client(c, hostname, endpoint=endpoint)
                if ips:
                    return ips, endpoint
            except Exception:
                continue
        return [], ""

    try:
        if client is not None:
            return await _probe(client)
        kwargs: dict[str, Any] = {"timeout": 5.0}
        if proxy_url:
            kwargs["proxy"] = proxy_url
        async with httpx.AsyncClient(**kwargs) as temp_client:
            return await _probe(temp_client)
    except Exception:
        return [], ""


async def resolve_doh_ips(
    hostname: str,
    proxy_url: str = "",
    client: httpx.AsyncClient | None = None,
) -> list[str]:
    """Resolve A records over Cloudflare/Google DoH so ISP DNS blocking never hides live servers."""
    ips, _ = await resolve_doh_with_endpoint(hostname, proxy_url=proxy_url, client=client)
    return ips


def _empty_record(
    candidate_id: int,
    status: str,
    judge_reason: str,
    category: str = "unknown",
    final_url: str = "",
    http_status: int = 0,
    origin_ip: str = "",
) -> dict[str, Any]:
    return {
        "candidate_id": candidate_id,
        "status": status,
        "category": category,
        "heuristic_score": 0,
        "ai_confidence": 0.0,
        "priority_score": 0.0,
        "origin_ip": origin_ip,
        "judge_reason": judge_reason,
        "final_url": final_url,
        "http_status": http_status,
        "page_title": "",
        "matched_signals": [],
        "html_excerpt": "",
    }


class WebVerifier:
    """Polite read-only HTTP verifier reusing persistent TLS/DoH pools cleanly across batches."""

    MAX_BODY_BYTES = 262_144

    def __init__(
        self,
        proxy_url: str = "",
        timeout_seconds: float = 10.0,
        has_ai: bool = True,
        max_clients: int = 32,
    ) -> None:
        self._proxy_url = proxy_url.strip()
        self._timeout = timeout_seconds
        self._has_ai = has_ai
        self._max_clients = max(16, int(max_clients))
        self._doh_client: httpx.AsyncClient | None = None
        self._doh_loop: asyncio.AbstractEventLoop | None = None
        self._curl_session: curl_requests.AsyncSession | None = None
        self._curl_loop: asyncio.AbstractEventLoop | None = None

    def _get_doh_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._doh_client is None or self._doh_loop is not loop:
            kwargs: dict[str, Any] = {
                "timeout": 5.0,
                "limits": httpx.Limits(max_connections=48, max_keepalive_connections=16),
            }
            if self._proxy_url:
                kwargs["proxy"] = self._proxy_url
            self._doh_client = httpx.AsyncClient(**kwargs)
            self._doh_loop = loop
        return self._doh_client

    def _get_curl_session(self) -> curl_requests.AsyncSession:
        loop = asyncio.get_running_loop()
        if self._curl_session is None or self._curl_loop is not loop:
            proxies = {"http": self._proxy_url, "https": self._proxy_url} if self._proxy_url else None
            self._curl_session = curl_requests.AsyncSession(
                impersonate="chrome",
                timeout=self._timeout,
                proxies=proxies,
                max_clients=self._max_clients,
                max_redirects=5,
                verify=True,
            )
            self._curl_loop = loop
        return self._curl_session

    async def aclose(self) -> None:
        """Close pooled HTTP/TLS clients cleanly during graceful shutdown."""
        if self._doh_client is not None:
            try:
                await self._doh_client.aclose()
            except Exception:
                pass
            self._doh_client = None
            self._doh_loop = None
        if self._curl_session is not None:
            try:
                await self._curl_session.close()
            except Exception:
                pass
            self._curl_session = None
            self._curl_loop = None

    async def verify_candidate(self, candidate: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Fetch target URL cleanly, unwrap JS/meta redirects, score, and collect outlinks."""
        cid = candidate["id"]
        canon = normalize_url(candidate["submit_url"])
        if not canon.ok:
            return _empty_record(cid, "rejected_local", f"Invalid canonical URL: {canon.error_code}", category="benign"), []

        if is_protected_official(canon.root_domain, canon.path):
            return _empty_record(cid, "rejected_local", "Protected official/news domain", category="benign", final_url=candidate["submit_url"]), []

        host = canon.submit_url.split("://", 1)[1].split("/", 1)[0]
        doh_ips, doh_endpoint = await resolve_doh_with_endpoint(
            host,
            self._proxy_url,
            client=self._get_doh_client(),
        )
        if not doh_ips and not self._proxy_url:
            try:
                local_infos = await asyncio.to_thread(socket.getaddrinfo, host, 443, type=socket.SOCK_STREAM)
                doh_ips = [info[4][0] for info in local_infos if _is_public_ip(info[4][0])][:5]
            except OSError:
                doh_ips = []

        if not doh_ips:
            return _empty_record(cid, "dead", "DNS NXDOMAIN or private IP blocked"), []

        origin_ip = first_non_cdn_ip(doh_ips)
        active_doh_url = "" if self._proxy_url else doh_endpoint
        fetch_res = await self._fetch_with_unwrap(canon.submit_url, doh_url=active_doh_url)
        if fetch_res["error"]:
            return _empty_record(
                cid,
                "dead",
                fetch_res["error"],
                final_url=fetch_res["final_url"],
                http_status=fetch_res["http_status"],
                origin_ip=origin_ip,
            ), []

        html = fetch_res["html"]
        final_url = fetch_res["final_url"]
        http_status = fetch_res["http_status"]
        parsed = extract_page_content(html, final_url, canon.root_domain)
        analysis = score_page(canon, final_url, http_status, parsed, has_ai=self._has_ai)

        final_canon = normalize_url(final_url)
        if final_canon.ok and final_canon.canonical_key != canon.canonical_key:
            analysis.discovered_links.append(final_url)

        final_status = "rejected_local" if analysis.status == "biolink" else analysis.status

        return (
            {
                "candidate_id": cid,
                "status": final_status,
                "category": analysis.category,
                "heuristic_score": analysis.heuristic_score,
                "ai_confidence": 0.99 if final_status == "queued" else 0.0,
                "priority_score": analysis.priority_score + float(candidate.get("priority_score", 0.0)),
                "origin_ip": origin_ip,
                "judge_reason": analysis.judge_reason,
                "final_url": final_url,
                "http_status": http_status,
                "page_title": parsed["title"],
                "matched_signals": analysis.matched_signals,
                "html_excerpt": parsed["text"][:1500] if final_status == "needs_ai" else "",
            },
            list(dict.fromkeys(analysis.discovered_links)),
        )

    async def _fetch_with_unwrap(self, start_url: str, doh_url: str = "") -> dict[str, Any]:
        current_url = start_url
        http_status = 0
        html = ""
        headers = {
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
        }
        session = self._get_curl_session()
        req_kwargs: dict[str, Any] = {"headers": headers, "stream": True}
        if doh_url:
            req_kwargs["doh_url"] = doh_url

        try:
            for _ in range(3):
                resp = await session.get(current_url, **req_kwargs)
                http_status = int(resp.status_code)
                current_url = str(resp.url)
                chunks: list[bytes] = []
                total_bytes = 0
                try:
                    async for chunk in resp.aiter_content():
                        chunks.append(chunk)
                        total_bytes += len(chunk)
                        if total_bytes >= self.MAX_BODY_BYTES:
                            break
                except Exception as stream_exc:
                    if total_bytes < 4096:
                        raise stream_exc
                finally:
                    await resp.aclose()

                html = b"".join(chunks)[: self.MAX_BODY_BYTES].decode("utf-8", errors="ignore")
                redirect_target = extract_client_redirect(html, current_url)
                if redirect_target and redirect_target != current_url:
                    target_canon = normalize_url(redirect_target)
                    if target_canon.ok:
                        next_host = urlsplit(redirect_target).hostname or ""
                        if next_host and (
                            self._proxy_url
                            or await resolve_doh_ips(next_host, client=self._get_doh_client())
                        ):
                            current_url = redirect_target
                            continue
                break
        except Exception as exc:
            return {
                "error": f"Fetch error: {type(exc).__name__}: {str(exc)[:120]}",
                "final_url": current_url,
                "http_status": http_status,
                "html": "",
            }

        return {
            "error": "",
            "final_url": current_url,
            "http_status": http_status,
            "html": html,
        }

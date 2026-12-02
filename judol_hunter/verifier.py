"""Evasion-aware HTTP verifier, redirect unwrapper, deterministic scorer, and outlink snowballer."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from curl_cffi import requests as curl_requests
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from judol_hunter.canonical import CanonicalResult, normalize_url
from judol_hunter.whitelist import (
    count_news_signals,
    first_non_cdn_ip,
    is_biolink_aggregator,
    is_dead_or_cf_blocked,
    is_isp_blockpage,
    is_parked_page,
    is_protected_official,
)

# Homoglyph mapping (Cyrillic / Greek lookalikes commonly used to evade keyword filters).
_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "к": "k",
        "м": "m",
        "т": "t",
        "в": "b",
        "н": "h",
        "Α": "a",
        "Β": "b",
        "Ε": "e",
        "Ζ": "z",
        "Η": "h",
        "Ι": "i",
        "Κ": "k",
        "Μ": "m",
        "Ν": "n",
        "Ο": "o",
        "Ρ": "p",
        "Τ": "t",
        "Χ": "x",
    }
)

_LEET_MAP = str.maketrans(
    {
        "4": "a",
        "@": "a",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "5": "s",
        "$": "s",
        "7": "t",
    }
)

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*["\']?\d+\s*;\s*url=([^"\'>\s]+)',
    re.I,
)
_JS_REDIRECT_RE = re.compile(
    r'(?:window\.)?(?:top\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']'
    r'|(?:window\.)?location\.(?:replace|assign)\(\s*["\']([^"\']+)["\']\s*\)',
    re.I,
)

_JUDOL_CORE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "slot_gacor",
        re.compile(
            r"\b(slot\s*gacor|gacor\s*hari\s*ini|bocoran\s*slot|pola\s*gacor|slot\s*resmi|slot\s*online|slot\s*terpercaya)\b",
            re.I,
        ),
    ),
    ("maxwin", re.compile(r"\b(maxwin|jp\s*maxwin|gampang\s*maxwin|auto\s*maxwin|scatter\s*hitam|scatter\s*wild)\b", re.I)),
    (
        "togel_toto",
        re.compile(
            r"\b(togel|situs\s*toto|bandar\s*toto|agen\s*toto|toto\s*(?:4d|macau|gelap|slot|online|resmi|jitu|sgp|hk)|keluaran\s*(?:hk|sgp|sdy)|prediksi\s*(?:sdy|hk|sgp)|[a-z]{3,}toto\d*)\b",
            re.I,
        ),
    ),
    ("rtp_slot", re.compile(r"\b(rtp\s*live|rtp\s*slot|info\s*rtp|winrate\s*tertinggi)\b", re.I)),
    (
        "provider_slot",
        re.compile(
            r"\b(pragmatic\s*play|pg\s*soft|pgsoft|habanero|joker123|spadegaming|microgaming|nolimit\s*city)\b",
            re.I,
        ),
    ),
    (
        "slot_games",
        re.compile(
            r"\b(gates\s*of\s*olympus|gates\s*of\s*gatot\s*kaca|gatot\s*kaca|gatotkaca|mahjong\s*ways|starlight\s*princess|twilight\s*princess|princess\s*1000|sweet\s*bonanza|bonanza\s*(?:1000|gold)|wild\s*bandito|wild\s*west\s*gold|wild\s*bounty|wild\s*ape|spaceman)\b",
            re.I,
        ),
    ),
    ("white_label", re.compile(r"\b(pay4d|nexusengine|idnplay|infini88|mpo\s*slot|sbobet|cmd368|saba\s*sports|mix\s*parlay)\b", re.I)),
    (
        "judi_action",
        re.compile(
            r"\b(situs\s*(?:slot|judi)|agen\s*(?:slot|judi|bola|betting)|link\s*alternatif|daftar\s*(?:slot|toto)|deposit\s*pulsa|taruhan\s*(?:bola|slot)|bet\s*(?:888|999|777|666|555|88|99|77|66|55|138|168|188|303|365|368|4d)|(?:raja|dewa|sultan|istana|bandar|agen|bola|slot|toto|judol|citi|liga|indo|mpo|hoki|cuan)bet\d*)\b",
            re.I,
        ),
    ),
)

_ID_PAYMENT_RE = re.compile(
    r"\b(qris|dana|ovo|gopay|linkaja|shopeepay|bca|bri|bni|mandiri|bsi|cimb|seabank|pulsa\s*tanpa\s*potongan|idr|rupiah|rp\.?\s*\d{2,})\b",
    re.I,
)
_ID_GAMBLE_ACTION_RE = re.compile(
    r"\b(daftar|masuk|login|deposit|depo|withdraw|wd|bonus\s*new\s*member|cashback|rollingan|livechat|minimal\s*deposit|betting)\b",
    re.I,
)

_PHISHING_BRAND_RE = re.compile(
    r"\b(brimo|bank\s*bri|mybca|bca\s*mobile|livin\s*mandiri|bank\s*mandiri|wondr\s*bni|dana\s*kaget|klaim\s*dana|coretax|djp\s*online|etle|tilang\s*kejaksaan|bansos\s*kemensos|bpjs\s*kesehatan|indodax)\b",
    re.I,
)
_CREDENTIAL_TRAP_RE = re.compile(
    r"\b(pin\s*transaksi|kode\s*otp|masukkan\s*otp|nomor\s*kartu|cvv|masa\s*berlaku|password|kata\s*sandi|verifikasi\s*akun|perubahan\s*tarif|klik\s*lanjutkan|nik\s*ktp|unggah\s*ktp)\b",
    re.I,
)

_PINJOL_BRAND_RE = re.compile(
    r"\b(pinjaman\s*online|pinjol|dana\s*kilat|uang\s*kilat|cair\s*cepat|modal\s*kilat|rupiah\s*cepat|tanpa\s*bi\s*checking|tanpa\s*agunan|limit\s*pinjaman|bunga\s*rendah)\b",
    re.I,
)
_PINJOL_APK_RE = re.compile(
    r"(\.apk\b|download\s*aplikasi|unduh\s*apk|cair\s*dalam\s*\d+\s*menit|ajukan\s*sekarang|izin\s*kontak|verifikasi\s*wajah)",
    re.I,
)

_LUCKY_BRAND_RE = re.compile(
    r"\b[a-z]{3,}(?:888|999|777|666|555|333|88|99|77|66|55|69|138|168|188|303|368|789)\b"
    r"|\b(?:888|999|777|666|555|333|138|168|303)[a-z]{3,}\b",
    re.I,
)

_SUSPICIOUS_URL_TOKEN_RE = re.compile(
    r"(slot|gacor|maxwin|togel|toto|judol|scatter|zeus|mahjong|rtp|mpo|gatot|princess|bonanza|wild\d+|bet(?:888|999|777|666|555|88|99|77|66|55|138|168|188|303|365|368|4d)|(?:raja|dewa|sultan|istana|bandar|agen|bola|slot|toto|judol|citi|liga|indo|mpo|hoki|cuan)bet|win88|depo|wd|brimo|danakaget|coretax|pinjol)",
    re.I,
)

_ALT_LINK_LABEL_RE = re.compile(
    r"\b(link\s*alternatif|daftar|login|rtp|mirror|situs\s*resmi|akses\s*cepat|alternatif)\b",
    re.I,
)


@dataclass(slots=True)
class ScoreAnalysis:
    """Deterministic classification summary before optional LLM confirmation."""

    status: str  # queued | needs_ai | rejected_local | dead | biolink
    category: str  # judol | phishing | pinjol | compromised | biolink | benign
    heuristic_score: int
    priority_score: float
    judge_reason: str
    matched_signals: list[str] = field(default_factory=list)
    discovered_links: list[str] = field(default_factory=list)


def normalize_obfuscated_text(text: str) -> str:
    """Normalize NFKC Unicode, Cyrillic/Greek homoglyphs, and common leetspeak tokens."""
    normalized = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH_MAP)
    tokens: list[str] = []
    for raw_tok in normalized.split():
        # Only de-leet alphanumeric tokens with letters+digits mixed (leave pure numbers alone).
        if any(ch.isalpha() for ch in raw_tok) and any(ch.isdigit() or ch in "@$!" for ch in raw_tok):
            tokens.append(raw_tok.translate(_LEET_MAP))
        else:
            tokens.append(raw_tok)
    return " ".join(tokens)


def extract_client_redirect(html: str, base_url: str) -> str | None:
    """Extract meta-refresh or simple JavaScript redirect destination if present."""
    meta_match = _META_REFRESH_RE.search(html[:8000])
    if meta_match:
        target = meta_match.group(1).strip().strip("'\"")
        if target:
            return urljoin(base_url, target)

    # Only follow unconditional JS redirects on lightweight dropper pages to avoid breaking full sites.
    if len(html) < 25000:
        js_match = _JS_REDIRECT_RE.search(html)
        if js_match:
            target = (js_match.group(1) or js_match.group(2) or "").strip()
            if target and not target.startswith(("#", "javascript:")):
                return urljoin(base_url, target)
    return None


def extract_page_content(html: str, base_url: str, root_domain: str) -> dict[str, Any]:
    """Parse HTML cleanly using selectolax and extract visible text, inputs, and snowball outlinks."""
    tree = HTMLParser(html)
    title_node = tree.css_first("title")
    title = title_node.text(strip=True) if title_node else ""

    meta_desc = ""
    meta_node = tree.css_first('meta[name="description"]')
    if meta_node:
        meta_desc = meta_node.attributes.get("content", "") or ""

    # Remove script/style noise before reading visible text.
    for tag in tree.css("script, style, noscript, svg"):
        tag.decompose()

    headings = " ".join(h.text(strip=True) for h in tree.css("h1, h2, h3")[:12])
    body_text = tree.body.text(separator=" ", strip=True) if tree.body else tree.text(separator=" ", strip=True)
    combined_text = f"{title} {meta_desc} {headings} {body_text}"
    clean_text = re.sub(r"\s+", " ", combined_text).strip()

    has_password_or_pin_input = any(
        (inp.attributes.get("type", "").lower() == "password")
        or any(k in (inp.attributes.get("name", "") + inp.attributes.get("placeholder", "")).lower() for k in ("pin", "otp", "password", "sandi", "nik", "kartu"))
        for inp in tree.css("input")[:30]
    )

    raw_tree = HTMLParser(html)
    outlinks: list[str] = []

    for link_tag in raw_tree.css('link[rel="amphtml"]'):
        href = (link_tag.attributes.get("href") or "").strip()
        if href:
            outlinks.append(urljoin(base_url, href))

    is_bio = is_biolink_aggregator(root_domain)
    for a_tag in raw_tree.css("a[href]")[:200]:
        href = (a_tag.attributes.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        resolved = urljoin(base_url, href)
        label = a_tag.text(strip=True)
        if is_bio or _ALT_LINK_LABEL_RE.search(label):
            outlinks.append(resolved)

    return {
        "title": title[:300],
        "meta_desc": meta_desc[:300],
        "text": clean_text[:6000],
        "has_sensitive_input": has_password_or_pin_input,
        "outlinks": list(dict.fromkeys(outlinks))[:60],
    }


def score_page(
    canonical: CanonicalResult,
    final_url: str,
    http_status: int,
    parsed: dict[str, Any],
    has_ai: bool = True,
) -> ScoreAnalysis:
    """Evaluate a fetched page deterministically to route Fast-Track vs AI vs Reject."""
    title = parsed["title"]
    raw_text = parsed["text"]
    outlinks: list[str] = parsed["outlinks"]

    if is_biolink_aggregator(canonical.root_domain):
        return ScoreAnalysis(
            status="biolink",
            category="biolink",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Bio-link aggregator; outlinks extracted as seeds",
            discovered_links=outlinks,
        )

    if is_protected_official(canonical.root_domain, canonical.path):
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Protected official/news domain",
        )

    if is_isp_blockpage(final_url, title, raw_text):
        return ScoreAnalysis(
            status="dead",
            category="unknown",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="ISP TrustPositif blockpage intercepted (configure WARP/proxy)",
        )

    if is_dead_or_cf_blocked(http_status, title, raw_text):
        return ScoreAnalysis(
            status="dead",
            category="unknown",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason=f"Dead or origin blocked (HTTP {http_status})",
        )

    if is_parked_page(title, raw_text):
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Parked or for-sale domain",
        )

    norm_text = normalize_obfuscated_text(f"{canonical.canonical_key} {raw_text}")
    news_hits = count_news_signals(title, raw_text)

    signals: list[str] = []
    judol_core_hits = 0
    for sig_name, pat in _JUDOL_CORE_PATTERNS:
        if pat.search(norm_text):
            judol_core_hits += 1
            signals.append(f"judol:{sig_name}")

    payment_hits = len(set(m.lower() for m in _ID_PAYMENT_RE.findall(norm_text)))
    action_hits = len(set(m.lower() for m in _ID_GAMBLE_ACTION_RE.findall(norm_text)))
    phish_brand_hits = len(set(m.lower() for m in _PHISHING_BRAND_RE.findall(norm_text)))
    cred_trap_hits = len(set(m.lower() for m in _CREDENTIAL_TRAP_RE.findall(norm_text)))
    pinjol_hits = len(set(m.lower() for m in _PINJOL_BRAND_RE.findall(norm_text)))
    pinjol_apk_hits = len(set(m.lower() for m in _PINJOL_APK_RE.findall(norm_text)))
    url_hint = bool(_SUSPICIOUS_URL_TOKEN_RE.search(canonical.canonical_key))
    lucky_brand_hit = bool(_LUCKY_BRAND_RE.search(f"{canonical.canonical_key} {title}")) and judol_core_hits >= 1

    if payment_hits:
        signals.append(f"id_payment:{payment_hits}")
    if action_hits:
        signals.append(f"id_action:{action_hits}")
    if lucky_brand_hit:
        signals.append("lucky_brand")
    if phish_brand_hits:
        signals.append(f"phish_brand:{phish_brand_hits}")
    if cred_trap_hits or parsed["has_sensitive_input"]:
        signals.append("cred_form")
    if pinjol_hits:
        signals.append(f"pinjol:{pinjol_hits}")
    if pinjol_apk_hits:
        signals.append("pinjol_apk")
    if news_hits:
        signals.append(f"news_penalty:{news_hits}")

    judol_score = min(
        100,
        judol_core_hits * 28
        + min(payment_hits, 3) * 12
        + min(action_hits, 3) * 8
        + (10 if url_hint else 0)
        + (8 if lucky_brand_hit else 0)
        - news_hits * 30,
    )
    phish_score = min(
        100,
        phish_brand_hits * 35
        + min(cred_trap_hits, 3) * 18
        + (20 if parsed["has_sensitive_input"] else 0)
        - news_hits * 35,
    )
    pinjol_score = min(
        100,
        pinjol_hits * 30 + min(pinjol_apk_hits, 2) * 20 - news_hits * 30,
    )

    category = "benign"
    best_score = max(0, judol_score, phish_score, pinjol_score)
    if best_score == 0:
        category = "benign"
    elif phish_score >= judol_score and phish_score >= pinjol_score and phish_brand_hits > 0:
        category = "phishing"
    elif pinjol_score > judol_score and pinjol_hits > 0:
        category = "pinjol"
    elif canonical.path.strip("/") and news_hits == 0 and judol_core_hits >= 1 and canonical.root_domain.endswith((".ac.id", ".go.id", ".sch.id", ".or.id", ".id")):
        category = "compromised"
    elif judol_core_hits > 0:
        category = "judol"

    # Reject obvious news / educational pages immediately when no gambling form/deposit signals exist.
    if news_hits >= 2 and payment_hits == 0 and not parsed["has_sensitive_input"]:
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=max(0, best_score),
            priority_score=0.0,
            judge_reason=f"Rejected as news/educational content ({news_hits} news signals)",
            matched_signals=signals,
        )

    prio = float(best_score)
    if category in ("phishing", "pinjol", "compromised"):
        prio += 12.0
    if not canonical.subdomain and not canonical.path:
        prio += 8.0

    # High-certainty Fast-Track: calibrated from real field hits (scores >= 62 with zero news signals).
    is_fast_track_judol = (
        category in ("judol", "compromised")
        and news_hits == 0
        and best_score >= 62
        and (
            judol_core_hits >= 2
            or (judol_core_hits >= 1 and (payment_hits >= 1 or action_hits >= 2))
        )
    )
    is_fast_track_phish = (
        category == "phishing"
        and phish_brand_hits >= 1
        and (cred_trap_hits >= 1 or parsed["has_sensitive_input"])
        and news_hits == 0
        and best_score >= 72
    )

    if is_fast_track_judol or is_fast_track_phish:
        return ScoreAnalysis(
            status="queued",
            category=category,
            heuristic_score=best_score,
            priority_score=prio + 10.0,
            judge_reason=f"Fast-track deterministic pass (score={best_score})",
            matched_signals=signals,
            discovered_links=outlinks,
        )

    if has_ai and (best_score >= 40 or (len(raw_text) < 120 and url_hint)):
        return ScoreAnalysis(
            status="needs_ai",
            category=category if category != "benign" else "unknown",
            heuristic_score=best_score,
            priority_score=prio,
            judge_reason=f"Borderline/SPA routed to AI (score={best_score})",
            matched_signals=signals,
            discovered_links=outlinks,
        )

    return ScoreAnalysis(
        status="rejected_local",
        category="benign",
        heuristic_score=best_score,
        priority_score=0.0,
        judge_reason=f"Below deterministic threshold ({best_score})",
        matched_signals=signals,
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


async def resolve_doh_ips(hostname: str, proxy_url: str = "") -> list[str]:
    """Resolve A records over Cloudflare DoH so ISP DNS blocking never hides live servers."""
    kwargs: dict[str, Any] = {"timeout": 5.0}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            resp = await client.get(
                "https://1.1.1.1/dns-query",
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
    except Exception:
        return []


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
    """Polite read-only HTTP verifier using curl_cffi Chrome TLS impersonation."""

    MAX_BODY_BYTES = 262_144

    def __init__(self, proxy_url: str = "", timeout_seconds: float = 10.0, has_ai: bool = True) -> None:
        self._proxy_url = proxy_url.strip()
        self._timeout = timeout_seconds
        self._has_ai = has_ai

    async def verify_candidate(self, candidate: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Fetch target URL cleanly, unwrap JS/meta redirects, score, and collect outlinks."""
        cid = candidate["id"]
        canon = normalize_url(candidate["submit_url"])
        if not canon.ok:
            return _empty_record(cid, "rejected_local", f"Invalid canonical URL: {canon.error_code}", category="benign"), []

        if is_protected_official(canon.root_domain, canon.path):
            return _empty_record(cid, "rejected_local", "Protected official/news domain", category="benign", final_url=candidate["submit_url"]), []

        host = canon.submit_url.split("://", 1)[1].split("/", 1)[0]
        doh_ips = await resolve_doh_ips(host, self._proxy_url)
        if not doh_ips and not self._proxy_url:
            try:
                local_infos = await asyncio.to_thread(socket.getaddrinfo, host, 443, type=socket.SOCK_STREAM)
                doh_ips = [info[4][0] for info in local_infos if _is_public_ip(info[4][0])][:5]
            except OSError:
                doh_ips = []

        if not doh_ips:
            return _empty_record(cid, "dead", "DNS NXDOMAIN or private IP blocked"), []

        origin_ip = first_non_cdn_ip(doh_ips)
        fetch_res = await self._fetch_with_unwrap(canon.submit_url)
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

    async def _fetch_with_unwrap(self, start_url: str) -> dict[str, Any]:
        proxies = {"http": self._proxy_url, "https": self._proxy_url} if self._proxy_url else None
        current_url = start_url
        http_status = 0
        html = ""
        headers = {
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
        }

        try:
            async with curl_requests.AsyncSession(
                impersonate="chrome",
                timeout=self._timeout,
                proxies=proxies,
                max_redirects=5,
                verify=True,
            ) as session:
                for _ in range(3):
                    resp = await session.get(current_url, headers=headers, stream=True)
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
                        # Keep partial HTML if enough body already arrived before slow-origin timeout.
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
                            if next_host and (self._proxy_url or await resolve_doh_ips(next_host)):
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

"""High-yield passive OSINT collectors: urlscan.io (search + IP pivot) and live CertStream CT logs."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
import websockets

from judol_hunter.domain.canonical import extract_urls_from_text, normalize_url
from judol_hunter.domain.whitelist import is_non_cdn_ip, is_protected_official
from judol_hunter.storage.repository import CandidateSeed, Repository

logger = logging.getLogger("judol_hunter.collectors")

_CT_JUDOL_RE = re.compile(
    r"(gacor|maxwin|slot\d+|slotgacor|slotvip|mpo\d*|pay4d|nexus|togel|[a-z]{3,}toto\d*|toto(?:4d|\d{2,}|slot|gacor|jitu|macau|gelap|resmi)|judol|scatter|zeus\d*|mahjong\d*|rtp\d*|gatotkaca|gatot\d+|princess\d+|starlightprincess|twilightprincess|sweetbonanza|bonanza\d+|wildbandito|wildwestgold|wildbounty|wildslot|wildbet|wild\d+|bet(?:888|999|777|666|555|88|99|77|66|55|138|168|188|303|365|368|4d)|(?:raja|dewa|sultan|istana|bandar|agen|bola|slot|toto|judol|citi|liga|indo|mpo|hoki|cuan)bet\d*|win88|cuan\d*|hoki\d*|dewa\d*slot|raja\d*slot|sultan\d*slot|sbobet|infini88|[a-z]{4,}(?:888|999|777|666|555|333|55|66|77|88|99|138|168|188|303|368)\b)",
    re.I,
)
_CT_ID_PHISH_RE = re.compile(
    r"(brimo|bankbri|mybca|bcamobile|livinmandiri|wondrbni|danakaget|klaimdana|coretax|djponline|etle|tilang|bansos|kemensos|bpjs|indodax|pinjol|pinjamcepat|danakilat|caircepat)",
    re.I,
)
_HIGH_RISK_TLDS = (
    ".cfd",
    ".sbs",
    ".xyz",
    ".vip",
    ".top",
    ".site",
    ".click",
    ".icu",
    ".online",
    ".live",
    ".fun",
    ".store",
    ".shop",
    ".id",
    ".homes",
    ".hair",
    ".casa",
    ".website",
    ".lol",
    ".baby",
    ".cc",
    ".buzz",
    ".quest",
    ".rest",
    ".cyou",
)

URLSCAN_QUERIES: tuple[str, ...] = (
    'page.title:"slot gacor" AND date:>now-7d',
    'page.title:"maxwin" AND date:>now-7d',
    'page.title:"link alternatif" AND date:>now-7d',
    'page.title:"togel" AND date:>now-7d',
    'page.title:"rtp live" AND date:>now-7d',
    'page.title:"mahjong ways" AND date:>now-7d',
    'page.title:"situs slot" AND date:>now-7d',
    'page.title:"qris" AND page.title:"slot" AND date:>now-7d',
    'domain:*gacor* AND date:>now-7d',
    'domain:*maxwin* AND date:>now-7d',
    'domain:*slot88* AND date:>now-7d',
    'domain:*toto* AND page.title:*slot* AND date:>now-7d',
    'domain:*.pages.dev AND page.title:*slot* AND date:>now-7d',
    'domain:*.workers.dev AND page.title:*slot* AND date:>now-7d',
    'domain:*.ac.id AND page.title:*gacor* AND date:>now-14d',
    'domain:*.go.id AND page.title:*slot* AND date:>now-14d',
    'domain:*.sch.id AND page.title:*slot* AND date:>now-14d',
    'page.title:"BRImo" AND NOT domain:bri.co.id AND date:>now-7d',
    'page.title:"DANA Kaget" AND NOT domain:dana.id AND date:>now-7d',
    'page.title:"Coretax" AND NOT domain:pajak.go.id AND date:>now-7d',
    'page.title:"pinjaman online" AND date:>now-7d',
    '(page.title:"gatot kaca" OR page.title:"gatotkaca") AND date:>now-7d',
    '(page.title:"starlight princess" OR page.title:"princess 1000") AND (page.title:*gacor* OR page.title:*situs* OR page.title:*slot* OR page.title:*daftar* OR page.title:*resmi*) AND date:>now-7d',
    '(page.title:"sweet bonanza" OR page.title:"bonanza 1000") AND (page.title:*gacor* OR page.title:*situs* OR page.title:*daftar* OR page.title:*resmi* OR page.title:*toto* OR page.title:*judi* OR page.title:*indonesia*) AND date:>now-7d',
    '(page.title:"wild bandito" OR page.title:"wild bounty" OR page.title:"wild west gold") AND (page.title:*gacor* OR page.title:*situs* OR page.title:*daftar* OR page.title:*resmi* OR page.title:*slot*) AND date:>now-7d',
    '(page.title:"situs toto" OR page.title:"bandar toto" OR page.title:"toto 4d") AND date:>now-7d',
    '(domain:*bet88* OR domain:*bet666* OR domain:*bet999* OR domain:*bet55* OR domain:*bet303*) AND (page.title:*situs* OR page.title:*slot* OR page.title:*gacor* OR page.title:*daftar* OR page.title:*togel* OR page.title:*resmi*) AND date:>now-7d',
    '(domain:*888* OR domain:*999* OR domain:*666* OR domain:*777*) AND (page.title:*gacor* OR page.title:*situs slot* OR page.title:*togel* OR page.title:*daftar*) AND date:>now-7d',
)


def ingest_raw_urls(
    repo: Repository,
    raw_items: list[str],
    source: str,
    source_detail: str = "",
    parent_id: int | None = None,
    priority_boost: float = 0.0,
) -> dict[str, int]:
    """Normalize, filter protected roots, and insert discovered URLs into SQLite."""
    seeds: list[CandidateSeed] = []
    invalid = 0
    for raw in raw_items:
        canon = normalize_url(raw)
        if not canon.ok:
            invalid += 1
            continue
        if is_protected_official(canon.root_domain, canon.path):
            invalid += 1
            continue
        seeds.append(
            CandidateSeed(
                canonical=canon,
                source=source,
                source_detail=source_detail,
                parent_id=parent_id,
                priority_boost=priority_boost,
            )
        )
    res = repo.insert_seeds(seeds)
    res["invalid_or_protected"] = invalid
    return res


def ingest_text_blob(repo: Repository, text_blob: str, source: str = "manual_seed", source_detail: str = "") -> dict[str, int]:
    """Extract URLs from arbitrary pasted text and ingest them cleanly."""
    urls = extract_urls_from_text(text_blob)
    return ingest_raw_urls(repo, urls, source=source, source_detail=source_detail, priority_boost=15.0)


def is_interesting_ct_domain(domain: str) -> bool:
    """Filter Certificate Transparency hostnames to high-precision Indonesian illegal candidates."""
    d = domain.strip().lower().lstrip("*.")
    if not d or len(d) > 200:
        return False
    if _CT_ID_PHISH_RE.search(d):
        return True
    if _CT_JUDOL_RE.search(d):
        if d.endswith(_HIGH_RISK_TLDS) or any(
            k in d for k in ("gacor", "maxwin", "judol", "togel", "slot88", "pay4d", "gatotkaca", "sweetbonanza", "starlightprincess", "wildbandito", "situs", "bandar")
        ):
            return True
    return False


class UrlscanAPIError(RuntimeError):
    """Structured error raised when urlscan.io rejects or throttles a search request."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retry_after_seconds = retry_after_seconds


def mask_urlscan_key(raw: str) -> str:
    """Return masked urlscan API key safe for UI/notifications, never raw secrets."""
    clean = (raw or "").strip()
    if not clean:
        return "tanpa API key"
    if len(clean) <= 4:
        return "****"
    return f"****{clean[-4:]}"


@dataclass(slots=True)
class UrlscanKeyState:
    """Mutable health & failover tracking for a single urlscan.io API key."""

    slot: int
    api_key: str
    masked_key: str
    cooldown_until: float = 0.0
    disabled: bool = False
    success_count: int = 0
    failover_count: int = 0
    last_error: str = ""
    last_error_code: str = ""
    last_http_status: int = 0

    @property
    def is_ready(self) -> bool:
        return not self.disabled and self.cooldown_until <= time.time()


class UrlscanKeyPool:
    """Ordered failover pool of urlscan.io API keys with per-key cooldown tracking."""

    DEFAULT_COOLDOWN_SECONDS = 900.0

    def __init__(self, api_keys: tuple[str, ...] | list[str] | str = ()) -> None:
        if isinstance(api_keys, str):
            raw_list = [part.strip() for part in api_keys.replace("\n", ",").split(",") if part.strip()]
        else:
            raw_list = [str(k).strip() for k in api_keys if str(k).strip()]
        unique_keys = list(dict.fromkeys(raw_list))
        if not unique_keys:
            self._states = [UrlscanKeyState(slot=1, api_key="", masked_key="tanpa API key")]
        else:
            self._states = [
                UrlscanKeyState(slot=idx, api_key=key, masked_key=mask_urlscan_key(key))
                for idx, key in enumerate(unique_keys, start=1)
            ]

    def acquire_key(self) -> UrlscanKeyState | None:
        now = time.time()
        for state in self._states:
            if state.disabled:
                continue
            if state.cooldown_until > 0.0 and state.cooldown_until <= now:
                state.cooldown_until = 0.0
            if state.cooldown_until == 0.0:
                return state
        return None

    def has_available_key(self) -> bool:
        return self.acquire_key() is not None

    def mark_success(self, state: UrlscanKeyState) -> None:
        state.success_count += 1
        state.last_error = ""
        state.last_error_code = ""
        state.last_http_status = 200

    def mark_failure(self, state: UrlscanKeyState, exc: UrlscanAPIError) -> UrlscanKeyState | None:
        state.last_error = exc.message
        state.last_error_code = exc.code
        state.last_http_status = exc.status_code
        if exc.code == "URLSCAN_RATE_LIMIT":
            wait_s = (
                float(exc.retry_after_seconds)
                if exc.retry_after_seconds and exc.retry_after_seconds > 0
                else self.DEFAULT_COOLDOWN_SECONDS
            )
            state.cooldown_until = time.time() + wait_s
        elif exc.code == "URLSCAN_AUTH_ERROR":
            state.disabled = True
        next_key = self.acquire_key()
        if next_key is not None and next_key is not state:
            next_key.failover_count += 1
            return next_key
        return None

    def exhausted_summary(self) -> tuple[str, str, int, str, float | None]:
        now = time.time()
        cooling = [s for s in self._states if not s.disabled and s.cooldown_until > now]
        if cooling:
            soonest = min(cooling, key=lambda s: s.cooldown_until)
            rem = max(1.0, round(soonest.cooldown_until - now, 1))
            return (
                "rate_limited",
                "URLSCAN_RATE_LIMIT",
                soonest.last_http_status or 429,
                soonest.last_error or "Semua API key URLScan sedang limit",
                rem,
            )
        last = self._states[-1]
        return (
            "auth_error",
            "URLSCAN_AUTH_ERROR",
            last.last_http_status or 401,
            last.last_error or "Semua API key URLScan ditolak",
            None,
        )

    def snapshot(self) -> dict[str, Any]:
        now = time.time()
        ready = sum(1 for s in self._states if not s.disabled and s.cooldown_until <= now)
        return {
            "ready_keys": ready,
            "total_keys": len(self._states),
            "keys": [
                {
                    "slot": s.slot,
                    "api_key_masked": s.masked_key,
                    "disabled": s.disabled,
                    "cooling_down": s.cooldown_until > now,
                    "cooldown_remaining_s": max(0, int(s.cooldown_until - now)) if s.cooldown_until > now else 0,
                    "success_count": s.success_count,
                    "failover_count": s.failover_count,
                    "last_error": s.last_error_code,
                    "last_http_status": s.last_http_status,
                }
                for s in self._states
            ],
        }


def _parse_retry_after(headers: Any) -> float | None:
    if headers is None:
        return None
    for header_name in ("retry-after", "x-rate-limit-reset-after"):
        raw = str(headers.get(header_name, "") or "").strip()
        if not raw:
            continue
        try:
            val = float(raw)
        except ValueError:
            continue
        if val >= 0:
            return val
    return None


def _extract_urlscan_error_message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ("message", "description", "error"):
                val = str(data.get(key) or "").strip()
                if val:
                    return val[:180]
    except Exception:
        pass
    text = " ".join((getattr(resp, "text", "") or "").split())
    if text:
        return text[:180]
    return f"HTTP {resp.status_code}"


def _raise_if_urlscan_error(resp: httpx.Response) -> None:
    code_num = int(resp.status_code)
    if code_num == 200 or code_num == 400:
        return
    retry_after = _parse_retry_after(getattr(resp, "headers", None))
    detail = _extract_urlscan_error_message(resp)
    if code_num in (429, 402):
        raise UrlscanAPIError(code_num, "URLSCAN_RATE_LIMIT", detail, retry_after_seconds=retry_after)
    if code_num in (401, 403):
        raise UrlscanAPIError(code_num, "URLSCAN_AUTH_ERROR", detail)
    if code_num >= 500:
        raise UrlscanAPIError(code_num, "URLSCAN_UNAVAILABLE", detail, retry_after_seconds=retry_after)
    raise UrlscanAPIError(code_num, "URLSCAN_UNAVAILABLE", detail)


async def _query_urlscan_single(client: httpx.AsyncClient, query: str, headers: dict[str, str]) -> list[str]:
    resp = await client.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": query, "size": 100},
        headers=headers,
    )
    if resp.status_code == 400:
        logger.warning("urlscan bad query (%s): %s", query[:60], _extract_urlscan_error_message(resp))
        return []
    _raise_if_urlscan_error(resp)
    data = resp.json()
    urls: list[str] = []
    for item in data.get("results", []):
        page = item.get("page") or {}
        task = item.get("task") or {}
        candidate_url = page.get("url") or task.get("url") or page.get("domain")
        if candidate_url:
            urls.append(str(candidate_url))
    return urls


def _build_key_limit_event(
    state: UrlscanKeyState,
    exc: UrlscanAPIError,
    next_key: UrlscanKeyState | None,
) -> dict[str, Any]:
    if exc.code == "URLSCAN_RATE_LIMIT":
        title = "URLScan limit (pindah key)" if next_key else "URLScan limit"
        retry_note = f" Cooldown ~{int(exc.retry_after_seconds)} detik." if exc.retry_after_seconds else ""
        switch_note = (
            f" Beralih ke key #{next_key.slot} ({next_key.masked_key})."
            if next_key
            else " Semua API key URLScan habis/limit."
        )
        message = (
            f"URLScan #{state.slot} ({state.masked_key}) terkena limit (HTTP {exc.status_code})."
            f"{retry_note}{switch_note}"
        )
        level = "warning"
    else:
        title = "API key URLScan ditolak (pindah key)" if next_key else "API key URLScan ditolak"
        switch_note = (
            f" Beralih ke key #{next_key.slot} ({next_key.masked_key})."
            if next_key
            else " Semua API key URLScan ditolak/mati."
        )
        message = (
            f"URLScan #{state.slot} ({state.masked_key}) ditolak (HTTP {exc.status_code}).{switch_note}"
        )
        level = "warning" if next_key else "error"
    return {
        "level": level,
        "code": exc.code,
        "title": title,
        "message": message,
        "timestamp": time.time(),
        "source": "urlscan",
        "api_key_masked": state.masked_key,
        "slot": state.slot,
        "failover_to_slot": next_key.slot if next_key else None,
    }


async def _run_urlscan_batch(
    repo: Repository,
    items: list[tuple[str, str]],
    *,
    source: str,
    priority_boost: float,
    api_key: str,
    proxy_url: str,
    key_pool: UrlscanKeyPool | None = None,
) -> dict[str, Any]:
    pool = key_pool or UrlscanKeyPool((api_key,) if api_key.strip() else ())
    total_inserted = 0
    total_dup = 0
    succeeded = 0
    failed = 0
    aborted_exc: UrlscanAPIError | None = None
    last_error_msg = ""
    last_http_status = 0
    events: list[dict[str, Any]] = []

    kwargs: dict[str, Any] = {"timeout": 15.0}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    base_headers = {"User-Agent": "judol-hunter-osint/0.2"}

    if not pool.has_available_key():
        ex_status, ex_code, ex_http, ex_msg, ex_retry = pool.exhausted_summary()
        return {
            "inserted": 0,
            "duplicates": 0,
            "status": ex_status,
            "error_code": ex_code,
            "http_status": ex_http,
            "error_message": ex_msg,
            "retry_after_seconds": ex_retry,
            "events": [],
        }

    async with httpx.AsyncClient(**kwargs) as client:
        for idx, (query, detail) in enumerate(items):
            while True:
                key_state = pool.acquire_key()
                if key_state is None:
                    ex_status, ex_code, ex_http, ex_msg, ex_retry = pool.exhausted_summary()
                    aborted_exc = UrlscanAPIError(ex_http, ex_code, ex_msg, retry_after_seconds=ex_retry)
                    break

                headers = dict(base_headers)
                if key_state.api_key:
                    headers["API-Key"] = key_state.api_key

                try:
                    urls = await _query_urlscan_single(client, query, headers)
                    pool.mark_success(key_state)
                    succeeded += 1
                    res = ingest_raw_urls(
                        repo,
                        urls,
                        source=source,
                        source_detail=detail,
                        priority_boost=priority_boost,
                    )
                    total_inserted += res["inserted"]
                    total_dup += res["duplicates"]
                    break
                except UrlscanAPIError as exc:
                    failed += 1
                    last_error_msg = exc.message
                    last_http_status = exc.status_code
                    if exc.code in ("URLSCAN_RATE_LIMIT", "URLSCAN_AUTH_ERROR"):
                        next_key = pool.mark_failure(key_state, exc)
                        events.append(_build_key_limit_event(key_state, exc, next_key))
                        if next_key is not None:
                            logger.warning(
                                "urlscan key #%d (%s) %s; beralih ke #%d (%s)",
                                key_state.slot,
                                key_state.masked_key,
                                exc.code,
                                next_key.slot,
                                next_key.masked_key,
                            )
                            continue
                        aborted_exc = exc
                        logger.warning("urlscan %s (%s): semua API key habis/ditolak", exc.code, exc.message)
                        break
                    logger.warning("urlscan query failed (%s): %s", exc.code, exc.message)
                    break
                except Exception as exc:
                    failed += 1
                    last_error_msg = f"{type(exc).__name__}: {str(exc)[:140]}"
                    logger.warning("urlscan query failed: %s", exc)
                    break

            if aborted_exc is not None:
                break
            if idx + 1 < len(items):
                await asyncio.sleep(1.2)

    if aborted_exc is not None:
        return {
            "inserted": total_inserted,
            "duplicates": total_dup,
            "status": "rate_limited" if aborted_exc.code == "URLSCAN_RATE_LIMIT" else "auth_error",
            "error_code": aborted_exc.code,
            "http_status": aborted_exc.status_code,
            "error_message": aborted_exc.message,
            "retry_after_seconds": aborted_exc.retry_after_seconds,
            "events": events,
        }
    if succeeded == 0 and failed > 0:
        return {
            "inserted": total_inserted,
            "duplicates": total_dup,
            "status": "unavailable",
            "error_code": "URLSCAN_UNAVAILABLE",
            "http_status": last_http_status,
            "error_message": last_error_msg or "Seluruh query urlscan.io gagal",
            "retry_after_seconds": None,
            "events": events,
        }
    return {
        "inserted": total_inserted,
        "duplicates": total_dup,
        "status": "ok",
        "error_code": "",
        "http_status": 200 if succeeded > 0 else 0,
        "error_message": "",
        "retry_after_seconds": None,
        "events": events,
    }


async def collect_urlscan(
    repo: Repository,
    api_key: str = "",
    queries: tuple[str, ...] = URLSCAN_QUERIES,
    proxy_url: str = "",
    key_pool: UrlscanKeyPool | None = None,
) -> dict[str, Any]:
    """Query urlscan.io passive search API for fresh Indonesian illegal websites."""
    items = [(q, q[:80]) for q in queries]
    return await _run_urlscan_batch(
        repo,
        items,
        source="urlscan",
        priority_boost=12.0,
        api_key=api_key,
        proxy_url=proxy_url,
        key_pool=key_pool,
    )


async def collect_urlscan_ip_pivots(
    repo: Repository,
    api_key: str = "",
    proxy_url: str = "",
    max_ips: int = 15,
    extra_ips: list[str] | None = None,
    key_pool: UrlscanKeyPool | None = None,
) -> dict[str, Any]:
    """Pivot passively on non-CDN origin IPs from verified findings to uncover co-hosted mirrors."""
    raw_ips = list(extra_ips or []) + repo.get_candidate_ips_for_pivot(limit=50)
    seen_ips: set[str] = set()
    candidate_ips: list[str] = []
    for ip in raw_ips:
        if ip not in seen_ips and is_non_cdn_ip(ip):
            seen_ips.add(ip)
            candidate_ips.append(ip)
            if len(candidate_ips) >= max_ips:
                break
    if not candidate_ips:
        return {
            "inserted": 0,
            "duplicates": 0,
            "pivoted_ips": 0,
            "status": "ok",
            "error_code": "",
            "http_status": 0,
            "error_message": "",
            "retry_after_seconds": None,
            "events": [],
        }

    items = [(f"page.ip:{ip}", ip) for ip in candidate_ips]
    summary = await _run_urlscan_batch(
        repo,
        items,
        source="ip_pivot",
        priority_boost=15.0,
        api_key=api_key,
        proxy_url=proxy_url,
        key_pool=key_pool,
    )
    summary["pivoted_ips"] = len(candidate_ips)
    return summary


async def run_certstream_listener(repo: Repository, stop_event: asyncio.Event) -> None:
    """Continuously listen to CertStream CT updates until stop_event is set."""
    backoff = 2.0
    while not stop_event.is_set():
        try:
            async with websockets.connect(
                "wss://certstream.calidog.io/",
                ping_interval=20,
                ping_timeout=20,
                close_timeout=5,
            ) as ws:
                backoff = 2.0
                logger.info("CertStream WebSocket connected")
                buffer: list[str] = []
                while not stop_event.is_set():
                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                    except asyncio.TimeoutError:
                        if buffer:
                            ingest_raw_urls(repo, buffer, source="certstream_live", priority_boost=20.0)
                            buffer.clear()
                        continue
                    msg = json.loads(raw_msg)
                    if msg.get("message_type") != "certificate_update":
                        continue
                    domains = msg.get("data", {}).get("leaf_cert", {}).get("all_domains", [])
                    for dom in domains:
                        clean = str(dom).strip().lstrip("*.")
                        if is_interesting_ct_domain(clean):
                            buffer.append(clean)
                    if len(buffer) >= 10:
                        ingest_raw_urls(repo, buffer, source="certstream_live", priority_boost=20.0)
                        buffer.clear()
                if buffer:
                    ingest_raw_urls(repo, buffer, source="certstream_live", priority_boost=20.0)
        except Exception as exc:
            logger.warning("CertStream disconnected (%s); retrying in %.0fs", exc, backoff)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=backoff)
            except asyncio.TimeoutError:
                pass
            backoff = min(60.0, backoff * 2)

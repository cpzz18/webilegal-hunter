"""High-yield passive OSINT collectors: urlscan.io (search + IP pivot) and live CertStream CT logs."""

from __future__ import annotations

import asyncio
import json
import logging
import re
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


async def _query_urlscan_single(client: httpx.AsyncClient, query: str, headers: dict[str, str]) -> list[str]:
    resp = await client.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": query, "size": 100},
        headers=headers,
    )
    if resp.status_code != 200:
        return []
    data = resp.json()
    urls: list[str] = []
    for item in data.get("results", []):
        page = item.get("page") or {}
        task = item.get("task") or {}
        candidate_url = page.get("url") or task.get("url") or page.get("domain")
        if candidate_url:
            urls.append(str(candidate_url))
    return urls


async def collect_urlscan(
    repo: Repository,
    api_key: str = "",
    queries: tuple[str, ...] = URLSCAN_QUERIES,
    proxy_url: str = "",
) -> dict[str, int]:
    """Query urlscan.io passive search API for fresh Indonesian illegal websites."""
    total_inserted = 0
    total_dup = 0
    kwargs: dict[str, Any] = {"timeout": 15.0}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    headers = {"User-Agent": "judol-hunter-osint/0.2"}
    if api_key.strip():
        headers["API-Key"] = api_key.strip()

    async with httpx.AsyncClient(**kwargs) as client:
        for q in queries:
            try:
                urls = await _query_urlscan_single(client, q, headers)
                res = ingest_raw_urls(repo, urls, source="urlscan", source_detail=q[:80], priority_boost=12.0)
                total_inserted += res["inserted"]
                total_dup += res["duplicates"]
            except Exception as exc:
                logger.warning("urlscan query failed: %s", exc)
            await asyncio.sleep(1.2)
    return {"inserted": total_inserted, "duplicates": total_dup}


async def collect_urlscan_ip_pivots(
    repo: Repository,
    api_key: str = "",
    proxy_url: str = "",
    max_ips: int = 15,
    extra_ips: list[str] | None = None,
) -> dict[str, int]:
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
        return {"inserted": 0, "duplicates": 0, "pivoted_ips": 0}

    total_inserted = 0
    total_dup = 0
    kwargs: dict[str, Any] = {"timeout": 15.0}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    headers = {"User-Agent": "judol-hunter-osint/0.2"}
    if api_key.strip():
        headers["API-Key"] = api_key.strip()

    async with httpx.AsyncClient(**kwargs) as client:
        for ip in candidate_ips:
            try:
                urls = await _query_urlscan_single(client, f"page.ip:{ip}", headers)
                res = ingest_raw_urls(repo, urls, source="ip_pivot", source_detail=ip, priority_boost=15.0)
                total_inserted += res["inserted"]
                total_dup += res["duplicates"]
            except Exception as exc:
                logger.warning("urlscan IP pivot %s failed: %s", ip, exc)
            await asyncio.sleep(1.2)
    return {"inserted": total_inserted, "duplicates": total_dup, "pivoted_ips": len(candidate_ips)}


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

"""Backward-compatible re-export for passive OSINT collectors."""

from judol_hunter.domain.whitelist import is_non_cdn_ip, is_protected_official
from judol_hunter.services.collectors import (
    URLSCAN_QUERIES,
    UrlscanAPIError,
    UrlscanKeyPool,
    collect_urlscan,
    collect_urlscan_ip_pivots,
    ingest_raw_urls,
    ingest_text_blob,
    is_interesting_ct_domain,
    run_certstream_listener,
)

__all__ = [
    "URLSCAN_QUERIES",
    "UrlscanAPIError",
    "UrlscanKeyPool",
    "collect_urlscan",
    "collect_urlscan_ip_pivots",
    "ingest_raw_urls",
    "ingest_text_blob",
    "is_interesting_ct_domain",
    "is_non_cdn_ip",
    "is_protected_official",
    "run_certstream_listener",
]

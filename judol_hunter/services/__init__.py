"""Service layer: passive OSINT collectors, HTTP verifier, AI failover judge, and worker coordinator."""

from judol_hunter.services.ai_judge import (
    SYSTEM_PROMPT,
    MultiProviderAIJudge,
    ProviderState,
    parse_ai_batch_response,
)
from judol_hunter.services.collectors import (
    URLSCAN_QUERIES,
    UrlscanKeyPool,
    collect_urlscan,
    collect_urlscan_ip_pivots,
    ingest_raw_urls,
    ingest_text_blob,
    is_interesting_ct_domain,
    run_certstream_listener,
)
from judol_hunter.services.coordinator import WorkerCoordinator
from judol_hunter.services.dossier_builder import DossierBuilder
from judol_hunter.services.investigator import DomainInvestigator
from judol_hunter.services.verifier import WebVerifier, resolve_doh_ips

__all__ = [
    "DomainInvestigator",
    "DossierBuilder",
    "MultiProviderAIJudge",
    "ProviderState",
    "SYSTEM_PROMPT",
    "URLSCAN_QUERIES",
    "UrlscanKeyPool",
    "WebVerifier",
    "WorkerCoordinator",
    "collect_urlscan",
    "collect_urlscan_ip_pivots",
    "ingest_raw_urls",
    "ingest_text_blob",
    "is_interesting_ct_domain",
    "parse_ai_batch_response",
    "resolve_doh_ips",
    "run_certstream_listener",
]

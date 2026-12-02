"""Pure domain rules: canonicalization, whitelists, negative guards, and deterministic page scoring."""

from judol_hunter.domain.canonical import ERROR_MESSAGES, CanonicalResult, extract_urls_from_text, normalize_url
from judol_hunter.domain.scoring import (
    ScoreAnalysis,
    detect_non_indonesia_stored_row,
    extract_client_redirect,
    extract_page_content,
    is_misclassified_judol_as_phishing,
    normalize_obfuscated_text,
    score_page,
)
from judol_hunter.domain.whitelist import (
    BIOLINK_AGGREGATOR_ROOTS,
    INSTITUTIONAL_SUFFIXES,
    SAFE_OFFICIAL_ROOTS,
    count_news_signals,
    first_non_cdn_ip,
    is_biolink_aggregator,
    is_dead_or_cf_blocked,
    is_isp_blockpage,
    is_non_cdn_ip,
    is_parked_page,
    is_protected_official,
)

__all__ = [
    "BIOLINK_AGGREGATOR_ROOTS",
    "CanonicalResult",
    "ERROR_MESSAGES",
    "INSTITUTIONAL_SUFFIXES",
    "SAFE_OFFICIAL_ROOTS",
    "ScoreAnalysis",
    "count_news_signals",
    "detect_non_indonesia_stored_row",
    "extract_client_redirect",
    "extract_page_content",
    "extract_urls_from_text",
    "first_non_cdn_ip",
    "is_biolink_aggregator",
    "is_dead_or_cf_blocked",
    "is_isp_blockpage",
    "is_misclassified_judol_as_phishing",
    "is_non_cdn_ip",
    "is_parked_page",
    "is_protected_official",
    "normalize_obfuscated_text",
    "normalize_url",
    "score_page",
]

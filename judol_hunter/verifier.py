"""Backward-compatible re-export combining domain scoring and HTTP verifier service."""

from judol_hunter.domain.scoring import (
    ScoreAnalysis,
    detect_non_indonesia_stored_row,
    extract_client_redirect,
    extract_page_content,
    is_misclassified_judol_as_phishing,
    normalize_obfuscated_text,
    score_page,
)
from judol_hunter.services.verifier import WebVerifier, resolve_doh_ips, resolve_doh_with_endpoint

__all__ = [
    "ScoreAnalysis",
    "WebVerifier",
    "detect_non_indonesia_stored_row",
    "extract_client_redirect",
    "extract_page_content",
    "is_misclassified_judol_as_phishing",
    "normalize_obfuscated_text",
    "resolve_doh_ips",
    "resolve_doh_with_endpoint",
    "score_page",
]

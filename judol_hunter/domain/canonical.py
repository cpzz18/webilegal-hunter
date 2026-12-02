"""Exact URL validation and canonicalization for candidate deduplication."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

_FORBIDDEN_INLINE_SCHEME_RE = re.compile(
    r"^(javascript|mailto|data|tel|sms|vbscript|blob|about|file|geo|urn):",
    re.IGNORECASE,
)
_SCHEME_AUTH_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/?#]*)", re.IGNORECASE)
_HTTP_PREFIX_RE = re.compile(r"^https?://", re.IGNORECASE)
_IPV4_SIMPLE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_VALID_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$")
_EXPLICIT_PORT_RE = re.compile(r":\d+$")
_TEXT_URL_RE = re.compile(
    r"(?:https?://)?(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]+)(?:/[^\s<>\"'`\)\]]*)?"
)

# Use bundled Public Suffix List snapshot so canonicalization never performs network calls.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

ERROR_MESSAGES = {
    "kosong": "Isi link dulu.",
    "format": "Ini belum berbentuk domain atau link.",
    "terlarang": "Link ini tidak boleh dipakai (alamat internal, IP, port, atau memuat kata sandi).",
    "kepanjangan": "Linknya terlalu panjang (maksimal 300 karakter).",
}


@dataclass(frozen=True, slots=True)
class CanonicalResult:
    """Normalized URL representation used for candidate deduplication."""

    ok: bool
    canonical_key: str = ""
    submit_url: str = ""
    root_domain: str = ""
    subdomain: str = ""
    path: str = ""
    error_code: str = ""
    error_message: str = ""


def _fail(code: str) -> CanonicalResult:
    return CanonicalResult(
        ok=False,
        error_code=code,
        error_message=ERROR_MESSAGES.get(code, code),
    )


def _is_ip_literal(host: str) -> bool:
    if _IPV4_SIMPLE_RE.match(host):
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _extract_domain_parts(host: str) -> tuple[str, str]:
    extracted = _TLD_EXTRACTOR(host)
    if extracted.domain and extracted.suffix:
        root_domain = f"{extracted.domain}.{extracted.suffix}"
        return root_domain, extracted.subdomain
    return host, ""


def normalize_url(raw: str) -> CanonicalResult:
    """Validate and normalize a URL/domain using the project's input rules."""
    trimmed = raw.strip()
    if not trimmed:
        return _fail("kosong")
    if len(trimmed) > 300:
        return _fail("kepanjangan")

    scheme_match = _SCHEME_AUTH_RE.match(trimmed)
    has_scheme = bool(scheme_match or _FORBIDDEN_INLINE_SCHEME_RE.match(trimmed))
    candidate = trimmed if has_scheme else f"https://{trimmed}"

    if has_scheme and not _HTTP_PREFIX_RE.match(candidate):
        return _fail("format")

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return _fail("format")

    if parsed.scheme.lower() not in ("http", "https"):
        return _fail("format")

    authority = (_SCHEME_AUTH_RE.match(candidate).group(1) if _SCHEME_AUTH_RE.match(candidate) else parsed.netloc)
    if parsed.username is not None or parsed.password is not None or "@" in authority:
        return _fail("terlarang")

    if not parsed.hostname:
        return _fail("format")

    if "[" in authority or "]" in authority or _is_ip_literal(parsed.hostname):
        return _fail("terlarang")

    # Reject explicit ports to guarantee acceptance (e.g., :8080, :8443).
    host_part_in_auth = authority.rsplit(":", 1)
    if _EXPLICIT_PORT_RE.search(authority) and len(host_part_in_auth) == 2:
        try:
            parsed.port
        except ValueError:
            return _fail("format")
        return _fail("terlarang")

    raw_host = parsed.hostname.strip(".")
    if raw_host.lower() == "localhost" or raw_host.lower().endswith(".localhost"):
        return _fail("terlarang")

    try:
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return _fail("format")

    if ascii_host.startswith("www."):
        ascii_host = ascii_host[4:]

    if not _VALID_HOST_RE.match(ascii_host):
        return _fail("format")

    clean_path = (parsed.path or "/").rstrip("/")
    canonical_key = f"{ascii_host}{clean_path}"
    if len(canonical_key) > 300:
        return _fail("kepanjangan")

    root_domain, subdomain = _extract_domain_parts(ascii_host)
    return CanonicalResult(
        ok=True,
        canonical_key=canonical_key,
        submit_url=f"https://{canonical_key}",
        root_domain=root_domain,
        subdomain=subdomain,
        path=clean_path,
    )


def extract_urls_from_text(text: str) -> list[str]:
    """Extract raw URL/domain tokens from pasted chat logs, notes, CSV, or newline lists."""
    seen: set[str] = set()
    items: list[str] = []
    for match in _TEXT_URL_RE.finditer(text):
        token = match.group(0).rstrip(".,;:!?)")
        if token and token not in seen:
            seen.add(token)
            items.append(token)
    return items

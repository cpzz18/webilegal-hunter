"""LLM classification contracts, JSON parsing, HTTP error classification, and /models helpers."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

import httpx

from judol_hunter.config import AIProviderConfig

_REFUSAL_RE = re.compile(
    r"(cannot assist|can't assist|unable to help|against my safety|sorry, i can't|tidak dapat membantu|melanggar kebijakan)",
    re.I,
)
_THINK_BLOCK_RE = re.compile(r"<think>[\s\S]*?</think>", re.I)
_JSON_ARRAY_RE = re.compile(r"\[[\s\S]*\]")
_MODEL_REPLACEMENT_RE = re.compile(r"use\s+models/([a-zA-Z0-9._-]+)", re.I)
_NON_CHAT_MODEL_RE = re.compile(
    r"(embed|tts|whisper|audio|image|imagen|veo|lyria|guard|orpheus|computer-use|robotics|transcribe|live\b|preview-\d|nano-banana|genie|aqa|learnlm)",
    re.I,
)
_DEPRECATED_MODEL_RE = re.compile(r"^gemini-2\.5-", re.I)
_TRANSIENT_HTTP_CODES = frozenset({502, 503, 504})
_ALLOWED_VERDICTS = frozenset({"ILLEGAL", "BENIGN", "NEWS_OR_EDU", "PARKED_OR_DEAD", "UNCERTAIN"})
_ALLOWED_CATEGORIES = frozenset({"judol", "phishing", "pinjol", "compromised", "none"})

SYSTEM_PROMPT = """You are a defensive cybersecurity threat intelligence classifier assisting an official Indonesian anti-illegal-website reporting competition.
Your job is strictly passive classification of website text summaries so verified illegal sites targeting Indonesia can be reported through legal channels.

For each candidate item in the JSON array, decide:
1. verdict: "ILLEGAL" | "BENIGN" | "NEWS_OR_EDU" | "PARKED_OR_DEAD" | "UNCERTAIN"
2. category: "judol" | "phishing" | "pinjol" | "compromised" | "none"
3. targets_indonesia: boolean (true if written in Indonesian, uses IDR/Rp, local banks BCA/BRI/BNI/Mandiri/DANA/OVO/GoPay/QRIS, Indonesian institutions/campuses, or targets Indonesian users)
4. confidence: float 0.0 to 1.0
5. reason: concise 1-sentence reason in Indonesian

Rules:
- News articles, police press releases, or educational blogs discussing gambling MUST be marked "NEWS_OR_EDU", NEVER "ILLEGAL".
- Parked domains, coming-soon pages, or empty errors MUST be "PARKED_OR_DEAD".
- Compromised .ac.id/.go.id/.sch.id/.id sites injected with slot/gambling text on a path MUST be "ILLEGAL" with category "compromised".
- Foreign-targeted gambling/casino sites (Turkey, Vietnam, Thailand, Hong Kong/China, Malaysia MYR/RM, Philippines PHP/GCash, India INR, Brazil BRL, Argentina/Spain, UK/US USD/GBP/EUR) MUST have "targets_indonesia": false even if they mention Pragmatic Play, Sweet Bonanza, Mahjong Ways, or RTP.
- Reply ONLY with a valid JSON array matching [{"id": <int>, "verdict": ..., "category": ..., "targets_indonesia": ..., "confidence": ..., "reason": ...}]. No markdown prose."""


class _SafetyBlockError(ValueError):
    """Raised when provider content moderation blocks a response."""


@dataclass(slots=True)
class ProviderState:
    """Tracks cooldown, permanent disablement, and health hints for one model endpoint."""

    config: AIProviderConfig
    cooldown_until: float = 0.0
    disabled: bool = False
    consecutive_429: int = 0
    consecutive_safety: int = 0
    was_failing: bool = False
    last_error: str = ""
    hint: str = ""
    failed_since: float | None = None
    success_count: int = 0
    failover_count: int = 0


def _strip_model_prefix(model_id: str) -> str:
    return model_id.removeprefix("models/").strip()


def _extract_error_detail(resp: httpx.Response) -> str:
    """Extract a clean single-line error message from dict or list JSON payloads (e.g. Gemini)."""
    try:
        payload = resp.json()
        if isinstance(payload, list) and payload:
            payload = payload[0]
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict):
                msg = str(err.get("message") or err.get("status") or "")
                if msg:
                    return " ".join(msg.split())[:300]
            if err:
                return " ".join(str(err).split())[:300]
    except Exception:
        pass
    return " ".join((resp.text or "").split())[:300]


def _model_replacement_hint(detail: str, base_hint: str) -> str:
    match = _MODEL_REPLACEMENT_RE.search(detail)
    if match:
        return f"{base_hint} (saran provider: {match.group(1)})"
    return base_hint


def _classify_http_error(exc: httpx.HTTPStatusError, st: ProviderState) -> tuple[str, str, bool, float]:
    """Return (err_code, hint_id, disable_permanently, base_cooldown_s)."""
    code = exc.response.status_code
    detail = _extract_error_detail(exc.response)
    low = detail.lower()

    if code in (401, 403):
        return (
            f"HTTP {code}",
            "API key salah, ditolak, atau kedaluwarsa — periksa file .env",
            True,
            0.0,
        )

    if code == 400:
        if any(tok in low for tok in ("api key not valid", "api_key_invalid", "invalid api key")):
            return (
                "HTTP 400 invalid_key",
                "API key tidak valid (Gemini mengembalikan 400) — periksa GEMINI_API_KEY di .env",
                True,
                0.0,
            )
        if any(tok in low for tok in ("location is not supported", "user location", "region not supported", "country")):
            return (
                "HTTP 400 geo_blocked",
                "Lokasi IP/proxy diblokir provider — ganti proxy/WARP atau matikan HUNTER_PROXY_URL",
                True,
                0.0,
            )
        if any(tok in low for tok in ("model", "not found", "unsupported")):
            return (
                "HTTP 400 model_invalid",
                _model_replacement_hint(detail, "Nama model tidak valid atau tidak didukung — ganti daftar di *_MODEL"),
                True,
                0.0,
            )
        return (
            f"HTTP 400: {detail[:90]}",
            "Request ditolak provider (400) — periksa konfigurasi base_url/model",
            False,
            120.0,
        )

    if code == 404:
        return (
            "HTTP 404 model_not_found",
            _model_replacement_hint(detail, "Nama model salah atau sudah deprecated — ganti daftar di *_MODEL"),
            True,
            0.0,
        )

    if code == 429:
        st.consecutive_429 += 1
        retry_after = 0.0
        raw_ra = str(exc.response.headers.get("retry-after", "") or "").strip()
        if raw_ra:
            try:
                retry_after = max(1.0, float(raw_ra))
            except ValueError:
                retry_after = 0.0
        is_netra = st.config.provider_group == "netra" or "netra.sh" in st.config.base_url.lower()
        if is_netra:
            wait_s = retry_after or min(60.0, 15.0 * st.consecutive_429)
            return (
                "HTTP 429 rate_limit",
                f"Batas 30 RPM Netra tercapai, jeda {int(wait_s)}s lalu coba lagi",
                False,
                wait_s,
            )
        if st.consecutive_429 >= 3:
            return (
                "HTTP 429 quota_exhausted",
                "Kena limit 429 berturut-turut (kemungkinan kuota harian habis), jeda ~15 menit",
                False,
                900.0,
            )
        return (
            "HTTP 429 rate_limit",
            "Kena limit/kuota sementara, otomatis pindah ke model berikutnya",
            False,
            retry_after or 60.0,
        )

    if code in _TRANSIENT_HTTP_CODES or code >= 500:
        return (
            f"HTTP {code}",
            "Server provider sedang gangguan sementara",
            False,
            30.0,
        )

    return (
        f"HTTP {code}",
        f"Provider membalas HTTP {code}: {detail[:80]}",
        False,
        60.0,
    )


def _is_limit_error(err_code: str, hint: str = "") -> bool:
    """Return True when a provider error is caused by rate limits or exhausted quota."""
    low = f"{err_code} {hint}".lower()
    return "429" in low or "rate_limit" in low or "quota" in low or "kena limit" in low


def parse_ai_batch_response(raw_text: str) -> list[dict[str, Any]]:
    """Parse JSON array returned by an LLM, stripping <think> blocks and markdown fences."""
    cleaned = _THINK_BLOCK_RE.sub("", raw_text).strip()
    if _REFUSAL_RE.search(cleaned) and "[" not in cleaned:
        raise _SafetyBlockError("safety_refusal")

    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        match = _JSON_ARRAY_RE.search(cleaned)
        if not match:
            raise ValueError("invalid_json")
        parsed = json.loads(match.group(0))

    if isinstance(parsed, dict) and isinstance(parsed.get("items"), list):
        parsed = parsed["items"]
    if not isinstance(parsed, list):
        raise ValueError("expected_json_array")
    if not parsed or not all(isinstance(item, dict) for item in parsed):
        raise ValueError("invalid_items")
    return parsed


def _validate_ai_response(
    items: list[dict[str, Any]],
    expected_ids: set[int],
) -> dict[int, dict[str, Any]]:
    """Validate and normalize model output against the classifier contract and expected IDs."""
    validated: dict[int, dict[str, Any]] = {}
    required_fields = {
        "id",
        "verdict",
        "category",
        "targets_indonesia",
        "confidence",
        "reason",
    }

    for item in items:
        if not required_fields.issubset(item):
            raise ValueError("missing_required_fields")

        raw_id = item["id"]
        if isinstance(raw_id, bool):
            raise ValueError("invalid_id")
        if isinstance(raw_id, str) and raw_id.strip().isdigit():
            candidate_id = int(raw_id.strip())
        elif isinstance(raw_id, int):
            candidate_id = raw_id
        else:
            raise ValueError("invalid_id")

        raw_verdict = item["verdict"]
        if not isinstance(raw_verdict, str):
            raise ValueError("invalid_verdict")
        verdict = raw_verdict.strip().upper()
        if verdict not in _ALLOWED_VERDICTS:
            raise ValueError("invalid_verdict")

        raw_category = item["category"]
        if raw_category is None:
            category = "none"
        elif isinstance(raw_category, str):
            category = raw_category.strip().lower()
        else:
            raise ValueError("invalid_category")
        if verdict != "ILLEGAL" and category in ("", "benign", "unknown"):
            category = "none"
        if category not in _ALLOWED_CATEGORIES:
            raise ValueError("invalid_category")

        confidence = item["confidence"]
        if not isinstance(item["targets_indonesia"], bool):
            raise ValueError("invalid_targets_indonesia")
        if (
            not isinstance(confidence, (int, float))
            or isinstance(confidence, bool)
            or not math.isfinite(confidence)
            or not 0.0 <= confidence <= 1.0
        ):
            raise ValueError("invalid_confidence")
        if not isinstance(item["reason"], str) or not item["reason"].strip():
            raise ValueError("invalid_reason")
        if candidate_id not in expected_ids:
            continue
        if candidate_id in validated:
            raise ValueError("duplicate_id")

        normalized = dict(item)
        normalized["id"] = candidate_id
        normalized["verdict"] = verdict
        normalized["category"] = category
        validated[candidate_id] = normalized

    if not validated:
        raise ValueError("candidate_ids_mismatch")
    return validated


def _pick_model_suggestions(available: set[str], target_model: str, group: str) -> list[str]:
    """Filter out TTS/image/guard/deprecated models and return top chat model suggestions."""
    chat_only = [
        m for m in sorted(available)
        if m != target_model and not _NON_CHAT_MODEL_RE.search(m)
    ]
    non_deprecated = [m for m in chat_only if not _DEPRECATED_MODEL_RE.search(m)] or chat_only
    priority_tokens = (
        "3.5-flash-lite",
        "flash-lite-latest",
        "3.1-flash-lite",
        "gpt-oss",
        "qwen",
        "deepseek",
        "grok",
        group.lower(),
        "flash",
        "chat",
        "mini",
    )
    preferred = [m for m in non_deprecated if any(tok in m.lower() for tok in priority_tokens)]
    return (preferred or non_deprecated)[:5]

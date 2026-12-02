"""OpenAI-compatible multi-model AI judge with /models validation, error hints, and safe failover."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import random
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from judol_hunter.config import AIProviderConfig
from judol_hunter.repository import Repository

logger = logging.getLogger("judol_hunter.ai_judge")

_REFUSAL_RE = re.compile(
    r"(cannot assist|can't assist|unable to help|against my safety|sorry, i can't|tidak dapat membantu|melanggar kebijakan)",
    re.I,
)
_JSON_ARRAY_RE = re.compile(r"\[[\s\S]*\]")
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


def _jitter(seconds: float) -> float:
    """Apply +-15% jitter to prevent synchronized cooldown stampedes."""
    return seconds * random.uniform(0.85, 1.15)


def _strip_model_prefix(model_id: str) -> str:
    return model_id.removeprefix("models/").strip()


def _extract_error_detail(resp: httpx.Response) -> str:
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict):
                return str(err.get("message") or err.get("status") or "")
            if err:
                return str(err)
    except Exception:
        pass
    return (resp.text or "")[:300]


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
                "Nama model tidak valid atau tidak didukung — ganti daftar di *_MODEL",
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
            "Nama model salah atau sudah deprecated — ganti daftar di *_MODEL",
            True,
            0.0,
        )

    if code == 429:
        st.consecutive_429 += 1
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
            60.0,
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


def parse_ai_batch_response(raw_text: str) -> list[dict[str, Any]]:
    """Parse JSON array returned by an LLM, tolerating markdown code fences."""
    cleaned = raw_text.strip()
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
    """Validate model output against the classifier contract and requested candidate IDs."""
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

        candidate_id = item["id"]
        if not isinstance(candidate_id, int) or isinstance(candidate_id, bool):
            raise ValueError("invalid_id")
        verdict = item["verdict"]
        category = item["category"]
        confidence = item["confidence"]
        if not isinstance(verdict, str) or verdict not in _ALLOWED_VERDICTS:
            raise ValueError("invalid_verdict")
        if not isinstance(category, str) or category not in _ALLOWED_CATEGORIES:
            raise ValueError("invalid_category")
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
        if candidate_id in validated:
            raise ValueError("duplicate_id")
        validated[candidate_id] = item

    if set(validated) != expected_ids:
        raise ValueError("candidate_ids_mismatch")
    return validated


def _pick_model_suggestions(available: set[str], target_model: str, group: str) -> list[str]:
    ranked = sorted(available)
    hints = [m for m in ranked if any(tok in m.lower() for tok in (group.lower(), "flash", "chat", "grok", "mini"))]
    chosen = hints or ranked
    return [m for m in chosen if m != target_model][:5]


class MultiProviderAIJudge:
    """Routes needs_ai batches across multi-model endpoints with health validation and clear warnings."""

    def __init__(self, providers: tuple[AIProviderConfig, ...]) -> None:
        self._states = [ProviderState(config=p) for p in providers]
        self.all_down_since: float | None = None
        self._all_down_logged = False

    def has_providers(self) -> bool:
        return bool(self._states)

    def _record_failure(
        self,
        st: ProviderState,
        err_code: str,
        hint: str,
        disable: bool,
        base_cooldown_s: float,
    ) -> None:
        st.failover_count += 1
        st.last_error = err_code
        st.hint = hint
        if st.failed_since is None:
            st.failed_since = time.time()
        if disable:
            st.disabled = True
            st.cooldown_until = 0.0
        else:
            st.cooldown_until = time.monotonic() + _jitter(base_cooldown_s)

        if not st.was_failing:
            st.was_failing = True
            status_tag = "DIMATIKAN" if disable else f"COOLDOWN {max(1, int(st.cooldown_until - time.monotonic()))}s"
            logger.warning("AI model %s GAGAL [%s] (%s): %s", st.config.name, status_tag, err_code, hint)

    def _record_success(self, st: ProviderState) -> None:
        was_down = st.was_failing
        st.success_count += 1
        st.consecutive_429 = 0
        st.consecutive_safety = 0
        st.last_error = ""
        st.hint = ""
        st.failed_since = None
        st.cooldown_until = 0.0
        st.was_failing = False
        self.all_down_since = None
        self._all_down_logged = False
        if was_down:
            logger.warning("AI model %s PULIH dan aktif kembali.", st.config.name)

    def status_snapshot(self) -> list[dict[str, Any]]:
        """Return safe UI status per configured model (secrets masked)."""
        now = time.monotonic()
        return [
            {
                "name": st.config.name,
                "provider_group": st.config.provider_group,
                "model": st.config.model,
                "base_url": st.config.base_url,
                "api_key_masked": st.config.masked_key(),
                "disabled": st.disabled,
                "cooling_down": (not st.disabled) and st.cooldown_until > now,
                "cooldown_remaining_s": 0 if st.disabled else max(0, int(st.cooldown_until - now)),
                "last_error": st.last_error,
                "hint": st.hint,
                "failed_since": st.failed_since,
                "consecutive_429": st.consecutive_429,
                "success_count": st.success_count,
                "failover_count": st.failover_count,
            }
            for st in self._states
        ]

    def active_warnings(self) -> list[dict[str, str]]:
        """Return structured active AI warnings for logs and UI banner."""
        if not self._states:
            return []
        now = time.monotonic()
        warnings: list[dict[str, str]] = []
        enabled_states = [s for s in self._states if not s.disabled]

        if not enabled_states:
            warnings.append(
                {
                    "level": "error",
                    "code": "ALL_AI_DISABLED",
                    "message": "SEMUA model AI mati (key/lokasi/nama model salah). Kandidat ditahan di needs_ai; perbaiki .env dan restart.",
                }
            )
        elif self.all_down_since is not None:
            wait_s = int(self.next_retry_wait_seconds())
            warnings.append(
                {
                    "level": "error",
                    "code": "ALL_AI_DOWN",
                    "message": f"Semua model AI sedang gagal/cooldown. Kandidat ditahan di needs_ai; coba ulang otomatis dalam ~{wait_s} detik.",
                }
            )

        for st in self._states:
            if st.disabled:
                warnings.append(
                    {
                        "level": "warning",
                        "code": "AI_MODEL_DISABLED",
                        "message": f"{st.config.name} mati ({st.last_error}): {st.hint}",
                    }
                )
            elif st.cooldown_until > now and st.last_error:
                rem = max(1, int(st.cooldown_until - now))
                warnings.append(
                    {
                        "level": "warning",
                        "code": "AI_MODEL_COOLDOWN",
                        "message": f"{st.config.name} cooldown {rem}s ({st.last_error}): {st.hint}",
                    }
                )
        return warnings

    def next_retry_wait_seconds(self) -> float:
        """Compute calm backoff delay for _ai_loop when all models are cooling down or disabled."""
        if not self._states:
            return 3.0
        enabled = [s for s in self._states if not s.disabled]
        if not enabled:
            return 120.0
        now = time.monotonic()
        if any(s.cooldown_until <= now for s in enabled):
            return 3.0
        soonest = min(s.cooldown_until - now for s in enabled)
        return max(3.0, min(300.0, soonest))

    async def validate_models_catalog(self) -> list[dict[str, Any]]:
        """Check configured model names against each provider's free GET /models endpoint."""
        if not self._states:
            return []

        groups: dict[tuple[str, str], list[ProviderState]] = {}
        for st in self._states:
            key = (st.config.base_url.rstrip("/"), st.config.api_key)
            groups.setdefault(key, []).append(st)

        results: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=10.0) as client:
            for (base_url, api_key), states in groups.items():
                try:
                    resp = await client.get(
                        f"{base_url}/models",
                        headers={"Authorization": f"Bearer {api_key}"},
                    )
                    if resp.status_code >= 400:
                        req = httpx.Request("GET", f"{base_url}/models")
                        http_err = httpx.HTTPStatusError("catalog check", request=req, response=resp)
                        err_code, hint, disable, base_cd = _classify_http_error(http_err, states[0])
                        if disable:
                            for st in states:
                                self._record_failure(st, err_code, hint, True, base_cd)
                                results.append({"name": st.config.name, "status": "GAGAL", "error": err_code, "hint": hint})
                        else:
                            for st in states:
                                results.append({"name": st.config.name, "status": "SKIP_CATALOG", "error": err_code, "hint": hint})
                        continue

                    data = resp.json()
                    raw_items = data.get("data") if isinstance(data, dict) else None
                    if not isinstance(raw_items, list):
                        raw_items = data.get("models") if isinstance(data, dict) else None
                    if not isinstance(raw_items, list) or not raw_items:
                        for st in states:
                            results.append({"name": st.config.name, "status": "SKIP_CATALOG", "error": "", "hint": "Katalog kosong, akan dicoba langsung"})
                        continue

                    available: set[str] = set()
                    for item in raw_items:
                        if isinstance(item, dict):
                            mid = str(item.get("id") or item.get("name") or "")
                            if mid:
                                available.add(_strip_model_prefix(mid))

                    for st in states:
                        wanted = _strip_model_prefix(st.config.model)
                        if wanted in available:
                            results.append({"name": st.config.name, "status": "OK_CATALOG", "error": "", "hint": "Terdaftar di /models"})
                        else:
                            suggestions = _pick_model_suggestions(available, wanted, st.config.provider_group)
                            sug_text = ", ".join(suggestions) if suggestions else "(tidak ada)"
                            hint = f"Model tidak ada di /models. Tersedia: {sug_text}"
                            self._record_failure(st, "model_not_available", hint, True, 0.0)
                            results.append({"name": st.config.name, "status": "TIDAK TERSEDIA", "error": "model_not_available", "hint": hint})
                except Exception as exc:
                    for st in states:
                        results.append(
                            {
                                "name": st.config.name,
                                "status": "SKIP_CATALOG",
                                "error": type(exc).__name__,
                                "hint": "Endpoint /models tidak merespons, model tetap akan dicoba",
                            }
                        )
        return results

    async def probe_all_models(self) -> list[dict[str, Any]]:
        """Two-phase verification for CLI `check-ai`: free /models catalog + minimal ping."""
        catalog = {row["name"]: row for row in await self.validate_models_catalog()}
        report: list[dict[str, Any]] = []

        for st in self._states:
            if st.disabled:
                cat_row = catalog.get(st.config.name, {})
                report.append(
                    {
                        "name": st.config.name,
                        "status": cat_row.get("status") or "GAGAL",
                        "error": st.last_error,
                        "detail": "",
                        "hint": st.hint,
                    }
                )
                continue

            try:
                probe_id = 7419
                probe_system = (
                    "Return only a JSON array with exactly one object. Include id, verdict, category, "
                    "targets_indonesia, confidence, and reason. Use valid JSON and no markdown."
                )
                probe_user = json.dumps(
                    [
                        {
                            "id": probe_id,
                            "url": "https://example.invalid",
                            "title": "API format check",
                            "signals": [],
                            "excerpt": "Return an uncertain classification for this test item.",
                        }
                    ]
                )
                probe_reply = await self._send_completion(
                    st.config,
                    system_prompt=probe_system,
                    user_msg=probe_user,
                    max_tokens=128,
                )
                probe_items = parse_ai_batch_response(probe_reply)
                _validate_ai_response(probe_items, {probe_id})
                self._record_success(st)
                report.append(
                    {
                        "name": st.config.name,
                        "status": "OK",
                        "error": "",
                        "detail": "",
                        "hint": "Siap dipakai",
                    }
                )
            except _SafetyBlockError as exc:
                self._record_failure(
                    st,
                    str(exc) or "safety_block",
                    "Model menolak prompt uji",
                    False,
                    300.0,
                )
                report.append(
                    {
                        "name": st.config.name,
                        "status": "GAGAL",
                        "error": str(exc) or "safety_block",
                        "detail": "",
                        "hint": st.hint,
                    }
                )
            except ValueError as exc:
                self._record_failure(
                    st,
                    str(exc),
                    "Model tidak mengembalikan JSON klasifikasi dengan field yang dibutuhkan",
                    False,
                    20.0,
                )
                report.append(
                    {
                        "name": st.config.name,
                        "status": "GAGAL",
                        "error": str(exc),
                        "detail": "",
                        "hint": st.hint,
                    }
                )
            except httpx.HTTPStatusError as exc:
                err_code, hint, disable, base_cd = _classify_http_error(exc, st)
                self._record_failure(st, err_code, hint, disable, base_cd)
                catalog_status = catalog.get(st.config.name, {}).get("status")
                if catalog_status == "OK_CATALOG" and exc.response.status_code in (400, 404):
                    hint = (
                        "Model terdaftar di /models, tetapi endpoint /chat/completions menolaknya. "
                        "Periksa dukungan endpoint atau akses API untuk model ini."
                    )
                report.append(
                    {
                        "name": st.config.name,
                        "status": "GAGAL",
                        "error": err_code,
                        "detail": _extract_error_detail(exc.response)[:180],
                        "hint": hint,
                    }
                )
            except Exception as exc:
                err_code = str(exc) or type(exc).__name__
                self._record_failure(st, err_code, "Koneksi atau respons provider bermasalah", False, 30.0)
                report.append(
                    {
                        "name": st.config.name,
                        "status": "GAGAL",
                        "error": err_code,
                        "detail": "",
                        "hint": st.hint,
                    }
                )
        return report

    async def judge_batch(self, candidates: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
        """Classify a batch across configured multi-model chain with retry + failover."""
        if not candidates or not self._states:
            return {}

        payload_items = [
            {
                "id": c["id"],
                "url": c["submit_url"],
                "final_url": c.get("final_url") or c["submit_url"],
                "title": (c.get("page_title") or "")[:180],
                "heuristic_score": c.get("heuristic_score", 0),
                "signals": c.get("matched_signals_json", "[]"),
                "excerpt": (c.get("html_excerpt") or "")[:650],
            }
            for c in candidates
        ]
        user_msg = json.dumps(payload_items, ensure_ascii=False)
        now = time.monotonic()

        active_states = [s for s in self._states if not s.disabled and s.cooldown_until <= now]
        if not active_states:
            recoverable = [s for s in self._states if not s.disabled]
            if not recoverable:
                return {}
            active_states = [min(recoverable, key=lambda s: s.cooldown_until)]

        for state in active_states:
            result = await self._try_state_once_with_transient_retry(
                state,
                user_msg,
                {int(candidate["id"]) for candidate in candidates},
            )
            if result is not None:
                return result

        return {}

    async def _try_state_once_with_transient_retry(
        self,
        state: ProviderState,
        user_msg: str,
        expected_ids: set[int],
    ) -> dict[int, dict[str, Any]] | None:
        for attempt in range(2):
            try:
                raw_reply = await self._call_provider(state.config, user_msg)
                verdicts = _validate_ai_response(
                    parse_ai_batch_response(raw_reply),
                    expected_ids,
                )
                self._record_success(state)
                return verdicts
            except _SafetyBlockError as exc:
                state.consecutive_safety += 1
                cd = 1800.0 if state.consecutive_safety >= 3 else 300.0
                self._record_failure(
                    state,
                    str(exc) or "safety_block",
                    "Filter keamanan model memblokir konten judol, pindah ke model berikutnya",
                    False,
                    cd,
                )
                return None
            except ValueError as exc:
                self._record_failure(
                    state,
                    str(exc),
                    "Format JSON balasan model tidak valid atau kosong",
                    False,
                    20.0,
                )
                return None
            except httpx.HTTPStatusError as exc:
                code = exc.response.status_code
                if code in _TRANSIENT_HTTP_CODES and attempt == 0:
                    await asyncio.sleep(random.uniform(1.0, 2.0))
                    continue
                err_code, hint, disable, base_cd = _classify_http_error(exc, state)
                self._record_failure(state, err_code, hint, disable, base_cd)
                return None
            except httpx.TransportError as exc:
                if attempt == 0:
                    await asyncio.sleep(random.uniform(1.0, 2.0))
                    continue
                self._record_failure(
                    state,
                    type(exc).__name__,
                    "Timeout atau koneksi ke provider gagal setelah 1x coba ulang",
                    False,
                    30.0,
                )
                return None
            except Exception as exc:
                self._record_failure(
                    state,
                    type(exc).__name__,
                    f"Kesalahan tak terduga: {str(exc)[:80]}",
                    False,
                    30.0,
                )
                return None
        return None

    async def _call_provider(self, cfg: AIProviderConfig, user_msg: str) -> str:
        return await self._send_completion(cfg, system_prompt=SYSTEM_PROMPT, user_msg=user_msg, max_tokens=None)

    async def _send_completion(
        self,
        cfg: AIProviderConfig,
        system_prompt: str,
        user_msg: str,
        max_tokens: int | None,
    ) -> str:
        url = f"{cfg.base_url.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {cfg.api_key}",
            "Content-Type": "application/json",
        }
        body: dict[str, Any] = {
            "model": cfg.model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_msg},
            ],
        }
        if max_tokens is not None:
            body["max_tokens"] = max_tokens

        async with httpx.AsyncClient(timeout=cfg.timeout_seconds) as client:
            resp = await client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()

        choices = data.get("choices") or []
        if not choices:
            raise ValueError("empty_choices")

        first = choices[0]
        finish_reason = str(first.get("finish_reason") or "").lower()
        content = first.get("message", {}).get("content", "")
        if not isinstance(content, str) or not content.strip():
            if finish_reason in ("safety", "content_filter", "recitation"):
                raise _SafetyBlockError("safety_block")
            raise ValueError("empty_content")
        return content

    async def process_pending_ai(
        self,
        repo: Repository,
        batch_size: int = 10,
        sink: Any = None,
    ) -> int:
        """Process one batch of 'needs_ai' candidates; preserve rows if all AI providers fail."""
        now = time.monotonic()
        if self._states and self.all_down_since is not None:
            enabled = [s for s in self._states if not s.disabled]
            if not enabled or all(s.cooldown_until > now for s in enabled):
                return 0

        rows = repo.fetch_needs_ai(limit=batch_size)
        if not rows:
            return 0

        verdicts = await self.judge_batch(rows)
        if not verdicts:
            if self._states:
                if self.all_down_since is None:
                    self.all_down_since = time.time()
                if not self._all_down_logged:
                    self._all_down_logged = True
                    wait_s = int(self.next_retry_wait_seconds())
                    logger.error(
                        "SEMUA model AI gagal. %d kandidat tetap ditahan di needs_ai (coba ulang dalam %ds).",
                        len(rows),
                        wait_s,
                    )
                return 0

            purge_ids: list[int] = []
            for row in rows:
                cid = int(row["id"])
                score = int(row.get("heuristic_score") or 0)
                cat = row.get("category") or "unknown"
                fallback_status = "queued" if score >= 62 and cat in ("judol", "phishing", "compromised") else "rejected_local"
                repo.apply_ai_decision(
                    candidate_id=cid,
                    status=fallback_status,
                    category=cat,
                    confidence=0.0,
                    reason="Fallback deterministik (tanpa API key AI)",
                )
                if fallback_status == "queued" and sink is not None:
                    sink.append_if_new(
                        submit_url=row["submit_url"],
                        canonical_key=row["canonical_key"],
                        category=cat,
                        score=score,
                        source=row.get("source") or "unknown",
                        title=row.get("page_title") or "",
                        verified_at=row.get("verified_at") or "",
                    )
                purge_ids.append(cid)
            repo.purge_evidence(purge_ids)
            return len(rows)

        purge_ids = []
        for row in rows:
            cid = int(row["id"])
            v = verdicts.get(cid)
            if not v:
                repo.apply_ai_decision(
                    candidate_id=cid,
                    status="rejected_local",
                    category=row.get("category") or "unknown",
                    confidence=0.0,
                    reason="AI tidak mengembalikan item ID ini",
                )
                purge_ids.append(cid)
                continue

            verdict_label = str(v.get("verdict", "UNCERTAIN")).upper()
            category = str(v.get("category", "none")).lower()
            targets_id = bool(v.get("targets_indonesia", False))
            try:
                conf = max(0.0, min(1.0, float(v.get("confidence", 0.0))))
            except (TypeError, ValueError):
                conf = 0.0
            reason = str(v.get("reason", ""))

            if verdict_label == "ILLEGAL" and targets_id and conf >= 0.85:
                next_status = "queued"
            elif verdict_label == "ILLEGAL" and not targets_id and conf >= 0.75:
                next_status = "rejected_local"
                reason = f"Target non-Indonesia: {reason}"
            else:
                next_status = "rejected_local"

            final_cat = category if category in ("judol", "phishing", "pinjol", "compromised") else (row.get("category") or "unknown")
            repo.apply_ai_decision(
                candidate_id=cid,
                status=next_status,
                category=final_cat,
                confidence=conf,
                reason=reason,
            )
            if next_status == "queued" and sink is not None:
                sink.append_if_new(
                    submit_url=row["submit_url"],
                    canonical_key=row["canonical_key"],
                    category=final_cat,
                    score=int(row.get("heuristic_score") or 0),
                    source=row.get("source") or "unknown",
                    title=row.get("page_title") or "",
                    verified_at=row.get("verified_at") or "",
                )
            purge_ids.append(cid)
        repo.purge_evidence(purge_ids)
        return len(rows)

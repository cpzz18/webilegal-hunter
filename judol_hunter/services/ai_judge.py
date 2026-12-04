"""OpenAI-compatible multi-model AI judge with pooled HTTP client, health validation, and failover."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from collections import deque
from typing import Any

import httpx

from judol_hunter.config import AIProviderConfig
from judol_hunter.services.ai_client import (
    _TRANSIENT_HTTP_CODES,
    SYSTEM_PROMPT,
    _THINK_BLOCK_RE,
    ProviderState,
    _classify_http_error,
    _extract_error_detail,
    _is_limit_error,
    _pick_model_suggestions,
    _SafetyBlockError,
    _strip_model_prefix,
    _validate_ai_response,
    parse_ai_batch_response,
)
from judol_hunter.storage.repository import Repository

logger = logging.getLogger("judol_hunter.ai_judge")


def _jitter(seconds: float) -> float:
    """Apply +-15% jitter to prevent synchronized cooldown stampedes."""
    return seconds * random.uniform(0.85, 1.15)


class MultiProviderAIJudge:
    """Routes needs_ai batches across multi-model endpoints using a pooled HTTP client."""

    def __init__(self, providers: tuple[AIProviderConfig, ...]) -> None:
        self._states = [ProviderState(config=p) for p in providers]
        self.all_down_since: float | None = None
        self._all_down_logged = False
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=30)
        self._event_seq = 0
        self._omitted_retries: dict[int, int] = {}
        self._http_client: httpx.AsyncClient | None = None
        self._http_loop: asyncio.AbstractEventLoop | None = None
        self._rate_locks: dict[str, asyncio.Lock] = {}
        self._rate_windows: dict[str, deque[float]] = {}
        self._rate_last_at: dict[str, float] = {}

    def _get_http_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._http_client is None or self._http_loop is not loop:
            self._http_client = httpx.AsyncClient(
                limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            )
            self._http_loop = loop
        return self._http_client

    async def aclose(self) -> None:
        """Close pooled httpx.AsyncClient cleanly on graceful shutdown."""
        if self._http_client is not None:
            try:
                await self._http_client.aclose()
            except Exception:
                pass
            self._http_client = None
            self._http_loop = None

    def _record_event(
        self,
        level: str,
        code: str,
        title: str,
        message: str,
        ts: float | None = None,
    ) -> None:
        self._event_seq += 1
        event_ts = ts if ts is not None else time.time()
        self.recent_events.append(
            {
                "id": f"ai-{self._event_seq}-{int(event_ts * 1000)}",
                "level": level,
                "code": code,
                "title": title,
                "message": message,
                "timestamp": event_ts,
            }
        )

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
            if _is_limit_error(err_code, hint):
                self._record_event(
                    "warning",
                    "AI_RATE_LIMIT",
                    f"AI limit: {st.config.name}",
                    f"{err_code}: {hint}",
                    ts=st.failed_since,
                )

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

    def active_warnings(self) -> list[dict[str, Any]]:
        """Return structured active AI warnings with timestamps for logs and UI banner."""
        if not self._states:
            return []
        now_mono = time.monotonic()
        now_wall = time.time()
        warnings: list[dict[str, Any]] = []
        enabled_states = [s for s in self._states if not s.disabled]

        if not enabled_states:
            disabled_ts = max((s.failed_since or now_wall) for s in self._states)
            warnings.append(
                {
                    "level": "error",
                    "code": "ALL_AI_DISABLED",
                    "message": "SEMUA model AI mati (key/lokasi/nama model salah). Kandidat ditahan di needs_ai; perbaiki .env dan restart.",
                    "timestamp": disabled_ts,
                    "is_limit": False,
                }
            )
        elif self.all_down_since is not None:
            wait_s = int(self.next_retry_wait_seconds())
            warnings.append(
                {
                    "level": "error",
                    "code": "ALL_AI_DOWN",
                    "message": f"Semua model AI sedang gagal/cooldown. Kandidat ditahan di needs_ai; coba ulang otomatis dalam ~{wait_s} detik.",
                    "timestamp": self.all_down_since,
                    "is_limit": any(_is_limit_error(s.last_error, s.hint) for s in enabled_states),
                }
            )

        for st in self._states:
            if st.disabled:
                warnings.append(
                    {
                        "level": "warning",
                        "code": "AI_MODEL_DISABLED",
                        "model": st.config.name,
                        "message": f"{st.config.name} mati ({st.last_error}): {st.hint}",
                        "timestamp": st.failed_since or now_wall,
                        "is_limit": False,
                    }
                )
            elif st.cooldown_until > now_mono and st.last_error:
                rem = max(1, int(st.cooldown_until - now_mono))
                warnings.append(
                    {
                        "level": "warning",
                        "code": "AI_MODEL_COOLDOWN",
                        "model": st.config.name,
                        "message": f"{st.config.name} cooldown {rem}s ({st.last_error}): {st.hint}",
                        "timestamp": st.failed_since or now_wall,
                        "is_limit": _is_limit_error(st.last_error, st.hint),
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
        client = self._get_http_client()
        for (base_url, api_key), states in groups.items():
            try:
                resp = await client.get(
                    f"{base_url}/models",
                    headers={"Authorization": f"Bearer {api_key}"},
                    timeout=10.0,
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
                    "Return ONLY a valid JSON array with 1 object matching exact schema and enums: "
                    '[{"id": 7419, "verdict": "UNCERTAIN", "category": "none", "targets_indonesia": false, "confidence": 0.5, "reason": "Probe OK"}]. '
                    "Allowed verdict: ILLEGAL, BENIGN, NEWS_OR_EDU, PARKED_OR_DEAD, UNCERTAIN. "
                    "Allowed category: judol, phishing, pinjol, compromised, none. No markdown."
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
                    max_tokens=512,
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
                self._record_failure(st, str(exc) or "safety_block", "Model menolak prompt uji", False, 300.0)
                report.append({"name": st.config.name, "status": "GAGAL", "error": str(exc) or "safety_block", "detail": "", "hint": st.hint})
            except ValueError as exc:
                self._record_failure(st, str(exc), "Model tidak mengembalikan JSON klasifikasi dengan field yang dibutuhkan", False, 20.0)
                report.append({"name": st.config.name, "status": "GAGAL", "error": str(exc), "detail": "", "hint": st.hint})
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
                report.append({"name": st.config.name, "status": "GAGAL", "error": err_code, "detail": "", "hint": st.hint})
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
                self._record_failure(state, str(exc) or "safety_block", "Filter keamanan model memblokir konten judol, pindah ke model berikutnya", False, cd)
                return None
            except ValueError as exc:
                self._record_failure(state, str(exc), "Format JSON balasan model tidak valid atau kosong", False, 20.0)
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
                self._record_failure(state, type(exc).__name__, "Timeout atau koneksi ke provider gagal setelah 1x coba ulang", False, 30.0)
                return None
            except Exception as exc:
                self._record_failure(state, type(exc).__name__, f"Kesalahan tak terduga: {str(exc)[:80]}", False, 30.0)
                return None
        return None

    async def _call_provider(self, cfg: AIProviderConfig, user_msg: str) -> str:
        return await self._send_completion(cfg, system_prompt=SYSTEM_PROMPT, user_msg=user_msg, max_tokens=None)

    async def _acquire_rate_slot(self, cfg: AIProviderConfig) -> None:
        """Enforce safe sliding-window pacing (<= 24 RPM / 2.2s spacing) for 30 RPM Netra keys."""
        is_netra = cfg.provider_group == "netra" or "netra.sh" in cfg.base_url.lower()
        if not is_netra:
            return
        bucket_key = f"{cfg.base_url.rstrip('/')}|{cfg.api_key}"
        lock = self._rate_locks.setdefault(bucket_key, asyncio.Lock())
        window = self._rate_windows.setdefault(bucket_key, deque(maxlen=30))
        async with lock:
            while True:
                now = time.monotonic()
                while window and now - window[0] >= 60.0:
                    window.popleft()
                last_at = self._rate_last_at.get(bucket_key, 0.0)
                wait_spacing = max(0.0, (last_at + 2.2) - now)
                wait_window = max(0.0, (window[0] + 60.5) - now) if len(window) >= 24 else 0.0
                wait_s = max(wait_spacing, wait_window)
                if wait_s <= 0.01:
                    stamp = time.monotonic()
                    window.append(stamp)
                    self._rate_last_at[bucket_key] = stamp
                    return
                await asyncio.sleep(min(wait_s, 15.0))

    async def _send_completion(
        self,
        cfg: AIProviderConfig,
        system_prompt: str,
        user_msg: str,
        max_tokens: int | None,
    ) -> str:
        await self._acquire_rate_slot(cfg)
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

        client = self._get_http_client()
        resp = await client.post(url, headers=headers, json=body, timeout=cfg.timeout_seconds)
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
                applied, fresh_verified_at = repo.apply_ai_decision(
                    candidate_id=cid,
                    status=fallback_status,
                    category=cat,
                    confidence=0.0,
                    reason="Fallback deterministik (tanpa API key AI)",
                )
                if applied and fallback_status == "queued" and sink is not None:
                    sink.append_if_new(
                        submit_url=row["submit_url"],
                        canonical_key=row["canonical_key"],
                        category=cat,
                        score=score,
                        source=row.get("source") or "unknown",
                        title=row.get("page_title") or "",
                        verified_at=fresh_verified_at,
                    )
                purge_ids.append(cid)
            repo.purge_evidence(purge_ids)
            return len(rows)

        purge_ids = []
        omitted_to_bump: list[int] = []
        for row in rows:
            cid = int(row["id"])
            v = verdicts.get(cid)
            if not v:
                retries = self._omitted_retries.get(cid, 0) + 1
                if retries >= 3:
                    self._omitted_retries.pop(cid, None)
                    repo.apply_ai_decision(
                        candidate_id=cid,
                        status="rejected_local",
                        category=row.get("category") or "unknown",
                        confidence=0.0,
                        reason="AI melewati kandidat 3x berturut-turut",
                    )
                    purge_ids.append(cid)
                else:
                    self._omitted_retries[cid] = retries
                    omitted_to_bump.append(cid)
                continue

            self._omitted_retries.pop(cid, None)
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

            row_cat = str(row.get("category") or "").lower()
            if category in ("judol", "phishing", "pinjol", "compromised"):
                final_cat = category
            elif row_cat in ("judol", "phishing", "pinjol", "compromised"):
                final_cat = row_cat
            else:
                final_cat = "judol" if next_status == "queued" else "unknown"

            applied, fresh_verified_at = repo.apply_ai_decision(
                candidate_id=cid,
                status=next_status,
                category=final_cat,
                confidence=conf,
                reason=reason,
            )
            if applied and next_status == "queued" and sink is not None:
                sink.append_if_new(
                    submit_url=row["submit_url"],
                    canonical_key=row["canonical_key"],
                    category=final_cat,
                    score=int(row.get("heuristic_score") or 0),
                    source=row.get("source") or "unknown",
                    title=row.get("page_title") or "",
                    verified_at=fresh_verified_at,
                )
            purge_ids.append(cid)

        if omitted_to_bump:
            repo.bump_needs_ai_timestamp(omitted_to_bump)
        repo.purge_evidence(purge_ids)
        return len(purge_ids)

    async def summarize_investigation_with_ai(
        self,
        investigation: dict[str, Any],
    ) -> dict[str, Any]:
        """Use configured AI (prioritizing Netra DeepSeek Uncensored) to extract payments & summary."""
        if not self._states:
            return {"ai_used": [], "category_suggestion": "judol", "summary_id": "", "payment_notes": []}

        sys_prompt = (
            "Anda analis keamanan OSINT untuk Hackathon 303 Anti Web Ilegal Indonesia. "
            "Tugas Anda HANYA membantu merangkum bukti mentah yang sudah diambil, menyarankan category_claim "
            "(\"judol\" | \"penipuan\" | \"ilegal_lain\" | \"tidak_yakin\"), menormalisasi daftar instrumen pembayaran "
            "yang benar-benar tertulis pada cuplikan halaman /deposit, dan membuat 1 paragraf ringkasan faktual bahasa Indonesia "
            "(tanpa mengarang bukti atau klaim skor). Balas HANYA JSON valid: "
            '{"category_claim": ..., "summary_id": ..., "payment_items": [{"metode": ..., "detail": ..., "atas_nama": ..., "catatan": ...}]}.'
        )
        compact_payload = {
            "seed_domain": investigation.get("seed_domain", ""),
            "title": str(investigation.get("page_title") or "")[:200],
            "keyword_hits": investigation.get("keyword_evidence", {}),
            "cluster_domains": investigation.get("cluster_claim", [])[:15],
            "raw_payment_candidates": investigation.get("payment_candidates", [])[:20],
            "deposit_excerpt": str(investigation.get("deposit_excerpt") or "")[:1800],
            "home_excerpt": str(investigation.get("home_excerpt") or "")[:1200],
            "legal_claims": investigation.get("legal_claims", []),
        }
        user_msg = json.dumps(compact_payload, ensure_ascii=False)

        now = time.monotonic()
        active_states = [s for s in self._states if not s.disabled and s.cooldown_until <= now]
        if not active_states:
            recoverable = [s for s in self._states if not s.disabled]
            active_states = [min(recoverable, key=lambda s: s.cooldown_until)] if recoverable else []

        for st in active_states:
            try:
                raw_reply = await self._send_completion(st.config, sys_prompt, user_msg, max_tokens=700)
                cleaned = _THINK_BLOCK_RE.sub("", raw_reply).strip()
                if "```" in cleaned:
                    cleaned = cleaned.split("```", 2)[1].lstrip("json").strip()
                start_idx = cleaned.find("{")
                end_idx = cleaned.rfind("}")
                if start_idx != -1 and end_idx != -1:
                    cleaned = cleaned[start_idx : end_idx + 1]
                parsed = json.loads(cleaned)
                if not isinstance(parsed, dict):
                    raise ValueError("invalid_json_object")
                self._record_success(st)
                host = st.config.base_url.split("://")[-1].split("/", 1)[0]
                ai_label = f"{st.config.model} via {host}"
                cat = str(parsed.get("category_claim") or "").strip().lower()
                if cat not in ("judol", "penipuan", "ilegal_lain", "tidak_yakin"):
                    cat = "judol"
                return {
                    "ai_used": [ai_label],
                    "category_suggestion": cat,
                    "summary_id": str(parsed.get("summary_id") or "").strip()[:1200],
                    "payment_notes": parsed.get("payment_items") if isinstance(parsed.get("payment_items"), list) else [],
                }
            except httpx.HTTPStatusError as exc:
                err_code, hint, disable, base_cd = _classify_http_error(exc, st)
                self._record_failure(st, err_code, hint, disable, base_cd)
            except Exception as exc:
                self._record_failure(st, type(exc).__name__, f"AI dossier ringkas gagal: {str(exc)[:80]}", False, 20.0)

        return {"ai_used": [], "category_suggestion": "judol", "summary_id": "", "payment_notes": []}

"""Unit tests for AI failover routing, safety refusal recovery, and high-yield collector filters."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import httpx

from judol_hunter.ai_judge import MultiProviderAIJudge, parse_ai_batch_response
from judol_hunter.canonical import normalize_url
from judol_hunter.collectors import (
    ingest_text_blob,
    is_interesting_ct_domain,
    is_non_cdn_ip,
)
from judol_hunter.config import AIProviderConfig, load_config
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord


def test_parse_ai_batch_response_strips_markdown_fences() -> None:
    raw = """```json
    [{"id": 1, "verdict": "ILLEGAL", "category": "judol", "targets_indonesia": true, "confidence": 0.94, "reason": "Situs slot aktif"}]
    ```"""
    parsed = parse_ai_batch_response(raw)
    assert len(parsed) == 1
    assert parsed[0]["verdict"] == "ILLEGAL"


def test_failover_switches_on_429_and_refusal(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "ai.db")
    try:
        canon = normalize_url("https://kasus-ragu88.cfd")
        repo.insert_seeds([CandidateSeed(canonical=canon, source="test")])
        pending = repo.fetch_pending_verification(10)
        cid = pending[0]["id"]
        repo.save_verification(
            VerificationRecord(
                candidate_id=cid,
                status="needs_ai",
                category="unknown",
                heuristic_score=55,
                ai_confidence=0.0,
                priority_score=55.0,
                origin_ip="1.1.1.1",
                judge_reason="borderline",
                final_url="https://kasus-ragu88.cfd",
                http_status=200,
                page_title="Portal Hiburan 88",
                matched_signals=["id_action:2"],
                html_excerpt="Daftar sekarang deposit minimal 10rb via DANA",
            )
        )

        providers = (
            AIProviderConfig(name="p1-ratelimited", base_url="http://p1", api_key="k1", model="m1"),
            AIProviderConfig(name="p2-refusal", base_url="http://p2", api_key="k2", model="m2"),
            AIProviderConfig(name="p3-ok", base_url="http://p3", api_key="k3", model="m3"),
        )
        judge = MultiProviderAIJudge(providers)
        calls: list[str] = []

        async def fake_call(cfg: AIProviderConfig, user_msg: str) -> str:
            calls.append(cfg.name)
            if cfg.name == "p1-ratelimited":
                req = httpx.Request("POST", cfg.base_url)
                resp = httpx.Response(429, request=req)
                raise httpx.HTTPStatusError("rate limited", request=req, response=resp)
            if cfg.name == "p2-refusal":
                return "Sorry, I cannot assist with gambling content."
            return f'[{{"id": {cid}, "verdict": "ILLEGAL", "category": "judol", "targets_indonesia": true, "confidence": 0.93, "reason": "Deposit DANA situs slot"}}]'

        judge._call_provider = fake_call  # type: ignore[method-assign]
        processed = asyncio.run(judge.process_pending_ai(repo, batch_size=10))
        assert processed == 1
        assert calls == ["p1-ratelimited", "p2-refusal", "p3-ok"]
        assert [it["submit_url"] for it in repo.list_ready_candidates()] == ["https://kasus-ragu88.cfd"]
    finally:
        repo.close()


def test_invalid_classification_response_triggers_model_failover() -> None:
    providers = (
        AIProviderConfig(name="p1-invalid", base_url="http://p1", api_key="k1", model="m1"),
        AIProviderConfig(name="p2-valid", base_url="http://p2", api_key="k2", model="m2"),
    )
    judge = MultiProviderAIJudge(providers)
    calls: list[str] = []
    candidates = [{"id": 41, "submit_url": "https://example.test"}]

    async def fake_call(cfg: AIProviderConfig, _user_msg: str) -> str:
        calls.append(cfg.name)
        if cfg.name == "p1-invalid":
            return '[{"verdict": "ILLEGAL", "category": "judol"}]'
        return (
            '[{"id": 41, "verdict": "UNCERTAIN", "category": "none", '
            '"targets_indonesia": false, "confidence": 0.1, "reason": "Tidak cukup bukti"}]'
        )

    judge._call_provider = fake_call  # type: ignore[method-assign]
    result = asyncio.run(judge.judge_batch(candidates))

    assert calls == ["p1-invalid", "p2-valid"]
    assert set(result) == {41}
    assert judge.status_snapshot()[0]["last_error"] == "missing_required_fields"


def test_no_ai_configured_drops_weak_without_orphaned_queue(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "noai.db")
    try:
        repo.insert_seeds([CandidateSeed(canonical=normalize_url("https://weak-site.xyz"), source="test")])
        cid = repo.fetch_pending_verification(10)[0]["id"]
        repo.save_verification(
            VerificationRecord(
                candidate_id=cid,
                status="needs_ai",
                category="unknown",
                heuristic_score=45,
                ai_confidence=0.0,
                priority_score=45.0,
                origin_ip="1.1.1.1",
                judge_reason="borderline",
                final_url="https://weak-site.xyz",
                http_status=200,
                page_title="Weak",
                matched_signals=[],
                html_excerpt="halaman ambigu",
            )
        )
        judge = MultiProviderAIJudge(providers=())
        assert asyncio.run(judge.process_pending_ai(repo, batch_size=10)) == 1
        stats = repo.get_stats()
        assert stats["by_status"].get("rejected_local") == 1
        assert stats["by_status"].get("needs_review", 0) == 0
    finally:
        repo.close()


def test_ct_filter_ip_filter_and_ingest_protection(tmp_path: Path) -> None:
    assert is_interesting_ct_domain("zeusgacor88.homes")
    assert is_interesting_ct_domain("brimo-tarif-baru.xyz")
    assert is_interesting_ct_domain("gatotkaca88.cfd")
    assert is_interesting_ct_domain("starlightprincess.xyz")
    assert is_interesting_ct_domain("sweetbonanza.sbs")
    assert is_interesting_ct_domain("wildbandito.cfd")
    assert is_interesting_ct_domain("kenzototo.vip")
    assert is_interesting_ct_domain("raja666.cfd")
    assert is_interesting_ct_domain("bandarbet55.top")
    assert not is_interesting_ct_domain("tokokue-enak.com")
    assert not is_interesting_ct_domain("photostore.com")
    assert not is_non_cdn_ip("104.21.45.12")
    assert not is_non_cdn_ip("127.0.0.1")
    assert is_non_cdn_ip("103.155.20.10")

    repo = Repository(tmp_path / "ingest.db")
    try:
        res = ingest_text_blob(repo, "Cek https://slotgacor99.cfd dan https://kompas.com/berita")
        assert res["inserted"] == 1
        assert res["invalid_or_protected"] == 1
    finally:
        repo.close()


def test_4_tier_priority_order_and_cooldown_recovery(monkeypatch) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-key")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-key")
    monkeypatch.setenv("NINEROUTER_API_KEY", "9r-key")
    monkeypatch.setenv("GROK_API_KEY", "gk-key")
    monkeypatch.setenv("DEEPSEEK_MODEL", "deepseek-chat")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("NINEROUTER_MODEL", "combo/free")
    monkeypatch.setenv("GROK_MODEL", "grok-3-mini")
    monkeypatch.delenv("HUNTER_AI_PROVIDERS", raising=False)

    cfg = load_config(env_path=None)
    assert [p.provider_group for p in cfg.ai_providers[:4]] == ["deepseek", "gemini", "9router", "grok"]

    judge = MultiProviderAIJudge(cfg.ai_providers[:4])
    calls: list[str] = []

    async def fake_call(provider: AIProviderConfig, _msg: str) -> str:
        calls.append(provider.provider_group)
        if provider.provider_group in ("deepseek", "gemini", "9router"):
            req = httpx.Request("POST", provider.base_url)
            raise httpx.HTTPStatusError("429", request=req, response=httpx.Response(429, request=req))
        return '[{"id": 1, "verdict": "ILLEGAL", "category": "judol", "targets_indonesia": true, "confidence": 0.91, "reason": "ok"}]'

    judge._call_provider = fake_call  # type: ignore[method-assign]
    cand = [{"id": 1, "submit_url": "https://uji.cfd", "heuristic_score": 55, "html_excerpt": "slot"}]
    res1 = asyncio.run(judge.judge_batch(cand))
    assert 1 in res1
    assert calls == ["deepseek", "gemini", "9router", "grok"]

    # Simulate deepseek cooldown expiring: next call must return directly to #1 deepseek, NOT stick to grok.
    judge._states[0].cooldown_until = 0.0

    async def recovered_call(provider: AIProviderConfig, _msg: str) -> str:
        calls.append(f"recovered:{provider.name}")
        return '[{"id": 1, "verdict": "ILLEGAL", "category": "judol", "targets_indonesia": true, "confidence": 0.95, "reason": "ok"}]'

    judge._call_provider = recovered_call  # type: ignore[method-assign]
    res2 = asyncio.run(judge.judge_batch(cand))
    assert 1 in res2
    assert calls[-1].startswith("recovered:deepseek:")


def test_config_splits_and_deduplicates_models_in_order(monkeypatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "gm-key")
    monkeypatch.setenv("GEMINI_MODEL", "a, b,a,,c ")
    monkeypatch.delenv("HUNTER_AI_PROVIDERS", raising=False)
    for key in ("DEEPSEEK_API_KEY", "NINEROUTER_API_KEY", "GROK_API_KEY", "GROQ_API_KEY"):
        monkeypatch.delenv(key, raising=False)

    cfg = load_config(env_path=None)
    assert [(p.provider_group, p.model) for p in cfg.ai_providers] == [
        ("gemini", "a"),
        ("gemini", "b"),
        ("gemini", "c"),
    ]


def test_404_disables_model_fails_over_and_logs_once(caplog) -> None:
    providers = (
        AIProviderConfig(name="gemini:bad", base_url="http://bad", api_key="k", model="bad"),
        AIProviderConfig(name="gemini:good", base_url="http://good", api_key="k", model="good"),
    )
    judge = MultiProviderAIJudge(providers)
    calls: list[str] = []
    caplog.set_level(logging.WARNING, logger="judol_hunter.ai_judge")
    candidate = [{"id": 7, "submit_url": "https://example.cfd"}]

    async def fake_call(cfg: AIProviderConfig, _msg: str) -> str:
        calls.append(cfg.name)
        if cfg.name == "gemini:bad":
            req = httpx.Request("POST", cfg.base_url)
            raise httpx.HTTPStatusError(
                "not found",
                request=req,
                response=httpx.Response(404, request=req, json={"error": {"message": "model not found"}}),
            )
        return (
            '[{"id": 7, "verdict": "UNCERTAIN", "category": "none", '
            '"targets_indonesia": false, "confidence": 0.1, "reason": "Tidak cukup bukti"}]'
        )

    judge._call_provider = fake_call  # type: ignore[method-assign]
    assert 7 in asyncio.run(judge.judge_batch(candidate))
    assert 7 in asyncio.run(judge.judge_batch(candidate))
    assert calls == ["gemini:bad", "gemini:good", "gemini:good"]
    assert sum("gemini:bad GAGAL" in record.message for record in caplog.records) == 1
    assert judge.status_snapshot()[0]["disabled"] is True


def test_503_retries_once_but_401_does_not(monkeypatch) -> None:
    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    candidate = [{"id": 9, "submit_url": "https://example.cfd"}]
    provider = AIProviderConfig(name="p:transient", base_url="http://p", api_key="k", model="m")
    judge = MultiProviderAIJudge((provider,))
    calls = 0

    async def transient_call(_cfg: AIProviderConfig, _msg: str) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            req = httpx.Request("POST", "http://p")
            raise httpx.HTTPStatusError("unavailable", request=req, response=httpx.Response(503, request=req))
        return (
            '[{"id": 9, "verdict": "UNCERTAIN", "category": "none", '
            '"targets_indonesia": false, "confidence": 0.1, "reason": "Tidak cukup bukti"}]'
        )

    judge._call_provider = transient_call  # type: ignore[method-assign]
    assert 9 in asyncio.run(judge.judge_batch(candidate))
    assert calls == 2

    judge = MultiProviderAIJudge((provider,))
    calls = 0

    async def unauthorized_call(_cfg: AIProviderConfig, _msg: str) -> str:
        nonlocal calls
        calls += 1
        req = httpx.Request("POST", "http://p")
        raise httpx.HTTPStatusError("unauthorized", request=req, response=httpx.Response(401, request=req))

    judge._call_provider = unauthorized_call  # type: ignore[method-assign]
    assert asyncio.run(judge.judge_batch(candidate)) == {}
    assert calls == 1
    assert judge.status_snapshot()[0]["disabled"] is True


def test_all_ai_failures_keep_candidate_in_needs_ai(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "hold.db")
    try:
        repo.insert_seeds([CandidateSeed(canonical=normalize_url("https://hold.cfd"), source="test")])
        cid = repo.fetch_pending_verification(10)[0]["id"]
        repo.save_verification(
            VerificationRecord(
                candidate_id=cid,
                status="needs_ai",
                category="unknown",
                heuristic_score=50,
                ai_confidence=0.0,
                priority_score=50.0,
                origin_ip="1.1.1.1",
                judge_reason="borderline",
                final_url="https://hold.cfd",
                http_status=200,
                page_title="Ambiguous",
                matched_signals=[],
                html_excerpt="ambiguous content",
            )
        )
        provider = AIProviderConfig(name="p:bad", base_url="http://p", api_key="k", model="bad")
        judge = MultiProviderAIJudge((provider,))

        async def fail_call(cfg: AIProviderConfig, _msg: str) -> str:
            req = httpx.Request("POST", cfg.base_url)
            raise httpx.HTTPStatusError(
                "not found",
                request=req,
                response=httpx.Response(404, request=req, json={"error": {"message": "model not found"}}),
            )

        judge._call_provider = fail_call  # type: ignore[method-assign]
        assert asyncio.run(judge.process_pending_ai(repo)) == 0
        assert repo.get_stats()["by_status"]["needs_ai"] == 1
    finally:
        repo.close()


def test_model_catalog_skips_unavailable_names_and_falls_back_when_offline(monkeypatch) -> None:
    providers = (
        AIProviderConfig(name="gemini:bad", base_url="http://catalog", api_key="k", model="bad"),
        AIProviderConfig(name="gemini:good", base_url="http://catalog", api_key="k", model="good"),
        AIProviderConfig(name="offline:model", base_url="http://offline", api_key="k", model="model"),
    )
    judge = MultiProviderAIJudge(providers)

    async def fake_get(_client, url: str, **_kwargs):
        req = httpx.Request("GET", url)
        if "offline" in url:
            raise httpx.ConnectError("offline", request=req)
        return httpx.Response(200, request=req, json={"data": [{"id": "good"}]})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    result = asyncio.run(judge.validate_models_catalog())
    assert [row["status"] for row in result] == ["TIDAK TERSEDIA", "OK_CATALOG", "SKIP_CATALOG"]
    assert "good" in result[0]["hint"]
    snapshot = judge.status_snapshot()
    assert snapshot[0]["disabled"] is True
    assert snapshot[2]["disabled"] is False


def test_three_consecutive_429s_use_long_quota_cooldown() -> None:
    provider = AIProviderConfig(name="p:limited", base_url="http://p", api_key="k", model="m")
    judge = MultiProviderAIJudge((provider,))
    state = judge._states[0]
    req = httpx.Request("POST", "http://p")
    exc = httpx.HTTPStatusError("limited", request=req, response=httpx.Response(429, request=req))

    from judol_hunter.ai_judge import _classify_http_error

    for _ in range(3):
        _, hint, _, cooldown = _classify_http_error(exc, state)
    assert cooldown == 900.0
    assert "kuota harian" in hint
    assert state.consecutive_429 == 3


def test_empty_safety_response_is_classified_as_safety_block(monkeypatch) -> None:
    provider = AIProviderConfig(name="p:safety", base_url="http://p", api_key="k", model="m")
    judge = MultiProviderAIJudge((provider,))

    async def fake_post(_client, url: str, **_kwargs):
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"choices": [{"finish_reason": "SAFETY", "message": {"content": ""}}]},
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    assert asyncio.run(judge.judge_batch([{"id": 2, "submit_url": "https://example.cfd"}])) == {}
    assert judge.status_snapshot()[0]["last_error"] == "safety_block"


def test_check_ai_explains_catalog_and_completion_endpoint_mismatch(monkeypatch) -> None:
    provider = AIProviderConfig(name="gemini:listed", base_url="http://provider", api_key="k", model="listed")
    judge = MultiProviderAIJudge((provider,))

    async def catalog_result():
        return [{"name": provider.name, "status": "OK_CATALOG", "error": "", "hint": "listed"}]

    async def rejected_completion(*_args, **_kwargs):
        req = httpx.Request("POST", "http://provider/chat/completions")
        response = httpx.Response(
            404,
            request=req,
            json={"error": {"message": "model listed is not supported by this endpoint"}},
        )
        raise httpx.HTTPStatusError("not found", request=req, response=response)

    monkeypatch.setattr(judge, "validate_models_catalog", catalog_result)
    monkeypatch.setattr(judge, "_send_completion", rejected_completion)
    result = asyncio.run(judge.probe_all_models())[0]
    assert result["status"] == "GAGAL"
    assert "terdaftar di /models" in result["hint"]
    assert "not supported" in result["detail"]


def test_check_ai_requires_valid_classification_json(monkeypatch) -> None:
    provider = AIProviderConfig(name="p:json", base_url="http://provider", api_key="k", model="m")
    judge = MultiProviderAIJudge((provider,))
    replies = iter(
        [
            "OK",
            '[{"id": 7419, "verdict": "UNCERTAIN", "category": "none", '
            '"targets_indonesia": false, "confidence": 0.1, "reason": "probe"}]',
        ]
    )

    async def catalog_result():
        return [{"name": provider.name, "status": "OK_CATALOG", "error": "", "hint": "listed"}]

    async def fake_completion(*_args, **_kwargs):
        return next(replies)

    monkeypatch.setattr(judge, "validate_models_catalog", catalog_result)
    monkeypatch.setattr(judge, "_send_completion", fake_completion)
    invalid = asyncio.run(judge.probe_all_models())[0]
    valid = asyncio.run(judge.probe_all_models())[0]
    assert invalid["status"] == "GAGAL"
    assert invalid["error"] == "invalid_json"
    assert valid["status"] == "OK"


def test_gemini_list_error_payload_extracts_replacement_hint() -> None:
    from judol_hunter.ai_judge import ProviderState, _classify_http_error, _extract_error_detail

    req = httpx.Request("POST", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
    resp = httpx.Response(
        404,
        request=req,
        json=[
            {
                "error": {
                    "code": 404,
                    "message": "This model models/gemini-2.5-flash is deprecated.\nPlease update your code to use models/gemini-3.5-flash-lite for best performance.",
                }
            }
        ],
    )
    detail = _extract_error_detail(resp)
    assert "\n" not in detail
    assert "gemini-3.5-flash-lite" in detail

    st = ProviderState(config=AIProviderConfig(name="gemini:gemini-2.5-flash", base_url="http://g", api_key="k", model="gemini-2.5-flash"))
    exc = httpx.HTTPStatusError("404", request=req, response=resp)
    err_code, hint, disable, _ = _classify_http_error(exc, st)
    assert err_code == "HTTP 404 model_not_found"
    assert disable is True
    assert "saran provider: gemini-3.5-flash-lite" in hint


def test_think_block_and_lowercase_verdict_normalization() -> None:
    from judol_hunter.ai_judge import _validate_ai_response

    raw = (
        "<think>Thinking step by step [1] [2]\nLet's classify.</think>\n"
        '[{"id": "5", "verdict": "uncertain", "category": "", "targets_indonesia": false, "confidence": 0.2, "reason": "Kurang bukti"}]'
    )
    parsed = parse_ai_batch_response(raw)
    validated = _validate_ai_response(parsed, {5})
    assert 5 in validated
    assert validated[5]["verdict"] == "UNCERTAIN"
    assert validated[5]["category"] == "none"


def test_pick_model_suggestions_excludes_audio_tts_guard_and_deprecated() -> None:
    from judol_hunter.ai_judge import _pick_model_suggestions

    gemini_avail = {
        "gemini-2.5-flash",
        "gemini-2.5-flash-image",
        "gemini-2.5-computer-use-preview-10-2025",
        "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
    }
    gemini_sugs = _pick_model_suggestions(gemini_avail, "gemini-2.0-flash", "gemini")
    assert "gemini-3.5-flash-lite" in gemini_sugs
    assert "gemini-2.5-flash-image" not in gemini_sugs
    assert "gemini-2.5-flash" not in gemini_sugs

    groq_avail = {
        "canopylabs/orpheus-v1-english",
        "meta-llama/llama-prompt-guard-2-22m",
        "openai/gpt-oss-120b",
        "qwen/qwen3.8-27b",
    }
    groq_sugs = _pick_model_suggestions(groq_avail, "llama-3.3-70b-versatile", "groq")
    assert "openai/gpt-oss-120b" in groq_sugs
    assert "qwen/qwen3.8-27b" in groq_sugs
    assert "canopylabs/orpheus-v1-english" not in groq_sugs
    assert "meta-llama/llama-prompt-guard-2-22m" not in groq_sugs


def test_partial_batch_preserves_omitted_candidate_in_needs_ai(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "partial.db")
    try:
        repo.insert_seeds(
            [
                CandidateSeed(canonical=normalize_url("https://satu.cfd"), source="test"),
                CandidateSeed(canonical=normalize_url("https://dua.cfd"), source="test"),
            ]
        )
        pending = repo.fetch_pending_verification(10)
        for item in pending:
            repo.save_verification(
                VerificationRecord(
                    candidate_id=item["id"],
                    status="needs_ai",
                    category="unknown",
                    heuristic_score=50,
                    ai_confidence=0.0,
                    priority_score=50.0,
                    origin_ip="1.1.1.1",
                    judge_reason="borderline",
                    final_url=item["submit_url"],
                    http_status=200,
                    page_title="Test",
                    matched_signals=[],
                    html_excerpt="excerpt",
                )
            )

        id1 = pending[0]["id"]
        judge = MultiProviderAIJudge((AIProviderConfig(name="p:ok", base_url="http://p", api_key="k", model="m"),))

        async def partial_call(_cfg: AIProviderConfig, _msg: str) -> str:
            import json

            return json.dumps(
                [
                    {
                        "id": id1,
                        "verdict": "ILLEGAL",
                        "category": "judol",
                        "targets_indonesia": True,
                        "confidence": 0.95,
                        "reason": "Valid",
                    }
                ]
            )

        judge._call_provider = partial_call  # type: ignore[method-assign]
        assert asyncio.run(judge.process_pending_ai(repo, batch_size=10)) == 1
        by_status = repo.get_stats()["by_status"]
        assert by_status.get("queued") == 1
        assert by_status.get("needs_ai") == 1
        assert by_status.get("rejected_local", 0) == 0
    finally:
        repo.close()


def test_ai_approval_updates_verified_at_and_guards_excluded_items(tmp_path: Path) -> None:
    import time as pytime
    from judol_hunter.csv_sink import ReadyFileSink

    repo = Repository(tmp_path / "ai-latest.db")
    sink = ReadyFileSink(tmp_path / "ready.csv", tmp_path / "ready.txt")
    try:
        repo.insert_seeds(
            [
                CandidateSeed(canonical=normalize_url("https://fast-lama.cfd"), source="test"),
                CandidateSeed(canonical=normalize_url("https://lolos-ai.cfd"), source="test"),
                CandidateSeed(canonical=normalize_url("https://excluded-midflight.cfd"), source="test"),
            ]
        )
        pending = repo.fetch_pending_verification(10)
        fast_id, ai_id, exc_id = pending[0]["id"], pending[1]["id"], pending[2]["id"]

        repo.save_verification(
            VerificationRecord(
                candidate_id=fast_id,
                status="queued",
                category="judol",
                heuristic_score=95,
                ai_confidence=0.99,
                priority_score=100.0,
                origin_ip="1.1.1.1",
                judge_reason="Fast-track deterministic pass (score=95)",
                final_url="https://fast-lama.cfd",
                http_status=200,
                page_title="Slot Fast",
                matched_signals=[],
                html_excerpt="",
            )
        )
        for cid, url in ((ai_id, "https://lolos-ai.cfd"), (exc_id, "https://excluded-midflight.cfd")):
            repo.save_verification(
                VerificationRecord(
                    candidate_id=cid,
                    status="needs_ai",
                    category="unknown",
                    heuristic_score=55,
                    ai_confidence=0.0,
                    priority_score=55.0,
                    origin_ip="1.1.1.1",
                    judge_reason="Borderline",
                    final_url=url,
                    http_status=200,
                    page_title="Test",
                    matched_signals=[],
                    html_excerpt="excerpt",
                )
            )
        # Ensure second-level timestamp advances strictly past fast-lama's verified_at.
        pytime.sleep(1.1)
        # Simulate external exclude of exc_id before AI decision arrives.
        repo.exclude_urls([normalize_url("https://excluded-midflight.cfd")])

        applied_ai, ts_ai = repo.apply_ai_decision(ai_id, "queued", "compromised", 0.94, "Disusupi judol")
        applied_exc, _ = repo.apply_ai_decision(exc_id, "queued", "judol", 0.96, "Harus gagal")
        assert applied_ai is True
        assert ts_ai != ""
        assert applied_exc is False

        latest = repo.list_ready_candidates(limit=8, sort="latest")
        assert latest[0]["submit_url"] == "https://lolos-ai.cfd"
        assert latest[0]["category"] == "compromised"

        # Process AI batch event generation + sink write.
        judge = MultiProviderAIJudge((AIProviderConfig(name="p:ok", base_url="http://p", api_key="k", model="m"),))
        assert sink.append_if_new("https://lolos-ai.cfd", normalize_url("https://lolos-ai.cfd").canonical_key, "compromised", 55, "test", "Test", ts_ai)
        assert "lolos-ai.cfd" in (tmp_path / "ready.csv").read_text(encoding="utf-8-sig")
    finally:
        repo.close()


def test_omitted_candidate_rotates_and_retires_after_three_misses(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "omit-rotate.db")
    try:
        repo.insert_seeds(
            [
                CandidateSeed(canonical=normalize_url("https://macet.cfd"), source="test"),
                CandidateSeed(canonical=normalize_url("https://lancar.cfd"), source="test"),
            ]
        )
        pending = repo.fetch_pending_verification(10)
        macet_id, lancar_id = pending[0]["id"], pending[1]["id"]
        for cid, url in ((macet_id, "https://macet.cfd"), (lancar_id, "https://lancar.cfd")):
            repo.save_verification(
                VerificationRecord(
                    candidate_id=cid,
                    status="needs_ai",
                    category="unknown",
                    heuristic_score=55,
                    ai_confidence=0.0,
                    priority_score=55.0,
                    origin_ip="1.1.1.1",
                    judge_reason="Borderline",
                    final_url=url,
                    http_status=200,
                    page_title="Test",
                    matched_signals=[],
                    html_excerpt="excerpt",
                )
            )

        judge = MultiProviderAIJudge((AIProviderConfig(name="p:ok", base_url="http://p", api_key="k", model="m"),))

        async def approve_only_lancar(_cfg: AIProviderConfig, _msg: str) -> str:
            import json

            return json.dumps(
                [
                    {
                        "id": lancar_id,
                        "verdict": "ILLEGAL",
                        "category": "judol",
                        "targets_indonesia": True,
                        "confidence": 0.9,
                        "reason": "OK",
                    }
                ]
            )

        judge._call_provider = approve_only_lancar  # type: ignore[method-assign]
        asyncio.run(judge.process_pending_ai(repo, batch_size=10))
        # First miss keeps macet in needs_ai with retry count = 1.
        assert judge._omitted_retries.get(macet_id) == 1
        assert repo.get_stats()["by_status"].get("needs_ai") == 1

        # Simulate 2 more omissions by returning a non-matching approved peer or invoking miss path directly.
        for _ in range(2):
            repo.insert_seeds([CandidateSeed(canonical=normalize_url(f"https://peer{_}.cfd"), source="test")])
        peers = repo.fetch_pending_verification(10)
        for idx, p in enumerate(peers):
            repo.save_verification(
                VerificationRecord(
                    candidate_id=p["id"],
                    status="needs_ai",
                    category="unknown",
                    heuristic_score=45,
                    ai_confidence=0.0,
                    priority_score=45.0,
                    origin_ip="1.1.1.1",
                    judge_reason="Borderline",
                    final_url=p["submit_url"],
                    http_status=200,
                    page_title="Peer",
                    matched_signals=[],
                    html_excerpt="excerpt",
                )
            )
            async def approve_peer(_cfg: AIProviderConfig, _msg: str, target_id=p["id"]) -> str:
                import json

                return json.dumps(
                    [{"id": target_id, "verdict": "BENIGN", "category": "none", "targets_indonesia": False, "confidence": 0.9, "reason": "Benign"}]
                )
            judge._call_provider = approve_peer  # type: ignore[method-assign]
            # Bump macet ahead isn't needed since macet already bumped only 5s; reset updated_at by ordering id check:
            with repo._write_tx() as conn:
                conn.execute("UPDATE candidates SET updated_at = '2000-01-01T00:00:00Z' WHERE id = ?", (macet_id,))
            asyncio.run(judge.process_pending_ai(repo, batch_size=10))

        assert repo.get_stats()["by_status"].get("needs_ai", 0) == 0
        assert macet_id not in judge._omitted_retries
    finally:
        repo.close()


def test_ai_warnings_and_events_include_timestamps() -> None:
    judge = MultiProviderAIJudge(
        (
            AIProviderConfig(name="gemini:test", base_url="https://g", api_key="secret-1234", model="gemini-3.5-flash-lite"),
            AIProviderConfig(name="groq:test", base_url="https://q", api_key="secret-5678", model="openai/gpt-oss-120b"),
        )
    )
    st_limit, st_err = judge._states[0], judge._states[1]
    # Non-limit 500 error updates warnings with is_limit=False and does NOT create AI_RATE_LIMIT notif.
    judge._record_failure(st_err, "HTTP 500", "Gangguan sementara", False, 30.0)
    assert len(judge.recent_events) == 0

    # Rate limit 429 creates AI_RATE_LIMIT event with timestamp and sets is_limit=True in warnings.
    judge._record_failure(st_limit, "HTTP 429 rate_limit", "Kena limit/kuota sementara", False, 60.0)
    warnings = judge.active_warnings()
    assert len(warnings) == 2
    limit_warn = next(w for w in warnings if w.get("model") == "gemini:test")
    other_warn = next(w for w in warnings if w.get("model") == "groq:test")
    assert limit_warn["is_limit"] is True
    assert other_warn["is_limit"] is False
    assert isinstance(limit_warn.get("timestamp"), float)
    assert len(judge.recent_events) == 1
    assert judge.recent_events[0]["code"] == "AI_RATE_LIMIT"
    assert isinstance(judge.recent_events[0]["timestamp"], float)


def test_netra_shorthand_priority_429_recovery_and_dossier_summary(monkeypatch) -> None:
    monkeypatch.setenv("NETRA_API_KEY", "netra-key-1234")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-key-5678")
    cfg = load_config(env_path=None)
    assert cfg.ai_providers[0].name == "netra:deepseek/deepseek-v4.1-flash:uncensored"
    assert cfg.ai_providers[0].base_url == "https://api.netraruntime.com/v1"

    from judol_hunter.services.ai_client import ProviderState, _classify_http_error

    st = ProviderState(config=cfg.ai_providers[0])
    req = httpx.Request("POST", "https://api.netraruntime.com/v1/chat/completions")
    resp = httpx.Response(429, headers={"Retry-After": "12"}, json={"error": "RPM limit"}, request=req)
    http_err = httpx.HTTPStatusError("429", request=req, response=resp)
    for _ in range(3):
        err_code, _, disable, wait_s = _classify_http_error(http_err, st)
        assert disable is False
        assert wait_s <= 60.0
        assert "429" in err_code

    judge = MultiProviderAIJudge((cfg.ai_providers[0],))

    async def fake_send(_cfg, system_prompt, user_msg, max_tokens=None):
        return '{"category_claim": "judol", "summary_id": "Portal judol aktif Indonesia.", "payment_items": [{"metode": "Bank", "detail": "BCA 12345678", "atas_nama": "PT ABC", "catatan": "Utama"}]}'

    monkeypatch.setattr(judge, "_send_completion", fake_send)
    res = asyncio.run(judge.summarize_investigation_with_ai({"seed_domain": "contoh88.xyz", "page_title": "CONTOH88"}))
    assert res["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]
    assert res["category_suggestion"] == "judol"
    assert len(res["payment_notes"]) == 1
    asyncio.run(judge.aclose())

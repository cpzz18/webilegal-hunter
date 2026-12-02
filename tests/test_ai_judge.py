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

"""End-to-end HTTP API contract tests for the personal scraper with single-CSV sink & optional Sheets."""

from __future__ import annotations

import base64
import io
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from judol_hunter.ai_judge import MultiProviderAIJudge
from judol_hunter.app import create_app
from judol_hunter.canonical import normalize_url
from judol_hunter.config import AIProviderConfig, Config
from judol_hunter.csv_sink import ReadyFileSink
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord


def _sample_evidence_image() -> str:
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), (30, 80, 120)).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _fresh_found_at() -> str:
    return datetime.now(timezone.utc).isoformat()


def test_personal_scraper_results_csv_export_sheets_and_pop_undo(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    csv_path = tmp_path / "ready_links.csv"
    txt_path = tmp_path / "ready_links.txt"
    repo = Repository(db_path)
    sink = ReadyFileSink(csv_path, txt_path)
    try:
        seeds = [CandidateSeed(canonical=normalize_url(f"https://slot{i}.cfd"), source="urlscan") for i in range(6)]
        repo.insert_seeds(seeds)
        for item in repo.fetch_pending_verification(10):
            repo.save_verification(
                VerificationRecord(
                    candidate_id=item["id"],
                    status="queued",
                    category="judol",
                    heuristic_score=92,
                    ai_confidence=0.98,
                    priority_score=100.0,
                    origin_ip="103.20.30.40",
                    judge_reason="fast-track",
                    final_url=item["submit_url"],
                    http_status=200,
                    page_title="Slot Gacor",
                    matched_signals=["judol:slot_gacor"],
                    html_excerpt="",
                )
            )

        cfg = Config(db_path=db_path, ready_csv_path=csv_path, ready_txt_path=txt_path)
        app = create_app(cfg, repo=repo, sink=sink, auto_start_workers=False)
        with TestClient(app) as client:
            assert client.get("/healthz").status_code == 200
            assert client.get("/readyz").status_code == 200
            page = client.get("/")
            assert page.status_code == 200
            assert "Judol Hunter" in page.text
            assert "/static/app.js" in page.text
            assert "/static/styles.css" in page.text
            assert "IMPHNEN" not in page.text
            assert client.get("/static/styles.css").status_code == 200
            assert client.get("/static/app.js").status_code == 200
            stats_resp = client.get("/api/stats")
            assert stats_resp.status_code == 200
            assert stats_resp.json()["data"]["workers"]["csv_count"] == 6
            assert stats_resp.json()["data"]["warnings"] == []

            csv_resp = client.get("/api/export/csv")
            assert csv_resp.status_code == 200
            assert "slot0.cfd" in csv_resp.text

            txt_resp = client.get("/api/export/txt")
            assert txt_resp.status_code == 200
            assert "https://slot0.cfd" in txt_resp.text

            # Empty sheets stays 100% local.
            sh_resp = client.post("/api/sheets/config", json={"urls": []})
            assert sh_resp.status_code == 200
            assert sh_resp.json()["data"]["sync"]["mode"] == "local_only"

            results = client.get("/api/results?category=judol").json()["data"]["items"]
            assert len(results) == 6

            latest_results = client.get("/api/results?limit=3&sort=latest").json()["data"]["items"]
            assert len(latest_results) == 3
            assert [it["id"] for it in latest_results] == sorted([it["id"] for it in results], reverse=True)[:3]

            # Invalid sort parameter must fall back cleanly to whitelisted priority order.
            assert client.get("/api/results?limit=2&sort=DROP%20TABLE").status_code == 200

            exc_resp = client.post("/api/exclude", json={"text": "https://slot0.cfd\nhttps://teman-sudah.xyz"})
            assert exc_resp.status_code == 200
            assert exc_resp.json()["data"]["excluded_existing"] == 1
            assert exc_resp.json()["data"]["excluded_new"] == 1
            assert "slot0.cfd" not in csv_path.read_text(encoding="utf-8-sig")
            assert "https://slot0.cfd" not in txt_path.read_text(encoding="utf-8")

            del_resp = client.delete(f"/api/results/{results[1]['id']}")
            assert del_resp.status_code == 200
            assert results[1]["canonical_key"] not in csv_path.read_text(encoding="utf-8-sig")
            assert results[1]["submit_url"] not in txt_path.read_text(encoding="utf-8")
            warning_codes = {warning["code"] for warning in client.get("/api/stats").json()["data"]["warnings"]}
            assert "CACHE_KEYS_REMOVED" in warning_codes

            dup_seed = client.post("/api/seeds", json={"text": "https://teman-sudah.xyz", "source": "manual_seed"})
            assert dup_seed.status_code == 200
            assert dup_seed.json()["data"]["inserted"] == 0
            assert dup_seed.json()["data"]["duplicates"] == 1

            pop_resp = client.post("/api/batch/pop", json={"limit": 20})
            assert pop_resp.status_code == 200
            popped = pop_resp.json()["data"]["items"]
            assert len(popped) == 4

            undo_resp = client.post("/api/batch/undo", json={"ids": [it["id"] for it in popped]})
            assert undo_resp.status_code == 200
            assert undo_resp.json()["data"]["restored"] == 4
    finally:
        repo.close()


def test_stats_warn_when_configured_sheet_sync_is_stale(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "stale-sheet.db")
    sink = ReadyFileSink(tmp_path / "ready.csv")
    cfg = Config(
        db_path=tmp_path / "stale-sheet.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        sheet_urls=("https://example.com/sheet.csv",),
        scrape_interval_minutes=2,
    )
    try:
        app = create_app(cfg, repo=repo, sink=sink)
        app.state.coordinator._started_at = time.time() - 300
        with TestClient(app) as client:
            warnings = client.get("/api/stats").json()["data"]["warnings"]
            assert any(warning["code"] == "SHEET_SYNC_STALE" for warning in warnings)
    finally:
        repo.close()


def test_serve_starts_model_catalog_validation_in_background(tmp_path: Path, monkeypatch) -> None:
    repo = Repository(tmp_path / "catalog.db")
    sink = ReadyFileSink(tmp_path / "ready.csv")
    called = threading.Event()

    async def fake_validate(_judge):
        called.set()
        return []

    monkeypatch.setattr(MultiProviderAIJudge, "validate_models_catalog", fake_validate)
    cfg = Config(
        db_path=tmp_path / "catalog.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        ai_providers=(AIProviderConfig(name="p:m", base_url="http://provider", api_key="key", model="m"),),
    )
    try:
        app = create_app(cfg, repo=repo, sink=sink)
        with TestClient(app) as client:
            assert client.get("/api/stats").status_code == 200
            assert called.wait(timeout=1)
    finally:
        repo.close()


def test_startup_one_time_cleanup_purges_foreign_and_fixes_phishing_category(tmp_path: Path) -> None:
    db_path = tmp_path / "cleanup.db"
    csv_path = tmp_path / "ready_links.csv"
    txt_path = tmp_path / "ready_links.txt"
    repo = Repository(db_path)
    sink = ReadyFileSink(csv_path, txt_path)
    try:
        repo.insert_seeds(
            [
                CandidateSeed(canonical=normalize_url("https://giris-resmi-sweetbonanza.ink"), source="urlscan"),
                CandidateSeed(canonical=normalize_url("https://bigtoto777.com"), source="ip_pivot"),
                CandidateSeed(canonical=normalize_url("https://slotindo-asli.cfd"), source="urlscan"),
                CandidateSeed(canonical=normalize_url("https://already-submitted-tr.ink"), source="urlscan"),
            ]
        )
        pending = repo.fetch_pending_verification(10)
        records = [
            ("giris-resmi-sweetbonanza.ink", "queued", "judol", "Sweet Bonanza Slot Rehberi Sweet Bonanza Oyna Türkiye"),
            ("bigtoto777.com", "queued", "phishing", "BALADEWA69 | merupakan situs judi selot gacor"),
            ("slotindo-asli.cfd", "queued", "judol", "SLOTINDO - Situs Slot Gacor Hari Ini Resmi Indonesia"),
            ("already-submitted-tr.ink", "queued", "judol", "Sweet Bonanza Türkiye İncelemesi"),
        ]
        for row in pending:
            url = row["submit_url"]
            for needle, status, cat, title in records:
                if needle in url:
                    repo.save_verification(
                        VerificationRecord(
                            candidate_id=row["id"],
                            status=status,
                            category=cat,
                            heuristic_score=90,
                            ai_confidence=0.99,
                            priority_score=95.0,
                            origin_ip="1.2.3.4",
                            judge_reason="Fast-track deterministic pass (score=90)",
                            final_url=url,
                            http_status=200,
                            page_title=title,
                            matched_signals=[],
                            html_excerpt="",
                        )
                    )
                    sink.append_if_new(url, row["canonical_key"], cat, 90, row["source"], title)
                    if "already-submitted-tr.ink" in url:
                        with repo._write_tx() as conn:
                            conn.execute("UPDATE candidates SET status = 'submitted' WHERE id = ?", (row["id"],))
                    break

        cfg = Config(
            db_path=db_path,
            ready_csv_path=csv_path,
            ready_txt_path=txt_path,
            ai_providers=(AIProviderConfig(name="gemini:test", base_url="https://g", api_key="k", model="m"),),
        )
        app = create_app(cfg, repo=repo, sink=sink)
        with TestClient(app) as client:
            # Non-limit events (e.g. startup cleanup) stay out of popup notifications.
            stats = client.get("/api/stats").json()["data"]
            assert stats["notifications"] == []

            # Simulate 429 rate-limit failure -> notifications contains AI_RATE_LIMIT only.
            st = app.state.coordinator._ai._states[0]
            app.state.coordinator._ai._record_failure(st, "HTTP 429 rate_limit", "Quota sementara habis", False, 60.0)
            stats_after = client.get("/api/stats").json()["data"]
            notifs = stats_after["notifications"]
            assert len(notifs) == 1
            assert notifs[0]["code"] == "AI_RATE_LIMIT"
            assert isinstance(notifs[0]["timestamp"], float)
            assert any(w.get("is_limit") is True for w in stats_after["warnings"])

            results = client.get("/api/results?limit=8&sort=latest").json()["data"]["items"]
            urls = [it["submit_url"] for it in results]
            assert "https://giris-resmi-sweetbonanza.ink" not in urls
            assert "https://bigtoto777.com" in urls
            assert "https://slotindo-asli.cfd" in urls
            bigtoto_row = next(it for it in results if "bigtoto777.com" in it["submit_url"])
            assert bigtoto_row["category"] == "judol"
            assert "judge_reason" in bigtoto_row and "ai_confidence" in bigtoto_row

            csv_text = csv_path.read_text(encoding="utf-8-sig")
            txt_text = txt_path.read_text(encoding="utf-8")
            assert "giris-resmi-sweetbonanza.ink" not in csv_text
            assert "giris-resmi-sweetbonanza.ink" not in txt_text
            assert "bigtoto777.com,bigtoto777.com,judol," in csv_text
            # Previously submitted row remains untouched in DB.
            assert repo.get_stats()["by_status"].get("submitted") == 1

        # Second startup must be a no-op (skipped=True).
        second = repo.cleanup_existing_non_indonesia_once(sink)
        assert second["skipped"] is True
    finally:
        repo.close()


def test_coordinator_stops_recursive_snowball_and_reports_network_block_warning(tmp_path: Path, monkeypatch) -> None:
    import asyncio
    from judol_hunter.services import coordinator as coord_mod

    repo = Repository(tmp_path / "coord.db")
    sink = ReadyFileSink(tmp_path / "ready.csv")
    cfg = Config(
        db_path=tmp_path / "coord.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        http_timeout=0.05,
    )
    try:
        # 1. Existing snowball row must NEVER re-enqueue new snowball links when rejected_local/dead.
        repo.insert_seeds([CandidateSeed(canonical=normalize_url("https://heylink.me/loop"), source="snowball")])
        app = create_app(cfg, repo=repo, sink=sink)
        coord = app.state.coordinator

        async def fake_verify(cand):
            return (
                {
                    "candidate_id": cand["id"],
                    "status": "rejected_local",
                    "category": "biolink",
                    "heuristic_score": 0,
                    "ai_confidence": 0.0,
                    "priority_score": 0.0,
                    "origin_ip": "",
                    "judge_reason": "Bio-link aggregator; outlinks extracted as seeds",
                    "final_url": cand["submit_url"],
                    "http_status": 200,
                    "page_title": "HeyLink",
                    "matched_signals": [],
                    "html_excerpt": "",
                },
                ["https://new-child-domain.cfd"],
            )

        monkeypatch.setattr(coord._verifier, "verify_candidate", fake_verify)
        assert asyncio.run(coord.verify_once_batch(limit=5)) == 1
        assert repo.count_discovered() == 0

        # 2. Direct-mode >=75% network failures raise explicit diagnostic warning in /api/stats.
        monkeypatch.setattr(coord_mod, "_SNOWBALL_BACKPRESSURE_LIMIT", 100)
        for idx in range(20):
            coord._record_telemetry({"status": "dead", "judge_reason": "ISP TrustPositif blockpage intercepted"})

        with TestClient(app) as client:
            stats = client.get("/api/stats").json()["data"]
            assert stats["workers"]["verifier_telemetry"]["isp_blocked_total"] == 20
            codes = {w["code"] for w in stats["warnings"]}
            assert "VERIFIER_NETWORK_BLOCKED" in codes
    finally:
        repo.close()


def test_urlscan_limit_auth_and_unavailable_emit_notifications_and_stop_cycle(tmp_path: Path, monkeypatch) -> None:
    import asyncio
    import httpx
    from judol_hunter.services import collectors as col_mod

    raw_secret = "secret-urlscan-key-9876"
    repo = Repository(tmp_path / "urlscan.db")
    sink = ReadyFileSink(tmp_path / "ready.csv")
    cfg = Config(
        db_path=tmp_path / "urlscan.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        urlscan_api_key=raw_secret,
    )

    state = {"mode": "429", "calls": 0}

    class FakeResp:
        def __init__(self, status_code: int, payload: dict, headers: dict[str, str] | None = None) -> None:
            self.status_code = status_code
            self._payload = payload
            self.headers = headers or {}
            self.text = str(payload)

        def json(self) -> dict:
            return self._payload

    class FakeClient:
        def __init__(self, **_kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def get(self, url: str, params=None, headers=None):
            state["calls"] += 1
            mode = state["mode"]
            if mode == "429":
                return FakeResp(429, {"message": "Rate limit exceeded"}, headers={"Retry-After": "45"})
            if mode == "401":
                return FakeResp(401, {"message": "Invalid API key"})
            if mode == "503":
                return FakeResp(503, {"message": "Service temporarily unavailable"})
            return FakeResp(200, {"results": []})

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    async def no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(col_mod.asyncio, "sleep", no_sleep)

    try:
        app = create_app(cfg, repo=repo, sink=sink)
        with TestClient(app) as client:
            # 1. HTTP 429 must stop remaining queries after call #1 & skip ip_pivots in same cycle.
            res_429 = client.post(
                "/api/scrape/run",
                json={"sources": ["urlscan", "pivots"], "custom_queries": ['page.title:"a"', 'page.title:"b"']},
            )
            assert res_429.status_code == 200
            run_data = res_429.json()["data"]
            assert state["calls"] == 1
            assert run_data["urlscan"]["status"] == "rate_limited"
            assert run_data["urlscan"]["error_code"] == "URLSCAN_RATE_LIMIT"
            assert run_data["ip_pivots"]["status"] == "skipped"

            stats_429 = client.get("/api/stats").json()["data"]
            assert stats_429["notifications"][0]["code"] == "URLSCAN_RATE_LIMIT"
            assert "****9876" in stats_429["notifications"][0]["message"]
            assert raw_secret not in str(stats_429)
            assert any(w["code"] == "URLSCAN_RATE_LIMIT" and w.get("is_limit") is True for w in stats_429["warnings"])

            # 2. HTTP 401 emits URLSCAN_AUTH_ERROR (simulate cooldown elapsed on the same key).
            app.state.coordinator._urlscan_pool._states[0].cooldown_until = 0.0
            state.update({"mode": "401", "calls": 0})
            res_401 = client.post("/api/scrape/run", json={"sources": ["urlscan"], "custom_queries": ['page.title:"a"']})
            assert res_401.json()["data"]["urlscan"]["error_code"] == "URLSCAN_AUTH_ERROR"
            stats_401 = client.get("/api/stats").json()["data"]
            assert stats_401["notifications"][0]["code"] == "URLSCAN_AUTH_ERROR"
            assert any(w["code"] == "URLSCAN_AUTH_ERROR" and w["level"] == "error" for w in stats_401["warnings"])

            # 3. All 503 emits URLSCAN_UNAVAILABLE (simulate fresh replacement key enabled).
            app.state.coordinator._urlscan_pool._states[0].disabled = False
            state.update({"mode": "503", "calls": 0})
            res_503 = client.post("/api/scrape/run", json={"sources": ["urlscan"], "custom_queries": ['page.title:"a"', 'page.title:"b"']})
            assert state["calls"] == 2
            assert res_503.json()["data"]["urlscan"]["error_code"] == "URLSCAN_UNAVAILABLE"
            stats_503 = client.get("/api/stats").json()["data"]
            assert stats_503["notifications"][0]["code"] == "URLSCAN_UNAVAILABLE"

            # 4. Subsequent HTTP 200 clears active warning while retaining notification history.
            state.update({"mode": "200", "calls": 0})
            res_ok = client.post("/api/scrape/run", json={"sources": ["urlscan"], "custom_queries": ['page.title:"a"']})
            assert res_ok.json()["data"]["urlscan"]["status"] == "ok"
            stats_ok = client.get("/api/stats").json()["data"]
            assert stats_ok["workers"]["urlscan_health"]["status"] == "ok"
            assert not any(w.get("source") == "urlscan" for w in stats_ok["warnings"])
            assert len(stats_ok["notifications"]) == 3
    finally:
        repo.close()


def test_urlscan_multi_key_failover_notifies_and_switches_cleanly(tmp_path: Path, monkeypatch) -> None:
    import httpx
    from judol_hunter.config import load_config
    from judol_hunter.services import collectors as col_mod

    monkeypatch.setenv("HUNTER_DB_PATH", str(tmp_path / "mk.db"))
    monkeypatch.setenv("HUNTER_READY_CSV", str(tmp_path / "ready.csv"))
    monkeypatch.setenv("HUNTER_READY_TXT", str(tmp_path / "ready.txt"))
    monkeypatch.setenv("HUNTER_URLSCAN_API_KEY", "urlscan-first-1111, urlscan-second-2222, urlscan-first-1111")
    cfg = load_config(env_path=None)
    assert cfg.urlscan_api_keys == ("urlscan-first-1111", "urlscan-second-2222")
    assert cfg.urlscan_api_key == "urlscan-first-1111"

    repo = Repository(cfg.db_path)
    sink = ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
    used_keys: list[str] = []
    phase = {"exhaust_second": False}

    class FakeResp:
        def __init__(self, status_code: int, payload: dict, headers: dict[str, str] | None = None) -> None:
            self.status_code = status_code
            self._payload = payload
            self.headers = headers or {}
            self.text = str(payload)

        def json(self) -> dict:
            return self._payload

    class FakeClient:
        def __init__(self, **_kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def get(self, url: str, params=None, headers=None):
            used_key = (headers or {}).get("API-Key", "")
            used_keys.append(used_key)
            if used_key == "urlscan-first-1111":
                return FakeResp(429, {"message": "Daily quota reached"}, headers={"Retry-After": "120"})
            if phase["exhaust_second"]:
                return FakeResp(401, {"message": "Key revoked"})
            return FakeResp(200, {"results": [{"page": {"url": "https://gacor-cadangan88.cfd/"}}]})

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    async def no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(col_mod.asyncio, "sleep", no_sleep)

    try:
        app = create_app(cfg, repo=repo, sink=sink)
        with TestClient(app) as client:
            # Key #1 hits 429 -> notifies about key #1 AND retries same query on key #2 cleanly!
            res = client.post(
                "/api/scrape/run",
                json={"sources": ["urlscan"], "custom_queries": ['page.title:"slot"']},
            )
            assert res.status_code == 200
            u_data = res.json()["data"]["urlscan"]
            assert u_data["status"] == "ok"
            assert u_data["inserted"] == 1
            assert used_keys == ["urlscan-first-1111", "urlscan-second-2222"]

            stats = client.get("/api/stats").json()["data"]
            # No active fatal warning because key #2 took over seamlessly, yet popup notification fired for key #1!
            assert not any(w.get("source") == "urlscan" for w in stats["warnings"])
            assert stats["workers"]["urlscan_health"]["ready_keys"] == 1
            assert stats["workers"]["urlscan_health"]["total_keys"] == 2
            assert len(stats["notifications"]) == 1
            notif = stats["notifications"][0]
            assert notif["code"] == "URLSCAN_RATE_LIMIT"
            assert "****1111" in notif["message"]
            assert "****2222" in notif["message"]
            assert "urlscan-first-1111" not in str(stats)
            assert "urlscan-second-2222" not in str(stats)

            # Next, key #2 gets 401 -> all keys exhausted -> active warning + stops pivots.
            phase["exhaust_second"] = True
            res2 = client.post(
                "/api/scrape/run",
                json={"sources": ["urlscan", "pivots"], "custom_queries": ['page.title:"slot"']},
            )
            run2 = res2.json()["data"]
            assert run2["urlscan"]["status"] == "auth_error"
            assert run2["ip_pivots"]["status"] == "skipped"
            stats2 = client.get("/api/stats").json()["data"]
            assert stats2["workers"]["urlscan_health"]["ready_keys"] == 0
            assert stats2["notifications"][0]["code"] == "URLSCAN_AUTH_ERROR"
            assert "****2222" in stats2["notifications"][0]["message"]
            assert any(w["code"] == "URLSCAN_AUTH_ERROR" and w.get("is_limit") is True for w in stats2["warnings"])

            # Inbox survives simulated server restart on the same SQLite DB & marks read persistently.
            mark_resp = client.post("/api/notifications/read")
            assert mark_resp.status_code == 200
            assert mark_resp.json()["data"]["marked_read"] >= 2
    finally:
        repo.close()

    restarted_repo = Repository(cfg.db_path)
    try:
        restarted_app = create_app(cfg, repo=restarted_repo, sink=ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path))
        with TestClient(restarted_app) as restarted_client:
            restarted_stats = restarted_client.get("/api/stats").json()["data"]
            notifs = restarted_stats["notifications"]
            assert len(notifs) == 2
            assert all(isinstance(n["timestamp"], float) and n["is_read"] is True for n in notifs)
    finally:
        restarted_repo.close()


def test_hackathon_303_dossier_endpoints_quota_and_revision_flow(tmp_path: Path, monkeypatch) -> None:
    import json
    from pypdf import PdfReader

    cfg = Config(
        db_path=tmp_path / "h303.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
        team_name="Garuda Null",
        team_contact="ketua@example.com",
    )
    repo = Repository(cfg.db_path)
    sink = ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
    try:
        app = create_app(cfg, repo=repo, sink=sink)

        investigate_calls = []

        async def fake_investigate(domain: str, *, persist_db: bool = True, cluster_key_hint: str = ""):
            investigate_calls.append(domain)
            return {
                "seed_domain": "demo-slot99.cfd",
                "target_url": "https://demo-slot99.cfd/",
                "found_at": _fresh_found_at(),
                "http_status": 200,
                "http_headers": {"server": "cloudflare"},
                "page_title": "DEMO99 - Situs Slot Gacor",
                "a_records": ["104.21.44.18"],
                "ns_records": ["dana.ns.cloudflare.com"],
                "origin_ip": "103.28.14.77",
                "rdap": {"registrar": "Namecheap", "abuse_email": "abuse@namecheap.com"},
                "cluster": {"cluster_key": "fav:999", "total_domains": 4, "signal_classes": ["konten", "sertifikat"], "has_two_independent_classes": True, "members": []},
                "cluster_claim": ["mirror-demo99.cfd"],
                "payment_candidates": [{"metode": "Bank", "detail": "contoh"}],
                "ai_summary": {"ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"], "summary_id": "Portal slot Indonesia aktif.", "payment_notes": []},
                "suggested_claims": ["EVID_BASIC", "KLASTER_SIG2", "KLASTER_3"],
                "category_claim": "judol",
                "baseline_status": {"dns_active": True, "a_records": "104.21.44.18", "http_status": 200, "checked_at": "2026-12-06T09:00:00+07:00"},
            }

        monkeypatch.setattr(app.state.investigator, "investigate_domain", fake_investigate)

        with TestClient(app) as client:
            quota = client.get("/api/dossiers/quota").json()["data"]["quota"]
            assert quota["max_full_clusters"] == 4
            assert quota["max_full_submissions"] == 60

            inv = client.post("/api/dossier/investigate", json={"seed_domain": "demo-slot99.cfd"}).json()["data"]
            built = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "demo-slot99.cfd",
                    "category_claim": "judol",
                    "selected_codes": ["EVID_BASIC", "KLASTER_SIG2", "KLASTER_3", "ACT_TICKET"],
                    "abuse_tickets": [{"ticket_id": "reg1", "jalur": "Abuse registrar", "tujuan": "abuse@namecheap.com", "ref_id": "TCK-901", "status": "Terkirim"}],
                    "screenshots_b64": {
                        "main__proof": _sample_evidence_image(),
                        "abuse_ticket_reg1__proof": _sample_evidence_image(),
                    },
                    "investigation": inv,
                },
            ).json()["data"]
            sub_id = built["submission_id"]
            assert built["revision"] == 1
            assert built["capped_points"] == 9
            assert len(investigate_calls) == 1

            revision_data = client.get(f"/api/dossier/{sub_id}/revision")
            assert revision_data.status_code == 200
            revision_data = revision_data.json()["data"]
            assert revision_data["investigation"]["seed_domain"] == "demo-slot99.cfd"
            assert "deep_probes" not in revision_data["investigation"]
            assert {"EVID_BASIC", "KLASTER_SIG2", "KLASTER_3", "ACT_TICKET"}.issubset(
                set(revision_data["claims_codes"])
            )
            assert revision_data["abuse_tickets"][0]["ref_id"] == "TCK-901"

            claims_dl = client.get(f"/api/dossier/{sub_id}/claims.json")
            assert claims_dl.status_code == 200
            claims_obj = json.loads(claims_dl.text)
            assert claims_obj["claims"][-1]["ref_id"] == "TCK-901"
            assert "imported_cluster" not in claims_obj

            pdf_dl = client.get(f"/api/dossier/{sub_id}/dossier.pdf")
            assert pdf_dl.status_code == 200
            reader = PdfReader(str(tmp_path / "dossiers" / f"{sub_id}_demo-slot99.cfd" / "dossier.pdf"))
            assert "demo-slot99.cfd" in reader.pages[0].extract_text()

            mark = client.post(f"/api/dossier/{sub_id}/mark-submitted").json()["data"]
            assert mark["quota"]["submitted_count"] == 1
            assert mark["quota"]["full_clusters_used"] == 1
            assert mark["quota"]["cooldown_remaining_s"] > 0

            # Revision v2 succeeds cleanly on submitted dossier without resetting submitted_at.
            rev2 = client.post(
                "/api/dossier/build",
                json={
                    "submission_id": sub_id,
                    "seed_domain": "demo-slot99.cfd",
                    "category_claim": "judol",
                    "selected_codes": ["EVID_BASIC", "KLASTER_SIG2", "KLASTER_3", "PAY_BANK", "ACT_ACK"],
                    "abuse_tickets": [{"ticket_id": "reg1", "jalur": "Abuse registrar", "tujuan": "abuse@namecheap.com", "ref_id": "TCK-901", "status": "Dibalas"}],
                },
            ).json()["data"]
            assert rev2["revision"] == 2
            assert rev2["capped_points"] == 14
            assert rev2["guard"]["ok"] is True
            assert len(investigate_calls) == 1  # Revisi memakai investigasi tersimpan, tanpa investigasi ulang.
            revised_detail = client.get(f"/api/dossier/{sub_id}/revision").json()["data"]
            assert revised_detail["investigation"]["found_at"] == revision_data["investigation"]["found_at"]
            assert {"EVID_BASIC", "KLASTER_SIG2", "KLASTER_3", "PAY_BANK", "ACT_ACK"}.issubset(
                set(revised_detail["claims_codes"])
            )
            assert "ACT_TICKET" not in revised_detail["claims_codes"]  # ACT_ACK adalah milestone lebih tinggi.

            # Pre-Flight Guard blocks missing ref_id for ACT_* and dropped claims on revision.
            bad_ref = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "baru-tanpa-tiket.cfd",
                    "category_claim": "judol",
                    "selected_codes": ["ACT_TICKET"],
                    "investigation": {"seed_domain": "baru-tanpa-tiket.cfd", "found_at": _fresh_found_at()},
                },
            )
            assert bad_ref.status_code == 400
            assert "ref_id" in bad_ref.json()["detail"]

            missing_found_at = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "tanpa-waktu.cfd",
                    "selected_codes": ["EVID_ACTIVE"],
                    "investigation": {"seed_domain": "tanpa-waktu.cfd"},
                },
            )
            assert missing_found_at.status_code == 400
            assert "found_at" in missing_found_at.json()["detail"]

            dropped_claim = client.post(
                "/api/dossier/build",
                json={
                    "submission_id": sub_id,
                    "seed_domain": "demo-slot99.cfd",
                    "category_claim": "judol",
                    "selected_codes": ["EVID_BASIC", "ACT_ACK"],
                },
            )
            assert dropped_claim.status_code == 400
            assert "versi sebelumnya" in dropped_claim.json()["detail"]

            multirail_tickets = [
                {"ticket_id": "reg-a", "jalur": "Abuse registrar", "tujuan": "abuse@registrar.example", "ref_id": "REG-1", "status": "Terkirim"},
                {"ticket_id": "host-a", "jalur": "Abuse hosting", "tujuan": "abuse@hosting.example", "ref_id": "HOST-1", "status": "Dibalas"},
            ]
            one_channel = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "same-channel.cfd",
                    "investigation": {"seed_domain": "same-channel.cfd", "found_at": _fresh_found_at()},
                    "selected_codes": ["EVID_BASIC", "ACT_MULTIRAIL"],
                    "abuse_tickets": [
                        multirail_tickets[0],
                        {**multirail_tickets[1], "jalur": "Registrar abuse", "ticket_id": "reg-b"},
                    ],
                    "screenshots_b64": {
                        "main__proof": _sample_evidence_image(),
                        "abuse_ticket_reg-a__sent": _sample_evidence_image(),
                        "abuse_ticket_reg-b__sent": _sample_evidence_image(),
                    },
                },
            )
            assert one_channel.status_code == 400
            assert "dua jalur berbeda" in one_channel.json()["detail"]

            multirail = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "multi-rail.cfd",
                    "investigation": {"seed_domain": "multi-rail.cfd", "found_at": _fresh_found_at()},
                    "selected_codes": ["EVID_BASIC", "ACT_MULTIRAIL"],
                    "abuse_tickets": multirail_tickets,
                    "screenshots_b64": {
                        "main__proof": _sample_evidence_image(),
                        "abuse_ticket_reg-a__sent": _sample_evidence_image(),
                        "abuse_ticket_host-a__reply": _sample_evidence_image(),
                    },
                },
            )
            assert multirail.status_code == 200
            multi_id = multirail.json()["data"]["submission_id"]
            multi_claims = client.get(f"/api/dossier/{multi_id}/claims.json").json()
            assert multi_claims["found_at"]
            assert multi_claims["ai_used"] == ["Tidak tercatat"]
            assert multi_claims["generated_at"]

            ack = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "ack-reference.cfd",
                    "investigation": {
                        "seed_domain": "ack-reference.cfd",
                        "found_at": _fresh_found_at(),
                    },
                    "selected_codes": ["EVID_BASIC", "ACT_ACK"],
                    "abuse_tickets": [
                        {"ticket_id": "reg-open", "jalur": "Abuse registrar", "ref_id": "REG-OPEN", "status": "Terkirim"},
                        {"ticket_id": "host-reply", "jalur": "Abuse hosting", "ref_id": "HOST-REPLY", "status": "Dibalas"},
                    ],
                    "screenshots_b64": {
                        "main__proof": _sample_evidence_image(),
                        "abuse_ticket_host-reply__reply": _sample_evidence_image(),
                    },
                },
            )
            assert ack.status_code == 200
            ack_id = ack.json()["data"]["submission_id"]
            ack_claims = client.get(f"/api/dossier/{ack_id}/claims.json").json()["claims"]
            assert next(item for item in ack_claims if item["item_code"] == "ACT_ACK")["ref_id"] == "HOST-REPLY"

            multi_revision = client.post(
                "/api/dossier/build",
                json={
                    "submission_id": multi_id,
                    "seed_domain": "multi-rail.cfd",
                    "selected_codes": ["EVID_BASIC", "ACT_MULTIRAIL"],
                    "abuse_tickets": [{**multirail_tickets[0], "status": "Dibalas"}],
                },
            )
            assert multi_revision.status_code == 200
            multi_rows = client.get("/api/dossiers").json()["data"]["items"]
            revised_multi = next(row for row in multi_rows if row["submission_id"] == multi_id)
            assert len(revised_multi["abuse_tickets"]) == 2
            assert revised_multi["abuse_tickets"][0]["status"] == "Dibalas"
            assert revised_multi["abuse_tickets"][1]["ticket_id"] == "host-a"

            quota_resp = client.get("/api/dossiers/quota").json()["data"]
            assert "env_guard" in quota_resp
            listed = client.get("/api/dossiers").json()["data"]["items"]
            assert "claims_codes" in listed[0]
            assert "screenshot_slots" in listed[0]
    finally:
        repo.close()


def test_cluster_import_persists_and_can_be_saved_to_dossier(tmp_path: Path, monkeypatch) -> None:
    from datetime import datetime, timezone

    db_path = tmp_path / "import.db"
    cfg = Config(
        db_path=db_path,
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
    )
    repo = Repository(db_path)
    sink = ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
    calls: list[tuple[str, bool, str]] = []
    try:
        app = create_app(cfg, repo=repo, sink=sink)

        async def fake_investigate(domain: str, *, persist_db: bool = True, cluster_key_hint: str = ""):
            calls.append((domain, persist_db, cluster_key_hint))
            imported = app.state.investigator.get_imported_clusters()[0]
            return {
                "seed_domain": domain,
                "target_url": f"https://{domain}/",
                "found_at": datetime.now(timezone.utc).isoformat(),
                "persist_db": persist_db,
                "investigation_mode": "standard" if persist_db else "read_only_test",
                "imported_cluster": {
                    "cluster_key": imported["cluster_key"],
                    "brand": imported["brand"],
                    "sheet_name": imported["sheet_name"],
                    "source_filename": imported["source_filename"],
                    "member_count": imported["domain_count"],
                    "member_domains_sample": imported["sample_domains"],
                    "members_independently_verified": False,
                    "peer_probe_performed": False,
                },
                "cluster": {
                    "cluster_key": f"seed:{domain}",
                    "total_domains": 1,
                    "signal_classes": [],
                    "has_two_independent_classes": False,
                    "members": [],
                },
                "cluster_claim": [],
                "suggested_claims": ["EVID_ACTIVE"],
                "category_claim": "judol",
                "ai_summary": {"ai_used": [], "summary_id": "Ringkasan fixture"},
            }

        monkeypatch.setattr(app.state.investigator, "investigate_domain", fake_investigate)
        csv_bytes = (
            "main_domain,brand_klaster,skor_ilegal,status_http\n"
            "bola88alpha.com,BOLA88,95,200\n"
            "bola88beta.com,BOLA88,90,200\n"
        ).encode()
        with TestClient(app) as client:
            imported_resp = client.post(
                "/api/clusters/import",
                json={
                    "filename": "team.csv",
                    "content_b64": base64.b64encode(csv_bytes).decode("ascii"),
                },
            )
            assert imported_resp.status_code == 200
            cluster = imported_resp.json()["data"]["clusters"][0]
            assert cluster["domain_count"] == 2
            assert cluster["source_filename"] == "team.csv"
            listed = client.get("/api/clusters").json()["data"]["items"]
            assert listed[0]["source"] == "imported"
            assert listed[0]["domains"] == ["bola88alpha.com", "bola88beta.com"]

            restarted_repo = Repository(db_path)
            try:
                assert restarted_repo.list_imported_clusters()[0]["cluster_key"] == cluster["cluster_key"]
                assert len(restarted_repo.list_imported_clusters()[0]["member_records"]) == 2
            finally:
                restarted_repo.close()

            investigate = client.post(
                "/api/dossier/investigate",
                json={
                    "seed_domain": "bola88alpha.com",
                    "persist_db": True,
                    "cluster_key": cluster["cluster_key"],
                },
            )
            assert investigate.status_code == 200
            inv = investigate.json()["data"]
            assert calls == [("bola88alpha.com", True, cluster["cluster_key"])]
            assert inv["persist_db"] is True
            assert inv["imported_cluster"]["members_independently_verified"] is False
            assert inv["imported_cluster"]["peer_probe_performed"] is False

            built = client.post(
                "/api/dossier/build",
                json={
                    "seed_domain": "bola88alpha.com",
                    "selected_codes": ["EVID_ACTIVE"],
                    "investigation": inv,
                },
            )
            assert built.status_code == 200, built.text
            sub_id = built.json()["data"]["submission_id"]
            dossier = repo.get_dossier(sub_id)
            assert dossier is not None
            assert dossier["cluster_key"] == cluster["cluster_key"]
            assert dossier["claims_payload"]["imported_cluster"]["source_filename"] == "team.csv"
            assert dossier["claims_payload"]["imported_cluster"]["members_independently_verified"] is False
            pdf_text = Path(dossier["pdf_path"]).read_bytes()
            assert pdf_text.startswith(b"%PDF")
            claims = client.get(f"/api/dossier/{sub_id}/claims.json").json()
            assert claims["imported_cluster"]["member_count"] == 2

            cleared = client.delete("/api/clusters/import")
            assert cleared.status_code == 200
            assert cleared.json()["data"]["cleared_clusters"] == 1
            assert client.get("/api/clusters").json()["data"]["items"] == []

        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM imported_clusters").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM imported_cluster_members").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM dossiers").fetchone()[0] == 1
    finally:
        repo.close()

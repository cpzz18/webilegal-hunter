"""End-to-end HTTP API contract tests for the personal scraper with single-CSV sink & optional Sheets."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from judol_hunter.ai_judge import MultiProviderAIJudge
from judol_hunter.app import create_app
from judol_hunter.canonical import normalize_url
from judol_hunter.config import AIProviderConfig, Config
from judol_hunter.csv_sink import ReadyFileSink
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord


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

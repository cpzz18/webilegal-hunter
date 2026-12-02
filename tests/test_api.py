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
            assert "IMPHNEN" not in page.text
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

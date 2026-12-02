"""Tests for single-CSV pre-check sink, dedup, backfill, and optional 4-sheet sync."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from judol_hunter.canonical import normalize_url
from judol_hunter.csv_sink import CSV_HEADER, ReadyFileSink, to_gsheet_csv_url
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord


def test_to_gsheet_csv_url_conversion() -> None:
    assert (
        to_gsheet_csv_url("https://docs.google.com/spreadsheets/d/1AbCdEf123/edit?usp=sharing")
        == "https://docs.google.com/spreadsheets/d/1AbCdEf123/export?format=csv"
    )
    assert (
        to_gsheet_csv_url("https://docs.google.com/spreadsheets/d/1AbCdEf123/edit#gid=9988")
        == "https://docs.google.com/spreadsheets/d/1AbCdEf123/export?format=csv&gid=9988"
    )
    assert to_gsheet_csv_url("https://example.com/custom.csv") == "https://example.com/custom.csv"


def test_local_csv_precheck_dedup_and_no_evidence_bloat(tmp_path: Path) -> None:
    csv_path = tmp_path / "ready_links.csv"
    csv_path.write_text(
        ",".join(CSV_HEADER)
        + "\nhttps://sudahada.cfd,sudahada.cfd,judol,90,urlscan,Sudah Ada,2026-12-02T00:00:00Z\n",
        encoding="utf-8-sig",
    )

    db_path = tmp_path / "test.db"
    repo = Repository(db_path)
    try:
        sink = ReadyFileSink(csv_path)
        assert sink.has_key("sudahada.cfd")
        assert sink.count() == 1
        # Attempting to append canonical duplicate must be skipped.
        assert not sink.append_if_new("https://www.SUDAHADA.cfd/", "sudahada.cfd", "judol", 90, "urlscan")

        # Insert 1 new queued record and verify backfill writes to CSV with 0 evidence bloat.
        repo.insert_seeds([CandidateSeed(canonical=normalize_url("https://barugacor.cfd"), source="urlscan")])
        cid = repo.fetch_pending_verification(10)[0]["id"]
        repo.save_verification(
            VerificationRecord(
                candidate_id=cid,
                status="queued",
                category="judol",
                heuristic_score=95,
                ai_confidence=0.99,
                priority_score=100.0,
                origin_ip="103.10.10.10",
                judge_reason="fast-track",
                final_url="https://barugacor.cfd",
                http_status=200,
                page_title="Baru Gacor",
                matched_signals=["judol:slot_gacor"],
                html_excerpt="",
            )
        )

        res = sink.backfill_from_repo(repo)
        assert res["appended"] == 1
        assert "barugacor.cfd" in csv_path.read_text(encoding="utf-8-sig")

        with repo._read_conn() as conn:
            ev_count = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            assert ev_count == 0
        ready = repo.list_ready_candidates()
        assert len(ready) == 1
        assert ready[0]["page_title"] == "Baru Gacor"
        assert repo.get_candidate_ips_for_pivot() == ["103.10.10.10"]
        assert "https://barugacor.cfd" in sink.txt_path.read_text(encoding="utf-8")
    finally:
        repo.close()


def test_txt_chunked_blank_line_every_20_links_across_restart(tmp_path: Path) -> None:
    csv_path = tmp_path / "ready_links.csv"
    txt_path = tmp_path / "ready_links.txt"
    sink = ReadyFileSink(csv_path, txt_path)

    for i in range(1, 21):
        assert sink.append_if_new(f"https://gacor{i}.cfd", f"gacor{i}.cfd", "judol", 90, "urlscan")

    # Simulate resuming scraping in a fresh process: link #21 must insert a single blank line first.
    resumed_sink = ReadyFileSink(csv_path, txt_path)
    assert resumed_sink.count() == 20
    for i in range(21, 46):
        assert resumed_sink.append_if_new(f"https://gacor{i}.cfd", f"gacor{i}.cfd", "judol", 90, "urlscan")

    raw_text = txt_path.read_text(encoding="utf-8")
    lines = raw_text.splitlines()
    # 45 URLs + 2 blank separator lines = 47 lines; blank lines at 0-based index 20 and 41.
    assert len(lines) == 47
    assert lines[19] == "https://gacor20.cfd"
    assert lines[20] == ""
    assert lines[21] == "https://gacor21.cfd"
    assert lines[40] == "https://gacor40.cfd"
    assert lines[41] == ""
    assert lines[42] == "https://gacor41.cfd"
    blocks = [block.splitlines() for block in raw_text.strip().split("\n\n")]
    assert [len(b) for b in blocks] == [20, 20, 5]


def test_external_file_change_reloads_seen_keys_and_records_warning(tmp_path: Path) -> None:
    csv_path = tmp_path / "ready_links.csv"
    txt_path = tmp_path / "ready_links.txt"
    sink = ReadyFileSink(csv_path, txt_path)
    assert sink.append_if_new("https://removed.cfd", "removed.cfd", "judol", 90, "test")

    csv_path.write_text(",".join(CSV_HEADER) + "\n", encoding="utf-8-sig")
    txt_path.write_text("", encoding="utf-8")
    assert sink.count() == 0
    assert not sink.has_key("removed.cfd")
    assert len(sink.invalidation_events) == 1
    assert sink.invalidation_events[0]["code"] == "CACHE_EXTERNAL_CHANGE"


def test_remove_keys_rewrites_csv_txt_and_keeps_twenty_link_chunks(tmp_path: Path) -> None:
    csv_path = tmp_path / "ready_links.csv"
    txt_path = tmp_path / "ready_links.txt"
    sink = ReadyFileSink(csv_path, txt_path)
    for i in range(1, 22):
        assert sink.append_if_new(f"https://gacor{i}.cfd", f"gacor{i}.cfd", "judol", 90, "test")

    assert sink.remove_keys({"gacor1.cfd"}) == 1
    assert not sink.has_key("gacor1.cfd")
    assert sink.count() == 20
    assert "gacor1.cfd" not in csv_path.read_text(encoding="utf-8-sig")
    assert "https://gacor1.cfd" not in txt_path.read_text(encoding="utf-8")
    assert "" not in txt_path.read_text(encoding="utf-8").splitlines()

    assert sink.append_if_new("https://gacor22.cfd", "gacor22.cfd", "judol", 90, "test")
    lines = txt_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 22
    assert lines[19] == "https://gacor21.cfd"
    assert lines[20] == ""
    assert lines[21] == "https://gacor22.cfd"


def test_optional_4_sheets_sync_empty_vs_populated(tmp_path: Path, monkeypatch) -> None:
    repo = Repository(tmp_path / "sheets.db")
    sink = ReadyFileSink(tmp_path / "ready.csv")
    try:
        # Empty list must stay 100% local with zero network requests.
        res_empty = asyncio.run(sink.sync_optional_sheets([], repo))
        assert res_empty["synced_sheets"] == 0

        async def fake_get(self, url, **kwargs):
            req = httpx.Request("GET", url)
            if "sheet1" in url:
                return httpx.Response(200, text="url\nhttps://dari-teman-1.cfd\n", request=req)
            if "sheet2" in url:
                return httpx.Response(200, text="https://dari-teman-2.xyz\n", request=req)
            return httpx.Response(200, text="dari-teman-3.site\n", request=req)

        monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

        sheet_links = [
            "https://docs.google.com/spreadsheets/d/sheet1/edit",
            "https://docs.google.com/spreadsheets/d/sheet2/edit",
            "https://docs.google.com/spreadsheets/d/sheet3/edit",
            "https://docs.google.com/spreadsheets/d/sheet4/edit",
        ]
        res = asyncio.run(sink.sync_optional_sheets(sheet_links, repo))
        assert res["synced_sheets"] == 4
        assert sink.has_key("dari-teman-1.cfd")
        assert sink.has_key("dari-teman-2.xyz")
        assert sink.has_key("dari-teman-3.site")
        assert not sink.append_if_new("https://dari-teman-1.cfd", "dari-teman-1.cfd", "judol", 90, "urlscan")
    finally:
        repo.close()

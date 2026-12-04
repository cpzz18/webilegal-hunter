"""Unit & CLI tests for multi-format scraping data merger (.xlsx, .csv, .txt, .json, .db)."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from judol_hunter import cli
from judol_hunter.canonical import normalize_url
from judol_hunter.config import load_config
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord
from judol_hunter.services.merger import merge_scraping_sources


def _build_sample_xlsx(path: Path) -> None:
    """Create a minimal valid OOXML .xlsx with sharedStrings, inlineStr, 2 sheets, and external hyperlink."""
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">'
        "<si><t>https://xlsx-slot1.cfd/daftar</t></si>"
        "<si><r><t>https://</t></r><r><t>xlsx-rich2.xyz</t></r></si>"
        "</sst>"
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>1</v></c></row>'
        '<row r="3"><c r="A3" t="inlineStr"><is><t>togel-inline3.sbs</t></is></c></row>'
        '<row r="4"><c r="A4" t="s"><v>0</v></c></row>'
        "</sheetData>"
        '<hyperlinks><hyperlink ref="A5" r:id="rId1"/></hyperlinks>'
        "</worksheet>"
    )
    sheet1_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        'Target="https://xlsx-hyperlink4.vip/promo" TargetMode="External"/>'
        "</Relationships>"
    )
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="inlineStr"><is><t>https://www.komdigi.go.id/aman</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>https://xlsx-sheet2.top</t></is></c></row>'
        "</sheetData>"
        "</worksheet>"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        zf.writestr("xl/worksheets/_rels/sheet1.xml.rels", sheet1_rels)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml)


def test_merge_xlsx_pre_db_dedup_and_dry_run(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "main.db")
    try:
        # Existing rows in main DB across queued + excluded must all block re-insertion.
        repo.insert_seeds(
            [
                CandidateSeed(canonical=normalize_url("http://www.xlsx-slot1.cfd/daftar/"), source="urlscan"),
                CandidateSeed(canonical=normalize_url("https://xlsx-inline-excluded.xyz"), source="manual"),
            ]
        )
        repo.exclude_urls([normalize_url("https://xlsx-sheet2.top")])

        xlsx_path = tmp_path / "teman.xlsx"
        _build_sample_xlsx(xlsx_path)

        dry = merge_scraping_sources(repo, [xlsx_path], dry_run=True)
        assert dry["files_processed"] == 1
        assert dry["duplicate_in_input"] == 1  # row 4 repeats xlsx-slot1.cfd
        assert dry["duplicate_in_db"] == 2  # xlsx-slot1.cfd + excluded xlsx-sheet2.top
        assert dry["invalid_or_protected"] == 1  # komdigi.go.id protected
        assert dry["unique_new_count"] == 3  # rich2, inline3, hyperlink4
        assert dry["inserted"] == 0
        assert repo.get_stats()["total_candidates"] == 3  # untouched by dry-run

        export_path = tmp_path / "only_new.txt"
        real = merge_scraping_sources(repo, [xlsx_path], export_new_path=export_path)
        assert real["inserted"] == 3
        exported = export_path.read_text(encoding="utf-8")
        assert "https://xlsx-rich2.xyz" in exported
        assert "https://togel-inline3.sbs" in exported
        assert "https://xlsx-hyperlink4.vip/promo" in exported
        assert "xlsx-slot1.cfd" not in exported

        # Running the exact same merge again yields 0 new inserts.
        second = merge_scraping_sources(repo, [xlsx_path])
        assert second["inserted"] == 0
        assert second["duplicate_in_db"] == 5
    finally:
        repo.close()


def test_merge_folder_mixed_formats_sqlite_and_dedup_root(tmp_path: Path) -> None:
    main_db = tmp_path / "hunter.db"
    repo = Repository(main_db)
    friend_dir = tmp_path / "friend_batch"
    friend_dir.mkdir()
    try:
        repo.insert_seeds([CandidateSeed(canonical=normalize_url("https://sudah-ada.cfd"), source="urlscan")])
        repo.upsert_domain_fingerprint(
            root_domain="sudah-ada.cfd",
            submit_url="https://sudah-ada.cfd/",
            favicon_mmh3=123456,
            trackers=["G-LOCAL1"],
            san_domains=[],
            ns_pair="ns1.local.com",
            origin_ip="10.0.0.1",
        )

        # CSV, TXT, JSON, JSONL
        (friend_dir / "urls.csv").write_text(
            "url,note\nhttps://sub1.baru-root.cfd/a,slot\nhttps://sub2.baru-root.cfd/b,slot\n",
            encoding="utf-8",
        )
        (friend_dir / "notes.txt").write_text(
            "Coba cek https://txt-baru1.xyz dan http://WWW.SUDAH-ADA.CFD/\n",
            encoding="utf-8",
        )
        (friend_dir / "pack.json").write_text(
            json.dumps({"items": [{"url": "https://json-baru1.vip"}, {"url": "https://txt-baru1.xyz"}]}),
            encoding="utf-8",
        )
        (friend_dir / "stream.jsonl").write_text(
            '{"domain":"jsonl-baru1.sbs"}\n{"domain":"jsonl-baru2.sbs"}\n',
            encoding="utf-8",
        )

        # Friend's hunter.db with queued, rejected_local, and fingerprints
        friend_db_path = friend_dir / "friend_hunter.db"
        friend_repo = Repository(friend_db_path)
        try:
            friend_repo.insert_seeds(
                [
                    CandidateSeed(canonical=normalize_url("https://db-queued1.top"), source="urlscan"),
                    CandidateSeed(canonical=normalize_url("https://db-dead.top"), source="urlscan"),
                ]
            )
            pending = friend_repo.fetch_pending_verification(10)
            for row in pending:
                st = "queued" if "db-queued1" in row["submit_url"] else "rejected_local"
                friend_repo.save_verification(
                    VerificationRecord(
                        candidate_id=row["id"],
                        status=st,
                        category="judol",
                        heuristic_score=80,
                        ai_confidence=0.9,
                        priority_score=80.0,
                        origin_ip="1.2.3.4",
                        judge_reason="friend",
                        final_url=row["submit_url"],
                        http_status=200,
                        page_title="Slot",
                        matched_signals=[],
                        html_excerpt="",
                    )
                )
            friend_repo.upsert_domain_fingerprint(
                root_domain="sudah-ada.cfd",
                submit_url="https://sudah-ada.cfd/friend",
                favicon_mmh3=999999,
                trackers=["G-FRIEND"],
                san_domains=[],
                ns_pair="ns1.friend.com",
                origin_ip="192.0.2.9",
            )
            friend_repo.upsert_domain_fingerprint(
                root_domain="db-queued1.top",
                submit_url="https://db-queued1.top/",
                favicon_mmh3=-987654,
                trackers=["G-TEST99"],
                san_domains=[],
                ns_pair="ns1.test.com",
                origin_ip="203.0.113.5",
            )
        finally:
            friend_repo.close()

        res = merge_scraping_sources(repo, [friend_dir], dedup_root=True)
        # sub2.baru-root.cfd is dropped by dedup_root=True; db-dead.top was rejected_local in friend DB.
        assert res["files_processed"] == 5
        assert res["inserted"] == 6  # baru-root (1), txt-baru1, json-baru1, jsonl-baru1, jsonl-baru2, db-queued1
        assert res["fingerprints_merged"] == 1

        # Verify db-queued1 got priority boost and fingerprint preserved local non-overwrite.
        with repo._read_conn() as conn:
            q_row = conn.execute(
                "SELECT priority_score, source FROM candidates WHERE canonical_key = 'db-queued1.top'"
            ).fetchone()
            assert q_row is not None
            assert float(q_row["priority_score"]) == 15.0
            assert q_row["source"] == "team_merge"
            local_fp = conn.execute(
                "SELECT favicon_mmh3, origin_ip FROM domain_fingerprints WHERE root_domain = 'sudah-ada.cfd'"
            ).fetchone()
            assert int(local_fp["favicon_mmh3"]) == 123456
            assert local_fp["origin_ip"] == "10.0.0.1"
            merged_fp = conn.execute(
                "SELECT favicon_mmh3 FROM domain_fingerprints WHERE root_domain = 'db-queued1.top'"
            ).fetchone()
            assert int(merged_fp["favicon_mmh3"]) == -987654
    finally:
        repo.close()


def test_cli_merge_command_end_to_end(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("HUNTER_DB_PATH", str(tmp_path / "cli_merge.db"))
    monkeypatch.setenv("HUNTER_READY_CSV_PATH", str(tmp_path / "ready.csv"))
    monkeypatch.setenv("HUNTER_READY_TXT_PATH", str(tmp_path / "ready.txt"))

    xlsx = tmp_path / "cli.xlsx"
    _build_sample_xlsx(xlsx)
    rc = cli.main(["merge", str(xlsx), "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "DRY-RUN" in out
    assert "Siap masuk ke DB       : 5" in out

    rc2 = cli.main(["merge", str(xlsx)])
    assert rc2 == 0
    cfg = load_config()
    check_repo = Repository(cfg.db_path)
    try:
        assert check_repo.count_discovered() == 5
    finally:
        check_repo.close()

"""Concurrency and integrity tests for SQLite WAL repository, pop/undo, and origin IP storage."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from judol_hunter.canonical import normalize_url
from judol_hunter.repository import CandidateSeed, Repository, VerificationRecord


def _make_seed(domain: str, prio: float = 0.0) -> CandidateSeed:
    canon = normalize_url(domain)
    assert canon.ok
    return CandidateSeed(canonical=canon, source="test", priority_boost=prio)


def _save_item(repo: Repository, cid: int, status: str, score: int, prio: float, origin_ip: str = "103.10.10.10") -> None:
    repo.save_verification(
        VerificationRecord(
            candidate_id=cid,
            status=status,
            category="judol",
            heuristic_score=score,
            ai_confidence=0.95 if status == "queued" else 0.0,
            priority_score=prio,
            origin_ip=origin_ip,
            judge_reason="test",
            final_url="https://example.com",
            http_status=200,
            page_title="Slot Test",
            matched_signals=["slot", "qris"],
            html_excerpt="sample" if status == "needs_ai" else "",
        )
    )


def test_insert_seeds_deduplicates_across_variants(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "test.db")
    try:
        res = repo.insert_seeds(
            [
                _make_seed("https://www.SlotGacor.id/?utm=1"),
                _make_seed("http://slotgacor.id/#promo"),
                _make_seed("slotgacor.id/"),
                _make_seed("m.slotgacor.id"),
            ]
        )
        assert res["inserted"] == 2
        assert res["duplicates"] == 2
    finally:
        repo.close()


def test_concurrent_pop_batch_has_zero_overlap_and_undo_restores(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "race.db")
    try:
        seeds = [_make_seed(f"site{i}.cfd", prio=float(i)) for i in range(100)]
        repo.insert_seeds(seeds)
        pending = repo.fetch_pending_verification(limit=100)
        assert len(pending) == 100
        for item in pending:
            _save_item(repo, item["id"], "queued", 90, float(item["id"]))

        with ThreadPoolExecutor(max_workers=4) as pool:
            batches = list(pool.map(lambda _: repo.pop_batch_for_submit(limit=20), range(4)))

        popped_ids = [it["id"] for batch in batches for it in batch]
        assert len(popped_ids) == 80
        assert len(set(popped_ids)) == 80

        first_ids = [it["id"] for it in batches[0]]
        assert repo.undo_batch(first_ids) == 20
        assert len(repo.list_ready_candidates(limit=100)) == 40
    finally:
        repo.close()


def test_origin_ip_pivots_preserved_without_evidence_rows(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "ip.db")
    try:
        repo.insert_seeds([_make_seed("mirror1.cfd"), _make_seed("mirror2.cfd")])
        for item in repo.fetch_pending_verification(10):
            _save_item(repo, item["id"], "queued", 88, 90.0, origin_ip="103.55.66.77")

        with repo._read_conn() as conn:
            assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0
        assert repo.get_candidate_ips_for_pivot() == ["103.55.66.77"]
    finally:
        repo.close()


def test_stats_cache_invalidates_post_commit_and_indexes_avoid_temp_btree(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "perf.db")
    try:
        s1 = repo.get_stats()
        s2 = repo.get_stats()
        assert s1 is s2  # served from 2s TTL in-memory cache

        repo.insert_seeds([_make_seed("cepat88.cfd")])
        s3 = repo.get_stats()
        assert s3 is not s1  # invalidated automatically post-commit
        assert s3["total_candidates"] == 1

        with repo._read_conn() as conn:
            p_latest = conn.execute(
                "EXPLAIN QUERY PLAN SELECT id FROM candidates WHERE status = 'queued' ORDER BY verified_at DESC, id DESC LIMIT 8"
            ).fetchall()
            p_ai = conn.execute(
                "EXPLAIN QUERY PLAN SELECT id FROM candidates WHERE status = 'needs_ai' ORDER BY updated_at ASC, heuristic_score DESC, id ASC LIMIT 10"
            ).fetchall()
            p_source = conn.execute(
                "EXPLAIN QUERY PLAN SELECT source, COUNT(*), SUM(CASE WHEN status IN ('queued','submitted') THEN 1 ELSE 0 END) FROM candidates GROUP BY source"
            ).fetchall()
            p_cat = conn.execute(
                "EXPLAIN QUERY PLAN SELECT category, COUNT(*) FROM candidates WHERE status IN ('queued','submitted') GROUP BY category"
            ).fetchall()
        plans_no_temp = [str(dict(r)) for r in [*p_latest, *p_ai, *p_source]]
        assert not any("TEMP B-TREE" in line for line in plans_no_temp)
        assert all("COVERING INDEX" in line or "INDEX" in line for line in plans_no_temp)
        assert any("COVERING INDEX" in str(dict(r)) for r in p_cat)
    finally:
        repo.close()


def test_prune_snowball_backlog_preserves_ready_and_submitted_rows(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "prune.db")
    try:
        ready_seed = CandidateSeed(canonical=normalize_url("https://ready88.cfd"), source="urlscan")
        bio_snow = CandidateSeed(canonical=normalize_url("https://heylink.me/spam1"), source="snowball")
        dom_a1 = CandidateSeed(canonical=normalize_url("https://spamdom.cfd/a"), source="snowball")
        dom_a2 = CandidateSeed(canonical=normalize_url("https://spamdom.cfd/b"), source="snowball")
        manual_pending = CandidateSeed(canonical=normalize_url("https://manual99.cfd"), source="manual_seed")
        repo.insert_seeds([ready_seed, bio_snow, dom_a1, dom_a2, manual_pending])

        # Mark first row as queued (ready).
        pending = repo.fetch_pending_verification(1)
        _save_item(repo, pending[0]["id"], "queued", 92, 95.0)
        assert repo.count_discovered() == 4

        dry = repo.prune_snowball_backlog(max_per_domain=1, dry_run=True)
        assert dry["total_snowball_discovered"] == 3
        assert dry["would_remove"] == 2
        assert dry["removed"] == 0
        assert repo.count_discovered() == 4

        pruned = repo.prune_snowball_backlog(max_per_domain=1, dry_run=False)
        assert pruned["removed"] == 2
        assert repo.count_discovered() == 2

        cleared = repo.prune_snowball_backlog(all_snowball=True, dry_run=False)
        assert cleared["removed"] == 1
        assert repo.count_discovered() == 1
        assert repo.get_stats()["by_status"].get("queued") == 1
    finally:
        repo.close()


def test_notification_inbox_persists_with_timestamps_limit_and_read_state(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "notif.db")
    try:
        for i in range(105):
            repo.add_notification(
                code="URLSCAN_RATE_LIMIT" if i % 2 else "AI_RATE_LIMIT",
                level="warning",
                title=f"Event #{i}",
                message=f"Msg {i}",
                source="urlscan" if i % 2 else "ai",
                created_at=1_700_000_000.0 + i,
            )

        listed = repo.list_notifications(limit=100)
        assert len(listed) == 100
        assert listed[0]["title"] == "Event #104"
        assert listed[0]["timestamp"] == 1_700_000_104.0
        assert listed[0]["is_read"] is False

        marked = repo.mark_notifications_read()
        assert marked == 100
        assert all(item["is_read"] is True for item in repo.list_notifications(limit=20))
    finally:
        repo.close()


def test_imported_clusters_and_members_persist_replace_and_delete(tmp_path: Path) -> None:
    db_path = tmp_path / "imports.db"
    repo = Repository(db_path)
    cluster = {
        "cluster_key": "import:team:brand",
        "brand": "Brand A",
        "sheet_name": "Klaster A",
        "label": "Brand A (Klaster A)",
        "seed_domain": "seed.example",
        "source_filename": "team.csv",
        "curated": True,
        "domain_count": 2,
        "domains": ["seed.example", "peer.example", "seed.example"],
        "member_records": [
            {"domain": "seed.example", "score": 90, "http_status": 200},
            {"domain": "peer.example", "score": 80, "http_status": 200},
        ],
        "signal_classes": ["konten"],
        "favicon_mmh3": 123,
        "trackers": ["G-TEST"],
    }
    try:
        assert repo.replace_imported_clusters([cluster]) == 1
        stored = repo.list_imported_clusters()
        assert len(stored) == 1
        assert stored[0]["source"] == "imported"
        assert stored[0]["persist_db"] is True
        assert stored[0]["source_filename"] == "team.csv"
        assert stored[0]["domains"] == ["seed.example", "peer.example"]
        assert stored[0]["member_records"][1]["score"] == 80
    finally:
        repo.close()

    restarted = Repository(db_path)
    try:
        assert len(restarted.list_imported_clusters()) == 1
        replacement = {**cluster, "cluster_key": "import:replacement", "brand": "Replacement"}
        assert restarted.replace_imported_clusters([replacement]) == 1
        assert [item["cluster_key"] for item in restarted.list_imported_clusters()] == ["import:replacement"]
        assert restarted.delete_imported_clusters() == 1
        assert restarted.list_imported_clusters() == []
        with restarted._read_conn() as conn:
            assert conn.execute("SELECT COUNT(*) FROM imported_cluster_members").fetchone()[0] == 0
    finally:
        restarted.close()

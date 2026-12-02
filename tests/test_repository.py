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
        assert not any("TEMP B-TREE" in str(dict(r)) for r in [*p_latest, *p_ai])
    finally:
        repo.close()

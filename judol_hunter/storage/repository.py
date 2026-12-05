"""Thread-safe SQLite WAL repository with partial indexes and post-commit invalidated stats cache."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from judol_hunter.domain.canonical import CanonicalResult
from judol_hunter.domain.whitelist import BIOLINK_AGGREGATOR_ROOTS
from judol_hunter.storage.cleanup import cleanup_existing_non_indonesia_once as _run_cleanup


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_plus_minutes_iso(minutes: int) -> str:
    """Return UTC timestamp offset by minutes."""
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_plus_seconds_iso(seconds: int) -> str:
    """Return UTC timestamp offset by seconds for deterministic FIFO queue rotation."""
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class CandidateSeed:
    """Input payload when registering a newly discovered candidate URL."""

    canonical: CanonicalResult
    source: str
    source_detail: str = ""
    parent_id: int | None = None
    priority_boost: float = 0.0


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    """Result persisted after technical verification and optional AI classification."""

    candidate_id: int
    status: str  # queued | needs_ai | rejected_local | dead
    category: str
    heuristic_score: int
    ai_confidence: float
    priority_score: float
    origin_ip: str
    judge_reason: str
    final_url: str
    http_status: int
    page_title: str
    matched_signals: list[str]
    html_excerpt: str


class Repository:
    """Split-connection SQLite WAL repository preventing SQLITE_BUSY during concurrent scraping."""

    STATS_CACHE_TTL_SECONDS = 2.0

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        if str(self._db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._stats_lock = threading.Lock()
        self._stats_cache: dict[str, Any] | None = None
        self._stats_cache_until = 0.0
        self._write_conn = self._open_conn(read_only=False)
        self._init_schema()

    def _open_conn(self, read_only: bool) -> sqlite3.Connection:
        if read_only and str(self._db_path) != ":memory:":
            uri = f"file:{self._db_path.resolve()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=10.0, check_same_thread=False)
        else:
            conn = sqlite3.connect(
                str(self._db_path),
                timeout=10.0,
                check_same_thread=False,
                isolation_level=None,
            )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA cache_size=-16000;")
        conn.execute("PRAGMA mmap_size=67108864;")
        if not read_only:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA temp_store=MEMORY;")
        return conn

    def close(self) -> None:
        with self._write_lock:
            self._write_conn.close()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def invalidate_stats_cache(self) -> None:
        with self._stats_lock:
            self._stats_cache = None
            self._stats_cache_until = 0.0

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        if str(self._db_path) == ":memory:":
            with self._write_lock:
                yield self._write_conn
            return
        conn = self._open_conn(read_only=True)
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            self._write_conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._write_conn
                if self._write_conn.in_transaction:
                    self._write_conn.execute("COMMIT;")
            except Exception:
                if self._write_conn.in_transaction:
                    self._write_conn.execute("ROLLBACK;")
                raise
            else:
                self.invalidate_stats_cache()

    def _init_schema(self) -> None:
        with self._write_lock:
            self._write_conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS candidates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    canonical_key TEXT UNIQUE NOT NULL,
                    submit_url TEXT NOT NULL,
                    root_domain TEXT NOT NULL,
                    subdomain TEXT NOT NULL DEFAULT '',
                    path TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL,
                    source_detail TEXT NOT NULL DEFAULT '',
                    parent_id INTEGER REFERENCES candidates(id) ON DELETE SET NULL,
                    status TEXT NOT NULL DEFAULT 'discovered',
                    category TEXT NOT NULL DEFAULT 'unknown',
                    heuristic_score INTEGER NOT NULL DEFAULT 0,
                    ai_confidence REAL NOT NULL DEFAULT 0.0,
                    priority_score REAL NOT NULL DEFAULT 0.0,
                    origin_ip TEXT NOT NULL DEFAULT '',
                    page_title TEXT NOT NULL DEFAULT '',
                    http_status INTEGER NOT NULL DEFAULT 0,
                    judge_reason TEXT NOT NULL DEFAULT '',
                    submitted_at TEXT NOT NULL DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    verified_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                DROP INDEX IF EXISTS idx_candidates_ready_latest;
                DROP INDEX IF EXISTS idx_candidates_needs_ai_rot;
                CREATE INDEX IF NOT EXISTS idx_candidates_queue
                    ON candidates(status, priority_score DESC, id ASC);
                CREATE INDEX IF NOT EXISTS idx_candidates_root
                    ON candidates(root_domain, status);
                CREATE INDEX IF NOT EXISTS idx_candidates_status_latest
                    ON candidates(status, verified_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_candidates_status_needs_ai
                    ON candidates(status, updated_at ASC, heuristic_score DESC, id ASC);
                CREATE INDEX IF NOT EXISTS idx_candidates_source_status
                    ON candidates(source, status);
                CREATE INDEX IF NOT EXISTS idx_candidates_status_category
                    ON candidates(status, category);
                CREATE INDEX IF NOT EXISTS idx_candidates_parent
                    ON candidates(parent_id) WHERE parent_id IS NOT NULL;

                CREATE TABLE IF NOT EXISTS evidence (
                    candidate_id INTEGER PRIMARY KEY REFERENCES candidates(id) ON DELETE CASCADE,
                    final_url TEXT NOT NULL DEFAULT '',
                    matched_signals_json TEXT NOT NULL DEFAULT '[]',
                    html_excerpt TEXT NOT NULL DEFAULT '',
                    checked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT NOT NULL,
                    level TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'ai',
                    api_key_masked TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_notifications_created
                    ON notifications(created_at DESC, id DESC);

                CREATE TABLE IF NOT EXISTS domain_fingerprints (
                    root_domain TEXT PRIMARY KEY,
                    submit_url TEXT NOT NULL DEFAULT '',
                    favicon_mmh3 INTEGER NOT NULL DEFAULT 0,
                    trackers_json TEXT NOT NULL DEFAULT '[]',
                    san_domains_json TEXT NOT NULL DEFAULT '[]',
                    ns_pair TEXT NOT NULL DEFAULT '',
                    origin_ip TEXT NOT NULL DEFAULT '',
                    scanned_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fp_favicon
                    ON domain_fingerprints(favicon_mmh3) WHERE favicon_mmh3 != 0;

                CREATE TABLE IF NOT EXISTS imported_clusters (
                    cluster_key TEXT PRIMARY KEY,
                    brand TEXT NOT NULL DEFAULT '',
                    sheet_name TEXT NOT NULL DEFAULT '',
                    label TEXT NOT NULL DEFAULT '',
                    seed_domain TEXT NOT NULL DEFAULT '',
                    source_filename TEXT NOT NULL DEFAULT '',
                    curated INTEGER NOT NULL DEFAULT 0,
                    domain_count INTEGER NOT NULL DEFAULT 0,
                    signal_classes_json TEXT NOT NULL DEFAULT '[]',
                    favicon_mmh3 INTEGER NOT NULL DEFAULT 0,
                    trackers_json TEXT NOT NULL DEFAULT '[]',
                    imported_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS imported_cluster_members (
                    cluster_key TEXT NOT NULL REFERENCES imported_clusters(cluster_key) ON DELETE CASCADE,
                    position INTEGER NOT NULL,
                    domain TEXT NOT NULL,
                    member_json TEXT NOT NULL DEFAULT '{}',
                    PRIMARY KEY(cluster_key, domain),
                    UNIQUE(cluster_key, position)
                );
                CREATE INDEX IF NOT EXISTS idx_imported_cluster_members_domain
                    ON imported_cluster_members(domain);

                CREATE TABLE IF NOT EXISTS dossiers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    submission_id TEXT UNIQUE NOT NULL,
                    seed_domain TEXT NOT NULL,
                    cluster_key TEXT NOT NULL DEFAULT '',
                    category_claim TEXT NOT NULL DEFAULT 'judol',
                    found_at TEXT NOT NULL,
                    raw_points INTEGER NOT NULL DEFAULT 0,
                    capped_points INTEGER NOT NULL DEFAULT 0,
                    revision INTEGER NOT NULL DEFAULT 1,
                    investigation_json TEXT NOT NULL DEFAULT '{}',
                    claims_json TEXT NOT NULL DEFAULT '{}',
                    evidence_state_json TEXT NOT NULL DEFAULT '{}',
                    claims_path TEXT NOT NULL DEFAULT '',
                    pdf_path TEXT NOT NULL DEFAULT '',
                    submitted_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dossiers_updated
                    ON dossiers(updated_at DESC, id DESC);
                """
            )
            cols = {r["name"] for r in self._write_conn.execute("PRAGMA table_info(candidates)")}
            for col_name, col_def in (
                ("origin_ip", "TEXT NOT NULL DEFAULT ''"),
                ("page_title", "TEXT NOT NULL DEFAULT ''"),
                ("http_status", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if col_name not in cols:
                    self._write_conn.execute(f"ALTER TABLE candidates ADD COLUMN {col_name} {col_def}")

    def insert_seeds(self, seeds: list[CandidateSeed]) -> dict[str, int]:
        """Insert normalized seeds while deduplicating cleanly on canonical_key."""
        if not seeds:
            return {"inserted": 0, "duplicates": 0}
        now = utc_now_iso()
        inserted = 0
        duplicates = 0
        with self._write_tx() as conn:
            for seed in seeds:
                if not seed.canonical.ok:
                    continue
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO candidates (
                        canonical_key, submit_url, root_domain, subdomain, path,
                        source, source_detail, parent_id, status, priority_score,
                        first_seen_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'discovered', ?, ?, ?)
                    """,
                    (
                        seed.canonical.canonical_key,
                        seed.canonical.submit_url,
                        seed.canonical.root_domain,
                        seed.canonical.subdomain,
                        seed.canonical.path,
                        seed.source,
                        seed.source_detail[:200],
                        seed.parent_id,
                        seed.priority_boost,
                        now,
                        now,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
                else:
                    duplicates += 1
        return {"inserted": inserted, "duplicates": duplicates}

    def fetch_pending_verification(self, limit: int = 50) -> list[dict[str, Any]]:
        """Claim a batch of discovered candidates for HTTP verification."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            rows = conn.execute(
                """
                SELECT id, canonical_key, submit_url, root_domain, subdomain, path, source, priority_score
                FROM candidates
                WHERE status = 'discovered'
                ORDER BY priority_score DESC, id ASC
                LIMIT ?
                """,
                (max(1, limit),),
            ).fetchall()
            if not rows:
                return []
            ids = [r["id"] for r in rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"UPDATE candidates SET status = 'verifying', updated_at = ? WHERE id IN ({placeholders})",
                [now, *ids],
            )
            return [dict(r) for r in rows]

    def reset_stuck_verifying(self, older_than_minutes: int = 2) -> int:
        """Recover candidates stuck in 'verifying' after unexpected process exit."""
        cutoff = utc_plus_minutes_iso(-older_than_minutes)
        now = utc_now_iso()
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE candidates
                SET status = 'discovered', updated_at = ?
                WHERE status = 'verifying' AND updated_at < ?
                """,
                (now, cutoff),
            )
            return cur.rowcount

    def save_verification(self, record: VerificationRecord) -> None:
        """Persist HTTP/heuristic verification results; write temporary evidence only for needs_ai."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE candidates
                SET status = ?,
                    category = ?,
                    heuristic_score = ?,
                    ai_confidence = ?,
                    priority_score = ?,
                    origin_ip = ?,
                    page_title = ?,
                    http_status = ?,
                    judge_reason = ?,
                    verified_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    record.status,
                    record.category,
                    record.heuristic_score,
                    record.ai_confidence,
                    record.priority_score,
                    record.origin_ip[:45],
                    record.page_title[:300],
                    record.http_status,
                    record.judge_reason[:500],
                    now,
                    now,
                    record.candidate_id,
                ),
            )
            if record.status == "needs_ai":
                conn.execute(
                    """
                    INSERT INTO evidence (
                        candidate_id, final_url, matched_signals_json, html_excerpt, checked_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(candidate_id) DO UPDATE SET
                        final_url = excluded.final_url,
                        matched_signals_json = excluded.matched_signals_json,
                        html_excerpt = excluded.html_excerpt,
                        checked_at = excluded.checked_at
                    """,
                    (
                        record.candidate_id,
                        record.final_url[:500],
                        json.dumps(record.matched_signals),
                        record.html_excerpt[:1500],
                        now,
                    ),
                )

    def fetch_needs_ai(self, limit: int = 10) -> list[dict[str, Any]]:
        """Fetch candidates awaiting LLM batch classification in FIFO rotation."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT c.id, c.canonical_key, c.submit_url, c.root_domain, c.category,
                       c.source, c.verified_at, c.heuristic_score, c.priority_score,
                       c.page_title, e.final_url, e.matched_signals_json, e.html_excerpt
                FROM candidates c
                LEFT JOIN evidence e ON e.candidate_id = c.id
                WHERE c.status = 'needs_ai'
                ORDER BY c.updated_at ASC, c.heuristic_score DESC, c.id ASC
                LIMIT ?
                """,
                (max(1, limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def bump_needs_ai_timestamp(self, candidate_ids: list[int]) -> int:
        """Push omitted needs_ai candidates to the back of the rotation queue."""
        clean_ids = [int(cid) for cid in candidate_ids]
        if not clean_ids:
            return 0
        later = utc_plus_seconds_iso(5)
        placeholders = ",".join("?" for _ in clean_ids)
        with self._write_tx() as conn:
            cur = conn.execute(
                f"""
                UPDATE candidates
                SET updated_at = ?
                WHERE status = 'needs_ai' AND id IN ({placeholders})
                """,
                [later, *clean_ids],
            )
            return cur.rowcount

    def apply_ai_decision(
        self,
        candidate_id: int,
        status: str,
        category: str,
        confidence: float,
        reason: str,
    ) -> tuple[bool, str]:
        """Update candidate status atomically from needs_ai and refresh verified_at when approved."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT priority_score, verified_at FROM candidates WHERE id = ? AND status = 'needs_ai'",
                (candidate_id,),
            ).fetchone()
            if row is None:
                return False, ""
            base_prio = float(row["priority_score"])
            new_prio = base_prio + (confidence * 25.0)
            verified_at = now if status == "queued" else str(row["verified_at"] or now)
            cur = conn.execute(
                """
                UPDATE candidates
                SET status = ?,
                    category = ?,
                    ai_confidence = ?,
                    priority_score = ?,
                    judge_reason = ?,
                    verified_at = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'needs_ai'
                """,
                (
                    status,
                    category,
                    confidence,
                    new_prio,
                    reason[:500],
                    verified_at,
                    now,
                    candidate_id,
                ),
            )
            return cur.rowcount > 0, verified_at

    def pop_batch_for_submit(self, limit: int = 20) -> list[dict[str, Any]]:
        """Atomically take up to `limit` diverse queued URLs and mark them as submitted."""
        capped_limit = max(1, min(20, limit))
        now = utc_now_iso()
        with self._write_tx() as conn:
            rows = conn.execute(
                """
                WITH ranked AS (
                    SELECT
                        id, canonical_key, submit_url, root_domain, category,
                        priority_score, heuristic_score, source, page_title,
                        ROW_NUMBER() OVER (PARTITION BY root_domain ORDER BY priority_score DESC, id ASC) AS root_rank
                    FROM candidates
                    WHERE status = 'queued'
                )
                SELECT id, canonical_key, submit_url, root_domain, category,
                       priority_score, heuristic_score, source, page_title
                FROM ranked
                ORDER BY root_rank ASC, priority_score DESC, id ASC
                LIMIT ?
                """,
                (capped_limit,),
            ).fetchall()
            if not rows:
                return []
            ids = [int(r["id"]) for r in rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"UPDATE candidates SET status = 'submitted', submitted_at = ?, updated_at = ? WHERE id IN ({placeholders})",
                [now, now, *ids],
            )
            return [dict(r) for r in rows]

    def undo_batch(self, candidate_ids: list[int]) -> int:
        """Restore a recently popped batch back to the ready queue."""
        clean_ids = [int(cid) for cid in candidate_ids]
        if not clean_ids:
            return 0
        now = utc_now_iso()
        placeholders = ",".join("?" for _ in clean_ids)
        with self._write_tx() as conn:
            cur = conn.execute(
                f"""
                UPDATE candidates
                SET status = 'queued', submitted_at = '', updated_at = ?
                WHERE status = 'submitted' AND id IN ({placeholders})
                """,
                [now, *clean_ids],
            )
            return cur.rowcount

    def reject_candidate(self, candidate_id: int) -> bool:
        """Remove a single candidate from the ready results table."""
        return self.reject_candidate_with_key(candidate_id) is not None

    def reject_candidate_with_key(self, candidate_id: int) -> str | None:
        """Reject a ready result and return its canonical key after the transaction commits."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT canonical_key FROM candidates WHERE id = ? AND status = 'queued'",
                (candidate_id,),
            ).fetchone()
            if row is None:
                return None
            cur = conn.execute(
                """
                UPDATE candidates
                SET status = 'rejected_local',
                    judge_reason = 'Dihapus operator dari hasil scraping',
                    updated_at = ?
                WHERE id = ?
                """,
                (now, candidate_id),
            )
            return str(row["canonical_key"]) if cur.rowcount > 0 else None

    _READY_SORT_SQL = {
        "priority": "priority_score DESC, id DESC",
        "latest": "verified_at DESC, id DESC",
    }

    def list_ready_candidates(
        self,
        limit: int = 100,
        category: str = "",
        source: str = "",
        sort: str = "priority",
    ) -> list[dict[str, Any]]:
        """List verified queued candidates ordered by strict whitelisted sort key."""
        allowed_cats = {"judol", "phishing", "pinjol", "compromised", "unknown"}
        clauses = ["status = 'queued'"]
        params: list[Any] = []
        clean_cat = category.strip().lower()
        if clean_cat and clean_cat in allowed_cats:
            clauses.append("category = ?")
            params.append(clean_cat)
        clean_src = source.strip()
        if clean_src:
            clauses.append("source = ?")
            params.append(clean_src[:50])

        where_sql = " AND ".join(clauses)
        order_sql = self._READY_SORT_SQL.get(sort.strip().lower(), self._READY_SORT_SQL["priority"])
        params.append(max(1, min(500, limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT id, canonical_key, submit_url, root_domain, category,
                       source, heuristic_score, ai_confidence, priority_score,
                       verified_at, page_title, http_status, judge_reason
                FROM candidates
                WHERE {where_sql}
                ORDER BY {order_sql}
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def list_ready_or_submitted_for_sink(self) -> list[dict[str, Any]]:
        """Fetch verified/submitted rows for initial CSV backfill."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT id, canonical_key, submit_url, category, heuristic_score,
                       source, verified_at, page_title
                FROM candidates
                WHERE status IN ('queued', 'submitted')
                ORDER BY id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def purge_evidence(self, candidate_ids: list[int]) -> int:
        """Delete temporary evidence rows once items leave the needs_ai stage."""
        clean_ids = [int(cid) for cid in candidate_ids]
        if not clean_ids:
            return 0
        deleted = 0
        with self._write_lock:
            with self._write_tx() as conn:
                for offset in range(0, len(clean_ids), 400):
                    chunk = clean_ids[offset : offset + 400]
                    placeholders = ",".join("?" for _ in chunk)
                    cur = conn.execute(f"DELETE FROM evidence WHERE candidate_id IN ({placeholders})", chunk)
                    deleted += cur.rowcount
            self._write_conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
        return deleted

    def get_setting(self, key: str, default: str = "") -> str:
        with self._read_conn() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        now = utc_now_iso()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, now),
            )

    def exclude_urls(self, items: list[CanonicalResult]) -> dict[str, int]:
        """Mark or pre-insert URLs as excluded so already-submitted links never re-enter the queue."""
        if not items:
            return {"excluded_existing": 0, "excluded_new": 0}
        now = utc_now_iso()
        excluded_existing = 0
        excluded_new = 0
        with self._write_tx() as conn:
            for canon in items:
                if not canon.ok:
                    continue
                cur = conn.execute(
                    """
                    UPDATE candidates
                    SET status = 'excluded',
                        judge_reason = 'Dikecualikan via Exclude List',
                        updated_at = ?
                    WHERE canonical_key = ? AND status != 'submitted'
                    """,
                    (now, canon.canonical_key),
                )
                if cur.rowcount > 0:
                    excluded_existing += 1
                    continue
                ins = conn.execute(
                    """
                    INSERT OR IGNORE INTO candidates (
                        canonical_key, submit_url, root_domain, subdomain, path,
                        source, status, judge_reason, first_seen_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'exclude_list', 'excluded', 'Dikecualikan via Exclude List', ?, ?)
                    """,
                    (
                        canon.canonical_key,
                        canon.submit_url,
                        canon.root_domain,
                        canon.subdomain,
                        canon.path,
                        now,
                        now,
                    ),
                )
                if ins.rowcount > 0:
                    excluded_new += 1
        return {"excluded_existing": excluded_existing, "excluded_new": excluded_new}

    def get_candidate_ips_for_pivot(self, limit: int = 40) -> list[str]:
        """Return distinct origin IPs from recent verified candidates for passive IP pivoting."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT origin_ip
                FROM candidates
                WHERE status IN ('queued', 'submitted')
                  AND category IN ('judol', 'phishing', 'pinjol')
                  AND origin_ip != ''
                ORDER BY verified_at DESC, id DESC
                LIMIT ?
                """,
                (max(1, limit),),
            ).fetchall()
            return [str(r["origin_ip"]) for r in rows]

    def get_stats(self) -> dict[str, Any]:
        """Compute funnel, category, and source metrics with short-TTL cache."""
        now = time.monotonic()
        with self._stats_lock:
            if self._stats_cache is not None and now < self._stats_cache_until:
                return self._stats_cache

        with self._read_conn() as conn:
            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM candidates GROUP BY status"
            ).fetchall()
            by_status = {r["status"]: int(r["cnt"]) for r in status_rows}

            category_rows = conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM candidates WHERE status IN ('queued','submitted') GROUP BY category"
            ).fetchall()
            by_category = {r["category"]: int(r["cnt"]) for r in category_rows}

            source_rows = conn.execute(
                """
                SELECT source,
                       COUNT(*) AS total,
                       SUM(CASE WHEN status IN ('queued','submitted') THEN 1 ELSE 0 END) AS ready_or_sent
                FROM candidates
                GROUP BY source
                """
            ).fetchall()
            sources = sorted(
                (dict(r) for r in source_rows),
                key=lambda item: (int(item.get("ready_or_sent") or 0), int(item.get("total") or 0)),
                reverse=True,
            )

            result = {
                "total_candidates": sum(by_status.values()),
                "by_status": by_status,
                "by_category": by_category,
                "sources": sources,
            }

        with self._stats_lock:
            self._stats_cache = result
            self._stats_cache_until = time.monotonic() + self.STATS_CACHE_TTL_SECONDS
        return result

    def count_discovered(self) -> int:
        """Count pending discovered rows quickly via the leading status index."""
        with self._read_conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM candidates WHERE status = 'discovered'").fetchone()
            return int(row[0]) if row else 0

    def prune_snowball_backlog(
        self,
        max_per_domain: int = 1,
        all_snowball: bool = False,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """Safely prune discovered snowball backlog without touching queued/submitted rows."""
        keep_n = max(0, int(max_per_domain))
        with self._read_conn() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) FROM candidates WHERE status = 'discovered' AND source = 'snowball'"
            ).fetchone()
            total_discovered_snowball = int(total_row[0]) if total_row else 0

        if total_discovered_snowball == 0:
            return {
                "total_snowball_discovered": 0,
                "would_remove": 0,
                "removed": 0,
                "remaining_discovered": self.count_discovered(),
            }

        biolink_list = sorted(BIOLINK_AGGREGATOR_ROOTS)
        biolink_placeholders = ",".join("?" for _ in biolink_list)
        ids_to_delete: list[int] = []

        if all_snowball or keep_n == 0:
            would_remove = total_discovered_snowball
        else:
            with self._read_conn() as conn:
                rows = conn.execute(
                    f"""
                    WITH ranked AS (
                        SELECT id,
                               root_domain,
                               ROW_NUMBER() OVER (
                                   PARTITION BY root_domain
                                   ORDER BY priority_score DESC, id ASC
                               ) AS rn
                        FROM candidates
                        WHERE status = 'discovered' AND source = 'snowball'
                    )
                    SELECT id
                    FROM ranked
                    WHERE root_domain IN ({biolink_placeholders}) OR rn > ?
                    """,
                    [*biolink_list, keep_n],
                ).fetchall()
                ids_to_delete = [int(r["id"]) for r in rows]
                would_remove = len(ids_to_delete)

        if dry_run:
            return {
                "total_snowball_discovered": total_discovered_snowball,
                "would_remove": would_remove,
                "removed": 0,
                "remaining_discovered": self.count_discovered(),
            }

        removed = 0
        if all_snowball or keep_n == 0:
            # Chunked DELETE avoids giant WAL transactions while preserving queued/submitted rows.
            with self._write_lock:
                while True:
                    with self._write_tx() as conn:
                        cur = conn.execute(
                            """
                            DELETE FROM candidates
                            WHERE id IN (
                                SELECT id FROM candidates
                                WHERE status = 'discovered' AND source = 'snowball'
                                LIMIT 25000
                            )
                            """
                        )
                        batch_deleted = int(cur.rowcount or 0)
                    removed += batch_deleted
                    if batch_deleted == 0:
                        break
                self._write_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        else:
            with self._write_lock:
                for offset in range(0, len(ids_to_delete), 20_000):
                    chunk = ids_to_delete[offset : offset + 20_000]
                    placeholders = ",".join("?" for _ in chunk)
                    with self._write_tx() as conn:
                        cur = conn.execute(
                            f"DELETE FROM candidates WHERE status = 'discovered' AND source = 'snowball' AND id IN ({placeholders})",
                            chunk,
                        )
                        removed += int(cur.rowcount or 0)
                if removed > 0:
                    self._write_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        return {
            "total_snowball_discovered": total_discovered_snowball,
            "would_remove": would_remove,
            "removed": removed,
            "remaining_discovered": self.count_discovered(),
        }

    def cleanup_existing_non_indonesia_once(
        self,
        sink: Any = None,
        dry_run: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        """Delegate one-time cleanup to the dedicated storage cleanup module."""
        return _run_cleanup(self, sink=sink, dry_run=dry_run, force=force)

    def add_notification(
        self,
        *,
        code: str,
        level: str,
        title: str,
        message: str,
        source: str = "ai",
        api_key_masked: str = "",
        created_at: float | None = None,
    ) -> int:
        """Persist a notification inbox entry with timestamp and trim history to 100 items."""
        ts = float(created_at if created_at is not None else time.time())
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO notifications (
                    code, level, title, message, source, api_key_masked, created_at, is_read
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    str(code)[:64],
                    str(level)[:16],
                    str(title)[:120],
                    str(message)[:400],
                    str(source)[:32],
                    str(api_key_masked)[:32],
                    ts,
                ),
            )
            conn.execute(
                """
                DELETE FROM notifications
                WHERE id NOT IN (
                    SELECT id FROM notifications ORDER BY created_at DESC, id DESC LIMIT 100
                )
                """
            )
            return int(cur.lastrowid or 0)

    def list_notifications(self, limit: int = 50) -> list[dict[str, Any]]:
        """List persisted inbox notifications ordered newest first."""
        capped = max(1, min(100, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT id, code, level, title, message, source, api_key_masked, created_at, is_read
                FROM notifications
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (capped,),
            ).fetchall()
            return [
                {
                    "id": f"db-{int(r['id'])}",
                    "code": str(r["code"]),
                    "level": str(r["level"]),
                    "title": str(r["title"]),
                    "message": str(r["message"]),
                    "source": str(r["source"]),
                    "api_key_masked": str(r["api_key_masked"]),
                    "timestamp": float(r["created_at"]),
                    "is_read": bool(r["is_read"]),
                }
                for r in rows
            ]

    def mark_notifications_read(self) -> int:
        """Mark all inbox notifications as read persistently."""
        with self._write_tx() as conn:
            cur = conn.execute("UPDATE notifications SET is_read = 1 WHERE is_read = 0")
            return int(cur.rowcount or 0)

    def list_queued_root_domains(self, limit: int = 80) -> list[dict[str, str]]:
        """List distinct queued/submitted root domains ordered by latest priority for Cluster Finder."""
        capped = max(1, min(500, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT root_domain,
                       MAX(submit_url) AS submit_url,
                       MAX(origin_ip) AS origin_ip,
                       MAX(priority_score) AS top_prio
                FROM candidates
                WHERE status IN ('queued', 'submitted')
                  AND category IN ('judol', 'phishing', 'pinjol', 'compromised')
                  AND root_domain != ''
                GROUP BY root_domain
                ORDER BY top_prio DESC, MAX(id) DESC
                LIMIT ?
                """,
                (capped,),
            ).fetchall()
            return [
                {
                    "root_domain": str(r["root_domain"]),
                    "submit_url": str(r["submit_url"]),
                    "origin_ip": str(r["origin_ip"] or ""),
                }
                for r in rows
            ]

    def upsert_domain_fingerprint(
        self,
        *,
        root_domain: str,
        submit_url: str,
        favicon_mmh3: int,
        trackers: list[str],
        san_domains: list[str],
        ns_pair: str,
        origin_ip: str,
    ) -> None:
        """Persist or update passive fingerprint signals for cross-domain cluster discovery."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO domain_fingerprints (
                    root_domain, submit_url, favicon_mmh3, trackers_json,
                    san_domains_json, ns_pair, origin_ip, scanned_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(root_domain) DO UPDATE SET
                    submit_url = excluded.submit_url,
                    favicon_mmh3 = excluded.favicon_mmh3,
                    trackers_json = excluded.trackers_json,
                    san_domains_json = excluded.san_domains_json,
                    ns_pair = excluded.ns_pair,
                    origin_ip = CASE WHEN excluded.origin_ip != '' THEN excluded.origin_ip ELSE domain_fingerprints.origin_ip END,
                    scanned_at = excluded.scanned_at
                """,
                (
                    root_domain.lower(),
                    submit_url[:400],
                    int(favicon_mmh3),
                    json.dumps(trackers[:20]),
                    json.dumps(san_domains[:40]),
                    ns_pair[:200],
                    origin_ip[:45],
                    now,
                ),
            )

    def list_domain_fingerprints(self, limit: int = 500) -> list[dict[str, Any]]:
        """List fingerprinted domains for Cluster Finder correlation."""
        capped = max(1, min(2000, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT root_domain, submit_url, favicon_mmh3, trackers_json,
                       san_domains_json, ns_pair, origin_ip, scanned_at
                FROM domain_fingerprints
                ORDER BY scanned_at DESC
                LIMIT ?
                """,
                (capped,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    trackers = json.loads(r["trackers_json"] or "[]")
                except ValueError:
                    trackers = []
                try:
                    sans = json.loads(r["san_domains_json"] or "[]")
                except ValueError:
                    sans = []
                out.append(
                    {
                        "root_domain": str(r["root_domain"]),
                        "submit_url": str(r["submit_url"]),
                        "favicon_mmh3": int(r["favicon_mmh3"] or 0),
                        "trackers": [str(x) for x in trackers],
                        "san_domains": [str(x) for x in sans],
                        "ns_pair": str(r["ns_pair"] or ""),
                        "origin_ip": str(r["origin_ip"] or ""),
                        "scanned_at": str(r["scanned_at"]),
                    }
                )
            return out

    def replace_imported_clusters(self, clusters: list[dict[str, Any]]) -> int:
        """Atomically replace persisted imported clusters and their unverified member metadata."""
        now = utc_now_iso()
        saved = 0
        with self._write_tx() as conn:
            conn.execute("DELETE FROM imported_clusters")
            for cluster in clusters:
                cluster_key = str(cluster.get("cluster_key") or "").strip()[:128]
                if not cluster_key:
                    continue
                domains = [
                    str(domain).strip().lower()
                    for domain in cluster.get("domains", [])
                    if str(domain).strip()
                ]
                member_records = {
                    str(member.get("domain") or "").strip().lower(): member
                    for member in cluster.get("member_records", [])
                    if isinstance(member, dict) and str(member.get("domain") or "").strip()
                }
                conn.execute(
                    """
                    INSERT INTO imported_clusters (
                        cluster_key, brand, sheet_name, label, seed_domain, source_filename,
                        curated, domain_count, signal_classes_json, favicon_mmh3, trackers_json, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cluster_key,
                        str(cluster.get("brand") or "")[:200],
                        str(cluster.get("sheet_name") or "")[:200],
                        str(cluster.get("label") or "")[:240],
                        str(cluster.get("seed_domain") or "").lower()[:255],
                        str(cluster.get("source_filename") or "")[:255],
                        int(bool(cluster.get("curated"))),
                        len(dict.fromkeys(domains)),
                        json.dumps(cluster.get("signal_classes") or [], ensure_ascii=False),
                        int(cluster.get("favicon_mmh3") or 0),
                        json.dumps(cluster.get("trackers") or [], ensure_ascii=False),
                        now,
                    ),
                )
                for position, domain in enumerate(dict.fromkeys(domains)):
                    conn.execute(
                        "INSERT INTO imported_cluster_members (cluster_key, position, domain, member_json) VALUES (?, ?, ?, ?)",
                        (
                            cluster_key,
                            position,
                            domain,
                            json.dumps(member_records.get(domain) or {"domain": domain}, ensure_ascii=False),
                        ),
                    )
                saved += 1
        return saved

    def list_imported_clusters(self) -> list[dict[str, Any]]:
        """Return persisted imported cluster metadata and member rows in import order."""
        with self._read_conn() as conn:
            clusters = conn.execute(
                "SELECT * FROM imported_clusters ORDER BY imported_at DESC, rowid ASC"
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in clusters:
                try:
                    signal_classes = json.loads(row["signal_classes_json"] or "[]")
                except ValueError:
                    signal_classes = []
                try:
                    trackers = json.loads(row["trackers_json"] or "[]")
                except ValueError:
                    trackers = []
                members = conn.execute(
                    "SELECT domain, member_json FROM imported_cluster_members WHERE cluster_key = ? ORDER BY position",
                    (row["cluster_key"],),
                ).fetchall()
                member_records: list[dict[str, Any]] = []
                domains: list[str] = []
                for member in members:
                    domain = str(member["domain"])
                    domains.append(domain)
                    try:
                        record = json.loads(member["member_json"] or "{}")
                    except ValueError:
                        record = {}
                    if not isinstance(record, dict):
                        record = {}
                    member_records.append({**record, "domain": domain})
                out.append(
                    {
                        "cluster_key": str(row["cluster_key"]),
                        "brand": str(row["brand"]),
                        "sheet_name": str(row["sheet_name"]),
                        "label": str(row["label"]),
                        "seed_domain": str(row["seed_domain"]),
                        "source_filename": str(row["source_filename"]),
                        "curated": bool(row["curated"]),
                        "domain_count": len(domains),
                        "domains": domains,
                        "member_records": member_records,
                        "sample_domains": domains[:8],
                        "signal_classes": [str(x) for x in signal_classes] if isinstance(signal_classes, list) else [],
                        "favicon_mmh3": int(row["favicon_mmh3"] or 0),
                        "trackers": [str(x) for x in trackers] if isinstance(trackers, list) else [],
                        "source": "imported",
                        "persist_db": True,
                        "imported_at": str(row["imported_at"]),
                    }
                )
            return out

    def delete_imported_clusters(self) -> int:
        """Delete all imported cluster metadata; members cascade with their parent clusters."""
        with self._write_tx() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM imported_clusters").fetchone()[0])
            conn.execute("DELETE FROM imported_clusters")
            return count

    def next_submission_id(self) -> str:
        """Allocate next sequential SUB-XXXX submission identifier."""
        with self._read_conn() as conn:
            row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM dossiers").fetchone()
            nxt = int(row["max_id"] or 0) + 1 if row else 1
            return f"SUB-{nxt:06d}"

    def save_dossier(
        self,
        *,
        submission_id: str,
        seed_domain: str,
        cluster_key: str,
        category_claim: str,
        found_at: str,
        raw_points: int,
        capped_points: int,
        revision: int,
        investigation: dict[str, Any],
        claims_payload: dict[str, Any],
        evidence_state: dict[str, Any],
        claims_path: str,
        pdf_path: str,
    ) -> None:
        """Insert or update a Hackathon 303 dossier draft/revision without resetting submitted_at."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO dossiers (
                    submission_id, seed_domain, cluster_key, category_claim, found_at,
                    raw_points, capped_points, revision, investigation_json,
                    claims_json, evidence_state_json, claims_path, pdf_path,
                    submitted_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                ON CONFLICT(submission_id) DO UPDATE SET
                    seed_domain = excluded.seed_domain,
                    cluster_key = excluded.cluster_key,
                    category_claim = excluded.category_claim,
                    found_at = excluded.found_at,
                    raw_points = excluded.raw_points,
                    capped_points = excluded.capped_points,
                    revision = excluded.revision,
                    investigation_json = excluded.investigation_json,
                    claims_json = excluded.claims_json,
                    evidence_state_json = excluded.evidence_state_json,
                    claims_path = excluded.claims_path,
                    pdf_path = excluded.pdf_path,
                    updated_at = excluded.updated_at
                """,
                (
                    submission_id,
                    seed_domain.lower(),
                    cluster_key[:120],
                    category_claim,
                    found_at,
                    int(raw_points),
                    int(capped_points),
                    int(revision),
                    json.dumps(investigation, ensure_ascii=False),
                    json.dumps(claims_payload, ensure_ascii=False),
                    json.dumps(evidence_state, ensure_ascii=False),
                    claims_path,
                    pdf_path,
                    now,
                    now,
                ),
            )

    def get_dossier(self, submission_id: str) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM dossiers WHERE submission_id = ?",
                (submission_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_dossier(row)

    def list_dossiers(self, limit: int = 50) -> list[dict[str, Any]]:
        capped = max(1, min(100, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM dossiers ORDER BY updated_at DESC, id DESC LIMIT ?",
                (capped,),
            ).fetchall()
            return [self._row_to_dossier(r) for r in rows]

    def _row_to_dossier(self, r: sqlite3.Row) -> dict[str, Any]:
        def _loads(raw: str) -> dict[str, Any]:
            try:
                val = json.loads(raw or "{}")
                return val if isinstance(val, dict) else {}
            except ValueError:
                return {}

        return {
            "id": int(r["id"]),
            "submission_id": str(r["submission_id"]),
            "seed_domain": str(r["seed_domain"]),
            "cluster_key": str(r["cluster_key"]),
            "category_claim": str(r["category_claim"]),
            "found_at": str(r["found_at"]),
            "raw_points": int(r["raw_points"]),
            "capped_points": int(r["capped_points"]),
            "revision": int(r["revision"]),
            "investigation": _loads(str(r["investigation_json"])),
            "claims_payload": _loads(str(r["claims_json"])),
            "evidence_state": _loads(str(r["evidence_state_json"])),
            "claims_path": str(r["claims_path"]),
            "pdf_path": str(r["pdf_path"]),
            "submitted_at": str(r["submitted_at"]),
            "created_at": str(r["created_at"]),
            "updated_at": str(r["updated_at"]),
        }

    def mark_dossier_submitted(self, submission_id: str) -> tuple[bool, str]:
        now = utc_now_iso()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT submitted_at FROM dossiers WHERE submission_id = ?",
                (submission_id,),
            ).fetchone()
            if row is None:
                return False, ""
            existing = str(row["submitted_at"] or "")
            ts = existing or now
            conn.execute(
                "UPDATE dossiers SET submitted_at = ?, updated_at = ? WHERE submission_id = ?",
                (ts, now, submission_id),
            )
            return True, ts

    def get_competition_quota_status(self) -> dict[str, Any]:
        """Return Hackathon 303 submission quota (4 full clusters, 60 full submissions, 5-min cooldown)."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT cluster_key, seed_domain, submitted_at, revision, capped_points
                FROM dossiers
                WHERE submitted_at != ''
                ORDER BY submitted_at DESC
                """
            ).fetchall()
        submitted_count = len(rows)
        clusters = {
            str(r["cluster_key"] or r["seed_domain"]).strip()
            for r in rows
            if str(r["cluster_key"] or r["seed_domain"]).strip()
        }
        cooldown_remaining_s = 0
        last_submitted_at = ""
        if rows:
            last_submitted_at = str(rows[0]["submitted_at"])
            try:
                dt = datetime.fromisoformat(last_submitted_at.replace("Z", "+00:00"))
                elapsed = (datetime.now(timezone.utc) - dt).total_seconds()
                cooldown_remaining_s = max(0, int(round(300.0 - elapsed)))
            except ValueError:
                cooldown_remaining_s = 0
        return {
            "submitted_count": submitted_count,
            "max_full_submissions": 60,
            "full_clusters_used": len(clusters),
            "max_full_clusters": 4,
            "cooldown_remaining_s": cooldown_remaining_s,
            "last_submitted_at": last_submitted_at,
        }

    def find_conflicting_dossier(
        self,
        seed_domain: str,
        cluster_key: str = "",
        exclude_submission_id: str = "",
    ) -> dict[str, Any] | None:
        """Find existing dossier sharing seed_domain or cluster_key to prevent 0.1x duplicate reports."""
        clean_seed = seed_domain.strip().lower()
        clean_cluster = cluster_key.strip()
        excl = exclude_submission_id.strip()
        if not clean_seed and not clean_cluster:
            return None
        with self._read_conn() as conn:
            if clean_cluster and clean_cluster != clean_seed:
                row = conn.execute(
                    """
                    SELECT submission_id, seed_domain, cluster_key, revision, submitted_at
                    FROM dossiers
                    WHERE submission_id != ? AND (LOWER(seed_domain) = ? OR cluster_key = ?)
                    ORDER BY id ASC LIMIT 1
                    """,
                    (excl, clean_seed, clean_cluster),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT submission_id, seed_domain, cluster_key, revision, submitted_at
                    FROM dossiers
                    WHERE submission_id != ? AND LOWER(seed_domain) = ?
                    ORDER BY id ASC LIMIT 1
                    """,
                    (excl, clean_seed),
                ).fetchone()
        return dict(row) if row else None

    def fetch_existing_canonical_keys(self, keys: list[str]) -> set[str]:
        """Return subset of canonical keys already present in candidates (chunked index lookup)."""
        clean = list(dict.fromkeys(k.strip().lower() for k in keys if k and k.strip()))
        if not clean:
            return set()
        found: set[str] = set()
        with self._read_conn() as conn:
            for offset in range(0, len(clean), 500):
                chunk = clean[offset : offset + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT canonical_key FROM candidates WHERE canonical_key IN ({placeholders})",
                    chunk,
                ).fetchall()
                found.update(str(r["canonical_key"]) for r in rows)
        return found

    def fetch_existing_root_domains(self, domains: list[str]) -> set[str]:
        """Return subset of root_domain values already tracked in candidates."""
        clean = list(dict.fromkeys(d.strip().lower() for d in domains if d and d.strip()))
        if not clean:
            return set()
        found: set[str] = set()
        with self._read_conn() as conn:
            for offset in range(0, len(clean), 500):
                chunk = clean[offset : offset + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT DISTINCT root_domain FROM candidates WHERE root_domain IN ({placeholders})",
                    chunk,
                ).fetchall()
                found.update(str(r["root_domain"]) for r in rows)
        return found

    def merge_fingerprints_ignore(self, rows: list[dict[str, Any]]) -> int:
        """Insert missing domain_fingerprints rows from external SQLite DB without overwriting local rows."""
        if not rows:
            return 0
        now = utc_now_iso()
        inserted = 0
        with self._write_tx() as conn:
            for item in rows:
                root_dom = str(item.get("root_domain") or "").strip().lower()
                if not root_dom:
                    continue
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO domain_fingerprints (
                        root_domain, submit_url, favicon_mmh3, trackers_json,
                        san_domains_json, ns_pair, origin_ip, scanned_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        root_dom[:255],
                        str(item.get("submit_url") or "")[:400],
                        int(item.get("favicon_mmh3") or 0),
                        str(item.get("trackers_json") or "[]"),
                        str(item.get("san_domains_json") or "[]"),
                        str(item.get("ns_pair") or "")[:200],
                        str(item.get("origin_ip") or "")[:45],
                        str(item.get("scanned_at") or now),
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
        return inserted

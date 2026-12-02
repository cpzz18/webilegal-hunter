"""One-time startup cleanup for purging non-Indonesian targets and fixing misclassified historical rows."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from judol_hunter.domain.scoring import (
    detect_non_indonesia_stored_row,
    is_misclassified_judol_as_phishing,
)

if TYPE_CHECKING:
    from judol_hunter.storage.repository import Repository


def cleanup_existing_non_indonesia_once(
    repo: Repository,
    sink: Any = None,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Audit queued rows once to purge non-Indonesian targets and fix misclassified judol rows."""
    from judol_hunter.storage.repository import utc_now_iso

    setting_key = "startup_cleanup_non_id_v1"
    if not force and not dry_run and repo.get_setting(setting_key, ""):
        return {
            "skipped": True,
            "dry_run": False,
            "checked": 0,
            "removed": 0,
            "fixed_category": 0,
            "removed_urls": [],
        }

    with repo._read_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, canonical_key, submit_url, root_domain, category, page_title, judge_reason
            FROM candidates
            WHERE status = 'queued'
            ORDER BY id ASC
            """
        ).fetchall()

    to_remove: list[tuple[int, str, str, str, str]] = []
    to_fix_cat: list[tuple[int, str, str]] = []
    for row in rows:
        cid = int(row["id"])
        ckey = str(row["canonical_key"])
        surl = str(row["submit_url"])
        rdom = str(row["root_domain"])
        cat = str(row["category"])
        title = str(row["page_title"] or "")
        reason = str(row["judge_reason"] or "")

        foreign_reason = detect_non_indonesia_stored_row(surl, rdom, title, reason)
        if foreign_reason:
            to_remove.append((cid, ckey, surl, title, foreign_reason))
        elif cat == "phishing" and is_misclassified_judol_as_phishing(surl, title):
            to_fix_cat.append((cid, ckey, surl))

    if dry_run:
        return {
            "skipped": False,
            "dry_run": True,
            "checked": len(rows),
            "removed": len(to_remove),
            "fixed_category": len(to_fix_cat),
            "removed_urls": [{"url": u, "title": t[:80], "reason": r} for _, _, u, t, r in to_remove],
            "fixed_urls": [u for _, _, u in to_fix_cat],
        }

    now = utc_now_iso()
    with repo._write_tx() as conn:
        for cid, _, _, _, foreign_reason in to_remove:
            conn.execute(
                """
                UPDATE candidates
                SET status = 'rejected_local',
                    judge_reason = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'queued'
                """,
                (f"Dibersihkan otomatis ({foreign_reason})", now, cid),
            )
        for cid, _, _ in to_fix_cat:
            conn.execute(
                """
                UPDATE candidates
                SET category = 'judol',
                    updated_at = ?
                WHERE id = ? AND status = 'queued' AND category = 'phishing'
                """,
                (now, cid),
            )

    if sink is not None:
        if to_remove:
            sink.remove_keys({ckey for _, ckey, _, _, _ in to_remove})
        if to_fix_cat:
            sink.update_categories({ckey: "judol" for _, ckey, _ in to_fix_cat})

    repo.set_setting(
        setting_key,
        json.dumps(
            {
                "ran_at": now,
                "checked": len(rows),
                "removed": len(to_remove),
                "fixed_category": len(to_fix_cat),
            }
        ),
    )
    return {
        "skipped": False,
        "dry_run": False,
        "checked": len(rows),
        "removed": len(to_remove),
        "fixed_category": len(to_fix_cat),
        "removed_urls": [{"url": u, "title": t[:80], "reason": r} for _, _, u, t, r in to_remove],
    }

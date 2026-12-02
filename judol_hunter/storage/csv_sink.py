"""Real-time CSV + chunk-20 TXT sink with pre-write deduplication and optional 4-sheet Google Sheets sync."""

from __future__ import annotations

import csv
import logging
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import httpx

from judol_hunter.domain.canonical import extract_urls_from_text, normalize_url
from judol_hunter.storage.repository import Repository, utc_now_iso

logger = logging.getLogger("judol_hunter.csv_sink")

_GSHEET_ID_RE = re.compile(r"docs\.google\.com/spreadsheets/d/([a-zA-Z0-9-_]+)", re.I)
_GSHEET_GID_RE = re.compile(r"(?:[?&#])gid=(\d+)", re.I)

CSV_HEADER = ("submit_url", "canonical_key", "category", "score", "source", "title", "verified_at")
TXT_CHUNK_SIZE = 20


def to_gsheet_csv_url(raw_url: str) -> str:
    """Convert a standard Google Sheets share URL into a direct public CSV export URL."""
    trimmed = raw_url.strip()
    if not trimmed:
        return ""
    match = _GSHEET_ID_RE.search(trimmed)
    if not match:
        return trimmed
    sheet_id = match.group(1)
    gid_match = _GSHEET_GID_RE.search(trimmed)
    base = f"https://docs.google.com/spreadsheets/d/{sheet_id}/export?format=csv"
    if gid_match:
        return f"{base}&gid={gid_match.group(1)}"
    return base


def _format_txt_entry(index: int, submit_url: str) -> str:
    """Format one TXT line, inserting one blank separator line after every 20 links."""
    prefix = "\n" if (index > 0 and index % TXT_CHUNK_SIZE == 0) else ""
    return f"{prefix}{submit_url}\n"


class ReadyFileSink:
    """Pre-checks CSV/TXT/optional-Sheets links and atomically appends to CSV + 20-line-spaced TXT."""

    def __init__(self, csv_path: Path, txt_path: Path | None = None) -> None:
        self.csv_path = Path(csv_path)
        self.txt_path = Path(txt_path) if txt_path is not None else self.csv_path.with_suffix(".txt")
        self._lock = threading.RLock()
        self._seen_keys: set[str] = set()
        self._file_keys: set[str] = set()
        self._external_keys: set[str] = set()
        self._txt_count = 0
        self._file_signatures: dict[Path, tuple[int, int] | None] = {}
        self.invalidation_events: deque[dict[str, Any]] = deque(maxlen=10)
        self._ensure_files_and_load()

    def _ensure_files_and_load(self) -> None:
        with self._lock:
            self.csv_path.parent.mkdir(parents=True, exist_ok=True)
            self.txt_path.parent.mkdir(parents=True, exist_ok=True)
            self._seen_keys.clear()
            ordered_urls: list[str] = []

            if self.csv_path.is_file() and self.csv_path.stat().st_size > 0:
                with self.csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                    reader = csv.reader(fh)
                    for idx, row in enumerate(reader):
                        if idx == 0 and row and row[0].strip().lower() == "submit_url":
                            continue
                        for cell in row[:2]:
                            canon = normalize_url(cell)
                            if canon.ok:
                                if canon.canonical_key not in self._seen_keys:
                                    self._seen_keys.add(canon.canonical_key)
                                    ordered_urls.append(canon.submit_url)
                                break
            else:
                with self.csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
                    csv.writer(fh).writerow(CSV_HEADER)

            if self.txt_path.is_file() and self.txt_path.stat().st_size > 0:
                for raw_line in self.txt_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    canon = normalize_url(line)
                    if canon.ok and canon.canonical_key not in self._seen_keys:
                        self._seen_keys.add(canon.canonical_key)
                        ordered_urls.append(canon.submit_url)

            with self.txt_path.open("w", encoding="utf-8") as txt_fh:
                for idx, url in enumerate(ordered_urls):
                    txt_fh.write(_format_txt_entry(idx, url))
            self._txt_count = len(ordered_urls)
            self._file_keys = set(self._seen_keys)
            self._seen_keys.update(self._external_keys)
            self._remember_file_signatures()

    def _file_signature(self, path: Path) -> tuple[int, int] | None:
        try:
            stat = path.stat()
        except FileNotFoundError:
            return None
        return stat.st_mtime_ns, stat.st_size

    def _remember_file_signatures(self) -> None:
        self._file_signatures = {
            self.csv_path: self._file_signature(self.csv_path),
            self.txt_path: self._file_signature(self.txt_path),
        }

    def _record_invalidation(self, code: str, message: str) -> None:
        event = {"level": "warning", "code": code, "message": message, "timestamp": time.time()}
        self.invalidation_events.append(event)
        logger.warning("%s", message)

    def _reload_if_changed_externally(self) -> None:
        changed_paths = [
            path
            for path, signature in self._file_signatures.items()
            if self._file_signature(path) != signature
        ]
        if not changed_paths:
            return

        old_count = len(self._file_keys)
        changed_names = ", ".join(path.name for path in changed_paths)
        self._ensure_files_and_load()
        new_count = len(self._file_keys)
        self._record_invalidation(
            "CACHE_EXTERNAL_CHANGE",
            f"Cache invalidated: {changed_names} diubah di luar tool, seen_keys dimuat ulang "
            f"({old_count} -> {new_count})",
        )

    def count(self) -> int:
        with self._lock:
            self._reload_if_changed_externally()
            return len(self._seen_keys)

    def has_key(self, canonical_key: str) -> bool:
        with self._lock:
            self._reload_if_changed_externally()
            return canonical_key in self._seen_keys

    def register_external_keys(self, keys: list[str]) -> int:
        """Register keys from external sheets or exclude lists so they are never appended locally."""
        added = 0
        with self._lock:
            self._reload_if_changed_externally()
            for key in keys:
                if not key:
                    continue
                if key not in self._seen_keys:
                    added += 1
                self._seen_keys.add(key)
                self._external_keys.add(key)
        return added

    def append_if_new(
        self,
        submit_url: str,
        canonical_key: str,
        category: str,
        score: int,
        source: str,
        title: str = "",
        verified_at: str = "",
    ) -> bool:
        """Append link to CSV and chunk-20 TXT atomically if canonical_key is not present."""
        clean_key = canonical_key.strip()
        if not clean_key:
            return False
        ts = verified_at or utc_now_iso()
        clean_title = title.replace("\r", " ").replace("\n", " ").strip()[:160]

        with self._lock:
            self._reload_if_changed_externally()
            if clean_key in self._seen_keys:
                return False

            with self.csv_path.open("a", encoding="utf-8-sig", newline="") as csv_fh:
                csv.writer(csv_fh).writerow(
                    [submit_url, clean_key, category, score, source, clean_title, ts]
                )
                csv_fh.flush()

            with self.txt_path.open("a", encoding="utf-8") as txt_fh:
                txt_fh.write(_format_txt_entry(self._txt_count, submit_url))
                txt_fh.flush()

            self._seen_keys.add(clean_key)
            self._file_keys.add(clean_key)
            self._txt_count += 1
            self._remember_file_signatures()
            return True

    def remove_keys(self, keys: list[str] | set[str]) -> int:
        """Atomically rewrite local CSV/TXT files without the specified canonical keys."""
        remove_set = {key.strip() for key in keys if key and key.strip()}
        if not remove_set:
            return 0

        with self._lock:
            self._reload_if_changed_externally()
            csv_rows: list[list[str]] = []
            csv_removed: set[str] = set()
            if self.csv_path.is_file():
                with self.csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                    rows = list(csv.reader(fh))
                for idx, row in enumerate(rows):
                    if idx == 0 and row and row[0].strip().lower() == "submit_url":
                        csv_rows.append(row)
                        continue
                    key = ""
                    for cell in row[:2]:
                        canon = normalize_url(cell)
                        if canon.ok:
                            key = canon.canonical_key
                            break
                    if key in remove_set:
                        csv_removed.add(key)
                    else:
                        csv_rows.append(row)

            txt_urls: list[str] = []
            txt_keys: set[str] = set()
            for idx, row in enumerate(csv_rows):
                if idx == 0 and row and row[0].strip().lower() == "submit_url":
                    continue
                for cell in row[:2]:
                    canon = normalize_url(cell)
                    if canon.ok:
                        if canon.canonical_key not in txt_keys:
                            txt_urls.append(canon.submit_url)
                            txt_keys.add(canon.canonical_key)
                        break
            txt_removed: set[str] = set()
            if self.txt_path.is_file():
                for raw_line in self.txt_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    canon = normalize_url(line)
                    if not canon.ok:
                        continue
                    if canon.canonical_key in remove_set:
                        txt_removed.add(canon.canonical_key)
                    elif canon.canonical_key not in txt_keys:
                        txt_urls.append(canon.submit_url)
                        txt_keys.add(canon.canonical_key)

            csv_tmp = self.csv_path.with_name(f"{self.csv_path.name}.tmp")
            with csv_tmp.open("w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerows(csv_rows or [CSV_HEADER])
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(csv_tmp, self.csv_path)

            txt_tmp = self.txt_path.with_name(f"{self.txt_path.name}.tmp")
            with txt_tmp.open("w", encoding="utf-8") as fh:
                for idx, url in enumerate(txt_urls):
                    fh.write(_format_txt_entry(idx, url))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(txt_tmp, self.txt_path)

            remaining_file_keys: set[str] = set()
            with self.csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                for idx, row in enumerate(csv.reader(fh)):
                    if idx == 0 and row and row[0].strip().lower() == "submit_url":
                        continue
                    for cell in row[:2]:
                        canon = normalize_url(cell)
                        if canon.ok:
                            remaining_file_keys.add(canon.canonical_key)
                            break
            for url in txt_urls:
                canon = normalize_url(url)
                if canon.ok:
                    remaining_file_keys.add(canon.canonical_key)

            self._file_keys = remaining_file_keys
            self._seen_keys = self._file_keys | self._external_keys
            self._txt_count = len(txt_urls)
            self._remember_file_signatures()
            removed = len(csv_removed | txt_removed)
            if removed:
                self._record_invalidation(
                    "CACHE_KEYS_REMOVED",
                    f"Cache invalidated: {removed} link dihapus dari ready_links.csv/TXT setelah commit DB",
                )
            return removed

    def update_categories(self, category_map: dict[str, str]) -> int:
        """Atomically rewrite CSV rows whose canonical_key needs a corrected category."""
        clean_map = {k.strip(): v.strip() for k, v in category_map.items() if k.strip() and v.strip()}
        if not clean_map:
            return 0

        with self._lock:
            self._reload_if_changed_externally()
            if not self.csv_path.is_file():
                return 0
            with self.csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.reader(fh))

            updated = 0
            for idx, row in enumerate(rows):
                if idx == 0 and row and row[0].strip().lower() == "submit_url":
                    continue
                if len(row) < 3:
                    continue
                key = row[1].strip()
                if not key:
                    canon = normalize_url(row[0])
                    key = canon.canonical_key if canon.ok else ""
                new_cat = clean_map.get(key)
                if new_cat and row[2] != new_cat:
                    row[2] = new_cat
                    updated += 1

            if updated == 0:
                return 0

            csv_tmp = self.csv_path.with_name(f"{self.csv_path.name}.tmp")
            with csv_tmp.open("w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerows(rows)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(csv_tmp, self.csv_path)
            self._remember_file_signatures()
            return updated

    def backfill_from_repo(self, repo: Repository) -> dict[str, int]:
        """Sync verified items in SQLite into CSV/TXT and purge any stale evidence rows."""
        items = repo.list_ready_or_submitted_for_sink()
        appended = 0
        purge_ids: list[int] = []
        for it in items:
            written = self.append_if_new(
                submit_url=it["submit_url"],
                canonical_key=it["canonical_key"],
                category=it["category"],
                score=int(it.get("heuristic_score") or 0),
                source=it["source"],
                title=it.get("page_title") or "",
                verified_at=it.get("verified_at") or "",
            )
            if written:
                appended += 1
            purge_ids.append(int(it["id"]))

        purged = repo.purge_evidence(purge_ids)
        return {"appended": appended, "purged_evidence": purged, "total_in_files": self.count()}

    async def sync_optional_sheets(
        self,
        sheet_urls: tuple[str, ...] | list[str],
        repo: Repository,
        proxy_url: str = "",
    ) -> dict[str, Any]:
        """Optional secondary check: read up to 4 Google Sheets CSV exports to skip duplicates."""
        clean_urls = [to_gsheet_csv_url(u) for u in sheet_urls if u.strip()][:4]
        if not clean_urls:
            return {"synced_sheets": 0, "excluded_existing": 0, "excluded_new": 0, "errors": []}

        kwargs: dict[str, Any] = {"timeout": 15.0, "follow_redirects": True}
        if proxy_url:
            kwargs["proxy"] = proxy_url

        found_canons = []
        errors: list[str] = []
        synced = 0

        async with httpx.AsyncClient(**kwargs) as client:
            for url in clean_urls:
                try:
                    resp = await client.get(url, headers={"User-Agent": "judol-hunter-sync/0.5"})
                    if resp.status_code != 200:
                        errors.append(f"{url[:60]} -> HTTP {resp.status_code}")
                        continue
                    synced += 1
                    for raw_token in extract_urls_from_text(resp.text):
                        canon = normalize_url(raw_token)
                        if canon.ok:
                            found_canons.append(canon)
                except Exception as exc:
                    errors.append(f"{url[:60]} -> {type(exc).__name__}")
                    logger.warning("Optional sheet sync failed for %s: %s", url, exc)

        if found_canons:
            self.register_external_keys([c.canonical_key for c in found_canons])
            res = repo.exclude_urls(found_canons)
        else:
            res = {"excluded_existing": 0, "excluded_new": 0}

        return {
            "synced_sheets": synced,
            "found_urls": len(found_canons),
            "excluded_existing": res["excluded_existing"],
            "excluded_new": res["excluded_new"],
            "errors": errors,
        }

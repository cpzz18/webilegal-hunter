"""Background worker coordinator for collectors, verifier batches, AI failover, and sync."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from typing import Any

from judol_hunter.config import Config
from judol_hunter.domain.canonical import normalize_url
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.collectors import (
    URLSCAN_QUERIES,
    collect_urlscan,
    collect_urlscan_ip_pivots,
    ingest_raw_urls,
    run_certstream_listener,
)
from judol_hunter.services.verifier import WebVerifier
from judol_hunter.storage.csv_sink import ReadyFileSink
from judol_hunter.storage.repository import Repository, VerificationRecord, utc_now_iso

logger = logging.getLogger("judol_hunter.coordinator")
_SETTINGS_SHEETS_KEY = "optional_sheet_urls"


class WorkerCoordinator:
    """Coordinates CertStream, URLScan, Snowball, AI failover, CSV/TXT auto-write, and cache purge."""

    def __init__(
        self,
        config: Config,
        repo: Repository,
        verifier: WebVerifier,
        ai_judge: MultiProviderAIJudge,
        sink: ReadyFileSink,
    ) -> None:
        self._cfg = config
        self._repo = repo
        self._verifier = verifier
        self._ai = ai_judge
        self._sink = sink
        self._stop_event: asyncio.Event | None = None
        self._tasks: list[asyncio.Task[Any]] = []
        self._recent_pivot_ips: deque[str] = deque(maxlen=40)
        self.verifier_running = False
        self.collectors_running = False
        self.last_collector_run: dict[str, Any] = {}
        self.last_sheet_sync: dict[str, Any] = {}
        self._last_sheet_sync_at: float | None = None
        self._last_sheet_error_at: float | None = None
        self._started_at = time.time()

    def notifications(self) -> list[dict[str, Any]]:
        """Return newest AI rate-limit events with timestamps."""
        items = [ev for ev in self._ai.recent_events if ev.get("code") == "AI_RATE_LIMIT"]
        items.sort(key=lambda item: float(item.get("timestamp") or 0.0), reverse=True)
        return items[:40]

    def get_sheet_urls(self) -> list[str]:
        raw = self._repo.get_setting(_SETTINGS_SHEETS_KEY, "")
        if raw != "":
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    return [str(u).strip() for u in parsed if str(u).strip()][:4]
            except ValueError:
                pass
        return list(self._cfg.sheet_urls)[:4]

    def set_sheet_urls(self, urls: list[str]) -> list[str]:
        clean = [u.strip() for u in urls if u.strip()][:4]
        self._repo.set_setting(_SETTINGS_SHEETS_KEY, json.dumps(clean))
        return clean

    def status(self) -> dict[str, Any]:
        last_sync_at = self._last_sheet_sync_at
        return {
            "verifier_running": self.verifier_running,
            "collectors_running": self.collectors_running,
            "active_tasks": sum(1 for t in self._tasks if not t.done()),
            "last_collector_run": self.last_collector_run,
            "last_sheet_sync": self.last_sheet_sync,
            "last_sheet_sync_at": last_sync_at,
            "sheet_sync_age_seconds": max(0, int(time.time() - last_sync_at)) if last_sync_at else None,
            "csv_count": self._sink.count(),
            "csv_path": str(self._sink.csv_path),
            "txt_path": str(self._sink.txt_path),
        }

    async def sync_sheets_if_configured(self) -> dict[str, Any]:
        urls = self.get_sheet_urls()
        if not urls:
            self.last_sheet_sync = {"synced_sheets": 0, "mode": "local_only"}
            self._last_sheet_sync_at = time.time()
            self._last_sheet_error_at = None
            return self.last_sheet_sync
        res = await self._sink.sync_optional_sheets(urls, self._repo, proxy_url=self._cfg.proxy_url)
        res["mode"] = "sheets_enabled"
        self.last_sheet_sync = res
        sync_errors = res.get("errors") or []
        if sync_errors:
            self._last_sheet_error_at = time.time()
        else:
            self._last_sheet_error_at = None
        if res.get("synced_sheets", 0) > 0:
            self._last_sheet_sync_at = time.time()
        return res

    def warnings(self) -> list[dict[str, Any]]:
        warnings: list[dict[str, Any]] = [
            *self._ai.active_warnings(),
            *list(self._sink.invalidation_events),
        ]
        if self.get_sheet_urls():
            sync_errors = self.last_sheet_sync.get("errors") or []
            if sync_errors:
                warnings.append(
                    {
                        "level": "warning",
                        "code": "SHEET_SYNC_FAILED",
                        "message": f"Sync Google Sheets gagal/parsial ({len(sync_errors)} error); klik Simpan & Sync.",
                        "timestamp": self._last_sheet_error_at or time.time(),
                    }
                )
            reference = self._last_sheet_sync_at or self._started_at
            age = max(0, int(time.time() - reference))
            threshold = self._cfg.scrape_interval_minutes * 60 * 2
            if age > threshold:
                age_minutes = age // 60
                message = (
                    f"Data sheet sudah {age_minutes} menit tidak disinkronkan; klik Simpan & Sync."
                    if self._last_sheet_sync_at
                    else f"Sheet belum disinkronkan sejak server hidup ({age_minutes} menit); klik Simpan & Sync."
                )
                warnings.append(
                    {
                        "level": "warning",
                        "code": "SHEET_SYNC_STALE",
                        "message": message,
                        "age_seconds": age,
                        "timestamp": reference,
                    }
                )
        return warnings

    async def start(self, enable_verifier: bool = True, enable_collectors: bool = False) -> None:
        if self._tasks and any(not t.done() for t in self._tasks):
            await self.stop()

        self._stop_event = asyncio.Event()
        self._tasks = []
        self._repo.reset_stuck_verifying(older_than_minutes=2)
        self._sink.backfill_from_repo(self._repo)

        if enable_verifier:
            self.verifier_running = True
            self._tasks.append(asyncio.create_task(self._verify_loop(self._stop_event)))
            if self._cfg.ai_providers:
                self._tasks.append(asyncio.create_task(self._ai_loop(self._stop_event)))
        if enable_collectors:
            self.collectors_running = True
            self._tasks.append(asyncio.create_task(run_certstream_listener(self._repo, self._stop_event)))
            self._tasks.append(asyncio.create_task(self._periodic_poll_loop(self._stop_event)))

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        self.verifier_running = False
        self.collectors_running = False

    async def run_collectors_once(
        self,
        sources: list[str] | None = None,
        custom_queries: list[str] | None = None,
    ) -> dict[str, Any]:
        sheet_res = await self.sync_sheets_if_configured()

        selected = set(sources or ["urlscan", "pivots"])
        summary: dict[str, Any] = {"ran_at": utc_now_iso(), "sheets": sheet_res}

        if "urlscan" in selected:
            custom = [q.strip() for q in (custom_queries or []) if q.strip()]
            queries = tuple(custom) if custom else URLSCAN_QUERIES
            summary["urlscan"] = await collect_urlscan(
                self._repo,
                api_key=self._cfg.urlscan_api_key,
                queries=queries,
                proxy_url=self._cfg.proxy_url,
            )
        if "pivots" in selected:
            summary["ip_pivots"] = await collect_urlscan_ip_pivots(
                self._repo,
                api_key=self._cfg.urlscan_api_key,
                proxy_url=self._cfg.proxy_url,
                extra_ips=list(self._recent_pivot_ips),
            )

        self.last_collector_run = summary
        return summary

    async def verify_once_batch(self, limit: int | None = None) -> int:
        batch_limit = limit or self._cfg.verifier_concurrency
        pending = self._repo.fetch_pending_verification(limit=batch_limit)
        if not pending:
            return 0

        sem = asyncio.Semaphore(self._cfg.verifier_concurrency)

        async def _worker(cand: dict[str, Any]) -> None:
            async with sem:
                try:
                    if self._sink.has_key(cand["canonical_key"]):
                        self._repo.exclude_urls([normalize_url(cand["submit_url"])])
                        return

                    rec_dict, outlinks = await self._verifier.verify_candidate(cand)
                    self._repo.save_verification(VerificationRecord(**rec_dict))

                    if rec_dict["status"] == "queued":
                        origin_ip = rec_dict.get("origin_ip") or ""
                        if origin_ip and origin_ip not in self._recent_pivot_ips:
                            self._recent_pivot_ips.append(origin_ip)
                        self._sink.append_if_new(
                            submit_url=cand["submit_url"],
                            canonical_key=cand["canonical_key"],
                            category=rec_dict["category"],
                            score=int(rec_dict["heuristic_score"]),
                            source=cand["source"],
                            title=rec_dict.get("page_title") or "",
                        )

                    if outlinks:
                        ingest_raw_urls(
                            self._repo,
                            outlinks,
                            source="snowball",
                            source_detail=cand["canonical_key"],
                            parent_id=cand["id"],
                            priority_boost=8.0,
                        )
                except Exception as exc:
                    logger.exception("Unhandled error verifying %s: %s", cand.get("canonical_key"), exc)

        await asyncio.gather(*(_worker(c) for c in pending))
        return len(pending)

    async def _verify_loop(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            try:
                processed = await self.verify_once_batch()
                if processed == 0:
                    await asyncio.wait_for(stop_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("Verifier loop error: %s", exc)
                await asyncio.sleep(2.0)

    async def _ai_loop(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            try:
                processed = await self._ai.process_pending_ai(
                    self._repo,
                    batch_size=self._cfg.ai_batch_size,
                    sink=self._sink,
                )
                if processed == 0:
                    timeout = max(3.0, self._ai.next_retry_wait_seconds())
                    await asyncio.wait_for(stop_event.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("AI loop error: %s", exc)
                await asyncio.sleep(3.0)

    async def _periodic_poll_loop(self, stop_event: asyncio.Event) -> None:
        interval = max(120.0, float(self._cfg.scrape_interval_minutes * 60))
        while not stop_event.is_set():
            try:
                await self.run_collectors_once()
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("Periodic collector loop error: %s", exc)
                await asyncio.sleep(10.0)

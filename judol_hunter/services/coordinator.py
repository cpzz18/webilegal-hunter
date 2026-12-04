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
    UrlscanKeyPool,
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
_SNOWBALL_BACKPRESSURE_LIMIT = 20_000


def _mask_api_key(raw: str) -> str:
    """Return masked API key safe for logs/UI, never exposing raw secrets."""
    clean = (raw or "").strip()
    if not clean:
        return "tanpa API key"
    if len(clean) <= 4:
        return "****"
    return f"****{clean[-4:]}"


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
        effective_keys = config.urlscan_api_keys or (
            (config.urlscan_api_key,) if config.urlscan_api_key.strip() else ()
        )
        self._urlscan_pool = UrlscanKeyPool(effective_keys)
        self._urlscan_events: deque[dict[str, Any]] = deque(maxlen=20)
        self._urlscan_seq = 0
        self._persisted_ai_event_ids: set[str] = set()
        self._urlscan_state: dict[str, Any] = {
            "status": "ok",
            "error_code": "",
            "message": "",
            "http_status": 0,
            "retry_after_seconds": None,
            "blocked_until": 0.0,
            "timestamp": None,
            "api_key_masked": _mask_api_key(effective_keys[0] if effective_keys else ""),
        }
        self._telemetry: dict[str, Any] = {
            "checked_total": 0,
            "queued_total": 0,
            "needs_ai_total": 0,
            "dead_total": 0,
            "rejected_total": 0,
            "biolink_total": 0,
            "isp_blocked_total": 0,
            "timeout_total": 0,
            "dns_failed_total": 0,
            "last_batch_at": None,
            "last_batch_size": 0,
            "last_batch_duration_s": 0.0,
        }

    def _sync_ai_events_to_repo(self) -> None:
        for ev in list(self._ai.recent_events):
            ev_id = str(ev.get("id") or "")
            if not ev_id or ev_id in self._persisted_ai_event_ids:
                continue
            self._persisted_ai_event_ids.add(ev_id)
            if len(self._persisted_ai_event_ids) > 200:
                self._persisted_ai_event_ids = {str(x.get("id") or "") for x in self._ai.recent_events}
            if ev.get("code") != "AI_RATE_LIMIT":
                continue
            self._repo.add_notification(
                code="AI_RATE_LIMIT",
                level=str(ev.get("level") or "warning"),
                title=str(ev.get("title") or "AI limit"),
                message=str(ev.get("message") or ""),
                source="ai",
                api_key_masked="",
                created_at=float(ev.get("timestamp") or time.time()),
            )

    def notifications(self) -> list[dict[str, Any]]:
        """Return persisted inbox notifications (AI & URLScan) ordered newest first."""
        self._sync_ai_events_to_repo()
        return self._repo.list_notifications(limit=50)

    def mark_notifications_read(self) -> int:
        """Mark all persisted inbox notifications as read."""
        self._sync_ai_events_to_repo()
        return self._repo.mark_notifications_read()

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
            "verifier_telemetry": dict(self._telemetry),
            "urlscan_health": {**self._urlscan_state, **self._urlscan_pool.snapshot()},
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
        checked = int(self._telemetry["checked_total"])
        if not self._cfg.proxy_url and checked >= 20:
            isp_cnt = int(self._telemetry["isp_blocked_total"])
            to_cnt = int(self._telemetry["timeout_total"])
            dns_cnt = int(self._telemetry["dns_failed_total"])
            blocked_cnt = isp_cnt + to_cnt + dns_cnt
            if (blocked_cnt / checked) >= 0.75:
                warnings.append(
                    {
                        "level": "warning",
                        "code": "VERIFIER_NETWORK_BLOCKED",
                        "message": (
                            f"Verifier gagal pada {blocked_cnt}/{checked} URL di jaringan langsung "
                            f"(TrustPositif: {isp_cnt}, Timeout: {to_cnt}, DNS: {dns_cnt}); "
                            "nyalakan Cloudflare WARP atau isi HUNTER_PROXY_URL."
                        ),
                        "timestamp": self._telemetry["last_batch_at"] or time.time(),
                    }
                )
        if self._urlscan_state.get("status") != "ok":
            err_code = str(self._urlscan_state.get("error_code") or "URLSCAN_UNAVAILABLE")
            warnings.append(
                {
                    "level": "error" if err_code == "URLSCAN_AUTH_ERROR" else "warning",
                    "code": err_code,
                    "source": "urlscan",
                    "is_limit": True,
                    "message": str(self._urlscan_state.get("message") or ""),
                    "timestamp": self._urlscan_state.get("timestamp") or time.time(),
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

    def _record_urlscan_result(self, res: dict[str, Any], phase: str) -> None:
        raw_events = list(res.get("events") or [])
        for ev in raw_events:
            self._urlscan_seq += 1
            ev_ts = float(ev.get("timestamp") or time.time())
            item = {
                **ev,
                "id": f"urlscan-{self._urlscan_seq}-{int(ev_ts * 1000)}",
            }
            self._urlscan_events.append(item)
            self._repo.add_notification(
                code=str(item.get("code") or "URLSCAN_RATE_LIMIT"),
                level=str(item.get("level") or "warning"),
                title=str(item.get("title") or "URLScan limit"),
                message=str(item.get("message") or ""),
                source="urlscan",
                api_key_masked=str(item.get("api_key_masked") or ""),
                created_at=ev_ts,
            )

        res_status = str(res.get("status") or "ok")
        pool_snap = self._urlscan_pool.snapshot()
        key_masked = _mask_api_key(self._cfg.urlscan_api_key)
        now = time.time()
        if res_status == "ok":
            self._urlscan_state.update(
                {
                    "status": "ok",
                    "error_code": "",
                    "message": "",
                    "http_status": int(res.get("http_status") or 0),
                    "retry_after_seconds": None,
                    "blocked_until": 0.0,
                    "timestamp": now,
                    "api_key_masked": key_masked,
                }
            )
            return

        err_code = str(res.get("error_code") or "URLSCAN_UNAVAILABLE")
        http_status = int(res.get("http_status") or 0)
        detail = str(res.get("error_message") or "").strip()
        retry_after = res.get("retry_after_seconds")

        if err_code == "URLSCAN_RATE_LIMIT":
            title = "URLScan limit"
            retry_note = f" Coba lagi dalam ~{int(retry_after)} detik." if retry_after else ""
            scope_note = (
                f"Semua {pool_snap['total_keys']} API key URLScan limit"
                if pool_snap["total_keys"] > 1
                else f"API key URLScan ({key_masked}) terkena limit pencarian"
            )
            message = f"{scope_note} (HTTP {http_status or 429}).{retry_note}"
            level = "warning"
        elif err_code == "URLSCAN_AUTH_ERROR":
            title = "API key URLScan ditolak"
            scope_note = (
                f"Semua {pool_snap['total_keys']} API key URLScan ditolak"
                if pool_snap["total_keys"] > 1
                else f"API key URLScan ({key_masked}) tidak valid atau dicabut"
            )
            message = f"{scope_note} (HTTP {http_status or 401}); cek HUNTER_URLSCAN_API_KEY."
            level = "error"
        else:
            title = "URLScan tidak dapat mencari"
            detail_note = f": {detail[:100]}" if detail else ""
            message = f"Pencarian urlscan ({phase}) gagal total{detail_note}"
            level = "warning"

        blocked_until = now + float(retry_after) if retry_after else 0.0
        self._urlscan_state.update(
            {
                "status": res_status,
                "error_code": err_code,
                "message": message,
                "http_status": http_status,
                "retry_after_seconds": retry_after,
                "blocked_until": blocked_until,
                "timestamp": now,
                "api_key_masked": key_masked,
            }
        )
        if not raw_events and res_status == "unavailable":
            self._urlscan_seq += 1
            self._urlscan_events.append(
                {
                    "id": f"urlscan-{self._urlscan_seq}-{int(now * 1000)}",
                    "level": level,
                    "code": err_code,
                    "title": title,
                    "message": message,
                    "timestamp": now,
                    "source": "urlscan",
                    "api_key_masked": key_masked,
                }
            )
            self._repo.add_notification(
                code=err_code,
                level=level,
                title=title,
                message=message,
                source="urlscan",
                api_key_masked=key_masked,
                created_at=now,
            )

    async def run_collectors_once(
        self,
        sources: list[str] | None = None,
        custom_queries: list[str] | None = None,
    ) -> dict[str, Any]:
        sheet_res = await self.sync_sheets_if_configured()

        selected = set(sources or ["urlscan", "pivots"])
        summary: dict[str, Any] = {"ran_at": utc_now_iso(), "sheets": sheet_res}
        urlscan_failed_code = ""

        if "urlscan" in selected:
            custom = [q.strip() for q in (custom_queries or []) if q.strip()]
            queries = tuple(custom) if custom else URLSCAN_QUERIES
            urlscan_res = await collect_urlscan(
                self._repo,
                api_key=self._cfg.urlscan_api_key,
                queries=queries,
                proxy_url=self._cfg.proxy_url,
                key_pool=self._urlscan_pool,
            )
            summary["urlscan"] = urlscan_res
            self._record_urlscan_result(urlscan_res, "urlscan")
            if urlscan_res.get("status") != "ok":
                urlscan_failed_code = str(urlscan_res.get("error_code") or "URLSCAN_UNAVAILABLE")

        if "pivots" in selected:
            if (
                urlscan_failed_code in ("URLSCAN_RATE_LIMIT", "URLSCAN_AUTH_ERROR")
                and not self._urlscan_pool.has_available_key()
            ):
                summary["ip_pivots"] = {
                    "inserted": 0,
                    "duplicates": 0,
                    "pivoted_ips": 0,
                    "status": "skipped",
                    "error_code": urlscan_failed_code,
                    "http_status": summary["urlscan"].get("http_status", 0),
                    "error_message": "Dilewati karena semua API key urlscan limit/ditolak",
                    "retry_after_seconds": summary["urlscan"].get("retry_after_seconds"),
                    "events": [],
                }
            else:
                pivots_res = await collect_urlscan_ip_pivots(
                    self._repo,
                    api_key=self._cfg.urlscan_api_key,
                    proxy_url=self._cfg.proxy_url,
                    extra_ips=list(self._recent_pivot_ips),
                    key_pool=self._urlscan_pool,
                )
                summary["ip_pivots"] = pivots_res
                if not urlscan_failed_code:
                    self._record_urlscan_result(pivots_res, "ip_pivot")

        self.last_collector_run = summary
        return summary

    def _record_telemetry(self, rec_dict: dict[str, Any]) -> None:
        self._telemetry["checked_total"] += 1
        status = str(rec_dict.get("status") or "")
        reason = str(rec_dict.get("judge_reason") or "").lower()
        if status == "queued":
            self._telemetry["queued_total"] += 1
        elif status == "needs_ai":
            self._telemetry["needs_ai_total"] += 1
        elif status == "rejected_local":
            self._telemetry["rejected_total"] += 1
            if "bio-link" in reason:
                self._telemetry["biolink_total"] += 1
        elif status == "dead":
            self._telemetry["dead_total"] += 1
            if "trustpositif" in reason or "blockpage" in reason:
                self._telemetry["isp_blocked_total"] += 1
            elif "timeout" in reason or "timed out" in reason:
                self._telemetry["timeout_total"] += 1
            elif "nxdomain" in reason or "could not resolve" in reason or "dnserror" in reason:
                self._telemetry["dns_failed_total"] += 1

    async def verify_once_batch(self, limit: int | None = None) -> int:
        batch_limit = limit or self._cfg.verifier_concurrency
        pending = await asyncio.to_thread(self._repo.fetch_pending_verification, batch_limit)
        if not pending:
            return 0

        batch_started = time.monotonic()
        discovered_backlog = await asyncio.to_thread(self._repo.count_discovered)
        allow_snowball = discovered_backlog < _SNOWBALL_BACKPRESSURE_LIMIT
        per_url_timeout = max(15.0, float(self._cfg.http_timeout) * 2.5 + 8.0)
        sem = asyncio.Semaphore(self._cfg.verifier_concurrency)

        async def _worker(cand: dict[str, Any]) -> None:
            async with sem:
                try:
                    if self._sink.has_key(cand["canonical_key"]):
                        await asyncio.to_thread(self._repo.exclude_urls, [normalize_url(cand["submit_url"])])
                        return

                    try:
                        rec_dict, outlinks = await asyncio.wait_for(
                            self._verifier.verify_candidate(cand),
                            timeout=per_url_timeout,
                        )
                    except asyncio.TimeoutError:
                        rec_dict = {
                            "candidate_id": cand["id"],
                            "status": "dead",
                            "category": "unknown",
                            "heuristic_score": 0,
                            "ai_confidence": 0.0,
                            "priority_score": 0.0,
                            "origin_ip": "",
                            "judge_reason": f"Verifier timeout exceeded ({per_url_timeout:.0f}s)",
                            "final_url": cand["submit_url"],
                            "http_status": 0,
                            "page_title": "",
                            "matched_signals": [],
                            "html_excerpt": "",
                        }
                        outlinks = []
                    except Exception as verify_exc:
                        logger.warning("Verifier error on %s: %s", cand.get("canonical_key"), verify_exc)
                        rec_dict = {
                            "candidate_id": cand["id"],
                            "status": "dead",
                            "category": "unknown",
                            "heuristic_score": 0,
                            "ai_confidence": 0.0,
                            "priority_score": 0.0,
                            "origin_ip": "",
                            "judge_reason": f"Verifier error: {type(verify_exc).__name__}",
                            "final_url": cand["submit_url"],
                            "http_status": 0,
                            "page_title": "",
                            "matched_signals": [],
                            "html_excerpt": "",
                        }
                        outlinks = []

                    await asyncio.to_thread(self._repo.save_verification, VerificationRecord(**rec_dict))
                    self._record_telemetry(rec_dict)

                    if rec_dict["status"] == "queued":
                        origin_ip = rec_dict.get("origin_ip") or ""
                        if origin_ip and origin_ip not in self._recent_pivot_ips:
                            self._recent_pivot_ips.append(origin_ip)
                        await asyncio.to_thread(
                            self._sink.append_if_new,
                            cand["submit_url"],
                            cand["canonical_key"],
                            rec_dict["category"],
                            int(rec_dict["heuristic_score"]),
                            cand["source"],
                            rec_dict.get("page_title") or "",
                        )

                    can_follow_snowball = allow_snowball and not (
                        cand.get("source") == "snowball" and rec_dict["status"] != "queued"
                    )
                    if outlinks and can_follow_snowball:
                        await asyncio.to_thread(
                            ingest_raw_urls,
                            self._repo,
                            outlinks[:15],
                            "snowball",
                            cand["canonical_key"],
                            cand["id"],
                            1.0,
                        )
                except Exception as exc:
                    logger.exception("Unhandled error verifying %s: %s", cand.get("canonical_key"), exc)

        await asyncio.gather(*(_worker(c) for c in pending))
        self._telemetry["last_batch_at"] = time.time()
        self._telemetry["last_batch_size"] = len(pending)
        self._telemetry["last_batch_duration_s"] = round(time.monotonic() - batch_started, 2)
        return len(pending)

    async def _verify_loop(self, stop_event: asyncio.Event) -> None:
        last_stuck_reset = time.monotonic()
        while not stop_event.is_set():
            try:
                now = time.monotonic()
                if now - last_stuck_reset >= 60.0:
                    await asyncio.to_thread(self._repo.reset_stuck_verifying, 3)
                    last_stuck_reset = now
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

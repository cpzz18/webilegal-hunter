"""FastAPI server for the High-Yield Personal Scraper with Single-CSV Sink & Optional Sheet Sync."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from judol_hunter.ai_judge import MultiProviderAIJudge
from judol_hunter.canonical import extract_urls_from_text, normalize_url
from judol_hunter.collectors import (
    URLSCAN_QUERIES,
    collect_urlscan,
    collect_urlscan_ip_pivots,
    ingest_raw_urls,
    ingest_text_blob,
    run_certstream_listener,
)
from judol_hunter.config import Config
from judol_hunter.csv_sink import ReadyFileSink, to_gsheet_csv_url
from judol_hunter.repository import Repository, VerificationRecord, utc_now_iso
from judol_hunter.verifier import WebVerifier

logger = logging.getLogger("judol_hunter.app")
_WEB_INDEX = Path(__file__).parent / "web" / "index.html"
_SETTINGS_SHEETS_KEY = "optional_sheet_urls"


class SeedDropRequest(BaseModel):
    text: str = Field(min_length=1, max_length=500_000)
    source: str = Field(default="manual_seed", min_length=1, max_length=50)
    source_detail: str = Field(default="", max_length=150)


class ExcludeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=500_000)


class SheetConfigRequest(BaseModel):
    urls: list[str] = Field(default_factory=list, max_length=4)


class ScrapeRunRequest(BaseModel):
    sources: list[str] = Field(default_factory=lambda: ["urlscan", "pivots"], max_length=5)
    custom_queries: list[str] = Field(default_factory=list, max_length=20)


class PopBatchRequest(BaseModel):
    limit: int = Field(default=20, ge=1, le=20)


class UndoBatchRequest(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=20)


class WorkerToggleRequest(BaseModel):
    enable_collectors: bool = True
    enable_verifier: bool = True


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
        self._started_at = time.time()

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
            return self.last_sheet_sync
        res = await self._sink.sync_optional_sheets(urls, self._repo, proxy_url=self._cfg.proxy_url)
        res["mode"] = "sheets_enabled"
        self.last_sheet_sync = res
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
        # Optional secondary logic: sync configured Sheets first so duplicates are skipped early.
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
                    # Skip network fetch completely if already recorded in local CSV or optional Sheets.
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


def _envelope(data: Any = None, message: str = "OK") -> dict[str, Any]:
    return {"status": "success", "message": message, "data": data}


def create_app(
    config: Config,
    repo: Repository | None = None,
    sink: ReadyFileSink | None = None,
    auto_start_workers: bool = False,
    auto_start_collectors: bool = False,
) -> FastAPI:
    """Create FastAPI Personal Scraper application with explicit DI and clean shutdown."""
    db_repo = repo or Repository(config.db_path)
    file_sink = sink or ReadyFileSink(config.ready_csv_path, config.ready_txt_path)
    verifier = WebVerifier(
        proxy_url=config.proxy_url,
        timeout_seconds=config.http_timeout,
        has_ai=bool(config.ai_providers),
    )
    ai_judge = MultiProviderAIJudge(config.ai_providers)
    coordinator = WorkerCoordinator(config, db_repo, verifier, ai_judge, file_sink)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        db_repo.reset_stuck_verifying(older_than_minutes=2)
        file_sink.backfill_from_repo(db_repo)
        catalog_task = (
            asyncio.create_task(ai_judge.validate_models_catalog())
            if config.ai_providers
            else None
        )
        if auto_start_workers:
            await coordinator.start(
                enable_verifier=True,
                enable_collectors=auto_start_collectors,
            )
        try:
            yield
        finally:
            await coordinator.stop()
            if catalog_task is not None:
                catalog_task.cancel()
                await asyncio.gather(catalog_task, return_exceptions=True)
            if repo is None:
                db_repo.close()

    app = FastAPI(title="Judol Hunter API", version="0.4.0", lifespan=lifespan)

    @app.middleware("http")
    async def security_headers_middleware(request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not _WEB_INDEX.is_file():
            raise HTTPException(status_code=500, detail="Cockpit HTML missing")
        return HTMLResponse(_WEB_INDEX.read_text(encoding="utf-8"))

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        try:
            db_repo.get_stats()
            return JSONResponse({"status": "ready"})
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"DB unavailable: {exc}") from exc

    @app.get("/api/stats")
    async def get_stats() -> dict[str, Any]:
        return _envelope(
            {
                "stats": db_repo.get_stats(),
                "workers": coordinator.status(),
                "ai_providers": ai_judge.status_snapshot(),
                "warnings": coordinator.warnings(),
                "proxy_configured": bool(config.proxy_url),
                "sheet_urls": coordinator.get_sheet_urls(),
            }
        )

    @app.post("/api/workers/start")
    async def start_workers(payload: WorkerToggleRequest) -> dict[str, Any]:
        await coordinator.start(
            enable_verifier=payload.enable_verifier,
            enable_collectors=payload.enable_collectors,
        )
        return _envelope(coordinator.status(), message="Scraper & verifier aktif")

    @app.post("/api/workers/stop")
    async def stop_workers() -> dict[str, Any]:
        await coordinator.stop()
        return _envelope(coordinator.status(), message="Worker dihentikan")

    @app.post("/api/scrape/run")
    async def run_scrape(payload: ScrapeRunRequest | None = None) -> dict[str, Any]:
        req = payload or ScrapeRunRequest()
        summary = await coordinator.run_collectors_once(
            sources=req.sources,
            custom_queries=req.custom_queries,
        )
        return _envelope(summary, message="Siklus scraping selesai")

    @app.get("/api/results")
    async def list_results(limit: int = 120, category: str = "", source: str = "") -> dict[str, Any]:
        return _envelope(
            {"items": db_repo.list_ready_candidates(limit=limit, category=category, source=source)}
        )

    @app.delete("/api/results/{candidate_id}")
    async def reject_result(candidate_id: int) -> dict[str, Any]:
        canonical_key = db_repo.reject_candidate_with_key(candidate_id)
        if canonical_key is None:
            raise HTTPException(status_code=404, detail="Kandidat tidak ditemukan")
        file_sink.remove_keys({canonical_key})
        return _envelope({"rejected": True})

    @app.post("/api/batch/pop")
    async def pop_batch(payload: PopBatchRequest | None = None) -> dict[str, Any]:
        req = payload or PopBatchRequest()
        items = db_repo.pop_batch_for_submit(limit=req.limit)
        return _envelope({"items": items})

    @app.post("/api/batch/undo")
    async def undo_batch(payload: UndoBatchRequest) -> dict[str, Any]:
        restored = db_repo.undo_batch(payload.ids)
        return _envelope({"restored": restored}, message=f"{restored} link dikembalikan")

    @app.get("/api/export/csv")
    async def export_ready_csv() -> FileResponse:
        file_sink.backfill_from_repo(db_repo)
        return FileResponse(
            path=file_sink.csv_path,
            media_type="text/csv; charset=utf-8",
            filename="ready_links.csv",
        )

    @app.get("/api/export/txt")
    async def export_ready_txt() -> FileResponse:
        file_sink.backfill_from_repo(db_repo)
        return FileResponse(
            path=file_sink.txt_path,
            media_type="text/plain; charset=utf-8",
            filename="ready_links.txt",
        )

    @app.get("/api/sheets/config")
    async def get_sheets_config() -> dict[str, Any]:
        urls = coordinator.get_sheet_urls()
        return _envelope(
            {
                "urls": urls,
                "csv_preview_urls": [to_gsheet_csv_url(u) for u in urls],
                "last_sync": coordinator.last_sheet_sync,
            }
        )

    @app.post("/api/sheets/config")
    async def save_sheets_config(payload: SheetConfigRequest) -> dict[str, Any]:
        saved = coordinator.set_sheet_urls(payload.urls)
        sync_res = await coordinator.sync_sheets_if_configured()
        return _envelope({"urls": saved, "sync": sync_res}, message="Konfigurasi sheet tersimpan")

    @app.post("/api/seeds")
    async def drop_seeds(payload: SeedDropRequest) -> dict[str, Any]:
        result = ingest_text_blob(
            db_repo,
            payload.text,
            source=payload.source,
            source_detail=payload.source_detail,
        )
        return _envelope(result, message=f"{result['inserted']} URL baru masuk antrean")

    @app.post("/api/exclude")
    async def exclude_links(payload: ExcludeRequest) -> dict[str, Any]:
        raw_urls = extract_urls_from_text(payload.text)
        valid_canons = [c for c in (normalize_url(u) for u in raw_urls) if c.ok]
        result = db_repo.exclude_urls(valid_canons)
        keys = [c.canonical_key for c in valid_canons]
        file_sink.register_external_keys(keys)
        file_sink.remove_keys(keys)
        return _envelope(result, message="Exclude list diterapkan")

    app.state.repo = db_repo
    app.state.sink = file_sink
    app.state.coordinator = coordinator
    return app

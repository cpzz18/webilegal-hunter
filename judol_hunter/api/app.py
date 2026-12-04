"""FastAPI server for the Personal Scraper with StaticFiles caching, pools shutdown, and JSON envelope."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from judol_hunter.config import Config
from judol_hunter.domain.canonical import extract_urls_from_text, normalize_url
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.collectors import ingest_text_blob
from judol_hunter.services.coordinator import WorkerCoordinator
from judol_hunter.services.verifier import WebVerifier
from judol_hunter.storage.csv_sink import ReadyFileSink, to_gsheet_csv_url
from judol_hunter.storage.repository import Repository

logger = logging.getLogger("judol_hunter.app")
_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_WEB_INDEX = _WEB_DIR / "index.html"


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
        max_clients=max(32, config.verifier_concurrency),
    )
    ai_judge = MultiProviderAIJudge(config.ai_providers)
    coordinator = WorkerCoordinator(config, db_repo, verifier, ai_judge, file_sink)
    cached_index_html = _WEB_INDEX.read_text(encoding="utf-8") if _WEB_INDEX.is_file() else ""

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        db_repo.reset_stuck_verifying(older_than_minutes=2)
        cleanup_res = db_repo.cleanup_existing_non_indonesia_once(file_sink)
        if not cleanup_res.get("skipped"):
            removed = int(cleanup_res.get("removed", 0))
            fixed = int(cleanup_res.get("fixed_category", 0))
            if removed > 0 or fixed > 0:
                logger.info(
                    "One-time cleanup non-Indonesia selesai: %d link dibuang, %d kategori dikoreksi.",
                    removed,
                    fixed,
                )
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
            await verifier.aclose()
            await ai_judge.aclose()
            if repo is None:
                db_repo.close()

    app = FastAPI(title="Judol Hunter API", version="0.5.0", lifespan=lifespan)

    if _WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_WEB_DIR)), name="static")

    @app.middleware("http")
    async def security_headers_middleware(request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not cached_index_html:
            if not _WEB_INDEX.is_file():
                raise HTTPException(status_code=500, detail="Cockpit HTML missing")
            return HTMLResponse(_WEB_INDEX.read_text(encoding="utf-8"))
        return HTMLResponse(cached_index_html)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        try:
            await asyncio.to_thread(db_repo.get_stats)
            return JSONResponse({"status": "ready"})
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"DB unavailable: {exc}") from exc

    @app.get("/api/stats")
    async def get_stats() -> dict[str, Any]:
        stats_data = await asyncio.to_thread(db_repo.get_stats)
        notifs_data = await asyncio.to_thread(coordinator.notifications)
        return _envelope(
            {
                "stats": stats_data,
                "workers": coordinator.status(),
                "ai_providers": ai_judge.status_snapshot(),
                "warnings": coordinator.warnings(),
                "notifications": notifs_data,
                "proxy_configured": bool(config.proxy_url),
                "sheet_urls": coordinator.get_sheet_urls(),
            }
        )

    @app.post("/api/notifications/read")
    async def mark_notifications_read() -> dict[str, Any]:
        marked = await asyncio.to_thread(coordinator.mark_notifications_read)
        return _envelope({"marked_read": marked}, message="Semua notifikasi ditandai dibaca")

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
    async def list_results(limit: int = 120, category: str = "", source: str = "", sort: str = "priority") -> dict[str, Any]:
        items = await asyncio.to_thread(
            db_repo.list_ready_candidates,
            limit=limit,
            category=category,
            source=source,
            sort=sort,
        )
        return _envelope({"items": items})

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

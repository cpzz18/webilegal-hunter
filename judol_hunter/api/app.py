"""FastAPI server for the Personal Scraper with StaticFiles caching, pools shutdown, and JSON envelope."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import zipfile
import zlib
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from judol_hunter.config import Config
from judol_hunter.domain.canonical import extract_urls_from_text, normalize_url
from judol_hunter.domain.dossier_guard import evaluate_dossier_guard
from judol_hunter.domain.fingerprint import ITEM_CATALOG, calculate_cluster_score, normalize_seed_domain
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.cluster_importer import parse_clusters_from_bytes
from judol_hunter.services.collectors import ingest_text_blob
from judol_hunter.services.coordinator import WorkerCoordinator
from judol_hunter.services.dossier_builder import DossierBuilder
from judol_hunter.services.investigator import DomainInvestigator
from judol_hunter.services.verifier import WebVerifier
from judol_hunter.storage.csv_sink import ReadyFileSink, to_gsheet_csv_url
from judol_hunter.storage.repository import Repository

logger = logging.getLogger("judol_hunter.app")
_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_WEB_INDEX = _WEB_DIR / "index.html"
_MAX_CLUSTER_IMPORT_BYTES = 9 * 1024 * 1024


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


class ClusterScanRequest(BaseModel):
    limit: int = Field(default=35, ge=5, le=120)


class InvestigateRequest(BaseModel):
    seed_domain: str = Field(min_length=3, max_length=255)
    persist_db: bool = True
    cluster_key: str = Field(default="", max_length=128)


class ClusterImportRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_b64: str = Field(min_length=4, max_length=12 * 1024 * 1024)


class AbuseTicketInput(BaseModel):
    ticket_id: str = Field(default="", max_length=64)
    jalur: str = Field(default="", max_length=80)
    tujuan: str = Field(default="", max_length=120)
    ref_id: str = Field(default="", max_length=120)
    status: Literal["Terkirim", "Dibalas", "Ditindaklanjuti", "Selesai"] = "Terkirim"
    outcome: Literal["", "ad_action", "nxdomain", "block"] = ""


class DossierBuildRequest(BaseModel):
    submission_id: str = Field(default="", max_length=40)
    seed_domain: str = Field(min_length=3, max_length=255)
    category_claim: str = Field(default="judol", max_length=32)
    selected_codes: list[str] = Field(min_length=1, max_length=40)
    cluster_claim: list[str] | None = Field(default=None, max_length=200)
    abuse_tickets: list[AbuseTicketInput] | None = Field(default=None, max_length=20)
    screenshots_b64: dict[str, str] = Field(default_factory=dict, max_length=20)
    investigation: dict[str, Any] = Field(default_factory=dict)
    summary_override: str = Field(default="", max_length=2500)
    non_claimed_notes: str = Field(default="", max_length=1200)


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
    investigator = DomainInvestigator(
        repo=db_repo,
        ai_judge=ai_judge,
        urlscan_pool=coordinator._urlscan_pool,
        proxy_url=config.proxy_url,
        timeout_seconds=max(10.0, config.http_timeout),
    )
    dossier_builder = DossierBuilder(config)
    cached_index_html = _WEB_INDEX.read_text(encoding="utf-8") if _WEB_INDEX.is_file() else ""

    netra_configured = any(
        (p.provider_group == "netra" or "netra.sh" in p.base_url.lower()) and bool(p.api_key.strip())
        for p in config.ai_providers
    )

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
            await investigator.aclose()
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

    @app.get("/api/dossiers/quota")
    async def dossier_quota() -> dict[str, Any]:
        quota = await asyncio.to_thread(db_repo.get_competition_quota_status)
        existing_rows = await asyncio.to_thread(db_repo.list_dossiers, 100)
        draft_unsubmitted = sum(1 for row in existing_rows if not str(row.get("submitted_at") or "").strip())
        env_guard = {
            "netra_configured": netra_configured,
            "contact_ready": bool(config.team_contact.strip()) and config.team_contact.strip() != "ketua@example.com",
            "draft_unsubmitted_count": draft_unsubmitted,
        }
        catalog = [
            {"code": code, "points": pts, "verif_class": cls, "label": label}
            for code, (pts, cls, label) in ITEM_CATALOG.items()
        ]
        return _envelope({"quota": quota, "item_catalog": catalog, "env_guard": env_guard})

    @app.get("/api/clusters")
    async def get_clusters() -> dict[str, Any]:
        clusters = await asyncio.to_thread(investigator.list_clusters)
        return _envelope({"items": clusters})

    @app.post("/api/clusters/import")
    async def import_clusters(payload: ClusterImportRequest) -> dict[str, Any]:
        filename = Path(payload.filename.replace("\\", "/")).name
        if Path(filename).suffix.lower() not in {".xlsx", ".csv", ".tsv", ".txt", ".json"}:
            raise HTTPException(status_code=400, detail="Format harus .xlsx, .csv, .tsv, .txt, atau .json")
        try:
            raw_bytes = base64.b64decode(payload.content_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="content_b64 tidak valid") from exc
        if len(raw_bytes) > _MAX_CLUSTER_IMPORT_BYTES:
            raise HTTPException(status_code=413, detail="Ukuran file import melebihi 9 MiB")
        try:
            clusters = await asyncio.to_thread(parse_clusters_from_bytes, filename, raw_bytes)
        except (ValueError, zipfile.BadZipFile, ElementTree.ParseError, zlib.error, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=f"File klaster tidak dapat dibaca: {exc}") from exc
        if not clusters:
            raise HTTPException(status_code=422, detail="Tidak ada klaster/domain valid yang ditemukan")
        for cluster in clusters:
            cluster["source_filename"] = filename
        imported = await asyncio.to_thread(investigator.load_imported_clusters, clusters)
        return _envelope(imported, message=f"{imported['cluster_count']} klaster tersimpan di database")

    @app.delete("/api/clusters/import")
    async def clear_imported_clusters() -> dict[str, Any]:
        cleared = await asyncio.to_thread(investigator.clear_imported_clusters)
        return _envelope({"cleared_clusters": cleared}, message="Klaster import dan anggotanya dihapus dari database")

    @app.post("/api/clusters/scan")
    async def scan_clusters(payload: ClusterScanRequest | None = None) -> dict[str, Any]:
        req = payload or ClusterScanRequest()
        res = await investigator.scan_cluster_candidates(limit=req.limit)
        return _envelope(res, message=f"{res['scanned']} domain dipindai untuk klaster")

    @app.post("/api/dossier/investigate")
    async def investigate_target(payload: InvestigateRequest) -> dict[str, Any]:
        try:
            seed = normalize_seed_domain(payload.seed_domain)
            matching_import = next(
                (cluster for cluster in investigator.get_imported_clusters() if seed in cluster.get("domains", [])),
                None,
            )
            if payload.cluster_key and (
                matching_import is None or matching_import.get("cluster_key") != payload.cluster_key
            ):
                raise ValueError("Domain bukan anggota klaster import yang dipilih")
            cluster_key_hint = str(matching_import["cluster_key"]) if matching_import else ""
            persist_db = payload.persist_db
            res = await investigator.investigate_domain(
                payload.seed_domain,
                persist_db=persist_db,
                cluster_key_hint=cluster_key_hint,
            )
            return _envelope(res, message=f"Investigasi {res['seed_domain']} selesai")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/dossier/build")
    async def build_dossier(payload: DossierBuildRequest) -> dict[str, Any]:
        if payload.investigation.get("persist_db") is False:
            raise HTTPException(status_code=400, detail="Dossier tidak dapat disimpan dari hasil Mode Uji tanpa DB")
        existing = (
            await asyncio.to_thread(db_repo.get_dossier, payload.submission_id.strip())
            if payload.submission_id.strip()
            else None
        )
        if existing is not None:
            sub_id = existing["submission_id"]
            revision = int(existing["revision"]) + 1
            if existing.get("submitted_at") and revision > 6:
                raise HTTPException(status_code=400, detail="Batas maksimal 5 revisi bukti per submission telah tercapai")
            inv = payload.investigation or existing["investigation"]
            prev_ev = existing["evidence_state"]
        else:
            sub_id = await asyncio.to_thread(db_repo.next_submission_id)
            revision = 1
            inv = payload.investigation or {"seed_domain": payload.seed_domain}
            prev_ev = {}

        inv = dict(inv)
        inv.pop("deep_probes", None)
        if not inv.get("seed_domain"):
            inv = {**inv, "seed_domain": payload.seed_domain}
        incoming_tickets = [t.model_dump() for t in payload.abuse_tickets] if payload.abuse_tickets is not None else None
        previous_tickets = list(prev_ev.get("abuse_tickets") or [])
        tickets = incoming_tickets
        if incoming_tickets is not None and existing is not None:
            incoming_by_ref = {
                str(t.get("ref_id") or "").strip(): t
                for t in incoming_tickets
                if str(t.get("ref_id") or "").strip()
            }
            incoming_by_id = {
                str(t.get("ticket_id") or "").strip(): t
                for t in incoming_tickets
                if str(t.get("ticket_id") or "").strip()
            }
            preserved = []
            consumed_ids: set[int] = set()
            for old_index, old_ticket in enumerate(previous_tickets, start=1):
                old_ref = str(old_ticket.get("ref_id") or "").strip()
                old_id = str(old_ticket.get("ticket_id") or f"legacy_{old_index}").strip()
                replacement = incoming_by_id.get(old_id) if old_id else None
                if replacement is None and old_ref:
                    replacement = incoming_by_ref.get(old_ref)
                if replacement is None:
                    preserved.append(old_ticket)
                    continue
                preserved.append(replacement)
                consumed_ids.add(id(replacement))
            preserved.extend(t for t in incoming_tickets if id(t) not in consumed_ids)
            tickets = preserved
        eff_tickets = tickets if tickets is not None else previous_tickets
        eff_slots = set((prev_ev.get("screenshot_files") or {}).keys()) | {
            k for k, v in (payload.screenshots_b64 or {}).items() if str(v or "").strip()
        }
        prev_codes = (
            [str(c.get("item_code") or "") for c in (existing["claims_payload"].get("claims") or []) if isinstance(c, dict)]
            if existing is not None
            else []
        )
        clean_seed_for_check = normalize_seed_domain(inv.get("seed_domain") or payload.seed_domain) or payload.seed_domain
        cluster_key_for_check = str(
            (inv.get("imported_cluster") or {}).get("cluster_key")
            or (inv.get("cluster") or {}).get("cluster_key")
            or ""
        )
        conflict = (
            None
            if existing is not None
            else await asyncio.to_thread(db_repo.find_conflicting_dossier, clean_seed_for_check, cluster_key_for_check)
        )
        quota_now = await asyncio.to_thread(db_repo.get_competition_quota_status)
        guard = evaluate_dossier_guard(
            seed_domain=clean_seed_for_check,
            selected_codes=payload.selected_codes,
            found_at=str(inv.get("found_at") or ""),
            abuse_tickets=eff_tickets,
            screenshot_slots=eff_slots,
            investigation=inv,
            previous_codes=prev_codes,
            is_revision=existing is not None,
            next_revision=revision,
            already_submitted=bool(existing and existing.get("submitted_at")),
            conflicting_dossier=conflict,
            netra_configured=netra_configured,
            cooldown_remaining_s=int(quota_now.get("cooldown_remaining_s") or 0),
        )
        if not guard.ok:
            raise HTTPException(status_code=400, detail=guard.blockers[0].message)

        try:
            built = await asyncio.to_thread(
                dossier_builder.build_package,
                submission_id=sub_id,
                investigation=inv,
                selected_codes=payload.selected_codes,
                category_claim=payload.category_claim,
                cluster_claim=payload.cluster_claim,
                abuse_tickets=tickets,
                screenshots_b64=payload.screenshots_b64,
                existing_evidence=prev_ev,
                summary_override=payload.summary_override,
                non_claimed_notes=payload.non_claimed_notes,
                revision=revision,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        cluster_key = str(
            (inv.get("imported_cluster") or {}).get("cluster_key")
            or (inv.get("cluster") or {}).get("cluster_key")
            or built["seed_domain"]
        )
        await asyncio.to_thread(
            db_repo.save_dossier,
            submission_id=sub_id,
            seed_domain=built["seed_domain"],
            cluster_key=cluster_key,
            category_claim=built["claims_payload"]["category_claim"],
            found_at=built["claims_payload"]["found_at"],
            raw_points=built["raw_points"],
            capped_points=built["capped_points"],
            revision=revision,
            investigation=inv,
            claims_payload=built["claims_payload"],
            evidence_state=built["evidence_state"],
            claims_path=built["claims_path"],
            pdf_path=built["pdf_path"],
        )
        return _envelope(
            {
                "submission_id": sub_id,
                "seed_domain": built["seed_domain"],
                "revision": revision,
                "raw_points": built["raw_points"],
                "capped_points": built["capped_points"],
                "claims_payload": built["claims_payload"],
                "pdf_size_bytes": built["pdf_size_bytes"],
                "claims_url": f"/api/dossier/{sub_id}/claims.json",
                "pdf_url": f"/api/dossier/{sub_id}/dossier.pdf",
                "guard": guard.to_dict(),
            },
            message=f"Dossier {sub_id} (v{revision}) siap diunduh",
        )

    @app.get("/api/dossiers")
    async def list_dossiers(limit: int = 40) -> dict[str, Any]:
        rows = await asyncio.to_thread(db_repo.list_dossiers, limit)
        compact = [
            {
                "submission_id": r["submission_id"],
                "seed_domain": r["seed_domain"],
                "cluster_key": r["cluster_key"],
                "category_claim": r["category_claim"],
                "found_at": r["found_at"],
                "raw_points": r["raw_points"],
                "capped_points": r["capped_points"],
                "revision": r["revision"],
                "submitted_at": r["submitted_at"],
                "updated_at": r["updated_at"],
                "claims_codes": [
                    str(c.get("item_code") or "")
                    for c in (r["claims_payload"].get("claims") or [])
                    if isinstance(c, dict)
                ],
                "screenshot_slots": sorted((r["evidence_state"].get("screenshot_files") or {}).keys()),
                "abuse_tickets": list(r["evidence_state"].get("abuse_tickets") or []),
                "summary_override": str(r["evidence_state"].get("summary_override") or ""),
                "non_claimed_notes": str(r["evidence_state"].get("non_claimed_notes") or ""),
                "cluster_total_domains": int((r["investigation"].get("cluster") or {}).get("total_domains") or 0),
                "has_two_signal_classes": bool((r["investigation"].get("cluster") or {}).get("has_two_independent_classes")),
                "mirror_count": len(r["investigation"].get("mirror_links") or []),
                "has_payment_evidence": bool(r["investigation"].get("payment_candidates") or []),
                "claims_url": f"/api/dossier/{r['submission_id']}/claims.json",
                "pdf_url": f"/api/dossier/{r['submission_id']}/dossier.pdf",
            }
            for r in rows
        ]
        return _envelope({"items": compact})

    @app.get("/api/dossier/{submission_id}/revision")
    async def get_dossier_revision(submission_id: str) -> dict[str, Any]:
        row = await asyncio.to_thread(db_repo.get_dossier, submission_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Dossier tidak ditemukan")
        investigation = dict(row["investigation"])
        investigation.pop("deep_probes", None)
        evidence = row["evidence_state"]
        claims_payload = row["claims_payload"]
        return _envelope({
            "submission_id": row["submission_id"],
            "seed_domain": row["seed_domain"],
            "category_claim": row["category_claim"],
            "found_at": row["found_at"],
            "revision": row["revision"],
            "investigation": investigation,
            "claims_codes": [
                str(claim.get("item_code") or "")
                for claim in (claims_payload.get("claims") or [])
                if isinstance(claim, dict)
            ],
            "screenshot_slots": sorted((evidence.get("screenshot_files") or {}).keys()),
            "abuse_tickets": list(evidence.get("abuse_tickets") or []),
            "summary_override": str(evidence.get("summary_override") or ""),
            "non_claimed_notes": str(evidence.get("non_claimed_notes") or ""),
        })

    @app.get("/api/dossier/{submission_id}/claims.json")
    async def download_claims_json(submission_id: str) -> FileResponse:
        row = await asyncio.to_thread(db_repo.get_dossier, submission_id)
        if row is None or not Path(row["claims_path"]).is_file():
            raise HTTPException(status_code=404, detail="claims.json tidak ditemukan")
        return FileResponse(
            path=row["claims_path"],
            media_type="application/json; charset=utf-8",
            filename=f"{row['seed_domain']}-claims.json",
        )

    @app.get("/api/dossier/{submission_id}/dossier.pdf")
    async def download_dossier_pdf(submission_id: str) -> FileResponse:
        row = await asyncio.to_thread(db_repo.get_dossier, submission_id)
        if row is None or not Path(row["pdf_path"]).is_file():
            raise HTTPException(status_code=404, detail="dossier.pdf tidak ditemukan")
        return FileResponse(
            path=row["pdf_path"],
            media_type="application/pdf",
            filename=f"{row['seed_domain']}-dossier.pdf",
        )

    @app.post("/api/dossier/{submission_id}/mark-submitted")
    async def mark_submitted(submission_id: str) -> dict[str, Any]:
        ok, ts = await asyncio.to_thread(db_repo.mark_dossier_submitted, submission_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Submission tidak ditemukan")
        quota = await asyncio.to_thread(db_repo.get_competition_quota_status)
        return _envelope({"submitted_at": ts, "quota": quota}, message="Ditandai terkirim; jeda 5 menit dimulai")

    app.state.repo = db_repo
    app.state.sink = file_sink
    app.state.coordinator = coordinator
    app.state.investigator = investigator
    app.state.dossier_builder = dossier_builder
    return app

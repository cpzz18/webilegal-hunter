"""CLI entrypoint for running the personal illegal-web scraper with single-CSV storage."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

import uvicorn

from judol_hunter.api.app import create_app
from judol_hunter.config import load_config
from judol_hunter.domain.canonical import extract_urls_from_text, normalize_url
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.collectors import ingest_text_blob, run_certstream_listener
from judol_hunter.services.coordinator import WorkerCoordinator
from judol_hunter.services.merger import merge_scraping_sources
from judol_hunter.services.verifier import WebVerifier
from judol_hunter.storage.csv_sink import ReadyFileSink
from judol_hunter.storage.repository import Repository


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _configure_windows_event_loop() -> None:
    """Use SelectorEventLoop on Windows so curl_cffi avoids Proactor selector-thread stalls."""
    if sys.platform == "win32" and hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def _build_coordinator(cfg):
    repo = Repository(cfg.db_path)
    sink = ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
    verifier = WebVerifier(
        proxy_url=cfg.proxy_url,
        timeout_seconds=cfg.http_timeout,
        has_ai=bool(cfg.ai_providers),
        max_clients=max(32, cfg.verifier_concurrency),
    )
    ai_judge = MultiProviderAIJudge(cfg.ai_providers)
    coord = WorkerCoordinator(cfg, repo, verifier, ai_judge, sink)
    return repo, sink, verifier, ai_judge, coord


async def _cmd_scrape(args: argparse.Namespace) -> int:
    cfg = load_config()
    repo, sink, verifier, ai_judge, coord = _build_coordinator(cfg)
    try:
        sink.backfill_from_repo(repo)
        sources = [s.strip() for s in args.sources.split(",") if s.strip()] if args.sources else None
        summary = await coord.run_collectors_once(sources=sources)
        print(f"Scraping selesai: {summary}")
        if args.certstream_seconds > 0:
            print(f"Mendengarkan CertStream live selama {args.certstream_seconds} detik...")
            stop_ev = asyncio.Event()
            task = asyncio.create_task(run_certstream_listener(repo, stop_ev))
            await asyncio.sleep(args.certstream_seconds)
            stop_ev.set()
            await asyncio.gather(task, return_exceptions=True)
        print(f"Statistik terbaru: {repo.get_stats()}")
        return 0
    finally:
        await verifier.aclose()
        await ai_judge.aclose()
        repo.close()


async def _cmd_verify(args: argparse.Namespace) -> int:
    cfg = load_config()
    repo, sink, verifier, ai_judge, coord = _build_coordinator(cfg)
    try:
        repo.reset_stuck_verifying(older_than_minutes=0)
        sink.backfill_from_repo(repo)
        await coord.sync_sheets_if_configured()

        total_verified = 0
        total_ai = 0
        while True:
            n = await coord.verify_once_batch(limit=args.batch_size)
            total_verified += n
            ai_n = await ai_judge.process_pending_ai(repo, batch_size=cfg.ai_batch_size, sink=sink)
            total_ai += ai_n
            if n == 0 and ai_n == 0:
                break
            print(f"Progress -> verified={total_verified}, ai_routed={total_ai}, csv_total={sink.count()}")
        print(f"Selesai. Stats: {repo.get_stats()}, CSV total: {sink.count()}")
        return 0
    finally:
        await verifier.aclose()
        await ai_judge.aclose()
        repo.close()


async def _cmd_check_ai(cfg) -> int:
    if not cfg.ai_providers:
        print("Tidak ada provider AI/API key yang dikonfigurasi.")
        return 1

    judge = MultiProviderAIJudge(cfg.ai_providers)
    try:
        report = await judge.probe_all_models()
    finally:
        await judge.aclose()
    print(f"{'STATUS':<16} {'MODEL':<40} {'ERROR':<26} {'DETAIL / PETUNJUK'}")
    print("-" * 125)
    for row in report:
        detail = " ".join((row.get("detail") or "").split())
        hint = " ".join((row.get("hint") or "").split())
        note = f"{hint} | {detail}" if detail and hint else (detail or hint)
        print(f"{row['status']:<16} {row['name']:<40} {row['error']:<26} {note[:140]}")
    ok_count = sum(1 for row in report if row["status"] == "OK")
    print(f"\nRingkasan: {ok_count}/{len(report)} model siap dipakai.")
    return 0 if ok_count >= 1 else 1


def main(argv: list[str] | None = None) -> int:
    _configure_logging()
    _configure_windows_event_loop()
    parser = argparse.ArgumentParser(prog="judol-hunter", description="Website threat discovery and verification")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Jalankan dashboard Personal Scraper")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--with-workers", action="store_true", help="Otomatis nyalakan verifier saat startup")
    p_serve.add_argument("--with-collectors", action="store_true", help="Otomatis nyalakan CertStream + URLScan saat startup")

    p_scrape = sub.add_parser("scrape", help="Jalankan urlscan + IP Pivot + CertStream sekali")
    p_scrape.add_argument("--sources", default="urlscan,pivots", help="Sumber koma-terpisah: urlscan,pivots")
    p_scrape.add_argument("--certstream-seconds", type=int, default=0, help="Durasi dengar CertStream live (detik)")

    p_verify = sub.add_parser("verify", help="Verifikasi kandidat pending, append ke CSV, lalu bersihkan evidence")
    p_verify.add_argument("--batch-size", type=int, default=30)

    sub.add_parser("check-ai", help="Cek katalog model, API key, kuota, dan akses provider AI")

    p_import = sub.add_parser("import", help="Import daftar URL/bio-link dari file teks")
    p_import.add_argument("file", type=Path)
    p_import.add_argument("--source", default="file_import")

    p_exclude = sub.add_parser("exclude", help="Kecualikan daftar URL dari file teks/CSV")
    p_exclude.add_argument("file", type=Path)

    p_purge = sub.add_parser("purge-non-id", help="Audit & bersihkan link non-Indonesia pada antrean siap submit")
    p_purge.add_argument("--dry-run", action="store_true", help="Tampilkan daftar link tanpa mengubah database/CSV")
    p_purge.add_argument("--force", action="store_true", help="Jalankan ulang meski cleanup startup sudah pernah berjalan")

    p_prune = sub.add_parser("prune-snowball", help="Pangkas backlog antrean snowball pada status discovered secara aman")
    p_prune.add_argument("--dry-run", action="store_true", help="Tampilkan jumlah baris snowball yang akan dipangkas tanpa mengubah DB")
    p_prune.add_argument("--max-per-domain", type=int, default=1, help="Sisakan maksimal N kandidat snowball per root domain (default: 1)")
    p_prune.add_argument("--all-snowball", action="store_true", help="Hapus seluruh antrean discovered dari sumber snowball")

    p_merge = sub.add_parser("merge", help="Gabungkan URL hasil scraping (.xlsx, .csv, .txt, .json, .db, folder) tanpa duplikat")
    p_merge.add_argument("paths", nargs="+", type=Path, help="Satu atau lebih file/folder hasil scraping")
    p_merge.add_argument("--source", default="team_merge", help="Label sumber di dashboard (default: team_merge)")
    p_merge.add_argument("--dry-run", action="store_true", help="Cek jumlah URL baru vs duplikat tanpa mengubah DB")
    p_merge.add_argument("--dedup-root", action="store_true", help="Lewati URL jika root_domain sudah ada di hunter.db")
    p_merge.add_argument("--export-new", type=Path, default=None, help="Simpan URL baru yang lolos dedup ke file .txt atau .csv")
    p_merge.add_argument("--no-fingerprints", action="store_true", help="Jangan gabungkan tabel domain_fingerprints saat input berupa .db")

    args = parser.parse_args(argv)
    cfg = load_config()

    if args.command == "serve":
        app = create_app(
            cfg,
            auto_start_workers=args.with_workers,
            auto_start_collectors=args.with_collectors,
        )
        uvicorn.run(app, host=args.host or cfg.host, port=args.port or cfg.port)
        return 0

    if args.command == "scrape":
        return asyncio.run(_cmd_scrape(args))

    if args.command == "verify":
        return asyncio.run(_cmd_verify(args))

    if args.command == "check-ai":
        return asyncio.run(_cmd_check_ai(cfg))

    if args.command == "import":
        if not args.file.is_file():
            print(f"File tidak ditemukan: {args.file}", file=sys.stderr)
            return 1
        repo = Repository(cfg.db_path)
        try:
            res = ingest_text_blob(repo, args.file.read_text(encoding="utf-8", errors="ignore"), source=args.source, source_detail=args.file.name)
            print(f"Import selesai: {res}")
            return 0
        finally:
            repo.close()

    if args.command == "exclude":
        if not args.file.is_file():
            print(f"File tidak ditemukan: {args.file}", file=sys.stderr)
            return 1
        repo = Repository(cfg.db_path)
        sink = ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
        try:
            raw_urls = extract_urls_from_text(args.file.read_text(encoding="utf-8", errors="ignore"))
            canons = [c for c in (normalize_url(u) for u in raw_urls) if c.ok]
            res = repo.exclude_urls(canons)
            keys = [c.canonical_key for c in canons]
            sink.register_external_keys(keys)
            sink.remove_keys(keys)
            print(f"Exclude selesai: {res}")
            return 0
        finally:
            repo.close()

    if args.command == "purge-non-id":
        repo = Repository(cfg.db_path)
        sink = None if args.dry_run else ReadyFileSink(cfg.ready_csv_path, cfg.ready_txt_path)
        try:
            res = repo.cleanup_existing_non_indonesia_once(
                sink=sink,
                dry_run=args.dry_run,
                force=args.force or not args.dry_run,
            )
            print(
                f"Purge non-ID (dry_run={res.get('dry_run')}): checked={res.get('checked', 0)}, "
                f"removed={res.get('removed', 0)}, fixed_category={res.get('fixed_category', 0)}"
            )
            for item in res.get("removed_urls", [])[:30]:
                print(f"  - {item['url']} | {item['title']} ({item['reason']})")
            return 0
        finally:
            repo.close()

    if args.command == "prune-snowball":
        repo = Repository(cfg.db_path)
        try:
            res = repo.prune_snowball_backlog(
                max_per_domain=args.max_per_domain,
                all_snowball=args.all_snowball,
                dry_run=args.dry_run,
            )
            print(
                f"Prune snowball (dry_run={args.dry_run}, all_snowball={args.all_snowball}): "
                f"total_snowball_discovered={res['total_snowball_discovered']}, "
                f"would_remove={res['would_remove']}, removed={res['removed']}, "
                f"remaining_discovered={res['remaining_discovered']}"
            )
            return 0
        finally:
            repo.close()

    if args.command == "merge":
        repo = Repository(cfg.db_path)
        try:
            try:
                res = merge_scraping_sources(
                    repo,
                    args.paths,
                    source=args.source,
                    dry_run=args.dry_run,
                    dedup_root=args.dedup_root,
                    include_fingerprints=not args.no_fingerprints,
                    export_new_path=args.export_new,
                )
            except (FileNotFoundError, ValueError) as exc:
                print(f"Gagal merge: {exc}", file=sys.stderr)
                return 1
            mode_label = "DRY-RUN (DB tidak diubah)" if res["dry_run"] else "TERSIMPAN"
            print(f"=== Ringkasan Merge Data Scraping [{mode_label}] ===")
            print(f"File diproses          : {res['files_processed']}")
            print(f"Total URL terbaca      : {res['total_extracted']}")
            print(f"Duplikat di input      : {res['duplicate_in_input']}")
            print(f"Sudah ada di hunter.db : {res['duplicate_in_db']} (dilewati)")
            print(f"Invalid / dilindungi   : {res['invalid_or_protected']}")
            if res["dry_run"]:
                print(f"Siap masuk ke DB       : {res['unique_new_count']}")
            else:
                print(f"Baru masuk ke DB       : {res['inserted']} (status: discovered)")
            if res["fingerprints_found"] > 0:
                print(f"Fingerprint .db        : {res['fingerprints_merged']}/{res['fingerprints_found']} digabung")
            if res["exported_new_path"]:
                print(f"Export URL baru        : {res['exported_new_path']}")
            return 0
        finally:
            repo.close()

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

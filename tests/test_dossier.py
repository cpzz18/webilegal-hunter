"""Tests for read-only DomainInvestigator guards and text-layer DossierBuilder page accuracy."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from PIL import Image
from pypdf import PdfReader

from judol_hunter.config import Config
from judol_hunter.services.ai_judge import MultiProviderAIJudge
from judol_hunter.services.dossier_builder import MAX_PDF_BYTES, DossierBuilder, _decode_image_payload
from judol_hunter.services.investigator import DomainInvestigator
from judol_hunter.storage.repository import Repository


def _sample_png_b64() -> str:
    img = Image.new("RGB", (320, 180), (24, 34, 52))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _fresh_found_at() -> str:
    return datetime.now(timezone.utc).isoformat()


def test_imported_cluster_investigation_persists_selected_domain_without_peer_probes(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "imported.db"
    repo = Repository(db_path)
    ai = MultiProviderAIJudge(())
    inv = DomainInvestigator(repo=repo, ai_judge=ai)
    imported_cluster = {
        "cluster_key": "import:team:bola88",
        "brand": "BOLA88",
        "sheet_name": "Klaster_BOLA88",
        "domain_count": 2,
        "domains": ["bola88alpha.com", "bola88beta.com"],
    }
    inv.load_imported_clusters([imported_cluster])

    async def fake_resolve(*args, **kwargs):
        return ["104.18.1.1"], ""

    async def fake_records(_client, _hostname, qtype, _proxy_url=""):
        return ["ns1.example.net", "ns2.example.net"] if qtype == "NS" else []

    async def fake_empty(*args, **kwargs):
        return {}

    async def fake_rdap(*args, **kwargs):
        return {"registrar": "", "abuse_email": "", "created_at": "", "updated_at": ""}

    async def fake_sans(*args, **kwargs):
        return []

    requested_urls: list[str] = []

    async def fake_page(url: str, doh_url: str = "", max_bytes: int = 262_144):
        requested_urls.append(url)
        if url.endswith("/"):
            body = "<html><head><title>Test</title></head><body>Read-only fixture</body></html>"
            return {
                "ok": True,
                "status": 200,
                "final_url": url,
                "headers": {"content-type": "text/html"},
                "bytes": body.encode(),
                "text": body,
                "error": "",
            }
        return {"ok": True, "status": 404, "final_url": url, "headers": {}, "bytes": b"", "text": "", "error": ""}

    async def fake_favicon(*args, **kwargs):
        return 0

    async def fake_summary(_investigation):
        return {"summary_id": "", "category_suggestion": "tidak_yakin"}

    monkeypatch.setattr("judol_hunter.services.investigator.resolve_doh_with_endpoint", fake_resolve)
    monkeypatch.setattr("judol_hunter.services.investigator._query_doh_records", fake_records)
    monkeypatch.setattr(inv, "_fetch_rdap", fake_rdap)
    monkeypatch.setattr(inv, "_fetch_crtsh_sans", fake_sans)
    monkeypatch.setattr(inv, "_fetch_urlscan_archive", fake_empty)
    monkeypatch.setattr(inv, "_fetch_page", fake_page)
    monkeypatch.setattr(inv, "_fetch_favicon_hash", fake_favicon)
    monkeypatch.setattr(ai, "summarize_investigation_with_ai", fake_summary)

    async def investigate_both():
        imported_result = await inv.investigate_domain(
            "bola88alpha.com",
            persist_db=True,
            cluster_key_hint=imported_cluster["cluster_key"],
        )
        manual_result = await inv.investigate_domain("manual-read-only.com", persist_db=False)
        return imported_result, manual_result

    try:
        result, manual_result = asyncio.run(investigate_both())
        assert result["persist_db"] is True
        assert result["investigation_mode"] == "standard"
        assert result["imported_cluster"]["peer_probe_performed"] is False
        assert result["imported_cluster"]["members_independently_verified"] is False
        assert result["imported_cluster"]["member_count"] == 2
        assert result["imported_cluster"]["member_domains_sample"] == ["bola88alpha.com", "bola88beta.com"]
        assert manual_result["persist_db"] is False
        assert manual_result["imported_cluster"] is None
        assert not any(url.endswith(("/.env", "/.git/config", "/storage/logs/laravel.log")) for url in requested_urls)
        assert "deep_probes" not in result
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM candidates").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM domain_fingerprints").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM dossiers").fetchone()[0] == 0
        restarted_repo = Repository(db_path)
        try:
            persisted = restarted_repo.list_imported_clusters()
            assert len(persisted) == 1
            assert persisted[0]["cluster_key"] == imported_cluster["cluster_key"]
            assert persisted[0]["domains"] == imported_cluster["domains"]
        finally:
            restarted_repo.close()
    finally:
        asyncio.run(inv.aclose())
        asyncio.run(ai.aclose())
        repo.close()


def test_dossier_builder_produces_text_layer_pdf_with_exact_evidence_pages(tmp_path: Path) -> None:
    cfg = Config(
        db_path=tmp_path / "d.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
        team_name="Garuda Null",
        team_contact="ketua@example.com",
    )
    builder = DossierBuilder(cfg)
    investigation = {
        "seed_domain": "contoh-slot123.xyz",
        "target_url": "https://contoh-slot123.xyz/",
        "found_at": _fresh_found_at(),
        "http_status": 200,
        "http_headers": {"server": "cloudflare", "content-type": "text/html"},
        "page_title": "CONTOH88 - Situs Slot Gacor & Togel 4D",
        "home_excerpt": "Minimal deposit Rp 10.000 via BCA, DANA, QRIS.",
        "deposit_url": "https://contoh-slot123.xyz/deposit",
        "deposit_excerpt": "BCA 7390118842 PT Sinar Kemenangan",
        "a_records": ["104.21.44.18"],
        "ns_records": ["dana.ns.cloudflare.com", "west.ns.cloudflare.com"],
        "ns_pair": "dana.ns.cloudflare.com, west.ns.cloudflare.com",
        "origin_ip": "103.28.14.77",
        "cdn_provider": "Cloudflare",
        "asn": "AS13335",
        "asnname": "Cloudflare",
        "rdap": {"registrar": "Namecheap, Inc.", "abuse_email": "abuse@namecheap.com", "created_at": "2024-08-11", "updated_at": "2026-07-02"},
        "urlscan_permalink": "https://urlscan.io/result/8f3c21a4/",
        "frameworks": ["Laravel"],
        "favicon_mmh3": -1288473911,
        "trackers": {
            "ga": ["G-7XK9QW2LMP"],
            "gtm": ["GTM-5TQ8ZRD"],
            "adsense": ["ca-pub-4192837561029384"],
            "meta_pixel": [],
            "ad_networks": ["Google AdSense"],
            "affiliate_params": ["clickid"],
            "has_sponsored_links": True,
            "all_tracker_ids": ["G-7XK9QW2LMP", "ca-pub-4192837561029384"],
        },
        "san_domains": ["contoh-slot123.xyz", "slot123-login.com", "hoki123-slot.com"],
        "mirror_links": ["https://slot123-login.com", "https://slot123-rtp.net"],
        "cluster": {
            "cluster_key": "fav:-1288473911",
            "total_domains": 12,
            "signal_classes": ["infra", "konten", "sertifikat"],
            "has_two_independent_classes": True,
            "weak_signal_only": False,
            "members": [{"domain": "slot123-login.com", "classes": ["konten", "sertifikat"], "signals": ["Favicon", "SAN"]}],
        },
        "cluster_claim": ["slot123-login.com", "slot123-rtp.net"],
        "imported_cluster": {
            "cluster_key": "import:team:bola88",
            "brand": "BOLA88",
            "sheet_name": "Klaster_BOLA88",
            "source_filename": "team.xlsx",
            "member_count": 2,
            "member_domains_sample": ["contoh-slot123.xyz", "slot123-login.com"],
            "members_independently_verified": False,
        },
        "legal_claims": [{"klaim": "Klaim lisensi PAGCOR", "detail": "PAGCOR tanpa nomor lisensi"}],
        "payment_candidates": [{"metode": "Bank", "instrumen": "BCA", "detail": "7390118842"}],
        "payment_flags": {"has_bank": True, "has_ewallet": True, "has_qris": True, "has_va": True, "min_deposit_mentions": ["10.000"]},
        "keyword_evidence": {"category_heuristic": "judol", "heuristic_score": 96, "signals": ["judol:slot_gacor"]},
        "ai_summary": {
            "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"],
            "category_suggestion": "judol",
            "summary_id": "Portal judi daring aktif berbahasa Indonesia dengan klaster lintas 3 sinyal.",
            "payment_notes": [{"metode": "Bank", "detail": "BCA 7390118842", "atas_nama": "PT Sinar", "catatan": "Utama"}],
        },
        "baseline_status": {"dns_active": True, "a_records": "104.21.44.18", "http_status": 200, "safe_browsing": "Belum ditandai", "checked_at": "2026-12-06T10:15:00+07:00"},
    }

    pkg = builder.build_package(
        submission_id="SUB-000123",
        investigation=investigation,
        selected_codes=[
            "EVID_BASIC",
            "LINK_ALT",
            "KLASTER_SIG2",
            "KLASTER_3",
            "PAY_BANK",
            "ADS_NETWORK",
            "ACT_TICKET",
        ],
        category_claim="judol",
        abuse_tickets=[{"ticket_id": "reg-reported", "jalur": "Abuse registrar", "tujuan": "abuse@namecheap.com", "ref_id": "HS-2291-XYZ", "status": "Terkirim"}],
        screenshots_b64={
            "main": _sample_png_b64(),
            "deposit": _sample_png_b64(),
            "abuse_ticket_reg-reported__sent": _sample_png_b64(),
        },
        revision=1,
    )

    claims_path = Path(pkg["claims_path"])
    pdf_path = Path(pkg["pdf_path"])
    assert claims_path.is_file()
    assert pdf_path.is_file()
    assert pdf_path.stat().st_size <= MAX_PDF_BYTES

    claims_data = json.loads(claims_path.read_text(encoding="utf-8"))
    assert claims_data["submission_id"] == "SUB-000123"
    assert claims_data["seed_domain"] == "contoh-slot123.xyz"
    assert claims_data["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]
    assert "contact" not in claims_data
    assert claims_data["imported_cluster"]["cluster_key"] == "import:team:bola88"
    assert claims_data["imported_cluster"]["members_independently_verified"] is False
    assert pkg["capped_points"] == 18  # DEEP_* is not an accepted item_code.

    # Verify real PDF text layer and exact alignment between claims[].evidence_page and PDF pages!
    reader = PdfReader(str(pdf_path))
    assert "HACKATHON 303" in reader.pages[0].extract_text()
    assert "SUB-000123" in reader.pages[1].extract_text()
    pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "team.xlsx" in pdf_text
    assert "belum diverifikasi" in pdf_text
    assert "Bagian yang Dibantu AI" in pdf_text
    assert "AI membantu klasifikasi kandidat" in pdf_text

    expected_markers = {
        "EVID_BASIC": "Bukti Situs Aktif",
        "LINK_ALT": "Tautan Link Alternatif",
        "KLASTER_SIG2": "Klaster Operator",
        "PAY_BANK": "Instrumen Pembayaran Publik",
        "ADS_NETWORK": "Jaringan Iklan, Pelacak",
        "ACT_TICKET": "HS-2291-XYZ",
    }
    claim_page_lookup = {c["item_code"]: c["evidence_page"] for c in claims_data["claims"]}
    for code, marker in expected_markers.items():
        page_idx = claim_page_lookup[code] - 1
        page_text = reader.pages[page_idx].extract_text()
        assert marker in page_text, f"Expected {marker!r} on page {claim_page_lookup[code]} for {code}, got:\n{page_text}"

    # Verify Revision v2 preserves prior screenshots stored in evidence/.
    pkg_v2 = builder.build_package(
        submission_id="SUB-000123",
        investigation=investigation,
        selected_codes=["EVID_BASIC", "KLASTER_SIG2", "PAY_BANK", "ACT_TICKET"],
        category_claim="judol",
        existing_evidence=pkg["evidence_state"],
        revision=2,
    )
    assert set(pkg_v2["evidence_state"]["screenshot_files"].keys()) == {
        "main",
        "deposit",
        "abuse_ticket_reg-reported__sent",
    }


def test_dossier_builder_keeps_provenance_unknown_and_appends_screenshots(tmp_path: Path) -> None:
    cfg = Config(
        db_path=tmp_path / "provenance.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
    )
    builder = DossierBuilder(cfg)
    with pytest.raises(ValueError, match="found_at wajib"):
        builder.build_package(
            submission_id="SUB-000124",
            investigation={"seed_domain": "evidence-example.cfd"},
            selected_codes=["EVID_ACTIVE"],
            category_claim="judol",
        )

    pkg = builder.build_package(
        submission_id="SUB-000124",
        investigation={"seed_domain": "evidence-example.cfd", "found_at": _fresh_found_at(), "ai_summary": {}},
        selected_codes=["EVID_BASIC"],
        category_claim="judol",
        screenshots_b64={
            "main__first": _sample_png_b64(),
            "main__second": _sample_png_b64(),
        },
    )

    claims = json.loads(Path(pkg["claims_path"]).read_text(encoding="utf-8"))
    assert claims["found_at"]
    assert claims["generated_at"]
    assert claims["ai_used"] == ["Tidak tercatat"]
    assert set(pkg["evidence_state"]["screenshot_files"]) == {"main__first", "main__second"}
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(pkg["pdf_path"]).pages)
    assert "Tidak tercatat" in pdf_text
    assert "Waktu observasi investigasi" in pdf_text
    assert "Screenshot Utama 1" in pdf_text
    assert "Screenshot Utama 2" in pdf_text

    revised = builder.build_package(
        submission_id="SUB-000124",
        investigation={"seed_domain": "evidence-example.cfd", "found_at": _fresh_found_at()},
        selected_codes=["EVID_BASIC"],
        category_claim="judol",
        existing_evidence=pkg["evidence_state"],
        screenshots_b64={"main__third": _sample_png_b64()},
        revision=2,
    )
    assert set(revised["evidence_state"]["screenshot_files"]) == {
        "main__first",
        "main__second",
        "main__third",
    }


def test_dossier_builder_includes_configured_team_contact(tmp_path: Path) -> None:
    cfg = Config(
        db_path=tmp_path / "contact.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
        team_contact="team@example.test",
    )
    pkg = DossierBuilder(cfg).build_package(
        submission_id="SUB-CONTACT",
        investigation={
            "seed_domain": "contact-example.cfd",
            "found_at": _fresh_found_at(),
        },
        selected_codes=["EVID_ACTIVE"],
        category_claim="judol",
    )

    claims = json.loads(Path(pkg["claims_path"]).read_text(encoding="utf-8"))

    assert claims["contact"] == "team@example.test"


def test_dossier_builder_sanitizes_legacy_probes_and_keeps_21_cluster_domains(tmp_path: Path) -> None:
    cfg = Config(
        db_path=tmp_path / "sanitized.db",
        ready_csv_path=tmp_path / "ready.csv",
        ready_txt_path=tmp_path / "ready.txt",
        dossier_dir=tmp_path / "dossiers",
    )
    cluster_domains = [f"cluster-{index}.example" for index in range(1, 22)]
    pkg = DossierBuilder(cfg).build_package(
        submission_id="SUB-000125",
        investigation={
            "seed_domain": "evidence-example.cfd",
            "found_at": _fresh_found_at(),
            "deep_probes": {
                "checks": [{
                    "kind": "DEEP_ENV",
                    "target": "/.env",
                    "excerpt": "APP_PASSWORD=synthetic-secret",
                }],
            },
        },
        selected_codes=["EVID_ACTIVE"],
        category_claim="judol",
        cluster_claim=cluster_domains,
    )

    claims = json.loads(Path(pkg["claims_path"]).read_text(encoding="utf-8"))
    raw_investigation = json.loads(
        (Path(pkg["pdf_path"]).parent / "evidence" / "investigation_raw.json").read_text(encoding="utf-8")
    )
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(pkg["pdf_path"]).pages)
    assert claims["cluster_claim"] == cluster_domains
    assert "deep_probes" not in raw_investigation
    assert "DEEP_ENV" not in pdf_text
    assert "synthetic-secret" not in pdf_text


def test_dossier_builder_rejects_invalid_image_payload() -> None:
    with pytest.raises(ValueError, match="Base64/data URL"):
        _decode_image_payload("data:image/png;base64,not-valid-base64")

    gif = io.BytesIO()
    Image.new("RGB", (4, 4), (30, 80, 120)).save(gif, format="GIF")
    gif_data = "data:image/gif;base64," + base64.b64encode(gif.getvalue()).decode("ascii")
    with pytest.raises(ValueError, match="Format bukti"):
        _decode_image_payload(gif_data)

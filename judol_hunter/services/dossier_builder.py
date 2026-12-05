"""Two-pass fpdf2 Hackathon 303 dossier.pdf and claims.json generator."""

from __future__ import annotations

import base64
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fpdf import FPDF
from PIL import Image, UnidentifiedImageError

from judol_hunter.config import Config
from judol_hunter.domain.dossier_guard import parse_found_at_age_hours
from judol_hunter.domain.fingerprint import (
    ALLOWED_CATEGORY_CLAIMS,
    ITEM_CATALOG,
    calculate_cluster_score,
    normalize_seed_domain,
)

MAX_PDF_BYTES = 25 * 1024 * 1024  # 25 MB official handbook limit
MAX_CLAIMS_JSON_BYTES = 64 * 1024
MAX_EVIDENCE_FILE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_TOTAL_BYTES = 20 * 1024 * 1024
MAX_EVIDENCE_FILES = 20

_CHAR_REPLACEMENTS = str.maketrans(
    {
        "≥": ">=",
        "≤": "<=",
        "→": "->",
        "←": "<-",
        "—": "-",
        "–": "-",
        "•": "*",
        "“": '"',
        "”": '"',
        "‘": "'",
        "’": "'",
        "…": "...",
        "\u00a0": " ",
    }
)


def _pdf_safe(text: Any) -> str:
    """Sanitize arbitrary web strings for core Latin-1 PDF text layers without data loss."""
    raw = str(text or "").translate(_CHAR_REPLACEMENTS)
    return raw.encode("latin-1", errors="replace").decode("latin-1")


def _decode_image_payload(raw_data: str, max_dim: int = 1600, jpeg_quality: int = 82) -> bytes | None:
    """Decode base64/data-URL image safely and compress cleanly to keep PDFs << 25 MB."""
    clean = (raw_data or "").strip()
    if not clean:
        return None
    if "," in clean and clean.lower().startswith("data:"):
        clean = clean.split(",", 1)[1]
    try:
        raw_bytes = base64.b64decode(clean, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Bukti gambar bukan Base64/data URL yang valid") from exc
    if len(raw_bytes) < 32:
        raise ValueError("File bukti gambar kosong atau rusak")
    if len(raw_bytes) > MAX_EVIDENCE_FILE_BYTES:
        raise ValueError("Ukuran setiap gambar bukti maksimal 8 MB")
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            if img.format not in {"PNG", "JPEG", "WEBP"}:
                raise ValueError("Format bukti harus PNG, JPEG, atau WebP")
            if img.width * img.height > 40_000_000:
                raise ValueError("Resolusi gambar bukti terlalu besar")
            if img.mode in ("RGBA", "P", "LA"):
                bg = Image.new("RGB", img.size, (255, 255, 255))
                bg.paste(img.convert("RGBA"), mask=img.convert("RGBA").split()[3])
                img = bg
            elif img.mode != "RGB":
                img = img.convert("RGB")
            img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            out = io.BytesIO()
            img.save(out, format="JPEG", quality=jpeg_quality, optimize=True)
            return out.getvalue()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ValueError("Format bukti harus PNG, JPEG, atau WebP yang valid") from exc


def _screenshots_for_slot(screenshots: dict[str, bytes], slot: str) -> list[tuple[str, bytes]]:
    return [
        (key, value)
        for key, value in screenshots.items()
        if key == slot or key.startswith(f"{slot}__")
    ]


class _DossierPDF(FPDF):
    """Clean white technical report layout matching Hackathon 303 contoh-submission.pdf."""

    def __init__(self, header_left: str, header_right: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self._header_left = _pdf_safe(header_left)
        self._header_right = _pdf_safe(header_right)
        self.set_auto_page_break(auto=True, margin=16)
        self.set_margins(15, 16, 15)

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 110, 125)
        self.cell(100, 5, self._header_left, border=0)
        self.cell(80, 5, self._header_right, border=0, align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(210, 215, 222)
        self.line(15, 13, 195, 13)
        self.ln(3)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(110, 118, 129)
        self.cell(120, 5, _pdf_safe("Hackathon 303 | IMPHNEN | Dossier Evidence Engine"), border=0)
        self.cell(60, 5, f"Halaman {self.page_no()} / {{nb}}", border=0, align="R")

    def section_heading(self, title: str) -> None:
        if self.get_y() > 250:
            self.add_page()
        self.ln(2)
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(20, 28, 40)
        self.multi_cell(180, 6, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(185, 195, 208)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(2)

    def kv_table(self, rows: list[tuple[str, str]]) -> None:
        self.set_font("Helvetica", "", 9)
        for label, value in rows:
            if self.get_y() > 268:
                self.add_page()
            y0 = self.get_y()
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(45, 55, 72)
            self.set_xy(15, y0)
            self.cell(48, 5, _pdf_safe(label)[:32], border=0)
            self.set_font("Helvetica", "", 9)
            self.set_text_color(20, 24, 32)
            self.set_xy(64, y0)
            self.multi_cell(131, 5, _pdf_safe(value or "-"), new_x="LMARGIN", new_y="NEXT")

    def code_block(self, content: str, font_size: int = 8) -> None:
        self.set_fill_color(245, 247, 250)
        self.set_text_color(30, 36, 48)
        self.set_font("Courier", "", font_size)
        for raw_line in (content or "-").splitlines():
            safe = _pdf_safe(raw_line)
            if self.get_y() > 272:
                self.add_page()
            self.multi_cell(180, 4.2, safe or " ", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def embed_screenshot(self, img_bytes: bytes | None, caption: str) -> None:
        if not img_bytes:
            return
        if self.get_y() > 175:
            self.add_page()
        self.ln(1)
        self.image(io.BytesIO(img_bytes), w=168)
        self.ln(1.5)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(95, 105, 120)
        self.multi_cell(180, 4, _pdf_safe(caption), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)


def _render_evidence_sections(
    pdf: _DossierPDF,
    *,
    investigation: dict[str, Any],
    generated_at: str,
    screenshots: dict[str, bytes],
    abuse_tickets: list[dict[str, str]],
    non_claimed_notes: str,
) -> dict[str, int]:
    """Render Pages 3+ in deterministic order and return exact 1-based page numbers per item_code."""
    page_map: dict[str, int] = {}

    def _mark(codes: tuple[str, ...]) -> None:
        pno = pdf.page_no()
        for c in codes:
            page_map.setdefault(c, pno)

    # --- Section 2: Bukti Aktif (Page 3) ---
    pdf.add_page()
    _mark(("EVID_BASIC", "EVID_ACTIVE"))
    pdf.section_heading("2. Bukti Situs Aktif & Infrastruktur Saat Diperiksa")
    hdr_lines = "\n".join(f"{k}: {v}" for k, v in (investigation.get("http_headers") or {}).items()) or "(header kosong)"
    pdf.code_block(
        f"GET {investigation.get('target_url', '-')}\n"
        f"HTTP Status: {investigation.get('http_status', 0)}\n"
        f"Checked at: {investigation.get('found_at', '-')}\n"
        f"{hdr_lines}"
    )
    rdap = investigation.get("rdap") or {}
    pdf.kv_table(
        [
            ("IP Publik (A)", ", ".join(investigation.get("a_records") or ["-"])),
            ("Origin IP Non-CDN", investigation.get("origin_ip") or "-"),
            ("CDN / WAF", investigation.get("cdn_provider") or "-"),
            ("NS Records", ", ".join(investigation.get("ns_records") or ["-"])),
            ("ASN", f"{investigation.get('asn', '')} {investigation.get('asnname', '')}".strip() or "-"),
            ("Registrar & Abuse", f"{rdap.get('registrar', '-')} | {rdap.get('abuse_email', '-')}"),
            ("Domain Created/Upd", f"{rdap.get('created_at', '-')} / {rdap.get('updated_at', '-')}"),
            ("Permalink Arsip", investigation.get("urlscan_permalink") or "-"),
        ]
    )
    for index, (_, image) in enumerate(_screenshots_for_slot(screenshots, "main"), start=1):
        observed_at = investigation.get("found_at")
        observation_note = (
            f"Waktu observasi investigasi: {observed_at}"
            if observed_at
            else "Waktu observasi tidak tercatat"
        )
        pdf.embed_screenshot(
            image,
            f"Screenshot Utama {index} | URL: {investigation.get('target_url', '')} | {observation_note}",
        )

    # --- Section 3: Elemen Judol & Fingerprint + Mirror ---
    _mark(("EVID_KEYWORD", "EVID_FINGERPRINT"))
    pdf.section_heading("3. Elemen Situs & Fingerprint Teknis")
    kw = investigation.get("keyword_evidence") or {}
    pdf.kv_table(
        [
            ("Judul Halaman", investigation.get("page_title") or "-"),
            ("Kategori Heuristik", f"{kw.get('category_heuristic', '-')} (skor {kw.get('heuristic_score', 0)})"),
            ("Sinyal Kata Kunci", ", ".join(kw.get("signals") or ["-"])),
            ("Framework / Engine", ", ".join(investigation.get("frameworks") or ["-"])),
            ("Favicon mmh3 Hash", str(investigation.get("favicon_mmh3") or 0)),
        ]
    )
    mirrors = investigation.get("mirror_links") or []
    link_shots = _screenshots_for_slot(screenshots, "link_alt")
    if mirrors or link_shots:
        _mark(("LINK_ALT",))
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(180, 5, "Tautan Link Alternatif / Mirror Terdeteksi:", new_x="LMARGIN", new_y="NEXT")
        pdf.code_block("\n".join(mirrors[:15]) or "(belum terdeteksi otomatis)")
        for index, (_, image) in enumerate(link_shots, start=1):
            pdf.embed_screenshot(image, f"Screenshot Halaman Link Alternatif {index} | {investigation.get('seed_domain', '')}")

    # --- Section 4: Klaster Operator ---
    pdf.add_page()
    _mark(("KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3", "KLASTER_10", "KLASTER_DOSSIER"))
    pdf.section_heading("4. Klaster Operator (Lintas Kelas Sinyal Independen)")
    cluster = investigation.get("cluster") or {}
    sig_classes = ", ".join(cluster.get("signal_classes") or ["-"])
    pdf.kv_table(
        [
            ("Cluster Key", cluster.get("cluster_key") or "-"),
            ("Total Domain Klaster", str(cluster.get("total_domains") or 1)),
            ("Kelas Sinyal Independen", sig_classes),
            ("Memenuhi >=2 Kelas", "YA" if cluster.get("has_two_independent_classes") else "TIDAK (butuh sinyal tambahan)"),
        ]
    )
    members = cluster.get("members") or []
    member_lines = [
        f"{m.get('domain', '-'):<34} | kelas: {','.join(m.get('classes') or ['-']):<22} | {', '.join(m.get('signals') or [])}"
        for m in members[:20]
    ]
    if member_lines:
        pdf.code_block("\n".join(member_lines), font_size=7)
    sans = investigation.get("san_domains") or []
    if sans:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(180, 5, "SAN Sertifikat TLS (crt.sh):", new_x="LMARGIN", new_y="NEXT")
        pdf.code_block(", ".join(sans[:25]), font_size=8)
    if cluster.get("weak_signal_only"):
        pdf.set_font("Helvetica", "I", 8)
        pdf.multi_cell(180, 4, "Catatan metodologis: NS pair / IP bersama hanya dicatat sebagai penguat, bukan bukti klaster tunggal.", new_x="LMARGIN", new_y="NEXT")

    imported = investigation.get("imported_cluster") or {}
    if imported:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(180, 5, "Konteks klaster dari berkas import:", new_x="LMARGIN", new_y="NEXT")
        pdf.kv_table(
            [
                ("Cluster import", str(imported.get("cluster_key") or "-")),
                ("Sumber file / sheet", f"{imported.get('source_filename') or '-'} / {imported.get('sheet_name') or '-'}"),
                ("Brand / label", str(imported.get("brand") or "-")),
                ("Anggota tercantum", str(imported.get("member_count") or 0)),
                ("Status verifikasi", "Anggota lain belum diverifikasi secara independen; tidak dihitung sebagai bukti klaim."),
            ]
        )
        imported_sample = [str(d) for d in imported.get("member_domains_sample") or [] if str(d).strip()]
        if imported_sample:
            pdf.code_block("Domain dari file (konteks, belum diverifikasi):\n" + "\n".join(imported_sample[:30]), font_size=7)

    # --- Section 5: Instrumen Pembayaran ---
    pdf.add_page()
    _mark(("PAY_BANK", "PAY_EWALLET", "PAY_QRIS", "PAY_VA", "PAY_MAP", "PAY_DOSSIER"))
    pdf.section_heading("5. Instrumen Pembayaran Publik")
    pay_flags = investigation.get("payment_flags") or {}
    ai_pay = (investigation.get("ai_summary") or {}).get("payment_notes") or []
    raw_pay = investigation.get("payment_candidates") or []
    pdf.kv_table(
        [
            ("URL Halaman Deposit", investigation.get("deposit_url") or "-"),
            ("Minimal Deposit Mention", ", ".join(pay_flags.get("min_deposit_mentions") or ["-"])),
        ]
    )
    if ai_pay:
        rows_txt = [
            f"{str(p.get('metode','-')):<10} | {str(p.get('detail','-')):<24} | a/n: {str(p.get('atas_nama','-')):<24} | {str(p.get('catatan',''))}"
            for p in ai_pay[:15]
            if isinstance(p, dict)
        ]
        pdf.code_block("\n".join(rows_txt) or "(tidak ada)", font_size=8)
    elif raw_pay:
        rows_txt = [f"{p.get('metode','-'):<10} | {p.get('instrumen','-'):<12} | {p.get('detail','-')}" for p in raw_pay[:15]]
        pdf.code_block("\n".join(rows_txt), font_size=8)
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(180, 5, "Belum ditemukan instrumen pembayaran terbuka tanpa login otomatis; lihat screenshot /deposit bila dilampirkan.", new_x="LMARGIN", new_y="NEXT")
    for index, (_, image) in enumerate(_screenshots_for_slot(screenshots, "deposit"), start=1):
        pdf.embed_screenshot(image, f"Screenshot Halaman Deposit / Pembayaran {index} | {investigation.get('seed_domain', '')}")

    # --- Section 6 & 7: Iklan, Pelacak & Klaim Legal ---
    pdf.add_page()
    _mark(("ADS_NETWORK", "ADS_REDIRECT", "ADS_AUDIT", "ADS_STORE", "LEGAL_CLAIM", "LEGAL_INCONSISTENT"))
    pdf.section_heading("6. Jaringan Iklan, Pelacak, & Klaim Legal")
    trk = investigation.get("trackers") or {}
    pdf.kv_table(
        [
            ("Google Analytics", ", ".join(trk.get("ga") or ["-"])),
            ("Google Tag Manager", ", ".join(trk.get("gtm") or ["-"])),
            ("Google AdSense", ", ".join(trk.get("adsense") or ["-"])),
            ("Meta Pixel", ", ".join(trk.get("meta_pixel") or ["-"])),
            ("Ad Networks", ", ".join(trk.get("ad_networks") or ["-"])),
            ("Affiliate Params", ", ".join(trk.get("affiliate_params") or ["-"])),
            ("Tautan Sponsored", "YA" if trk.get("has_sponsored_links") else "Tidak"),
        ]
    )
    legal_list = investigation.get("legal_claims") or []
    if legal_list:
        pdf.code_block("\n".join(f"- {item.get('klaim', '')}: {item.get('detail', '')}" for item in legal_list))
    for index, (_, image) in enumerate(_screenshots_for_slot(screenshots, "ads"), start=1):
        pdf.embed_screenshot(image, f"Screenshot Rantai Iklan / Redirect {index} | {investigation.get('seed_domain', '')}")

    # --- Section 7: Metode AI & Baseline ---
    pdf.add_page()
    pdf.section_heading("7. Metode AI & Baseline Saat Diperiksa")
    ai_used = (investigation.get("ai_summary") or {}).get("ai_used") or []
    ai_method = (
        "AI membantu klasifikasi kandidat dan merangkum hasil investigasi; tim memeriksa bukti dan klaim sebelum submit."
        if ai_used and "Tidak tercatat" not in ai_used
        else "Pemakaian AI tidak tercatat dan tidak diklaim; tim perlu memeriksa bukti dan klaim secara langsung."
    )
    pdf.kv_table(
        [
            ("AI Digunakan", ", ".join(ai_used or ["Tidak tercatat"])),
            ("Bagian yang Dibantu AI", ai_method),
        ]
    )
    base = investigation.get("baseline_status") or {}
    pdf.kv_table(
        [
            ("DNS A Active", f"{base.get('dns_active')} ({base.get('a_records', '-')})"),
            ("HTTP Status Saat Submit", str(base.get("http_status", 0))),
            ("Baseline Checked At", str(base.get("checked_at", "-"))),
            ("Dossier Generated At (UTC)", generated_at),
            ("Safe Browsing", str(base.get("safe_browsing", "-"))),
            ("Yang Tidak Diklaim", non_claimed_notes or "Eksploitasi sistem/tulis data; isi database tidak diakses."),
        ]
    )

    # --- Section 8: Tindakan Abuse ---
    pdf.add_page()
    _mark(("ACT_TICKET", "ACT_ADUAN", "ACT_ACK", "ACT_AD", "ACT_NXDOMAIN", "ACT_BLOCK", "ACT_MULTIRAIL", "ACT_FULL"))
    pdf.section_heading("8. Laporan Abuse & Tindakan")
    if abuse_tickets:
        t_lines = [
            f"{t.get('jalur', '-'):<18} | {t.get('tujuan', '-'):<26} | Ref: {t.get('ref_id', '-')} | {t.get('status', 'Terkirim')} | hasil: {t.get('outcome') or '-'}"
            for t in abuse_tickets
        ]
        pdf.code_block("\n".join(t_lines))
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(180, 5, "Belum ada tiket abuse yang dilaporkan pada revisi ini (opsional, dapat ditambah via revisi bukti).", new_x="LMARGIN", new_y="NEXT")
    for ticket in abuse_tickets:
        ticket_id = str(ticket.get("ticket_id") or "")
        if not ticket_id:
            continue
        for index, (_, image) in enumerate(_screenshots_for_slot(screenshots, f"abuse_ticket_{ticket_id}"), start=1):
            pdf.embed_screenshot(
                image,
                f"Bukti tiket {ticket.get('ref_id') or '-'} ({ticket.get('jalur') or '-'}) {index}",
            )
    for index, (_, image) in enumerate(_screenshots_for_slot(screenshots, "abuse"), start=1):
        pdf.embed_screenshot(image, f"Bukti Abuse Tambahan {index} | {investigation.get('seed_domain', '')}")

    return page_map


def _build_pdf_document(
    *,
    submission_id: str,
    seed: str,
    team_name: str,
    clean_cat: str,
    revision: int,
    investigation: dict[str, Any],
    generated_at: str,
    claims_payload: dict[str, Any],
    summary_text: str,
    breakdown_raw: int,
    breakdown_capped: int,
    merged_shots: dict[str, bytes],
    abuse_tickets: list[dict[str, str]],
    non_claimed_notes: str,
) -> tuple[_DossierPDF, dict[str, int]]:
    """Render Sampul + claims.json + Evidence sections and return PDF object + exact page_map."""
    pdf = _DossierPDF(f"{submission_id} | {seed}", team_name)
    pdf.alias_nb_pages()

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(180, 8, "HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(180, 7, _pdf_safe(f"Dossier Temuan: {seed} (Revisi v{revision})"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.kv_table(
        [
            ("Submission ID", submission_id),
            ("Tim", team_name),
            ("Seed Domain", seed),
            ("Kategori Klaim", clean_cat),
            ("Waktu Temuan", str(claims_payload["found_at"])),
            (
                "Klaster",
                f"{(investigation.get('imported_cluster') or investigation.get('cluster') or {}).get('cluster_key', '-')} ({len(claims_payload['cluster_claim']) + 1} domain terverifikasi)",
            ),
            ("AI Wajib", ", ".join(claims_payload["ai_used"])),
        ]
    )
    pdf.section_heading("Ringkasan Eksekutif")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.multi_cell(180, 5, _pdf_safe(summary_text), new_x="LMARGIN", new_y="NEXT")

    pdf.section_heading("Klaim Item dan Poin")
    claim_lines = [
        f"{c['item_code']:<18} | Hal. {c['evidence_page']:<3} | Poin {ITEM_CATALOG[c['item_code']][0]} | {ITEM_CATALOG[c['item_code']][2]}"
        for c in claims_payload["claims"]
    ]
    claim_lines.append("-" * 76)
    claim_lines.append(f"Total klaim mentah: {breakdown_raw} poin | Setelah cap 20 poin/klaster: {breakdown_capped} poin")
    pdf.code_block("\n".join(claim_lines), font_size=8)

    pdf.set_font("Helvetica", "I", 8.5)
    pdf.multi_cell(
        180,
        4.5,
        _pdf_safe("Catatan integritas: Bukti gambar dioptimalkan untuk PDF. Tim wajib memverifikasi keaslian, waktu, konteks, serta status tiket sebelum submit."),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.add_page()
    pdf.section_heading("1. Blok Klaim Terstruktur (claims.json)")
    pdf.code_block(json.dumps(claims_payload, ensure_ascii=False, indent=2), font_size=8)

    page_map = _render_evidence_sections(
        pdf,
        investigation=investigation,
        generated_at=generated_at,
        screenshots=merged_shots,
        abuse_tickets=abuse_tickets,
        non_claimed_notes=non_claimed_notes,
    )
    return pdf, page_map


class DossierBuilder:
    """Builds exact Lampiran B claims.json and text-layer Lampiran D dossier.pdf."""

    def __init__(self, config: Config) -> None:
        self._cfg = config

    def build_package(
        self,
        *,
        submission_id: str,
        investigation: dict[str, Any],
        selected_codes: list[str],
        category_claim: str,
        cluster_claim: list[str] | None = None,
        abuse_tickets: list[dict[str, str]] | None = None,
        screenshots_b64: dict[str, str] | None = None,
        existing_evidence: dict[str, Any] | None = None,
        summary_override: str = "",
        non_claimed_notes: str = "",
        revision: int = 1,
    ) -> dict[str, Any]:
        """Generate claims.json, text-layer dossier.pdf (<=25 MB), and raw evidence archive."""
        investigation = {
            key: value
            for key, value in investigation.items()
            if key != "deep_probes"
        }
        seed = normalize_seed_domain(investigation.get("seed_domain", ""))
        if not seed:
            raise ValueError("seed_domain tidak valid")

        found_at = str(investigation.get("found_at") or "")
        found_at_age = parse_found_at_age_hours(found_at)
        if found_at_age is None:
            raise ValueError("found_at wajib berupa waktu ISO 8601 valid dengan zona waktu")
        if found_at_age < 0:
            raise ValueError("found_at tidak boleh berada di masa depan")
        if found_at_age > 24:
            raise ValueError("found_at berumur lebih dari 24 jam")

        clean_cat = category_claim.strip().lower()
        if clean_cat not in ALLOWED_CATEGORY_CLAIMS:
            raise ValueError(f"Kategori klaim tidak dikenal: {category_claim!r}")

        raw_cluster_claim = cluster_claim if cluster_claim is not None else investigation.get("cluster_claim") or []
        if not isinstance(raw_cluster_claim, list):
            raise ValueError("cluster_claim harus berupa daftar domain")
        if len(raw_cluster_claim) > 200:
            raise ValueError("cluster_claim maksimal 200 domain")
        final_cluster_claim: list[str] = []
        seen_cluster_domains: set[str] = set()
        for raw_domain in raw_cluster_claim:
            if not str(raw_domain).strip():
                continue
            domain = normalize_seed_domain(str(raw_domain))
            if not domain:
                raise ValueError(f"Domain cluster_claim tidak valid: {raw_domain!r}")
            if domain != seed and domain not in seen_cluster_domains:
                final_cluster_claim.append(domain)
                seen_cluster_domains.add(domain)

        prev_ev = existing_evidence or {}
        tickets = abuse_tickets if abuse_tickets is not None else list(prev_ev.get("abuse_tickets") or [])
        generated_at = datetime.now(timezone.utc).isoformat()

        out_dir = Path(self._cfg.dossier_dir) / f"{submission_id}_{seed}"
        ev_dir = out_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)

        previous_screenshot_files = {
            slot: rel_file
            for slot, rel_file in (prev_ev.get("screenshot_files") or {}).items()
            if str(slot).split("__", 1)[0].casefold() != "deep"
        }
        merged_shots: dict[str, bytes] = {}
        for slot, rel_file in previous_screenshot_files.items():
            p = ev_dir / str(rel_file)
            if p.is_file():
                merged_shots[slot] = p.read_bytes()

        shot_filenames: dict[str, str] = dict(previous_screenshot_files)
        incoming_shots = screenshots_b64 or {}
        if len(incoming_shots) > MAX_EVIDENCE_FILES:
            raise ValueError(f"Maksimal {MAX_EVIDENCE_FILES} file bukti per dossier")
        encoded_total = 0
        allowed_roots = {"main", "deposit", "link_alt", "abuse", "ads"}
        for slot, b64 in incoming_shots.items():
            slot_key = str(slot).strip()
            if len(slot_key) > 128:
                raise ValueError("Nama slot bukti terlalu panjang")
            root = slot_key.split("__", 1)[0]
            is_ticket_slot = bool(re.fullmatch(r"abuse_ticket_[a-zA-Z0-9_-]{1,64}", root))
            if root not in allowed_roots and not is_ticket_slot:
                raise ValueError(f"Jenis slot bukti tidak dikenal: {slot_key}")
            encoded = str(b64 or "").strip()
            if "," in encoded and encoded.lower().startswith("data:"):
                encoded = encoded.split(",", 1)[1]
            encoded_total += max(
                0,
                (len(encoded) // 4) * 3 - (len(encoded) - len(encoded.rstrip("="))),
            )
            if encoded_total > MAX_EVIDENCE_TOTAL_BYTES:
                raise ValueError("Total gambar bukti yang baru diunggah maksimal 20 MB")
            decoded = _decode_image_payload(b64)
            if not decoded:
                raise ValueError(f"Gagal memproses gambar bukti: {slot_key}")
            safe_slot = re.sub(r"[^a-zA-Z0-9_-]+", "_", slot_key)
            fname = f"screenshot_{safe_slot}.jpg"
            (ev_dir / fname).write_bytes(decoded)
            merged_shots[slot_key] = decoded
            shot_filenames[slot_key] = fname

        (ev_dir / "investigation_raw.json").write_text(
            json.dumps(investigation, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        hdr_dump = "\n".join(f"{k}: {v}" for k, v in (investigation.get("http_headers") or {}).items())
        (ev_dir / "raw_headers.txt").write_text(hdr_dump or "-", encoding="utf-8")

        breakdown = calculate_cluster_score(selected_codes)
        valid_codes = list(breakdown.valid_codes)
        if not valid_codes:
            raise ValueError("Tidak ada klaim yang memenuhi syarat skor untuk dimasukkan")

        ai_used_list = list((investigation.get("ai_summary") or {}).get("ai_used") or [])
        if not ai_used_list:
            ai_used_list = ["Tidak tercatat"]

        def supporting_ticket_ref_id(code: str) -> str:
            for ticket in tickets:
                ref_id = str(ticket.get("ref_id") or "").strip()
                ticket_id = str(ticket.get("ticket_id") or "").strip().casefold()
                route = str(ticket.get("jalur") or "").casefold()
                status = str(ticket.get("status") or "Terkirim").casefold()
                has_proof = (
                    any(str(slot).casefold().startswith(f"abuse_ticket_{ticket_id}__") for slot in merged_shots)
                    if ticket_id
                    else "abuse" in merged_shots or any(str(slot).casefold().startswith("abuse__") for slot in merged_shots)
                )
                if not ref_id or not has_proof:
                    continue
                if code == "ACT_ADUAN" and not any(route_name in route for route_name in ("komdigi", "trustpositif")):
                    continue
                if code == "ACT_ACK" and status != "dibalas":
                    continue
                return ref_id
            return ""

        for code in valid_codes:
            if code in {"ACT_TICKET", "ACT_ADUAN", "ACT_ACK"} and not supporting_ticket_ref_id(code):
                raise ValueError(f"{code} membutuhkan ref_id dan bukti tiket yang sesuai")

        summary_text = (
            summary_override.strip()
            or str((investigation.get("ai_summary") or {}).get("summary_id") or "").strip()
            or f"Ringkasan investigasi belum tercatat untuk {seed}; status dan kategori perlu diverifikasi sebelum submit."
        )

        def _make_claims_payload(pmap: dict[str, int]) -> dict[str, Any]:
            entries: list[dict[str, Any]] = []
            for code in valid_codes:
                entry: dict[str, Any] = {"item_code": code, "evidence_page": int(pmap.get(code, 3))}
                if code in {"ACT_TICKET", "ACT_ADUAN", "ACT_ACK"}:
                    supporting_ref_id = supporting_ticket_ref_id(code)
                    if supporting_ref_id:
                        entry["ref_id"] = supporting_ref_id
                entries.append(entry)
            imported = investigation.get("imported_cluster") or None
            imported_provenance = None
            if imported:
                imported_provenance = {
                    "cluster_key": str(imported.get("cluster_key") or ""),
                    "brand": str(imported.get("brand") or ""),
                    "sheet_name": str(imported.get("sheet_name") or ""),
                    "source_filename": str(imported.get("source_filename") or ""),
                    "member_count": int(imported.get("member_count") or 0),
                    "member_domains_sample": [
                        str(domain) for domain in imported.get("member_domains_sample") or [] if str(domain).strip()
                    ][:30],
                    "members_independently_verified": False,
                }
            payload = {
                "submission_id": submission_id,
                "team": self._cfg.team_name,
                "seed_domain": seed,
                "category_claim": clean_cat,
                "found_at": str(investigation.get("found_at") or ""),
                "generated_at": generated_at,
                "claims": entries,
                "cluster_claim": final_cluster_claim,
                "tools_used": ["webilegal-hunter", "curl_cffi", "DoH", "crt.sh", "urlscan.io"],
                "ai_used": ai_used_list,
                "contact": self._cfg.team_contact or "ketua@example.com",
            }
            if payload["contact"].strip().casefold() == "ketua@example.com":
                del payload["contact"]
            if imported_provenance is not None:
                payload["imported_cluster"] = imported_provenance
            return payload

        # Multi-pass convergence (max 3 passes) so evidence_page matches physical pages identically.
        page_map: dict[str, int] = {code: 10 for code in valid_codes}
        claims_payload = _make_claims_payload(page_map)
        pdf: _DossierPDF | None = None
        for _ in range(3):
            pdf, next_map = _build_pdf_document(
                submission_id=submission_id,
                seed=seed,
                team_name=self._cfg.team_name,
                clean_cat=clean_cat,
                revision=revision,
                investigation=investigation,
                generated_at=generated_at,
                claims_payload=claims_payload,
                summary_text=summary_text,
                breakdown_raw=breakdown.raw_points,
                breakdown_capped=breakdown.capped_points,
                merged_shots=merged_shots,
                abuse_tickets=tickets,
                non_claimed_notes=non_claimed_notes,
            )
            next_payload = _make_claims_payload(next_map)
            if next_payload["claims"] == claims_payload["claims"]:
                claims_payload = next_payload
                break
            claims_payload = next_payload

        assert pdf is not None
        claims_path = out_dir / "claims.json"
        pdf_path = out_dir / "dossier.pdf"
        claims_json = json.dumps(claims_payload, ensure_ascii=False, indent=2)
        if len(claims_json.encode("utf-8")) > MAX_CLAIMS_JSON_BYTES:
            raise ValueError("Ukuran claims.json melebihi batas 64 KB")
        claims_path.write_text(claims_json, encoding="utf-8")
        pdf.output(str(pdf_path))

        if pdf_path.stat().st_size > MAX_PDF_BYTES:
            raise ValueError(f"Ukuran dossier.pdf ({pdf_path.stat().st_size} bytes) melebihi batas 25 MB")

        return {
            "submission_id": submission_id,
            "seed_domain": seed,
            "revision": revision,
            "raw_points": breakdown.raw_points,
            "capped_points": breakdown.capped_points,
            "claims_payload": claims_payload,
            "evidence_state": {
                "abuse_tickets": tickets,
                "screenshot_files": shot_filenames,
                "summary_override": summary_override,
                "non_claimed_notes": non_claimed_notes,
            },
            "claims_path": str(claims_path),
            "pdf_path": str(pdf_path),
            "pdf_size_bytes": pdf_path.stat().st_size,
        }

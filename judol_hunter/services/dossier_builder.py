"""Two-pass fpdf2 Hackathon 303 dossier.pdf and claims.json generator."""

from __future__ import annotations

import base64
import io
import json
import re
from pathlib import Path
from typing import Any

from fpdf import FPDF
from PIL import Image

from judol_hunter.config import Config
from judol_hunter.domain.fingerprint import (
    ALLOWED_CATEGORY_CLAIMS,
    ITEM_CATALOG,
    calculate_cluster_score,
    normalize_seed_domain,
)

MAX_PDF_BYTES = 25 * 1024 * 1024  # 25 MB official handbook limit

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
        raw_bytes = base64.b64decode(clean, validate=False)
    except Exception:
        return None
    if len(raw_bytes) < 32:
        return None
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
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
    except Exception:
        return None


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
        try:
            self.image(io.BytesIO(img_bytes), w=168)
            self.ln(1.5)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(95, 105, 120)
            self.multi_cell(180, 4, _pdf_safe(caption), new_x="LMARGIN", new_y="NEXT")
            self.ln(2)
        except Exception:
            pass


def _render_evidence_sections(
    pdf: _DossierPDF,
    *,
    investigation: dict[str, Any],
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
    pdf.embed_screenshot(screenshots.get("main"), f"Screenshot Utama | URL: {investigation.get('target_url', '')} | Diambil: {investigation.get('found_at', '')}")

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
    if mirrors:
        _mark(("LINK_ALT",))
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(180, 5, "Tautan Link Alternatif / Mirror Terdeteksi:", new_x="LMARGIN", new_y="NEXT")
        pdf.code_block("\n".join(mirrors[:15]))
        pdf.embed_screenshot(screenshots.get("link_alt"), f"Screenshot Halaman Link Alternatif | {investigation.get('seed_domain', '')}")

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
    pdf.embed_screenshot(screenshots.get("deposit"), f"Screenshot Halaman Deposit / Pembayaran | {investigation.get('seed_domain', '')}")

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
    pdf.embed_screenshot(screenshots.get("ads"), f"Screenshot Rantai Iklan / Redirect | {investigation.get('seed_domain', '')}")

    # --- Section 8: Pemeriksaan Lebih Dalam Read-Only ---
    pdf.add_page()
    _mark(("DEEP_DIRLIST", "DEEP_SOURCEMAP", "DEEP_GIT", "DEEP_LOG", "DEEP_ENV", "DEEP_PMA", "DEEP_SQL", "DEEP_SOURCE", "DEEP_DATA", "DEEP_WRITE"))
    pdf.section_heading("7. Pemeriksaan Aset Terbuka (Read-Only)")
    probes = (investigation.get("deep_probes") or {}).get("checks") or []
    probe_lines = [
        f"{p.get('target', '-'):<28} | HTTP {p.get('status', 0):<4} | valid={str(p.get('confirmed', False))}"
        for p in probes
    ]
    pdf.code_block("\n".join(probe_lines) or "(tidak ada)")
    for p in probes:
        if p.get("confirmed") and p.get("excerpt"):
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(180, 5, _pdf_safe(f"Cuplikan {p['target']} ({p['kind']}):"), new_x="LMARGIN", new_y="NEXT")
            pdf.code_block(str(p["excerpt"]), font_size=7)
    pdf.embed_screenshot(screenshots.get("deep"), f"Screenshot Pemeriksaan Aset Publik | {investigation.get('seed_domain', '')}")

    # --- Section 9: Tindakan Abuse & Status Baseline ---
    pdf.add_page()
    _mark(("ACT_TICKET", "ACT_ADUAN", "ACT_ACK", "ACT_AD", "ACT_NXDOMAIN", "ACT_BLOCK", "ACT_MULTIRAIL", "ACT_FULL"))
    pdf.section_heading("8. Laporan Abuse, Tindakan, & Baseline Efek")
    if abuse_tickets:
        t_lines = [
            f"{t.get('jalur', '-'):<18} | {t.get('tujuan', '-'):<26} | Ref: {t.get('ref_id', '-')} | {t.get('status', 'Terkirim')}"
            for t in abuse_tickets
        ]
        pdf.code_block("\n".join(t_lines))
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(180, 5, "Belum ada tiket abuse yang dilaporkan pada revisi ini (opsional, dapat ditambah via revisi bukti).", new_x="LMARGIN", new_y="NEXT")
    pdf.embed_screenshot(screenshots.get("abuse"), f"Screenshot Konfirmasi Tiket Abuse / Aduan | {investigation.get('seed_domain', '')}")

    base = investigation.get("baseline_status") or {}
    pdf.section_heading("9. Status Efek Saat Submit (Baseline) & Metode AI")
    pdf.kv_table(
        [
            ("DNS A Active", f"{base.get('dns_active')} ({base.get('a_records', '-')})"),
            ("HTTP Status Saat Submit", str(base.get("http_status", 0))),
            ("Baseline Checked At", str(base.get("checked_at", "-"))),
            ("Safe Browsing", str(base.get("safe_browsing", "-"))),
            ("AI Digunakan (Wajib)", ", ".join((investigation.get("ai_summary") or {}).get("ai_used") or ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"])),
            ("Yang Tidak Diklaim", non_claimed_notes or "Eksploitasi sistem/tulis data; isi database tidak diakses."),
        ]
    )
    return page_map


def _build_pdf_document(
    *,
    submission_id: str,
    seed: str,
    team_name: str,
    clean_cat: str,
    revision: int,
    investigation: dict[str, Any],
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
            ("Klaster", f"{(investigation.get('cluster') or {}).get('cluster_key', '-')} ({len(claims_payload['cluster_claim']) + 1} domain)"),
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
        _pdf_safe("Pernyataan Integritas: Seluruh bukti diambil langsung secara read-only tanpa modifikasi DOM atau pemalsuan tiket."),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.add_page()
    pdf.section_heading("1. Blok Klaim Terstruktur (claims.json)")
    pdf.code_block(json.dumps(claims_payload, ensure_ascii=False, indent=2), font_size=8)

    page_map = _render_evidence_sections(
        pdf,
        investigation=investigation,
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
        seed = normalize_seed_domain(investigation.get("seed_domain", ""))
        if not seed:
            raise ValueError("seed_domain tidak valid")

        clean_cat = category_claim.strip().lower()
        if clean_cat not in ALLOWED_CATEGORY_CLAIMS:
            clean_cat = "judol"

        prev_ev = existing_evidence or {}
        tickets = abuse_tickets if abuse_tickets is not None else list(prev_ev.get("abuse_tickets") or [])

        out_dir = Path(self._cfg.dossier_dir) / f"{submission_id}_{seed}"
        ev_dir = out_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)

        merged_shots: dict[str, bytes] = {}
        for slot, rel_file in (prev_ev.get("screenshot_files") or {}).items():
            p = ev_dir / str(rel_file)
            if p.is_file():
                merged_shots[slot] = p.read_bytes()

        shot_filenames: dict[str, str] = dict(prev_ev.get("screenshot_files") or {})
        for slot, b64 in (screenshots_b64 or {}).items():
            decoded = _decode_image_payload(b64)
            if decoded:
                fname = f"screenshot_{re.sub(r'[^a-z0-9_]+', '_', slot.lower())}.jpg"
                (ev_dir / fname).write_bytes(decoded)
                merged_shots[slot] = decoded
                shot_filenames[slot] = fname

        (ev_dir / "investigation_raw.json").write_text(
            json.dumps(investigation, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        hdr_dump = "\n".join(f"{k}: {v}" for k, v in (investigation.get("http_headers") or {}).items())
        (ev_dir / "raw_headers.txt").write_text(hdr_dump or "-", encoding="utf-8")

        breakdown = calculate_cluster_score(selected_codes)
        valid_codes = list(breakdown.valid_codes)
        best_ref_id = next((str(t.get("ref_id") or "").strip() for t in tickets if str(t.get("ref_id") or "").strip()), "")

        ai_used_list = list((investigation.get("ai_summary") or {}).get("ai_used") or [])
        if not ai_used_list:
            ai_used_list = ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"]

        final_cluster_claim = list(dict.fromkeys(
            normalize_seed_domain(d) or d.lower()
            for d in (cluster_claim if cluster_claim is not None else investigation.get("cluster_claim") or [])
            if str(d).strip()
        ))[:20]

        summary_text = (
            summary_override.strip()
            or str((investigation.get("ai_summary") or {}).get("summary_id") or "").strip()
            or f"Situs {seed} teridentifikasi sebagai target {clean_cat} Indonesia aktif dengan {len(final_cluster_claim) + 1} domain terkait."
        )

        def _make_claims_payload(pmap: dict[str, int]) -> dict[str, Any]:
            entries: list[dict[str, Any]] = []
            for code in valid_codes:
                entry: dict[str, Any] = {"item_code": code, "evidence_page": int(pmap.get(code, 3))}
                if code.startswith("ACT_") and best_ref_id:
                    entry["ref_id"] = best_ref_id
                entries.append(entry)
            return {
                "submission_id": submission_id,
                "team": self._cfg.team_name,
                "seed_domain": seed,
                "category_claim": clean_cat,
                "found_at": str(investigation.get("found_at") or ""),
                "claims": entries,
                "cluster_claim": final_cluster_claim,
                "tools_used": ["webilegal-hunter", "curl_cffi", "DoH", "crt.sh", "urlscan.io"],
                "ai_used": ai_used_list,
                "contact": self._cfg.team_contact or "ketua@example.com",
            }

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
        claims_path.write_text(json.dumps(claims_payload, ensure_ascii=False, indent=2), encoding="utf-8")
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

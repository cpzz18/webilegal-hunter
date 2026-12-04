"""Pure domain fingerprinting, tracker/payment/legal extractors, and Hackathon 303 Lampiran A catalog."""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from judol_hunter.domain.canonical import normalize_url

# Official Hackathon 303 Lampiran A catalog: code -> (points, verification_class, label_id)
ITEM_CATALOG: dict[str, tuple[int, str, str]] = {
    # A.1 Bukti dasar
    "EVID_BASIC": (1, "AUTO", "Domain aktif, screenshot ber-timestamp, ringkasan"),
    "EVID_ACTIVE": (1, "AUTO", "Bukti aktif: header HTTP, IP, ASN, permalink arsip"),
    "EVID_KEYWORD": (1, "AUTO", "Elemen judol terverifikasi: kata kunci, RTP, depo/WD, pasaran"),
    "EVID_FINGERPRINT": (1, "AUTO", "Framework, tema/vendor, hosting, registrar, CDN"),
    "LINK_ALT": (2, "AUTO", "Halaman link alternatif dengan >=2 mirror"),
    # A.2 Klaster
    "KLASTER_SIG1": (1, "AUTO", "Satu sinyal klaster (favicon/tracker/cert/APK/infra/pola seri)"),
    "KLASTER_SIG2": (2, "AUTO", ">=2 sinyal dari >=2 kelas independen"),
    "KLASTER_3": (3, "AUTO", ">=3 domain dengan >=2 kelas sinyal, dedup rapi"),
    "KLASTER_10": (3, "AUTO", ">=10 domain terverifikasi"),
    "KLASTER_DOSSIER": (3, "SEMI", "Timeline rotasi domain, peta jaringan, arsip lengkap"),
    # A.3 Akses lebih dalam (read-only)
    "DEEP_DIRLIST": (2, "AUTO", "Directory listing atau bucket CDN terbuka"),
    "DEEP_SOURCEMAP": (2, "AUTO", "Sourcemap (.js.map) atau JS bundle terbaca"),
    "DEEP_GIT": (3, "AUTO", ".git terbuka (config, HEAD)"),
    "DEEP_LOG": (3, "AUTO", "Log viewer / laravel.log / telescope / horizon terbaca"),
    "DEEP_ENV": (3, "AUTO", ".env terbuka, nama dan nilai variabel dilampirkan"),
    "DEEP_PMA": (3, "SEMI", "phpMyAdmin/Adminer terbuka, dibaca saja"),
    "DEEP_SQL": (3, "AUTO", "Backup .sql atau .zip terbaca"),
    "DEEP_SOURCE": (3, "SEMI", "Source direkonstruksi dari .git, diarsipkan dengan hash"),
    "DEEP_DATA": (4, "SEMI", "Isi data tabel terbaca"),
    "DEEP_WRITE": (4, "SEMI", "Write access terbukti, before-after, sudah dikembalikan"),
    # A.4 Uang dan legal
    "LEGAL_CLAIM": (2, "AUTO", "Klaim lisensi, ToS, badge 18+, kontak resmi"),
    "LEGAL_INCONSISTENT": (3, "SEMI", "Inkonsistensi klaim terbukti (lisensi palsu / fiktif)"),
    "ADS_NETWORK": (3, "AUTO", "Ad network / AdSense / Meta Ad teridentifikasi"),
    "ADS_REDIRECT": (3, "AUTO", "Rantai redirect iklan ke mirror terdokumentasi (<=5 hop)"),
    "ADS_AUDIT": (3, "AUTO", "Audit pelacak lengkap: GA/GTM/Pixel/affiliate/sponsored"),
    "ADS_STORE": (3, "AUTO", "APK atau Play Store listing teridentifikasi"),
    "PAY_BANK": (4, "SEMI", "Rekening bank deposit: bank, nomor, atas nama terpampang"),
    "PAY_EWALLET": (4, "SEMI", "E-wallet deposit dan nama terpampang"),
    "PAY_QRIS": (4, "SEMI", "QRIS merchant / NMID"),
    "PAY_VA": (4, "AUTO", "Prefix VA menandakan payment gateway"),
    "PAY_MAP": (4, "SEMI", "Peta pembayaran lengkap: instrumen, PG, minimum, jam"),
    "PAY_DOSSIER": (4, "JURI", "Paket pembayaran siap kirim ke PG atau bank"),
    # A.5 Tindakan terverifikasi (milestone: diambil tertinggi)
    "ACT_TICKET": (3, "SEMI", "Laporan abuse terkirim dan punya nomor tiket"),
    "ACT_ADUAN": (3, "SEMI", "Aduan Komdigi/TrustPositif terkirim dan punya nomor aduan"),
    "ACT_ACK": (4, "SEMI", "Abuse desk membalas secara resmi"),
    "ACT_AD": (5, "JURI", "Iklan dicabut, app di-remove, atau PG suspend"),
    "ACT_NXDOMAIN": (5, "AUTO", "Domain NXDOMAIN atau 5xx permanen setelah tindakan"),
    "ACT_BLOCK": (5, "AUTO", "Blokir terverifikasi dari jejaring Indonesia"),
    "ACT_MULTIRAIL": (5, "SEMI", ">=2 jalur tindakan aktif sekaligus"),
    "ACT_FULL": (5, "JURI", "Klaster >=10 + payment rail + >=2 takedown + dossier"),
}

ALLOWED_CATEGORY_CLAIMS = frozenset({"judol", "penipuan", "ilegal_lain", "tidak_yakin"})

_GA_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{4,10}\b")
_ADSENSE_RE = re.compile(r"\bca-pub-\d{10,20}\b")
_META_PIXEL_RE = re.compile(r"""fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]""", re.I)
_AFFILIATE_RE = re.compile(r"""[?&](?:ref|reff|referral|clickid|aff|aff_id|subid)=([a-zA-Z0-9._-]{2,48})""", re.I)
_AD_SCRIPT_HOSTS: tuple[tuple[str, str], ...] = (
    ("googlesyndication.com", "Google AdSense"),
    ("googletagmanager.com", "Google Tag Manager"),
    ("google-analytics.com", "Google Analytics"),
    ("doubleclick.net", "Google DoubleClick"),
    ("connect.facebook.net", "Meta Pixel / Facebook Ads"),
    ("mgid.com", "MGID Ad Network"),
    ("adsterra", "Adsterra"),
    ("popads", "PopAds"),
)

_BANK_LINE_RE = re.compile(
    r"\b(BCA|BRI|BNI|MANDIRI|CIMB|BSI|PERMATA|DANAMON|SEABANK|BANK\s+JAGO|NEO|BCA\s+DIGITAL)\b[^0-9\n]{0,30}?(\d[\d\s.-]{6,20}\d)",
    re.I,
)
_EWALLET_LINE_RE = re.compile(
    r"\b(DANA|OVO|GOPAY|SHOPEEPAY|LINKAJA)\b[^0-9\n]{0,30}?((?:08|\+?628)[\d\s.-]{7,14}\d)",
    re.I,
)
_NMID_RE = re.compile(r"\b(ID\d{13,17})\b")
_VA_PREFIX_RE = re.compile(
    r"(?:prefix|va|virtual\s*account|briva)\D{0,18}(\b\d{4,6}\b(?:\s*\d{4,12})?)",
    re.I,
)
_MIN_DEPO_RE = re.compile(r"(?:min(?:imal)?\s*(?:depo|deposit|wd|withdraw)\D{0,12}(?:rp\.?\s*)([\d.,]{4,15}))", re.I)

_LEGAL_CLAIMS_RE: tuple[tuple[str, str], ...] = (
    ("PAGCOR", "Klaim lisensi PAGCOR"),
    ("CURACAO", "Klaim lisensi Curacao Gaming"),
    ("BMM TESTLABS", "Klaim sertifikasi BMM Testlabs"),
    ("ITECH LABS", "Klaim sertifikasi iTech Labs"),
    ("MGA", "Klaim lisensi Malta Gaming Authority"),
    ("ISLE OF MAN", "Klaim lisensi Isle of Man"),
    ("CERTIFIED RNG", "Klaim Certified RNG"),
)


def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    """Pure-Python x86 32-bit signed MurmurHash3 matching C mmh3/Shodan output."""
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for block_idx in range(nblocks):
        i = block_idx * 4
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks * 4
    k1 = 0
    rem = length & 3
    if rem == 3:
        k1 ^= data[tail_idx + 2] << 16
    if rem >= 2:
        k1 ^= data[tail_idx + 1] << 8
    if rem >= 1:
        k1 ^= data[tail_idx]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def favicon_mmh3(favicon_bytes: bytes) -> int:
    """Compute Shodan-standard signed MurmurHash3 on RFC-2045 base64 favicon bytes."""
    if not favicon_bytes:
        return 0
    b64_wrapped = codecs.encode(favicon_bytes, "base64")
    return mmh3_hash32(b64_wrapped)


def normalize_seed_domain(raw: str) -> str:
    """Normalize input into a clean lowercase eTLD+1 seed domain (no www/path/port)."""
    text = (raw or "").strip()
    if not text or any(ch.isspace() for ch in text):
        return ""
    candidate = text if "://" in text else f"https://{text}"
    try:
        host = (urlsplit(candidate).hostname or "").strip().lower().strip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    canon = normalize_url(f"https://{host}/")
    if not canon.ok:
        return ""
    return canon.root_domain.lower().strip(".")


def extract_trackers_and_ads(html: str) -> dict[str, Any]:
    """Extract Analytics, GTM, AdSense, Meta Pixel, affiliate params, and ad scripts."""
    ga_ids = sorted(set(_GA_RE.findall(html)))
    gtm_ids = sorted(set(_GTM_RE.findall(html)))
    adsense_ids = sorted(set(_ADSENSE_RE.findall(html)))
    meta_pixels = sorted(set(_META_PIXEL_RE.findall(html)))
    affiliate_params = list(dict.fromkeys(m.lower() for m in _AFFILIATE_RE.findall(html)))[:10]
    low = html.lower()
    ad_networks = [label for host, label in _AD_SCRIPT_HOSTS if host in low]
    has_sponsored = 'rel="sponsored' in low or "rel='sponsored" in low or "sponsored nofollow" in low
    all_ids = list(dict.fromkeys([*ga_ids, *gtm_ids, *adsense_ids, *meta_pixels]))
    return {
        "ga": ga_ids,
        "gtm": gtm_ids,
        "adsense": adsense_ids,
        "meta_pixel": meta_pixels,
        "affiliate_params": affiliate_params,
        "ad_networks": ad_networks,
        "has_sponsored_links": has_sponsored,
        "all_tracker_ids": all_ids,
    }


def extract_payment_signals(html: str, text: str) -> dict[str, Any]:
    """Extract publicly exposed deposit bank/e-wallet/QRIS/VA indicators from HTML/text."""
    combo = f"{text}\n{html[:40000]}"
    candidates: list[dict[str, str]] = []
    seen_keys: set[tuple[str, str]] = set()

    for bank, num in _BANK_LINE_RE.findall(combo):
        clean_bank = " ".join(bank.upper().split())
        digits = re.sub(r"[^\d]", "", num)
        if 8 <= len(digits) <= 18 and (clean_bank, digits) not in seen_keys:
            seen_keys.add((clean_bank, digits))
            candidates.append({"metode": "Bank", "instrumen": clean_bank, "detail": digits})

    for wallet, phone in _EWALLET_LINE_RE.findall(combo):
        clean_wallet = wallet.upper()
        digits = re.sub(r"[^\d]", "", phone)
        if 9 <= len(digits) <= 14 and (clean_wallet, digits) not in seen_keys:
            seen_keys.add((clean_wallet, digits))
            candidates.append({"metode": "E-wallet", "instrumen": clean_wallet, "detail": digits})

    for nmid in _NMID_RE.findall(combo):
        if ("QRIS", nmid) not in seen_keys:
            seen_keys.add(("QRIS", nmid))
            candidates.append({"metode": "QRIS", "instrumen": "NMID", "detail": nmid})

    for va in _VA_PREFIX_RE.findall(combo):
        clean_va = " ".join(va.split())
        if ("VA", clean_va) not in seen_keys and len(clean_va) >= 4:
            seen_keys.add(("VA", clean_va))
            candidates.append({"metode": "VA", "instrumen": "Prefix VA", "detail": clean_va})

    min_depo = _MIN_DEPO_RE.findall(text)[:3]
    has_qris_kw = "qris" in text.lower()
    return {
        "candidates": candidates[:20],
        "has_bank": any(c["metode"] == "Bank" for c in candidates),
        "has_ewallet": any(c["metode"] == "E-wallet" for c in candidates),
        "has_qris": has_qris_kw or any(c["metode"] == "QRIS" for c in candidates),
        "has_va": any(c["metode"] == "VA" for c in candidates),
        "min_deposit_mentions": min_depo,
    }


def extract_legal_claims(html: str, text: str) -> list[dict[str, str]]:
    """Extract self-declared gambling licenses, 18+ badges, and ToS paths."""
    upper_text = text.upper()
    findings: list[dict[str, str]] = []
    for needle, label in _LEGAL_CLAIMS_RE:
        if needle in upper_text:
            findings.append({"klaim": label, "detail": f"Teks '{needle}' ditemukan pada halaman"})
    low_html = html.lower()
    if "18+" in upper_text or "21+" in upper_text:
        findings.append({"klaim": "Badge Usia (18+/21+)", "detail": "Label batasan usia tercantum di halaman"})
    if any(p in low_html for p in ("/terms", "/tos", "/syarat", "terms-and-conditions")):
        findings.append({"klaim": "Halaman ToS", "detail": "Tautan Syarat & Ketentuan / ToS terdeteksi"})
    return findings


@dataclass(frozen=True, slots=True)
class ScoreBreakdown:
    """Evaluated claim score obeying Hackathon 303 Bagian 6.1 rules."""

    raw_points: int
    capped_points: int
    valid_codes: tuple[str, ...]
    dropped_codes: tuple[str, ...]
    best_milestone: str | None
    notes: tuple[str, ...]


def calculate_cluster_score(claim_codes: list[str]) -> ScoreBreakdown:
    """Compute Hackathon 303 cluster score with cap 20, highest ACT_* milestone, and gate rules."""
    unique_codes = [c for c in dict.fromkeys(code.strip() for code in claim_codes) if c in ITEM_CATALOG]
    unknown_notes = [
        f"Kode tidak dikenal diabaikan: {code}"
        for code in dict.fromkeys(code.strip() for code in claim_codes)
        if code and code not in ITEM_CATALOG
    ]

    non_act: list[str] = [c for c in unique_codes if not c.startswith("ACT_")]
    act_codes: list[str] = [c for c in unique_codes if c.startswith("ACT_")]

    has_auto = any(ITEM_CATALOG[c][1] == "AUTO" for c in unique_codes)
    has_base_1_to_4 = any(1 <= ITEM_CATALOG[c][0] <= 4 for c in unique_codes)

    valid: list[str] = []
    dropped: list[str] = []
    notes: list[str] = list(unknown_notes)

    for code in non_act:
        pts, cls, _ = ITEM_CATALOG[code]
        if cls == "JURI" and not has_auto:
            dropped.append(code)
            notes.append(f"{code} butuh minimal 1 item AUTO valid.")
            continue
        if pts == 5 and not has_base_1_to_4:
            dropped.append(code)
            notes.append(f"{code} (poin 5) butuh minimal 1 item poin 1-4 valid.")
            continue
        valid.append(code)

    best_milestone: str | None = None
    if act_codes:
        # Milestone tindakan (ACT_*) tidak dijumlahkan: ambil tertinggi yang memenuhi syarat.
        eligible_acts: list[str] = []
        for code in act_codes:
            pts, cls, _ = ITEM_CATALOG[code]
            if cls == "JURI" and not has_auto:
                dropped.append(code)
                notes.append(f"{code} butuh minimal 1 item AUTO valid.")
                continue
            if pts == 5 and not has_base_1_to_4:
                dropped.append(code)
                notes.append(f"{code} (poin 5) butuh minimal 1 item poin 1-4 valid.")
                continue
            eligible_acts.append(code)
        if eligible_acts:
            best_milestone = max(eligible_acts, key=lambda c: ITEM_CATALOG[c][0])
            valid.append(best_milestone)
            for other in eligible_acts:
                if other != best_milestone:
                    dropped.append(other)
            if len(eligible_acts) > 1:
                notes.append(f"Milestone ACT_* tidak dijumlahkan; diambil tertinggi ({best_milestone}).")

    raw_points = sum(ITEM_CATALOG[c][0] for c in valid)
    capped_points = min(20, raw_points)
    return ScoreBreakdown(
        raw_points=raw_points,
        capped_points=capped_points,
        valid_codes=tuple(valid),
        dropped_codes=tuple(dropped),
        best_milestone=best_milestone,
        notes=tuple(notes),
    )

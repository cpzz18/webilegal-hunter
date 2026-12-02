"""Unit tests for verifier scoring, anti-news protection, evasion normalization, and redirect unwrapping."""

from __future__ import annotations

from judol_hunter.canonical import normalize_url
from judol_hunter.verifier import (
    extract_client_redirect,
    extract_page_content,
    normalize_obfuscated_text,
    score_page,
)


def test_normalize_obfuscated_text_handles_leetspeak_and_cyrillic() -> None:
    raw = "Situs Sl0t G4c0r M4xw1n — Dаftаr QRIS"
    norm = normalize_obfuscated_text(raw)
    assert "Slot" in norm or "slot" in norm.lower()
    assert "Gacor" in norm or "gacor" in norm.lower()
    assert "Maxwin" in norm or "maxwin" in norm.lower()
    assert "Daftar" in norm or "daftar" in norm.lower()


def test_fast_track_approves_active_indonesian_judol() -> None:
    html = """
    <html>
      <head>
        <title>ZEUS88 - Situs Slot Gacor Maxwin Pragmatic Play</title>
        <link rel="amphtml" href="https://amp-zeus88.pages.dev/" />
      </head>
      <body>
        <h1>Sl0t G4c0r Hari Ini &amp; RTP Live Tertinggi</h1>
        <p>Minimal deposit Rp 10.000 via QRIS, DANA, OVO, GoPay, BCA, BRI.</p>
        <a href="https://zeus88link.xyz/daftar">Link Alternatif</a>
        <a href="https://zeus88.cfd/login">Daftar Sekarang</a>
      </body>
    </html>
    """
    canon = normalize_url("https://zeus88.cfd")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed)
    assert analysis.status == "queued"
    assert analysis.category == "judol"
    assert analysis.heuristic_score >= 85
    assert "https://amp-zeus88.pages.dev/" in analysis.discovered_links
    assert "https://zeus88link.xyz/daftar" in analysis.discovered_links


def test_rejects_news_article_about_judol() -> None:
    html = """
    <html>
      <head><title>Polri dan Satgas Judol Tangkap Bandar Slot Gacor di Jakarta</title></head>
      <body>
        <h1>Wartawan Laporkan Bahaya Judi Online dan Pemberantasan Judi</h1>
        <p>Baca juga: Bareskrim Polri bersama Menteri Komdigi terus menekan penyebaran situs slot gacor.</p>
        <p>Redaksi menuliskan edukasi anti-judi sesuai Pasal 27 UU ITE.</p>
      </body>
    </html>
    """
    canon = normalize_url("https://beritapublik.id/artikel-judol")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed)
    assert analysis.status == "rejected_local"


def test_rejects_parked_and_isp_blockpages() -> None:
    canon = normalize_url("https://slot999.xyz")
    parked = extract_page_content(
        "<html><title>slot999.xyz - This domain is for sale</title><body>Buy this domain on Dan.com</body></html>",
        canon.submit_url,
        canon.root_domain,
    )
    assert score_page(canon, canon.submit_url, 200, parked).status == "rejected_local"

    blocked = extract_page_content(
        "<html><title>Internet Positif</title><body>Situs yang anda kunjungi diblokir TrustPositif Kominfo</body></html>",
        "https://internetpositif.uzone.id/block",
        canon.root_domain,
    )
    assert score_page(canon, "https://internetpositif.uzone.id/block", 200, blocked).status == "dead"


def test_fast_track_detects_indonesian_bank_phishing() -> None:
    html = """
    <html>
      <head><title>BRImo - Perubahan Tarif Transaksi Bank BRI</title></head>
      <body>
        <form>
          <p>Silakan verifikasi akun BRImo Anda. Masukkan PIN transaksi dan kode OTP.</p>
          <input type="password" name="pin_atm" placeholder="Masukkan PIN" />
        </form>
      </body>
    </html>
    """
    canon = normalize_url("https://tarif-brimo-resmi.cfd")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed)
    assert analysis.status == "queued"
    assert analysis.category == "phishing"


def test_biolink_extracts_outlinks_without_self_submitting() -> None:
    html = """
    <html>
      <head><title>Link Resmi Gacor</title></head>
      <body>
        <a href="https://gacor-a.xyz">Link 1</a>
        <a href="https://gacor-b.cfd">Link 2</a>
      </body>
    </html>
    """
    canon = normalize_url("https://heylink.me/gacormax")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed)
    assert analysis.status == "biolink"
    assert set(analysis.discovered_links) == {"https://gacor-a.xyz", "https://gacor-b.cfd"}


def test_fast_track_approves_indonesian_judol_without_explicit_bank_list() -> None:
    html = """
    <html>
      <head><title>DINA189 | Situs Slot Qris Server Thailand Auto Maxwin</title></head>
      <body>
        <h1>Situs Slot Gacor Maxwin Pragmatic Play Hari Ini</h1>
        <p>Deposit QRIS cepat langsung main scatter hitam.</p>
      </body>
    </html>
    """
    canon = normalize_url("https://dina189-login-cgx.pages.dev")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed, has_ai=False)
    assert analysis.status == "queued"
    assert analysis.category == "judol"
    assert analysis.heuristic_score >= 62


def test_rejects_legit_pulsa_vendor_without_judol_core_signals() -> None:
    html = """
    <html>
      <head><title>AGEN5000 - Bandar Agen Jual Pulsa 5000 Semua Provider</title></head>
      <body>
        <p>Daftar dan login agen pulsa murah via BCA, BRI, BNI, Mandiri, DANA, OVO, GoPay, QRIS.</p>
        <input type="password" name="pin" />
      </body>
    </html>
    """
    canon = normalize_url("https://auto301admin.top/AGEN5000")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed, has_ai=False)
    assert analysis.status == "rejected_local"


def test_extract_client_redirect_meta_and_js() -> None:
    meta_html = '<html><head><meta http-equiv="refresh" content="0;url=https://mirror88.cfd/login"></head></html>'
    assert extract_client_redirect(meta_html, "https://lama.xyz") == "https://mirror88.cfd/login"

    js_html = "<script>window.location.href='/masuk';</script>"
    assert extract_client_redirect(js_html, "https://mirror88.cfd") == "https://mirror88.cfd/masuk"


def test_new_slot_game_toto_bet_and_lucky_number_keywords_pass() -> None:
    for url, title, body in (
        (
            "https://gatot88.cfd",
            "GATOT88 - Gates of Gatot Kaca & Sweet Bonanza 1000",
            "Main Starlight Princess, Wild Bandito, dan slot gacor hari ini. Deposit QRIS & DANA.",
        ),
        (
            "https://kenzototo.vip",
            "KENZOTOTO | Situs Toto 4D & Bandar Toto Terpercaya",
            "Daftar dan login akun sekarang. Minimal deposit Rp 10.000 via BCA & QRIS.",
        ),
        (
            "https://raja666.xyz",
            "RAJA666 - BANDARBET303 Slot Terpercaya & Agen Betting Bola",
            "Deposit pulsa tanpa potongan, withdraw cepat, cashback mingguan.",
        ),
    ):
        canon = normalize_url(url)
        html = f"<html><head><title>{title}</title></head><body><p>{body}</p></body></html>"
        parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
        analysis = score_page(canon, canon.submit_url, 200, parsed, has_ai=False)
        assert analysis.status == "queued", f"Expected queued for {url}, got {analysis}"
        assert analysis.heuristic_score >= 62


def test_new_keywords_reject_benign_lookalikes_and_cf_challenge() -> None:
    benign_canon = normalize_url("https://klinik-sehat.id")
    benign_html = """
    <html><head><title>Klinik Jl. Gatot Subroto - Pembayaran Kartu Debet Tanpa Ribet</title></head>
    <body><p>Biaya konsultasi diabetes Rp 55.000 kode antrean #666. Melayani BCA dan BRI.</p></body></html>
    """
    benign_parsed = extract_page_content(benign_html, benign_canon.submit_url, benign_canon.root_domain)
    assert score_page(benign_canon, benign_canon.submit_url, 200, benign_parsed, has_ai=True).status == "rejected_local"

    for safe_url in ("https://bonanza.com/items/search", "https://toto.co.id/products"):
        safe_canon = normalize_url(safe_url)
        assert score_page(safe_canon, safe_canon.submit_url, 200, {"title": "Home", "text": "Store", "has_sensitive_input": False, "outlinks": []}).status == "rejected_local"

    cf_canon = normalize_url("https://pamantoto-9.site")
    cf_parsed = extract_page_content(
        "<html><head><title>Just a moment...</title></head><body>Verifying you are human</body></html>",
        cf_canon.submit_url,
        cf_canon.root_domain,
    )
    assert score_page(cf_canon, cf_canon.submit_url, 403, cf_parsed).status == "dead"

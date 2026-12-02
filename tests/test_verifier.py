"""Unit tests for verifier scoring, anti-news protection, evasion normalization, and redirect unwrapping."""

from __future__ import annotations

from judol_hunter.canonical import normalize_url
from judol_hunter.verifier import (
    detect_non_indonesia_stored_row,
    extract_client_redirect,
    extract_page_content,
    is_misclassified_judol_as_phishing,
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

    bio_canon = normalize_url("https://heylink.id/Sasuke")
    bio_parsed = extract_page_content(
        '<html><head><title>HeyLink</title></head><body><a href="https://target88.cfd">Masuk</a></body></html>',
        bio_canon.submit_url,
        bio_canon.root_domain,
    )
    bio_res = score_page(bio_canon, bio_canon.submit_url, 200, bio_parsed)
    assert bio_res.status == "biolink"
    assert bio_res.discovered_links == ["https://target88.cfd"]


def test_rejects_foreign_casino_sites_and_blocks_english_only_fast_track() -> None:
    foreign_samples = (
        (
            "https://giris-resmi-sweetbonanza.ink",
            '<html lang="tr"><head><title>Sweet Bonanza Slot Rehberi Sweet Bonanza Oyna Türkiye</title></head><body><p>Pragmatic Play Sweet Bonanza deneme bonusu oyna.</p></body></html>',
        ),
        (
            "https://abc789.app",
            '<html lang="vi"><head><title>abc789 đăng ký game slot nhận ưu đãi hội viên tại Việt Nam</title></head><body><p>Nhà cái nổ hũ Sweet Bonanza Pragmatic Play.</p></body></html>',
        ),
        (
            "https://sweetbonanza-hongkong.com",
            '<html lang="zh-HK"><head><title>Sweet Bonanza Slot 評測 2026：玩法、RTP 同香港邊度玩一文睇晒</title></head><body><p>Pragmatic Play 娛樂城 博彩.</p></body></html>',
        ),
        (
            "https://sweetbonanza-argentina.ink",
            '<html lang="es"><head><title>Sweet Bonanza Argentina — Demo, Reglas y Funciones</title></head><body><p>Tragamonedas Pragmatic Play Sweet Bonanza apuestas Argentina.</p></body></html>',
        ),
        (
            "https://88vipabc8.xyz",
            '<html lang="en"><head><title>ABC8: Safest Online Betting Platform in Philippines | Slots</title></head><body><p>Pragmatic Play Sweet Bonanza GCash online casino free spins.</p></body></html>',
        ),
    )
    for url, html in foreign_samples:
        canon = normalize_url(url)
        parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
        analysis = score_page(canon, canon.submit_url, 200, parsed, has_ai=True)
        assert analysis.status == "rejected_local", f"Expected rejected_local for {url}, got {analysis}"
        assert detect_non_indonesia_stored_row(canon.submit_url, canon.root_domain, parsed["title"]) is not None

    # English-only ambiguous global slot page must never fast-track without Indonesian targeting.
    ambig_canon = normalize_url("https://global-slots-demo.com")
    ambig_html = '<html lang="en"><head><title>Pragmatic Play - Sweet Bonanza &amp; Gates of Olympus</title></head><body><p>Play PG Soft and Sweet Bonanza 24/7.</p></body></html>'
    ambig_parsed = extract_page_content(ambig_html, ambig_canon.submit_url, ambig_canon.root_domain)
    ambig_ai = score_page(ambig_canon, ambig_canon.submit_url, 200, ambig_parsed, has_ai=True)
    assert ambig_ai.status == "needs_ai"
    assert score_page(ambig_canon, ambig_canon.submit_url, 200, ambig_parsed, has_ai=False).status == "rejected_local"

    # Stored row helper must preserve Indonesian sites even with decorative CJK or HK/Thailand togel terms.
    assert detect_non_indonesia_stored_row(
        "https://rremaillogin-test.pages.dev",
        "pages.dev",
        "TUKUL77 Situs Resmi Slot | 官方网站 Gacor Online Hari Ini",
    ) is None
    assert detect_non_indonesia_stored_row(
        "https://data.hongkong-0728.com",
        "hongkong-0728.com",
        "Togel Hongkong 2026: Keluaran HK Hari Ini",
    ) is None


def test_judol_site_with_bank_mentions_and_password_form_keeps_judol_category() -> None:
    html = """
    <html lang="id">
      <head><title>BALADEWA69 | merupakan situs judi selot gacor online terbaik &amp; terpercaya</title></head>
      <body>
        <h1>Situs Slot Gacor Pragmatic Play &amp; Togel Online Resmi</h1>
        <p>Daftar sekarang dan klaim dana bonus new member via Bank BRI dan DANA Kaget atau QRIS.</p>
        <form>
          <input type="text" name="username" />
          <input type="password" name="password" placeholder="Masukkan kata sandi" />
        </form>
      </body>
    </html>
    """
    canon = normalize_url("https://bigtoto777.com")
    parsed = extract_page_content(html, canon.submit_url, canon.root_domain)
    analysis = score_page(canon, canon.submit_url, 200, parsed, has_ai=True)
    assert analysis.status == "queued"
    assert analysis.category == "judol"
    assert is_misclassified_judol_as_phishing("https://bigtoto777.com", parsed["title"]) is True
    assert is_misclassified_judol_as_phishing("https://tarif-brimo-resmi.cfd", "BRImo - Perubahan Tarif Transaksi Bank BRI") is False


def test_outlink_extraction_blocks_biolink_loops_utility_paths_and_same_domain() -> None:
    bio_html = """
    <html>
      <head><title>HeyLink</title></head>
      <body>
        <a href="https://heylink.me/other-page">Loop Same Host</a>
        <a href="https://linktr.ee/other-aggregator">Loop Other Bio</a>
        <a href="https://vendor.xyz/privacy-policy">Legal</a>
        <a href="https://gacor1.cfd/terms">Utility Path</a>
        <a href="https://gacor-real.cfd/login">Target Valid 1</a>
        <a href="https://gacor-real.cfd/daftar">Duplicate Root</a>
        <a href="https://komdigi.go.id">Protected Official</a>
      </body>
    </html>
    """
    bio_canon = normalize_url("https://heylink.me/promo88")
    bio_parsed = extract_page_content(bio_html, bio_canon.submit_url, bio_canon.root_domain)
    assert bio_parsed["outlinks"] == [
        "https://vendor.xyz/privacy-policy",
        "https://gacor-real.cfd/login",
    ]

    site_html = """
    <html>
      <head><title>TARUHAN77 - Situs Slot Gacor</title></head>
      <body>
        <a href="https://taruhan77.cfd/desktop/crash-game">Login</a>
        <a href="https://taruhan77.cfd/desktop/sport">Daftar</a>
        <a href="https://mirror-taruhan77.xyz/">Link Alternatif</a>
      </body>
    </html>
    """
    site_canon = normalize_url("https://taruhan77.cfd")
    site_parsed = extract_page_content(site_html, site_canon.submit_url, site_canon.root_domain)
    assert site_parsed["outlinks"] == ["https://mirror-taruhan77.xyz/"]


def test_doh_fallback_google_and_curl_cffi_passes_doh_url_in_direct_mode(monkeypatch) -> None:
    import asyncio
    from types import SimpleNamespace
    from judol_hunter.services import verifier as verifier_mod

    called_doh: list[str] = []

    class FakeDohClient:
        async def get(self, endpoint: str, params=None, headers=None):
            called_doh.append(endpoint)
            if "1.1.1.1" in endpoint:
                return SimpleNamespace(status_code=503, json=lambda: {})
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"Answer": [{"type": 1, "data": "104.21.10.20"}]},
            )

    class FakeResp:
        status_code = 200
        url = "https://slotbaru88.cfd/"

        async def aiter_content(self):
            yield b"<html lang='id'><head><title>SLOTBARU88 - Situs Slot Gacor</title></head><body>Deposit QRIS DANA maxwin</body></html>"

        async def aclose(self):
            return None

    curl_calls: list[dict[str, object]] = []

    class FakeSession:
        async def get(self, url: str, **kwargs):
            curl_calls.append({"url": url, **kwargs})
            return FakeResp()

        async def close(self):
            return None

    async def _run():
        v = verifier_mod.WebVerifier(proxy_url="", has_ai=False)
        monkeypatch.setattr(v, "_get_doh_client", lambda: FakeDohClient())
        monkeypatch.setattr(v, "_get_curl_session", lambda: FakeSession())
        rec, _ = await v.verify_candidate(
            {"id": 1, "canonical_key": "slotbaru88.cfd", "submit_url": "https://slotbaru88.cfd", "source": "urlscan", "priority_score": 10.0}
        )
        assert rec["status"] == "queued"
        assert called_doh == ["https://1.1.1.1/dns-query", "https://dns.google/resolve"]
        assert curl_calls[0]["doh_url"] == "https://dns.google/resolve"

    asyncio.run(_run())

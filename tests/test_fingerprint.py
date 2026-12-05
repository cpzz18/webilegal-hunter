"""Unit tests for pure-Python favicon mmh3, tracker/payment/legal extractors, and Lampiran A scoring."""

from __future__ import annotations

import codecs

from judol_hunter.domain.fingerprint import (
    ITEM_CATALOG,
    calculate_cluster_score,
    extract_legal_claims,
    extract_payment_signals,
    extract_trackers_and_ads,
    favicon_mmh3,
    mmh3_hash32,
    normalize_seed_domain,
)


def test_mmh3_hash32_and_favicon_hash_match_rfc2045_shodan_vector() -> None:
    # Known MurmurHash3 x86_32 standard vector: mmh3.hash(b"hello", 0) == 613153351
    assert mmh3_hash32(b"hello", 0) == 613153351
    raw = b"\x89PNG\r\n\x1a\nfavicon-test-payload" * 4
    expected = mmh3_hash32(codecs.encode(raw, "base64"), 0)
    assert favicon_mmh3(raw) == expected
    assert isinstance(expected, int)


def test_normalize_seed_domain_strips_scheme_www_port_and_path() -> None:
    assert normalize_seed_domain("HTTPS://WWW.Contoh-Slot123.XYZ:8443/deposit?a=1") == "contoh-slot123.xyz"
    assert normalize_seed_domain("sub.slotvip.pages.dev/amp") == "pages.dev"
    assert normalize_seed_domain("not valid domain") == ""


def test_extract_trackers_payment_and_legal_claims() -> None:
    html = """
    <html>
      <head>
        <script async src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>
        <script src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-4192837561029384"></script>
        <script>fbq('init', '112233445566778');</script>
      </head>
      <body>
        <a href="/daftar?clickid=7f31c8&ref=abc" rel="sponsored nofollow">Daftar</a>
        <a href="/terms">Syarat &amp; Ketentuan</a>
        <footer>Berlisensi resmi PAGCOR | 18+</footer>
      </body>
    </html>
    """
    dep_text = """
    Minimal deposit Rp 10.000
    Bank BCA 7390118842 a/n PT Sinar Digital
    E-wallet DANA 0812-8899-1122 SLOT123
    QRIS NMID ID2024339812001
    Prefix VA 3901 081288991122
    """
    trk = extract_trackers_and_ads(html)
    assert trk["ga"] == ["G-7XK9QW2LMP"]
    assert trk["adsense"] == ["ca-pub-4192837561029384"]
    assert trk["meta_pixel"] == ["112233445566778"]
    assert "Google AdSense" in trk["ad_networks"]
    assert "7f31c8" in trk["affiliate_params"]
    assert trk["has_sponsored_links"] is True

    pay = extract_payment_signals(html, dep_text)
    assert pay["has_bank"] is True
    assert pay["has_ewallet"] is True
    assert pay["has_qris"] is True
    assert pay["has_va"] is True

    legal = extract_legal_claims(html, "Berlisensi resmi PAGCOR | 18+")
    assert len(legal) == 3


def test_calculate_cluster_score_enforces_cap_20_highest_milestone_and_gates() -> None:
    assert "EVID_BASIC" in ITEM_CATALOG
    assert "ACT_TICKET" in ITEM_CATALOG
    assert not any(code.startswith("DEEP_") for code in ITEM_CATALOG)

    # Exceeds 20 -> capped to 20; multiple ACT_* -> only highest (ACT_BLOCK=5) counted.
    score = calculate_cluster_score(
        [
            "EVID_BASIC",
            "LINK_ALT",
            "KLASTER_SIG2",
            "KLASTER_3",
            "PAY_BANK",
            "PAY_QRIS",
            "PAY_VA",
            "ADS_NETWORK",
            "ACT_TICKET",
            "ACT_ACK",
            "ACT_BLOCK",
            "UNKNOWN_CODE",
        ]
    )
    assert score.best_milestone == "ACT_BLOCK"
    assert "ACT_TICKET" in score.dropped_codes
    assert score.raw_points == 28
    assert score.capped_points == 20

    # Poin 5 without any 1-4 item must not count; JURI without any AUTO must not count.
    gated = calculate_cluster_score(["ACT_FULL", "PAY_DOSSIER"])
    assert gated.raw_points == 0
    assert gated.capped_points == 0
    assert "ACT_FULL" in gated.dropped_codes
    assert "PAY_DOSSIER" in gated.dropped_codes

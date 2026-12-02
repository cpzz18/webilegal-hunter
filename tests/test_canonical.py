"""Unit tests ensuring 100% parity with IMPHNEN panitia URL canonicalization rules."""

from __future__ import annotations

import pytest

from judol_hunter.canonical import extract_urls_from_text, normalize_url


@pytest.mark.parametrize(
    ("raw", "expected_key"),
    [
        ("https://www.TokoBudi.id/", "tokobudi.id"),
        ("tokobudi.id", "tokobudi.id"),
        ("http://TOKOBUDI.id/?utm=ig#promo", "tokobudi.id"),
        ("tokobudi.id/produk", "tokobudi.id/produk"),
        ("https://www.tokobudi.id/Produk/", "tokobudi.id/Produk"),
        ("blog.tokobudi.id", "blog.tokobudi.id"),
        ("  https://WWW.Slot88.co.id///  ", "slot88.co.id"),
        ("m.slot88.co.id/daftar?ref=123", "m.slot88.co.id/daftar"),
    ],
)
def test_normalize_url_official_examples_and_case_rules(raw: str, expected_key: str) -> None:
    res = normalize_url(raw)
    assert res.ok, f"Expected valid for {raw}, got error={res.error_code}"
    assert res.canonical_key == expected_key
    assert res.submit_url == f"https://{expected_key}"


def test_normalize_url_extracts_indonesian_cctld_root() -> None:
    res = normalize_url("https://sub.kampus.ac.id/jurnal/SlotGacor")
    assert res.ok
    assert res.root_domain == "kampus.ac.id"
    assert res.subdomain == "sub"
    assert res.path == "/jurnal/SlotGacor"


@pytest.mark.parametrize(
    ("raw", "expected_code"),
    [
        ("", "kosong"),
        ("   \t\n ", "kosong"),
        ("not-a-domain", "format"),
        ("javascript:alert(1)", "format"),
        ("ftp://example.com", "format"),
        ("http://127.0.0.1/admin", "terlarang"),
        ("https://192.168.1.10", "terlarang"),
        ("http://[::1]/", "terlarang"),
        ("http://localhost/test", "terlarang"),
        ("https://app.localhost/test", "terlarang"),
        ("https://user:pass@example.com", "terlarang"),
        ("https://example.com:8443/slot", "terlarang"),
        ("https://" + "a" * 295 + ".com", "kepanjangan"),
    ],
)
def test_normalize_url_rejects_invalid_and_forbidden_inputs(raw: str, expected_code: str) -> None:
    res = normalize_url(raw)
    assert not res.ok
    assert res.error_code == expected_code


def test_extract_urls_from_mixed_text() -> None:
    blob = """
    Nih dapet dari komen YT: https://heylink.me/slot88/ dan gacor99.cfd/daftar,
    plus ada phishing brimo-cek.xyz. Jangan klik http://localhost:8080.
    """
    extracted = extract_urls_from_text(blob)
    assert "https://heylink.me/slot88/" in extracted
    assert "gacor99.cfd/daftar" in extracted
    assert "brimo-cek.xyz" in extracted

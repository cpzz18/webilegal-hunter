"""Pure HTML extraction (single-pass), evasion normalization, Indonesia targeting, and deterministic page scoring."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from judol_hunter.domain.canonical import CanonicalResult, normalize_url
from judol_hunter.domain.whitelist import (
    count_news_signals,
    is_biolink_aggregator,
    is_dead_or_cf_blocked,
    is_isp_blockpage,
    is_parked_page,
    is_protected_official,
)

# Homoglyph mapping (Cyrillic / Greek lookalikes commonly used to evade keyword filters).
_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "к": "k",
        "м": "m",
        "т": "t",
        "в": "b",
        "н": "h",
        "Α": "a",
        "Β": "b",
        "Ε": "e",
        "Ζ": "z",
        "Η": "h",
        "Ι": "i",
        "Κ": "k",
        "Μ": "m",
        "Ν": "n",
        "Ο": "o",
        "Ρ": "p",
        "Τ": "t",
        "Χ": "x",
    }
)

_LEET_MAP = str.maketrans(
    {
        "4": "a",
        "@": "a",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "5": "s",
        "$": "s",
        "7": "t",
    }
)

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*["\']?\d+\s*;\s*url=([^"\'>\s]+)',
    re.I,
)
_JS_REDIRECT_RE = re.compile(
    r'(?:window\.)?(?:top\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']'
    r'|(?:window\.)?location\.(?:replace|assign)\(\s*["\']([^"\']+)["\']\s*\)',
    re.I,
)

_JUDOL_CORE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "slot_gacor",
        re.compile(
            r"\b(slot\s*gacor|gacor\s*hari\s*ini|bocoran\s*slot|pola\s*gacor|slot\s*resmi|slot\s*online|slot\s*terpercaya)\b",
            re.I,
        ),
    ),
    ("maxwin", re.compile(r"\b(maxwin|jp\s*maxwin|gampang\s*maxwin|auto\s*maxwin|scatter\s*hitam|scatter\s*wild)\b", re.I)),
    (
        "togel_toto",
        re.compile(
            r"\b(togel|situs\s*toto|bandar\s*toto|agen\s*toto|toto\s*(?:4d|macau|gelap|slot|online|resmi|jitu|sgp|hk)|keluaran\s*(?:hk|sgp|sdy)|prediksi\s*(?:sdy|hk|sgp)|[a-z]{3,}toto\d*)\b",
            re.I,
        ),
    ),
    ("rtp_slot", re.compile(r"\b(rtp\s*live|rtp\s*slot|info\s*rtp|winrate\s*tertinggi)\b", re.I)),
    (
        "provider_slot",
        re.compile(
            r"\b(pragmatic\s*play|pg\s*soft|pgsoft|habanero|joker123|spadegaming|microgaming|nolimit\s*city)\b",
            re.I,
        ),
    ),
    (
        "slot_games",
        re.compile(
            r"\b(gates\s*of\s*olympus|gates\s*of\s*gatot\s*kaca|gatot\s*kaca|gatotkaca|mahjong\s*ways|starlight\s*princess|twilight\s*princess|princess\s*1000|sweet\s*bonanza|bonanza\s*(?:1000|gold)|wild\s*bandito|wild\s*west\s*gold|wild\s*bounty|wild\s*ape|spaceman)\b",
            re.I,
        ),
    ),
    ("white_label", re.compile(r"\b(pay4d|nexusengine|idnplay|infini88|mpo\s*slot|sbobet|cmd368|saba\s*sports|mix\s*parlay)\b", re.I)),
    (
        "judi_action",
        re.compile(
            r"\b(situs\s*(?:slot|judi)|agen\s*(?:slot|judi|bola|betting)|link\s*alternatif|daftar\s*(?:slot|toto)|deposit\s*pulsa|taruhan\s*(?:bola|slot)|bet\s*(?:888|999|777|666|555|88|99|77|66|55|138|168|188|303|365|368|4d)|(?:raja|dewa|sultan|istana|bandar|agen|bola|slot|toto|judol|citi|liga|indo|mpo|hoki|cuan)bet\d*)\b",
            re.I,
        ),
    ),
)

_ID_PAYMENT_RE = re.compile(
    r"\b(qris|dana|ovo|gopay|linkaja|shopeepay|bca|bri|bni|mandiri|bsi|cimb|seabank|pulsa\s*tanpa\s*potongan|idr|rupiah|rp\.?\s*\d{2,})\b",
    re.I,
)
_ID_GAMBLE_ACTION_RE = re.compile(
    r"\b(daftar|masuk|login|deposit|depo|withdraw|wd|bonus\s*new\s*member|cashback|rollingan|livechat|minimal\s*deposit|betting)\b",
    re.I,
)

_PHISHING_BRAND_RE = re.compile(
    r"\b(brimo|bank\s*bri|mybca|bca\s*mobile|livin\s*mandiri|bank\s*mandiri|wondr\s*bni|dana\s*kaget|klaim\s*dana|coretax|djp\s*online|etle|tilang\s*kejaksaan|bansos\s*kemensos|bpjs\s*kesehatan|indodax)\b",
    re.I,
)
_CREDENTIAL_TRAP_RE = re.compile(
    r"\b(pin\s*transaksi|kode\s*otp|masukkan\s*otp|nomor\s*kartu|cvv|masa\s*berlaku|password|kata\s*sandi|verifikasi\s*akun|perubahan\s*tarif|klik\s*lanjutkan|nik\s*ktp|unggah\s*ktp)\b",
    re.I,
)

_PINJOL_BRAND_RE = re.compile(
    r"\b(pinjaman\s*online|pinjol|dana\s*kilat|uang\s*kilat|cair\s*cepat|modal\s*kilat|rupiah\s*cepat|tanpa\s*bi\s*checking|tanpa\s*agunan|limit\s*pinjaman|bunga\s*rendah)\b",
    re.I,
)
_PINJOL_APK_RE = re.compile(
    r"(\.apk\b|download\s*aplikasi|unduh\s*apk|cair\s*dalam\s*\d+\s*menit|ajukan\s*sekarang|izin\s*kontak|verifikasi\s*wajah)",
    re.I,
)

_LUCKY_BRAND_RE = re.compile(
    r"\b[a-z]{3,}(?:888|999|777|666|555|333|88|99|77|66|55|69|138|168|188|303|368|789)\b"
    r"|\b(?:888|999|777|666|555|333|138|168|303)[a-z]{3,}\b",
    re.I,
)

_SUSPICIOUS_URL_TOKEN_RE = re.compile(
    r"(slot|gacor|maxwin|togel|toto|judol|scatter|zeus|mahjong|rtp|mpo|gatot|princess|bonanza|wild\d+|bet(?:888|999|777|666|555|88|99|77|66|55|138|168|188|303|365|368|4d)|(?:raja|dewa|sultan|istana|bandar|agen|bola|slot|toto|judol|citi|liga|indo|mpo|hoki|cuan)bet|win88|depo|wd|brimo|danakaget|coretax|pinjol)",
    re.I,
)

_ALT_LINK_LABEL_RE = re.compile(
    r"\b(link\s*alternatif|daftar|login|rtp|mirror|situs\s*resmi|akses\s*cepat|alternatif)\b",
    re.I,
)

_ID_CORE_JUDOL_SIGNALS = frozenset({"slot_gacor", "maxwin", "togel_toto", "rtp_slot", "judi_action"})

_ID_LANGUAGE_RE = re.compile(
    r"\b("
    r"situs|resmi|terpercaya|terpecaya|hari\s*ini|malam\s*ini|gacor|bocoran|pola|terlengkap|"
    r"terbaik|terbaru|terkini|daftar|masuk|togel|bandar|agen|link\s*alternatif|"
    r"tanpa\s*potongan|gampang\s*menang|anti\s*rungkad|indonesia|rupiah|pinjaman|cair|"
    r"pasaran|keluaran|prediksi|bermain|menang|sekarang|syair|selot|judi|taruhan|"
    r"terdaftar|pelayanan|keamanan|pendaftaran|akun|permainan|kemenangan|hiburan|"
    r"pembayaran|paling|aman|mudah|dengan|untuk|yang|dari|adalah|merupakan|"
    r"sebagai|setiap|hanya|atau|bisa|langsung|cepat|gratis|hadiah|jp\s*maxwin|"
    r"modal|saldo|transaksi|tarif|verifikasi|nasabah|anggota|pengguna|silakan|masukkan|perubahan|"
    r"dan|di|serta|layanan|lengkap|fitur|pilihan|main|besar|menarik|favorit|tercepat|tanpa|akses|viral"
    r")\b",
    re.I,
)

_FOREIGN_GAMBLE_RE = re.compile(
    r"(?:\b("
    r"giri[sş]|bahis|deneme\s*bonusu|canl[iı]|t[uü]rkiye|turkish|oyna|rehberi|incelemesi|"
    r"casinò|cassino|apostas|bônus|giros\s*gr[aá]tis|jogos\s*online|jogue\s*agora|apuestas|juegos\s*de\s*azar|tragamonedas|reglas\s*y\s*funciones|argentina|brasil|brazil|"
    r"nh[aà]\s*c[aá]i|c[aá]\s*c[uư][oơ]c|n[oổ]\s*h[uũ]|b[aắ]n\s*c[aá]|[dđ][aă]ng\s*k[yý]|vi[eệ]t\s*nam|khuy[eế]n\s*m[aã]i|"
    r"mexico|colombia|chile|per[uú]|espa[nñ]a|"
    r"philippines|in\s*philippines|tagalog|gcash|paymaya|"
    r"malaysia|ringgit|kuala\s*lumpur|singapore\s*(?:casino|pools|betting)|918kiss|mega888|pussy888|xe88|"
    r"online\s*betting\s*platform|online\s*casino|free\s*casino\s*game|play\s*free\s*casino|real\s*money|slot\s*review|"
    r"welcome\s*bonus|best\s*online\s*slots?|play\s*for\s*real\s*money|uk\s*casino|usa\s*casino|"
    r"india\s*casino|bangladesh|pakistan|nigeria|ghana|kenya|australia|canada|t[aạ]i\s*x[iỉ]u"
    r")\b|評測|香港|娛樂城|博彩|官方网站|สล็อต|บาคาร่า|คาสิโน|แทงบอล|казино|ставки)",
    re.I,
)

_FOREIGN_CURRENCY_RE = re.compile(
    r"(?:\b(?:myr|thb|vnd|brl|inr|ngn|gbp|eur|ars|clp|cop|pen|bdt|pkr|hkd|twd|php\s*\d+|rm\s*\d{2,}|try\s*\d+)\b|[₹₺₫฿₱€£₽]|r\$\s*\d)",
    re.I,
)

_FOREIGN_SCRIPT_CHAR_RE = re.compile(
    r"[\u0400-\u04FF\u0600-\u06FF\u0900-\u097F\u0E00-\u0E7F\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF"
    r"\u011E\u011F\u0130\u0131\u015E\u015F\u0102\u0103\u0110\u0111\u01A0-\u01B0\u1EA0-\u1EF9]"
)

_ALLOWED_HTML_LANGS = frozenset({"", "id", "in", "en"})
_SHARED_AMP_HOSTS = frozenset({"pages.dev", "workers.dev", "netlify.app", "vercel.app", "blogspot.com", "wordpress.com"})
_BIOLINK_SKIP_PATHS = (
    "/terms",
    "/privacy",
    "/policy",
    "/legal",
    "/cookies",
    "/pricing",
    "/help",
    "/support",
    "/faq",
    "/blog",
    "/about",
    "/contact",
    "/report",
    "/marketplace",
    "/discover",
)
_TOGEL_SAFE_MARKET_RE = re.compile(r"\b(togel|toto|keluaran|pengeluaran|data|live\s*draw|server)\b", re.I)
_JUDOL_BRAND_IN_ROW_RE = re.compile(
    r"(slot|gacor|togel|toto|maxwin|selot|rtp|judol|scatter|mahjong|pragmatic|sbobet|pay4d|\d{2,}toto|toto\d+)",
    re.I,
)


def _foreign_script_ratio(text: str) -> float:
    letters = [ch for ch in text if ch.isalpha()]
    if len(letters) < 12:
        return 0.0
    foreign_count = sum(1 for ch in letters if _FOREIGN_SCRIPT_CHAR_RE.match(ch))
    return foreign_count / len(letters)


def detect_non_indonesia_stored_row(
    submit_url: str,
    root_domain: str,
    page_title: str,
    judge_reason: str = "",
) -> str | None:
    """Return a short reason if an already-stored row clearly targets non-Indonesian users."""
    domain = (root_domain or "").strip().lower()
    if domain.endswith(".id"):
        return None
    title = (page_title or "").strip()
    combo = f"{submit_url} {title}".strip()
    if not combo:
        return None

    norm_combo = normalize_obfuscated_text(combo)
    id_lang_hits = len(set(m.lower() for m in _ID_LANGUAGE_RE.findall(norm_combo)))
    payment_hits = len(set(m.lower() for m in _ID_PAYMENT_RE.findall(norm_combo)))
    if id_lang_hits >= 2 or payment_hits >= 1:
        return None

    if _TOGEL_SAFE_MARKET_RE.search(combo) and id_lang_hits >= 1:
        return None

    if _FOREIGN_GAMBLE_RE.search(combo):
        return "Kata kunci judi/negara asing non-Indonesia"
    if _FOREIGN_CURRENCY_RE.search(title):
        return "Mata uang asing non-Indonesia"
    if _foreign_script_ratio(title) > 0.15 and id_lang_hits < 2:
        return "Aksara bahasa asing dominan non-Indonesia"
    if "Target non-Indonesia" in (judge_reason or ""):
        return "Keputusan AI target non-Indonesia"
    return None


def is_misclassified_judol_as_phishing(submit_url: str, page_title: str) -> bool:
    """Identify historical phishing rows that are genuinely Indonesian slot/togel sites."""
    combo = f"{submit_url} {page_title or ''}"
    norm_combo = normalize_obfuscated_text(combo)
    has_judol_signal = any(pat.search(norm_combo) for _, pat in _JUDOL_CORE_PATTERNS) or bool(
        _JUDOL_BRAND_IN_ROW_RE.search(combo)
    )
    if not has_judol_signal:
        return False
    return not bool(_PHISHING_BRAND_RE.search(norm_combo))


@dataclass(slots=True)
class ScoreAnalysis:
    """Deterministic classification summary before optional LLM confirmation."""

    status: str  # queued | needs_ai | rejected_local | dead | biolink
    category: str  # judol | phishing | pinjol | compromised | biolink | benign
    heuristic_score: int
    priority_score: float
    judge_reason: str
    matched_signals: list[str] = field(default_factory=list)
    discovered_links: list[str] = field(default_factory=list)


def normalize_obfuscated_text(text: str) -> str:
    """Normalize NFKC Unicode, Cyrillic/Greek homoglyphs, and common leetspeak tokens."""
    normalized = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH_MAP)
    tokens: list[str] = []
    for raw_tok in normalized.split():
        if any(ch.isalpha() for ch in raw_tok) and any(ch.isdigit() or ch in "@$!" for ch in raw_tok):
            tokens.append(raw_tok.translate(_LEET_MAP))
        else:
            tokens.append(raw_tok)
    return " ".join(tokens)


def extract_client_redirect(html: str, base_url: str) -> str | None:
    """Extract meta-refresh or simple JavaScript redirect destination if present."""
    meta_match = _META_REFRESH_RE.search(html[:8000])
    if meta_match:
        target = meta_match.group(1).strip().strip("'\"")
        if target:
            return urljoin(base_url, target)

    if len(html) < 25000:
        js_match = _JS_REDIRECT_RE.search(html)
        if js_match:
            target = (js_match.group(1) or js_match.group(2) or "").strip()
            if target and not target.startswith(("#", "javascript:")):
                return urljoin(base_url, target)
    return None


def extract_page_content(html: str, base_url: str, root_domain: str) -> dict[str, Any]:
    """Parse HTML in a single selectolax pass and extract visible text, inputs, language, and outlinks."""
    tree = HTMLParser(html)
    html_node = tree.css_first("html")
    html_lang = (html_node.attributes.get("lang", "") or "").strip().lower() if html_node else ""
    if not html_lang:
        locale_node = tree.css_first('meta[property="og:locale"], meta[name="language"]')
        if locale_node:
            html_lang = (locale_node.attributes.get("content", "") or "").strip().lower()

    title_node = tree.css_first("title")
    title = title_node.text(strip=True) if title_node else ""

    meta_desc = ""
    meta_node = tree.css_first('meta[name="description"]')
    if meta_node:
        meta_desc = meta_node.attributes.get("content", "") or ""

    has_password_or_pin_input = any(
        (inp.attributes.get("type", "").lower() == "password")
        or any(k in (inp.attributes.get("name", "") + inp.attributes.get("placeholder", "")).lower() for k in ("pin", "otp", "password", "sandi", "nik", "kartu"))
        for inp in tree.css("input")[:30]
    )

    outlinks: list[str] = []
    seen_outlink_roots: set[str] = set()
    base_host = (urlsplit(base_url).hostname or "").lower()
    is_bio = is_biolink_aggregator(root_domain)
    max_outlinks = 12 if is_bio else 15

    def _maybe_add_outlink(resolved_url: str, is_amp: bool = False) -> None:
        if len(outlinks) >= max_outlinks:
            return
        canon_out = normalize_url(resolved_url)
        if not canon_out.ok:
            return
        if is_protected_official(canon_out.root_domain, canon_out.path):
            return
        # Never loop bio-link aggregators into other bio-links or platform utility pages.
        if is_bio:
            if canon_out.root_domain == root_domain or is_biolink_aggregator(canon_out.root_domain):
                return
            lower_path = canon_out.path.lower()
            if any(lower_path == p or lower_path.startswith(f"{p}/") for p in _BIOLINK_SKIP_PATHS):
                return
        else:
            out_host = (urlsplit(canon_out.submit_url).hostname or "").lower()
            same_root = canon_out.root_domain == root_domain
            same_host = out_host == base_host
            # Drop self-links / internal subpages like /desktop/crash-game unless distinct AMP subdomain.
            if same_host or (same_root and not (is_amp and root_domain in _SHARED_AMP_HOSTS)):
                return
            if is_biolink_aggregator(canon_out.root_domain):
                return

        dedup_key = f"{canon_out.root_domain}:{canon_out.subdomain}" if canon_out.root_domain in _SHARED_AMP_HOSTS else canon_out.root_domain
        if dedup_key in seen_outlink_roots:
            return
        seen_outlink_roots.add(dedup_key)
        outlinks.append(resolved_url)

    for link_tag in tree.css('link[rel="amphtml"]'):
        href = (link_tag.attributes.get("href") or "").strip()
        if href:
            _maybe_add_outlink(urljoin(base_url, href), is_amp=True)

    for a_tag in tree.css("a[href]")[:200]:
        if len(outlinks) >= max_outlinks:
            break
        href = (a_tag.attributes.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        resolved = urljoin(base_url, href)
        label = a_tag.text(strip=True)
        if is_bio or _ALT_LINK_LABEL_RE.search(label):
            _maybe_add_outlink(resolved)

    # Remove script/style noise only after collecting link tags on the same parsed DOM tree.
    for tag in tree.css("script, style, noscript, svg"):
        tag.decompose()

    headings = " ".join(h.text(strip=True) for h in tree.css("h1, h2, h3")[:12])
    body_text = tree.body.text(separator=" ", strip=True) if tree.body else tree.text(separator=" ", strip=True)
    combined_text = f"{title} {meta_desc} {headings} {body_text}"
    clean_text = re.sub(r"\s+", " ", combined_text).strip()

    return {
        "title": title[:300],
        "meta_desc": meta_desc[:300],
        "html_lang": html_lang[:24],
        "text": clean_text[:6000],
        "has_sensitive_input": has_password_or_pin_input,
        "outlinks": list(dict.fromkeys(outlinks))[:60],
    }


def score_page(
    canonical: CanonicalResult,
    final_url: str,
    http_status: int,
    parsed: dict[str, Any],
    has_ai: bool = True,
) -> ScoreAnalysis:
    """Evaluate a fetched page deterministically to route Fast-Track vs AI vs Reject."""
    title = parsed["title"]
    raw_text = parsed["text"]
    outlinks: list[str] = parsed["outlinks"]

    if is_biolink_aggregator(canonical.root_domain):
        return ScoreAnalysis(
            status="biolink",
            category="biolink",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Bio-link aggregator; outlinks extracted as seeds",
            discovered_links=outlinks,
        )

    if is_protected_official(canonical.root_domain, canonical.path):
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Protected official/news domain",
        )

    if is_isp_blockpage(final_url, title, raw_text):
        return ScoreAnalysis(
            status="dead",
            category="unknown",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="ISP TrustPositif blockpage intercepted (configure WARP/proxy)",
        )

    if is_dead_or_cf_blocked(http_status, title, raw_text):
        return ScoreAnalysis(
            status="dead",
            category="unknown",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason=f"Dead or origin blocked (HTTP {http_status})",
        )

    if is_parked_page(title, raw_text):
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=0,
            priority_score=0.0,
            judge_reason="Parked or for-sale domain",
        )

    norm_text = normalize_obfuscated_text(f"{canonical.canonical_key} {raw_text}")
    news_hits = count_news_signals(title, raw_text)
    html_lang = str(parsed.get("html_lang") or "").strip().lower()
    lang_base = re.split(r"[-_]", html_lang)[0] if html_lang else ""

    signals: list[str] = []
    judol_core_hits = 0
    for sig_name, pat in _JUDOL_CORE_PATTERNS:
        if pat.search(norm_text):
            judol_core_hits += 1
            signals.append(f"judol:{sig_name}")

    payment_hits = len(set(m.lower() for m in _ID_PAYMENT_RE.findall(norm_text)))
    action_hits = len(set(m.lower() for m in _ID_GAMBLE_ACTION_RE.findall(norm_text)))
    phish_brand_hits = len(set(m.lower() for m in _PHISHING_BRAND_RE.findall(norm_text)))
    cred_trap_hits = len(set(m.lower() for m in _CREDENTIAL_TRAP_RE.findall(norm_text)))
    pinjol_hits = len(set(m.lower() for m in _PINJOL_BRAND_RE.findall(norm_text)))
    pinjol_apk_hits = len(set(m.lower() for m in _PINJOL_APK_RE.findall(norm_text)))
    id_lang_hits = len(set(m.lower() for m in _ID_LANGUAGE_RE.findall(norm_text)))
    foreign_kw_hits = len(set(m.lower() for m in _FOREIGN_GAMBLE_RE.findall(norm_text)))
    foreign_curr_hits = len(set(m.lower() for m in _FOREIGN_CURRENCY_RE.findall(raw_text)))
    foreign_script_ratio = _foreign_script_ratio(f"{title} {raw_text[:1200]}")
    foreign_html_lang = bool(lang_base and lang_base not in _ALLOWED_HTML_LANGS)
    is_id_domain = canonical.root_domain.endswith(".id")
    id_core_hits = sum(
        1 for sig in signals if sig.startswith("judol:") and sig.split(":", 1)[1] in _ID_CORE_JUDOL_SIGNALS
    )
    url_hint = bool(_SUSPICIOUS_URL_TOKEN_RE.search(canonical.canonical_key))
    lucky_brand_hit = bool(_LUCKY_BRAND_RE.search(f"{canonical.canonical_key} {title}")) and judol_core_hits >= 1

    if lang_base:
        signals.append(f"lang:{html_lang}")
    if id_lang_hits:
        signals.append(f"id_lang:{id_lang_hits}")
    if payment_hits:
        signals.append(f"id_payment:{payment_hits}")
    if action_hits:
        signals.append(f"id_action:{action_hits}")
    if lucky_brand_hit:
        signals.append("lucky_brand")
    if phish_brand_hits:
        signals.append(f"phish_brand:{phish_brand_hits}")
    if cred_trap_hits or parsed["has_sensitive_input"]:
        signals.append("cred_form")
    if pinjol_hits:
        signals.append(f"pinjol:{pinjol_hits}")
    if pinjol_apk_hits:
        signals.append("pinjol_apk")
    if news_hits:
        signals.append(f"news_penalty:{news_hits}")
    has_foreign_target = (
        foreign_kw_hits > 0
        or foreign_curr_hits > 0
        or foreign_html_lang
        or foreign_script_ratio > 0.15
    )
    if has_foreign_target:
        signals.append("foreign_signal")

    judol_score = min(
        100,
        judol_core_hits * 28
        + min(payment_hits, 3) * 12
        + min(action_hits, 3) * 8
        + (10 if url_hint else 0)
        + (8 if lucky_brand_hit else 0)
        - news_hits * 30,
    )
    phish_score = min(
        100,
        phish_brand_hits * 35
        + min(cred_trap_hits, 3) * 18
        + (20 if parsed["has_sensitive_input"] else 0)
        - news_hits * 35,
    )
    pinjol_score = min(
        100,
        pinjol_hits * 30 + min(pinjol_apk_hits, 2) * 20 - news_hits * 30,
    )

    category = "benign"
    best_score = max(0, judol_score, phish_score, pinjol_score)
    if best_score == 0:
        category = "benign"
    elif (
        phish_brand_hits > 0
        and phish_score >= pinjol_score
        and (judol_core_hits == 0 or phish_score > judol_score)
    ):
        category = "phishing"
    elif pinjol_score > judol_score and pinjol_hits > 0:
        category = "pinjol"
    elif canonical.path.strip("/") and news_hits == 0 and judol_core_hits >= 1 and canonical.root_domain.endswith((".ac.id", ".go.id", ".sch.id", ".or.id", ".id")):
        category = "compromised"
    elif judol_core_hits > 0:
        category = "judol"

    id_dominant = is_id_domain or id_lang_hits >= 2 or (payment_hits >= 1 and id_lang_hits >= 1)
    if has_foreign_target and not id_dominant:
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=max(0, best_score),
            priority_score=0.0,
            judge_reason="Target non-Indonesia: bahasa, mata uang, atau negara asing",
            matched_signals=signals,
        )

    if news_hits >= 2 and payment_hits == 0 and not parsed["has_sensitive_input"]:
        return ScoreAnalysis(
            status="rejected_local",
            category="benign",
            heuristic_score=max(0, best_score),
            priority_score=0.0,
            judge_reason=f"Rejected as news/educational content ({news_hits} news signals)",
            matched_signals=signals,
        )

    prio = float(best_score)
    if category in ("phishing", "pinjol", "compromised"):
        prio += 12.0
    if not canonical.subdomain and not canonical.path:
        prio += 8.0

    has_strong_id_signal = (
        is_id_domain
        or (lang_base in ("id", "in") and (id_lang_hits >= 1 or payment_hits >= 1 or id_core_hits >= 1))
        or (payment_hits >= 1 and (id_lang_hits >= 1 or id_core_hits >= 1))
        or (id_lang_hits >= 2 and not has_foreign_target)
    )

    is_fast_track_judol = (
        has_strong_id_signal
        and category in ("judol", "compromised")
        and news_hits == 0
        and best_score >= 62
        and (
            judol_core_hits >= 2
            or (judol_core_hits >= 1 and (payment_hits >= 1 or action_hits >= 2))
        )
    )
    is_fast_track_phish = (
        has_strong_id_signal
        and category == "phishing"
        and phish_brand_hits >= 1
        and (cred_trap_hits >= 1 or parsed["has_sensitive_input"])
        and news_hits == 0
        and best_score >= 72
    )

    if is_fast_track_judol or is_fast_track_phish:
        return ScoreAnalysis(
            status="queued",
            category=category,
            heuristic_score=best_score,
            priority_score=prio + 10.0,
            judge_reason=f"Fast-track deterministic pass (score={best_score})",
            matched_signals=signals,
            discovered_links=outlinks,
        )

    if has_ai and (best_score >= 40 or (len(raw_text) < 120 and url_hint)):
        reason = (
            f"Perlu cek AI untuk memastikan target Indonesia (score={best_score})"
            if best_score >= 62 and not has_strong_id_signal
            else f"Borderline/SPA routed to AI (score={best_score})"
        )
        return ScoreAnalysis(
            status="needs_ai",
            category=category if category != "benign" else "unknown",
            heuristic_score=best_score,
            priority_score=prio,
            judge_reason=reason,
            matched_signals=signals,
            discovered_links=outlinks,
        )

    return ScoreAnalysis(
        status="rejected_local",
        category="benign",
        heuristic_score=best_score,
        priority_score=0.0,
        judge_reason=(
            f"Ditolak lokal: tidak ada sinyal target Indonesia ({best_score})"
            if best_score >= 62 and not has_strong_id_signal
            else f"Below deterministic threshold ({best_score})"
        ),
        matched_signals=signals,
    )

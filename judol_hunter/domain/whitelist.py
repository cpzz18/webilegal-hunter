"""Hard negative filters: official Indonesian domains, news portals, parked pages, and ISP blockpages."""

from __future__ import annotations

import ipaddress
import re

_SHARED_CDN_NETWORKS = (
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("2400:cb00::/32"),
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("2803:f800::/32"),
    ipaddress.ip_network("2405:b500::/32"),
    ipaddress.ip_network("2405:8100::/32"),
    ipaddress.ip_network("2a06:98c0::/29"),
    ipaddress.ip_network("2c0f:f248::/32"),
)

# Official domains and major platforms that must NEVER be submitted at root level.
SAFE_OFFICIAL_ROOTS: frozenset[str] = frozenset(
    {
        # Search, social, tech platforms
        "google.com",
        "google.co.id",
        "youtube.com",
        "youtu.be",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "github.com",
        "gitlab.com",
        "wikipedia.org",
        "reddit.com",
        "whatsapp.com",
        "telegram.org",
        "t.me",
        "cloudflare.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "bonanza.com",
        "toto.com",
        "toto.co.id",
        # Indonesian major news & media (avoid false positives on articles ABOUT judol)
        "kompas.com",
        "kompas.id",
        "kompas.tv",
        "detik.com",
        "cnnindonesia.com",
        "cnbcindonesia.com",
        "tempo.co",
        "tribunnews.com",
        "liputan6.com",
        "kumparan.com",
        "okezone.com",
        "sindonews.com",
        "republika.co.id",
        "suara.com",
        "idntimes.com",
        "antaranews.com",
        "merdeka.com",
        "viva.co.id",
        "bisnis.com",
        "kontan.co.id",
        "katadata.co.id",
        "tirto.id",
        "narasi.tv",
        "inews.id",
        "jpnn.com",
        "pikiran-rakyat.com",
        "jawapos.com",
        "metrotvnews.com",
        "tvonenews.com",
        # Official Indonesian banks, e-wallets, telco, marketplaces
        "bri.co.id",
        "bca.co.id",
        "bankmandiri.co.id",
        "bni.co.id",
        "bankbsi.co.id",
        "btn.co.id",
        "cimbniaga.co.id",
        "danamon.co.id",
        "permata.co.id",
        "dana.id",
        "ovo.id",
        "gopay.co.id",
        "gojek.com",
        "grab.com",
        "linkaja.id",
        "shopeepay.co.id",
        "shopee.co.id",
        "tokopedia.com",
        "bukalapak.com",
        "blibli.com",
        "lazada.co.id",
        "traveloka.com",
        "tiket.com",
        "telkomsel.com",
        "telkom.co.id",
        "indihome.co.id",
        "xl.co.id",
        "ioh.co.id",
        "indodax.com",
        "tokocrypto.com",
        "pintu.co.id",
        "pluang.com",
        "pegadaian.co.id",
        "pln.co.id",
        "pertamina.com",
        "posindonesia.co.id",
        "jne.co.id",
        "jet.co.id",
        # Official Indonesian gov & regulator portals
        "komdigi.go.id",
        "kominfo.go.id",
        "ojk.go.id",
        "bi.go.id",
        "pajak.go.id",
        "kemenkeu.go.id",
        "kemensos.go.id",
        "kemnaker.go.id",
        "polri.go.id",
        "kejaksaan.go.id",
        "bpjs-kesehatan.go.id",
        "bpjsketenagakerjaan.go.id",
        "bssn.go.id",
        "imphnen.dev",
    }
)

# Public institutional TLDs: root homepage is safe, but deep paths may host SEO poisoning injections.
INSTITUTIONAL_SUFFIXES: tuple[str, ...] = (".go.id", ".ac.id", ".sch.id", ".mil.id", ".desa.id")

# Bio-link / shortener platforms: extract outlinks, do NOT submit the platform itself.
BIOLINK_AGGREGATOR_ROOTS: frozenset[str] = frozenset(
    {
        "heylink.me",
        "heylink.id",
        "linktr.ee",
        "lynk.id",
        "s.id",
        "bio.link",
        "taplink.cc",
        "beacons.ai",
        "carrd.co",
        "bit.ly",
        "tinyurl.com",
        "cutt.ly",
        "shorturl.at",
        "rebrand.ly",
        "t.co",
        "msha.ke",
        "solo.to",
        "znap.link",
        "t2m.io",
        "rb.gy",
        "is.gd",
        "tiny.cc",
        "bitly.ws",
        "desty.page",
        "sflink.ink",
        "sflink.id",
        "cli.re",
    }
)

_PARKED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(this domain (is )?(for sale|has expired)|buy this domain|domain parking)\b", re.I),
    re.compile(r"\b(godaddy|sedoparking|parkingcrew|bodis|hugedomains|dan\.com|afternic)\b", re.I),
    re.compile(r"\b(inquire about this domain|domain may be for sale|coming soon)\b", re.I),
)

_ISP_BLOCKPAGE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(internet\s*positif|trust\s*positif|aduan\s*konten|internet\s*baik)\b", re.I),
    re.compile(r"\b(situs (yang anda kunjungi )?diblokir|blocked by komdigi|blocked by kominfo|nawala)\b", re.I),
    re.compile(r"\b(uzone\.id/block|mercer\.telkom|trustpositif\.komdigi\.go\.id)\b", re.I),
)

_CLOUDFLARE_DEAD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(error 1001|error 1016|error 522|error 523|error 521|dns resolution error)\b", re.I),
    re.compile(r"\b(sorry, you have been blocked|attention required! \| cloudflare|verifying you are human|enable javascript and cookies to continue)\b", re.I),
    re.compile(r"just a moment\.\.\.", re.I),
)

_NEWS_ARTICLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(wartawan|jurnalis|redaksi|pewarta|baca juga|artikel terkait|lihat juga)\b", re.I),
    re.compile(r"\b(bareskrim|polda|polres|kapolri|satgas judol|menteri komdigi|menkomdigi|ppatk)\b", re.I),
    re.compile(r"\b(dampak buruk|bahaya judi online|edukasi anti[- ]?judi|pemberantasan judi)\b", re.I),
    re.compile(r"\b(uu ite|pasal \d+ ayat|tersangka kasus|ditangkap polisi)\b", re.I),
)


def is_biolink_aggregator(root_domain: str) -> bool:
    """Return True if the host is a legitimate bio-link/shortener aggregator."""
    return root_domain.lower() in BIOLINK_AGGREGATOR_ROOTS


def is_protected_official(root_domain: str, path: str) -> bool:
    """Return True if the URL targets an official/news site and has no suspicious deep path."""
    lower_root = root_domain.lower()
    if lower_root in SAFE_OFFICIAL_ROOTS:
        # Even deep paths on major news/social/banks should be protected from accidental submission.
        return True
    if lower_root.endswith(INSTITUTIONAL_SUFFIXES) and not path.strip("/"):
        return True
    return False


def is_parked_page(title: str, text: str) -> bool:
    """Detect domain-for-sale / parking landing pages."""
    combined = f"{title}\n{text[:3000]}"
    return any(p.search(combined) for p in _PARKED_PATTERNS)


def is_isp_blockpage(final_url: str, title: str, text: str) -> bool:
    """Detect Indonesian ISP / TrustPositif blockpages masking the target server."""
    combined = f"{final_url}\n{title}\n{text[:3000]}"
    return any(p.search(combined) for p in _ISP_BLOCKPAGE_PATTERNS)


def is_dead_or_cf_blocked(http_status: int, title: str, text: str) -> bool:
    """Detect dead origins or Cloudflare origin-unreachable / hard-block screens."""
    if http_status in (404, 410, 451, 500, 502, 503, 504, 520, 521, 522, 523, 524, 530):
        return True
    combined = f"{title}\n{text[:2500]}"
    return any(p.search(combined) for p in _CLOUDFLARE_DEAD_PATTERNS)


def count_news_signals(title: str, text: str) -> int:
    """Count journalistic / anti-gambling education signals to reject news articles."""
    combined = f"{title}\n{text[:4000]}"
    return sum(1 for p in _NEWS_ARTICLE_PATTERNS if p.search(combined))


def is_non_cdn_ip(ip_str: str) -> bool:
    """Return True if IP is a public non-CDN origin suitable for reverse-IP pivoting."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return not any(ip_obj in net for net in _SHARED_CDN_NETWORKS)


def first_non_cdn_ip(ips: list[str]) -> str:
    """Return the first non-CDN public IP from a list, or empty string if none."""
    for ip in ips:
        if is_non_cdn_ip(ip):
            return ip.strip()
    return ""

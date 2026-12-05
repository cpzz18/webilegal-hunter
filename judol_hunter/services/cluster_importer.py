"""In-memory multi-format cluster file parser (.xlsx, .csv, .tsv, .txt, .json)."""

from __future__ import annotations

import csv
import io
import json
import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from judol_hunter.domain.canonical import extract_urls_from_text
from judol_hunter.domain.fingerprint import normalize_seed_domain
from judol_hunter.domain.whitelist import is_protected_official

_MAX_XML_BYTES = 32 * 1024 * 1024
_MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
_DOMAIN_COL_NAMES = (
    "main_domain",
    "domain",
    "seed_domain",
    "root_domain",
    "url",
    "submit_url",
    "link",
)
_CLUSTER_COL_NAMES = ("brand_klaster", "klaster", "cluster", "cluster_name", "brand")
_SCORE_COL_NAMES = ("skor_ilegal", "score", "heuristic_score", "priority_score")
_STATUS_COL_NAMES = ("status_http", "http_status", "status")
_TITLE_COL_NAMES = ("title", "page_title")
_FAV_COL_NAMES = ("favicon_mmh3", "mmh3", "favicon")
_TRACKER_COL_NAMES = ("tracker_id", "trackers", "tracker")
_COL_LETTERS_RE = re.compile(r"^[A-Z]+")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _slug(text: str) -> str:
    clean = re.sub(r"[^a-z0-9_-]+", "_", (text or "").strip().lower()).strip("_")
    return clean[:48] or "cluster"


def _iterparse_shared_strings(zf: zipfile.ZipFile, member_name: str) -> list[str]:
    info = zf.getinfo(member_name)
    if info.file_size > _MAX_XML_BYTES:
        raise ValueError(f"Entry XML '{member_name}' terlalu besar ({info.file_size} bytes)")
    shared: list[str] = []
    with zf.open(info, "r") as stream:
        for _, elem in ET.iterparse(stream, events=("end",)):
            if _local_name(elem.tag) == "si":
                parts = [c.text or "" for c in elem.iter() if _local_name(c.tag) == "t" and c.text]
                shared.append("".join(parts))
                elem.clear()
    return shared


def _resolve_xlsx_sheets(zf: zipfile.ZipFile, names: set[str]) -> list[tuple[str, str]]:
    """Return ordered list of (sheet_name, archive_member_path) from OOXML workbook metadata."""
    wb_path = "xl/workbook.xml"
    rels_path = "xl/_rels/workbook.xml.rels"
    if wb_path in names and rels_path in names:
        rels: dict[str, str] = {}
        rel_root = ET.fromstring(zf.read(rels_path))
        for rel in rel_root:
            if _local_name(rel.tag) != "Relationship":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "").lstrip("/")
            if rid and target:
                norm_target = target if target.startswith("xl/") else posixpath.normpath(posixpath.join("xl", target))
                rels[rid] = norm_target

        wb_root = ET.fromstring(zf.read(wb_path))
        sheets: list[tuple[str, str]] = []
        for elem in wb_root.iter():
            if _local_name(elem.tag) != "sheet":
                continue
            sh_name = elem.attrib.get("name", "") or "Sheet"
            rid = next((v for k, v in elem.attrib.items() if k == "id" or k.endswith("}id")), "")
            member = rels.get(rid, "")
            if member and member in names:
                sheets.append((sh_name, member))
        if sheets:
            return sheets

    return [
        (posixpath.basename(n).rsplit(".", 1)[0], n)
        for n in sorted(names)
        if n.startswith("xl/worksheets/") and n.endswith(".xml")
    ]


def _iter_xlsx_sheet_rows(
    zf: zipfile.ZipFile,
    sheet_path: str,
    shared_strings: list[str],
) -> list[dict[str, str]]:
    """Stream rows from a single OOXML worksheet into column-letter -> string dicts."""
    info = zf.getinfo(sheet_path)
    if info.file_size > _MAX_XML_BYTES:
        raise ValueError(f"Entry XML '{sheet_path}' terlalu besar ({info.file_size} bytes)")
    rows: list[dict[str, str]] = []
    with zf.open(info, "r") as stream:
        for _, elem in ET.iterparse(stream, events=("end",)):
            if _local_name(elem.tag) != "row":
                continue
            row_map: dict[str, str] = {}
            for cell in elem:
                if _local_name(cell.tag) != "c":
                    continue
                ref = cell.attrib.get("r", "")
                col_m = _COL_LETTERS_RE.match(ref)
                col_key = col_m.group(0) if col_m else str(len(row_map))
                cell_type = cell.attrib.get("t", "")
                if cell_type == "inlineStr":
                    val = "".join(t.text or "" for t in cell.iter() if _local_name(t.tag) == "t" and t.text)
                else:
                    v_text = next((ch.text for ch in cell if _local_name(ch.tag) == "v" and ch.text is not None), "")
                    if cell_type == "s" and v_text.isdigit():
                        idx = int(v_text)
                        val = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                    else:
                        val = v_text
                if val:
                    row_map[col_key] = val.strip()
            if row_map:
                rows.append(row_map)
            elem.clear()
    return rows


def _find_col(header: dict[Any, str], candidates: tuple[str, ...]) -> Any | None:
    for want in candidates:
        for col_key, col_name in header.items():
            if col_name == want:
                return col_key
    return None


def _parse_int(raw: str, default: int = 0) -> int:
    try:
        return int(float((raw or "").strip()))
    except ValueError:
        return default


def _rows_to_clusters(
    rows: list[dict[Any, str]],
    *,
    sheet_name: str,
    curated_sheet: bool,
    filter_singletons_on_bulk: bool = False,
) -> list[dict[str, Any]]:
    """Group structured tabular rows into normalized cluster dicts."""
    if not rows:
        return []

    first = rows[0]
    header = {k: str(v).strip().lower() for k, v in first.items()}
    domain_col = _find_col(header, _DOMAIN_COL_NAMES)
    if domain_col is None:
        # Summary/overview tabs (e.g. Top_114_Klaster_Tim with contoh_seed_domain) are skipped cleanly.
        return []

    cluster_col = _find_col(header, _CLUSTER_COL_NAMES)
    score_col = _find_col(header, _SCORE_COL_NAMES)
    status_col = _find_col(header, _STATUS_COL_NAMES)
    title_col = _find_col(header, _TITLE_COL_NAMES)
    fav_col = _find_col(header, _FAV_COL_NAMES)
    trk_col = _find_col(header, _TRACKER_COL_NAMES)

    grouped: dict[str, dict[str, Any]] = {}
    for row in rows[1:]:
        raw_dom = str(row.get(domain_col) or "").strip()
        if not raw_dom:
            continue
        dom = normalize_seed_domain(raw_dom)
        if not dom or is_protected_official(dom, ""):
            continue

        brand = (str(row.get(cluster_col) or "").strip() if cluster_col is not None else "") or sheet_name
        group = grouped.setdefault(
            brand,
            {
                "brand": brand,
                "sheet_name": sheet_name,
                "curated": curated_sheet,
                "domains_map": {},
                "fav_hashes": set(),
                "trackers": set(),
            },
        )
        score_val = _parse_int(str(row.get(score_col) or "")) if score_col is not None else 0
        http_val = _parse_int(str(row.get(status_col) or "")) if status_col is not None else 0
        title_val = (str(row.get(title_col) or "").strip()[:200] if title_col is not None else "")
        fav_val = _parse_int(str(row.get(fav_col) or "")) if fav_col is not None else 0
        trk_val = (str(row.get(trk_col) or "").strip() if trk_col is not None else "")

        if fav_val:
            group["fav_hashes"].add(fav_val)
        if trk_val:
            for tok in re.split(r"[\s,;]+", trk_val):
                if tok.strip():
                    group["trackers"].add(tok.strip())

        existing = group["domains_map"].get(dom)
        cand_info = {
            "domain": dom,
            "score": score_val,
            "http_status": http_val,
            "title": title_val,
            "favicon_mmh3": fav_val,
            "trackers": [tok.strip() for tok in re.split(r"[\s,;]+", trk_val) if tok.strip()] if trk_val else [],
        }
        if existing is None or (cand_info["http_status"] == 200, cand_info["score"]) > (
            existing["http_status"] == 200,
            existing["score"],
        ):
            group["domains_map"][dom] = cand_info

    out: list[dict[str, Any]] = []
    is_bulk_raw = filter_singletons_on_bulk and len(rows) > 500
    for brand, g in grouped.items():
        members = sorted(
            g["domains_map"].values(),
            key=lambda m: (m["http_status"] == 200, m["score"], m["domain"]),
            reverse=True,
        )
        if is_bulk_raw and len(members) < 2:
            continue
        if not members:
            continue

        fav_list = sorted(g["fav_hashes"])
        trk_list = sorted(g["trackers"])
        sig_classes: list[str] = ["konten"]
        if fav_list or trk_list:
            sig_classes.append("teknis")

        ckey = f"import:{_slug(sheet_name)}:{_slug(brand)}"
        out.append(
            {
                "cluster_key": ckey,
                "brand": brand,
                "sheet_name": sheet_name,
                "curated": curated_sheet,
                "label": f"{brand} ({sheet_name})",
                "seed_domain": members[0]["domain"],
                "domain_count": len(members),
                "domains": [m["domain"] for m in members],
                "member_records": members,
                "sample_domains": [m["domain"] for m in members[:8]],
                "signal_classes": sig_classes,
                "favicon_mmh3": fav_list[0] if fav_list else 0,
                "trackers": trk_list,
                "source": "imported",
                "persist_db": False,
            }
        )
    return out


def parse_clusters_from_bytes(filename: str, raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse pre-grouped cluster files (.xlsx, .csv, .tsv, .txt, .json) strictly in memory (zero DB writes)."""
    clean_name = Path(filename or "clusters.txt").name
    ext = Path(clean_name).suffix.lower()
    clusters: list[dict[str, Any]] = []

    if ext == ".xlsx":
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            total_uncompressed = sum(info.file_size for info in zf.infolist())
            if total_uncompressed > _MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError("Workbook terlalu besar setelah diekstrak")
            names = set(zf.namelist())
            shared_strings = _iterparse_shared_strings(zf, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else []
            for sh_name, member_path in _resolve_xlsx_sheets(zf, names):
                rows = _iter_xlsx_sheet_rows(zf, member_path, shared_strings)
                low_sh = sh_name.lower()
                curated = low_sh.startswith("klaster") or low_sh.startswith("cadangan") or len(rows) <= 500
                clusters.extend(
                    _rows_to_clusters(
                        rows,
                        sheet_name=sh_name,
                        curated_sheet=curated,
                        filter_singletons_on_bulk=not curated,
                    )
                )
    elif ext in (".csv", ".tsv"):
        text = raw_bytes.decode("utf-8-sig", errors="ignore")
        delim = "\t" if ext == ".tsv" else ","
        parsed_rows = list(csv.reader(io.StringIO(text), delimiter=delim))
        dict_rows = [{idx: val.strip() for idx, val in enumerate(r)} for r in parsed_rows if any(c.strip() for c in r)]
        clusters.extend(_rows_to_clusters(dict_rows, sheet_name=clean_name, curated_sheet=True))
    elif ext == ".json":
        obj = json.loads(raw_bytes.decode("utf-8-sig", errors="ignore"))
        if isinstance(obj, list) and obj and isinstance(obj[0], dict):
            all_keys = list(dict.fromkeys(k for row in obj for k in row.keys()))
            dict_rows = [{k: str(k) for k in all_keys}]
            dict_rows.extend({k: str(row.get(k, "")).strip() for k in all_keys} for row in obj)
            clusters.extend(_rows_to_clusters(dict_rows, sheet_name=clean_name, curated_sheet=True))
        else:
            urls = extract_urls_from_text(json.dumps(obj))
            doms = list(dict.fromkeys(d for d in (normalize_seed_domain(u) for u in urls) if d and not is_protected_official(d, "")))
            if doms:
                clusters.append(
                    {
                        "cluster_key": f"import:{_slug(clean_name)}",
                        "brand": clean_name,
                        "sheet_name": clean_name,
                        "curated": True,
                        "label": clean_name,
                        "seed_domain": doms[0],
                        "domain_count": len(doms),
                        "domains": doms,
                        "member_records": [{"domain": d, "score": 0, "http_status": 0, "title": "", "favicon_mmh3": 0, "trackers": []} for d in doms],
                        "sample_domains": doms[:8],
                        "signal_classes": ["konten"],
                        "favicon_mmh3": 0,
                        "trackers": [],
                        "source": "imported",
                        "persist_db": False,
                    }
                )
    else:
        text = raw_bytes.decode("utf-8-sig", errors="ignore")
        doms = list(
            dict.fromkeys(
                d
                for d in (normalize_seed_domain(u) for u in extract_urls_from_text(text))
                if d and not is_protected_official(d, "")
            )
        )
        if doms:
            clusters.append(
                {
                    "cluster_key": f"import:{_slug(clean_name)}",
                    "brand": Path(clean_name).stem,
                    "sheet_name": clean_name,
                    "curated": True,
                    "label": Path(clean_name).stem,
                    "seed_domain": doms[0],
                    "domain_count": len(doms),
                    "domains": doms,
                    "member_records": [{"domain": d, "score": 0, "http_status": 0, "title": "", "favicon_mmh3": 0, "trackers": []} for d in doms],
                    "sample_domains": doms[:8],
                    "signal_classes": ["konten"],
                    "favicon_mmh3": 0,
                    "trackers": [],
                    "source": "imported",
                    "persist_db": False,
                }
            )

    clusters.sort(key=lambda c: (bool(c.get("curated")), int(c.get("domain_count", 0))), reverse=True)
    unique_clusters = clusters[:80]
    used_keys: set[str] = set()
    for cluster in unique_clusters:
        base_key = str(cluster.get("cluster_key") or "import:cluster")[:112]
        key = base_key
        suffix = 2
        while key in used_keys:
            key = f"{base_key[:112 - len(str(suffix)) - 1]}:{suffix}"
            suffix += 1
        cluster["cluster_key"] = key
        used_keys.add(key)
    return unique_clusters

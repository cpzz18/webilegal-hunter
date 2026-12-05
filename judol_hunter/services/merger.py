"""Multi-format scraping data merger (.xlsx, .csv, .txt, .json/.jsonl, .db) with pre-DB deduplication."""

from __future__ import annotations

import csv
import io
import json
import logging
import posixpath
import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from judol_hunter.domain.canonical import CanonicalResult, extract_urls_from_text, normalize_url
from judol_hunter.domain.whitelist import is_protected_official
from judol_hunter.storage.repository import CandidateSeed, Repository

logger = logging.getLogger("judol_hunter.merger")

SUPPORTED_EXTENSIONS = frozenset(
    {".xlsx", ".csv", ".tsv", ".txt", ".log", ".md", ".json", ".jsonl", ".db", ".sqlite", ".sqlite3"}
)
_URL_COLUMN_NAMES = frozenset(
    {"url", "submit_url", "link", "links", "domain", "root_domain", "seed_domain", "host", "website", "canonical_key"}
)
_MAX_XML_ENTRY_BYTES = 256 * 1024 * 1024  # 256 MB streaming cap for large XLSX sheets


@dataclass(frozen=True, slots=True)
class RawExtractedCandidate:
    """Single URL token extracted from an external scraping artifact."""

    raw_url: str
    priority_boost: float = 0.0
    source_detail: str = ""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _read_zip_xml_safely(zf: zipfile.ZipFile, member_name: str) -> bytes:
    info = zf.getinfo(member_name)
    if info.file_size > _MAX_XML_ENTRY_BYTES:
        raise ValueError(f"Entry XML '{member_name}' terlalu besar ({info.file_size} bytes)")
    with zf.open(info, "r") as handle:
        data = handle.read(_MAX_XML_ENTRY_BYTES + 1)
    if len(data) > _MAX_XML_ENTRY_BYTES:
        raise ValueError(f"Entry XML '{member_name}' melebihi batas {_MAX_XML_ENTRY_BYTES} bytes")
    return data


def _iterparse_shared_strings(zf: zipfile.ZipFile, member_name: str) -> list[str]:
    info = zf.getinfo(member_name)
    if info.file_size > _MAX_XML_ENTRY_BYTES:
        raise ValueError(f"Entry XML '{member_name}' terlalu besar ({info.file_size} bytes)")
    shared: list[str] = []
    with zf.open(info, "r") as stream:
        for _, elem in ET.iterparse(stream, events=("end",)):
            if _local_name(elem.tag) == "si":
                parts = [child.text or "" for child in elem.iter() if _local_name(child.tag) == "t" and child.text]
                shared.append("".join(parts))
                elem.clear()
    return shared


def _iterparse_worksheet(
    zf: zipfile.ZipFile,
    sheet_name: str,
    shared_strings: list[str],
    rel_targets: dict[str, str],
    seen_texts: list[str],
) -> None:
    info = zf.getinfo(sheet_name)
    if info.file_size > _MAX_XML_ENTRY_BYTES:
        raise ValueError(f"Entry XML '{sheet_name}' terlalu besar ({info.file_size} bytes)")
    with zf.open(info, "r") as stream:
        for _, elem in ET.iterparse(stream, events=("end",)):
            lname = _local_name(elem.tag)
            if lname == "c":
                cell_type = elem.attrib.get("t", "")
                if cell_type == "inlineStr":
                    txt = "".join(t.text or "" for t in elem.iter() if _local_name(t.tag) == "t" and t.text)
                    if txt:
                        seen_texts.append(txt)
                else:
                    v_text = ""
                    for child in elem:
                        if _local_name(child.tag) == "v" and child.text is not None:
                            v_text = child.text
                            break
                    if v_text:
                        if cell_type == "s":
                            try:
                                idx = int(v_text)
                                if 0 <= idx < len(shared_strings):
                                    seen_texts.append(shared_strings[idx])
                            except ValueError:
                                pass
                        else:
                            seen_texts.append(v_text)
                elem.clear()
            elif lname == "hyperlink":
                for attr_val in elem.attrib.values():
                    if attr_val in rel_targets:
                        seen_texts.append(rel_targets[attr_val])
                    elif "." in attr_val:
                        seen_texts.append(attr_val)
                elem.clear()
            elif lname == "row":
                elem.clear()


def _extract_from_xlsx(path: Path) -> list[RawExtractedCandidate]:
    """Read URLs from all worksheets and external hyperlinks in an OOXML .xlsx file without external deps."""
    items: list[RawExtractedCandidate] = []
    seen_texts: list[str] = []

    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        shared_strings = _iterparse_shared_strings(zf, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else []

        sheet_names = sorted(
            name for name in names if name.startswith("xl/worksheets/") and name.endswith(".xml")
        )
        for sheet_name in sheet_names:
            sheet_base = posixpath.basename(sheet_name)
            sheet_dir = posixpath.dirname(sheet_name)
            rels_path = posixpath.join(sheet_dir, "_rels", f"{sheet_base}.rels")
            rel_targets: dict[str, str] = {}
            if rels_path in names:
                rel_root = ET.fromstring(_read_zip_xml_safely(zf, rels_path))
                for rel in rel_root:
                    if _local_name(rel.tag) != "Relationship":
                        continue
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    mode = rel.attrib.get("TargetMode", "")
                    if rid and target and (mode == "External" or "://" in target):
                        rel_targets[rid] = target

            _iterparse_worksheet(zf, sheet_name, shared_strings, rel_targets, seen_texts)

    for rel_url in seen_texts:
        for extracted in extract_urls_from_text(rel_url):
            items.append(RawExtractedCandidate(raw_url=extracted, source_detail=path.name))
    return items


def _extract_from_csv(path: Path) -> list[RawExtractedCandidate]:
    text = path.read_text(encoding="utf-8-sig", errors="ignore")
    delimiter = "\t" if path.suffix.lower() == ".tsv" else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return []

    header = [col.strip().lower() for col in rows[0]]
    url_cols = [idx for idx, name in enumerate(header) if name in _URL_COLUMN_NAMES]
    start_row = 1 if url_cols else 0
    items: list[RawExtractedCandidate] = []
    for row in rows[start_row:]:
        target_cells = [row[idx] for idx in url_cols if idx < len(row)] if url_cols else row
        for cell in target_cells:
            for extracted in extract_urls_from_text(cell):
                items.append(RawExtractedCandidate(raw_url=extracted, source_detail=path.name))
    return items


def _walk_json_urls(obj: Any, sink: list[str]) -> None:
    if isinstance(obj, str):
        sink.extend(extract_urls_from_text(obj))
    elif isinstance(obj, list):
        for elem in obj:
            _walk_json_urls(elem, sink)
    elif isinstance(obj, dict):
        prioritized = [obj[k] for k in _URL_COLUMN_NAMES if k in obj]
        if prioritized:
            for val in prioritized:
                _walk_json_urls(val, sink)
        else:
            for val in obj.values():
                _walk_json_urls(val, sink)


def _extract_from_json(path: Path) -> list[RawExtractedCandidate]:
    raw_text = path.read_text(encoding="utf-8-sig", errors="ignore").strip()
    if not raw_text:
        return []
    urls: list[str] = []
    if path.suffix.lower() == ".jsonl":
        for line in raw_text.splitlines():
            clean_line = line.strip()
            if not clean_line:
                continue
            try:
                _walk_json_urls(json.loads(clean_line), urls)
            except ValueError:
                urls.extend(extract_urls_from_text(clean_line))
    else:
        try:
            _walk_json_urls(json.loads(raw_text), urls)
        except ValueError:
            urls.extend(extract_urls_from_text(raw_text))
    return [RawExtractedCandidate(raw_url=u, source_detail=path.name) for u in urls]


def _extract_from_sqlite(
    path: Path,
    *,
    include_fingerprints: bool = True,
) -> tuple[list[RawExtractedCandidate], list[dict[str, Any]]]:
    uri = f"file:{path.resolve()}?mode=ro"
    items: list[RawExtractedCandidate] = []
    fp_rows: list[dict[str, Any]] = []
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            str(r["name"])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "candidates" in tables:
            rows = conn.execute(
                """
                SELECT submit_url, status, priority_score
                FROM candidates
                WHERE status IN ('discovered', 'queued', 'submitted', 'needs_ai')
                """
            ).fetchall()
            for row in rows:
                st = str(row["status"] or "")
                boost = 15.0 if st in ("queued", "submitted") else 0.0
                items.append(
                    RawExtractedCandidate(
                        raw_url=str(row["submit_url"] or ""),
                        priority_boost=boost,
                        source_detail=path.name,
                    )
                )
        if include_fingerprints and "domain_fingerprints" in tables:
            fp_rows = [dict(r) for r in conn.execute("SELECT * FROM domain_fingerprints").fetchall()]
    finally:
        conn.close()
    return items, fp_rows


def _collect_input_files(paths: list[Path], target_db_path: Path) -> list[Path]:
    resolved_target = target_db_path.resolve()
    collected: list[Path] = []
    seen_paths: set[Path] = set()

    for raw_path in paths:
        if raw_path.is_file():
            resolved = raw_path.resolve()
            if resolved != resolved_target and resolved not in seen_paths:
                seen_paths.add(resolved)
                collected.append(raw_path)
        elif raw_path.is_dir():
            for child in sorted(raw_path.rglob("*")):
                if not child.is_file():
                    continue
                if child.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    continue
                resolved = child.resolve()
                if resolved == resolved_target or resolved in seen_paths:
                    continue
                seen_paths.add(resolved)
                collected.append(child)
        else:
            raise FileNotFoundError(f"Path tidak ditemukan: {raw_path}")
    return collected


def _write_exported_new_urls(out_path: Path, seeds: list[CandidateSeed]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.suffix.lower() == ".csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["submit_url", "canonical_key", "root_domain", "source"])
        for seed in seeds:
            writer.writerow(
                [seed.canonical.submit_url, seed.canonical.canonical_key, seed.canonical.root_domain, seed.source]
            )
        out_path.write_text(buf.getvalue(), encoding="utf-8-sig")
        return
    lines = "\n".join(seed.canonical.submit_url for seed in seeds)
    out_path.write_text(f"{lines}\n" if lines else "", encoding="utf-8")


def merge_scraping_sources(
    repo: Repository,
    paths: list[Path],
    *,
    source: str = "team_merge",
    dry_run: bool = False,
    dedup_root: bool = False,
    include_fingerprints: bool = True,
    export_new_path: Path | None = None,
) -> dict[str, Any]:
    """Merge multi-format scraping outputs into hunter.db while skipping existing DB duplicates first."""
    files = _collect_input_files(paths, repo.db_path)
    if not files:
        return {
            "files_processed": 0,
            "total_extracted": 0,
            "invalid_or_protected": 0,
            "duplicate_in_input": 0,
            "duplicate_in_db": 0,
            "unique_new_count": 0,
            "inserted": 0,
            "fingerprints_found": 0,
            "fingerprints_merged": 0,
            "dry_run": dry_run,
            "dedup_root": dedup_root,
            "exported_new_path": "",
        }

    raw_items: list[RawExtractedCandidate] = []
    collected_fps: list[dict[str, Any]] = []
    for file_path in files:
        ext = file_path.suffix.lower()
        if ext == ".xlsx":
            raw_items.extend(_extract_from_xlsx(file_path))
        elif ext in (".csv", ".tsv"):
            raw_items.extend(_extract_from_csv(file_path))
        elif ext in (".json", ".jsonl"):
            raw_items.extend(_extract_from_json(file_path))
        elif ext in (".db", ".sqlite", ".sqlite3"):
            db_items, db_fps = _extract_from_sqlite(file_path, include_fingerprints=include_fingerprints)
            raw_items.extend(db_items)
            collected_fps.extend(db_fps)
        else:
            raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
            raw_items.extend(
                RawExtractedCandidate(raw_url=u, source_detail=file_path.name)
                for u in extract_urls_from_text(raw_text)
            )

    invalid_or_protected = 0
    duplicate_in_input = 0
    deduped_by_key: dict[str, tuple[CanonicalResult, RawExtractedCandidate]] = {}
    seen_roots_in_input: set[str] = set()

    for raw in raw_items:
        canon = normalize_url(raw.raw_url)
        if not canon.ok or is_protected_official(canon.root_domain, canon.path):
            invalid_or_protected += 1
            continue
        if canon.canonical_key in deduped_by_key:
            duplicate_in_input += 1
            existing_canon, existing_raw = deduped_by_key[canon.canonical_key]
            if raw.priority_boost > existing_raw.priority_boost:
                deduped_by_key[canon.canonical_key] = (existing_canon, raw)
            continue
        if dedup_root and canon.root_domain in seen_roots_in_input:
            duplicate_in_input += 1
            continue
        seen_roots_in_input.add(canon.root_domain)
        deduped_by_key[canon.canonical_key] = (canon, raw)

    # Pre-DB check against existing hunter.db records BEFORE building insert seeds.
    all_keys = list(deduped_by_key.keys())
    existing_keys = repo.fetch_existing_canonical_keys(all_keys)
    existing_roots = (
        repo.fetch_existing_root_domains([canon.root_domain for canon, _ in deduped_by_key.values()])
        if dedup_root
        else set()
    )

    duplicate_in_db = 0
    new_seeds: list[CandidateSeed] = []
    for key, (canon, raw) in deduped_by_key.items():
        if key in existing_keys or (dedup_root and canon.root_domain in existing_roots):
            duplicate_in_db += 1
            continue
        new_seeds.append(
            CandidateSeed(
                canonical=canon,
                source=source,
                source_detail=raw.source_detail,
                priority_boost=raw.priority_boost,
            )
        )

    inserted = 0
    fingerprints_merged = 0
    if not dry_run:
        if new_seeds:
            ins_res = repo.insert_seeds(new_seeds)
            inserted = int(ins_res.get("inserted", 0))
            duplicate_in_db += int(ins_res.get("duplicates", 0))
        if include_fingerprints and collected_fps:
            fingerprints_merged = repo.merge_fingerprints_ignore(collected_fps)
        if export_new_path is not None:
            _write_exported_new_urls(export_new_path, new_seeds)
    elif export_new_path is not None:
        _write_exported_new_urls(export_new_path, new_seeds)

    return {
        "files_processed": len(files),
        "total_extracted": len(raw_items),
        "invalid_or_protected": invalid_or_protected,
        "duplicate_in_input": duplicate_in_input,
        "duplicate_in_db": duplicate_in_db,
        "unique_new_count": len(new_seeds),
        "inserted": inserted,
        "fingerprints_found": len(collected_fps),
        "fingerprints_merged": fingerprints_merged,
        "dry_run": dry_run,
        "dedup_root": dedup_root,
        "exported_new_path": str(export_new_path) if export_new_path is not None else "",
    }

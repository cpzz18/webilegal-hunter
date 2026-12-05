from __future__ import annotations

import io
import zipfile

from judol_hunter.services.cluster_importer import parse_clusters_from_bytes


def _xlsx_fixture() -> bytes:
    sheet_xml = """\
    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
      <sheetData>
        <row r="1">
          <c r="A1" t="inlineStr"><is><t>main_domain</t></is></c>
          <c r="B1" t="inlineStr"><is><t>brand_klaster</t></is></c>
          <c r="C1" t="inlineStr"><is><t>skor_ilegal</t></is></c>
          <c r="D1" t="inlineStr"><is><t>status_http</t></is></c>
        </row>
        <row r="2">
          <c r="A2" t="inlineStr"><is><t>https://bola88alpha.com</t></is></c>
          <c r="B2" t="inlineStr"><is><t>BOLA88</t></is></c>
          <c r="C2"><v>90</v></c>
          <c r="D2"><v>200</v></c>
        </row>
        <row r="3">
          <c r="A3" t="inlineStr"><is><t>bola88beta.com/path</t></is></c>
          <c r="B3" t="inlineStr"><is><t>BOLA88</t></is></c>
          <c r="C3"><v>80</v></c>
          <c r="D3"><v>200</v></c>
        </row>
      </sheetData>
    </worksheet>"""
    summary_xml = """\
    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
      <sheetData>
        <row r="1">
          <c r="A1" t="inlineStr"><is><t>contoh_seed_domain</t></is></c>
          <c r="B1" t="inlineStr"><is><t>brand_klaster</t></is></c>
        </row>
        <row r="2">
          <c r="A2" t="inlineStr"><is><t>bola88alpha.com</t></is></c>
          <c r="B2" t="inlineStr"><is><t>BOLA88</t></is></c>
        </row>
      </sheetData>
    </worksheet>"""
    workbook_xml = """\
    <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
      xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
      <sheets>
        <sheet name="Klaster_BOLA88" sheetId="1" r:id="rId1"/>
        <sheet name="Top_114_Klaster_Tim" sheetId="2" r:id="rId2"/>
      </sheets>
    </workbook>"""
    rels_xml = """\
    <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
      <Relationship Id="rId1" Type="worksheet" Target="/xl/worksheets/sheet1.xml"/>
      <Relationship Id="rId2" Type="worksheet" Target="worksheets/sheet2.xml"/>
    </Relationships>"""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("xl/workbook.xml", workbook_xml)
        archive.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        archive.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        archive.writestr("xl/worksheets/sheet2.xml", summary_xml)
    return out.getvalue()


def test_xlsx_import_resolves_relationship_paths_and_skips_summary_sheet() -> None:
    clusters = parse_clusters_from_bytes("team.xlsx", _xlsx_fixture())

    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["brand"] == "BOLA88"
    assert cluster["sheet_name"] == "Klaster_BOLA88"
    assert cluster["domain_count"] == 2
    assert cluster["seed_domain"] == "bola88alpha.com"
    assert cluster["source"] == "imported"
    assert cluster["persist_db"] is False

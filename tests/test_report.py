"""Milestone 3 tests: the three output files come from the record alone."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from docx import Document
from openpyxl import load_workbook

from vra import record
from vra.report import file_names, write_all

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "workbook-expected-v1.2.json").read_text())
SLUGS = sorted(EXPECTED)


def docx_text(path):
    d = Document(path)
    out = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            out.append(" | ".join(c.text for c in row.cells))
    return "\n".join(out)


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    base = tmp_path_factory.mktemp("reports")
    return {s: write_all(record.load(FIX / f"{s}-assessment-record-v1.2.json"), base / s) for s in SLUGS}


@pytest.mark.parametrize("slug", SLUGS)
def test_three_files_written_with_standard_names(outputs, slug):
    rec = record.load(FIX / f"{slug}-assessment-record-v1.2.json")
    names = file_names(rec)
    for kind in names:
        assert outputs[slug][kind].exists() and outputs[slug][kind].name == names[kind]
    assert names["docx"].startswith(f"Vendor Risk Assessment - {rec['vendor']['name']} (")


@pytest.mark.parametrize("slug", SLUGS)
def test_json_output_is_valid_and_scored(outputs, slug):
    out = record.load(outputs[slug]["json"])
    assert record.errors(out) == []
    assert out["recommendation"] == EXPECTED[slug]["recommendation"]
    assert out["score"]["raw"] == EXPECTED[slug]["raw"]
    assert len(out["score"]["domains"]) == 18


@pytest.mark.parametrize("slug", SLUGS)
def test_report_carries_decision_and_every_finding(outputs, slug):
    rec = record.load(FIX / f"{slug}-assessment-record-v1.2.json")
    text = docx_text(outputs[slug]["docx"])
    e = EXPECTED[slug]
    assert f"Engine recommendation | {e['recommendation']}" in text
    assert f"Residual risk | {e['residual']}" in text
    assert f"{e['capped']} of 100 ({e['band']})" in text
    for f in rec["findings"]:
        assert f"{f['finding_id']}  {f['severity']}: {f['title']}" in text
        assert f["source"]["check"] in text  # every finding prints its source
    for section in ("1. Decision summary", "8. Findings", "11. Items not tested", "12. Reassessment"):
        assert section in text


@pytest.mark.parametrize("slug", SLUGS)
def test_workbook_inputs_filled(outputs, slug):
    rec = record.load(FIX / f"{slug}-assessment-record-v1.2.json")
    wb = load_workbook(outputs[slug]["xlsx"])
    assert wb["Intake"]["B3"].value == rec["vendor"]["name"]
    assert wb["Intake"]["B17"].value == ("Yes" if rec["screening"]["hit"] else "No")
    assert wb["Findings"]["C2"].value == rec["findings"][0]["title"]
    assert str(wb["Score"]["B36"].value).startswith("=IF(B34")  # formulas kept, not pasted values


@pytest.mark.skipif(not shutil.which("soffice"), reason="LibreOffice not installed")
def test_workbook_recalculates_to_engine_result(outputs, tmp_path):
    """The filled workbook, recalculated by a spreadsheet, agrees with the engine."""
    for slug in SLUGS:
        src = outputs[slug]["xlsx"]
        subprocess.run(["soffice", "--headless", "--calc", "--convert-to", "xlsx", "--outdir",
                        str(tmp_path / slug), str(src)], capture_output=True, timeout=180, check=True)
        ws = load_workbook(tmp_path / slug / src.name, data_only=True)["Score"]
        assert ws["B25"].value == EXPECTED[slug]["raw"], slug
        assert ws["B36"].value == EXPECTED[slug]["recommendation"], slug


def test_invalid_record_is_refused(tmp_path):
    rec = record.load(FIX / "godaddy-assessment-record-v1.2.json")
    rec["findings"][0]["severity"] = "Severe"
    with pytest.raises(ValueError, match="not valid"):
        write_all(rec, tmp_path)

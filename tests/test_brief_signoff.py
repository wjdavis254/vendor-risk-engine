"""Board brief and approver workflow."""
import copy
import datetime as dt
from pathlib import Path

import pytest
from docx import Document

from vra import record
from vra.brief import brief_name, top_risks, write_brief_docx
from vra.report import write_all
from vra.scoring import score
from vra.signoff import STEPS, SignOffError, checklist, decide, is_signed, missing_steps, reconcile, tick

FIX = Path(__file__).parent / "fixtures"
TODAY = dt.date(2026, 12, 18)


def pilot(slug):
    return record.load(FIX / f"{slug}-assessment-record-v1.2.json")


def scored(slug, **change):
    rec = pilot(slug)
    rec.update(change)
    r = score(rec)
    rec["score"], rec["recommendation"] = r.score_object(__import__("vra.scoring").scoring.Settings()), r.recommendation
    return rec


def unsigned(slug):
    rec = scored(slug)
    rec["schema_version"] = "1.3.0"
    rec["sign_off"] = {"reviewer": "Bill Davis", "approver": "Bill Davis", "decision": "Pending"}
    return rec


def text(path):
    d = Document(path)
    return "\n".join([p.text for p in d.paragraphs] +
                     [c.text for t in d.tables for row in t.rows for c in row.cells] +
                     [d.sections[0].header.paragraphs[0].text])


# ---------------------------------------------------------------- sign-off rules

def all_steps(rec):
    return [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]


def test_steps_that_apply_depend_on_the_case():
    gd = unsigned("godaddy")  # Moderate, conditions, no High findings
    assert all_steps(gd) == ["read-brief", "confirm-scope", "screening-current", "audit-scope", "conditions-owned"]
    ks = unsigned("kaspersky")  # Critical and High findings, Reject
    assert "review-high" in all_steps(ks) and "conditions-owned" not in all_steps(ks)


def test_decision_refused_until_every_step_done():
    rec = unsigned("godaddy")
    with pytest.raises(SignOffError, match="steps not done: read-brief"):
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY)
    rec = tick(rec, all_steps(rec)[:-1], rec["recommendation"])
    with pytest.raises(SignOffError, match="conditions-owned"):
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY)


def signed(slug, decision, **kw):
    rec = unsigned(slug)
    rec = tick(rec, all_steps(rec), rec["recommendation"])
    return decide(rec, decision=decision, reason="Reviewed", recommendation=rec["recommendation"],
                  residual_risk=rec["score"]["residual_risk"], today=TODAY, **kw)


def test_complete_sign_off_is_signed_and_valid():
    rec = signed("godaddy", "Approve with conditions")
    assert is_signed(rec) and rec["sign_off"]["override"] is False
    assert rec["sign_off"]["based_on"]["recommendation"] == "Approve with conditions"
    assert record.errors(rec) == []


def test_reason_required():
    rec = unsigned("godaddy")
    rec = tick(rec, all_steps(rec), rec["recommendation"])
    with pytest.raises(SignOffError, match="reason"):
        decide(rec, decision="Approve with conditions", reason=" ", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY)


def test_stale_screening_refused():
    with pytest.raises(SignOffError, match="days old"):
        rec = unsigned("godaddy")
        rec = tick(rec, all_steps(rec), rec["recommendation"])
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY + dt.timedelta(days=31))


def test_override_is_recorded():
    rec = signed("godaddy", "Approve")
    assert rec["sign_off"]["override"] is True


def test_prohibited_party_override_needs_legal_advice():
    with pytest.raises(SignOffError, match="legal advice"):
        signed("kaspersky", "Approve")
    rec = signed("kaspersky", "Approve", legal_advice="Counsel memo 2026-12-18")
    assert rec["sign_off"]["override"] is True


def test_critical_tier_needs_second_approver():
    rec = unsigned("godaddy")
    rec["tiering"]["tier"] = "Critical"
    rec = tick(rec, all_steps(rec), rec["recommendation"])
    assert "second-approver" in all_steps(rec)
    with pytest.raises(SignOffError, match="second approver"):
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY)
    rec = decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
                 residual_risk="Moderate", second_approver="Second Person", today=TODAY)
    assert is_signed(rec)


def test_rerun_with_same_result_keeps_sign_off():
    rec = signed("godaddy", "Approve with conditions")
    rec2, reset = reconcile(rec, "Approve with conditions", "Moderate")
    assert not reset and rec2 is rec


def test_rerun_with_changed_result_resets_sign_off():
    rec = signed("godaddy", "Approve with conditions")
    rec2, reset = reconcile(rec, "Reject or escalate", "High")
    assert reset and rec2["sign_off"]["decision"] == "Pending"
    assert rec2["report_version"] == "1.3" and rec2["sign_off_history"][-1]["decision"] == "Approve with conditions"
    assert not is_signed(rec2)


def test_write_all_resets_when_findings_change(tmp_path):
    rec = signed("godaddy", "Approve with conditions")
    for _ in range(2):
        rec["findings"].append({"finding_id": f"F-09{_}", "title": "New High", "severity": "High",
                                "label": "Verified", "source": {"check": "t", "checked_at": "2026-12-18T00:00:00Z"},
                                "why_it_matters": "t", "how_to_fix": "t", "status": "Open"})
    out = write_all(rec, tmp_path, pdf=False)
    assert out["signoff_reset"] is True
    assert "DRAFT" in out["brief"].name
    saved = record.load(out["json"])
    assert saved["sign_off"]["decision"] == "Pending" and saved["recommendation"] == "Reject or escalate"


# ---------------------------------------------------------------- board brief

@pytest.mark.parametrize("slug", ["dreamhost", "godaddy", "microsoft365", "deepseek", "kaspersky"])
def test_signed_pilot_brief_is_clean_and_plain(tmp_path, slug):
    rec = scored(slug)  # pilots were signed before the checklist existed
    p = tmp_path / brief_name(rec, "docx")
    write_brief_docx(rec, p)
    t = text(p)
    assert "DRAFT" not in p.name and "DRAFT" not in t
    assert f"Decision: {rec['sign_off']['decision']}" in t
    for r in rec["report"]["board_risks"]:
        assert r["risk"].rstrip(".") in t
    engine_text = t.split("Approver's reason:")[0]  # the approver's own words are shown as written
    for jargon in ("Residual", "coverage", "SOC 2", "RC-", "Verified", "Contract commitment"):
        assert jargon not in engine_text, jargon


def test_unsigned_brief_is_marked_draft(tmp_path):
    rec = unsigned("godaddy")
    p = tmp_path / brief_name(rec, "docx")
    write_brief_docx(rec, p)
    t = text(p)
    assert p.name.endswith("DRAFT.docx")
    assert "DRAFT: AWAITING APPROVAL. DO NOT PRESENT." in t and "Decision: Pending" in t


def test_brief_fallback_skips_nda_evidence():
    rec = scored("microsoft365")
    rec["report"].pop("board_risks")
    rec["evidence"] = [{"evidence_id": "E1", "name": "SOC 2", "type": "SOC 2 Type II",
                        "sha256": "0" * 64, "nda": True}]
    rec["findings"][0]["source"] = {"evidence_id": "E1", "page": "12", "quote": "exception noted"}
    titles = [r["risk"] for r in top_risks(rec)]
    assert rec["findings"][0]["title"] not in titles and len(titles) == 3


@pytest.mark.skipif(not __import__("shutil").which("soffice"), reason="LibreOffice not installed")
def test_pdf_written(tmp_path):
    out = write_all(pilot("godaddy"), tmp_path)
    assert out["brief_pdf"].exists() and out["brief_pdf"].stat().st_size > 1000

"""Trust center evidence requests, NDAs by named signers, and named roles."""
import copy
import datetime as dt
import json
from pathlib import Path

import pytest

from vra import evidence as ev
from vra import record
from vra.cli import main
from vra.roles import RolesError, load, problems, require, template
from vra.scoring import Settings, score
from vra.signoff import SignOffError, checklist, decide, tick

FIX = Path(__file__).parent / "fixtures"
TODAY = dt.date(2026, 12, 18)
ROLES = {"organization": "Test org", "tenant_id": "t",
         "roles": {"assessor": ["Ann Assessor"], "reviewer": ["Rita Reviewer"], "approver": ["Bill Davis"],
                   "second_approver": ["Sam Second"], "nda_signer": ["Lee Legal"],
                   "sharepoint_admin": ["Ada Admin"], "site_owner": ["Bill Davis"]}}


@pytest.fixture
def rec():
    r = record.load(FIX / "godaddy-assessment-record-v1.2.json")
    s = score(r)
    r["score"], r["recommendation"] = s.score_object(Settings()), s.recommendation
    r["schema_version"] = "1.4.0"
    r["sign_off"] = {"reviewer": "Rita Reviewer", "approver": "Bill Davis", "decision": "Pending"}
    return r


@pytest.fixture
def files(tmp_path):
    (tmp_path / "soc2.pdf").write_bytes(b"%PDF fake SOC 2 report")
    (tmp_path / "nda.pdf").write_bytes(b"%PDF signed NDA")
    return tmp_path


def test_template_lists_every_role_as_missing():
    assert len(problems(template())) == 8  # organization + 7 roles


def test_load_refuses_incomplete_roles(tmp_path):
    p = tmp_path / "roles.json"
    cfg = json.loads(json.dumps(ROLES))
    cfg["roles"]["nda_signer"] = []
    p.write_text(json.dumps(cfg))
    with pytest.raises(RolesError, match="nda_signer"):
        load(p)


def test_nda_only_by_named_signer(rec, files):
    rec, rid = ev.add_request(rec, document="SOC 2 Type II", access="NDA", source_url="https://trust.example.com")
    with pytest.raises(RolesError, match="not named as nda_signer"):
        ev.record_nda(rec, files, request_ids=[rid], signed_by="Ann Assessor", signed_on="2026-12-18",
                      signed_copy=files / "nda.pdf", roles=ROLES)


def test_nda_document_needs_nda_first(rec, files):
    rec, rid = ev.add_request(rec, document="SOC 2 Type II", access="NDA")
    with pytest.raises(ev.EvidenceError, match="record the signed NDA first"):
        ev.add_file(rec, files, file=files / "soc2.pdf", doc_type="SOC 2 Type II", added_by="Ann Assessor",
                    roles=ROLES, request_id=rid)


def test_full_trust_center_flow(rec, files):
    rec, rid = ev.add_request(rec, document="SOC 2 Type II", access="NDA")
    rec = ev.record_nda(rec, files, request_ids=[rid], signed_by="Lee Legal", signed_on="2026-12-18",
                        signed_copy=files / "nda.pdf", roles=ROLES, expires="2029-12-18")
    rec, eid = ev.add_file(rec, files, file=files / "soc2.pdf", doc_type="SOC 2 Type II",
                           added_by="Ann Assessor", roles=ROLES, request_id=rid,
                           period_start="2026-01-01", period_end="2026-12-31",
                           scope="Registrar and DNS platform", covers_service=True)
    req = rec["evidence_requests"][0]
    assert req["status"] == "Obtained" and req["evidence_ids"] == [eid] and req["nda"]["signed_by"] == "Lee Legal"
    item = rec["evidence"][-1]
    assert item["nda"] is True and (files / item["file"]).is_file()
    assert ev.verify_files(rec, files) == []
    (files / item["file"]).write_bytes(b"tampered")
    assert ev.verify_files(rec, files) == [eid]
    assert record.errors(rec) == []


def test_only_assessors_add_files(rec, files):
    with pytest.raises(RolesError):
        ev.add_file(rec, files, file=files / "soc2.pdf", doc_type="Policy", added_by="Bill Davis", roles=ROLES)


def test_not_obtained_needs_reason(rec):
    rec, rid = ev.add_request(rec, document="ISO 27001 certificate", access="Sign-in")
    with pytest.raises(ev.EvidenceError, match="reason"):
        ev.not_obtained(rec, request_id=rid, reason=" ", closed_by="Ann Assessor", roles=ROLES)
    rec = ev.not_obtained(rec, request_id=rid, reason="Vendor shares it with customers only",
                          closed_by="Ann Assessor", roles=ROLES)
    assert rec["evidence_requests"][0]["status"] == "Not obtained"


def _sign(rec, **kw):
    steps = [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    rec = tick(rec, steps, rec["recommendation"])
    return decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
                  residual_risk="Moderate", today=TODAY, roles=ROLES, **kw)


def test_open_request_blocks_sign_off(rec):
    rec, rid = ev.add_request(rec, document="SOC 2 Type II", access="NDA")
    with pytest.raises(SignOffError, match=f"evidence requests still open: {rid}"):
        _sign(rec)


def test_evidence_step_applies_once_requests_exist(rec):
    assert "evidence-reviewed" not in [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    rec, rid = ev.add_request(rec, document="SOC 2 Type II", access="NDA")
    rec = ev.not_obtained(rec, request_id=rid, reason="Vendor refused NDA", closed_by="Ann Assessor", roles=ROLES)
    assert "evidence-reviewed" in [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    assert _sign(rec)["sign_off"]["decision"] == "Approve with conditions"


def test_approver_must_be_named(rec):
    rec["sign_off"]["approver"] = "Someone Else"
    with pytest.raises(SignOffError, match="not named as approver"):
        _sign(rec)


def test_second_approver_must_differ(rec):
    rec["tiering"]["tier"] = "Critical"
    roles = json.loads(json.dumps(ROLES))
    roles["roles"]["second_approver"].append("Bill Davis")
    steps = [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    rec = tick(rec, steps, rec["recommendation"])
    with pytest.raises(SignOffError, match="different person"):
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", second_approver="Bill Davis", today=TODAY, roles=roles)


def test_cli_end_to_end(tmp_path, rec, files):
    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps(ROLES))
    path = tmp_path / "a" / "record.json"
    record.save(rec, path)
    R = ["--roles", str(roles)]
    assert main(R + ["init", "--check"]) == 0
    assert main(["evidence", "request", str(path), "--document", "SOC 2 Type II", "--access", "NDA",
                 "--url", "https://trust.example.com"]) == 0
    assert main(R + ["evidence", "add", str(path), str(files / "soc2.pdf"), "--type", "SOC 2 Type II",
                     "--by", "Ann Assessor", "--request", "REQ-01"]) == 1  # NDA not recorded yet
    assert main(R + ["evidence", "nda", str(path), "--request", "REQ-01", "--signed-by", "Lee Legal",
                     "--signed-on", "2026-12-18", "--copy", str(files / "nda.pdf")]) == 0
    assert main(R + ["evidence", "add", str(path), str(files / "soc2.pdf"), "--type", "SOC 2 Type II",
                     "--by", "Ann Assessor", "--request", "REQ-01"]) == 1  # audit scope missing
    assert main(R + ["evidence", "add", str(path), str(files / "soc2.pdf"), "--type", "SOC 2 Type II",
                     "--by", "Ann Assessor", "--request", "REQ-01", "--scope", "Registrar and DNS",
                     "--covers-service", "yes"]) == 0
    saved = record.load(path)
    assert saved["evidence_requests"][0]["status"] == "Obtained"
    assert (path.parent / saved["evidence"][-1]["file"]).is_file()


def test_same_reviewer_and_approver_refused_by_default(rec):
    rec["sign_off"]["reviewer"] = "Bill Davis"
    roles = json.loads(json.dumps(ROLES))
    roles["roles"]["reviewer"].append("Bill Davis")
    steps = [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    rec = tick(rec, steps, rec["recommendation"])
    args = dict(decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
                residual_risk="Moderate", today=TODAY)
    with pytest.raises(SignOffError, match="one_person_review"):
        decide(rec, roles=roles, **args)
    roles["one_person_review"] = True
    signed = decide(rec, roles=roles, **args)
    assert signed["sign_off"]["one_person_review"] is True
    assert record.errors(signed) == []


def test_one_person_review_is_disclosed(rec, tmp_path):
    from docx import Document
    from vra.brief import ONE_PERSON, write_brief_docx
    rec["sign_off"].update(reviewer="Bill Davis", decision="Approve with conditions", reason="ok",
                           decision_date="2026-12-18", one_person_review=True,
                           checklist=[{"step": "read-brief", "done": True}])
    write_brief_docx(rec, tmp_path / "b.docx")
    assert ONE_PERSON in "\n".join(p.text for p in Document(tmp_path / "b.docx").paragraphs)


def _no_audit(rec):
    rec = copy.deepcopy(rec)
    for a in rec["answers"]:
        if a["question_id"] == "GOV-02":
            a["answer"], a["label"] = "No", "Verified"
    return rec


def test_moderate_vendor_without_audit_is_flagged_with_or_without_trust_center(rec, tmp_path):
    from docx import Document
    from vra.brief import write_brief_docx
    bare = _no_audit(rec)  # GoDaddy is Moderate tier
    assert ev.no_audit_flag(bare) == ev.NO_AUDIT_FLAG
    tc = ev.set_trust_center(bare, found=True, url="https://trust.example.com", documents_listed=["Policy"])
    assert ev.no_audit_flag(tc) == ev.NO_AUDIT_FLAG
    write_brief_docx(tc, tmp_path / "b.docx")
    assert "Flag: " + ev.NO_AUDIT_FLAG in "\n".join(p.text for p in Document(tmp_path / "b.docx").paragraphs)
    assert record.errors(tc) == []


def test_flag_clears_when_report_listed_obtained_or_confirmed(rec, files):
    bare = _no_audit(rec)
    assert ev.no_audit_flag(ev.set_trust_center(bare, found=True, documents_listed=["SOC 2 Type II"])) is None
    got, _ = ev.add_file(bare, files, file=files / "soc2.pdf", doc_type="ISO 27001 certificate",
                         added_by="Ann Assessor", roles=ROLES, scope="Whole service", covers_service=True)
    assert ev.no_audit_flag(got) is None
    assert ev.no_audit_flag(rec) is None  # GoDaddy's ISO 27001 is confirmed in GOV-02


def test_low_tier_not_flagged(rec):
    bare = _no_audit(rec)
    bare["tiering"]["tier"] = "Low"
    assert ev.no_audit_flag(bare) is None


@pytest.mark.parametrize("slug,flagged", [("dreamhost", False), ("godaddy", False), ("microsoft365", False),
                                          ("kaspersky", False), ("deepseek", True)])
def test_pilots(slug, flagged):
    r = record.load(FIX / f"{slug}-assessment-record-v1.2.json")
    assert (ev.no_audit_flag(r) is not None) == flagged


@pytest.mark.parametrize("doc", ["FedRAMP authorization", "PCI DSS attestation"])
def test_fedramp_and_pci_count_as_audits(rec, files, doc):
    bare = _no_audit(rec)
    assert ev.no_audit_flag(ev.set_trust_center(bare, found=True, documents_listed=[doc])) is None
    got, _ = ev.add_file(bare, files, file=files / "soc2.pdf", doc_type=doc, added_by="Ann Assessor", roles=ROLES,
                         scope="Hosting platform for the service", covers_service=True)
    assert ev.no_audit_flag(got) is None and record.errors(got) == []


def test_audit_needs_scope_and_pci_hint(rec, files):
    with pytest.raises(ev.EvidenceError, match="card-payment systems only"):
        ev.add_file(rec, files, file=files / "soc2.pdf", doc_type="PCI DSS attestation",
                    added_by="Ann Assessor", roles=ROLES)


def test_narrow_audit_does_not_clear_flag(rec, files):
    bare = _no_audit(rec)
    got, _ = ev.add_file(bare, files, file=files / "soc2.pdf", doc_type="PCI DSS attestation",
                         added_by="Ann Assessor", roles=ROLES, scope="Card payment pages only",
                         covers_service=False)
    assert ev.no_audit_flag(got) == ev.NO_AUDIT_FLAG


def test_approver_must_confirm_audit_scope(rec):
    steps = [c["step"] for c in checklist(rec, rec["recommendation"]) if c["applies"]]
    assert "audit-scope" in steps  # GoDaddy's ISO 27001 is confirmed in GOV-02
    rec = tick(rec, [s for s in steps if s != "audit-scope"], rec["recommendation"])
    with pytest.raises(SignOffError, match="audit-scope"):
        decide(rec, decision="Approve with conditions", reason="ok", recommendation=rec["recommendation"],
               residual_risk="Moderate", today=TODAY, roles=ROLES)

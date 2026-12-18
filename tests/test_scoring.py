"""Milestone 2 tests: the scoring port must match the v1.2 workbook on every pilot."""
import copy
import json
from pathlib import Path

import pytest

from vra import record
from vra.scoring import Settings, excel_round, score

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "workbook-expected-v1.2.json").read_text())
SLUGS = sorted(EXPECTED)


def pilot(slug):
    return record.load(FIX / f"{slug}-assessment-record-v1.2.json")


@pytest.mark.parametrize("slug", SLUGS)
def test_matches_workbook(slug):
    r, e = score(pilot(slug)), EXPECTED[slug]
    assert (r.raw, r.capped, r.band, r.residual_risk, r.recommendation) == (
        e["raw"], e["capped"], e["band"], e["residual"], e["recommendation"])
    assert r.coverage == pytest.approx(e["coverage"], abs=1e-9)
    assert r.key_controls_contradicted == e["key_contradicted"]
    assert len(r.not_tested) == e["not_tested"]


@pytest.mark.parametrize("slug", SLUGS)
def test_domain_scores_match_workbook(slug):
    got = {d["domain"]: d for d in score(pilot(slug)).domains}
    for d in EXPECTED[slug]["domains"]:
        g = got[d["domain"]]
        assert g["score"] == d["score"], d["domain"]
        assert g["coverage"] == pytest.approx(d["coverage"], abs=1e-9) if d["coverage"] is not None else g["coverage"] is None


@pytest.mark.parametrize("slug", SLUGS)
def test_matches_record(slug):
    rec = pilot(slug)
    r = score(rec)
    assert r.recommendation == rec["recommendation"]
    assert r.not_tested == rec["score"]["not_tested"]
    assert round(r.coverage, 4) == rec["score"]["coverage"]


def test_excel_round_halves_up():
    assert [excel_round(x) for x in (0.5, 1.5, 2.5, 49.5)] == [1, 2, 3, 50]


# Rule tests (the old t12 and t13 workbook tests), on a GoDaddy copy:
# Moderate tier, 47 Weak, residual Moderate, no High findings.

def gd(**changes):
    rec = copy.deepcopy(pilot("godaddy"))
    rec.update(changes)
    return rec


def high(status):
    return {"finding_id": "F-099", "title": "test", "severity": "High", "label": "Verified",
            "source": {"check": "test", "checked_at": "2026-12-18T00:00:00Z"},
            "why_it_matters": "test", "how_to_fix": "test", "status": status}


def test_baseline_godaddy_is_conditions():
    assert score(gd()).recommendation == "Approve with conditions"


def test_prohibited_party_beats_any_score():
    rec = gd(screening={"hit": True})
    assert score(rec).recommendation == "Reject: prohibited party"


@pytest.mark.parametrize("statuses,expected", [
    (["Open"], "Approve with conditions"),
    (["Open", "Open"], "Reject or escalate"),
    (["Agreed fix", "Agreed fix"], "Approve with conditions"),
    (["Open", "Agreed fix"], "Approve with conditions"),
    (["Closed", "Closed"], "Approve with conditions"),
])
def test_high_findings_rule(statuses, expected):
    rec = gd()
    rec["findings"] = rec["findings"] + [high(s) for s in statuses]
    assert score(rec).recommendation == expected


def test_open_critical_rejects():
    rec = gd()
    f = high("Open")
    f["severity"] = "Critical"
    rec["findings"].append(f)
    assert score(rec).recommendation == "Reject or escalate"


def test_contradicted_key_control_rejects():
    rec = gd()
    a = next(a for a in rec["answers"] if a["question_id"] == "GOV-02")
    a["label"] = "Contradicted"
    r = score(rec)
    assert r.key_controls_contradicted == 1 and r.recommendation == "Reject or escalate"


def test_threshold_setting_is_respected():
    rec = gd()
    rec["findings"] = rec["findings"] + [high("Open"), high("Open")]
    assert score(rec, Settings(high_findings_reject=3)).recommendation == "Approve with conditions"


def test_coverage_caps():
    rec = copy.deepcopy(pilot("microsoft365"))  # 64 raw, 75% coverage, High tier
    r = score(rec, Settings(strong=60, adequate=50))  # 64 would be Strong; under 80% coverage caps at 59
    assert r.capped == 59 and r.band == "Adequate"
    k = score(pilot("kaspersky"), Settings(adequate=40, weak=30))  # 49 raw, 20% coverage caps at 39
    assert k.capped == 39 and k.band == "Weak"


def test_all_approve_path():
    rec = gd()
    for a in rec["answers"]:
        a["answer"], a["label"] = "Yes", "Verified"
    rec["findings"] = []
    r = score(rec)
    assert (r.raw, r.band, r.recommendation) == (100, "Strong", "Approve")


def test_cli_score_writes_valid_record(tmp_path):
    from vra.cli import main
    out = tmp_path / "gd.json"
    rec = pilot("godaddy")
    del rec["score"], rec["recommendation"]
    record.save(rec, out)
    assert main(["score", str(out), "--write"]) == 0
    saved = record.load(out)
    assert saved["recommendation"] == "Approve with conditions" and saved["score"]["raw"] == 47.0
    assert record.errors(saved) == []

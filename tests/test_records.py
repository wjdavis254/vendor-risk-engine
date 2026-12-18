"""Milestone 1 tests: schema validation, tiering and `vra new`."""
import datetime as dt
import json
from pathlib import Path

import pytest

from vra import record
from vra.cli import main
from vra.intake import new_record
from vra.tiering import tier

FIX = Path(__file__).parent / "fixtures"
PILOTS = sorted(FIX.glob("*-assessment-record-v1.2.json"))


@pytest.mark.parametrize("path", PILOTS, ids=lambda p: p.name.split("-")[0])
def test_pilot_records_validate(path):
    assert record.errors(record.load(path)) == []


@pytest.mark.parametrize("path", PILOTS, ids=lambda p: p.name.split("-")[0])
def test_tiering_reproduces_pilots(path):
    t = record.load(path)["tiering"]
    scores = {k: v["score"] for k, v in t["factors"].items()}
    assert tier(scores, t.get("government_data", False)) == (t["total"], t["tier"])


BASE = dict(data=1, access=1, criticality=1, regulatory=1, replaceability=1, location=0)


@pytest.mark.parametrize("change,gov,expected", [
    ({}, False, "Low"),
    ({"criticality": 3, "access": 2}, False, "Moderate"),
    ({"location": 3}, False, "High"),
    ({"data": 3}, False, "High"),
    ({"data": 3}, True, "Critical"),
    ({"regulatory": 3}, False, "Critical"),
    ({"data": 2, "access": 2, "criticality": 3, "regulatory": 2, "replaceability": 3, "location": 2}, False, "Critical"),
])
def test_tier_rules(change, gov, expected):
    assert tier({**BASE, **change}, gov)[1] == expected


def test_tier_rejects_bad_factor():
    with pytest.raises(ValueError):
        tier({**BASE, "data": 4})


def test_new_record_is_valid_draft_not_final():
    rec = new_record(vendor="Example Co", service="Payroll SaaS", factors=BASE,
                     tenant_id="bill-test", today=dt.date(2026, 12, 18))
    assert record.errors(rec, draft=True) == []
    assert record.errors(rec)  # a draft has no score yet, so the final check fails
    assert rec["question_set"]["set"] == "Baseline"
    assert rec["sign_off"]["decision"] == "Pending"


def test_cli_new_writes_record(tmp_path, capsys):
    out = tmp_path / "rec.json"
    rc = main(["new", "Example Co", "--service", "Payroll SaaS", "--domain", "example.com",
               "--data", "2", "--access", "1", "--criticality", "2", "--regulatory", "1",
               "--replaceability", "1", "--location", "0", "--out", str(out)])
    assert rc == 0
    rec = json.loads(out.read_text())
    assert rec["tiering"]["tier"] == "Moderate" and rec["vendor"]["domain"] == "example.com"
    assert main(["validate", str(out), "--draft"]) == 0

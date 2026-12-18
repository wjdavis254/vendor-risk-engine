"""Approver workflow: the steps an approver must complete, enforced by the engine.

A decision other than Pending is refused until every applicable step is done.
If a rerun changes what was signed (recommendation, tier, residual risk), the
sign-off resets to Pending, the old one moves to sign_off_history, and the
report version goes up: a signed brief is never updated quietly.
"""
from __future__ import annotations

import copy
import datetime as dt

SCREENING_MAX_AGE_DAYS = 30
DECISIONS = ("Approve", "Approve with conditions", "Reject")

# (id, text, applies-when). Applies-when gets the record and the engine recommendation.
STEPS = (
    ("read-brief", "Read the board brief and the Findings section of the full report.",
     lambda rec, reco: True),
    ("confirm-scope", "Confirmed the service in scope and the six tier factors match how we use this vendor.",
     lambda rec, reco: True),
    ("screening-current", f"Confirmed restricted-party screening was run in the last {SCREENING_MAX_AGE_DAYS} days.",
     lambda rec, reco: True),
    ("evidence-reviewed", "Confirmed every trust center or vendor document was obtained and reviewed, or accepted the stated reason it was not.",
     lambda rec, reco: bool(rec.get("evidence_requests"))),
    ("audit-scope", "Confirmed each independent audit (SOC 2, ISO 27001, FedRAMP, PCI DSS) covers the service we use, "
                    "not only part of the vendor. PCI DSS covers card-payment systems only.",
     lambda rec, reco: __import__("vra.evidence", fromlist=["x"]).audits_needing_scope_check(rec)),
    ("review-high", "Reviewed every Critical and High finding and its fix, agreed fix, or accepted risk.",
     lambda rec, reco: any(f["severity"] in ("Critical", "High") for f in rec.get("findings", []))),
    ("conditions-owned", "Agreed each condition and named an owner for it.",
     lambda rec, reco: reco == "Approve with conditions"),
    ("second-approver", "A second approver has reviewed this Critical-tier vendor.",
     lambda rec, reco: rec["tiering"]["tier"] == "Critical"),
)


class SignOffError(ValueError):
    pass


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def checklist(rec: dict, recommendation: str) -> list[dict]:
    """The record's checklist, rebuilt against the current step list (ticks kept)."""
    old = {c["step"]: c for c in rec["sign_off"].get("checklist", [])}
    out = []
    for sid, text, when in STEPS:
        c = dict(old.get(sid, {"step": sid, "done": False}))
        c["text"], c["applies"] = text, bool(when(rec, recommendation))
        out.append(c)
    return out


def missing_steps(rec: dict, recommendation: str) -> list[str]:
    return [c["step"] for c in checklist(rec, recommendation) if c["applies"] and not c["done"]]


def screening_age_days(rec: dict, today: dt.date) -> int | None:
    at = rec.get("screening", {}).get("checked_at")
    if not at:
        return None
    return (today - dt.date.fromisoformat(at[:10])).days


def is_signed(rec: dict) -> bool:
    """Signed = a decision is recorded and, for 1.3.0 records, every applicable step is done."""
    so = rec["sign_off"]
    if so.get("decision", "Pending") == "Pending":
        return False
    if "checklist" not in so:  # records signed before the checklist existed (schema < 1.3.0)
        return rec.get("schema_version", "1.0.0") < "1.3.0"
    return all(c["done"] for c in so["checklist"] if c.get("applies", True))


def tick(rec: dict, steps: list[str], recommendation: str, note: str | None = None) -> dict:
    rec = copy.deepcopy(rec)
    known = {s[0] for s in STEPS}
    bad = [s for s in steps if s not in known]
    if bad:
        raise SignOffError(f"unknown step(s): {', '.join(bad)}. Steps: {', '.join(sorted(known))}")
    cl = checklist(rec, recommendation)
    for c in cl:
        if c["step"] in steps:
            c["done"], c["at"] = True, _now()
            if note:
                c["note"] = note
    rec["sign_off"]["checklist"] = cl
    return rec


def decide(rec: dict, *, decision: str, reason: str, recommendation: str, residual_risk: str | None,
           approver: str | None = None, second_approver: str | None = None,
           legal_advice: str | None = None, today: dt.date | None = None,
           roles: dict | None = None) -> dict:
    """Record the approver's decision, refusing it if any rule is not met."""
    today = today or dt.date.today()
    if decision not in DECISIONS:
        raise SignOffError(f"decision must be one of: {', '.join(DECISIONS)}")
    if not reason.strip():
        raise SignOffError("a reason for the decision is required")
    open_reqs = [r["request_id"] for r in rec.get("evidence_requests", []) if r["status"] == "Open"]
    if open_reqs:
        raise SignOffError("evidence requests still open: " + ", ".join(open_reqs)
                           + ". Obtain each document, or close it as Not obtained with a reason")
    if roles is not None:
        from .roles import RolesError, require
        try:
            who = approver or rec["sign_off"]["approver"]
            require(roles, "approver", who)
            if rec["sign_off"].get("reviewer") == who and not roles.get("one_person_review"):
                raise SignOffError("the reviewer and approver are the same person; this is allowed only when "
                                   "the roles file sets one_person_review to true (small teams)")
            second = second_approver or rec["sign_off"].get("second_approver")
            if rec["tiering"]["tier"] == "Critical" and second:
                require(roles, "second_approver", second)
                if second == (approver or rec["sign_off"]["approver"]):
                    raise SignOffError("the second approver must be a different person from the approver")
        except RolesError as e:
            raise SignOffError(str(e)) from e
    rec = copy.deepcopy(rec)
    rec["sign_off"]["checklist"] = checklist(rec, recommendation)
    missing = missing_steps(rec, recommendation)
    if missing:
        raise SignOffError("steps not done: " + ", ".join(missing))
    age = screening_age_days(rec, today)
    if age is None or age > SCREENING_MAX_AGE_DAYS:
        raise SignOffError(f"screening is {'missing' if age is None else f'{age} days old'}; "
                           f"rerun it (limit {SCREENING_MAX_AGE_DAYS} days)")
    engine_says = {"Approve": "Approve", "Approve with conditions": "Approve with conditions",
                   "Reject or escalate": "Reject", "Reject: prohibited party": "Reject"}.get(recommendation)
    override = decision != engine_says
    if recommendation == "Reject: prohibited party" and decision != "Reject" and not (legal_advice or "").strip():
        raise SignOffError("overriding a prohibited-party Reject needs written legal advice (legal_advice)")
    if rec["tiering"]["tier"] == "Critical" and not (second_approver or rec["sign_off"].get("second_approver")):
        raise SignOffError("Critical tier needs a named second approver")
    so = rec["sign_off"]
    if approver:
        so["approver"] = approver
    if second_approver:
        so["second_approver"] = second_approver
    if legal_advice:
        so["legal_advice"] = legal_advice
    so.update(decision=decision, reason=reason, override=override, decision_date=today.isoformat())
    so["one_person_review"] = so.get("reviewer") == so["approver"]
    so.setdefault("review_date", today.isoformat())
    so["based_on"] = {"report_version": rec["report_version"], "recommendation": recommendation,
                      "tier": rec["tiering"]["tier"], **({"residual_risk": residual_risk} if residual_risk else {})}
    return rec


def reconcile(rec: dict, recommendation: str, residual_risk: str | None) -> tuple[dict, bool]:
    """After a rerun: if what was signed changed, reset sign-off. Returns (record, was_reset)."""
    so = rec["sign_off"]
    base = so.get("based_on")
    if so.get("decision", "Pending") == "Pending" or not base:
        return rec, False
    now = {"recommendation": recommendation, "tier": rec["tiering"]["tier"]}
    if residual_risk:
        now["residual_risk"] = residual_risk
    if all(base.get(k) == v for k, v in now.items()):
        return rec, False
    rec = copy.deepcopy(rec)
    rec.setdefault("sign_off_history", []).append(rec["sign_off"])
    major, minor = rec["report_version"].split(".")
    rec["report_version"] = f"{major}.{int(minor) + 1}"
    rec["sign_off"] = {"reviewer": so["reviewer"], "approver": so["approver"], "decision": "Pending"}
    return rec, True

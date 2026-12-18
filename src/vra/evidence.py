"""Evidence requests: access a trust center, have a named person accept any NDA,
and store each document with its fingerprint so quotes can be checked against it.

The engine never accepts an NDA. A named nda_signer accepts it outside the
engine, then records who signed, when, and the signed copy.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import shutil
from pathlib import Path

from .roles import require

ACCESS = ("Public", "Sign-in", "NDA")
TYPES = ("SOC 2 Type II", "SOC 2 Type I", "ISO 27001 certificate", "Statement of Applicability",
         "Pen test summary", "Policy", "Insurance certificate", "Questionnaire", "Bridge letter",
         "FedRAMP authorization", "PCI DSS attestation", "Other")


class EvidenceError(ValueError):
    pass


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _req(rec: dict, request_id: str) -> dict:
    for r in rec.get("evidence_requests", []):
        if r["request_id"] == request_id:
            return r
    raise EvidenceError(f"no request {request_id}")


def open_requests(rec: dict) -> list[dict]:
    return [r for r in rec.get("evidence_requests", []) if r["status"] == "Open"]


def add_request(rec: dict, *, document: str, access: str, source_url: str | None = None) -> tuple[dict, str]:
    if access not in ACCESS:
        raise EvidenceError(f"access must be one of {', '.join(ACCESS)}")
    rec = copy.deepcopy(rec)
    reqs = rec.setdefault("evidence_requests", [])
    rid = f"REQ-{len(reqs) + 1:02d}"
    r = {"request_id": rid, "document": document, "access": access, "status": "Open", "opened_at": _now()}
    if source_url:
        r["source_url"] = source_url
    reqs.append(r)
    return rec, rid


def _store(src: Path, folder: Path, name: str) -> str:
    dest = folder / "evidence" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    return str(dest.relative_to(folder)).replace("\\", "/")


def record_nda(rec: dict, folder: Path, *, request_ids: list[str], signed_by: str, signed_on: str,
               signed_copy: Path, roles: dict, expires: str | None = None) -> dict:
    """Record an NDA that a named nda_signer accepted. Never accepts one itself."""
    require(roles, "nda_signer", signed_by)
    signed_copy = Path(signed_copy)
    if not signed_copy.is_file():
        raise EvidenceError(f"signed NDA copy not found: {signed_copy}")
    rec = copy.deepcopy(rec)
    stored = _store(signed_copy, Path(folder), f"NDA-{signed_on}-{signed_copy.name}")
    nda = {"signed_by": signed_by, "signed_on": signed_on, "file": stored, "sha256": sha256(signed_copy)}
    if expires:
        nda["expires"] = expires
    for rid in request_ids:
        r = _req(rec, rid)
        if r["access"] != "NDA":
            raise EvidenceError(f"{rid} does not need an NDA (access {r['access']})")
        r["nda"] = nda
    return rec


def add_file(rec: dict, folder: Path, *, file: Path, doc_type: str, added_by: str, roles: dict,
             request_id: str | None = None, period_start: str | None = None,
             period_end: str | None = None, name: str | None = None,
             scope: str | None = None, covers_service: bool | None = None) -> tuple[dict, str]:
    """Store a document in the assessment folder and add it to the record.

    An independent audit (SOC 2, ISO 27001, FedRAMP, PCI DSS) must state its scope and
    whether it covers the service we use: a narrow audit is not accepted as covering everything.
    """
    require(roles, "assessor", added_by)
    if doc_type not in TYPES:
        raise EvidenceError(f"type must be one of: {', '.join(TYPES)}")
    file = Path(file)
    if not file.is_file():
        raise EvidenceError(f"file not found: {file}")
    rec = copy.deepcopy(rec)
    nda = False
    if request_id:
        r = _req(rec, request_id)
        if r["access"] == "NDA" and "nda" not in r:
            raise EvidenceError(f"{request_id} is behind an NDA: record the signed NDA first (vra evidence nda)")
        nda = r["access"] == "NDA"
    if doc_type in AUDIT_TYPES and (not (scope or "").strip() or covers_service is None):
        raise EvidenceError(f"a {doc_type} needs its scope (--scope) and whether it covers the service "
                            f"in scope (--covers-service yes|no)"
                            + (". PCI DSS covers card-payment systems only." if doc_type.startswith("PCI") else ""))
    ev = rec.setdefault("evidence", [])
    eid = f"E{len(ev) + 1:02d}"
    item = {"evidence_id": eid, "name": name or file.stem, "type": doc_type, "sha256": sha256(file),
            "nda": nda, "file": _store(file, Path(folder), f"{eid}-{file.name}"),
            "added_by": added_by, "added_at": _now()}
    if request_id:
        item["request_id"] = request_id
    if period_start:
        item["period_start"] = period_start
    if period_end:
        item["period_end"] = period_end
    if scope:
        item["scope"] = scope
    if covers_service is not None:
        item["covers_service"] = covers_service
    ev.append(item)
    if request_id:
        r = _req(rec, request_id)
        r.setdefault("evidence_ids", []).append(eid)
        r["status"], r["closed_at"], r["closed_by"] = "Obtained", _now(), added_by
    return rec, eid


def not_obtained(rec: dict, *, request_id: str, reason: str, closed_by: str, roles: dict) -> dict:
    require(roles, "assessor", closed_by)
    if not reason.strip():
        raise EvidenceError("a reason is required when a document is not obtained")
    rec = copy.deepcopy(rec)
    r = _req(rec, request_id)
    r.update(status="Not obtained", reason=reason, closed_at=_now(), closed_by=closed_by)
    return rec


def verify_files(rec: dict, folder: Path) -> list[str]:
    """Check every stored file still matches its fingerprint."""
    bad = []
    for e in rec.get("evidence", []):
        if "file" in e:
            p = Path(folder) / e["file"]
            if not p.is_file() or sha256(p) != e["sha256"]:
                bad.append(e["evidence_id"])
    return bad


# Independent audits that count (Bill, 2026-12-18): SOC 2, ISO 27001, FedRAMP, PCI DSS.
# PCI DSS covers card-payment systems only; the report states each audit's scope.
AUDIT_TYPES = ("SOC 2 Type II", "SOC 2 Type I", "ISO 27001 certificate",
               "FedRAMP authorization", "PCI DSS attestation")
FLAG_TIERS = ("Moderate", "High", "Critical")
AUDIT_QUESTION = "GOV-02"  # independent audit (SOC 2 or ISO 27001) in the last 12 months
NO_AUDIT_FLAG = "No independent security audit is available for this vendor."  # board wording


def set_trust_center(rec: dict, *, found: bool, url: str | None = None,
                     documents_listed: list[str] | None = None) -> dict:
    rec = copy.deepcopy(rec)
    tc = {"found": found, "checked_at": _now()}
    if url:
        tc["url"] = url
    if documents_listed is not None:
        tc["documents_listed"] = documents_listed
    rec["trust_center"] = tc
    return rec


def audit_reports_available(rec: dict) -> list[str]:
    """SOC 2 or ISO 27001 reports that the trust center lists, that were obtained,
    or that the audit question confirms with audit evidence or a live check."""
    listed = set(rec.get("trust_center", {}).get("documents_listed", []))
    stored = {e["type"] for e in rec.get("evidence", []) if e.get("covers_service", True)}
    found = sorted((listed | stored) & set(AUDIT_TYPES))
    for a in rec.get("answers", []):
        if (a["question_id"] == AUDIT_QUESTION and a["answer"] in ("Yes", "Partial")
                and a["label"] in ("Audit evidence", "Verified")):
            found.append(f"{AUDIT_QUESTION} answered {a['answer']} ({a['label']})")
    return found


def audit_evidence(rec: dict) -> list[dict]:
    return [e for e in rec.get("evidence", []) if e["type"] in AUDIT_TYPES]


def audits_needing_scope_check(rec: dict) -> bool:
    """True when the approver must confirm audit scope."""
    return bool(audit_evidence(rec) or any(
        x in AUDIT_TYPES for x in rec.get("trust_center", {}).get("documents_listed", []))
        or any(a["question_id"] == AUDIT_QUESTION and a["answer"] in ("Yes", "Partial")
               and a["label"] in ("Audit evidence", "Verified") for a in rec.get("answers", [])))


def no_audit_flag(rec: dict) -> str | None:
    """Board flag (decided 2026-12-18): Moderate tier and above, no SOC 2, ISO 27001,
    FedRAMP or PCI DSS audit found or obtained, whether or not the vendor has a trust center.
    Low tier is not flagged on the brief; the gap shows in the full report."""
    if rec["tiering"]["tier"] in FLAG_TIERS and not audit_reports_available(rec):
        return NO_AUDIT_FLAG
    return None

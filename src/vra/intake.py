"""Create a new draft assessment record from intake answers."""
from __future__ import annotations

import datetime as dt
import uuid

from . import SCHEMA_VERSION
from .tiering import FACTORS, QUESTION_SET, tier

QUESTION_SET_VERSION = "1.1-draft"


def new_record(*, vendor: str, service: str, factors: dict[str, int], tenant_id: str,
               domain: str | None = None, legal_entity: str | None = None,
               government_data: bool = False, reasons: dict[str, str] | None = None,
               reviewer: str = "Bill Davis", approver: str = "Bill Davis (testing only)",
               today: dt.date | None = None) -> dict:
    today = today or dt.date.today()
    reasons = reasons or {}
    total, t = tier(factors, government_data)
    v = {"name": vendor, "service_in_scope": service}
    if domain:
        v["domain"] = domain
    if legal_entity:
        v["legal_entity"] = legal_entity
    return {
        "schema_version": SCHEMA_VERSION,
        "assessment_id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "report_version": "1.0",
        "assessment_date": today.isoformat(),
        "vendor": v,
        "tiering": {
            "factors": {f: ({"score": factors[f], "reason": reasons[f]} if f in reasons
                            else {"score": factors[f]}) for f in FACTORS},
            "government_data": government_data,
            "total": total,
            "tier": t,
        },
        "question_set": {"version": QUESTION_SET_VERSION, "set": QUESTION_SET[t]},
        "sign_off": {"reviewer": reviewer, "approver": approver, "decision": "Pending"},
    }

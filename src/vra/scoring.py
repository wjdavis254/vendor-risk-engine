"""Scoring, method v1.2. A line-for-line port of Vendor Assessment Scoring v1.2.xlsx.

Per question (Answers sheet):
  in scope     Recon questions always; otherwise by the question set (Baseline < Core < Full).
  value        Yes 1, Partial 0.5, No 0; a Contradicted label scores 0.
  confidence   by evidence label (Settings).
  tested wt    weight, if in scope, answered, not Not applicable, and label not Not tested.
  points       weight x value x confidence, for tested questions.
  scope wt     weight, if in scope and not Not applicable.
Score = round(100 x points / tested weight); coverage = tested weight / scope weight.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from functools import lru_cache
from importlib import resources

SETS = {"Baseline": {"Baseline"}, "Core": {"Baseline", "Core"},
        "Full": {"Baseline", "Core", "Full"}}
BANDS = ("Strong", "Adequate", "Weak", "Poor")


@dataclass(frozen=True)
class Settings:
    """Settings sheet defaults, v1.2. Change values here, never in the formulas."""
    version: str = "v1.2 defaults"
    confidence: dict = field(default_factory=lambda: {
        "Verified": 1.0, "Audit evidence": 0.9, "Contract commitment": 0.7,
        "Third-party record": 0.7, "Vendor claim": 0.5, "Contradicted": 1.0, "Not tested": 0.0})
    answer_value: dict = field(default_factory=lambda: {"Yes": 1.0, "Partial": 0.5, "No": 0.0})
    strong: int = 80
    adequate: int = 60
    weak: int = 40
    coverage_no_cap: float = 0.8
    coverage_adequate_cap: float = 0.6
    high_findings_reject: int = 2
    matrix: dict = field(default_factory=lambda: {
        "Critical": ("Low", "Moderate", "High", "Critical"),
        "High": ("Low", "Moderate", "High", "High"),
        "Moderate": ("Low", "Low", "Moderate", "High"),
        "Low": ("Low", "Low", "Moderate", "Moderate")})


def excel_round(x: float) -> int:
    """Excel ROUND(x, 0): halves round away from zero (Python's round() does not)."""
    return int(Decimal(repr(x)).quantize(Decimal(1), rounding=ROUND_HALF_UP))


@lru_cache(maxsize=1)
def questions() -> dict[str, dict]:
    text = resources.files("vra.schemas").joinpath("question-set-1.1.json").read_text(encoding="utf-8")
    return {q["id"]: q for q in json.loads(text)["questions"]}


def domain_order() -> list[str]:
    seen: list[str] = []
    for q in questions().values():
        if q["domain"] not in seen:
            seen.append(q["domain"])
    return seen


def in_scope(q: dict, question_set: str) -> bool:
    return q["set"] == "Recon" or q["set"] in SETS[question_set]


@dataclass
class Result:
    raw: int | None
    coverage: float | None
    capped: int | None
    band: str | None
    residual_risk: str | None
    key_controls_contradicted: int
    not_tested: list[str]
    domains: list[dict]
    open_critical: int
    open_high: int
    high_agreed_fix: int
    prohibited: bool
    recommendation: str

    def score_object(self, settings: Settings) -> dict:
        """The record's `score` object (schema 1.3.0)."""
        return {"raw": float(self.raw), "coverage": round(self.coverage, 4),
                "capped": float(self.capped), "band": self.band,
                "residual_risk": self.residual_risk,
                "key_controls_contradicted": self.key_controls_contradicted,
                "not_tested": self.not_tested, "domains": self.domains,
                "settings_version": settings.version}


def score(record: dict, settings: Settings = Settings()) -> Result:
    qs = questions()
    qset = record["question_set"]["set"]
    tier = record.get("tiering", {}).get("tier")
    by_domain = {d: [0.0, 0.0, 0.0] for d in domain_order()}  # tested, scope, points
    contradicted, not_tested = 0, []

    for a in record.get("answers", []):
        q = qs.get(a["question_id"])
        if q is None:
            raise ValueError(f"unknown question {a['question_id']}")
        if not in_scope(q, qset):
            continue
        ans, label, w = a["answer"], a["label"], q["weight"]
        tested = ans not in ("", "Not applicable") and label not in ("", "Not tested")
        if tested and ans == "No answer":
            raise ValueError(f"{a['question_id']}: 'No answer' must carry the label Not tested")
        value = 0.0 if label == "Contradicted" else settings.answer_value.get(ans, 0.0)
        d = by_domain[q["domain"]]
        if tested:
            d[0] += w
            d[2] += w * value * settings.confidence.get(label, 0.0)
        elif ans != "Not applicable":
            not_tested.append(a["question_id"])
        if ans != "Not applicable":
            d[1] += w
        if q["key_control"] and label == "Contradicted":
            contradicted += 1

    domains = [{"domain": k, "score": excel_round(100 * p / t) if t else None,
                "coverage": (t / s) if s else None} for k, (t, s, p) in by_domain.items()]
    tested_w = sum(v[0] for v in by_domain.values())
    scope_w = sum(v[1] for v in by_domain.values())
    points = sum(v[2] for v in by_domain.values())
    raw = excel_round(100 * points / tested_w) if tested_w else None
    coverage = tested_w / scope_w if scope_w else None

    capped = band = residual = None
    if raw is not None:
        if coverage < settings.coverage_adequate_cap:
            capped = min(raw, settings.adequate - 1)
        elif coverage < settings.coverage_no_cap:
            capped = min(raw, settings.strong - 1)
        else:
            capped = raw
        band = ("Strong" if capped >= settings.strong else "Adequate" if capped >= settings.adequate
                else "Weak" if capped >= settings.weak else "Poor")
        if tier in settings.matrix:
            residual = settings.matrix[tier][BANDS.index(band)]

    findings = record.get("findings", [])
    open_critical = sum(f["severity"] == "Critical" and f["status"] != "Closed" for f in findings)
    open_high = sum(f["severity"] == "High" and f["status"] == "Open" for f in findings)
    high_fix = sum(f["severity"] == "High" and f["status"] == "Agreed fix" for f in findings)
    prohibited = bool(record.get("screening", {}).get("hit", False))

    if prohibited:
        rec = "Reject: prohibited party"
    elif residual is None:
        rec = "Not enough data"
    elif (residual in ("High", "Critical") or contradicted > 0 or open_critical > 0
          or open_high >= settings.high_findings_reject):
        rec = "Reject or escalate"
    elif (residual == "Moderate" or open_high > 0 or high_fix > 0
          or coverage < settings.coverage_adequate_cap):
        rec = "Approve with conditions"
    else:
        rec = "Approve"

    return Result(raw, coverage, capped, band, residual, contradicted, not_tested, domains,
                  open_critical, open_high, high_fix, prohibited, rec)

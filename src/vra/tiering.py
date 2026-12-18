"""Vendor tiering, method v1.2.

Six factors scored 0-3 (total 0-18):
- Critical if total >= 14, or regulatory = 3, or data = 3 with government data.
- High if total >= 10, or data, access or location = 3.
  Location 3 = a U.S. foreign adversary country under 15 CFR 791.4.
- Moderate if total >= 6, otherwise Low.
"""
from __future__ import annotations

FACTORS = ("data", "access", "criticality", "regulatory", "replaceability", "location")
QUESTION_SET = {"Low": "Baseline", "Moderate": "Core", "High": "Full", "Critical": "Full"}


def tier(scores: dict[str, int], government_data: bool = False) -> tuple[int, str]:
    missing = [f for f in FACTORS if f not in scores]
    if missing:
        raise ValueError(f"missing tier factors: {', '.join(missing)}")
    for f in FACTORS:
        if scores[f] not in (0, 1, 2, 3):
            raise ValueError(f"factor {f} must be 0-3, got {scores[f]!r}")
    total = sum(scores[f] for f in FACTORS)
    if total >= 14 or scores["regulatory"] == 3 or (scores["data"] == 3 and government_data):
        return total, "Critical"
    if total >= 10 or 3 in (scores["data"], scores["access"], scores["location"]):
        return total, "High"
    if total >= 6:
        return total, "Moderate"
    return total, "Low"

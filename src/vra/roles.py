"""Named people for every role. Each installation must name them before use.

The roles file is JSON. Default location: %APPDATA%\\vra\\roles.json on Windows,
~/.config/vra/roles.json elsewhere; override with VRA_ROLES or --roles.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROLES = {
    "assessor": "Runs assessments: intake, recon, evidence requests, uploads.",
    "reviewer": "Checks the assessor's work before it goes to the approver.",
    "approver": "Decides Approve, Approve with conditions, or Reject.",
    "second_approver": "Also decides for Critical-tier vendors; must be a different person from the approver.",
    "nda_signer": "Authorized to accept a vendor NDA for the organization (often legal or procurement).",
    "sharepoint_admin": "Global admin who grants the engine write access to the one SharePoint site.",
    "site_owner": "Owns the Third-Party Risk SharePoint site and its reader groups.",
}


class RolesError(ValueError):
    pass


def default_path() -> Path:
    if os.environ.get("VRA_ROLES"):
        return Path(os.environ["VRA_ROLES"])
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "vra" / "roles.json"
    return Path.home() / ".config" / "vra" / "roles.json"


def template() -> dict:
    return {"organization": "", "tenant_id": "",
            "one_person_review": False,
            "roles": {r: [] for r in ROLES},
            "_help": {**{r: d for r, d in ROLES.items()},
                      "one_person_review": "Set true only in small teams where one person must assess, review and "
                                           "approve. Reports and board briefs then say so."}}


def problems(cfg: dict) -> list[str]:
    out = []
    if not cfg.get("organization"):
        out.append("organization is not named")
    roles = cfg.get("roles", {})
    for r in ROLES:
        names = [n for n in roles.get(r, []) if str(n).strip()]
        if not names:
            out.append(f"role '{r}' has nobody named ({ROLES[r]})")
    return out


def load(path: Path | None = None) -> dict:
    p = Path(path) if path else default_path()
    if not p.exists():
        raise RolesError(f"no roles file at {p}. Run 'vra init' and name everyone (see INSTALL.md).")
    cfg = json.loads(p.read_text(encoding="utf-8"))
    bad = problems(cfg)
    if bad:
        raise RolesError(f"roles file {p} is incomplete:\n  " + "\n  ".join(bad))
    return cfg


def require(cfg: dict, role: str, person: str) -> None:
    if person not in cfg["roles"].get(role, []):
        named = ", ".join(cfg["roles"].get(role, [])) or "nobody"
        raise RolesError(f"{person} is not named as {role} (named: {named})")

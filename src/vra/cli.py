"""Command line: vra <command>."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, record
from .intake import new_record
from .tiering import FACTORS


def _new(a: argparse.Namespace) -> int:
    factors = {f: getattr(a, f) for f in FACTORS}
    rec = new_record(vendor=a.vendor, service=a.service, factors=factors, tenant_id=a.tenant,
                     domain=a.domain, government_data=a.government_data)
    errs = record.errors(rec, draft=True)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 2
    out = Path(a.out) if a.out else Path("assessments") / a.vendor / "record.json"
    record.save(rec, out)
    t = rec["tiering"]
    print(f"{a.vendor}: tier {t['tier']} ({t['total']}/18), question set "
          f"{rec['question_set']['set']}. Draft saved to {out}")
    return 0


def _validate(a: argparse.Namespace) -> int:
    errs = record.errors(record.load(Path(a.path)), draft=a.draft)
    if errs:
        print("\n".join(errs))
        return 1
    print("valid" + (" (draft)" if a.draft else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vra", description="Vendor Risk Assessment Engine")
    p.add_argument("--version", action="version", version=f"vra {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("new", help="start a draft assessment record")
    n.add_argument("vendor")
    n.add_argument("--service", required=True, help="service in scope")
    n.add_argument("--domain", help="service domain for recon (where users sign in)")
    n.add_argument("--tenant", default="bill-test", help="tenant id")
    for f in FACTORS:
        n.add_argument(f"--{f}", type=int, required=True, choices=range(4), help=f"{f} factor 0-3")
    n.add_argument("--government-data", action="store_true")
    n.add_argument("--out", help="output path (default assessments/<vendor>/record.json)")
    n.set_defaults(func=_new)

    v = sub.add_parser("validate", help="check a record against schema 1.2.0")
    v.add_argument("path")
    v.add_argument("--draft", action="store_true", help="allow a record with no score yet")
    v.set_defaults(func=_validate)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())

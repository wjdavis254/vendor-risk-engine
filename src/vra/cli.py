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


def _score(a: argparse.Namespace) -> int:
    from .scoring import Settings, score
    path = Path(a.path)
    rec = record.load(path)
    settings = Settings()
    r = score(rec, settings)
    print(f"Score {r.raw} raw, {r.capped} after cap, coverage {r.coverage:.0%}, band {r.band}, "
          f"residual {r.residual_risk}. Recommendation: {r.recommendation}")
    if a.write:
        if r.recommendation == "Not enough data":
            print("Not written: the record has no tier or no tested answers.", file=sys.stderr)
            return 1
        rec["score"] = r.score_object(settings)
        rec["recommendation"] = r.recommendation
        record.save(rec, path)
        print(f"Written to {path}")
    return 0


def _report(a: argparse.Namespace) -> int:
    from .report import write_all
    path = Path(a.path)
    out = write_all(record.load(path), Path(a.outdir) if a.outdir else path.parent)
    for kind, p in out.items():
        print(f"{kind}: {p}")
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

    s = sub.add_parser("score", help="score a record (method v1.2)")
    s.add_argument("path")
    s.add_argument("--write", action="store_true", help="save score and recommendation into the record")
    s.set_defaults(func=_score)

    r = sub.add_parser("report", help="write the Word report, scoring workbook and JSON record")
    r.add_argument("path")
    r.add_argument("--outdir", help="folder for the three files (default: next to the record)")
    r.set_defaults(func=_report)

    v = sub.add_parser("validate", help="check a record against schema 1.2.1")
    v.add_argument("path")
    v.add_argument("--draft", action="store_true", help="allow a record with no score yet")
    v.set_defaults(func=_validate)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())

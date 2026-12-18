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
    out = write_all(record.load(path), Path(a.outdir) if a.outdir else path.parent, pdf=not a.no_pdf)
    reset = out.pop("signoff_reset")
    for kind, p in out.items():
        print(f"{kind}: {p}")
    if reset:
        print("SIGN-OFF RESET: the recommendation, tier or residual risk changed since it was signed. "
              "The report version went up and the approver must sign again (vra signoff).")
    return 0


def _roles(a: argparse.Namespace):
    from .roles import RolesError, load
    try:
        return load(Path(a.roles) if a.roles else None)
    except RolesError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return None


def _init(a: argparse.Namespace) -> int:
    import json
    from .roles import default_path, load, problems, template, RolesError
    p = Path(a.roles) if a.roles else default_path()
    if a.check:
        try:
            cfg = load(p)
        except RolesError as e:
            print(e)
            return 1
        print(f"Roles file {p} is complete for {cfg['organization']}:")
        for r, names in cfg["roles"].items():
            print(f"  {r}: {', '.join(names)}")
        return 0
    if p.exists():
        print(f"{p} already exists. Edit it, then run vra init --check.")
        return 1
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(template(), indent=2) + "\n", encoding="utf-8")
    print(f"Created {p}. Name the organization and at least one person for every role, "
          f"then run vra init --check. Open items:")
    for x in problems(template()):
        print(f"  - {x}")
    return 0


def _evidence(a: argparse.Namespace) -> int:
    from . import evidence as ev
    from .roles import RolesError
    path = Path(a.path)
    rec, folder = record.load(path), path.parent
    try:
        if a.ev_cmd == "trust-center":
            rec = ev.set_trust_center(rec, found=not a.none, url=a.url,
                                      documents_listed=a.lists if a.lists is not None else None)
            flag = ev.no_audit_flag(rec)
            print("Trust center: " + ("none found" if a.none else a.url or "found")
                  + (f"\nFLAG for the board brief: {flag}" if flag else ""))
        elif a.ev_cmd == "request":
            rec, rid = ev.add_request(rec, document=a.document, access=a.access, source_url=a.url)
            print(f"{rid} opened: {a.document} ({a.access})")
        elif a.ev_cmd == "list":
            pass
        else:
            roles = _roles(a)
            if roles is None:
                return 1
            if a.ev_cmd == "nda":
                rec = ev.record_nda(rec, folder, request_ids=a.request, signed_by=a.signed_by,
                                    signed_on=a.signed_on, signed_copy=Path(a.copy), roles=roles,
                                    expires=a.expires)
                print(f"NDA recorded for {', '.join(a.request)}, signed by {a.signed_by}")
            elif a.ev_cmd == "add":
                rec, eid = ev.add_file(rec, folder, file=Path(a.file), doc_type=a.type, added_by=a.by,
                                       roles=roles, request_id=a.request, period_start=a.period_start,
                                       period_end=a.period_end, name=a.name, scope=a.scope,
                                       covers_service=None if a.covers_service is None
                                       else a.covers_service == "yes")
                print(f"{eid} stored" + (f"; {a.request} obtained" if a.request else ""))
            elif a.ev_cmd == "not-obtained":
                rec = ev.not_obtained(rec, request_id=a.request, reason=a.reason, closed_by=a.by, roles=roles)
                print(f"{a.request} closed as Not obtained")
    except (ev.EvidenceError, RolesError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 1
    record.save(rec, path)
    for q in rec.get("evidence_requests", []):
        print(f"  {q['request_id']} [{q['status']}] {q['document']} ({q['access']})"
              + (f" - {q.get('reason')}" if q["status"] == "Not obtained" else ""))
    bad = ev.verify_files(rec, folder)
    if bad:
        print(f"WARNING: stored files changed or missing: {', '.join(bad)}")
    return 0


def _signoff(a: argparse.Namespace) -> int:
    from .signoff import SignOffError, checklist, decide, is_signed, tick
    path = Path(a.path)
    rec = record.load(path)
    roles = _roles(a) if a.decision else None
    if a.decision and roles is None:
        return 1
    if "recommendation" not in rec:
        print("Score the record first (vra report or vra score --write).", file=sys.stderr)
        return 2
    reco, residual = rec["recommendation"], rec.get("score", {}).get("residual_risk")
    steps = list(a.tick or [])
    if a.interactive:
        for c in checklist(rec, reco):
            if c["applies"] and not c["done"]:
                if input(f"{c['text']} Done? [y/N] ").strip().lower() == "y":
                    steps.append(c["step"])
    try:
        if steps:
            rec = tick(rec, steps, reco)
        if a.decision:
            rec = decide(rec, decision=a.decision, reason=a.reason or "", recommendation=reco,
                         residual_risk=residual, approver=a.approver,
                         second_approver=a.second_approver, legal_advice=a.legal_advice, roles=roles)
    except SignOffError as e:
        print(f"Refused: {e}", file=sys.stderr)
        if steps:
            record.save(rec, path)
        return 1
    if steps or a.decision:
        record.save(rec, path)
    print(f"Engine recommendation: {reco}")
    for c in checklist(rec, reco):
        mark = "x" if c["done"] else (" " if c["applies"] else "-")
        print(f"  [{mark}] {c['step']}: {c['text']}" + ("" if c["applies"] else " (not needed)"))
    so = rec["sign_off"]
    print(f"Decision: {so['decision']}" + (" (signed)" if is_signed(rec) else ""))
    if is_signed(rec):
        print("Now run vra report again so the board brief drops its DRAFT mark.")
    return 0


def _validate(a: argparse.Namespace) -> int:
    errs = record.errors(record.load(Path(a.path)), draft=a.draft)
    if errs:
        print("\n".join(errs))
        return 1
    print("valid" + (" (draft)" if a.draft else ""))
    return 0


def _recon(a: argparse.Namespace) -> int:
    import json
    from . import recon
    rec = record.load(Path(a.path)) if a.path else None
    domain = a.domain or (rec or {}).get("vendor", {}).get("domain")
    if not domain:
        print("Give --domain (the service domain, where users sign in) or set vendor.domain.", file=sys.stderr)
        return 2
    res = recon.run(domain, hosts=a.host, site=a.site, mail_domain=a.mail_domain, vendor_domain=a.vendor_domain)
    for rc, (ans, comment) in res.answers.items():
        print(f"{rc}  {ans or 'assessor':8}  {comment}")
    tc = res.trust_center
    print("Trust center (unscored): " + (f"{tc['url']} names {', '.join(tc['documents_listed'] + tc['other']) or 'no audit documents'}"
                                         + (" (gated)" if tc.get("gated") else "") if tc["found"] else "none found"))
    if a.raw:
        Path(a.raw).write_text(json.dumps(res.raw, indent=2, default=str), encoding="utf-8")
        print(f"Raw results: {a.raw}")
    if rec is None or a.dry_run:
        return 0
    new, changes = recon.apply(rec, res)
    errs = record.errors(new, draft=True)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 2
    record.save(new, Path(a.path))
    print("Changes to the record:")
    for c in changes:
        print("  " + c)
    print(f"Saved {a.path}. Run 'vra score --write' and 'vra report' to update the results.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vra", description="Vendor Risk Assessment Engine")
    p.add_argument("--version", action="version", version=f"vra {__version__}")
    p.add_argument("--roles", help="roles file (default: per-user, or VRA_ROLES)")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="create the roles file, or --check it")
    i.add_argument("--check", action="store_true")
    i.set_defaults(func=_init)

    e = sub.add_parser("evidence", help="evidence requests, NDAs and document uploads")
    esub = e.add_subparsers(dest="ev_cmd", required=True)
    er = esub.add_parser("request", help="open a request for a document")
    er.add_argument("path")
    er.add_argument("--document", required=True)
    er.add_argument("--access", required=True, choices=("Public", "Sign-in", "NDA"))
    er.add_argument("--url", help="trust center or source address")
    en = esub.add_parser("nda", help="record an NDA that a named nda_signer accepted")
    en.add_argument("path")
    en.add_argument("--request", action="append", required=True)
    en.add_argument("--signed-by", required=True)
    en.add_argument("--signed-on", required=True, help="YYYY-MM-DD")
    en.add_argument("--copy", required=True, help="the signed NDA file")
    en.add_argument("--expires")
    ea = esub.add_parser("add", help="store a document and add it to the record")
    ea.add_argument("path")
    ea.add_argument("file")
    ea.add_argument("--type", required=True)
    ea.add_argument("--by", required=True, help="assessor adding it")
    ea.add_argument("--request")
    ea.add_argument("--name")
    ea.add_argument("--period-start")
    ea.add_argument("--period-end")
    ea.add_argument("--scope", help="what the audit covers, as its report states (audits only)")
    ea.add_argument("--covers-service", choices=("yes", "no"),
                    help="does the audit cover the service we use? (audits only)")
    eno = esub.add_parser("not-obtained", help="close a request with a reason")
    eno.add_argument("path")
    eno.add_argument("--request", required=True)
    eno.add_argument("--reason", required=True)
    eno.add_argument("--by", required=True)
    et = esub.add_parser("trust-center", help="record whether the vendor has a trust center")
    et.add_argument("path")
    et.add_argument("--url")
    et.add_argument("--lists", action="append", metavar="DOC_TYPE",
                    help="a document type it offers, e.g. 'SOC 2 Type II' (repeat)")
    et.add_argument("--none", action="store_true", help="no trust center found")
    et.set_defaults(func=_evidence)
    el = esub.add_parser("list", help="show requests")
    el.add_argument("path")
    for x in (er, en, ea, eno, el):
        x.set_defaults(func=_evidence)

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
    r.add_argument("--outdir", help="folder for the files (default: next to the record)")
    r.add_argument("--no-pdf", action="store_true", help="skip the board brief PDF")
    r.set_defaults(func=_report)

    so = sub.add_parser("signoff", help="approver checklist and decision")
    so.add_argument("path", help="the scored JSON record")
    so.add_argument("--tick", action="append", metavar="STEP", help="mark a checklist step done")
    so.add_argument("--interactive", action="store_true", help="ask about each open step")
    so.add_argument("--decision", choices=("Approve", "Approve with conditions", "Reject"))
    so.add_argument("--reason")
    so.add_argument("--approver")
    so.add_argument("--second-approver")
    so.add_argument("--legal-advice", help="needed to override a prohibited-party Reject")
    so.set_defaults(func=_signoff)

    rc = sub.add_parser("recon", help="passive outside-in checks RC-01..RC-09 and trust center discovery")
    rc.add_argument("path", nargs="?", help="record to update (omit to just print)")
    rc.add_argument("--domain", help="service domain (where users sign in); default vendor.domain")
    rc.add_argument("--mail-domain", help="domain for SPF, DMARC and MTA-STS (default: --domain)")
    rc.add_argument("--vendor-domain", help="vendor's main domain for the security contact and trust center "
                    "(vendor-wide checks; default: --domain)")
    rc.add_argument("--host", action="append", help="another host for the live certificate check (repeat)")
    rc.add_argument("--site", help="page to load for HTTPS, HSTS and headers (default https://<domain>/)")
    rc.add_argument("--raw", help="also save the raw results as JSON")
    rc.add_argument("--dry-run", action="store_true", help="print only; do not change the record")
    rc.set_defaults(func=_recon)

    v = sub.add_parser("validate", help="check a record against schema 1.4.0")
    v.add_argument("path")
    v.add_argument("--draft", action="store_true", help="allow a record with no score yet")
    v.set_defaults(func=_validate)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())

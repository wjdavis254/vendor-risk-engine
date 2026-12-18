"""Recon worker: passive, read-only outside-in checks (method v1.2, RC-01..RC-09).

Everything here is something any visitor's browser or mail server would do:
DNS lookups over HTTPS, one TLS handshake per host, one normal page load, and
a fetch of public files (security.txt, the MTA-STS policy, a trust center page).
No port scans, no logins, no form posts.

RC-10 (breach history) is not a live check and is left to the assessor.

Network access goes through a ``Net`` object so tests can replace it.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0 Safari/537.36 vra-recon/0.1")
TIMEOUT = 15
HSTS_MIN = 15552000          # 180 days, "6 months or more" in RC-01
CERT_PARTIAL_DAYS = 30        # RC-02
SHORT_LIFETIME_DAYS = 100     # a 90-day certificate (auto-renewed) still counts as Yes
DOH = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
CHECK = "recon"               # source.check prefix
RECON_CHECKS = (              # recon entries this module owns (replaced on rerun)
    "Website TLS and HSTS", "Certificates (live handshake)", "Security headers",
    "security.txt and disclosure", "SPF", "DMARC", "MTA-STS and TLS-RPT", "DNSSEC", "CAA",
    "Mail provider", "Trust center discovery (unscored)")
HEADERS = {
    "frame protection": lambda h: "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", ""),
    "nosniff": lambda h: "nosniff" in h.get("x-content-type-options", "").lower(),
    "referrer policy": lambda h: "referrer-policy" in h,
    # an enforced policy that restricts scripts; frame-ancestors alone or report-only does not count
    "content security policy": lambda h: bool(re.search(r"(default|script)-src", h.get("content-security-policy", ""))),
}
AUDIT_WORDS = {               # trust center text -> document type (schema evidence types)
    "SOC 2 Type II": r"SOC\s*2\s*(Type\s*(II|2)\b)",
    "SOC 2 Type I": r"SOC\s*2\s*Type\s*(I|1)\b(?!I)",
    "ISO 27001 certificate": r"ISO(/IEC)?\s*27001",
    "FedRAMP authorization": r"FedRAMP",
    "PCI DSS attestation": r"PCI[\s-]*DSS",
}
OTHER_DOCS = {"SOC 3": r"SOC\s*3", "Penetration test summary": r"pen(etration)?\s*test",
              "CSA STAR": r"CSA\s*STAR", "ISO 27701": r"ISO(/IEC)?\s*27701"}
TRUST_PLATFORMS = ("safebase.io", "trust.page", "vanta.com", "conveyor.com", "whistic.com",
                   "drata.com", "secureframe.com", "trustcloud.ai", "sprinto.com")
TRUST_LINK = re.compile(r"""<a\b[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
TRUST_TEXT = re.compile(r"trust\s*(center|centre|portal|hub)|security\s*(portal|center)|\btrust\b", re.I)
# a page only counts as a trust center if it calls itself one; a bug bounty or disclosure page does not
TRUST_PAGE = re.compile(r"trust\s*(center|centre|portal|hub)|service\s*trust\s*portal|security\s*(and|&)\s*compliance\s*(center|portal)", re.I)
DISCLOSURE_TEXT = re.compile(r"(vulnerability|responsible|coordinated)\s+disclosure|bug\s*bounty|"
                             r"report\s+a\s+(security\s+)?vulnerability|hackerone|bugcrowd", re.I)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------- network

@dataclass
class Http:
    status: int | None
    headers: dict = field(default_factory=dict)   # lower-case names
    body: str = ""
    url: str = ""
    error: str | None = None


class Net:
    """Real network access. Every call is a read."""

    def doh(self, name: str, rtype: str) -> dict:
        last = None
        for base in DOH:
            q = urllib.parse.urlencode({"name": name, "type": rtype})
            req = urllib.request.Request(f"{base}?{q}", headers={
                "Accept": "application/dns-json", "User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    return json.loads(r.read().decode())
            except Exception as e:  # try the next resolver
                last = e
        raise RuntimeError(f"DNS over HTTPS failed for {name} {rtype}: {last}")

    def tls(self, host: str, port: int = 443) -> dict:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                with ctx.wrap_socket(s, server_hostname=host) as t:
                    c = t.getpeercert()
                    return {"ok": True, "version": t.version(),
                            "not_before": c.get("notBefore"), "not_after": c.get("notAfter"),
                            "issuer": _name(c.get("issuer", ())), "subject": _name(c.get("subject", ()))}
        except ssl.SSLCertVerificationError as e:
            return {"ok": False, "error": f"certificate not valid: {e.verify_message}"}
        except (OSError, ssl.SSLError) as e:
            return {"ok": False, "error": f"no TLS connection: {e}", "unreachable": True}

    def get(self, url: str, max_bytes: int = 400_000) -> Http:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return Http(r.status, {k.lower(): v for k, v in r.headers.items()},
                            r.read(max_bytes).decode("utf-8", "replace"), r.geturl())
        except urllib.error.HTTPError as e:
            return Http(e.code, {k.lower(): v for k, v in e.headers.items()}, "", e.geturl())
        except Exception as e:
            return Http(None, error=str(e), url=url)


def _name(rdn) -> str:
    d = {k: v for part in rdn for k, v in part}
    return d.get("organizationName") or d.get("commonName", "")


def _short(url: str, n: int = 80) -> str:
    """Host and path only, so long sign-in URLs do not reach a report."""
    u = urllib.parse.urlparse(url)
    s = (u.netloc + u.path) if u.netloc else url
    return s if len(s) <= n else s[:n - 1] + "\u2026"


def _on_site(url: str, vendor_domain: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host == vendor_domain or host.endswith("." + vendor_domain) or any(
        host == p or host.endswith("." + p) for p in TRUST_PLATFORMS)


def _cert_date(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------- DNS helpers

def _records(net: Net, name: str, rtype: str) -> tuple[list[str], dict]:
    r = net.doh(name, rtype)
    num = {"A": 1, "MX": 15, "TXT": 16, "CAA": 257, "DS": 43, "CNAME": 5}[rtype]
    vals = [a["data"].strip('"').replace('" "', "") for a in r.get("Answer", []) if a.get("type") == num]
    return vals, r


def _parents(domain: str) -> list[str]:
    parts = domain.strip(".").split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


# ---------------------------------------------------------------- the checks
# Each returns (answer or None, comment, extra). None means the rule could not
# be applied mechanically: the answer is left for the assessor.

def check_spf(net, domain):
    txt, _ = _records(net, domain, "TXT")
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        return "No", "No SPF record", None
    rec = spf[0]
    m = re.search(r"([-~+?])all\b", rec)
    if not m:
        red = re.search(r"redirect=(\S+)", rec)
        if red:
            sub, _ = _records(net, red.group(1), "TXT")
            sub = [t for t in sub if t.lower().startswith("v=spf1")]
            m = re.search(r"([-~+?])all\b", sub[0]) if sub else None
    q = m.group(1) if m else None
    ans = {"-": "Yes", "~": "Partial"}.get(q, "No")
    return ans, rec, None


def check_dmarc(net, domain):
    for d in _parents(domain)[:2]:
        txt, _ = _records(net, f"_dmarc.{d}", "TXT")
        rec = [t for t in txt if t.lower().startswith("v=dmarc1")]
        if rec:
            m = re.search(r"\bp=(\w+)", rec[0], re.I)
            p = (m.group(1).lower() if m else "none")
            ans = {"reject": "Yes", "quarantine": "Partial"}.get(p, "No")
            note = "" if d == domain else f" (from organizational domain {d})"
            return ans, rec[0] + note, None
    return "No", "No DMARC record", None


def check_mta_sts(net, domain):
    txt, _ = _records(net, f"_mta-sts.{domain}", "TXT")
    rpt, _ = _records(net, f"_smtp._tls.{domain}", "TXT")
    rpt_note = "TLS-RPT published" if any(t.lower().startswith("v=tlsrptv1") for t in rpt) else "no TLS-RPT"
    if not any(t.lower().startswith("v=stsv1") for t in txt):
        return "No", f"No _mta-sts record; {rpt_note}", None
    r = net.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", 20_000)
    if r.status != 200:
        return "No", f"_mta-sts record but policy file not served (status {r.status or r.error}); {rpt_note}", None
    m = re.search(r"^mode:\s*(\w+)", r.body, re.M | re.I)
    mode = m.group(1).lower() if m else "none"
    return {"enforce": "Yes", "testing": "Partial"}.get(mode, "No"), f"MTA-STS mode {mode}; {rpt_note}", None


def check_dnssec(net, domain):
    zone = None
    for d in _parents(domain):
        ds, _ = _records(net, d, "DS")
        if ds:
            zone = d
            break
    _, a = _records(net, domain, "A")
    validated = bool(a.get("AD"))
    if zone and validated:
        return "Yes", f"DS record at {zone}; resolver validated the answer (AD flag)", None
    if zone:
        return "No", f"DS record at {zone} but the answer did not validate", None
    return "No", "No DS record (zone not signed)", None


def check_caa(net, domain):
    for d in _parents(domain):
        caa, _ = _records(net, d, "CAA")
        if caa:
            return "Yes", f"CAA at {d}: " + "; ".join(sorted(c.replace('"', '') for c in caa)[:4]), None
    return "No", "No CAA record", None


def check_mx(net, domain):
    mx, _ = _records(net, domain, "MX")
    hosts = sorted(m.split()[-1].rstrip(".") for m in mx)
    return None, ("MX: " + ", ".join(hosts[:4])) if hosts else "No MX record", None


def check_certs(net, hosts, now):
    rows, worst, soonest = [], "Yes", None
    order = {"Yes": 0, "Partial": 1, "No": 2}
    tested = 0
    for h in hosts:
        t = net.tls(h)
        if not t["ok"] and t.get("unreachable"):
            rows.append(f"{h}: not reachable ({t['error']})")
            continue
        tested += 1
        if not t["ok"]:
            rows.append(f"{h}: {t['error']}")
            worst = "No"
            continue
        end, start = _cert_date(t["not_after"]), _cert_date(t["not_before"])
        left = (end - now).days
        life = (end - start).days
        ans = "No" if left < 0 else "Yes" if left > CERT_PARTIAL_DAYS or life <= SHORT_LIFETIME_DAYS else "Partial"
        if order[ans] > order[worst]:
            worst = ans
        if soonest is None or left < soonest[1]:
            soonest = (h, left)
        rows.append(f"{h}: {t['issuer']} to {end.date()} ({left} days left, {life}-day certificate, {t['version']})")
    if not tested:
        return None, "; ".join(rows) or "no hosts", None
    note = "; ".join(rows)
    if soonest:
        note += f". Soonest expiry {soonest[0]} in {soonest[1]} days"
    return worst, note, None


def check_site(net, url):
    """RC-01 and RC-03 from one normal page load."""
    r = net.get(url)
    if r.status is None:
        host = urllib.parse.urlparse(url).hostname
        plain = net.get(f"http://{host}/")
        if plain.status is not None and not plain.url.startswith("https://"):
            return ("No", f"No HTTPS; plain HTTP served at {plain.url}"), ("No", "Headers not checked: no HTTPS"), plain
        return None, None, r
    if not r.url.startswith("https://"):
        return ("No", f"Page ended on plain HTTP: {_short(r.url)}"), None, r
    if r.status >= 400:   # bot wall or error page: its headers may not be the real site's
        note = f" (status {r.status} at {_short(r.url)}: likely a block page, assessor to check in a browser)"
        return (None, "HSTS not judged" + note), (None, "Headers not judged" + note), r
    h = r.headers
    m = re.search(r"max-age=(\d+)", h.get("strict-transport-security", ""), re.I)
    age = int(m.group(1)) if m else 0
    if age >= HSTS_MIN:
        rc01 = ("Yes", f"HTTPS ({_short(r.url)}); HSTS max-age={age} ({age // 86400} days)"
                + ("; includeSubDomains" if "includesubdomains" in h.get("strict-transport-security", "").lower() else ""))
    elif age:
        rc01 = ("Partial", f"HTTPS ({_short(r.url)}); HSTS max-age={age} ({age // 86400} days), under 180 days")
    else:
        rc01 = ("Partial", f"HTTPS ({_short(r.url)}); no HSTS header")
    have = [k for k, f in HEADERS.items() if f(h)]
    n = len(have)
    rc03 = ("Yes" if n == 4 else "Partial" if n >= 2 else "No",
            ("Present: " + ", ".join(have) if have else "None present")
            + (("; missing: " + ", ".join(k for k in HEADERS if k not in have)) if n < 4 else ""))
    return rc01, rc03, r


def check_security_txt(net, domain, home: Http | None):
    for url in (f"https://{domain}/.well-known/security.txt", f"https://www.{domain}/.well-known/security.txt",
                f"https://{domain}/security.txt"):
        r = net.get(url, 50_000)
        if r.status == 200 and "html" not in r.headers.get("content-type", "").lower():
            contact = re.findall(r"^contact:\s*(\S+)", r.body, re.M | re.I)
            if contact:
                exp = re.search(r"^expires:\s*(\S+)", r.body, re.M | re.I)
                policy = re.search(r"^policy:\s*(\S+)", r.body, re.M | re.I)
                general = all(re.search(r"(abuse|support|info|help|contact)@", c, re.I) for c in contact)
                ans = "Partial" if general and not policy else "Yes"
                return ans, f"{_short(url)}: Contact {', '.join(contact[:2])}" + (
                    f"; Policy {_short(policy.group(1))}" if policy else "") + (
                    f"; Expires {exp.group(1)}" if exp else "; no Expires field") + (
                    " (general or abuse contact only)" if ans == "Partial" else ""), r
        if r.status == 200 and r.body:   # served as a web page: look for a disclosure link on it
            for href, text in TRUST_LINK.findall(r.body):
                if DISCLOSURE_TEXT.search(text) or DISCLOSURE_TEXT.search(href):
                    return "Yes", (f"{_short(url)} is a web page, not RFC 9116; it links a disclosure policy: "
                                   f"{_short(urllib.parse.urljoin(r.url or url, href))}"), r
    if home and home.body:
        for href, text in TRUST_LINK.findall(home.body):
            if DISCLOSURE_TEXT.search(text) or DISCLOSURE_TEXT.search(href):
                return "Yes", f"No valid security.txt; disclosure link on home page: {_short(urllib.parse.urljoin(home.url, href))}", None
    seen = ("no disclosure link on the home page" if home and home.status == 200 and home.body
            else f"home page could not be read (status {home.status if home else 'none'}), so links were not checked")
    return None, (f"No valid security.txt; {seen}. "
                  "Assessor to search the site; No if none, Partial if only a general or abuse contact"), None


def discover_trust_center(net, domain, home: Http | None, sectxt: Http | None):
    """Unscored. Finds a trust center and lists the documents it names."""
    cands = [f"https://trust.{domain}/", f"https://servicetrust.{domain}/", f"https://trustcenter.{domain}/"]
    if home and home.body:
        for href, text in TRUST_LINK.findall(home.body):
            plain = re.sub(r"<[^>]+>", " ", text)
            if TRUST_TEXT.search(plain) or any(p in href for p in TRUST_PLATFORMS):
                cands.append(urllib.parse.urljoin(home.url, href))
    cands += [f"https://{domain}/trust",
              f"https://www.{domain}/trust", f"https://www.{domain}/trust-center", f"https://{domain}/trust-center",
              f"https://security.{domain}/", f"https://www.{domain}/security"]
    seen, tried = set(), {}
    for url in cands:
        if url in seen or not url.startswith("https://") or not _on_site(url, domain):
            continue
        seen.add(url)
        r = net.get(url)
        if r.status != 200 or not r.body:
            tried[_short(url)] = str(r.status) if r.status else "no answer: " + (r.error or "")[:60]
            continue
        text = re.sub(r"<[^>]+>", " ", r.body)
        if not (TRUST_PAGE.search(text) and re.search(r"SOC\s*[23]|ISO|complian|certif", text, re.I)):
            tried[_short(url)] = "page has no trust center content (it may need a browser to render)"
            continue
        listed = [k for k, p in AUDIT_WORDS.items() if re.search(p, text, re.I)]
        if "SOC 2 Type II" in listed and "SOC 2 Type I" in listed:
            listed.remove("SOC 2 Type I")
        other = [k for k, p in OTHER_DOCS.items() if re.search(p, text, re.I)]
        gated = bool(re.search(r"request\s+access|non[- ]disclosure|\bNDA\b|sign\s+in\s+to\s+view", text, re.I))
        return {"found": True, "url": r.url, "documents_listed": listed, "other": other, "gated": gated,
                "tried": tried}
    return {"found": False, "tried": tried}


# ---------------------------------------------------------------- run

@dataclass
class ReconResult:
    domain: str
    checked_at: str
    answers: dict           # RC id -> (answer or None, comment)
    entries: list           # recon entries for the record
    trust_center: dict
    raw: dict


def run(domain: str, *, hosts: list[str] | None = None, site: str | None = None,
        mail_domain: str | None = None, vendor_domain: str | None = None, net: Net | None = None,
        now: dt.datetime | None = None) -> ReconResult:
    net = net or Net()
    now = now or dt.datetime.now(dt.timezone.utc)
    at = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    domain = domain.lower().strip(".")
    mail = (mail_domain or domain).lower().strip(".")
    vdom = (vendor_domain or domain).lower().strip(".")   # vendor-wide: security contact, trust center
    hosts = list(dict.fromkeys([domain, f"www.{domain}"] + [h.lower() for h in (hosts or [])]))
    out, entries, raw = {}, [], {}

    def guard(key, fn, *args):
        try:
            return fn(*args)
        except Exception as e:      # a failed check is Not tested, never a guess
            raw[key] = f"error: {e}"
            return None, f"Check could not run: {e}", None

    rc01, rc03, home = (None, None, None)
    try:
        rc01, rc03, home = check_site(net, site or f"https://{domain}/")
    except Exception as e:
        raw["site"] = f"error: {e}"
    out["RC-01"] = rc01 or (None, "Page could not be loaded")
    out["RC-03"] = rc03 or (None, "Page could not be loaded")
    a, c, _ = guard("certs", check_certs, net, hosts, now)
    out["RC-02"] = (a, c)
    vhome = home if vdom == domain else None
    if vdom != domain:
        try:
            vhome = net.get(f"https://{vdom}/")
        except Exception:
            vhome = None
    a, c, sectxt = guard("security.txt", check_security_txt, net, vdom, vhome)
    out["RC-04"] = (a, c)
    for rc, key, fn in (("RC-05", "spf", check_spf), ("RC-06", "dmarc", check_dmarc),
                        ("RC-07", "mta-sts", check_mta_sts)):
        a, c, _ = guard(key, fn, net, mail)
        out[rc] = (a, c)
    for rc, key, fn in (("RC-08", "dnssec", check_dnssec), ("RC-09", "caa", check_caa)):
        a, c, _ = guard(key, fn, net, domain)
        out[rc] = (a, c)
    _, mx, _ = guard("mx", check_mx, net, mail)
    try:
        tc = discover_trust_center(net, vdom, vhome, sectxt)
    except Exception as e:
        tc = {"found": False, "error": str(e)}

    names = {"RC-01": "Website TLS and HSTS", "RC-02": "Certificates (live handshake)",
             "RC-03": "Security headers", "RC-04": "security.txt and disclosure", "RC-05": "SPF",
             "RC-06": "DMARC", "RC-07": "MTA-STS and TLS-RPT", "RC-08": "DNSSEC", "RC-09": "CAA"}
    for rc, name in names.items():
        a, c = out[rc]
        entries.append({"check": name, "result": c, "label": "Verified" if a else "Not tested",
                        "source": f"{CHECK} {rc} on {mail if rc in ('RC-05', 'RC-06', 'RC-07') else vdom if rc == 'RC-04' else domain}",
                        "checked_at": at})
    entries.append({"check": "Mail provider", "result": mx, "label": "Verified",
                    "source": f"{CHECK} MX on {mail}", "checked_at": at})
    if tc["found"]:
        tc_text = (f"Found {tc['url']}; names " + (", ".join(tc["documents_listed"] + tc["other"]) or "no audit documents")
                   + ("; documents gated (sign-in, request or NDA)" if tc["gated"] else "")
                   + ". Assessor to confirm what is offered and request the reports")
    else:
        tried = "; ".join(f"{u} ({s})" for u, s in list(tc.get("tried", {}).items())[:6])
        tc_text = ("Not found automatically (" + (tried or "nothing to try") + "). Trust centers often need a "
                   "browser to render: assessor to search and record the result")
    entries.append({"check": "Trust center discovery (unscored)", "result": tc_text,
                    "label": "Verified" if tc["found"] else "Not tested",
                    "source": f"{CHECK} trust center on {vdom}", "checked_at": at})
    raw.update({"answers": out, "trust_center": tc, "hosts": hosts, "site": site, "mail_domain": mail,
                "vendor_domain": vdom})
    return ReconResult(domain, at, out, entries, tc, raw)


def apply(rec: dict, res: ReconResult, *, keep_trust_center: bool = True) -> tuple[dict, list[str]]:
    """Write recon answers and entries into a record. Returns (record, changes)."""
    rec = copy.deepcopy(rec)
    changes = []
    answers = {a["question_id"]: a for a in rec.get("answers", [])}
    for rc, (ans, comment) in res.answers.items():
        old = answers.get(rc)
        if ans is None:
            if old is None:
                changes.append(f"{rc}: left for the assessor ({comment})")
            else:
                changes.append(f"{rc}: kept {old['answer']} ({old['label']}); recon could not decide: {comment}")
            continue
        new = {"question_id": rc, "answer": ans, "label": "Verified", "vendor_comment": comment,
               "source": {"check": f"{CHECK} {rc}", "checked_at": res.checked_at}}
        if old is None or (old["answer"], old["label"]) != (ans, "Verified"):
            was = f"{old['answer']} ({old['label']})" if old else "unanswered"
            changes.append(f"{rc}: {was} -> {ans} (Verified): {comment}")
        answers[rc] = new
    order = [a["question_id"] for a in rec.get("answers", [])]
    order += [q for q in answers if q not in order]
    rec["answers"] = [answers[q] for q in order]
    mine = set(RECON_CHECKS)
    rec["recon"] = [e for e in rec.get("recon", []) if e["check"] not in mine
                    and not e["check"].startswith(("Certificates", "DNSSEC and CAA", "Website TLS"))] + res.entries
    tc = res.trust_center
    existing = rec.get("trust_center")
    if not tc["found"]:
        changes.append("Trust center: not found automatically; assessor to search and record it "
                       "(vra evidence trust-center)" + ("; kept the assessor's entry" if existing else ""))
    elif existing and keep_trust_center and existing.get("found"):
        changes.append("Trust center: kept the assessor's entry")
    else:
        new_tc = {"found": tc["found"], "checked_at": res.checked_at}
        if tc["found"]:
            new_tc["url"] = tc["url"]
        # documents_listed is left to the assessor (vra evidence trust-center --lists):
        # a word on a web page is not enough to clear the board brief's audit flag.
        rec["trust_center"] = new_tc
        changes.append(f"Trust center: {'found ' + tc['url'] if tc['found'] else 'none found'}")
    rec.setdefault("vendor", {}).setdefault("domain", res.domain)
    return rec, changes

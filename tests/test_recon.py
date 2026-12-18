"""Recon worker tests with a fake network (no live traffic)."""
import datetime as dt
import json
from pathlib import Path

import pytest

from vra import recon, record
from vra.recon import Http

FIX = Path(__file__).parent / "fixtures"
NOW = dt.datetime(2026, 12, 18, 18, 0, tzinfo=dt.timezone.utc)
TYPES = {"A": 1, "MX": 15, "TXT": 16, "CAA": 257, "DS": 43}


def cert(days_left, life=365):
    end = NOW + dt.timedelta(days=days_left)
    start = end - dt.timedelta(days=life)
    f = "%b %d %H:%M:%S %Y GMT"
    return {"ok": True, "version": "TLSv1.3", "not_before": start.strftime(f),
            "not_after": end.strftime(f), "issuer": "Example CA", "subject": "x"}


class FakeNet:
    def __init__(self, dns=None, tls=None, http=None, ad=True):
        self.dns, self.tls_map, self.http, self.ad = dns or {}, tls or {}, http or {}, ad
        self.calls = []

    def doh(self, name, rtype):
        self.calls.append(("dns", name, rtype))
        vals = self.dns.get((name, rtype), [])
        return {"Status": 0, "AD": self.ad,
                "Answer": [{"name": name, "type": TYPES[rtype], "data": v} for v in vals]}

    def tls(self, host, port=443):
        self.calls.append(("tls", host))
        return self.tls_map.get(host, {"ok": False, "error": "no TLS connection", "unreachable": True})

    def get(self, url, max_bytes=0):
        self.calls.append(("get", url))
        return self.http.get(url, Http(404, {}, "", url))


GOOD_HEADERS = {"strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-frame-options": "DENY", "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer", "content-security-policy": "default-src 'self'"}


def good_net():
    d = "example.com"
    return FakeNet(
        dns={(d, "TXT"): ["v=spf1 include:_spf.example.net -all"],
             (f"_dmarc.{d}", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
             (f"_mta-sts.{d}", "TXT"): ["v=STSv1; id=1"],
             (f"_smtp._tls.{d}", "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.com"],
             (d, "DS"): ["12345 13 2 ABCDEF"], (d, "CAA"): ['0 issue "digicert.com"'],
             (d, "MX"): ["10 mx1.example.net."], (d, "A"): ["192.0.2.1"]},
        tls={d: cert(200), f"www.{d}": cert(200)},
        http={f"https://{d}/": Http(200, GOOD_HEADERS,
                                    '<a href="/trust">Trust Center</a>', f"https://www.{d}/"),
              f"https://mta-sts.{d}/.well-known/mta-sts.txt": Http(200, {}, "version: STSv1\nmode: enforce\n", ""),
              f"https://{d}/.well-known/security.txt": Http(200, {"content-type": "text/plain"},
                                                             "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n", ""),
              "https://www.example.com/trust": Http(200, {}, "<h1>Trust Center</h1> SOC 2 Type II report and ISO/IEC 27001 "
                                                    "certificate. Request access (NDA required).", "https://www.example.com/trust")})


def test_all_good():
    r = recon.run("example.com", net=good_net(), now=NOW)
    assert {k: v[0] for k, v in r.answers.items()} == {f"RC-0{i}": "Yes" for i in range(1, 10)}
    assert r.trust_center["found"] and r.trust_center["gated"]
    assert r.trust_center["documents_listed"] == ["SOC 2 Type II", "ISO 27001 certificate"]
    assert all(e["label"] == "Verified" for e in r.entries)


def test_weak_mail_and_dns():
    n = good_net()
    n.dns[("example.com", "TXT")] = ["v=spf1 include:x ~all"]
    n.dns[("_dmarc.example.com", "TXT")] = ["v=DMARC1; p=none"]
    n.dns[("_mta-sts.example.com", "TXT")] = []
    n.dns[("example.com", "DS")] = []
    n.dns[("example.com", "CAA")] = []
    r = recon.run("example.com", net=n, now=NOW)
    a = {k: v[0] for k, v in r.answers.items()}
    assert (a["RC-05"], a["RC-06"], a["RC-07"], a["RC-08"], a["RC-09"]) == ("Partial", "No", "No", "No", "No")


def test_dmarc_from_org_domain_and_caa_from_parent():
    n = good_net()
    d = "login.example.com"
    n.dns[(d, "TXT")] = ["v=spf1 -all"]
    n.tls_map[d] = cert(200)
    n.http[f"https://{d}/"] = n.http["https://example.com/"]
    r = recon.run(d, net=n, now=NOW)
    assert r.answers["RC-06"][0] == "Yes" and "organizational domain example.com" in r.answers["RC-06"][1]
    assert r.answers["RC-09"][0] == "Yes" and "CAA at example.com" in r.answers["RC-09"][1]
    assert r.answers["RC-08"][0] == "Yes"


def test_hsts_and_headers_partial():
    n = good_net()
    n.http["https://example.com/"] = Http(200, {"strict-transport-security": "max-age=86400",
                                                "x-content-type-options": "nosniff",
                                                "referrer-policy": "strict-origin"}, "", "https://example.com/")
    r = recon.run("example.com", net=n, now=NOW)
    assert r.answers["RC-01"][0] == "Partial" and "under 180 days" in r.answers["RC-01"][1]
    assert r.answers["RC-03"][0] == "Partial" and "missing: frame protection" in r.answers["RC-03"][1]


def test_block_page_headers_left_to_assessor():
    n = good_net()
    n.http["https://example.com/"] = Http(403, GOOD_HEADERS, "Access denied", "https://www.example.com/")
    r = recon.run("example.com", net=n, now=NOW)
    assert r.answers["RC-03"][0] is None and r.answers["RC-01"][0] is None
    assert "block page" in r.answers["RC-01"][1]


@pytest.mark.parametrize("left,life,expected", [(200, 365, "Yes"), (20, 365, "Partial"),
                                                (20, 90, "Yes"), (-1, 365, "No")])
def test_cert_rule(left, life, expected):
    n = good_net()
    n.tls_map["www.example.com"] = cert(left, life)
    assert recon.run("example.com", net=n, now=NOW).answers["RC-02"][0] == expected


def test_invalid_cert_is_no_and_unreachable_host_skipped():
    n = good_net()
    n.tls_map["www.example.com"] = {"ok": False, "error": "certificate not valid: hostname mismatch"}
    n.tls_map["extra.example.com"] = {"ok": False, "error": "timed out", "unreachable": True}
    r = recon.run("example.com", hosts=["extra.example.com"], net=n, now=NOW)
    assert r.answers["RC-02"][0] == "No"
    assert "extra.example.com: not reachable" in r.answers["RC-02"][1]


def test_every_host_checked_live():
    n = good_net()
    recon.run("example.com", hosts=["sso.example.com"], net=n, now=NOW)
    assert [c[1] for c in n.calls if c[0] == "tls"] == ["example.com", "www.example.com", "sso.example.com"]


def test_no_security_txt_left_for_assessor():
    n = good_net()
    del n.http["https://example.com/.well-known/security.txt"]
    r = recon.run("example.com", net=n, now=NOW)
    assert r.answers["RC-04"][0] is None


def test_disclosure_link_counts():
    n = good_net()
    del n.http["https://example.com/.well-known/security.txt"]
    n.http["https://example.com/"].body += '<a href="/vdp">Vulnerability Disclosure Policy</a>'
    r = recon.run("example.com", net=n, now=NOW)
    assert r.answers["RC-04"] == ("Yes", "No valid security.txt; disclosure link on home page: www.example.com/vdp")


def test_dns_failure_is_not_tested():
    class Broken(FakeNet):
        def doh(self, name, rtype):
            raise RuntimeError("resolver down")
    n = good_net()
    b = Broken(n.dns, n.tls_map, n.http)
    r = recon.run("example.com", net=b, now=NOW)
    assert r.answers["RC-05"][0] is None and "could not run" in r.answers["RC-05"][1]
    assert [e["label"] for e in r.entries if e["check"] == "SPF"] == ["Not tested"]


def test_apply_to_pilot_record():
    rec = record.load(FIX / "godaddy-assessment-record-v1.2.json")
    rec.pop("trust_center", None)
    res = recon.run("example.com", net=good_net(), now=NOW)
    new, changes = recon.apply(rec, res)
    assert record.errors(new, draft=True) == []
    a = {x["question_id"]: x for x in new["answers"]}
    assert a["RC-07"]["answer"] == "Yes" and a["RC-07"]["source"]["check"] == "recon RC-07"
    assert a["RC-10"]["answer"] == "Partial"               # breach history untouched
    checks = [e["check"] for e in new["recon"]]
    assert "Breach history" in checks and "Sanctions (OFAC SDN search, 'GoDaddy', 85% match)" in checks
    assert "DNSSEC and CAA" not in checks and checks.count("SPF") == 1
    assert new["trust_center"] == {"found": True, "checked_at": res.checked_at, "url": "https://www.example.com/trust"}
    assert any(c.startswith("RC-07: No (Verified) -> Yes") for c in changes)
    assert len(new["answers"]) == len(rec["answers"])


def test_apply_keeps_assessor_trust_center_and_unknown_answers():
    rec = record.load(FIX / "godaddy-assessment-record-v1.2.json")
    rec["trust_center"] = {"found": True, "url": "https://trust.godaddy.com", "documents_listed": ["ISO 27001 certificate"]}
    n = good_net()
    del n.http["https://example.com/.well-known/security.txt"]
    new, changes = recon.apply(rec, recon.run("example.com", net=n, now=NOW))
    assert new["trust_center"]["documents_listed"] == ["ISO 27001 certificate"]
    assert {x["question_id"]: x for x in new["answers"]}["RC-04"]["answer"] == "Yes"   # kept
    assert any(c.startswith("RC-04: kept") for c in changes)


def test_cli_dry_run(monkeypatch, tmp_path, capsys):
    from vra import cli
    monkeypatch.setattr(recon, "Net", good_net)
    src = FIX / "godaddy-assessment-record-v1.2.json"
    p = tmp_path / "r.json"
    p.write_text(src.read_text())
    assert cli.main(["recon", str(p), "--domain", "example.com", "--dry-run", "--raw", str(tmp_path / "raw.json")]) == 0
    assert p.read_text() == src.read_text()
    assert json.loads((tmp_path / "raw.json").read_text())["hosts"] == ["example.com", "www.example.com"]
    assert cli.main(["recon", str(p), "--domain", "example.com"]) == 0
    assert "RC-07: No (Verified) -> Yes" in capsys.readouterr().out


def test_abuse_only_security_txt_is_partial():
    n = good_net()
    n.http["https://example.com/.well-known/security.txt"].body = "Contact: mailto:abuse@example.com\n"
    assert recon.run("example.com", net=n, now=NOW).answers["RC-04"][0] == "Partial"


def test_html_security_txt_with_disclosure_link():
    n = good_net()
    n.http["https://example.com/.well-known/security.txt"] = Http(
        200, {"content-type": "text/html"}, '<a href="/vdp">Vulnerability Disclosure</a>', "https://example.com/x")
    a, c = recon.run("example.com", net=n, now=NOW).answers["RC-04"]
    assert a == "Yes" and "not RFC 9116" in c


def test_csp_frame_ancestors_only_does_not_count():
    n = good_net()
    h = dict(GOOD_HEADERS, **{"content-security-policy": "frame-ancestors 'self'"})
    n.http["https://example.com/"] = Http(200, h, "", "https://example.com/")
    a, c = recon.run("example.com", net=n, now=NOW).answers["RC-03"]
    assert a == "Partial" and "missing: content security policy" in c


def test_long_url_shortened():
    n = good_net()
    long = "https://login.example.com/common/oauth2/authorize?client_id=" + "x" * 300
    n.http["https://example.com/"] = Http(200, GOOD_HEADERS, "", long)
    c = recon.run("example.com", net=n, now=NOW).answers["RC-01"][1]
    assert "client_id" not in c and "login.example.com/common/oauth2/authorize" in c


def test_trust_center_stays_on_vendor_site_and_not_found_is_not_tested():
    n = good_net()
    del n.http["https://www.example.com/trust"]
    n.http["https://example.com/"].body = '<a href="https://www.trustpilot.com/review/example.com">Trustpilot</a>'
    r = recon.run("example.com", net=n, now=NOW)
    assert not r.trust_center["found"]
    assert not any("trustpilot" in c[1] for c in n.calls if c[0] == "get")
    e = [x for x in r.entries if x["check"].startswith("Trust center")][0]
    assert e["label"] == "Not tested" and "trust.example.com/ (404)" in e["result"]
    rec = record.load(FIX / "godaddy-assessment-record-v1.2.json")
    rec.pop("trust_center", None)
    new, _ = recon.apply(rec, r)
    assert "trust_center" not in new      # an automatic miss is not recorded as "no trust center"


def test_vendor_domain_for_security_contact_and_trust_center():
    n = good_net()
    d = "login.example-sso.com"
    n.dns[(d, "TXT")] = ["v=spf1 -all"]
    n.tls_map[d] = cert(200)
    n.http[f"https://{d}/"] = n.http["https://example.com/"]
    r = recon.run(d, vendor_domain="example.com", net=n, now=NOW)
    assert r.answers["RC-04"][0] == "Yes" and r.trust_center["found"]
    assert r.raw["vendor_domain"] == "example.com"


def test_bounty_page_is_not_a_trust_center():
    n = good_net()
    del n.http["https://www.example.com/trust"]
    n.http["https://example.com/"].body = '<a href="/security">Trust and security</a>'
    n.http["https://www.example.com/security"] = Http(
        200, {}, "Bug bounty: we trust researchers. ISO and compliance programs.", "https://www.example.com/security")
    r = recon.run("example.com", net=n, now=NOW)
    assert not r.trust_center["found"]
    assert "no trust center content" in r.trust_center["tried"]["www.example.com/security"]


def test_blocked_home_page_named_in_rc04():
    n = good_net()
    del n.http["https://example.com/.well-known/security.txt"]
    n.http["https://example.com/"] = Http(403, {}, "", "https://www.example.com/")
    c = recon.run("example.com", net=n, now=NOW).answers["RC-04"][1]
    assert "home page could not be read (status 403)" in c


def test_caa_without_quotes():
    c = recon.run("example.com", net=good_net(), now=NOW).answers["RC-09"][1]
    assert c == "CAA at example.com: 0 issue digicert.com"

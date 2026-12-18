"""One-page board brief, built from the same record as the full report.

Board wording: no acronyms, scores or control terms. Anything taken from
evidence held under NDA stays out. Until the approver signs off, the brief
carries a draft mark and a DRAFT file name.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from .signoff import is_signed

RISK_WORDS = {"Low": "Low", "Moderate": "Moderate", "High": "High", "Critical": "Critical"}
RISK_COLOUR = {"Low": "C6EFCE", "Moderate": "FFEB9C", "High": "F8CBAD", "Critical": "FF8F8F"}
BAND_WORDS = {"Strong": "Strong", "Adequate": "Adequate", "Weak": "Weak", "Poor": "Poor"}
TIER_WORDS = {"Low": "Low importance to us", "Moderate": "Moderate importance to us",
              "High": "High importance to us", "Critical": "Critical to us"}
RECO_WORDS = {"Approve": "Approve", "Approve with conditions": "Approve with conditions",
              "Reject or escalate": "Do not approve without leadership review",
              "Reject: prohibited party": "Do not approve: the vendor is on a U.S. government restricted list"}
ONE_PERSON = "Assessed, reviewed and approved by one person (small-team setting); there was no independent review."
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def brief_name(rec: dict, ext: str) -> str:
    draft = "" if is_signed(rec) else " DRAFT"
    return (f"Board Brief - {rec['vendor']['name']} ({rec['assessment_date']}) "
            f"v{rec['report_version']}{draft}.{ext}")


def _nda_ids(rec: dict) -> set[str]:
    return {e["evidence_id"] for e in rec.get("evidence", []) if e.get("nda")}


def top_risks(rec: dict) -> list[dict]:
    rep = rec.get("report", {})
    if rep.get("board_risks"):
        return rep["board_risks"][:3]
    nda = _nda_ids(rec)
    open_ = [f for f in rec.get("findings", [])
             if f["status"] not in ("Closed",) and (f.get("source") or {}).get("evidence_id") not in nda]
    open_.sort(key=lambda f: SEV_ORDER[f["severity"]])
    return [{"risk": f["title"], "action": f["how_to_fix"]} for f in open_[:3]]


def _shade(cell, colour):
    pr = cell._tc.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:fill"), colour)
    pr.append(sh)


def write_brief_docx(rec: dict, path: Path) -> None:
    v, so, rep = rec["vendor"], rec["sign_off"], rec.get("report", {})
    s = rec["score"]
    signed = is_signed(rec)
    scr = rec.get("screening", {})

    d = Document()
    st = d.styles["Normal"]
    st.font.name, st.font.size = "Calibri", Pt(10.5)
    sec = d.sections[0]
    sec.top_margin = sec.bottom_margin = Inches(0.6)
    sec.left_margin = sec.right_margin = Inches(0.8)
    sec.header.paragraphs[0].text = ("Board brief  |  Confidential" if signed
                                     else "DRAFT, awaiting approval  |  Do not present")
    sec.footer.paragraphs[0].text = (f"From the Vendor Risk Assessment of {v['name']}, report version "
                                     f"{rec['report_version']}. The full report holds the evidence.")

    if not signed:
        p = d.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run("DRAFT: AWAITING APPROVAL. DO NOT PRESENT.")
        r.bold, r.font.size, r.font.color.rgb = True, Pt(16), RGBColor(0xC0, 0x00, 0x00)

    h = d.add_heading(f"Vendor risk brief: {v['name']}", 1)
    h.paragraph_format.space_after = Pt(2)
    d.add_paragraph(f"As of {rec['assessment_date']}    Next review: {rec.get('reassess_by', 'see full report')}"
                    f"    Version {rec['report_version']}")

    decision = so["decision"] if signed else "Pending"
    p = d.add_paragraph()
    p.add_run("Decision: ").bold = True
    if signed:
        p.add_run(f"{decision}, by {so['approver']} on {so.get('decision_date', '')}.")
        if so.get("one_person_review"):
            p.add_run(" " + ONE_PERSON)
        if so.get("override"):
            p.add_run(" This differs from the engine's recommendation; reason recorded below.")
    else:
        p.add_run(f"Pending. Engine recommendation: {RECO_WORDS.get(rec['recommendation'], rec['recommendation'])}.")

    p = d.add_paragraph()
    p.add_run("What they do for us: ").bold = True
    p.add_run(rep.get("board_about") or v["service_in_scope"])
    p.add_run(f" ({TIER_WORDS[rec['tiering']['tier']]}.)")

    t = d.add_table(rows=2, cols=4)
    t.style = "Table Grid"
    heads = ("Risk after their controls", "Their security", "How much we could check", "U.S. restricted lists")
    vals = (RISK_WORDS.get(s["residual_risk"], ""), BAND_WORDS.get(s["band"], ""),
            f"{s['coverage']:.0%}", "On a list" if scr.get("hit") else "Not listed")
    for i, (hd, val) in enumerate(zip(heads, vals)):
        c = t.rows[0].cells[i]
        r = c.paragraphs[0].add_run(hd)
        r.bold, r.font.size = True, Pt(9)
        c2 = t.rows[1].cells[i]
        r2 = c2.paragraphs[0].add_run(val)
        r2.bold, r2.font.size = True, Pt(13)
    _shade(t.rows[1].cells[0], RISK_COLOUR.get(s["residual_risk"], "FFFFFF"))
    if scr.get("hit"):
        _shade(t.rows[1].cells[3], RISK_COLOUR["Critical"])
    from .evidence import no_audit_flag
    flag = no_audit_flag(rec)
    if flag:
        p = d.add_paragraph()
        r = p.add_run("Flag: " + flag)
        r.bold, r.font.color.rgb = True, RGBColor(0xC0, 0x00, 0x00)
    else:
        d.add_paragraph()

    d.add_paragraph().add_run("Top risks and what we are doing").bold = True
    risks = top_risks(rec)
    if not risks:
        d.add_paragraph("No open risks.", style="List Bullet")
    for x in risks:
        p = d.add_paragraph(style="List Number")
        p.add_run(x["risk"].rstrip(".") + ". ").bold = True
        p.add_run(x["action"])

    conds = rep.get("board_conditions", [])
    if conds or rec["recommendation"] == "Approve with conditions":
        d.add_paragraph().add_run("Conditions of approval").bold = True
        for c in conds:
            due = f", by {c['due']}" if c.get("due") else ""
            d.add_paragraph(f"{c['condition'].rstrip('.')}. Owner: {c['owner']}{due}.", style="List Bullet")
        if not conds:
            d.add_paragraph("See the full report, section 9.", style="List Bullet")

    if signed and so.get("reason"):
        p = d.add_paragraph()
        p.add_run("Approver's reason: ").bold = True
        p.add_run(so["reason"])

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    d.save(path)


def to_pdf(docx_path: Path) -> Path:
    """Word on Windows when available, otherwise LibreOffice."""
    docx_path = Path(docx_path)
    pdf = docx_path.with_suffix(".pdf")
    if sys.platform == "win32":
        try:
            from docx2pdf import convert  # uses the installed Microsoft Word
            convert(str(docx_path), str(pdf))
            return pdf
        except ImportError:
            pass
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if not office:
        raise RuntimeError("PDF needs Microsoft Word (with docx2pdf) or LibreOffice")
    subprocess.run([office, "--headless", "--convert-to", "pdf", "--outdir", str(pdf.parent),
                    str(docx_path)], capture_output=True, timeout=180, check=True)
    return pdf

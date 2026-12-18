# Installing the Vendor Risk Assessment Engine (workstation)

This guide sets up the engine on one Windows 10 or 11 workstation. Follow every step in order. The engine refuses to record evidence or decisions until step 3 is complete.

## 1. Before you start: name the people

Every installation must name at least one person for each role below, plus the organization. Agree the names before installing; you will enter them in step 3. One person may hold several roles, except that the **second approver must be a different person from the approver**.

| Role | What they do | Who it usually is |
| --- | --- | --- |
| Assessor | Runs assessments: intake, recon, evidence requests, uploads vendor documents | Security analyst or vendor risk analyst |
| Reviewer | Checks the assessor's work before it goes to the approver | Security lead |
| Approver | Decides Approve, Approve with conditions, or Reject, after completing the approver checklist | Head of security or IT, or the business owner of the vendor |
| Second approver | Also decides for Critical-tier vendors | CIO, CISO, or a risk committee member |
| NDA signer | Authorized to accept a vendor's NDA for the organization, so trust center documents can be downloaded. The engine never accepts an NDA itself | Legal or procurement, per the organization's signing authority |
| SharePoint admin | Global admin who grants the engine write access to one SharePoint site only | Microsoft 365 global administrator |
| Site owner | Owns the Third-Party Risk SharePoint site and decides who can read reports | Head of security or compliance |

**Small teams.** One person may be assessor, reviewer and approver only if the installer sets `"one_person_review": true` in the roles file. With it false (the default), the engine refuses a sign-off where the reviewer and approver are the same person. When one person does all three, the report and the board brief say so, so readers know there was no independent review.

**Critical-tier vendors still need a second person** as second approver. In a very small organization this can be the owner, the CEO or a board member: they confirm the business decision, not the technical detail.

During Phase 2 testing, Bill Davis holds every role (with `one_person_review` true) except where a role needs a different person.

## 2. Install the software

1. Install Python 3.12 or later from python.org (tick "Add python.exe to PATH").
2. Install pipx: `py -m pip install --user pipx` then `py -m pipx ensurepath`. Open a new terminal.
3. Install the engine from the private repository: `pipx install "vendor-risk-engine[windows] @ git+https://github.com/wjdavis254/vendor-risk-engine"`.
4. Microsoft Word must be installed for the board brief PDF. Without Word, install LibreOffice instead.
5. Check: `vra --version`.

## 3. Name everyone in the roles file

1. Run `vra init`. It creates `%APPDATA%\vra\roles.json` (or the path in `VRA_ROLES`).
2. Open the file and fill in `organization`, `tenant_id`, and at least one full name under every role in `roles`. Set `one_person_review` to true only if one person must assess, review and approve. Use the same spelling people will use when they sign off.
3. Run `vra init --check`. It must list every role with a name. Fix anything it reports.

Changing who holds a role later: edit the file and run `vra init --check` again. Past assessments keep the names recorded at the time.

## 4. SharePoint (one-time, by the SharePoint admin)

Covered in the Phase 2 plan, milestone 7: create the Third-Party Risk site, register the engine's app with `Sites.Selected` only, and grant it write on that one site. The site owner then creates a restricted folder for documents received under NDA, readable only by assessors, reviewers and approvers.

## 5. The workflow, step by step

**Assessor**

1. `vra new` with the vendor, the service in scope and the six tier factors.
2. **Recon.** `vra recon <record> --domain <service domain> [--host <other host> ...] [--site <sign-in page>] [--mail-domain <domain>]`. Use the service domain (where users sign in). Add every host users touch with `--host`: each one gets a live certificate check. Recon is passive: DNS lookups over HTTPS, one TLS handshake per host, one normal page load, and public files only. It answers RC-01 to RC-09 as Verified and prints every change. When a rule cannot be applied mechanically (no security.txt, a block page instead of the site, a check that could not run) the answer is left for the assessor and never guessed. RC-10 (breach history) is always the assessor's. Recon also looks for a trust center (unscored) and records the address; the assessor confirms which documents it offers in step 3. Screening is milestone 5.
3. **Trust center.** Record what recon found: `vra evidence trust-center <record> --url <address> --lists "SOC 2 Type II" --lists "ISO 27001 certificate" (other types: "FedRAMP authorization", "PCI DSS attestation")` (or `--none`). For Moderate, High and Critical tier vendors, the board brief is flagged when no independent audit (SOC 2, ISO 27001, FedRAMP authorization or PCI DSS attestation) is found or obtained, whether or not the vendor has a trust center. Low tier vendors are not flagged on the brief; the gap shows in the full report. If recon finds one, open a request for each document that matters (SOC 2, ISO certificate, pen test summary, policies):
   `vra evidence request <record> --document "SOC 2 Type II" --access NDA --url <trust center address>`
4. **NDA.** For documents behind an NDA, the named NDA signer reviews and accepts the NDA on the vendor's site. The assessor then records it with the signed copy:
   `vra --roles <file> evidence nda <record> --request REQ-01 --signed-by "<NDA signer>" --signed-on YYYY-MM-DD --copy <signed NDA file>`
5. **Upload.** Download each document and add it; the engine stores a copy and its fingerprint so every quote can be checked:
   `vra --roles <file> evidence add <record> <file> --type "SOC 2 Type II" --by "<assessor>" --request REQ-01 --period-start ... --period-end ... --scope "<what the report says it covers>" --covers-service yes|no`
   **Audit scope is required** for SOC 2, ISO 27001, FedRAMP and PCI DSS. Read the scope section of the report and record whether it covers the service we use. A narrow audit (for example PCI DSS, which covers card-payment systems only, or a SOC 2 of one product line) must be marked `--covers-service no`; it then does not count as an independent audit of our service.
6. If a document cannot be obtained, close the request with the reason (it stays a gap in the report):
   `vra --roles <file> evidence not-obtained <record> --request REQ-02 --reason "Customers only" --by "<assessor>"`
7. `vra report <record>` writes the full report, workbook, JSON record and board brief (marked DRAFT).

**Reviewer**

8. Read the report and the evidence list; send it back to the assessor or pass it to the approver.

**Approver**

9. `vra signoff <record>` shows the checklist. Each step that applies must be ticked (`--tick STEP` or `--interactive`):
   read the brief and findings; confirm scope and tier; confirm screening in the last 30 days; confirm each independent audit covers the service we use (not only part of the vendor); confirm every requested document was obtained and reviewed, or accept the reason it was not; review every Critical and High finding; agree each condition and its owner; a second approver for Critical tier.
10. `vra --roles <file> signoff <record> --decision "..." --reason "..."`. The engine refuses if any step is open, any evidence request is still open, screening is stale, the approver is not named in the roles file, or a prohibited-party Reject is overridden without written legal advice. Write the reason for a board reader: it prints on the brief.
11. Run `vra report <record>` again: the board brief loses its DRAFT mark.

If a later rerun changes the recommendation, tier or residual risk, sign-off resets to Pending, the version number goes up, and steps 9 to 11 must be repeated.

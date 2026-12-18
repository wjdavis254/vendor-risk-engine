# Vendor Risk Assessment Engine

Private. Copyright Bill Davis. All rights reserved. Licensed separately; not for redistribution.

The engine assesses third-party vendors against an original question set built on NIST CSF 2.0, scores them, and writes a Word report, a scoring workbook and a JSON assessment record (schema 1.2.1). A human signs off every assessment; the engine only recommends.

This repository holds the core engine and the workstation package. An Azure Function package may follow later and will reuse the same core.

## Status

Phase 2, milestone 4 (recon worker) in testing.

- Milestone 1: package skeleton, schema validation, tiering, `vra new`.
- Milestone 2: scoring ported from the v1.2 workbook (`vra score`), matching all 5 pilots.
- Milestone 3: `vra report` writes the Word report, the filled scoring workbook and the JSON record from the record alone. Schema 1.2.1 adds an optional `report` object for the plain-language text (summary, profile, evidence reviewed, contract terms, reassessment note).
- Milestone 4: `vra recon` runs the passive outside-in checks RC-01 to RC-09 (DNS over HTTPS, a live TLS handshake to every host, one page load, security.txt, MTA-STS policy) and unscored trust center discovery.

## Install

See [INSTALL.md](INSTALL.md): it lists every person each installation must name, and the full assessor, reviewer and approver workflow.

## Install for development

```
python -m pip install -e .[dev]
pytest
```

## Commands

```
vra new "Vendor name" --service "What we use it for" --domain example.com \
    --data 2 --access 1 --criticality 2 --regulatory 1 --replaceability 1 --location 0
vra validate assessments/Vendor name/record.json --draft
vra recon assessments/Vendor name/record.json --domain example.com --host login.example.com
vra score assessments/Vendor name/record.json --write
vra report assessments/Vendor name/record.json
```

Tier rules (method v1.2): Critical if the total is 14 or more, regulatory is 3, or data is 3 with government data. High if the total is 10 or more, or data, access or location is 3. Moderate if the total is 6 or more. Otherwise Low.

## Rules for this repository

- No customer or Fluence data, ever. Test fixtures are the five Phase 1 pilot records, built from public sources.
- No secrets in the repository. Certificates and API keys stay in the Windows certificate store and Credential Manager.
- Recon is passive and read-only.
- The five pilot records in `tests/fixtures` are the regression set: every change must still reproduce them.

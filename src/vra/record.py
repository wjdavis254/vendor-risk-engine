"""Load, validate and save assessment records (schema 1.3.0)."""
from __future__ import annotations

import copy
import json
from importlib import resources
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from . import SCHEMA_VERSION

# Fields a finished record must have that a draft does not have yet.
DRAFT_OPTIONAL = {"answers", "findings", "score", "recommendation"}


def load_schema() -> dict:
    text = resources.files("vra.schemas").joinpath(
        f"assessment-record-{SCHEMA_VERSION}.schema.json").read_text(encoding="utf-8")
    return json.loads(text)


def _validator(draft: bool) -> Draft202012Validator:
    schema = load_schema()
    if draft:
        schema = copy.deepcopy(schema)
        schema["required"] = [f for f in schema["required"] if f not in DRAFT_OPTIONAL]
    return Draft202012Validator(schema, format_checker=FormatChecker())


def errors(record: dict, draft: bool = False) -> list[str]:
    """Return readable validation errors; an empty list means valid."""
    out = []
    for e in sorted(_validator(draft).iter_errors(record), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in e.path) or "(record)"
        out.append(f"{where}: {e.message}")
    return out


def load(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save(record: dict, path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

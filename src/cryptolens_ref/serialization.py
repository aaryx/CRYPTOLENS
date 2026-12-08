"""Canonical deterministic serialization and JSON Schema validation."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"


@lru_cache(maxsize=8)
def _load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def load_evidence_schema() -> dict[str, Any]:
    return _load_schema("evidence.v1.schema.json")


def load_policy_schema() -> dict[str, Any]:
    return _load_schema("policy.v1.schema.json")


def load_report_schema() -> dict[str, Any]:
    return _load_schema("verification-report.v1.schema.json")


def canonical_json(obj: Any) -> str:
    """Serialize deterministically while rejecting NaN/Infinity per RFC 8785 principles."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def validate_evidence_dict(data: dict[str, Any]) -> None:
    Draft202012Validator(load_evidence_schema()).validate(data)


def validate_policy_dict(data: dict[str, Any]) -> None:
    Draft202012Validator(load_policy_schema()).validate(data)


def validate_report_dict(data: dict[str, Any]) -> None:
    ev_schema = load_evidence_schema()
    rep_schema = load_report_schema()
    registry = Registry().with_resources([
        (ev_schema["$id"], Resource.from_contents(ev_schema, default_specification=DRAFT202012)),
        (rep_schema["$id"], Resource.from_contents(rep_schema, default_specification=DRAFT202012)),
    ])
    Draft202012Validator(rep_schema, registry=registry).validate(data)

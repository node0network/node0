"""A concrete `deterministic` verifier (spec 3.2, tier 1).

This is deliberately the cheapest, strongest tier: JSON-schema
validation of a response body. It is reproducible by any third party
holding the input/output and the schema -- the defining property of
`verifier_kind: "deterministic"`.
"""
from __future__ import annotations

import jsonschema

VERIFIER_ID = "jsonschema:demo-v1"


def verify_against_schema(body: dict, schema: dict) -> tuple[str, list[str]]:
    """Return (verdict, errors). verdict is 'pass' or 'fail'."""
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(body), key=lambda e: e.path)
    if errors:
        return "fail", [e.message for e in errors]
    return "pass", []


def verify_invoice_arithmetic(body: dict) -> tuple[str, list[str]]:
    """A second, independent deterministic check (spec 3.2 note: "partial
    invariants can often be checked deterministically"): re-derive
    `total_cents` from `qty` * `unit_price_cents` and compare. Reproducible
    by any third party holding only the response body -- no model call,
    no subjective judgment."""
    expected = body["qty"] * body["unit_price_cents"]
    if body["total_cents"] != expected:
        return "fail", [
            f"total_cents={body['total_cents']} does not equal "
            f"qty*unit_price_cents={expected}"
        ]
    return "pass", []

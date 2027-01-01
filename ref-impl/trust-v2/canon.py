"""Canonical JSON serialization for trust-v2.

The spec (docs/trust-v2-spec.md, sections 1.2 / 2.1 / 3.1) calls for
RFC 8785 (JCS) canonicalization. This reference implementation uses a
*practical subset* of JCS that is sufficient for the plain data types
used in this protocol (strings, ints, bools, None, lists, dicts with
string keys) -- sorted keys, no insignificant whitespace, UTF-8, no
NaN/Infinity. It does NOT implement JCS's exact floating point
serialization (ECMAScript Number-to-String), because this protocol
does not use floats anywhere in signed fields. If a future version of
the protocol introduces floats, full JCS (e.g. via the `rfc8785`
PyPI package) should be used instead.
"""
from __future__ import annotations

import json
from typing import Any


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` to canonical JSON bytes (sorted keys, compact)."""
    _reject_floats(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _reject_floats(obj: Any) -> None:
    """Fail loudly instead of silently mis-canonicalizing floats."""
    if isinstance(obj, float):
        raise TypeError(
            "trust-v2 canon: float values are not supported by this "
            "reference canonicalizer (see module docstring); use "
            "integers (e.g. milliseconds) instead."
        )
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError("trust-v2 canon: object keys must be strings")
            _reject_floats(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _reject_floats(v)


def without_keys(obj: dict, *keys: str) -> dict:
    """Return a shallow copy of obj without the given top-level keys.

    Used to build the "signed payload" for a structure that also carries
    one or more signature fields (those fields must be excluded from the
    bytes that get signed/verified).
    """
    return {k: v for k, v in obj.items() if k not in keys}

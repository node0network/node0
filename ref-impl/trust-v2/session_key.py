"""Session-Key Certificates (spec section 1).

Reference-impl decision (resolves review gap #2, see README):
`max_delegation_depth` is accepted in the schema for forward
compatibility but this implementation only supports depth 0
(leaf keys). Any cert with max_delegation_depth != 0 is rejected
by `verify_session_key_cert`, since the spec does not yet define a
chained-certificate format for depth > 0.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from canon import canonical_json_bytes, without_keys
from keys import Keypair, verify_signature

VERSION = "trust-v2/session-key/1"
DOMAIN_TAG = b"trust-v2:session-key:1\n"

# Spec 1.1: "Receivers SHOULD enforce a configurable max TTL
# (recommended default: <= 24h)."
DEFAULT_MAX_TTL_SECONDS = 24 * 3600

# Spec 1.2: "allowing a small bounded clock skew, e.g., +-60s"
CLOCK_SKEW_SECONDS = 60


def _rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def parse_rfc3339(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# Backwards-compatible alias (kept private-looking for internal call sites
# within this module that predate the public name).
_parse_rfc3339 = parse_rfc3339


def issue_session_key(
    issuer: Keypair,
    session_pub_hex: str,
    allowed_scopes: list[str],
    ttl_seconds: int = 3600,
    revocation_ref: Optional[str] = None,
) -> dict:
    """Issue a session-key certificate, signed by `issuer` (spec 1.1/1.2)."""
    if any(scope == "*" for scope in allowed_scopes):
        raise ValueError(
            "trust-v2 ref-impl: wildcard scopes are rejected at issuance "
            "time, per spec 1.1 ('Wildcards SHOULD be rejected by strict "
            "receivers') -- we enforce this on the issuer side too."
        )
    now = time.time()
    cert = {
        "version": VERSION,
        "session_id": str(uuid.uuid4()),
        "issuer_key": issuer.public_hex,
        "session_pub": session_pub_hex,
        "issued_at": _rfc3339(now),
        "expires_at": _rfc3339(now + ttl_seconds),
        "allowed_scopes": list(allowed_scopes),
        "max_delegation_depth": 0,
        "revocation_ref": revocation_ref,
    }
    signed_bytes = DOMAIN_TAG + canonical_json_bytes(cert)
    cert["issuer_sig"] = issuer.sign(signed_bytes)
    return cert


class SessionKeyError(Exception):
    pass


def verify_session_key_cert(
    cert: dict,
    revocation_store: "RevocationStore | None" = None,
    now: Optional[float] = None,
) -> None:
    """Raise SessionKeyError if `cert` is invalid. Returns None on success."""
    now = time.time() if now is None else now

    if cert.get("version") != VERSION:
        raise SessionKeyError(f"unsupported session-key version: {cert.get('version')!r}")

    if cert.get("max_delegation_depth", 0) != 0:
        raise SessionKeyError(
            "max_delegation_depth != 0 is not supported by this reference "
            "implementation (no chained-certificate format is specified "
            "yet -- see review gap #2)"
        )

    signed_bytes = DOMAIN_TAG + canonical_json_bytes(without_keys(cert, "issuer_sig"))
    if not verify_signature(cert["issuer_key"], signed_bytes, cert["issuer_sig"]):
        raise SessionKeyError("invalid issuer_sig on session-key certificate")

    expires_at = _parse_rfc3339(cert["expires_at"])
    issued_at = _parse_rfc3339(cert["issued_at"])
    if now > expires_at + CLOCK_SKEW_SECONDS:
        raise SessionKeyError("session-key certificate has expired")
    ttl = expires_at - issued_at
    if ttl > DEFAULT_MAX_TTL_SECONDS:
        raise SessionKeyError(
            f"session-key TTL {ttl:.0f}s exceeds configured max "
            f"{DEFAULT_MAX_TTL_SECONDS}s"
        )

    if revocation_store is not None and revocation_store.is_revoked(cert["session_id"]):
        raise SessionKeyError(f"session_id {cert['session_id']} is revoked")


class RevocationStore:
    """Local, pull-free revocation list (resolves review gap #3).

    Spec 1.3.3 says revocation is "local and pull-based" but does not
    specify the transport by which a revocation entry reaches a peer.
    This reference implementation takes the simplest workable position
    for N=2: the issuing operator *pushes* signed revocation entries
    directly to each known peer (see `demo.py`), and every peer keeps
    its own append-only `RevocationStore`. A registry-based pull model
    could be layered on top later without changing this interface.
    """

    def __init__(self) -> None:
        self._revoked: dict[str, dict] = {}

    def add(self, revocation: dict, issuer_pub_hex: str) -> None:
        if revocation.get("type") != "revoke":
            raise SessionKeyError("not a revocation entry")
        signed_bytes = DOMAIN_TAG + b"revoke\n" + canonical_json_bytes(
            without_keys(revocation, "issuer_sig")
        )
        if not verify_signature(issuer_pub_hex, signed_bytes, revocation["issuer_sig"]):
            raise SessionKeyError("invalid issuer_sig on revocation entry")
        self._revoked[revocation["session_id"]] = revocation

    def is_revoked(self, session_id: str) -> bool:
        return session_id in self._revoked


def issue_revocation(issuer: Keypair, session_id: str) -> dict:
    entry = {
        "type": "revoke",
        "session_id": session_id,
        "revoked_at": _rfc3339(time.time()),
    }
    signed_bytes = DOMAIN_TAG + b"revoke\n" + canonical_json_bytes(entry)
    entry["issuer_sig"] = issuer.sign(signed_bytes)
    return entry

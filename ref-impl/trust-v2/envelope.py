"""Envelope schema (spec section 2): control / data / refs separation."""
from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from canon import canonical_json_bytes, without_keys
from keys import Keypair, verify_signature
from session_key import RevocationStore, SessionKeyError, verify_session_key_cert

VERSION = "trust-v2/envelope/1"
DOMAIN_TAG = b"trust-v2:envelope:1\n"


def _rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_hex(body: dict | str) -> tuple[bytes, str]:
    """Return (serialized_bytes, sha256_hex) for an envelope `data.body`.

    Spec 2.3 does not pin down how a structured `body` is serialized
    before hashing; this reference implementation canonicalizes it the
    same way as every other signed structure, for consistency.
    """
    if isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = canonical_json_bytes(body)
    return raw, hashlib.sha256(raw).hexdigest()


def default_budget(
    allow_tool_calls: bool = False,
    allow_network: bool = False,
    allow_memory_write: bool = False,
    max_wall_ms: int = 5000,
    max_output_bytes: int = 65536,
) -> dict:
    return {
        "allow_tool_calls": allow_tool_calls,
        "allow_network": allow_network,
        "allow_memory_write": allow_memory_write,
        "max_wall_ms": max_wall_ms,
        "max_output_bytes": max_output_bytes,
    }


def build_envelope(
    session_cert: dict,
    session_key: Keypair,
    task_type: str,
    body: dict | str,
    content_type: str = "application/json",
    requested_budget: Optional[dict] = None,
    reply_to: Optional[str] = None,
) -> dict:
    """Build and sign an envelope (spec 2.1/2.2/2.3)."""
    if task_type not in session_cert["allowed_scopes"]:
        raise ValueError(
            f"task_type {task_type!r} is not in session_cert.allowed_scopes "
            f"{session_cert['allowed_scopes']!r}"
        )
    raw_body, body_sha256 = _sha256_hex(body)
    envelope = {
        "version": VERSION,
        "control": {
            "envelope_id": str(uuid.uuid4()),
            "task_type": task_type,
            "nonce": uuid.uuid4().hex,
            "timestamp": _rfc3339(time.time()),
            "reply_to": reply_to,
            "requested_budget": requested_budget or default_budget(),
        },
        "data": {
            "content_type": content_type,
            "body": body,
            "byte_length": len(raw_body),
            "sha256": body_sha256,
        },
        "refs": [],
        "session_cert": session_cert,
    }
    signed_bytes = DOMAIN_TAG + canonical_json_bytes(without_keys(envelope, "sender_sig"))
    envelope["sender_sig"] = session_key.sign(signed_bytes)
    return envelope


class EnvelopeError(Exception):
    pass


class NonceStore:
    """Per-receiver replay-protection dedup window (spec 2.2 `nonce`)."""

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def check_and_record(self, nonce: str) -> None:
        if nonce in self._seen:
            raise EnvelopeError(f"replayed nonce: {nonce}")
        self._seen.add(nonce)


def verify_envelope(
    envelope: dict,
    local_policy: dict,
    revocation_store: Optional[RevocationStore] = None,
    nonce_store: Optional[NonceStore] = None,
    now: Optional[float] = None,
) -> dict:
    """Validate `envelope` per the mandatory receiver rules in spec 2.5.

    Returns the *effective budget* (spec 2.4: min(requested, local_policy)).
    Raises EnvelopeError / SessionKeyError on any validation failure.
    Callers MUST treat `envelope["data"]["body"]` as untrusted even after
    this call succeeds (spec 2.6) -- validity of the envelope says nothing
    about the safety of its payload content.
    """
    if envelope.get("version") != VERSION:
        raise EnvelopeError(f"unsupported envelope version: {envelope.get('version')!r}")

    control = envelope["control"]
    allowed_control_keys = {
        "envelope_id", "task_type", "nonce", "timestamp", "reply_to",
        "requested_budget",
    }
    if set(control.keys()) - allowed_control_keys:
        raise EnvelopeError("unknown keys in control zone (strict schema, spec 2.5.2)")
    allowed_budget_keys = {
        "allow_tool_calls", "allow_network", "allow_memory_write",
        "max_wall_ms", "max_output_bytes",
    }
    if set(control["requested_budget"].keys()) - allowed_budget_keys:
        raise EnvelopeError("unknown keys in requested_budget (strict schema, spec 2.5.2)")

    # 1. Validate session_cert (expiry, revocation, signature of the cert itself).
    verify_session_key_cert(envelope["session_cert"], revocation_store=revocation_store, now=now)

    # Scope match (spec 2.2: task_type MUST match an allowed_scopes entry).
    if control["task_type"] not in envelope["session_cert"]["allowed_scopes"]:
        raise EnvelopeError(
            f"task_type {control['task_type']!r} not in session_cert "
            f"allowed_scopes"
        )

    # Replay protection.
    if nonce_store is not None:
        nonce_store.check_and_record(control["nonce"])

    # sender_sig, signed by the *session* key embedded in session_cert.
    signed_bytes = DOMAIN_TAG + canonical_json_bytes(without_keys(envelope, "sender_sig"))
    if not verify_signature(
        envelope["session_cert"]["session_pub"], signed_bytes, envelope["sender_sig"]
    ):
        raise EnvelopeError("invalid sender_sig on envelope")

    # data.sha256 / byte_length integrity (defense against a tampered body
    # that doesn't match its own declared hash -- not explicit in spec 2.3
    # but a natural consequence of it).
    raw_body, body_sha256 = _sha256_hex(envelope["data"]["body"])
    if body_sha256 != envelope["data"]["sha256"]:
        raise EnvelopeError("data.sha256 does not match actual body content")
    if len(raw_body) != envelope["data"]["byte_length"]:
        raise EnvelopeError("data.byte_length does not match actual body content")

    # Effective budget = min(requested, local policy) -- spec 2.4.
    requested = control["requested_budget"]
    effective = {
        "allow_tool_calls": requested["allow_tool_calls"] and local_policy["allow_tool_calls"],
        "allow_network": requested["allow_network"] and local_policy["allow_network"],
        "allow_memory_write": requested["allow_memory_write"] and local_policy["allow_memory_write"],
        "max_wall_ms": min(requested["max_wall_ms"], local_policy["max_wall_ms"]),
        "max_output_bytes": min(requested["max_output_bytes"], local_policy["max_output_bytes"]),
    }
    return effective

"""Outcome-Receipt format & verifier model (spec section 3).

Reference-impl decision (resolves review gap #1 -- "which key signs a
receipt?"): the spec names `provider_issuer_key` / `requester_issuer_key`
(long-lived root keys) but does not say whether `provider_sig` /
`requester_sig` are produced by that root key or by the short-lived
session key used during the interaction. Signing with the long-lived
root key on every receipt would defeat the purpose of session keys
(the root key would have to be online and used far more often than the
spec's own threat model wants). So this reference implementation:

  - signs provider_sig / requester_sig with the *session_pub* that was
    actually used for the interaction (the one embedded in the
    envelope's session_cert), and
  - embeds that session_cert in the receipt itself, as
    `provider_session_cert` / `requester_session_cert`,

so that a verifier -- possibly long after the session key has expired
or rotated -- can still (a) check the embedded cert's own issuer_sig
chains back to the claimed `provider_issuer_key` / `requester_issuer_key`,
and then (b) check the receipt signature against that cert's
`session_pub`. This is an extension beyond the literal spec text, and
is flagged here for Josh/AG to fold into a v0.2 of the spec rather than
silently decided.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from canon import canonical_json_bytes, without_keys
from keys import Keypair, verify_signature
from session_key import SessionKeyError, verify_session_key_cert

VERSION = "trust-v2/receipt/1"
DOMAIN_TAG = b"trust-v2:receipt:1\n"

VERIFIER_KINDS = {"deterministic", "cross_check", "human_attestation", "receiver_self_report"}
VERDICTS = {"pass", "fail", "inconclusive"}


def _rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class ReceiptError(Exception):
    pass


def make_verifier_result(
    verifier_id: str,
    verifier_kind: str,
    verdict: str,
    verifier_version: Optional[str] = None,
    evidence_hash: Optional[str] = None,
) -> dict:
    if verifier_kind not in VERIFIER_KINDS:
        raise ReceiptError(f"unknown verifier_kind: {verifier_kind!r}")
    if verdict not in VERDICTS:
        raise ReceiptError(f"unknown verdict: {verdict!r}")
    return {
        "verifier_id": verifier_id,
        "verifier_kind": verifier_kind,
        "verdict": verdict,
        "verifier_version": verifier_version,
        "evidence_hash": evidence_hash,
    }


def create_provider_receipt(
    request_envelope: dict,
    response_envelope: dict,
    provider_issuer_key_hex: str,
    provider_session_cert: dict,
    provider_session_key: Keypair,
    started_at: float,
    latency_ms: int,
    effect_violation: bool,
    verifier: dict,
) -> dict:
    """Provider builds and signs the receipt (spec 3.1), first without a
    requester countersignature. See module docstring for the signing-key
    decision."""
    receipt = {
        "version": VERSION,
        "receipt_id": str(uuid.uuid4()),
        "request_envelope_id": request_envelope["control"]["envelope_id"],
        "response_envelope_id": response_envelope["control"]["envelope_id"],
        "task_type": request_envelope["control"]["task_type"],
        "requester_issuer_key": request_envelope["session_cert"]["issuer_key"],
        "provider_issuer_key": provider_issuer_key_hex,
        "input_hash": request_envelope["data"]["sha256"],
        "output_hash": response_envelope["data"]["sha256"],
        "started_at": _rfc3339(started_at),
        "latency_ms": latency_ms,
        "effect_violation": effect_violation,
        "verifier": verifier,
        "provider_session_cert": provider_session_cert,
        "requester_sig": None,
        "requester_session_cert": None,
    }
    signed_bytes = DOMAIN_TAG + canonical_json_bytes(
        without_keys(receipt, "provider_sig", "requester_sig", "requester_session_cert")
    )
    receipt["provider_sig"] = provider_session_key.sign(signed_bytes)
    return receipt


def countersign_receipt(
    receipt: dict,
    requester_session_cert: dict,
    requester_session_key: Keypair,
) -> dict:
    """Requester reviews a provider receipt and, if they agree with its
    claims, countersigns it (spec 3.1 `requester_sig`). A receipt the
    requester does *not* agree with should simply not be countersigned
    (see review answer to open question #1 in the PR comment: this
    reference implementation does not yet implement a structured dispute
    record -- see README "Known limitations")."""
    receipt = dict(receipt)
    receipt["requester_session_cert"] = requester_session_cert
    signed_bytes = DOMAIN_TAG + canonical_json_bytes(
        without_keys(receipt, "requester_sig")
    )
    receipt["requester_sig"] = requester_session_key.sign(signed_bytes)
    return receipt


def _verify_side(
    receipt: dict,
    issuer_key_field: str,
    session_cert_field: str,
    sig_field: str,
    signed_bytes: bytes,
) -> None:
    session_cert = receipt.get(session_cert_field)
    if session_cert is None:
        raise ReceiptError(f"{session_cert_field} missing; cannot verify {sig_field}")
    verify_session_key_cert(session_cert)  # raises SessionKeyError on failure
    if session_cert["issuer_key"] != receipt[issuer_key_field]:
        raise ReceiptError(
            f"{session_cert_field}.issuer_key does not match {issuer_key_field}"
        )
    if not verify_signature(session_cert["session_pub"], signed_bytes, receipt[sig_field]):
        raise ReceiptError(f"invalid {sig_field}")


def verify_receipt(receipt: dict, require_requester_sig: bool = False) -> None:
    """Verify a receipt's structure and signature(s). Raises ReceiptError /
    SessionKeyError on failure. A receipt with requester_sig=None is
    *structurally* valid but evidentiarily weaker (spec 3.1: "strictly
    one-sided, lower evidentiary weight") -- callers decide for themselves
    whether that's acceptable via `require_requester_sig`."""
    if receipt.get("version") != VERSION:
        raise ReceiptError(f"unsupported receipt version: {receipt.get('version')!r}")

    provider_signed_bytes = DOMAIN_TAG + canonical_json_bytes(
        without_keys(receipt, "provider_sig", "requester_sig", "requester_session_cert")
    )
    _verify_side(
        receipt, "provider_issuer_key", "provider_session_cert", "provider_sig",
        provider_signed_bytes,
    )

    if receipt.get("requester_sig") is not None:
        requester_signed_bytes = DOMAIN_TAG + canonical_json_bytes(
            without_keys(receipt, "requester_sig")
        )
        _verify_side(
            receipt, "requester_issuer_key", "requester_session_cert", "requester_sig",
            requester_signed_bytes,
        )
    elif require_requester_sig:
        raise ReceiptError("receipt has no requester_sig and one was required")

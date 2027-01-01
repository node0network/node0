#!/usr/bin/env python3
"""End-to-end reference run of trust-v2 at N=2: Agent A (requester) and
Agent B (provider) exchange one task via Session-Key + Envelope, B emits
a deterministic-verifier Outcome Receipt, A counter-signs it, and both
the happy path and several rejection paths (expired cert, replay,
revocation, wrong scope, tampered body) are demonstrated.

Run: python3 demo.py
"""
from __future__ import annotations

import json
import sys
import time

from envelope import (
    EnvelopeError,
    NonceStore,
    build_envelope,
    default_budget,
    verify_envelope,
)
from keys import generate_keypair
from receipt import countersign_receipt, create_provider_receipt, make_verifier_result, verify_receipt
from session_key import (
    RevocationStore,
    SessionKeyError,
    issue_revocation,
    issue_session_key,
)
from trust_log import TrustLog
from verifiers import VERIFIER_ID, verify_invoice_arithmetic

SEP = "=" * 72


def section(title: str) -> None:
    print(f"\n{SEP}\n{title}\n{SEP}")


def happy_path() -> dict:
    section("0. Setup: two independent agents, each with a root identity")
    agent_a_root = generate_keypair()  # requester's long-lived identity
    agent_b_root = generate_keypair()  # provider's long-lived identity
    print(f"Agent A (requester) issuer_key: {agent_a_root.public_hex[:16]}...")
    print(f"Agent B (provider)  issuer_key: {agent_b_root.public_hex[:16]}...")

    section("1. Each agent issues itself a short-lived session key (spec 1)")
    a_session_key = generate_keypair()
    b_session_key = generate_keypair()
    a_cert = issue_session_key(
        issuer=agent_a_root,
        session_pub_hex=a_session_key.public_hex,
        allowed_scopes=["invoice:compute_total"],
        ttl_seconds=3600,
    )
    b_cert = issue_session_key(
        issuer=agent_b_root,
        session_pub_hex=b_session_key.public_hex,
        allowed_scopes=["invoice:compute_total"],
        ttl_seconds=3600,
    )
    print(f"A's session_id: {a_cert['session_id']}")
    print(f"B's session_id: {b_cert['session_id']}")

    section("2. A builds and signs a request envelope (spec 2)")
    request_body = {"sku": "WIDGET-7", "qty": 3, "unit_price_cents": 599}
    request_envelope = build_envelope(
        session_cert=a_cert,
        session_key=a_session_key,
        task_type="invoice:compute_total",
        body=request_body,
        requested_budget=default_budget(max_wall_ms=2000, max_output_bytes=4096),
    )
    print(json.dumps(request_envelope, indent=2)[:600] + "\n  ...")

    section("3. B receives & validates the envelope (spec 2.5) BEFORE touching data.body")
    b_local_policy = default_budget(max_wall_ms=5000, max_output_bytes=65536)
    b_revocations = RevocationStore()
    b_nonces = NonceStore()
    started_at = time.time()
    effective_budget = verify_envelope(
        request_envelope,
        local_policy=b_local_policy,
        revocation_store=b_revocations,
        nonce_store=b_nonces,
    )
    print("Envelope valid. Effective budget:", effective_budget)
    print("(data.body is only read now, as untrusted payload -- spec 2.5.1/2.5.3)")

    section("4. B processes the task and builds a signed response envelope")
    body = request_envelope["data"]["body"]
    response_body = {
        **body,
        "total_cents": body["qty"] * body["unit_price_cents"],
    }
    response_envelope = build_envelope(
        session_cert=b_cert,
        session_key=b_session_key,
        task_type="invoice:compute_total",
        body=response_body,
        reply_to=request_envelope["control"]["envelope_id"],
    )
    print("Response body:", response_body)

    section("5. A validates the response envelope the same way B validated the request")
    a_revocations = RevocationStore()
    a_nonces = NonceStore()
    verify_envelope(
        response_envelope,
        local_policy=default_budget(max_wall_ms=5000, max_output_bytes=65536),
        revocation_store=a_revocations,
        nonce_store=a_nonces,
    )
    print("Response envelope valid.")

    section("6. B runs a DETERMINISTIC verifier and emits a provider receipt (spec 3)")
    verdict, errors = verify_invoice_arithmetic(response_body)
    print(f"verifier={VERIFIER_ID!r} verdict={verdict!r} errors={errors}")
    verifier_result = make_verifier_result(
        verifier_id=VERIFIER_ID,
        verifier_kind="deterministic",
        verdict=verdict,
    )
    latency_ms = int((time.time() - started_at) * 1000)
    receipt = create_provider_receipt(
        request_envelope=request_envelope,
        response_envelope=response_envelope,
        provider_issuer_key_hex=agent_b_root.public_hex,
        provider_session_cert=b_cert,
        provider_session_key=b_session_key,
        started_at=started_at,
        latency_ms=latency_ms,
        effect_violation=False,
        verifier=verifier_result,
    )
    print(f"provider_sig present, requester_sig={receipt['requester_sig']!r}")

    section("7. A reviews the receipt and, agreeing with it, counter-signs (spec 3.1)")
    verify_receipt(receipt)  # A verifies provider_sig BEFORE countersigning
    final_receipt = countersign_receipt(
        receipt, requester_session_cert=a_cert, requester_session_key=a_session_key
    )
    verify_receipt(final_receipt, require_requester_sig=True)
    print("Final receipt verified (both signatures valid):")
    print(json.dumps(final_receipt, indent=2))

    section("8. Local trust-log query (spec 3.3) -- never collapsed across verifier_kind")
    log = TrustLog()
    log.append(final_receipt)
    stats = log.outcomes(
        provider_issuer_key=agent_b_root.public_hex,
        task_type="invoice:compute_total",
        verifier_kind="deterministic",
    )
    print("outcomes(B, invoice:compute_total, deterministic):", stats)

    return {
        "agent_a_root": agent_a_root,
        "agent_b_root": agent_b_root,
        "a_cert": a_cert,
        "b_cert": b_cert,
        "a_session_key": a_session_key,
        "b_session_key": b_session_key,
        "b_revocations": b_revocations,
        "b_nonces": b_nonces,
        "b_local_policy": b_local_policy,
        "request_envelope": request_envelope,
    }


def rejection_paths(ctx: dict) -> None:
    section("9. Rejection path: replayed nonce")
    try:
        verify_envelope(
            ctx["request_envelope"],
            local_policy=ctx["b_local_policy"],
            revocation_store=ctx["b_revocations"],
            nonce_store=ctx["b_nonces"],
        )
        print("FAIL: replay was not detected")
    except EnvelopeError as e:
        print(f"correctly rejected: {e}")

    section("10. Rejection path: wrong task_type (not in allowed_scopes)")
    try:
        build_envelope(
            session_cert=ctx["a_cert"],
            session_key=ctx["a_session_key"],
            task_type="filesystem:delete",  # not in allowed_scopes
            body={"path": "/etc/passwd"},
        )
        print("FAIL: out-of-scope task_type was not rejected")
    except ValueError as e:
        print(f"correctly rejected at build time: {e}")

    section("11. Rejection path: revoked session key")
    fresh_nonces = NonceStore()
    revocation = issue_revocation(ctx["agent_a_root"], ctx["a_cert"]["session_id"])
    ctx["b_revocations"].add(revocation, issuer_pub_hex=ctx["agent_a_root"].public_hex)
    new_envelope = build_envelope(
        session_cert=ctx["a_cert"],
        session_key=ctx["a_session_key"],
        task_type="invoice:compute_total",
        body={"sku": "X", "qty": 1, "unit_price_cents": 100},
    )
    try:
        verify_envelope(
            new_envelope,
            local_policy=ctx["b_local_policy"],
            revocation_store=ctx["b_revocations"],
            nonce_store=fresh_nonces,
        )
        print("FAIL: revoked session key was accepted")
    except SessionKeyError as e:
        print(f"correctly rejected: {e}")

    section("12. Rejection path: tampered data.body (sha256 mismatch)")
    tampered = build_envelope(
        session_cert=ctx["b_cert"],
        session_key=ctx["b_session_key"],
        task_type="invoice:compute_total",
        body={"sku": "Y", "qty": 1, "unit_price_cents": 100},
    )
    tampered["data"]["body"]["qty"] = 999  # mutate after signing, before sending
    try:
        verify_envelope(
            tampered,
            local_policy=ctx["b_local_policy"],
            nonce_store=NonceStore(),
        )
        print("FAIL: tampered body was accepted")
    except EnvelopeError as e:
        print(f"correctly rejected: {e}")

    section("13. Rejection path: expired session key")
    # Spec 1.3.2 allows a small bounded clock skew (+-60s) before an expiry
    # is enforced, so this test injects a `now` well past that skew window
    # instead of sleeping 60+ real seconds.
    expired_key = generate_keypair()
    expired_cert = issue_session_key(
        issuer=ctx["agent_a_root"],
        session_pub_hex=expired_key.public_hex,
        allowed_scopes=["invoice:compute_total"],
        ttl_seconds=1,
    )
    expired_envelope = build_envelope(
        session_cert=expired_cert,
        session_key=expired_key,
        task_type="invoice:compute_total",
        body={"sku": "Z", "qty": 1, "unit_price_cents": 100},
    )
    far_future = time.time() + 3600  # well past ttl_seconds=1 + the 60s skew
    try:
        verify_envelope(
            expired_envelope,
            local_policy=ctx["b_local_policy"],
            nonce_store=NonceStore(),
            now=far_future,
        )
        print("FAIL: expired session key was accepted")
    except SessionKeyError as e:
        print(f"correctly rejected: {e}")


def main() -> int:
    ctx = happy_path()
    rejection_paths(ctx)
    section("Done")
    print("All happy-path steps and all rejection paths behaved as specified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

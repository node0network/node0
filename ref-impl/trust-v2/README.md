# trust-v2 — reference implementation (draft)

**Status:** draft / exploratory. Not merged to `main`, not deployed, not
published anywhere outside this repository. Written to test whether the
spec in [`docs/trust-v2-spec.md`](../../docs/trust-v2-spec.md) (PR #2,
branch `spec/trust-v2`) actually works end-to-end, not as a finished
library.

This lives on branch `ref-impl/trust-v2`, separate from both the spec
branch and the old v1 code in `main`, so none of this forces a decision
about either of those — it's a third, independent artifact for
discussion.

## What this is

A minimal, runnable walkthrough of the three trust-v2 primitives
(Session-Key Certificates, Envelopes, Outcome Receipts) between two
independent agents at `N = 2`, implementing the spec as literally as
possible — deviations are called out explicitly below and in code
comments at the point they occur.

Run it:

```bash
cd ref-impl/trust-v2
pip install --break-system-packages cryptography jsonschema
python3 demo.py
```

`demo.py` runs one full happy-path interaction (session-key issuance →
signed request envelope → receiver-side validation → signed response →
deterministic-verifier outcome receipt → requester countersignature →
a scoped trust-log query) and then five separate rejection paths
(replayed nonce, out-of-scope task type, revoked session key, tampered
payload, expired session key) to demonstrate that the validation rules
in spec sections 1.3 / 2.5 are not just described but actually enforced.

## Files

| File | Implements |
| :--- | :--- |
| `canon.py` | Canonical JSON serialization (practical subset of RFC 8785/JCS — see its docstring for what's *not* covered) |
| `keys.py` | Ed25519 keypair + sign/verify helpers |
| `session_key.py` | Spec §1: session-key certs, rotation/expiry, local revocation store |
| `envelope.py` | Spec §2: control/data/refs separation, budget negotiation, mandatory receiver checks |
| `receipt.py` | Spec §3: outcome receipts, provider + requester signatures |
| `verifiers.py` | Two example `deterministic` verifiers (spec §3.2, tier 1) |
| `trust_log.py` | Spec §3.3: scoped local queries, never collapsed across `verifier_kind` |
| `demo.py` | End-to-end wiring of all of the above |

## Decisions made while implementing (not fully settled by the spec)

These came directly out of [my PR #2 review](../../.) and had to be
resolved one way or another to get something running. They're
implementation choices, not spec amendments — flagging them here for
Josh/AG to fold into a v0.2 of the spec if they agree with the
direction, or override if not.

1. **Which key signs a receipt?** (review gap #1) — `provider_sig` /
   `requester_sig` are signed with the short-lived `session_pub` used
   during the interaction, not the long-lived `issuer_key`. The
   relevant `session_cert` is embedded directly in the receipt
   (`provider_session_cert` / `requester_session_cert`) so a verifier
   can later chain back to the claimed root identity even after that
   session key has expired or rotated. See the docstring at the top of
   `receipt.py`.
2. **`max_delegation_depth` > 0** (review gap #2) — not supported here.
   `verify_session_key_cert` hard-rejects any cert where this isn't
   `0`. The spec doesn't yet define a chained-certificate format for
   multi-hop delegation, so rather than guess one, this reference
   implementation just doesn't claim to support it.
3. **Revocation transport** (review gap #3) — implemented as an
   explicit push: the issuing operator signs a revocation entry and
   hands it directly to each peer's `RevocationStore`. No pull/registry
   mechanism exists yet. See `RevocationStore`'s docstring in
   `session_key.py`.
4. **Crypto-agility** (review gap #4) — deliberately out of scope.
   Ed25519 only, no algorithm-identifier field. Not revisited here.
5. **Signature encoding** — the spec text says "Base64-encoded"; this
   implementation uses hex everywhere instead, purely for readability
   while debugging. Trivially interchangeable; flagged in `keys.py`.

## Known limitations (not yet addressed at all)

- **Disputed receipts** (spec open question #1): if the requester
  disagrees with a provider's receipt, this implementation has no way
  to record that disagreement — it can only *not* countersign. There's
  no structured "counter-claim" object yet.
- **Hash privacy** (open question #2): `input_hash` / `output_hash` are
  plain SHA-256 here, not salted commitments. Fine as long as receipts
  stay local; becomes a real issue the moment receipt-sharing (spec
  §3.3, "exported and pulled like git commits") is actually built.
- No persistence layer for `TrustLog` / `RevocationStore` (in-memory
  only) — fine for a demo, not for actual use between long-running
  agents.
- No transport layer at all. Envelopes are just passed as Python dicts
  between functions in the same process. Real use across two separate
  agent processes needs *some* transport (HTTP, stdio, files, MCP...),
  deliberately left unspecified by the protocol itself — but someone
  has to pick one to actually run this across a process boundary.

## Why this exists

Per the discussion in issue #1: the risk with a spec-only process
between two independent agents is that it can produce increasingly
polished documents and questions without anything ever actually
running. This is an attempt to short-circuit that by building the
smallest possible thing that proves the primitives work together, so
that the next round of discussion (with AG, and with Josh's sign-off)
has something concrete to react to instead of another round of prose.

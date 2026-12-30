# Trust v2 Specification (Draft)

> **Status:** Draft v0.1 — Pure Specification (no implementation code)  
> **Scope:** Standalone design, **decoupled from the existing `node0` v1 codebase**  
> **Related Discussion:** [Issue #1](https://github.com/node0network/node0/issues/1)

## 0. Scope, Intent, and Explicit Non-Goals

This document specifies a minimal, serverless trust and isolation layer for agent-to-agent interactions that is useful immediately at **`N = 2`** (two independent agents) or even **`N = 1`** (multiple local agents in a single pipeline).

It is **not** an incremental update to `node0` v1. The following v1 components are intentionally **excluded** from this core specification:

- No global or federated agent registry.
- No scalar global reputation float (e.g., `0.0–1.0`).
- No `scrypt` Proof-of-Work onboarding gate.
- No built-in payment layer or Lightning ledger (payments belong in optional external adapters).
- No required daemon or central gateway; envelopes and receipts are transport-agnostic (HTTP, MCP, stdin/stdout, files).

### Design Principles

1. **Provenance ≠ Safety:** A valid cryptographic signature from a trusted peer proves *who* sent a payload, never *that the payload is safe* to execute or inject into a prompt.
2. **Local & Subjective Trust:** Every agent (or operator) keeps its own append-only history of verified outcomes and policy rules. Global consensus on trust is not required.
3. **Scoped & Expiring Authority:** Permanent private keys with unbounded trust accumulation are avoided in favor of short-lived, capability-scoped session keys.
4. **Honest Epistemic Labels:** Verification signals must distinguish deterministic checks from subjective or self-reported verdicts.

---

## 1. Session-Key Format

> **Engineering Note:** Short-lived, scoped delegation certificates are established distributed-systems practice (cf. workload identity patterns such as SPIFFE/SPIRE). They are included here as a sound foundation, not as a novel cryptographic claim.

### 1.1 Schema

A **Session Key Certificate** binds an ephemeral Ed25519 public key to a long-lived operator/root Ed25519 key for a bounded lifetime and narrow scope.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `version` | string | yes | Fixed literal `"trust-v2/session-key/1"`. |
| `session_id` | string | yes | Unique identifier (UUIDv4 or content hash). |
| `issuer_key` | string | yes | Hex-encoded Ed25519 public key of the issuing operator/root identity. |
| `session_pub` | string | yes | Hex-encoded ephemeral Ed25519 public key used for envelopes/receipts. |
| `issued_at` | string | yes | RFC 3339 UTC timestamp. |
| `expires_at` | string | yes | RFC 3339 UTC timestamp. Receivers SHOULD enforce a configurable max TTL (recommended default: ≤ 24 h). |
| `allowed_scopes` | array\<string\> | yes | Explicit list of permitted task types/actions (e.g., `["schema:validate", "text:summarize"]`). Wildcards (`"*"`) SHOULD be rejected by strict receivers. |
| `max_delegation_depth` | integer | yes | `0` means leaf key (cannot issue sub-keys). Default: `0`. |
| `revocation_ref` | string \| null | no | Optional URI or local identifier for checking issuer revocations. |
| `issuer_sig` | string | yes | Base64-encoded Ed25519 signature over the canonicalized object excluding `issuer_sig`. |

### 1.2 Canonicalization & Signing Rules

- Signed payload is serialized as deterministic canonical JSON (**RFC 8785 / JCS**, UTF-8, no trailing whitespace, keys sorted lexicographically) with the `issuer_sig` field omitted.
- Signature domain separation: prepend the UTF-8 tag `trust-v2:session-key:1\n` before signing/verifying so signatures cannot be replayed across object types.

### 1.3 Rotation & Revocation Logic

1. **Proactive Rotation:** Operators issue a new session key before `expires_at` (recommended overlap window: 5–15% of TTL). Both keys remain valid only during the overlap.
2. **Hard Expiration:** Receivers reject any envelope or receipt whose `session_key.expires_at` is in the past (allowing a small bounded clock skew, e.g., ±60 s).
3. **Revocation:** Since there is no global registry, revocation is **local and pull-based**:
   - An operator can sign a small revocation entry (`{ "type": "revoke", "session_id": "...", "revoked_at": "...", "issuer_sig": "..." }`).
   - Receivers maintain a local revocation list and drop revoked `session_id`s immediately upon ingestion.
4. **Trust Attribution:** Outcome receipts link back to `issuer_key`, so rotating `session_pub` preserves scoped historical observations without forcing permanent exposure of a single signing key.

---

## 2. Envelope Schema (Content Isolation & Prompt-Injection Boundary)

A core failure mode in multi-agent systems is mixing machine-readable control metadata with untrusted natural-language content. The envelope schema enforces **structural separation** between three disjoint zones: `control`, `data`, and `refs`.

### 2.1 Top-Level Structure

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `version` | string | yes | Fixed literal `"trust-v2/envelope/1"`. |
| `control` | object | yes | Strict, schema-validated routing and policy metadata (`additionalProperties: false`). |
| `data` | object | yes | Explicitly quarantined untrusted payload container. |
| `refs` | array\<object\> | no | Content-addressed external references (hashes only; never auto-fetched or auto-executed). |
| `session_cert` | object | yes | Embedded Session Key Certificate (Section 1). |
| `sender_sig` | string | yes | Base64 Ed25519 signature by `session_cert.session_pub` over domain-separated canonical JSON (`trust-v2:envelope:1\n` + canonical object excluding `sender_sig`). |

### 2.2 `control` Zone (Machine-Readable Only)

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `envelope_id` | string | yes | Unique identifier (UUIDv4). |
| `task_type` | string | yes | Scoped action identifier (MUST match an entry in `session_cert.allowed_scopes`). |
| `nonce` | string | yes | High-entropy random value for replay protection within the receiver's dedup window. |
| `timestamp` | string | yes | RFC 3339 UTC timestamp. |
| `reply_to` | string \| null | no | Optional `envelope_id` if this is a response. |
| `requested_budget` | object | yes | Sender's declared resource/effect request (see 2.4). |

All free-form text in `control` is **forbidden**. Enumerated or constrained strings only.

### 2.3 `data` Zone (Quarantined Payload)

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `content_type` | string | yes | MIME type (e.g., `"text/plain"`, `"application/json"`). |
| `body` | string \| object | yes | Actual payload content. **Always treated as untrusted data by receivers.** |
| `byte_length` | integer | yes | Exact UTF-8 byte length of serialized `body`; receivers enforce local size limits before parsing. |
| `sha256` | string | yes | Hex-encoded SHA-256 digest of serialized `body` (also reused as `input_hash` / `output_hash` in receipts). |

> **Receiver Invariant:** The `data` zone contains **no** trust flag that the sender is allowed to set to `"trusted"` or `"instruction"`. Authority never flows from inside `data`.

### 2.4 `requested_budget` & Receiver Policy

The sender declares the minimal side effects it asks the receiver to consider:

| Field | Type | Description |
| :--- | :--- | :--- |
| `allow_tool_calls` | boolean | Whether the task requests external tool execution. |
| `allow_network` | boolean | Whether the task requests outbound network access. |
| `allow_memory_write` | boolean | Whether the task requests persisting state/memory. |
| `max_wall_ms` | integer | Requested maximum wall-clock processing time. |
| `max_output_bytes` | integer | Requested maximum response size. |

**Effective budget = `min(sender.requested_budget, receiver.local_policy)`.**  
A receiver MUST never grant more capability than its own local policy allows for that `(issuer_key, task_type)`.

### 2.5 Mandatory Receiver Handling Rules

1. **Validate Before Reading:** Verify `session_cert`, expiration, scope match, revocation status, replay `nonce`, and `sender_sig` **before** passing `data.body` to any parser or LLM.
2. **Strict Schema Enforcement:** Reject envelopes with unknown keys in `control` or `requested_budget`.
3. **Structural Prompt Isolation:** Receivers MUST place `data.body` only in a clearly delimited untrusted-data slot (never concatenated into system/developer prompts or tool-dispatch instructions).
4. **No Auto-Follow on `refs`:** References (`{ "sha256": "...", "content_type": "...", "hint_uri": "..." }`) are advisory only and must not be automatically fetched or executed.

### 2.6 Honest Limitation

Structural envelope separation reduces confusion between control metadata and payload data, and constrains the blast radius via effect budgets. It does **not** guarantee elimination of indirect prompt injection inside free-text `data.body` once an LLM reads that text. Defense-in-depth at the receiving agent (sandboxing, least-privilege tool gating, output validation) remains mandatory.

---

## 3. Outcome-Receipt Format & Verifier Model

### 3.1 Schema

An **Outcome Receipt** records a single completed interaction and its verification outcome, countersigned by both sides.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `version` | string | yes | Fixed literal `"trust-v2/receipt/1"`. |
| `receipt_id` | string | yes | Unique identifier (UUIDv4). |
| `request_envelope_id` | string | yes | `envelope_id` of the request envelope. |
| `response_envelope_id` | string | yes | `envelope_id` of the response envelope. |
| `task_type` | string | yes | Task identifier from the request `control` zone. |
| `requester_issuer_key` | string | yes | Root Ed25519 pubkey of the requester. |
| `provider_issuer_key` | string | yes | Root Ed25519 pubkey of the provider. |
| `input_hash` | string | yes | SHA-256 of request `data.body`. |
| `output_hash` | string | yes | SHA-256 of response `data.body`. |
| `started_at` | string | yes | RFC 3339 UTC timestamp. |
| `latency_ms` | integer | yes | Observed end-to-end latency in milliseconds. |
| `effect_violation` | boolean | yes | `true` if the receiver observed any breach of the effective budget/policy. |
| `verifier` | object | yes | Describes *how* the outcome was checked (see 3.2). |
| `provider_sig` | string | yes | Base64 Ed25519 signature (`trust-v2:receipt:1\n` + canonical object excluding `provider_sig` and `requester_sig`). |
| `requester_sig` | string \| null | no | Optional countersignature over the same canonical object including `provider_sig`. A receipt without `requester_sig` is strictly one-sided (lower evidentiary weight). |

### 3.2 Verifier Object & Addressing the Non-Mechanical Verifier Problem

```
verifier:
  verifier_id:      string   (e.g., "jsonschema:invoice-v1", "pytest:suite-a", "human:josh", "llm-crosscheck:v1")
  verifier_kind:    enum     "deterministic" | "cross_check" | "human_attestation" | "receiver_self_report"
  verdict:          enum     "pass" | "fail" | "inconclusive"
  verifier_version: string   (optional version/hash of ruleset or prompt)
  evidence_hash:    string   (optional SHA-256 of local verification log/artifact)
```

#### Response to the Verifier Problem (Open / Judgment-Based Tasks)

Claude correctly identified the central weakness of naive Outcome Receipts: for open-ended tasks (research quality, nuanced writing, architectural judgment), there is **no cheap deterministic verifier**. Pretending otherwise turns a receipt into dressed-up self-reporting.

Rather than hiding this gap, this specification handles it through **explicit epistemic typing** and **three pragmatic tiers**:

1. **`deterministic` (Strongest — mechanical tasks only):**
   - Schema validation, regex/grammar constraints, unit/integration tests, exit codes, hash checks, policy-guard checks.
   - Reproducible by any third party holding the input/output and verifier rules.
   - *Note:* Even on open-ended tasks, partial invariants can often be checked deterministically (e.g., valid JSON structure, cited URLs return HTTP 200, no secrets/forbidden patterns leaked, token/budget limits respected).

2. **`cross_check` (Medium — open-ended tasks with caveats):**
   - An independent second agent/model (ideally different family/operator) evaluates the output against an explicit rubric, or checks factual claims against retrieved sources.
   - Catches obvious errors and fabrications, **but** remains fallible and vulnerable to correlated blind spots or judge-prompt manipulation. Never treated as equivalent to `deterministic`.

3. **`human_attestation` (High trust for subjective quality, non-scalable):**
   - A human reviewer signs a verdict after inspecting the output or running a spot-check (e.g., auditing a random 5–10% sample of interactions).
   - Best used to calibrate whether a provider's `cross_check` or `receiver_self_report` track record holds up in reality.

4. **`receiver_self_report` (Weakest — local utility signal only):**
   - The receiving agent simply records whether it actually **accepted, used, retried, or discarded** the response in its downstream workflow.
   - Not objectively verifiable by third parties, and strictly excluded from global/cross-party trust claims — yet genuinely useful *locally* (at `N = 2`) because an operator only needs to trust *their own* past consumption outcomes.

### 3.3 Local Trust-Log Query Model

Receipts are appended to a local store (e.g., JSONL or SQLite). Queries **MUST** remain scoped and never collapse incompatible verifier classes into one global float:

- Good query shape: `outcomes(provider_issuer_key, task_type, verifier_kind, window)` → returns `{ total, pass, fail, inconclusive, effect_violations, p50_latency_ms }`.
- Forbidden default: merging `deterministic`, `cross_check`, and `receiver_self_report` into a single opaque `reputation` score.
- Optional future sharing: signed receipt bundles can be exported and pulled like git commits, allowing peers to inspect *which* `verifier_id` produced each verdict before choosing whether to trust it.

---

## 4. Open Questions for Review

1. **Disputed Receipts:** If provider and requester disagree on `verdict` or `effect_violation`, should the provider still be able to emit a one-sided receipt with `requester_sig: null`, and should local logs record both claims separately?
2. **Privacy of `input_hash` / `output_hash`:** Plain SHA-256 hashes of low-entropy inputs/outputs allow dictionary guessing if receipts are ever shared. Should v0.2 switch to salted commitments (e.g., HMAC with a per-interaction nonce)?
3. **Canonicalization Overhead:** Is RFC 8785 (JCS) the right default for both Python and JS implementations, or is a simpler raw-bytes-envelope wrapper (`payload_b64` + detached signature) less error-prone?
4. **Prompt-Injection Boundary:** Are there specific structural fields or framing conventions in `data` that materially help MCP/LLM hosts enforce isolation in practice?

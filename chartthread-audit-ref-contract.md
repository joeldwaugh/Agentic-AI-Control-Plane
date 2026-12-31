# Chartthread contract: verifying `gateway_audit_ref`

**Draft 0.1.** 29 December 2026.

**Licence:** CC BY-NC 4.0 for this prose. The verifier in [`thread-ward/src/thread_ward/audit_ref.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/audit_ref.py) is Apache-2.0.

This contract closes the Wardthread side of gap G9. Chartthread closed open item OI-03 in Cyber-Knowledge-Graph PR #4 (`e7838f4`). The Admin MCP now verifies a signed `gateway_audit_ref` before promote or rollback. An unverified reference remains untrusted.

## What Wardthread issues

On every gateway decision Wardthread writes a signed audit reference:

| Field | Rule |
|---|---|
| `audit_id` | Unique identifier of this decision record |
| `gen_ai.run.id` | THREAD workflow ID, 32 lowercase hex characters |
| `decision` | `allow`, `deny`, `needs_approval`, or `escalate` |
| `rule_id` | PDP rule that produced the decision |
| `approver` | Human approver when an approval is bound to the workflow; otherwise empty |
| `action` | Tool or admin action |
| `arguments_sha256` | SHA-256 of the canonical arguments |
| `issued_at` / `expires_at` | Unix seconds. Default lifetime is 300 seconds |
| `issuer` | Gateway issuer name |
| `key_id` | Ed25519 key identifier |
| `signature` | Ed25519 signature over the canonical payload, base64 |

The signed payload is the object of those fields except `signature`, `key_id`, and `schema`. Canonical JSON uses sorted keys and no extra whitespace (RFC 8785 subset used by the testbed).

## What Chartthread MUST check

Before the Admin MCP promotes a graph change or accepts an approver identity, it MUST:

1. Require a structured `gateway_audit_ref` object, not a bare string.
2. Verify the Ed25519 signature with the gateway public key obtained from a trusted channel, not from the caller.
3. Reject an expired reference.
4. Require `gen_ai.run.id` to match the workflow under review.
5. Require `approver` to match the named approver.
6. Require `arguments_sha256` to match the promotion manifest or action arguments.
7. Require `decision` to be `allow` for a promotion that claims gateway approval.
8. Optionally look up `audit_id` on the gateway audit API and require the stored record to match.

A failed check MUST refuse the admin action. Chartthread MUST NOT fall back to trusting the caller.

## Reference verifier

```python
from thread_ward.audit_ref import verify_audit_ref

verify_audit_ref(
    ref,
    gateway_public_pem,
    expected_workflow_id=workflow_id,
    expected_approver=approver,
    expected_arguments=manifest,
)
```

The function raises if any required check fails.

## Out of scope here

- Publishing the gateway public key.
- Replacing Ed25519 with Sigstore for this reference. Sigstore MAY be added later using the existing graph-approve path.

"""Signed gateway audit references for Chartthread Admin MCP (G9 / OI-03).

The Cyber Knowledge Graph lives in a separate repository. This module is the
issuer and the reference verifier. Chartthread MUST verify the signature,
the workflow ID, the approver, expiry, and the argument hash before acting
on a `gateway_audit_ref`. Trusting the string the caller passes is not enough.
"""
from __future__ import annotations

import time
import uuid

from thread_proof.schema_ids import schema_id_accepted
from thread_proof.signing import (SigningError, generate_ed25519, key_id_for, sign_ed25519,
                              verify_ed25519)
from thread_proof.thread import valid_workflow_id
from thread_proof.util import digest

SCHEMA_ID = "https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json"
DEFAULT_TTL = 300


class AuditRefError(ValueError):
    pass


def payload_for(ref: dict) -> dict:
    """Canonical signed fields. Signature and key material are excluded."""
    return {
        "audit_id": ref["audit_id"],
        "gen_ai.run.id": ref["gen_ai.run.id"],
        "decision": ref["decision"],
        "rule_id": ref.get("rule_id", ""),
        "approver": ref.get("approver", ""),
        "action": ref.get("action", ""),
        "arguments_sha256": ref.get("arguments_sha256", ""),
        "issued_at": ref["issued_at"],
        "expires_at": ref["expires_at"],
        "issuer": ref["issuer"],
    }


class AuditAuthority:
    """Gateway-side issuer of signed audit references."""

    def __init__(self, issuer: str = "wardthread-gateway"):
        self.issuer = issuer
        self.private_pem, self.public_pem = generate_ed25519()
        self.key_id = key_id_for(self.public_pem)
        self._records: dict[str, dict] = {}

    def issue(self, *, workflow_id: str, decision: str, rule_id: str = "",
              approver: str = "", action: str = "", arguments=None,
              now: int | None = None, ttl: int = DEFAULT_TTL) -> dict:
        if not valid_workflow_id(workflow_id):
            raise AuditRefError("audit reference requires a valid workflow ID")
        issued = int(now if now is not None else time.time())
        ref = {
            "schema": SCHEMA_ID,
            "audit_id": "aud-" + uuid.uuid4().hex,
            "gen_ai.run.id": workflow_id,
            "decision": decision,
            "rule_id": rule_id,
            "approver": approver,
            "action": action,
            "arguments_sha256": digest(arguments if arguments is not None else {}),
            "issued_at": issued,
            "expires_at": issued + ttl,
            "issuer": self.issuer,
            "key_id": self.key_id,
        }
        ref["signature"] = sign_ed25519(self.private_pem, payload_for(ref))
        self._records[ref["audit_id"]] = ref
        return ref

    def lookup(self, audit_id: str) -> dict | None:
        return self._records.get(audit_id)


def verify_audit_ref(ref: dict | None, public_pem: bytes | str, *,
                     expected_workflow_id: str | None = None,
                     expected_approver: str | None = None,
                     expected_arguments=None, now: int | None = None) -> dict:
    """Verify a gateway audit reference. Chartthread Admin MCP MUST call this."""
    if not isinstance(ref, dict):
        raise AuditRefError("audit reference missing")
    for field in ("audit_id", "gen_ai.run.id", "decision", "issued_at", "expires_at",
                  "issuer", "signature"):
        if field not in ref:
            raise AuditRefError(f"audit reference missing {field}")
    if not valid_workflow_id(ref["gen_ai.run.id"]):
        raise AuditRefError("audit reference workflow ID is not a 128-bit hex value")
    try:
        verify_ed25519(public_pem, payload_for(ref), ref["signature"])
    except SigningError as e:
        raise AuditRefError("audit reference signature verification failed") from e
    clock = int(now if now is not None else time.time())
    if clock >= int(ref["expires_at"]):
        raise AuditRefError("audit reference expired")
    if expected_workflow_id and ref["gen_ai.run.id"] != expected_workflow_id:
        raise AuditRefError("audit reference workflow ID mismatch")
    if expected_approver is not None and ref.get("approver") != expected_approver:
        raise AuditRefError("audit reference approver mismatch")
    if expected_arguments is not None:
        if ref.get("arguments_sha256") != digest(expected_arguments):
            raise AuditRefError("audit reference argument hash mismatch")
    if ref.get("decision") not in {"allow", "deny", "needs_approval", "escalate"}:
        raise AuditRefError("audit reference decision is not recognised")
    schema_id = ref.get("schema")
    if schema_id is not None and not schema_id_accepted(schema_id, SCHEMA_ID):
        raise AuditRefError("audit reference schema identifier is not recognised")
    return {"verified": True, "audit_id": ref["audit_id"],
            "workflow_id": ref["gen_ai.run.id"], "approver": ref.get("approver", "")}

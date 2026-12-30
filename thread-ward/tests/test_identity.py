"""Standalone Wardthread identity, NHI, and audit-ref unit tests."""
from __future__ import annotations

import copy
import time

import pytest

from thread_ward.attestation import evaluate as evaluate_attestation, stub_verdict
from thread_ward.audit_ref import AuditAuthority, AuditRefError, verify_audit_ref
from thread_ward.nhi import TrustDomain
from thread_ward.thread import (RUN_ID_ATTR, TOKEN_RUN_ID_CLAIM, WorkflowStore,
                             baggage_header, baggage_run_id, configured_max_delegation_depth,
                             configured_thread_profile, correlate_saas, mcp_meta_run_id,
                             mcp_params_with_meta, mint_workflow_id, span_attributes,
                             strip_baggage_for_external, valid_workflow_id)


def test_mint_workflow_id_is_128_bit_hex():
    a, b = mint_workflow_id(), mint_workflow_id()
    assert valid_workflow_id(a) and valid_workflow_id(b) and a != b


def test_span_attributes_cover_agent_tool_mcp_a2a():
    wid = mint_workflow_id()
    for operation in ("invoke_agent", "execute_tool", "mcp", "a2a"):
        attrs = span_attributes(wid)
        attrs["gen_ai.operation.name"] = operation
        assert attrs[RUN_ID_ATTR] == wid


def test_baggage_and_mcp_meta_are_correlation_only():
    wid = mint_workflow_id()
    header = baggage_header(wid)
    assert baggage_run_id(header) == wid
    params = mcp_params_with_meta({"name": "read_alert", "arguments": {}}, wid)
    assert mcp_meta_run_id(params) == wid
    stripped = strip_baggage_for_external({"baggage": header, "traceparent": "x"})
    assert "baggage" not in stripped and stripped["traceparent"] == "x"


def test_conversation_and_workflow_are_many_to_many():
    store = WorkflowStore()
    w1 = store.mint(principal="user:a", trigger="chat", purpose="change", conversation_id="conv-A")
    w2 = store.mint(principal="user:a", trigger="chat", purpose="report", conversation_id="conv-A")
    store.bind_conversation(w1.workflow_id, "conv-B")
    links = store.links()
    assert ("conv-A", w1.workflow_id) in links
    assert ("conv-A", w2.workflow_id) in links
    assert ("conv-B", w1.workflow_id) in links


def test_saas_correlation_quality():
    store = WorkflowStore()
    shared = correlate_saas(conversation_id="conv-9", store=store, tool="read")
    assert shared["quality"] == "shared_id"
    again = correlate_saas(conversation_id="conv-9", store=store)
    assert again["workflow_id"] == shared["workflow_id"]
    inferred = correlate_saas(user="u", client="c", tool="t", observed_at="now", store=store)
    assert inferred["quality"] == "inferred"
    bound = correlate_saas(shared_run_id=shared["workflow_id"], store=store)
    assert bound["quality"] == "shared_id"


def test_svid_proofing_rejects_tamper_and_wrong_audience():
    td = TrustDomain()
    wid = "spiffe://example.invalid/agents/xdr-alert-triage"
    svid = td.issue_svid(wid, "tool-gateway")
    assert td.verify_svid(svid, audience="tool-gateway", expected_id=wid).ok
    assert not td.verify_svid(svid + "x", audience="tool-gateway").ok
    assert not td.verify_svid(svid, audience="other").ok
    td.revoke(wid)
    assert td.verify_svid(svid, audience="tool-gateway").reason == "svid_revoked"


def test_attestation_stub_denies_stale_or_failed():
    now = int(time.time())
    ok, _ = evaluate_attestation(stub_verdict(fresh_until=now + 10), required=True, now=now)
    assert ok
    assert not evaluate_attestation(stub_verdict(verdict="fail"), required=True, now=now)[0]
    assert not evaluate_attestation(None, required=True, now=now)[0]
    assert not evaluate_attestation(stub_verdict(fresh_until=now - 1), required=True, now=now)[0]
    assert evaluate_attestation(None, required=False, now=now)[0]


def test_signed_audit_ref_verifies_and_rejects_tamper():
    auth = AuditAuthority()
    wid = mint_workflow_id()
    ref = auth.issue(workflow_id=wid, decision="allow", rule_id="within_scope",
                     approver="human:soc-lead", action="read_alert", arguments={"id": "a1"})
    verified = verify_audit_ref(ref, auth.public_pem, expected_workflow_id=wid,
                                expected_approver="human:soc-lead", expected_arguments={"id": "a1"})
    assert verified["verified"] is True
    bad = copy.deepcopy(ref)
    bad["approver"] = "human:attacker"
    with pytest.raises(AuditRefError):
        verify_audit_ref(bad, auth.public_pem)
    with pytest.raises(AuditRefError):
        verify_audit_ref(ref, auth.public_pem, expected_workflow_id=mint_workflow_id())
    with pytest.raises(AuditRefError):
        verify_audit_ref({"audit_id": "x"}, auth.public_pem)


def test_config_defaults_are_production_safe(monkeypatch):
    monkeypatch.delenv("THREAD_PROFILE", raising=False)
    monkeypatch.delenv("THREAD_MAX_DELEGATION_DEPTH", raising=False)
    assert configured_thread_profile() == "production"
    assert configured_thread_profile("unknown") == "production"
    assert configured_max_delegation_depth() == 8
    assert configured_max_delegation_depth("nope") == 8
    assert TOKEN_RUN_ID_CLAIM == "thread.run_id"

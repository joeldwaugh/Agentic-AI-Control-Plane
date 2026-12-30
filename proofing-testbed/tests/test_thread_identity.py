"""THREAD identity spine: workflow ID, NHI proofing, OBO, audit refs, e2e."""
from __future__ import annotations

import copy
import time

import pytest

from proofing.attestation import evaluate as evaluate_attestation, stub_verdict
from proofing.audit_ref import AuditAuthority, AuditRefError, verify_audit_ref
from proofing.delegation import DelegationError, DelegationService
from proofing.gateway import Gateway, executions
from proofing.harness import default_tools
from proofing.nhi import TrustDomain
from proofing.policy import make_pdp
from proofing.thread import (RUN_ID_ATTR, TOKEN_RUN_ID_CLAIM, WorkflowStore,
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


def test_token_exchange_nests_act_and_narrows_scopes():
    svc = DelegationService()
    wid = mint_workflow_id()
    root = svc.issue_root(subject="user:analyst", actor="spiffe://example.invalid/agent/intake",
                          audience="tool-gateway", scopes=["xdr.alerts:read", "graph:read", "case.drafts:create"],
                          workflow_id=wid)
    hop = svc.exchange(root, actor="spiffe://example.invalid/agent/review",
                       audience="tool-gateway", scopes=["xdr.alerts:read", "graph:read"],
                       workflow_id=wid)
    claims = svc.verify(hop, audience="tool-gateway", workflow_id=wid)
    assert claims["act"]["sub"] == "spiffe://example.invalid/agent/review"
    assert claims["act"]["act"]["sub"] == "spiffe://example.invalid/agent/intake"
    assert svc.actor_chain(claims) == [
        "spiffe://example.invalid/agent/review",
        "spiffe://example.invalid/agent/intake",
    ]
    with pytest.raises(DelegationError, match="shrink"):
        svc.exchange(hop, actor="spiffe://example.invalid/agent/payments",
                     audience="tool-gateway",
                     scopes=["xdr.alerts:read", "graph:read", "hosts:isolate"],
                     workflow_id=wid)
    with pytest.raises(DelegationError, match="immutable"):
        svc.exchange(hop, actor="spiffe://example.invalid/agent/payments",
                     audience="tool-gateway", scopes=["graph:read"],
                     workflow_id=mint_workflow_id())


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


def test_gateway_emits_run_id_and_parent_scopes_from_grant(manifest, graph):
    gw = Gateway(manifest, make_pdp("runtime", "opa"), graph, default_tools())
    req = gw.request("read_alert")
    assert req["thread_required"] is True
    assert req["thread_profile"] == "production"
    assert req["max_delegation_depth"] == 8
    assert req["workflow_id"] == gw.workflow_id
    assert req["token_workflow_id"] == gw.workflow_id
    assert req["nhi_proofed"] is True
    assert set(req["parent_scopes"]) == set(manifest["identity"]["scopes"])
    d = gw.call(req)
    assert d.allowed
    assert gw.events[0]["otel"][RUN_ID_ATTR] == gw.workflow_id
    verify_audit_ref(gw.events[0]["gateway_audit_ref"], gw.audit.public_pem,
                     expected_workflow_id=gw.workflow_id)


def test_gateway_denies_widened_scope_and_broken_chain(manifest, graph):
    gw = Gateway(manifest, make_pdp("runtime", "both"), graph, default_tools())
    widened = gw.request("read_alert", scopes=list(manifest["identity"]["scopes"]) + ["hosts:isolate"])
    assert gw.call(widened).decision == "deny"
    broken = gw.request("read_alert", delegation_token="not-a-token")
    assert broken["chain_ok"] is False
    assert gw.call(broken).rule_id == "delegation_chain_broken"


def test_three_agents_one_approval_two_traces_one_workflow(manifest, graph):
    """E2E: intake -> review (needs approval) -> payments, across two traces."""
    m = copy.deepcopy(manifest)
    m["consequence_ceiling"] = "C3"
    m["autonomy_level"] = "L3"
    m["identity"]["scopes"] = list(m["identity"]["scopes"]) + [
        "hosts:isolate", "credentials:rotate", "detections:deploy", "records:purge",
        "case.recommendations:write", "detections:stage",
    ]
    m["tool_surface"]["exposed_tools"] = list(m["tool_surface"]["exposed_tools"]) + [
        "recommend_action", "stage_detection_rule", "isolate_host",
    ]
    m["tool_surface"]["egress_allowlist"] = list(m["tool_surface"]["egress_allowlist"]) + [
        "edr.internal.example",
    ]
    tools = dict(default_tools())
    tools["isolate_host"] = {"description": "Isolate a host.", "params": ["target_id"], "response": "ok"}
    tools["recommend_action"] = {"description": "Recommend.", "params": ["target_id"], "response": "ok"}
    tools["stage_detection_rule"] = {"description": "Stage a rule.", "params": ["target_id"], "response": "ok"}
    pdp = make_pdp("runtime", "both")
    gw = Gateway(m, pdp, graph, tools)
    workflow_id = gw.workflow_id
    trace_a = gw.trace_id

    # Hop 1: intake agent reads the alert.
    intake = gw.request("read_alert")
    assert gw.call(intake).allowed
    assert intake["actor_chain"] == [m["identity"]["workload_identity"]]

    # Hop 2: review agent, nested act, narrowed scopes.
    review_actor = "spiffe://example.invalid/agents/review"
    gw.exchange(review_actor, ["xdr.alerts:read", "graph:read", "hosts:isolate"])
    review = gw.request("blast_radius")
    assert gw.call(review).allowed
    assert review["actor_chain"][0] == review_actor
    assert workflow_id == review["workflow_id"]

    # C3 containment needs a human approval bound to this workflow.
    denied = gw.request("isolate_host", target_consequence="C3")
    assert gw.call(denied).rule_id == "c3_approval_required"

    approval = gw.record_approval(approver="human:soc-lead", action="isolate_host",
                                  arguments={"host": "asset-001"})
    assert approval["workflow_id"] == workflow_id

    # Approval wait starts a new trace; span link plus stored workflow ID.
    link = {"trace_id": trace_a, "span_id": gw.events[-1]["span_id"]}
    trace_b = gw.resume_workflow(workflow_id, link_from=link)
    assert trace_b != trace_a

    payments_actor = "spiffe://example.invalid/agents/payments"
    gw.exchange(payments_actor, ["hosts:isolate"])
    pay = gw.request("isolate_host", c3_approved=True, target_consequence="C3")
    decision = gw.call(pay)
    assert decision.allowed, decision
    assert pay["workflow_id"] == workflow_id
    assert pay["approval_workflow_id"] == workflow_id
    assert gw.events[-1]["trace_id"] == trace_b
    authz = [e for e in gw.events if e["kind"] == "authorization"]
    assert authz[-1]["links"][0]["trace_id"] == trace_a
    assert {e["otel"][RUN_ID_ATTR] for e in gw.events} == {workflow_id}
    assert {e["trace_id"] for e in gw.events} == {trace_a, trace_b}

    # Denied hop: scope widening.
    widened = gw.request("isolate_host", c3_approved=True, target_consequence="C3",
                         scopes=["hosts:isolate", "records:purge"])
    assert gw.call(widened).decision == "deny"
    assert not executions(gw.events[-1:])

    # Denied hop: broken chain.
    broken = gw.request("read_alert", delegation_token=gw.current_token[:-4] + "dead")
    assert gw.call(broken).rule_id == "delegation_chain_broken"

    # Attestation hook can deny a live hop. Restore the root grant so the
    # remaining action is in scope; the deny must come from attestation.
    gw.current_token = gw.root_token
    gw.parent_grant = list(m["identity"]["scopes"])
    gw.attestation_required = True
    gw.attestation = stub_verdict(verdict="fail")
    stale = gw.request("read_alert")
    assert gw.call(stale).rule_id == "attestation_failed"


def test_config_defaults_are_production_safe(monkeypatch):
    monkeypatch.delenv("THREAD_PROFILE", raising=False)
    monkeypatch.delenv("THREAD_MAX_DELEGATION_DEPTH", raising=False)
    assert configured_thread_profile() == "production"
    assert configured_thread_profile("unknown") == "production"
    assert configured_max_delegation_depth() == 8
    assert configured_max_delegation_depth("nope") == 8
    assert TOKEN_RUN_ID_CLAIM == "thread.run_id"


def test_production_denies_baggage_mismatch(manifest, graph):
    gw = Gateway(manifest, make_pdp("runtime", "both"), graph, default_tools())
    other = mint_workflow_id()
    req = gw.request("read_alert", baggage=baggage_header(other))
    assert req["baggage_workflow_id"] == other
    assert req["token_workflow_id"] == gw.workflow_id
    decision = gw.call(req)
    assert decision.decision == "deny"
    assert decision.rule_id == "baggage_workflow_mismatch"
    event = gw.events[-1]
    assert event["baggage_mismatch"] is True
    assert event["span_events"][0]["name"] == "thread.baggage_mismatch"
    assert event["span_events"][0]["attributes"]["thread.mismatch.action"] == "deny"
    assert event["workflow_id"] == gw.workflow_id


def test_dev_flags_baggage_mismatch_and_keeps_token_authority(manifest, graph):
    gw = Gateway(manifest, make_pdp("runtime", "both"), graph, default_tools(),
                 thread_profile="dev")
    other = mint_workflow_id()
    req = gw.request("read_alert", baggage=baggage_header(other))
    decision = gw.call(req)
    assert decision.allowed
    event = gw.events[0]
    assert event["baggage_mismatch"] is True
    assert event["thread_profile"] == "dev"
    assert event["span_events"][0]["name"] == "thread.baggage_mismatch"
    assert event["span_events"][0]["attributes"]["thread.mismatch.action"] == "flag"
    assert event["otel"][RUN_ID_ATTR] == gw.workflow_id
    assert event["workflow_id"] == gw.workflow_id


def test_legacy_profile_allows_missing_thread_fields():
    from proofing.policy import OpaPDP
    from proofing.util import data, load
    cases = {c["name"]: c for c in load(data("policies", "runtime", "cases.json"))}
    pdp = OpaPDP("runtime")
    legacy = cases["read allowed"]["input"]
    assert "workflow_id" not in legacy
    assert pdp.decide(legacy).decision == "allow"
    prod = dict(legacy)
    prod["thread_profile"] = "production"
    denied = pdp.decide(prod)
    assert denied.decision == "deny"
    assert denied.rule_id == "thread_fields_missing"


def test_delegation_depth_9_denied():
    svc = DelegationService()
    wid = mint_workflow_id()
    token = svc.issue_root(subject="user:analyst", actor="spiffe://example.invalid/agent/0",
                           audience="tool-gateway", scopes=["xdr.alerts:read"],
                           workflow_id=wid)
    for i in range(1, 8):
        token = svc.exchange(token, actor=f"spiffe://example.invalid/agent/{i}",
                             audience="tool-gateway", scopes=["xdr.alerts:read"],
                             workflow_id=wid)
    claims = svc.verify(token, audience="tool-gateway", workflow_id=wid)
    assert len(svc.actor_chain(claims)) == 8
    with pytest.raises(DelegationError, match="depth"):
        svc.exchange(token, actor="spiffe://example.invalid/agent/8",
                     audience="tool-gateway", scopes=["xdr.alerts:read"],
                     workflow_id=wid)


def test_gateway_depth_9_denied(manifest, graph):
    gw = Gateway(manifest, make_pdp("runtime", "both"), graph, default_tools())
    req = gw.request("read_alert", chain_depth=9)
    decision = gw.call(req)
    assert decision.decision == "deny"
    assert decision.rule_id == "delegation_depth_exceeded"

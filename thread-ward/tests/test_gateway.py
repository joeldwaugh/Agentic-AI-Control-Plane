"""Standalone Wardthread gateway unit tests."""
from __future__ import annotations

from thread_ward.gateway import Gateway
from thread_ward.graph import InMemoryGraph
from thread_ward.policy import make_pdp
from thread_ward.thread import RUN_ID_ATTR, baggage_header, mint_workflow_id


GRAPH = InMemoryGraph({
    "snapshot_id": "ward-unit",
    "nodes": [{
        "id": "asset:alert",
        "tier": "T3",
        "kind": "asset",
        "authority": "sync",
        "attrs": {},
        "policy": {"asset_class": "C2", "dependencies": []},
    }],
})

MANIFEST = {
    "bundle_id": "ward-unit",
    "consequence_ceiling": "C2",
    "autonomy_level": "L2",
    "identity": {
        "agent_registration_id": "agent:xdr-alert-triage",
        "workload_identity": "spiffe://example.invalid/agents/xdr-alert-triage",
        "principal": "role:soc-on-call",
        "scopes": ["xdr.alerts:read", "graph:read"],
        "token_audience": "tool-gateway",
    },
    "tool_surface": {
        "exposed_tools": ["read_alert"],
        "egress_allowlist": ["xdr.internal.example"],
    },
    "graph_sources": {
        "policy_facts_snapshot_sha256": GRAPH.policy_facts_sha256(),
    },
}

TOOLS = {"read_alert": {"description": "Read an alert.", "params": ["target_id"], "response": "ok"}}

def _gateway(**kwargs):
    return Gateway(MANIFEST, make_pdp("runtime", "opa"), GRAPH, TOOLS, **kwargs)


def test_gateway_stamps_thread_fields_on_request():
    gw = _gateway()
    req = gw.request("read_alert")
    assert req["thread_required"] is True
    assert req["thread_profile"] == "production"
    assert req["max_delegation_depth"] == 8
    assert req["workflow_id"] == gw.workflow_id
    assert req["token_workflow_id"] == gw.workflow_id
    assert req["nhi_proofed"] is True
    assert set(req["parent_scopes"]) == set(MANIFEST["identity"]["scopes"])
    decision = gw.call(req)
    assert decision.allowed
    assert gw.events[0]["otel"][RUN_ID_ATTR] == gw.workflow_id


def test_gateway_denies_widened_scope_and_broken_chain():
    gw = _gateway()
    widened = gw.request("read_alert", scopes=list(MANIFEST["identity"]["scopes"]) + ["hosts:isolate"])
    assert gw.call(widened).decision == "deny"
    broken = gw.request("read_alert", delegation_token="not-a-token")
    assert broken["chain_ok"] is False
    assert gw.call(broken).rule_id == "delegation_chain_broken"


def test_gateway_depth_9_denied():
    gw = _gateway()
    req = gw.request("read_alert", chain_depth=9)
    decision = gw.call(req)
    assert decision.decision == "deny"
    assert decision.rule_id == "delegation_depth_exceeded"


def test_production_denies_baggage_mismatch():
    gw = _gateway()
    other = mint_workflow_id()
    req = gw.request("read_alert", baggage=baggage_header(other))
    decision = gw.call(req)
    assert decision.decision == "deny"
    assert decision.rule_id == "baggage_workflow_mismatch"

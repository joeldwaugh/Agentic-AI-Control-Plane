"""Standalone Wardthread delegation unit tests."""
from __future__ import annotations

import pytest

from thread_ward.delegation import DelegationError, DelegationService
from thread_ward.thread import mint_workflow_id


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

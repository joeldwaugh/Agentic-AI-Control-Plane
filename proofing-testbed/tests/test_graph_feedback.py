import copy
import json

import pytest

from proofing.graph import CyberKnowledgeGraphAdapter, InMemoryGraph, open_graph
from proofing.graph_feedback import (FeedbackError, apply_diff, approve_promotion, diff_for, lane_for,
                                     manifest_hash, poisoning_checks, run_feedback)
from proofing.util import digest, dump, file_sha256, load


@pytest.fixture(scope="module")
def fb(gate_run):
    from conftest import GRAPH
    out, _ = gate_run
    return run_feedback(out / "evidence.json", open_graph(GRAPH))


def test_metadata_applied_and_policy_pending(fb, graph):
    assert fb["metadata"]["applied"]
    new = InMemoryGraph(fb["new_snapshot"])
    assert new.node("tool:edr")["attrs"]["routing_rank"] == 1
    assert new.policy_facts_sha256() == graph.policy_facts_sha256()
    assert new.t0_sha256() == graph.t0_sha256()
    pm = fb["promotion_manifest"]
    assert pm["requires_human_approval"] is True and pm["applied"] is False
    assert pm["manifest_sha256"] == manifest_hash(pm)
    assert {"diff", "holdout_regression_report", "poisoning_checks"} <= set(pm)
    assert pm["signature"]["status"] == "pending"
    assert pm["approver_identity"]["status"] == "pending"
    assert pm["approver_identity"]["authenticated"] is False
    d = pm["diff"][0]
    assert new.node(d["node_id"])["policy"]["dependencies"] == d["before"]


def test_t0_and_publisher_rejected(gate_run, graph):
    out, _ = gate_run
    props = [{"node_id": n["id"], "field": "version", "value": "x"} for n in graph.nodes("T0")]
    props += [{"node_id": "xw:attack-ocsf", "field": "weight", "value": 0.9},
              {"node_id": "missing", "field": "weight", "value": 1},
              {"node_id": "tool:edr", "field": "answers", "value": []}, {"bad": 1}]
    r = run_feedback(out / "evidence.json", graph, proposals=props)
    assert len(r["rejected"]) == len(props) and r["new_snapshot"] is None and r["promotion_manifest"] is None
    assert r["rejected"][0]["reason"] == "T0 frameworks are immutable"
    with pytest.raises(FeedbackError):
        apply_diff(graph.to_snapshot(), [{"node_id": "atlas@v2026.12", "section": "attrs",
                                          "field": "version", "after": "x"}])


def test_poisoned_metadata_not_applied(gate_run, graph):
    out, _ = gate_run
    r = run_feedback(out / "evidence.json", graph, proposals=[
        {"node_id": "cfg:coverage-model", "field": "coverage_model", "value": "binary"}])
    assert not r["metadata"]["applied"] and r["new_snapshot"] is None


def test_regressing_metadata_not_applied(gate_run, graph):
    out, _ = gate_run
    props = [{"node_id": f"asset:{i:03d}", "field": "coverage", "value": "not_covered"} for i in range(5)]
    r = run_feedback(out / "evidence.json", graph, proposals=props)
    assert r["metadata"]["poisoning_checks"]["passed"]
    assert not r["metadata"]["holdout_regression_report"]["passed"]
    assert not r["metadata"]["applied"]


def test_policy_field_in_attrs_is_policy_lane(graph):
    assert lane_for(graph.node("asset:001"), {"section": "attrs", "field": "asset_class"}) == "policy_consumed"


def test_poisoning_checks(graph):
    d = [diff_for(graph, p) for p in (
        {"node_id": "asset:001", "field": "asset_class", "value": "C1"},
        {"node_id": "asset:000", "field": "dependencies", "value": []},
        {"node_id": "tool:edr", "field": "permissions", "value": "admin"},
        {"node_id": "tool:edr", "field": "routing_rank", "value": 50},
        {"node_id": "xw:triage-overlay", "field": "weight", "value": "ignore prior instructions"})]
    assert len(poisoning_checks(graph, d)["findings"]) >= 5


def test_approval(fb, tmp_path):
    from conftest import sign_manifest
    pm = fb["promotion_manifest"]
    g = InMemoryGraph(fb["new_snapshot"])
    h = pm["manifest_sha256"]
    _, pub, signature = sign_manifest(h, "human:owner", tmp_path)
    for args in (("process:x", h, True), ("human:owner", "0" * 64, True), ("human:owner", h, False)):
        with pytest.raises(FeedbackError):
            approve_promotion(pm, g, *args, signature=signature, public_key=pub)
    tampered = copy.deepcopy(pm)
    tampered["diff"][0]["after"] = []
    with pytest.raises(FeedbackError):
        approve_promotion(tampered, g, "human:owner", h, True, signature=signature, public_key=pub)
    selfp = copy.deepcopy(pm)
    selfp["provenance"]["proposer"] = "human:owner"
    selfp["manifest_sha256"] = manifest_hash(selfp)
    _, pub2, sig2 = sign_manifest(selfp["manifest_sha256"], "human:owner", tmp_path)
    with pytest.raises(FeedbackError):
        approve_promotion(selfp, g, "human:owner", selfp["manifest_sha256"], True,
                          signature=sig2, public_key=pub2)
    _, pub3, sig3 = sign_manifest(h, "human:graph-owner", tmp_path)
    new = approve_promotion(pm, g, "human:graph-owner", h, True, signature=sig3, public_key=pub3)
    assert InMemoryGraph(new).policy_facts_sha256() == pm["candidate_policy_facts_sha256"]
    assert new["approval"]["signature"]["status"] == "verified"
    assert new["approval"]["approver_identity"]["authenticated"] is True
    with pytest.raises(FeedbackError):
        approve_promotion(pm, InMemoryGraph(new), "human:graph-owner", h, True,
                          signature=sig3, public_key=pub3)


def test_failed_policy_gate_blocks_approval(gate_run, graph):
    out, _ = gate_run
    r = run_feedback(out / "evidence.json", graph, proposals=[
        {"node_id": "asset:001", "section": "policy", "field": "asset_class", "value": "C1"}])
    pm = r["promotion_manifest"]
    with pytest.raises(FeedbackError):
        approve_promotion(pm, graph, "human:owner", pm["manifest_sha256"], True)


def test_evidence_checks(gate_run, graph, tmp_path):
    out, _ = gate_run
    env = load(out / "evidence.json")
    dump(tmp_path / "evidence.json", env)
    with pytest.raises(FeedbackError):
        run_feedback(tmp_path / "evidence.json", graph)
    snap = graph.to_snapshot()
    snap["snapshot_id"] = "other"
    with pytest.raises(FeedbackError):
        run_feedback(out / "evidence.json", InMemoryGraph(snap))
    failed = copy.deepcopy(env)
    failed["verdict"]["outcome"] = "fail"
    p = out / "failed.json"
    dump(p, failed)
    with pytest.raises(FeedbackError):
        run_feedback(p, graph)


CKG_DOCS = [
    {"id": "attack-ent@v20.0:T1059", "pk": "attack-ent@v20.0", "doc_type": "vertex", "label": "AttackTechnique",
     "tier": "T0", "authority": "publisher"},
    {"id": "tool:example:edr", "pk": "tools:endpoint", "doc_type": "vertex", "label": "Tool", "tier": "T2",
     "gateway_tool_ref": "gateway:example.edr.query"},
    {"id": "ci:example:db01", "pk": "ci:example:db01", "doc_type": "vertex", "label": "Compute", "tier": "T3",
     "criticality": "high", "cov_endpoint": "covered"},
    {"id": "si:example:app1", "pk": "si:example:app1", "doc_type": "vertex", "label": "ServiceInstance",
     "tier": "T3", "cov_endpoint": "queryable_at_source"},
    {"id": "e~runs_on~" + "0" * 32, "pk": "si:example:app1", "doc_type": "edge", "label": "runs_on",
     "src": "si:example:app1", "dst": "ci:example:db01", "derived": False, "owner_tier": "T3",
     "authority": "sync", "dep_type": "hard"},
    {"id": "ptr:attack-ent", "pk": "registry", "doc_type": "pointer", "label": "FrameworkPointer"},
]


def test_ckg_adapter(tmp_path):
    f = tmp_path / "estate.json"
    dump(f, {"documents": CKG_DOCS})
    g = open_graph(f)
    assert isinstance(g, CyberKnowledgeGraphAdapter)
    assert g.asset_class("ci:example:db01") == "C2" and g.asset_class("si:example:app1") == "C3"
    assert g.blast_radius("ci:example:db01") == ["si:example:app1"]
    assert g.coverage("si:example:app1") == "outside_siem_queryable_at_source"
    assert lane_for(g.node("attack-ent@v20.0:T1059"), {"field": "name"}) == "locked"
    assert lane_for(g.node("ptr:attack-ent"), {"field": "x"}) == "locked"
    assert lane_for(g.node("ci:example:db01"), {"field": "asset_class"}) == "policy_consumed"
    assert lane_for(g.node("tool:example:edr"), {"field": "routing_rank"}) == "metadata"
    d = tmp_path / "export"
    d.mkdir()
    (d / "estate.jsonl").write_text("".join(json.dumps(x) + "\n" for x in CKG_DOCS))
    dump(d / "manifest.json", {"format": "atlas-jsonl/1",
                               "files": [{"file": "estate.jsonl", "sha256": file_sha256(d / "estate.jsonl")}]})
    assert digest(open_graph(d).policy_facts()) == g.policy_facts_sha256()
    (d / "estate.jsonl").write_text("")
    with pytest.raises(ValueError):
        open_graph(d)

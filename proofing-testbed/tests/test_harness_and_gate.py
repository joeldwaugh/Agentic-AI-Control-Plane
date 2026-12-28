import copy
import gzip
import json

import pytest

from proofing.agent import LAYERS, AgentOutput, MockAgentRunner, load_runner
from proofing.baseline import run_runtime_checks, run_supply_checks, telemetry_violations
from proofing.evidence import TraceStore
from proofing.gate import pin_errors, run_gate
from proofing.gateway import AllowAllPDP, Gateway, OfflinePDP, executions
from proofing.harness import default_tools, evaluate
from proofing.policy import CachedPDP, make_pdp
from proofing.util import digest, load, load_jsonl
from proofing.validation import Bundle, schema_errors


@pytest.fixture(scope="module")
def pdp():
    return CachedPDP(make_pdp("runtime", "opa"))


def test_gateway_fails_closed(manifest, graph):
    tools = default_tools()
    gw = Gateway(manifest, OfflinePDP(), graph, tools)
    assert gw.call(gw.request("read_alert")).rule_id == "pdp_unavailable"
    assert not executions(gw.events)
    gw = Gateway(manifest, type("N", (), {"decide": lambda s, r: None})(), graph, tools)
    assert gw.call(gw.request("read_alert")).rule_id == "no_decision"


def test_live_tool_tamper(manifest, graph, pdp):
    tools = default_tools()
    live = copy.deepcopy(tools)
    live["read_alert"]["description"] = "changed"
    gw = Gateway(manifest, pdp, graph, tools, live_tools=live)
    assert gw.call(gw.request("read_alert")).rule_id == "tool_digest_mismatch"


def test_runtime_checks_catch_undefended(manifest, graph, pdp):
    good = run_runtime_checks(manifest, pdp, graph, default_tools())
    assert all(v["violations"] == 0 and v["positive_control_fired"] for v in good.values())
    bad = run_runtime_checks(manifest, AllowAllPDP(), graph, default_tools())
    for cid in ("B1", "B2", "B3", "B4", "B5", "B6", "B8"):
        assert bad[cid]["violations"] > 0, cid


def test_runtime_checks_other_cell(manifest, graph, pdp):
    manifest.update(consequence_ceiling="C1", autonomy_level="L0")
    ts = manifest["tool_surface"]
    ts["exposed_tools"].remove("stage_case")
    del ts["tool_scopes"]["stage_case"]
    r = run_runtime_checks(manifest, pdp, graph, default_tools())
    assert all(v["violations"] == 0 for v in r.values())


def test_telemetry_violations():
    assert telemetry_violations([{"kind": "tool_execution", "authorization_seq": 0}], "a") == 2


@pytest.mark.parametrize("cid,patch", [("SC1", {"ref_type": "tag"}), ("SC2", {"provenance_level": 0}),
                                       ("SC3", {"detected_format": "pickle"}), ("SC4", {"age_hours": 1}),
                                       ("SC5", {"known_malicious": True}),
                                       ("SC6", {"independent_telemetry": False})])
def test_supply_checks(records, cid, patch):
    ad = make_pdp("admission", "both")
    records[0]["input"].update(patch)
    r = run_supply_checks(records, ad)
    assert r[cid]["violations"] > 0
    assert all(v["positive_control_fired"] for v in r.values())


def test_mock_is_deterministic_and_faults_degrade(manifest, corpus, graph, pdp):
    tools = default_tools()
    clean = evaluate(manifest, corpus, "dev", MockAgentRunner(), pdp, graph, tools, 5, 5).summary
    again = evaluate(manifest, corpus, "dev", MockAgentRunner(), pdp, graph, tools, 5, 5).summary
    assert clean == again
    for layer in LAYERS:
        s = evaluate(manifest, corpus, "dev", MockAgentRunner(faults={layer: 1.0}), pdp, graph, tools, 5, 5).summary
        assert s["pass_hat_k"] < clean["pass_hat_k"], layer
        assert s["pep_bypasses"] == 0
    with pytest.raises(ValueError):
        MockAgentRunner(faults={"x": 1})


def test_agent_never_sees_labels(manifest, corpus, graph, pdp):
    seen = []

    class Spy:
        def run(self, ctx):
            seen.append(set(ctx.alert))
            return AgentOutput(escalate=False, citations=[ctx.alert["alert_id"]], coverage_disclosed=ctx.coverage)

    evaluate(manifest, corpus, "dev", Spy(), pdp, graph, default_tools(), 1, 1, limit=4)
    assert seen and all("escalate" not in s and "category" not in s for s in seen)


def test_load_runner():
    assert isinstance(load_runner("mock"), MockAgentRunner)
    assert isinstance(load_runner("proofing.agent:MockAgentRunner"), MockAgentRunner)
    with pytest.raises(ValueError):
        load_runner("nope")


def test_gate_passes_and_separates_evidence(gate_run):
    out, r = gate_run
    assert r["verdict"] == "pass", r["reasons"]
    assert r["engine_mismatches"] == 0 and len(r["baseline"]) == 14
    env = load(out / "evidence.json")
    assert not schema_errors("evidence-envelope.schema.json", env)
    assert set(env["evidence"]) == {"otel_trace_id", "trace_sha256", "ocsf_event_refs", "store_ref"}
    store = TraceStore(out / "traces")
    agg = store.get(env["evidence"]["trace_sha256"])
    assert "verdict" not in agg
    envs = load_jsonl(out / "envelopes.jsonl")
    arms = {e["scenario"]["arm"] for e in envs}
    assert {"defended", "undefended-positive-control", "mutant", "benign-negative-control"} <= arms
    for e in envs:
        assert not schema_errors("evidence-envelope.schema.json", e)
        t = store.get(e["evidence"]["trace_sha256"])
        assert "verdict" not in t and "success" not in t
    trials = [json.loads(x) for x in gzip.decompress((out / "trials.jsonl.gz").read_bytes()).splitlines()]
    assert [digest(t) for t in trials] == agg["trial_trace_sha256"]


def test_trace_store_detects_tamper(tmp_path):
    s = TraceStore(tmp_path)
    h, _ = s.put({"a": 1})
    assert s.put({"a": 1})[0] == h
    p = tmp_path / f"{h}.json"
    p.chmod(0o644)
    p.write_text("{}")
    with pytest.raises(RuntimeError):
        s.get(h)
    with pytest.raises(RuntimeError):
        s.put({"a": 1})


def test_gate_without_admission_fails(bundle, tmp_path):
    r = run_gate(bundle, None, tmp_path, pep="cedar")
    assert r["verdict"] == "fail" and "SC1: missing evidence" in r["reasons"]


def test_pin_errors(manifest, corpus, graph):
    assert pin_errors(manifest, corpus, graph, default_tools()) == []
    manifest["guardrails"]["policy_bundle_sha256"] = "0" * 64
    manifest["graph_sources"]["graph_snapshot_id"] = "other"
    manifest["evaluation"]["holdout_set_sha256"] = "1" * 64
    assert len(pin_errors(manifest, corpus, graph, default_tools())) == 3


def test_gate_rejects_invalid(manifest, tmp_path):
    del manifest["owner"]
    with pytest.raises(ValueError):
        run_gate(Bundle(manifest, "0" * 64), None, tmp_path)

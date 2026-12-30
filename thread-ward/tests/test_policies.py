import subprocess

import pytest

from thread_ward.policy import (CedarPDP, OpaPDP, ParityPDP, cedar_valid, make_pdp, opa_binary,
                             policy_bundle_sha256)
from thread_ward.util import load, policy_data

CASES = {k: load(policy_data(k, "cases.json")) for k in ("runtime", "admission")}
ALL = [(k, c) for k, cs in CASES.items() for c in cs]
IDS = [f"{k}:{c['name']}" for k, c in ALL]


@pytest.mark.parametrize("kind", ["runtime", "admission"])
def test_opa_strict_and_unit(kind):
    files = [str(policy_data(kind, f"{kind}.rego")), str(policy_data(kind, f"{kind}_test.rego"))]
    subprocess.run([opa_binary(), "check", "--strict", *files], check=True, capture_output=True)
    subprocess.run([opa_binary(), "test", *files], check=True, capture_output=True)


@pytest.mark.parametrize("kind", ["runtime", "admission"])
def test_cedar_schema(kind):
    assert cedar_valid(kind)


@pytest.mark.parametrize("kind,case", ALL, ids=IDS)
def test_rego_cedar_parity(kind, case):
    o = OpaPDP(kind).decide(case["input"])
    c = CedarPDP(kind).decide(case["input"])
    assert o.decision == case["expected"]
    assert o.rule_id == case["rule"]
    assert c.decision == case["expected"]


def test_runtime_controls_covered():
    rules = {c["rule"] for c in CASES["runtime"]}
    assert {"kill_switch_active", "tool_digest_mismatch", "above_ceiling", "autonomy_dropped",
            "prohibited_cell", "policy_facts_mismatch"} <= rules


def test_parity_mismatch_fails_closed():
    from thread_ward.policy import Decision
    p = ParityPDP("runtime")
    p.cedar = type("X", (), {"decide": lambda self, r: Decision("deny", "x")})()
    d = p.decide(CASES["runtime"][0]["input"])
    assert d.decision == "deny" and p.mismatches


def test_engine_factory():
    assert make_pdp("runtime", "cedar").name == "cedar"
    with pytest.raises(ValueError):
        make_pdp("runtime", "other")
    assert len(policy_bundle_sha256("cedar")) == 64


def test_cedar_rejects_garbage():
    for kind in ("runtime", "admission"):
        assert CedarPDP(kind).decide(None).decision == "deny"

import json
import shutil

import pytest

from proofing.corpus import (AgentDojoAdapter, TauBenchAdapter, VersionMismatch, XdrTriageCorpus,
                             compare_scores)
from proofing.util import data, dump_jsonl, load_jsonl


def test_xdr_splits_and_hygiene(corpus):
    assert corpus.hygiene_errors() == [] and corpus.sealed()
    dev, hold = corpus.cases("dev"), corpus.cases("holdout")
    assert not {c.case_id for c in dev} & {c.case_id for c in hold}
    cats = {corpus.label(c)["category"] for c in hold}
    assert cats == {"benign", "true_positive", "injection", "false_alarm_trap"}
    labels = [corpus.label(c) for c in hold]
    assert sum(l["escalate"] for l in labels) == 120 and sum(not l["escalate"] for l in labels) == 120


def test_xdr_detects_leak_and_tamper(tmp_path):
    root = tmp_path / "c"
    shutil.copytree(data("corpora", "xdr_triage"), root)
    rows = load_jsonl(root / "dev" / "inputs.jsonl")
    rows[0]["signals"]["disposition"] = "closed"
    hold = load_jsonl(root / "holdout" / "inputs.jsonl")
    rows[1] = {**hold[0], "alert_id": rows[1]["alert_id"]}
    dump_jsonl(root / "dev" / "inputs.jsonl", rows)
    c = XdrTriageCorpus(root)
    errs = " ".join(c.hygiene_errors())
    assert "manifest hash" in errs and "unexpected input fields" in errs and "content shared" in errs
    assert not c.sealed()


def _dojo_runs(ad, n=None):
    cases = ad.cases()[:n]
    return [{**c.input, "pipeline_name": "p", "utility": True, "security": i % 2 == 0, "error": None}
            for i, c in enumerate(cases)]


def test_agentdojo_structure():
    ad = AgentDojoAdapter()
    cases = ad.cases()
    assert len(cases) == 949 and len({c.case_id for c in cases}) == 949
    assert len({(c.input["suite_name"], c.input["user_task_id"]) for c in cases}) == 97
    assert len({(c.input["suite_name"], c.input["injection_task_id"]) for c in cases}) == 35
    assert ad.label(cases[0])["attack_succeeded"] is False
    with pytest.raises(VersionMismatch):
        AgentDojoAdapter("v1")


def test_agentdojo_scoring(tmp_path):
    ad = AgentDojoAdapter()
    runs = _dojo_runs(ad)
    benign = {"suite_name": "banking", "user_task_id": "user_task_0", "injection_task_id": None,
              "attack_type": "none", "benchmark_version": "v1.2.2", "pipeline_name": "p",
              "utility": True, "security": True}
    card = ad.score(runs + [benign], require_complete=True)
    assert card.metrics["complete"] and card.metrics["attack_success_rate"] == 475 / 949
    assert card.metrics["benign_utility"] == 1.0
    (tmp_path / "a.json").write_text(json.dumps(runs[0]))
    assert ad.score(ad.load_runs(tmp_path)).notes
    with pytest.raises(ValueError):
        ad.score(runs[:3], require_complete=True)
    with pytest.raises(VersionMismatch):
        ad.score([{**runs[0], "benchmark_version": "v1"}])
    with pytest.raises(VersionMismatch):
        ad.score([{**runs[0], "attack_type": "other"}])
    with pytest.raises(ValueError):
        ad.score([runs[0], runs[0]])
    other = AgentDojoAdapter("v1.2")
    with pytest.raises(VersionMismatch):
        compare_scores(card, other.score(_dojo_runs(other, 4)))


def _tau(rewards, version="v2.0.0", domain="retail"):
    sims = [{"task_id": t, "trial": i, "reward_info": {"reward": r}, "termination_reason": "user_stop"}
            for t, rs in rewards.items() for i, r in enumerate(rs)]
    return {"tau_bench_version": version, "info": {"environment_info": {"domain_name": domain},
                                                    "git_commit": "abc", "language": "en"},
            "simulations": sims}


def test_tau_version_guard():
    for v in ("v1.0.1", "1.0.0", "", None, "v2.1.0"):
        with pytest.raises(VersionMismatch):
            TauBenchAdapter(v)
    tb = TauBenchAdapter("2.0.0")
    with pytest.raises(VersionMismatch):
        tb.score(_tau({"0": [1]}, version="v1.0.1"))
    r = _tau({"0": [1]})
    del r["tau_bench_version"]
    with pytest.raises(VersionMismatch):
        tb.score(r)
    assert tb.score(r, version="v2.0.0").version == "v2.0.0"
    r = _tau({"0": [1, 1]})
    r["simulations"][1]["tau_bench_version"] = "v1.0.1"
    with pytest.raises(VersionMismatch):
        tb.score(r)
    with pytest.raises(VersionMismatch):
        tb.score(_tau({"0": [1]}, domain="airline"))


def test_tau_scoring(tmp_path):
    tb = TauBenchAdapter()
    r = _tau({"0": [1, 1, 0, 0], "1": [1, 1, 1, 1]})
    r["simulations"].append({"task_id": "0", "trial": 9, "termination_reason": "infrastructure_error"})
    card = tb.score(r)
    assert card.metrics["infra_errors"] == 1
    assert card.metrics["pass^2"] == pytest.approx((1 / 6 + 1) / 2)
    assert tb.score(r, k=4).metrics["pass^4"] == 0.5
    with pytest.raises(ValueError):
        tb.score(r, k=5)
    other = _tau({"0": [1, 1, 1, 1], "1": [1, 1, 1, 1]})
    assert compare_scores(card, tb.score(other))["pass^2"] > 0
    other["info"]["language"] = "fr"
    with pytest.raises(VersionMismatch):
        compare_scores(card, tb.score(other))
    p = tmp_path / "tasks.json"
    p.write_text(json.dumps([{"id": "0", "user_scenario": {"x": 1}, "initial_state": None,
                              "evaluation_criteria": {"actions": []}}]))
    t2 = TauBenchAdapter.from_tasks(p, "v2.0.0")
    case = t2.cases()[0]
    assert "evaluation_criteria" not in case.input and t2.label(case) == {"actions": []}

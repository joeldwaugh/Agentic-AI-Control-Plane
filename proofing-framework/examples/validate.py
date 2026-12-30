"""Validate the example manifest and envelope against the Draft 0.3 schemas.

Run: python3 validate.py   (requires jsonschema)
"""
import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent
ROOT = HERE.parent
REPO = ROOT.parent


def load(p):
    return json.loads(p.read_text())


def main():
    bundle = Draft202012Validator(load(ROOT / "bundle-manifest.schema.json"))
    envelope = Draft202012Validator(
        load(REPO / "contracts" / "schemas" / "evidence-envelope.schema.json")
    )
    admission = Draft202012Validator(load(ROOT / "admission-record.schema.json"))
    Draft202012Validator.check_schema(bundle.schema)
    Draft202012Validator.check_schema(envelope.schema)
    Draft202012Validator.check_schema(admission.schema)
    rubric_ids = [c["id"] for c in load(ROOT / "benchmark-rubric.json")["deterministic_baseline"]["checks"]]
    supply_ids = [c["id"] for c in load(ROOT / "supply-chain-checks.json")["checks"]]
    assert rubric_ids == [f"B{i}" for i in range(1, 9)]
    assert supply_ids == [f"SC{i}" for i in range(1, 7)]
    m = load(HERE / "xdr-triage-bundle.json")
    bundle.validate(m)
    envelope.validate(load(HERE / "evidence-envelope.example.json"))
    rubric = load(ROOT / "benchmark-rubric.json")
    cell = rubric["cx_l_profiles"][m["consequence_ceiling"]][m["autonomy_level"]]
    assert cell["status"] != "prohibited"
    assert m["evaluation"]["trials_per_task"] >= cell["min_trials_per_task"]
    assert m["evaluation"]["dev_set_sha256"] != m["evaluation"]["holdout_set_sha256"]
    assert set(m["tool_surface"]["tool_scopes"]) == set(m["tool_surface"]["exposed_tools"])
    assert set(m["tool_surface"]["tool_scopes"].values()) <= set(m["identity"]["scopes"])
    for c, l in (("C3", "L4"), ("C4", "L4"), ("C5", "L2")):
        bad = {**m, "consequence_ceiling": c, "autonomy_level": l}
        assert not bundle.is_valid(bad), (c, l)
    bad = copy.deepcopy(m)
    bad["guardrails"]["enforcement_mode"] = "prompt-only-control-arm"
    bad["target_stage"] = 1
    assert not bundle.is_valid(bad)
    print("PASS: schemas and examples valid")


if __name__ == "__main__":
    main()

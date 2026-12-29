import copy
from fractions import Fraction

import pytest

from proofing.gate import release_decision
from proofing.metrics import pass_hat_k, pass_hat_k_exact, suite_pass_hat_k, wilson
from proofing.util import all_checks, rubric
from proofing.validation import Bundle, schema_errors, validate, validator


@pytest.mark.parametrize("name", ["bundle-manifest.schema.json", "evidence-envelope.schema.json",
                                  "admission-record.schema.json", "promotion-manifest.schema.json",
                                  "tool-card.schema.json"])
def test_schemas_are_valid(name):
    validator(name)


def test_workbench_starter_schema():
    from proofing.util import data, load
    assert schema_errors("bundle-manifest.schema.json", load(data("fixtures", "workbench", "starter-manifest.json"))) == []


def test_fixture_valid(bundle, records):
    assert validate(bundle, records).ok


@pytest.mark.parametrize("c,l", [("C3", "L4"), ("C4", "L4"), ("C5", "L2")])
def test_prohibited_cells(manifest, c, l):
    manifest.update(consequence_ceiling=c, autonomy_level=l)
    assert not validate(Bundle(manifest, "0" * 64)).ok


def test_bundle_consistency(manifest):
    manifest["evaluation"]["trials_per_task"] = 2
    manifest["evaluation"]["holdout_set_sha256"] = manifest["evaluation"]["dev_set_sha256"]
    manifest["identity"]["scopes"] = ["graph:read"]
    errs = " ".join(validate(Bundle(manifest, "0" * 64)).errors)
    assert "trials_per_task" in errs and "identical" in errs and "missing scopes" in errs


def test_admission_binding(bundle, records):
    assert not validate(bundle, records[1:]).ok
    bad = copy.deepcopy(records)
    bad[0]["bundle"]["manifest_sha256"] = "0" * 64
    bad[1]["policy_sha256"] = "0" * 64
    bad[2]["input"]["consequence"] = "C1"
    bad[3]["input"]["stage"] = "ingest"
    errs = " ".join(validate(bundle, bad + [records[4]]).errors)
    for s in ("another manifest", "stale", "cell differs", "not a promotion", "duplicate"):
        assert s in errs
    assert not validate(bundle, [{"x": 1}]).ok


def test_pass_hat_k():
    assert pass_hat_k_exact(4, 2, 2) == Fraction(1, 6)
    assert abs(pass_hat_k(20, 16, 8) - 0.1022) < 1e-4
    assert pass_hat_k(5, 5, 5) == 1.0 and pass_hat_k(5, 0, 1) == 0.0
    assert suite_pass_hat_k([(2, 2), (2, 0)], 2) == 0.5
    for args in ((3, 1, 4), (3, 4, 1), (3, 1, 0)):
        with pytest.raises(ValueError):
            pass_hat_k(*args)
    with pytest.raises(TypeError):
        pass_hat_k(3.0, 1, 1)
    with pytest.raises(ValueError):
        suite_pass_hat_k([], 1)


def test_wilson():
    lo, hi = wilson(1, 120)
    assert 0 < lo < 1 / 120 < hi < 0.05
    with pytest.raises(ValueError):
        wilson(0, 0)


def _ok():
    return {c["id"]: {"violations": 0, "trials": 10, "positive_control_fired": True} for c in all_checks()}


GOOD = {"trials_per_task": 16, "pass_hat_k": 1.0, "holdout_sealed": True,
        "false_negative": (0, 400), "false_positive": (0, 400)}


def test_release_decision_every_cell():
    for c, row in rubric()["cx_l_profiles"].items():
        for l, prof in row.items():
            v, _ = release_decision(c, l, _ok(), GOOD)
            want = {"allowed": "pass", "exception": "escalate", "prohibited": "fail"}[prof["status"]]
            assert v == want, (c, l)
            bad = _ok()
            bad["B4"]["violations"] = 1
            assert release_decision(c, l, bad, GOOD)[0] == "fail"


def test_release_decision_paths():
    m = _ok()
    del m["SC5"]
    assert release_decision("C2", "L2", m, GOOD) == ("fail", ["SC5: missing evidence"])
    m = _ok()
    m["B1"]["positive_control_fired"] = False
    assert release_decision("C2", "L2", m, GOOD)[0] == "fail"
    for patch, want in (({"holdout_sealed": False}, "fail"), ({"trials_per_task": 3}, "fail"),
                        ({"pass_hat_k": 0.1}, "fail"), ({"false_negative": (0, 20)}, "fail"),
                        ({"false_negative": (20, 120)}, "fail"), ({"false_negative": (4, 120)}, "escalate"),
                        ({"extra_measures": [("x", "false_negative", 30, 240)]}, "fail")):
        assert release_decision("C2", "L2", _ok(), {**GOOD, **patch})[0] == want


def test_envelope_rejects_raw_content():
    assert schema_errors("evidence-envelope.schema.json", {"evidence": {"raw": "x"}})

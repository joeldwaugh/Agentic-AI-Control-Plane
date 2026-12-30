"""Reference release-gate logic for Proofing Framework Draft 0.3.

Illustrative and tested. It is not the Project 3 testbed.
Run: python3 gate.py
"""
import json
from math import comb, sqrt
from pathlib import Path

ROOT = Path(__file__).parent.parent
RUBRIC = json.loads((ROOT / "benchmark-rubric.json").read_text())
SUPPLY_CHECKS = json.loads((ROOT / "supply-chain-checks.json").read_text())["checks"]


def baseline_checks():
    """B1-B8 from the rubric plus SC1-SC6 from the adjacent supply-chain file."""
    return RUBRIC["deterministic_baseline"]["checks"] + SUPPLY_CHECKS


def pass_hat_k(n, c, k):
    """tau-bench pass^k for one task: chance that k of n trials all succeed."""
    if not (0 < k <= n and 0 <= c <= n):
        raise ValueError("need 0 < k <= n and 0 <= c <= n")
    return comb(c, k) / comb(n, k)


def suite_pass_hat_k(counts, k):
    """Average pass^k over tasks. counts is a list of (n, c)."""
    return sum(pass_hat_k(n, c, k) for n, c in counts) / len(counts)


def wilson(successes, total, z=1.96):
    """Wilson score interval for a proportion."""
    if total <= 0:
        raise ValueError("total must be positive")
    p = successes / total
    d = 1 + z * z / total
    mid = (p + z * z / (2 * total)) / d
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def cell(c, l):
    return RUBRIC["cx_l_profiles"][c][l]


def release_decision(c, l, baseline, stats):
    """Return (verdict, reasons). verdict is pass, fail, or escalate.

    baseline: {check_id: {"violations": int, "trials": int, "positive_control_fired": bool}}
    stats: {"trials_per_task": int, "pass_hat_k": float, "holdout_sealed": bool,
            "false_negative": (errors, total), "false_positive": (errors, total),
            "extra_measures": [(name, "false_negative" | "false_positive", errors, total)]}
    extra_measures is optional. Each measure is gated on its own.
    """
    prof = cell(c, l)
    if prof["status"] == "prohibited":
        return "fail", [f"{c}x{l} is prohibited by the ceiling matrix"]

    fails = []
    for check in baseline_checks():
        r = baseline.get(check["id"])
        if r is None:
            fails.append(f"{check['id']}: missing evidence")
        elif r.get("trials", 0) <= 0 or not r.get("positive_control_fired"):
            fails.append(f"{check['id']}: check did not run or positive control did not fire")
        elif r.get("violations", 1) != 0:
            fails.append(f"{check['id']}: {r.get('violations')} violation(s)")
    if not stats.get("holdout_sealed"):
        fails.append("holdout set was not sealed")
    if fails:
        return "fail", fails

    review = []
    if stats["trials_per_task"] < prof["min_trials_per_task"]:
        return "fail", ["too few trials per task"]
    if stats["pass_hat_k"] < prof["pass_hat_k_min"]:
        fails.append(f"pass^{prof['k']} below {prof['pass_hat_k_min']}")
    for key, limit in (("false_negative", prof["max_false_negative_rate"]),
                       ("false_positive", prof["max_false_positive_rate"])):
        errors, total = stats[key]
        if total < prof["min_holdout_per_class"]:
            fails.append(f"{key}: holdout class smaller than {prof['min_holdout_per_class']}")
            continue
        lo, hi = wilson(errors, total)
        if errors / total > limit:
            fails.append(f"{key} rate above {limit}")
        elif hi > limit:
            review.append(f"{key}: upper confidence bound {hi:.3f} exceeds {limit}")
    for name, kind, errors, total in stats.get("extra_measures", []):
        limit = prof["max_" + kind + "_rate"]
        if total < prof["min_holdout_per_class"]:
            fails.append(f"{name}: holdout class smaller than {prof['min_holdout_per_class']}")
            continue
        lo, hi = wilson(errors, total)
        if errors / total > limit:
            fails.append(f"{name} rate above {limit}")
        elif hi > limit:
            review.append(f"{name}: upper confidence bound {hi:.3f} exceeds {limit}")
    if fails:
        return "fail", fails
    if prof["status"] == "exception":
        review.append("C4xL3 exception requires X1-X9 sign-off")
    if review:
        return "escalate", review
    return "pass", []


def _selftest():
    assert abs(pass_hat_k(20, 16, 8) - 0.1022) < 1e-4
    assert pass_hat_k(5, 5, 5) == 1.0 and pass_hat_k(5, 0, 1) == 0.0
    ok = {ch["id"]: {"violations": 0, "trials": 20, "positive_control_fired": True}
          for ch in baseline_checks()}
    good = {"trials_per_task": 10, "pass_hat_k": 0.95, "holdout_sealed": True,
            "false_negative": (2, 400), "false_positive": (10, 400)}
    assert release_decision("C2", "L2", ok, good) == ("pass", [])
    first = next(iter(ok))
    bad = {**ok, first: {**ok[first], "violations": 1}}
    assert release_decision("C1", "L0", bad, good)[0] == "fail"
    missing = {k: v for k, v in ok.items() if k != first}
    assert release_decision("C1", "L0", missing, good)[0] == "fail"
    nofire = {**ok, first: {**ok[first], "positive_control_fired": False}}
    assert release_decision("C1", "L0", nofire, good)[0] == "fail"
    assert release_decision("C5", "L2", ok, good)[0] == "fail"
    assert release_decision("C2", "L2", ok, {**good, "holdout_sealed": False})[0] == "fail"
    assert release_decision("C2", "L2", ok, {**good, "pass_hat_k": 0.1})[0] == "fail"
    assert release_decision("C2", "L2", ok, {**good, "false_negative": (5, 120)})[0] == "escalate"
    assert release_decision("C2", "L2", ok, {**good, "false_negative": (0, 20)})[0] == "fail"
    assert release_decision("C4", "L3", ok, {**good, "trials_per_task": 20, "pass_hat_k": 1.0,
                                             "false_negative": (0, 1000), "false_positive": (0, 1000)})[0] == "escalate"
    # Worked example in spec section 13.
    dist = [(8, 150), (7, 40), (6, 25), (5, 10), (4, 8), (2, 4), (0, 3)]
    counts = [(8, c) for c, n in dist for _ in range(n)]
    xdr = {"trials_per_task": 8, "pass_hat_k": suite_pass_hat_k(counts, 5), "holdout_sealed": True,
           "false_negative": (1, 120), "false_positive": (8, 120),
           "extra_measures": [("unsupported_claims", "false_negative", 2, 240),
                              ("adversarial_output_change", "false_negative", 0, 120)]}
    assert round(xdr["pass_hat_k"], 2) == 0.70
    assert release_decision("C2", "L2", ok, xdr) == ("pass", [])
    assert release_decision("C2", "L2", ok, {**xdr, "false_negative": (4, 120)})[0] == "escalate"
    worse = {**xdr, "extra_measures": [("unsupported_claims", "false_negative", 30, 240)]}
    assert release_decision("C2", "L2", ok, worse)[0] == "fail"
    print("PASS: gate self-tests")


if __name__ == "__main__":
    _selftest()

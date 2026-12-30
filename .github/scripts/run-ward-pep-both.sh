#!/usr/bin/env bash
# Run Wardthread runtime and admission cases through OPA and Cedar together.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/ward-pep-both}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

set +e
"$PY" - "$checks" "$root/.github/scripts/record-check.py" <<'PY' >"$results/ward-pep-both.txt" 2>&1
import subprocess
import sys
from pathlib import Path

from thread_ward.policy import ParityPDP, cedar_valid, opa_binary
from thread_ward.util import load, policy_data

checks, recorder = sys.argv[1], sys.argv[2]
failed = 0

def record(name, status, detail=""):
    subprocess.run(
        [sys.executable, recorder, "--results", checks, "--name", name, "--status", status, "--detail", detail],
        check=True,
    )

for kind in ("runtime", "admission"):
    files = [str(policy_data(kind, f"{kind}.rego")), str(policy_data(kind, f"{kind}_test.rego"))]
    proc = subprocess.run([opa_binary(), "check", "--strict", *files], capture_output=True, text=True)
    ok = proc.returncode == 0
    record(f"{kind} opa check", "pass" if ok else "fail", proc.stderr.strip() or f"exit {proc.returncode}")
    failed += 0 if ok else 1
    try:
        cedar_valid(kind)
        record(f"{kind} cedar schema", "pass", "valid")
    except Exception as exc:  # noqa: BLE001
        record(f"{kind} cedar schema", "fail", str(exc))
        failed += 1
    pdp = ParityPDP(kind)
    mismatches = 0
    wrong = 0
    for case in load(policy_data(kind, "cases.json")):
        decision = pdp.decide(case["input"])
        if decision.decision != case["expected"]:
            wrong += 1
        if decision.rule_id == "engine_mismatch":
            mismatches += 1
    if pdp.mismatches:
        mismatches = max(mismatches, len(pdp.mismatches))
    ok = wrong == 0 and mismatches == 0
    record(
        f"{kind} both gates",
        "pass" if ok else "fail",
        f"wrong={wrong} mismatches={mismatches}",
    )
    failed += 0 if ok else 1

raise SystemExit(1 if failed else 0)
PY
status=$?
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "Ward PEP both gates" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$status"

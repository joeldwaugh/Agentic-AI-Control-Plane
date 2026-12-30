#!/usr/bin/env bash
# Validate the Draft 0.3 workbench starter manifest.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/workbench-starter}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

proof_root="${THREAD_PROOF_ROOT:-$root/.thread-proof/proofing-testbed}"
cd "$proof_root"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

set +e
"$PY" - <<'PY' >"$results/workbench-starter.txt" 2>&1
from thread_proof.util import load
from thread_proof.validation import schema_errors
errs = schema_errors("bundle-manifest.schema.json", load("fixtures/workbench/starter-manifest.json"))
assert not errs, errs
print("workbench starter manifest valid")
PY
status=$?
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi
python3 "$root/.github/scripts/record-check.py" \
  --results "$checks" \
  --name "workbench starter validation" \
  --status "$outcome" \
  --detail "$(tr '\n' ' ' <"$results/workbench-starter.txt")"

python3 "$root/.github/scripts/write-summary.py" \
  --suite "Workbench starter validation" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$status"

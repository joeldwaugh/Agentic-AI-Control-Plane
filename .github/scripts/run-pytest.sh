#!/usr/bin/env bash
# Run Proofthread pytest and write JUnit XML plus count artifacts.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/pytest}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"

proof_root="${THREAD_PROOF_ROOT:-$root/.thread-proof/proofing-testbed}"
cd "$proof_root"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

set +e
"$PY" -m pytest -v --junitxml="$results/pytest.xml" | tee "$results/pytest.verbose.txt"
status=${PIPESTATUS[0]}
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi

if [[ -f "$results/pytest.xml" ]]; then
  python3 "$root/.github/scripts/write-summary.py" \
    --suite "pytest" \
    --commit "$commit" \
    --outcome "$outcome" \
    --junitxml "$results/pytest.xml" \
    --counts-out "$results/counts.json"
else
  echo "pytest did not write JUnit XML" >&2
  outcome=fail
  status=1
fi

exit "$status"

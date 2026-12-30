#!/usr/bin/env bash
# Run Wardthread pytest and write JUnit XML plus count artifacts.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/ward-pytest}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"

cd "$root/thread-ward"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"

set +e
"$PY" -m pytest -v --junitxml="$results/ward-pytest.xml" | tee "$results/ward-pytest.verbose.txt"
status=${PIPESTATUS[0]}
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi

if [[ -f "$results/ward-pytest.xml" ]]; then
  python3 "$root/.github/scripts/write-summary.py" \
    --suite "Ward pytest" \
    --commit "$commit" \
    --outcome "$outcome" \
    --junitxml "$results/ward-pytest.xml" \
    --counts-out "$results/counts.json"
else
  echo "Ward pytest did not write JUnit XML" >&2
  outcome=fail
  status=1
fi

exit "$status"

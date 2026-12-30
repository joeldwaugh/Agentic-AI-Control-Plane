#!/usr/bin/env bash
# Run pytest and write JUnit XML plus count artifacts.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/pytest}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"

export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$root/proofing-testbed/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

set +e
(
  cd "$root/proofing-testbed"
  "$PY" -m pytest -v --junitxml="$results/pytest.xml"
) | tee "$results/pytest.verbose.txt"
proof_status=${PIPESTATUS[0]}
(
  cd "$root/thread-ward"
  "$PY" -m pytest -v --junitxml="$results/ward-pytest.xml"
) | tee "$results/ward-pytest.verbose.txt"
ward_status=${PIPESTATUS[0]}
set -e

outcome=pass
if [[ $proof_status -ne 0 || $ward_status -ne 0 ]]; then
  outcome=fail
fi

if [[ -f "$results/pytest.xml" ]]; then
  python3 "$root/.github/scripts/write-summary.py" \
    --suite "pytest" \
    --commit "$commit" \
    --outcome "$([[ $proof_status -eq 0 ]] && echo pass || echo fail)" \
    --junitxml "$results/pytest.xml" \
    --counts-out "$results/counts.json"
else
  echo "pytest did not write JUnit XML" >&2
  outcome=fail
  proof_status=1
fi

if [[ -f "$results/ward-pytest.xml" ]]; then
  python3 "$root/.github/scripts/write-summary.py" \
    --suite "Ward pytest" \
    --commit "$commit" \
    --outcome "$([[ $ward_status -eq 0 ]] && echo pass || echo fail)" \
    --junitxml "$results/ward-pytest.xml" \
    --counts-out "$results/ward-counts.json"
else
  echo "Ward pytest did not write JUnit XML" >&2
  outcome=fail
  ward_status=1
fi

if [[ "$outcome" != pass ]]; then
  exit 1
fi
exit 0

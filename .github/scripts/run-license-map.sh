#!/usr/bin/env bash
# Check dual-licence map coverage and write count artifacts.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
results="${RESULTS_DIR:-$root/ci-results/license-map}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

set +e
python3 "$root/.github/scripts/check-license-map.py" --root "$root" | tee "$results/license-map.txt"
status=${PIPESTATUS[0]}
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/record-check.py" \
  --results "$checks" \
  --name "license-map coverage" \
  --status "$outcome" \
  --detail "exit $status"

python3 "$root/.github/scripts/write-summary.py" \
  --suite "license-map coverage" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$status"

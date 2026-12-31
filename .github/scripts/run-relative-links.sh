#!/usr/bin/env bash
# Check relative Markdown links and write count artifacts.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
results="${RESULTS_DIR:-$root/ci-results/relative-links}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

set +e
python3 "$root/.github/scripts/check-relative-links.py" --root "$root" | tee "$results/relative-links.txt"
status=${PIPESTATUS[0]}
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/record-check.py" \
  --results "$checks" \
  --name "relative Markdown links" \
  --status "$outcome" \
  --detail "exit $status"

python3 "$root/.github/scripts/write-summary.py" \
  --suite "relative links" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$status"

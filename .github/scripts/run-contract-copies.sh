#!/usr/bin/env bash
# Check pinned contract copies and validate representative fixtures under
# both old and new schema identifier handling.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/contract-copies}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

record() {
  python3 "$root/.github/scripts/record-check.py" \
    --results "$checks" \
    --name "$1" \
    --status "$2" \
    --detail "${3:-}"
}

failed=0
run_check() {
  local name="$1"
  shift
  local log="$results/$(echo "$name" | tr ' /' '--').txt"
  set +e
  "$@" >"$log" 2>&1
  local status=$?
  set -e
  if [[ $status -eq 0 ]]; then
    record "$name" pass "exit 0"
    return 0
  fi
  record "$name" fail "exit $status"
  echo "contract copy check failed: $name" >&2
  cat "$log" >&2 || true
  failed=1
  return 0
}

run_check "pinned copies match lock" "$PY" "$root/.github/scripts/check-contract-copies.py" --root "$root"
run_check "framework copies match remaining sources" "$PY" "$root/.github/scripts/sync-framework-schemas.py" --root "$root"
run_check "framework validate.py uses canonical envelope" "$PY" "$root/proofing-framework/examples/validate.py"
run_check "fixture validation old and new identifiers" "$PY" "$root/.github/scripts/validate-contract-fixtures.py"

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "contract copies" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  exit 1
fi
echo "contract copy checks passed"

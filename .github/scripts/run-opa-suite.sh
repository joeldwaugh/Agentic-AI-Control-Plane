#!/usr/bin/env bash
# Run one OPA policy suite and write JSON, verbose, and count artifacts.
set -euo pipefail

kind="${1:?usage: run-opa-suite.sh runtime|admission}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
OPA="${OPA:-opa}"
results="${RESULTS_DIR:-$root/ci-results/opa-$kind}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"

cd "$root/proofing-testbed"
policy="policies/$kind/$kind.rego"
tests="policies/$kind/${kind}_test.rego"

set +e
"$OPA" check --strict "$policy" "$tests" >"$results/opa-check.txt" 2>&1
check_status=$?
"$OPA" test --format json "$policy" "$tests" >"$results/opa-test.json" 2>"$results/opa-test.json.stderr"
json_status=$?
"$OPA" test -v "$policy" "$tests" >"$results/opa-test.verbose.txt" 2>&1
verbose_status=$?
set -e

outcome=pass
if [[ $check_status -ne 0 || $json_status -ne 0 || $verbose_status -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "OPA $kind" \
  --commit "$commit" \
  --outcome "$outcome" \
  --opa-json "$results/opa-test.json" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  echo "OPA $kind failed (check=$check_status json=$json_status verbose=$verbose_status)" >&2
  cat "$results/opa-check.txt" >&2 || true
  cat "$results/opa-test.json.stderr" >&2 || true
  cat "$results/opa-test.verbose.txt" >&2 || true
  exit 1
fi

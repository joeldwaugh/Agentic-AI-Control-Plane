#!/usr/bin/env bash
# Export OSCAL evidence from this run's artifacts and validate it with trestle.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/oscal-export}"
artifacts="${ARTIFACTS_DIR:-$root/artifacts}"
commit="$("$root/.github/scripts/commit-sha.sh")"
run_url="${CI_RUN_URL:-}"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

cd "$root/proofing-testbed"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"
export PROOFING_OSCAL_CACHE="${PROOFING_OSCAL_CACHE:-$root/.oscal-cache}"

record() {
  python3 "$root/.github/scripts/record-check.py" \
    --results "$checks" \
    --name "$1" \
    --status "$2" \
    --detail "${3:-}"
}

failed=0
skilldet=""
if [[ -d "$artifacts/skill-detonation-results" ]]; then
  skilldet="$artifacts/skill-detonation-results"
elif [[ -d "$artifacts" ]]; then
  skilldet="$artifacts"
fi

set +e
"$PY" -m thread_proof export-oscal \
  --out "$results/oscal" \
  --ci-results "$artifacts" \
  --skilldet "$skilldet" \
  --collect-runtime \
  --ci-run-url "$run_url" \
  --catalog-cache "$PROOFING_OSCAL_CACHE" \
  >"$results/export-oscal.txt" 2>&1
export_status=$?
set -e
if [[ $export_status -eq 0 ]]; then
  record "export-oscal" pass "exit 0"
else
  record "export-oscal" fail "exit $export_status"
  failed=1
  cat "$results/export-oscal.txt" >&2 || true
fi

if [[ $failed -eq 0 ]]; then
  set +e
  trestle_root="$(mktemp -d)"
  (
    cd "$trestle_root"
    trestle init
    mkdir -p assessment-results/proofthread assessment-plans/proofthread component-definitions/wardthread
    cp "$results/oscal/assessment-results.json" assessment-results/proofthread/assessment-results.json
    cp "$results/oscal/assessment-plan.json" assessment-plans/proofthread/assessment-plan.json
    cp "$results/oscal/wardthread-component-definition.json" component-definitions/wardthread/component-definition.json
    trestle validate -t assessment-results -n proofthread
    trestle validate -t assessment-plan -n proofthread
    trestle validate -t component-definition -n wardthread
  ) >"$results/trestle-validate.txt" 2>&1
  val_status=$?
  set -e
  if [[ $val_status -eq 0 ]]; then
    record "trestle validate" pass "exit 0"
  else
    record "trestle validate" fail "exit $val_status"
    failed=1
    cat "$results/trestle-validate.txt" >&2 || true
  fi
fi

set +e
"$PY" -m pytest -q tests/test_oscal_export.py tests/test_ciso_assistant.py \
  >"$results/oscal-pytest.txt" 2>&1
py_status=$?
set -e
if [[ $py_status -eq 0 ]]; then
  record "oscal pytest" pass "exit 0"
else
  record "oscal pytest" fail "exit $py_status"
  failed=1
  cat "$results/oscal-pytest.txt" >&2 || true
fi

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi
python3 "$root/.github/scripts/write-summary.py" \
  --suite "oscal-export" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$failed"

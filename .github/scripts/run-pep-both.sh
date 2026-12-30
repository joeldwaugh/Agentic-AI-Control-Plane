#!/usr/bin/env bash
# Run the release gate with --pep both (OPA and Cedar on every decision).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/pep-both}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

proof_root="${THREAD_PROOF_ROOT:-$root/.thread-proof/proofing-testbed}"
cd "$proof_root"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

out="$results/gate-both"
set +e
"$PY" -m thread_proof gate fixtures/xdr-triage-bundle.json \
  --admission fixtures/admission-records.json \
  --pep both \
  --out "$out" >"$results/pep-both.txt" 2>&1
status=$?
set -e

outcome=pass
if [[ $status -ne 0 ]]; then
  outcome=fail
fi
python3 "$root/.github/scripts/record-check.py" \
  --results "$checks" \
  --name "gate --pep both" \
  --status "$outcome" \
  --detail "exit $status"

python3 "$root/.github/scripts/write-summary.py" \
  --suite "PEP both gates" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

exit "$status"

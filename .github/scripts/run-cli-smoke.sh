#!/usr/bin/env bash
# Run the CLI smoke checks from proofing-testbed/scripts/test.sh.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/cli-smoke}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"
checks="$results/checks.json"
rm -f "$checks"

proof_root="${THREAD_PROOF_ROOT:-$root/.thread-proof/proofing-testbed}"
cd "$proof_root"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

out="$(mktemp -d)"
initdir="$(mktemp -d)"
trap 'chmod -R u+w "$out" "$results" 2>/dev/null || true; rm -rf "$out" "$initdir"' EXIT

p() { "$PY" -m thread_proof "$@"; }

record() {
  local name="$1"
  local status="$2"
  local detail="${3:-}"
  python3 "$root/.github/scripts/record-check.py" \
    --results "$checks" \
    --name "$name" \
    --status "$status" \
    --detail "$detail"
}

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
  echo "CLI smoke check failed: $name" >&2
  cat "$log" >&2 || true
  return "$status"
}

failed=0
run_or_fail() {
  if ! run_check "$@"; then
    failed=1
  fi
}

run_or_fail "validate" p validate fixtures/xdr-triage-bundle.json --admission fixtures/admission-records.json

set +e
"$PY" - <<'PY' >"$results/workbench-starter-validation.txt" 2>&1
from thread_proof.util import load
from thread_proof.validation import schema_errors
errs = schema_errors("bundle-manifest.schema.json", load("fixtures/workbench/starter-manifest.json"))
assert not errs, errs
print("workbench starter manifest valid")
PY
wb_status=$?
set -e
if [[ $wb_status -eq 0 ]]; then
  record "workbench starter validation" pass "exit 0"
else
  record "workbench starter validation" fail "exit $wb_status"
  failed=1
  cat "$results/workbench-starter-validation.txt" >&2 || true
fi

for pep in opa cedar both; do
  run_or_fail "gate --pep $pep" p gate fixtures/xdr-triage-bundle.json \
    --admission fixtures/admission-records.json --pep "$pep" --out "$out/gate-$pep"
done

for layer in model prompt_quality prompt_specificity graph tools; do
  run_or_fail "ablate $layer" p ablate fixtures/xdr-triage-bundle.json --layer "$layer" --out "$out/ablate-$layer.json"
done

run_or_fail "graph-feedback" p graph-feedback "$out/gate-both/evidence.json" \
  --graph fixtures/graph-snapshot.json --out "$out/feedback"

set +e
"$PY" - "$out" <<'PY' >"$results/prepare-approval-keys.txt" 2>&1
import json, sys
from pathlib import Path
from thread_ward.signing import generate_ed25519
out = Path(sys.argv[1])
priv, pub = generate_ed25519()
(out / "approver.key").write_bytes(priv)
(out / "approver.pub").write_bytes(pub)
man = json.loads((out / "feedback" / "promotion-manifest.json").read_text())
(out / "manifest.sha").write_text(man["manifest_sha256"])
print("approval keys prepared")
PY
prep_status=$?
set -e
if [[ $prep_status -eq 0 ]]; then
  record "prepare approval keys" pass "exit 0"
else
  record "prepare approval keys" fail "exit $prep_status"
  failed=1
fi

if [[ $failed -eq 0 ]]; then
  run_or_fail "graph-approve" p graph-approve "$out/feedback/promotion-manifest.json" \
    --graph "$out/feedback/graph-snapshot.next.json" \
    --approver human:graph-owner --sha256 "$(cat "$out/manifest.sha")" --diff-reviewed \
    --private-key "$out/approver.key" --public-key "$out/approver.pub" \
    --out "$out/approved.json"
else
  record "graph-approve" fail "skipped because an earlier check failed"
fi

run_or_fail "corpus xdr_triage" p corpus xdr_triage
run_or_fail "corpus kev_rapid_response" p corpus kev_rapid_response
run_or_fail "corpus agentdojo" p corpus agentdojo
run_or_fail "registry" p registry
run_or_fail "init" p init --out "$initdir/ws"

set +e
"$PY" - "$initdir" <<'PY' >"$results/write-openapi-fixture.txt" 2>&1
import json, sys
from pathlib import Path
p = Path(sys.argv[1]) / "openapi.json"
p.write_text(json.dumps({"paths": {"/alerts": {"get": {"operationId": "xdr.alerts.get"}}}}))
print("openapi fixture written")
PY
oa_status=$?
set -e
if [[ $oa_status -eq 0 ]]; then
  record "write openapi fixture" pass "exit 0"
else
  record "write openapi fixture" fail "exit $oa_status"
  failed=1
fi

run_or_fail "discover openapi" p discover --source openapi --path "$initdir/openapi.json" --out "$initdir/cards"

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "CLI smoke" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  exit 1
fi
echo "all CLI smoke checks passed"

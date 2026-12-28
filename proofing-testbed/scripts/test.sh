#!/usr/bin/env bash
# Run every check: OPA, pytest, and CLI smoke tests.
set -euo pipefail
cd "$(dirname "$0")/.."
OPA="${OPA:-opa}"
PY="${PYTHON:-python3}"
export OPA PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"

for kind in runtime admission; do
  echo "== OPA $kind"
  "$OPA" check --strict "policies/$kind/$kind.rego" "policies/$kind/${kind}_test.rego"
  "$OPA" test "policies/$kind/$kind.rego" "policies/$kind/${kind}_test.rego"
done

echo "== pytest"
"$PY" -m pytest -v "$@"

echo "== CLI smoke"
out="$(mktemp -d)"
trap 'chmod -R u+w "$out"; rm -rf "$out"' EXIT
p() { "$PY" -m proofing "$@"; }
p validate fixtures/xdr-triage-bundle.json --admission fixtures/admission-records.json
for pep in opa cedar both; do
  p gate fixtures/xdr-triage-bundle.json --admission fixtures/admission-records.json --pep "$pep" --out "$out/gate-$pep"
done
for layer in model prompt_quality prompt_specificity graph tools; do
  p ablate fixtures/xdr-triage-bundle.json --layer "$layer" --out "$out/ablate-$layer.json" >/dev/null
  echo "ablate $layer ok"
done
p graph-feedback "$out/gate-both/evidence.json" --graph fixtures/graph-snapshot.json --out "$out/feedback"
p corpus xdr_triage
p corpus agentdojo
echo "all checks passed"

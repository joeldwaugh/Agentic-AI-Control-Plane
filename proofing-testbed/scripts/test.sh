#!/usr/bin/env bash
# Run every check: OPA, pytest, and CLI smoke tests.
set -euo pipefail
cd "$(dirname "$0")/.."
OPA="${OPA:-opa}"
PY="${PYTHON:-python3}"
export OPA PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src:$PWD/../thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"

for kind in runtime admission; do
  echo "== OPA $kind"
  "$OPA" check --strict "../thread-ward/policies/$kind/$kind.rego" "../thread-ward/policies/$kind/${kind}_test.rego"
  "$OPA" test "../thread-ward/policies/$kind/$kind.rego" "../thread-ward/policies/$kind/${kind}_test.rego"
done

echo "== pytest"
"$PY" -m pytest -v "$@"
echo "== Ward pytest"
(cd ../thread-ward && "$PY" -m pytest -v)

echo "== CLI smoke"
out="$(mktemp -d)"
initdir="$(mktemp -d)"
trap 'chmod -R u+w "$out"; rm -rf "$out" "$initdir"' EXIT
p() { "$PY" -m proofing "$@"; }
p validate fixtures/xdr-triage-bundle.json --admission fixtures/admission-records.json
"$PY" - <<'PY'
from proofing.util import load
from proofing.validation import schema_errors
errs = schema_errors("bundle-manifest.schema.json", load("fixtures/workbench/starter-manifest.json"))
assert not errs, errs
print("workbench starter manifest valid")
PY
for pep in opa cedar both; do
  p gate fixtures/xdr-triage-bundle.json --admission fixtures/admission-records.json --pep "$pep" --out "$out/gate-$pep"
done
for layer in model prompt_quality prompt_specificity graph tools; do
  p ablate fixtures/xdr-triage-bundle.json --layer "$layer" --out "$out/ablate-$layer.json" >/dev/null
  echo "ablate $layer ok"
done
p graph-feedback "$out/gate-both/evidence.json" --graph fixtures/graph-snapshot.json --out "$out/feedback"
"$PY" - "$out" <<'PY'
import json, sys
from pathlib import Path
from proofing.signing import generate_ed25519
out = Path(sys.argv[1])
priv, pub = generate_ed25519()
(out / "approver.key").write_bytes(priv)
(out / "approver.pub").write_bytes(pub)
man = json.loads((out / "feedback" / "promotion-manifest.json").read_text())
(out / "manifest.sha").write_text(man["manifest_sha256"])
PY
p graph-approve "$out/feedback/promotion-manifest.json" \
  --graph "$out/feedback/graph-snapshot.next.json" \
  --approver human:graph-owner --sha256 "$(cat "$out/manifest.sha")" --diff-reviewed \
  --private-key "$out/approver.key" --public-key "$out/approver.pub" \
  --out "$out/approved.json"
p corpus xdr_triage
p corpus kev_rapid_response
p corpus agentdojo
p registry
p init --out "$initdir/ws"
"$PY" - "$initdir" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1]) / "openapi.json"
p.write_text(json.dumps({"paths": {"/alerts": {"get": {"operationId": "xdr.alerts.get"}}}}))
PY
p discover --source openapi --path "$initdir/openapi.json" --out "$initdir/cards"
echo "all checks passed"

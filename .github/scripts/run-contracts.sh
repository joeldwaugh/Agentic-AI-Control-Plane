#!/usr/bin/env bash
# Validate canonical contract schemas, registry identifiers, and fixtures.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/contracts}"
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
  echo "contracts check failed: $name" >&2
  cat "$log" >&2 || true
  failed=1
  return 0
}

run_check "canonical schemas and registry" "$PY" "$root/.github/scripts/check-contract-copies.py" --root "$root"
run_check "fixture validation old and new identifiers" "$PY" "$root/.github/scripts/validate-contract-fixtures.py"
run_check "schema documents are valid JSON Schema" "$PY" - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator

root = Path(".").resolve()
schemas = sorted((root / "contracts" / "schemas").glob("*.schema.json"))
if not schemas:
    raise SystemExit("no contract schemas found")
for path in schemas:
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    if not schema.get("$id"):
        raise SystemExit(f"{path.name} is missing $id")
print(f"validated {len(schemas)} contract schemas")
PY

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "contracts" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  exit 1
fi
echo "contracts checks passed"

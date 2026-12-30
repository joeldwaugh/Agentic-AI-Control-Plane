#!/usr/bin/env bash
# Build the thread-ward wheel and sdist, install the wheel in a clean venv,
# and fail if Wardthread imports Proofthread.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/package}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results/dist"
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
  echo "package check failed: $name" >&2
  cat "$log" >&2 || true
  failed=1
  return 0
}

"$PY" -m pip install -q build
run_check "build thread-ward wheel and sdist" "$PY" -m build --outdir "$results/dist" "$root/thread-ward"

ward_wheel="$(find "$results/dist" -name 'thread_ward-*.whl' -o -name 'thread-ward-*.whl' | head -n 1)"
ward_sdist="$(find "$results/dist" -name 'thread_ward-*.tar.gz' -o -name 'thread-ward-*.tar.gz' | head -n 1)"
if [[ -n "$ward_wheel" && -f "$ward_wheel" ]]; then
  record "thread-ward wheel artifact" pass "$ward_wheel"
else
  record "thread-ward wheel artifact" fail "thread-ward wheel missing"
  failed=1
fi
if [[ -n "$ward_sdist" && -f "$ward_sdist" ]]; then
  record "thread-ward sdist artifact" pass "$ward_sdist"
else
  record "thread-ward sdist artifact" fail "thread-ward sdist missing"
  failed=1
fi

# Isolated Wardthread install: thread_ward must import with no Proofthread present.
ward_venv="$results/ward-venv"
rm -rf "$ward_venv"
"$PY" -m venv "$ward_venv"
"$ward_venv/bin/pip" install -q --upgrade pip
if [[ -n "$ward_wheel" && -f "$ward_wheel" ]]; then
  run_check "install thread-ward alone" "$ward_venv/bin/pip" install -q "$ward_wheel"
fi
run_check "thread-ward alone import" "$ward_venv/bin/python" - <<'PY'
import importlib, pkgutil, sys
import thread_ward
for module in pkgutil.walk_packages(thread_ward.__path__, thread_ward.__name__ + "."):
    importlib.import_module(module.name)
leaked = sorted(
    name for name in sys.modules
    if name == "proofing" or name.startswith("proofing.")
    or name == "thread_proof" or name.startswith("thread_proof.")
)
if leaked:
    raise SystemExit(f"thread_ward imported Proofthread modules: {leaked}")
for name, module in sys.modules.items():
    if name == "thread_ward" or name.startswith("thread_ward."):
        origin = getattr(module, "__file__", "") or ""
        if "proofing-testbed" in origin or "/thread_proof/" in origin.replace("\\", "/"):
            raise SystemExit(f"{name} loaded from testbed path {origin}")
from thread_ward.policy import policy_bundle_sha256
from thread_ward.util import policy_data
print("opa", policy_bundle_sha256("opa"))
print("cedar", policy_bundle_sha256("cedar"))
print("runtime.rego", policy_data("runtime", "runtime.rego"))
PY

run_check "wheel contains thread-ward policies" "$ward_venv/bin/python" -c "from thread_ward.util import policy_data; p=policy_data('runtime','runtime.rego'); assert p.is_file(), p"
run_check "thread-ward wheel excludes fixtures" "$ward_venv/bin/python" -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); names=z.namelist(); bad=[n for n in names if 'malicious' in n or 'fixtures/skills' in n]; assert not bad, bad" "$ward_wheel"
run_check "record policy bundle hashes" "$ward_venv/bin/python" -c "from thread_ward.policy import policy_bundle_sha256; import json,pathlib; pathlib.Path('$results/policy-bundle.json').write_text(json.dumps({'opa': policy_bundle_sha256('opa'), 'cedar': policy_bundle_sha256('cedar')}, indent=2)+'\n')"

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "package" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  exit 1
fi
echo "package checks passed"

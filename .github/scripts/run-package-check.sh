#!/usr/bin/env bash
# Build the thread-proof wheel and sdist, install the wheel in a clean venv,
# and exercise both old and new imports plus both CLIs.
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
run_check "build thread-proof wheel and sdist" "$PY" -m build --outdir "$results/dist" "$root/proofing-testbed"

ward_wheel="$(find "$results/dist" -name 'thread_ward-*.whl' -o -name 'thread-ward-*.whl' | head -n 1)"
wheel="$(find "$results/dist" -name 'thread_proof-*.whl' -o -name 'thread-proof-*.whl' | head -n 1)"
sdist="$(find "$results/dist" -name 'thread_proof-*.tar.gz' -o -name 'thread-proof-*.tar.gz' | head -n 1)"
if [[ -n "$ward_wheel" && -f "$ward_wheel" ]]; then
  record "thread-ward wheel artifact" pass "$ward_wheel"
else
  record "thread-ward wheel artifact" fail "thread-ward wheel missing"
  failed=1
fi
if [[ -n "$wheel" && -f "$wheel" ]]; then
  record "wheel artifact" pass "$wheel"
else
  record "wheel artifact" fail "wheel missing"
  failed=1
fi
if [[ -n "$sdist" && -f "$sdist" ]]; then
  record "sdist artifact" pass "$sdist"
else
  record "sdist artifact" fail "sdist missing"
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

venv="$results/clean-venv"
rm -rf "$venv"
"$PY" -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
if [[ -n "$ward_wheel" && -f "$ward_wheel" ]]; then
  run_check "install thread-ward wheel" "$venv/bin/pip" install -q "$ward_wheel"
fi
if [[ -n "$wheel" && -f "$wheel" ]]; then
  run_check "install built wheel" "$venv/bin/pip" install -q "$wheel"
fi

run_check "import thread_proof" "$venv/bin/python" -c "import thread_proof, thread_proof.cli, thread_proof.skilldet.runner, thread_proof.corpus.xdr, thread_proof.runners.cassette"
run_check "import proofing" "$venv/bin/python" -c "import proofing, proofing.cli, proofing.skilldet.runner, proofing.corpus.xdr, proofing.runners.cassette"
run_check "import proofing.sub" "$venv/bin/python" -c "import proofing.util"
run_check "from proofing import sub" "$venv/bin/python" -c "from proofing import util"
run_check "from proofing.sub import name" "$venv/bin/python" -c "from proofing.util import load"
run_check "module identity" "$venv/bin/python" -c "import proofing.cli, thread_proof.cli, proofing.skilldet, thread_proof.skilldet, proofing.thread, thread_proof.thread, thread_ward.thread; assert proofing.cli is thread_proof.cli; assert proofing.skilldet is thread_proof.skilldet; assert proofing.thread is thread_proof.thread; assert proofing.thread is thread_ward.thread"
run_check "python -m proofing" "$venv/bin/python" -m proofing --help
run_check "python -m thread_proof" "$venv/bin/python" -m thread_proof --help
run_check "proofing CLI" "$venv/bin/proofing" --help
run_check "thread-proof CLI" "$venv/bin/thread-proof" --help
run_check "wheel contains thread_proof data" "$venv/bin/python" -c "from thread_proof.util import data; p=data('schemas','tool-card.schema.json'); assert p.is_file(), p"
run_check "wheel contains thread-ward policies" "$venv/bin/python" -c "from thread_ward.util import policy_data; p=policy_data('runtime','runtime.rego'); assert p.is_file(), p"
run_check "thread-ward wheel excludes fixtures" "$venv/bin/python" -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); names=z.namelist(); bad=[n for n in names if 'malicious' in n or 'fixtures/skills' in n]; assert not bad, bad" "$ward_wheel"
run_check "record policy bundle hashes" "$venv/bin/python" -c "from thread_ward.policy import policy_bundle_sha256; import json,pathlib; pathlib.Path('$results/policy-bundle.json').write_text(json.dumps({'opa': policy_bundle_sha256('opa'), 'cedar': policy_bundle_sha256('cedar')}, indent=2)+'\n')"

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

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

cd "$root/proofing-testbed"
"$PY" -m pip install -q build
run_check "build wheel and sdist" "$PY" -m build --outdir "$results/dist"

wheel="$(find "$results/dist" -name 'thread_proof-*.whl' -o -name 'thread-proof-*.whl' | head -n 1)"
sdist="$(find "$results/dist" -name 'thread_proof-*.tar.gz' -o -name 'thread-proof-*.tar.gz' | head -n 1)"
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

venv="$results/clean-venv"
rm -rf "$venv"
"$PY" -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
if [[ -n "$wheel" && -f "$wheel" ]]; then
  run_check "install built wheel" "$venv/bin/pip" install -q "$wheel"
fi

run_check "import thread_proof" "$venv/bin/python" -c "import thread_proof, thread_proof.cli, thread_proof.skilldet.runner, thread_proof.corpus.xdr, thread_proof.runners.cassette"
run_check "import proofing" "$venv/bin/python" -c "import proofing, proofing.cli, proofing.skilldet.runner, proofing.corpus.xdr, proofing.runners.cassette"
run_check "import proofing.sub" "$venv/bin/python" -c "import proofing.util"
run_check "from proofing import sub" "$venv/bin/python" -c "from proofing import util"
run_check "from proofing.sub import name" "$venv/bin/python" -c "from proofing.util import load"
run_check "module identity" "$venv/bin/python" -c "import proofing.cli, thread_proof.cli, proofing.skilldet, thread_proof.skilldet, proofing.thread, thread_proof.thread; assert proofing.cli is thread_proof.cli; assert proofing.skilldet is thread_proof.skilldet; assert proofing.thread is thread_proof.thread"
run_check "python -m proofing" "$venv/bin/python" -m proofing --help
run_check "python -m thread_proof" "$venv/bin/python" -m thread_proof --help
run_check "proofing CLI" "$venv/bin/proofing" --help
run_check "thread-proof CLI" "$venv/bin/thread-proof" --help
run_check "wheel contains thread_proof data" "$venv/bin/python" -c "from thread_proof.util import data; p=data('schemas','tool-card.schema.json'); assert p.is_file(), p"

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

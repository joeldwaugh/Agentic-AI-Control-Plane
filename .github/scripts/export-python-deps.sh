#!/usr/bin/env bash
# Resolve this repository's remaining Python scan inputs into a temporary freeze file.
# This is a CI scan input, not a committed lockfile.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
out="${1:-$root/ci-results/python-deps/requirements-resolved.txt}"
mkdir -p "$(dirname "$out")"

venv="${PYTHON_AUDIT_VENV:-$root/.tools/audit-venv}"
python3 -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
"$venv/bin/pip" install -q "jsonschema>=4.21"
"$venv/bin/pip" freeze | grep -v '^-e ' >"$out"
echo "wrote $out"

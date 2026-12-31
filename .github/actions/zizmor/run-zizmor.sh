#!/usr/bin/env bash
# Lint GitHub Actions workflows with zizmor offline audits only.
set -euo pipefail

action_dir="$(cd "$(dirname "$0")" && pwd)"
root="${GITHUB_WORKSPACE:-$PWD}"
ZIZMOR="${ZIZMOR:-zizmor}"
results="${RESULTS_DIR:-$root/ci-results/zizmor}"
if [[ -n "${COMMIT_SHA:-}" ]]; then
  commit="$COMMIT_SHA"
else
  commit="$("$action_dir/commit-sha.sh")"
fi
mkdir -p "$results"

cd "$root"

targets=(.github/workflows)
if [[ -d .github/actions ]]; then
  targets+=(.github/actions)
fi

set +e
"$ZIZMOR" --offline --strict-collection --format=json "${targets[@]}" \
  >"$results/zizmor.json" 2>"$results/zizmor.json.stderr"
json_status=$?
"$ZIZMOR" --offline --strict-collection --format=sarif "${targets[@]}" \
  >"$results/zizmor.sarif" 2>"$results/zizmor.sarif.stderr"
sarif_status=$?
"$ZIZMOR" --offline --strict-collection --format=plain "${targets[@]}" \
  >"$results/zizmor.plain.txt" 2>&1
plain_status=$?
set -e

python3 "$action_dir/write-zizmor-summary.py" \
  --commit "$commit" \
  --json "$results/zizmor.json" \
  --counts-out "$results/counts.json" \
  --plain "$results/zizmor.plain.txt"

findings="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["total"])' "$results/counts.json")"

# JSON/plain exit 11+ when findings exist. SARIF always exits 0 unless the tool failed.
if [[ $sarif_status -ne 0 ]]; then
  echo "zizmor SARIF run failed with exit $sarif_status" >&2
  cat "$results/zizmor.sarif.stderr" >&2 || true
  exit "$sarif_status"
fi
if [[ $json_status -eq 1 || $plain_status -eq 1 ]]; then
  echo "zizmor failed to run" >&2
  cat "$results/zizmor.json.stderr" >&2 || true
  cat "$results/zizmor.plain.txt" >&2 || true
  exit 1
fi
if [[ "$findings" != "0" || $json_status -ne 0 || $plain_status -ne 0 ]]; then
  echo "zizmor reported $findings finding(s)" >&2
  cat "$results/zizmor.plain.txt" >&2 || true
  exit 1
fi

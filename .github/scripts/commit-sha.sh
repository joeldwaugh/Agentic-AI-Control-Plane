#!/usr/bin/env bash
# Print the commit this CI run is meant to prove.
set -euo pipefail
if [[ -n "${COMMIT_SHA:-}" ]]; then
  printf '%s\n' "$COMMIT_SHA"
elif [[ -n "${GITHUB_SHA:-}" ]]; then
  printf '%s\n' "$GITHUB_SHA"
else
  git rev-parse HEAD
fi

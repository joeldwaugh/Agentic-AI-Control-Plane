#!/usr/bin/env bash
# Print "true" when the masb-corpus advisory job should run.
set -euo pipefail

event="${GITHUB_EVENT_NAME:-}"
if [[ "$event" == "workflow_dispatch" ]]; then
  echo true
  exit 0
fi
if [[ "$event" != "pull_request" ]]; then
  echo false
  exit 0
fi

base="${PR_BASE_SHA:-}"
if [[ -z "$base" ]]; then
  echo true
  exit 0
fi

git fetch --no-tags --depth=1 origin "$base" >/dev/null 2>&1 || true
if ! git rev-parse --verify "$base^{commit}" >/dev/null 2>&1; then
  echo true
  exit 0
fi

changed="$(git diff --name-only "$base" HEAD || true)"
if printf '%s\n' "$changed" | grep -Eq \
  '^(proofing-testbed/src/proofing/skilldet/|proofing-testbed/containers/skilldet/|proofing-testbed/fixtures/skills/|proofing-testbed/docs/skill-detonation\.md|docs/skill-detonation-comparison\.md|\.github/scripts/run-skill-detonation\.sh|\.github/scripts/run-masb-corpus\.sh|\.github/scripts/run-skilltrace-advisory\.sh|\.github/scripts/masb-should-run\.sh|\.github/scripts/masb_|\.github/scripts/skilldet_corpus_card\.py|\.github/workflows/ci\.yml)'; then
  echo true
else
  echo false
fi

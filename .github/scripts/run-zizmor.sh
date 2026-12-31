#!/usr/bin/env bash
# Lint GitHub Actions workflows with zizmor offline audits only.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
exec "$root/.github/actions/zizmor/run-zizmor.sh"

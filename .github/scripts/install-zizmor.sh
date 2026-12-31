#!/usr/bin/env bash
# Install the pinned zizmor binary used by CI and verify its published checksum.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
exec "$root/.github/actions/zizmor/install-zizmor.sh" "$@"

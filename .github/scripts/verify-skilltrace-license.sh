#!/usr/bin/env bash
# Confirm the pinned SkillTrace tree carries the MIT license text.
set -euo pipefail

src="${1:?SkillTrace source directory required}"
license="$src/LICENSE"
if [[ ! -f "$license" ]]; then
  echo "SkillTrace LICENSE file is missing at $license" >&2
  exit 1
fi
if ! grep -q "MIT License" "$license"; then
  echo "SkillTrace LICENSE is not the MIT License" >&2
  exit 1
fi
if ! grep -q "Copyright (c) 2026 JP" "$license"; then
  echo "SkillTrace LICENSE copyright line does not match the pinned tree" >&2
  exit 1
fi
echo "SkillTrace LICENSE verified: MIT, Copyright (c) 2026 JP"

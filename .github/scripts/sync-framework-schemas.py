#!/usr/bin/env python3
"""Keep proofing-framework copies aligned with proofing-testbed/schemas.

Shared Draft 0.3 files that still live beside the framework examples are
generated into proofing-framework/. The evidence envelope is loaded from
contracts/schemas/. This script fails when a generated copy drifts or when
the framework still holds a duplicate envelope schema.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

SHARED_FILES = (
    "admission-record.schema.json",
    "benchmark-rubric.json",
    "bundle-manifest.schema.json",
    "supply-chain-checks.json",
)

PROOFTHREAD_ONLY = (
    "audit-ref.schema.json",
    "promotion-manifest.schema.json",
    "skill-detonation-verdict.schema.json",
    "skill-trace-event.schema.json",
    "tool-card.schema.json",
)

CANONICAL_CONTRACTS = (
    "evidence-envelope.schema.json",
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def source_dir(root: Path) -> Path:
    return root / "proofing-testbed" / "schemas"


def framework_dir(root: Path) -> Path:
    return root / "proofing-framework"


def mismatches(root: Path) -> list[str]:
    src = source_dir(root)
    dst = framework_dir(root)
    problems: list[str] = []
    for name in SHARED_FILES:
        left = src / name
        right = dst / name
        if not left.is_file():
            problems.append(f"missing source {left.relative_to(root)}")
            continue
        if not right.is_file():
            problems.append(f"missing framework copy {right.relative_to(root)}")
            continue
        if left.read_bytes() != right.read_bytes():
            problems.append(
                f"{right.relative_to(root)} drifted from {left.relative_to(root)}"
            )
    for name in PROOFTHREAD_ONLY:
        path = src / name
        if not path.is_file():
            problems.append(f"missing Proofthread-only schema {path.relative_to(root)}")
        leaked = dst / name
        if leaked.exists():
            problems.append(
                f"{leaked.relative_to(root)} is Proofthread-only runtime data and "
                "must stay in proofing-testbed/schemas/"
            )
    for name in CANONICAL_CONTRACTS:
        canonical = root / "contracts" / "schemas" / name
        runtime = src / name
        if not canonical.is_file():
            problems.append(f"missing canonical contract {canonical.relative_to(root)}")
        if not runtime.is_file():
            problems.append(f"missing runtime copy {runtime.relative_to(root)}")
        leaked = dst / name
        if leaked.exists():
            problems.append(
                f"{leaked.relative_to(root)} is a duplicate of the canonical "
                f"contract contracts/schemas/{name}"
            )
    return problems


def generate(root: Path) -> None:
    src = source_dir(root)
    dst = framework_dir(root)
    dst.mkdir(parents=True, exist_ok=True)
    for name in SHARED_FILES:
        shutil.copyfile(src / name, dst / name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="repository root (defaults to the checkout that contains this script)",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="copy shared files from proofing-testbed/schemas into proofing-framework",
    )
    args = parser.parse_args(argv)
    root = (args.root or repo_root()).resolve()
    if args.write:
        generate(root)
    problems = mismatches(root)
    if problems:
        print("schema drift detected:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("framework copies match proofing-testbed/schemas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

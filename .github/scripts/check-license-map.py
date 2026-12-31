#!/usr/bin/env python3
"""Fail when a tracked file is not covered by the dual-licence map."""
from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys
from pathlib import Path

APACHE_PATTERNS = (
    "proofing-framework/*.json",
    "proofing-framework/*.schema.json",
    "proofing-framework/examples/**",
    "proofing-framework/policies/**",
    "proofing-testbed/src/**",
    "proofing-testbed/schemas/**",
    "contracts/**",
    "contracts.lock.json",
    "proofing-testbed/scripts/**",
    "proofing-testbed/tests/**",
    "proofing-testbed/fixtures/**",
    "proofing-testbed/corpora/**",
    "proofing-testbed/containers/**",
    "proofing-testbed/bootstrap/docker-compose.yml",
    "proofing-testbed/bootstrap/.env.example",
    "proofing-testbed/blueprints/*.json",
    "proofing-testbed/pyproject.toml",
    "proofing-testbed/Makefile",
    "proofing-testbed/.gitignore",
    ".github/**",
    "security/**",
    ".gitattributes",
    ".gitignore",
    ".gitleaks.toml",
    ".semgrepignore",
    "LICENSE-APACHE",
)

CC_PATTERNS = (
    "01-executive-summary.md",
    "02-principles.md",
    "03-reference-architecture.md",
    "04-consequence-and-autonomy-tiers.md",
    "05-knowledge-graph-and-tool-routing.md",
    "06-telemetry-and-observability.md",
    "07-identity-access-and-approvals.md",
    "08-governance-assurance-and-evaluation.md",
    "09-threat-model-and-response.md",
    "10-adoption-roadmap.md",
    "appendix-a-control-mappings.md",
    "appendix-b-glossary.md",
    "appendix-c-supply-chain-and-ingestion-trust.md",
    "README.md",
    "TESTING.md",
    "NOTICE.md",
    "proofing-framework/README.md",
    "proofing-framework/proofing-framework-spec.md",
    "proofing-testbed/README.md",
    "proofing-testbed/bootstrap/README.md",
    "proofing-testbed/blueprints/*.md",
    "proofing-testbed/docs/**",
    "docs/**",
    "THIRD-PARTY-NOTICES.md",
    "thread-spec.md",
    "chartthread-audit-ref-contract.md",
    "naming-map.md",
    "thread-ward/README.md",
    "contracts/README.md",
    "LICENSE-CC-BY-NC-4.0",
    "LICENSE",
)


def matches(path: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern):
            return True
        if pattern.endswith("/**") and (path == pattern[:-3] or path.startswith(pattern[:-2])):
            return True
    return False


def classify(path: str) -> str | None:
    if matches(path, APACHE_PATTERNS) or path.endswith((".rego", ".cedar", ".cedarschema")):
        return "Apache-2.0"
    if matches(path, CC_PATTERNS) or path.endswith(".md"):
        return "CC-BY-NC-4.0"
    return None


def tracked_files(root: Path) -> list[str]:
    out = subprocess.check_output(["git", "-C", str(root), "ls-files"], text=True)
    return [line for line in out.splitlines() if line]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    missing = []
    counts = {"Apache-2.0": 0, "CC-BY-NC-4.0": 0}
    for path in tracked_files(root):
        license_name = classify(path)
        if license_name is None:
            missing.append(path)
        else:
            counts[license_name] += 1
    print(f"Apache-2.0 files: {counts['Apache-2.0']}")
    print(f"CC-BY-NC-4.0 files: {counts['CC-BY-NC-4.0']}")
    if missing:
        print("license-map coverage failed; unclassified files:")
        for path in missing:
            print(f"  {path}")
        return 1
    print("license-map coverage passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

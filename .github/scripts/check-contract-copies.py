#!/usr/bin/env python3
"""Fail when a pinned contract copy differs from its canonical source.

contracts/schemas/ is the canonical home for shared THREAD contracts.
Proofthread still reads byte-identical copies from proofing-testbed/schemas/
through util.schema(). This checker compares those copies, the lock hashes,
and the identifier registry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

CONTROL_PLANE_IDS = (
    "https://joelwaugh.pages.dev/schemas/control-plane/admission-record.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/bundle-manifest.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/evidence-envelope.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/promotion-manifest.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/skill-detonation-verdict.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/skill-trace-event.schema.json",
    "https://joelwaugh.pages.dev/schemas/control-plane/tool-card.schema.json",
)

GATEWAY_AUDIT_EVENT_ID = (
    "https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json"
)
GATEWAY_AUDIT_EVENT_LEGACY_ID = (
    "https://github.com/joeldwaugh/Guardloom/schemas/gateway-audit-event.schema.json"
)

RUNTIME_COPIES = (
    "evidence-envelope.schema.json",
    "audit-ref.schema.json",
    "tool-card.schema.json",
    "promotion-manifest.schema.json",
)

COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
SWITCHED_STATUSES = frozenset({"switched", "current"})
GATEWAY_PIN_SHA256 = (
    "38a9c09ef567da2862148b112b562b08ec36b62612d5c32a71f26a9acc08cf6e"
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def mismatches(root: Path) -> list[str]:
    problems: list[str] = []
    lock_path = root / "contracts.lock.json"
    registry_path = root / "contracts" / "registry.json"
    if not lock_path.is_file():
        return [f"missing {lock_path.relative_to(root)}"]
    if not registry_path.is_file():
        problems.append(f"missing {registry_path.relative_to(root)}")

    lock = load_json(lock_path)
    copies = lock.get("copies")
    sources = lock.get("canonical_sources")
    if not isinstance(copies, list) or not copies:
        problems.append("contracts.lock.json copies must be a non-empty list")
        copies = []
    if not isinstance(sources, list) or not sources:
        problems.append("contracts.lock.json canonical_sources must be a non-empty list")
        sources = []

    for entry in sources:
        rel = entry.get("path")
        expected = entry.get("sha256")
        if not rel or not expected:
            problems.append(f"canonical source entry missing path or sha256: {entry}")
            continue
        path = root / rel
        if not path.is_file():
            problems.append(f"missing canonical file {rel}")
            continue
        actual = sha256_file(path)
        if actual != expected:
            problems.append(
                f"{rel} sha256 {actual} differs from lock {expected}"
            )

    for entry in copies:
        rel = entry.get("path")
        source_rel = entry.get("source_path")
        expected = entry.get("sha256")
        source_commit = entry.get("source_commit")
        if not rel or not source_rel or not expected or not source_commit:
            problems.append(
                "copy entry missing path, source_path, source_commit, or sha256: "
                f"{entry}"
            )
            continue
        copy_path = root / rel
        source_path = root / source_rel
        if not copy_path.is_file():
            problems.append(f"missing pinned copy {rel}")
            continue
        if not source_path.is_file():
            problems.append(f"missing copy source {source_rel}")
            continue
        actual = sha256_file(copy_path)
        if actual != expected:
            problems.append(
                f"{rel} sha256 {actual} differs from lock {expected}"
            )
        if copy_path.read_bytes() != source_path.read_bytes():
            problems.append(f"{rel} drifted from {source_rel}")

    for name in RUNTIME_COPIES:
        canonical = root / "contracts" / "schemas" / name
        runtime = root / "proofing-testbed" / "schemas" / name
        if not canonical.is_file():
            problems.append(f"missing canonical schema contracts/schemas/{name}")
        if not runtime.is_file():
            problems.append(f"missing runtime copy proofing-testbed/schemas/{name}")
        elif canonical.is_file() and canonical.read_bytes() != runtime.read_bytes():
            problems.append(
                f"proofing-testbed/schemas/{name} drifted from contracts/schemas/{name}"
            )

    gateway = root / "contracts" / "schemas" / "gateway-audit-event.schema.json"
    if gateway.is_file():
        gateway_id = load_json(gateway).get("$id")
        if gateway_id != GATEWAY_AUDIT_EVENT_ID:
            problems.append(
                "contracts/schemas/gateway-audit-event.schema.json $id is "
                f"{gateway_id!r}, expected {GATEWAY_AUDIT_EVENT_ID}"
            )
    else:
        problems.append("missing contracts/schemas/gateway-audit-event.schema.json")

    leaked = root / "proofing-framework" / "evidence-envelope.schema.json"
    if leaked.exists():
        problems.append(
            "proofing-framework/evidence-envelope.schema.json is a duplicate; "
            "load contracts/schemas/evidence-envelope.schema.json"
        )

    if registry_path.is_file():
        registry = load_json(registry_path)
        by_id = {
            item.get("id"): item
            for item in registry.get("identifiers", [])
            if isinstance(item, dict)
        }
        for schema_id in CONTROL_PLANE_IDS:
            item = by_id.get(schema_id)
            if item is None:
                problems.append(f"registry missing Control Plane id {schema_id}")
                continue
            if item.get("canonical_id") != schema_id:
                problems.append(
                    f"Control Plane id {schema_id} must keep its canonical identifier"
                )
            file_rel = item.get("file")
            if file_rel:
                schema_path = root / file_rel
                if schema_path.is_file():
                    found = load_json(schema_path).get("$id")
                    if found != schema_id:
                        problems.append(
                            f"{file_rel} $id {found!r} differs from {schema_id}"
                        )
        legacy = by_id.get(GATEWAY_AUDIT_EVENT_LEGACY_ID)
        current = by_id.get(GATEWAY_AUDIT_EVENT_ID)
        if current is None:
            problems.append(f"registry missing {GATEWAY_AUDIT_EVENT_ID}")
        if legacy is None:
            problems.append(f"registry missing legacy {GATEWAY_AUDIT_EVENT_LEGACY_ID}")
        elif legacy.get("canonical_id") != GATEWAY_AUDIT_EVENT_ID:
            problems.append(
                "legacy gateway-audit-event id must map to the THREAD common identifier"
            )
        problems.extend(registry_consistency_problems(registry, root))

    return problems


def registry_consistency_problems(registry: dict, root: Path) -> list[str]:
    """Check pending and switched identifier mappings."""
    problems: list[str] = []
    identifiers = registry.get("identifiers")
    if not isinstance(identifiers, list):
        return ["registry identifiers must be a list"]

    by_id = {
        item.get("id"): item
        for item in identifiers
        if isinstance(item, dict) and item.get("id")
    }

    for item in identifiers:
        if not isinstance(item, dict):
            problems.append(f"registry identifier entry is not an object: {item}")
            continue
        schema_id = item.get("id")
        if not schema_id:
            problems.append(f"registry identifier missing id: {item}")
            continue

        pending = bool(item.get("pending_in_consumers"))
        status = item.get("status")
        if pending:
            if not item.get("pending_repos"):
                problems.append(
                    f"pending mapping {schema_id} must list pending_repos"
                )
            if status in SWITCHED_STATUSES:
                problems.append(
                    f"pending mapping {schema_id} cannot also be marked {status}"
                )
            continue

        if status == "switched":
            repo = item.get("consumer_repo")
            commit = item.get("consumer_commit")
            if not repo:
                problems.append(
                    f"switched mapping {schema_id} must carry a consumer repo"
                )
            if not isinstance(commit, str) or not COMMIT_SHA.fullmatch(commit):
                problems.append(
                    f"switched mapping {schema_id} must carry a consumer commit"
                )

        if item.get("legacy"):
            canonical = item.get("canonical_id")
            target = by_id.get(canonical)
            if target is None:
                problems.append(
                    f"legacy mapping {schema_id} is missing canonical identifier {canonical}"
                )
            elif target.get("legacy"):
                problems.append(
                    f"legacy mapping {schema_id} must point at a current identifier"
                )

        pin = item.get("consumer_pin")
        if pin is not None:
            problems.extend(consumer_pin_problems(schema_id, pin, root))

    current_gateway = by_id.get(GATEWAY_AUDIT_EVENT_ID)
    if current_gateway is not None and current_gateway.get("status") == "switched":
        pin = current_gateway.get("consumer_pin")
        if not isinstance(pin, dict):
            problems.append(
                "switched gateway-audit-event mapping must record the Guardloom consumer pin"
            )

    return problems


def consumer_pin_problems(schema_id: str, pin: object, root: Path) -> list[str]:
    problems: list[str] = []
    if not isinstance(pin, dict):
        return [f"consumer pin for {schema_id} must be an object"]
    sha256 = pin.get("sha256")
    source_path = pin.get("source_path")
    consumer_commit = pin.get("consumer_commit")
    if not pin.get("repo") or not pin.get("path") or not source_path or not sha256:
        problems.append(
            f"consumer pin for {schema_id} missing repo, path, source_path, or sha256"
        )
        return problems
    if not isinstance(consumer_commit, str) or not COMMIT_SHA.fullmatch(consumer_commit):
        problems.append(
            f"consumer pin for {schema_id} must carry a consumer commit"
        )
    source = root / source_path
    if source.is_file():
        actual = sha256_file(source)
        if actual != sha256:
            problems.append(
                f"consumer pin for {schema_id} sha256 {sha256} differs from {source_path} {actual}"
            )
        if schema_id in {GATEWAY_AUDIT_EVENT_ID, GATEWAY_AUDIT_EVENT_LEGACY_ID}:
            if sha256 != GATEWAY_PIN_SHA256:
                problems.append(
                    f"gateway-audit-event consumer pin sha256 must be {GATEWAY_PIN_SHA256}"
                )
    else:
        problems.append(f"consumer pin for {schema_id} missing source file {source_path}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="repository root (defaults to the checkout that contains this script)",
    )
    args = parser.parse_args(argv)
    root = (args.root or repo_root()).resolve()
    problems = mismatches(root)
    if problems:
        print("contract copy drift detected:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("pinned contract copies match contracts.lock.json and canonical sources")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

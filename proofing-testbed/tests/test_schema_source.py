"""Proofthread schema source and generated framework copies."""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

from proofing.util import all_checks, rubric, supply_checks

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github" / "scripts" / "sync-framework-schemas.py"


def _load_sync():
    spec = importlib.util.spec_from_file_location("sync_framework_schemas", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_all_checks_returns_fourteen():
    ids = [check["id"] for check in all_checks()]
    assert ids == [f"B{i}" for i in range(1, 9)] + [f"SC{i}" for i in range(1, 7)]
    assert [check["id"] for check in rubric()["deterministic_baseline"]["checks"]] == [
        f"B{i}" for i in range(1, 9)
    ]
    assert [check["id"] for check in supply_checks()] == [f"SC{i}" for i in range(1, 7)]


def test_framework_copies_match_testbed_schema_source():
    sync = _load_sync()
    assert sync.mismatches(REPO) == []
    admission = json.loads(
        (REPO / "proofing-framework" / "admission-record.schema.json").read_text()
    )
    assert admission["$id"] == (
        "https://joelwaugh.pages.dev/schemas/control-plane/admission-record.schema.json"
    )
    assert "provenance_signature" in admission["properties"]


def test_drift_check_catches_deliberate_mismatch(tmp_path):
    sync = _load_sync()
    root = tmp_path / "repo"
    src = root / "proofing-testbed" / "schemas"
    dst = root / "proofing-framework"
    shutil.copytree(REPO / "proofing-testbed" / "schemas", src)
    dst.mkdir(parents=True)
    contracts = root / "contracts" / "schemas"
    contracts.mkdir(parents=True)
    for name in sync.SHARED_FILES:
        shutil.copyfile(src / name, dst / name)
    for name in sync.CANONICAL_CONTRACTS:
        shutil.copyfile(src / name, contracts / name)

    assert sync.mismatches(root) == []

    drifted = dst / "benchmark-rubric.json"
    payload = json.loads(drifted.read_text())
    payload["rubric_version"] = "drifted"
    drifted.write_text(json.dumps(payload) + "\n")

    problems = sync.mismatches(root)
    assert problems
    assert any("benchmark-rubric.json drifted" in item for item in problems)
    assert sync.main(["--root", str(root)]) == 1

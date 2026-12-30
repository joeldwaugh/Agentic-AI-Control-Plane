"""Pinned contract copies and identifier compatibility."""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from proofing.audit_ref import SCHEMA_ID, AuditAuthority, AuditRefError, verify_audit_ref
from proofing.schema_ids import (
    GATEWAY_AUDIT_EVENT_ID,
    GATEWAY_AUDIT_EVENT_LEGACY_ID,
    canonical_schema_id,
    output_schema_id,
    schema_document_accepted,
    schema_id_accepted,
)
from proofing.thread import mint_workflow_id
from proofing.util import load, schema
from proofing.validation import schema_errors

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / ".github" / "scripts" / "check-contract-copies.py"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "contracts" / "gateway-audit-event.json"
ENVELOPE_ID = "https://joelwaugh.pages.dev/schemas/control-plane/evidence-envelope.schema.json"
AUDIT_REF_ID = "https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_contract_copies", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pinned_copies_match_canonical_contracts():
    checker = _load_checker()
    assert checker.mismatches(REPO) == []
    assert checker.main(["--root", str(REPO)]) == 0


def test_checker_catches_deliberate_mismatch(tmp_path):
    checker = _load_checker()
    root = tmp_path / "repo"
    shutil.copytree(REPO / "contracts", root / "contracts")
    shutil.copytree(REPO / "proofing-testbed" / "schemas", root / "proofing-testbed" / "schemas")
    (root / "proofing-framework").mkdir(parents=True)
    shutil.copyfile(REPO / "contracts.lock.json", root / "contracts.lock.json")
    for name in (
        "admission-record.schema.json",
        "bundle-manifest.schema.json",
        "skill-detonation-verdict.schema.json",
        "skill-trace-event.schema.json",
    ):
        src = REPO / "proofing-testbed" / "schemas" / name
        dst = root / "proofing-testbed" / "schemas" / name
        if not dst.exists():
            shutil.copyfile(src, dst)

    assert checker.mismatches(root) == []

    drifted = root / "proofing-testbed" / "schemas" / "tool-card.schema.json"
    payload = json.loads(drifted.read_text())
    payload["title"] = "drifted tool card"
    drifted.write_text(json.dumps(payload) + "\n")

    problems = checker.mismatches(root)
    assert problems
    assert any("tool-card.schema.json" in item for item in problems)
    assert checker.main(["--root", str(root)]) == 1


def test_registry_maps_current_and_legacy_identifiers():
    registry = json.loads((REPO / "contracts" / "registry.json").read_text())
    by_id = {item["id"]: item for item in registry["identifiers"]}
    assert by_id[GATEWAY_AUDIT_EVENT_LEGACY_ID]["canonical_id"] == GATEWAY_AUDIT_EVENT_ID
    assert by_id[GATEWAY_AUDIT_EVENT_ID]["owner"] == "thread-architecture"
    assert by_id["https://atlas-kg.example/schema"]["canonical_id"] == (
        "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema"
    )
    assert by_id["https://atlas-kg.example/schema/"]["canonical_id"] == (
        "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/"
    )
    pending = [
        item for item in registry["identifiers"] if item.get("pending_in_consumers")
    ]
    assert pending
    assert all(item.get("pending_repos") for item in pending)


@pytest.mark.parametrize(
    "identifier,canonical",
    [
        (GATEWAY_AUDIT_EVENT_LEGACY_ID, GATEWAY_AUDIT_EVENT_ID),
        (GATEWAY_AUDIT_EVENT_ID, GATEWAY_AUDIT_EVENT_ID),
        (ENVELOPE_ID, ENVELOPE_ID),
        (
            "https://github.com/joeldwaugh/Guardloom/schemas/bypass-finding.schema.json",
            "https://joelwaugh.pages.dev/schemas/thread/v1/loom/bypass-finding.schema.json",
        ),
        (
            "https://atlas-kg.example/schema/Tool",
            "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/Tool",
        ),
    ],
)
def test_old_and_new_identifiers_resolve(identifier, canonical):
    assert canonical_schema_id(identifier) == canonical
    assert schema_id_accepted(identifier, canonical)


def test_new_output_uses_canonical_identifiers():
    assert output_schema_id("gateway-audit-event") == GATEWAY_AUDIT_EVENT_ID
    assert output_schema_id("audit-ref") == AUDIT_REF_ID
    assert output_schema_id("evidence-envelope") == ENVELOPE_ID
    auth = AuditAuthority()
    ref = auth.issue(workflow_id=mint_workflow_id(), decision="allow")
    assert ref["schema"] == SCHEMA_ID == AUDIT_REF_ID


def test_gateway_fixture_valid_under_old_and_new_identifiers():
    event = load(FIXTURE)
    canonical = json.loads(
        (REPO / "contracts" / "schemas" / "gateway-audit-event.schema.json").read_text()
    )
    assert canonical["$id"] == GATEWAY_AUDIT_EVENT_ID
    assert schema_document_accepted(canonical, GATEWAY_AUDIT_EVENT_ID)
    Draft202012Validator(canonical).validate(event)

    legacy = copy.deepcopy(canonical)
    legacy["$id"] = GATEWAY_AUDIT_EVENT_LEGACY_ID
    assert schema_document_accepted(legacy, GATEWAY_AUDIT_EVENT_ID)
    Draft202012Validator(legacy).validate(event)

    envelope = load(REPO / "proofing-framework" / "examples" / "evidence-envelope.example.json")
    runtime = schema("evidence-envelope.schema.json")
    canonical_envelope = json.loads(
        (REPO / "contracts" / "schemas" / "evidence-envelope.schema.json").read_text()
    )
    assert schema_document_accepted(runtime, ENVELOPE_ID)
    assert schema_document_accepted(canonical_envelope, ENVELOPE_ID)
    assert schema_errors("evidence-envelope.schema.json", envelope) == []
    Draft202012Validator(canonical_envelope).validate(envelope)


def test_audit_ref_reader_accepts_existing_schema_id_without_rewriting():
    auth = AuditAuthority()
    wid = mint_workflow_id()
    ref = auth.issue(workflow_id=wid, decision="allow")
    signed = copy.deepcopy(ref)
    verified = verify_audit_ref(ref, auth.public_pem, expected_workflow_id=wid)
    assert verified["verified"] is True
    assert ref == signed
    assert ref["schema"] == AUDIT_REF_ID

    legacy = copy.deepcopy(ref)
    # Control Plane audit-ref $id is unchanged; a signed record keeps that value.
    verify_audit_ref(legacy, auth.public_pem)
    assert legacy["schema"] == AUDIT_REF_ID

    unknown = copy.deepcopy(ref)
    unknown["schema"] = "https://example.invalid/schemas/audit-ref.schema.json"
    with pytest.raises(AuditRefError, match="schema identifier"):
        verify_audit_ref(unknown, auth.public_pem)

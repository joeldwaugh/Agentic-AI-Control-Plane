#!/usr/bin/env python3
"""Validate representative fixtures under old and new schema identifier handling."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]

GATEWAY_AUDIT_EVENT_ID = (
    "https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json"
)
GATEWAY_AUDIT_EVENT_LEGACY_ID = (
    "https://github.com/joeldwaugh/Guardloom/schemas/gateway-audit-event.schema.json"
)
ENVELOPE_ID = (
    "https://joelwaugh.pages.dev/schemas/control-plane/evidence-envelope.schema.json"
)
AUDIT_REF_ID = "https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def schema_id_accepted(identifier: str | None, canonical: str) -> bool:
    if not identifier:
        return False
    accepted = {canonical}
    if canonical == GATEWAY_AUDIT_EVENT_ID:
        accepted.add(GATEWAY_AUDIT_EVENT_LEGACY_ID)
    return identifier in accepted


def schema_document_accepted(schema: dict, canonical: str) -> bool:
    return schema_id_accepted(schema.get("$id"), canonical)


def validate_gateway(schema: dict, event: dict, label: str) -> None:
    if not schema_document_accepted(schema, GATEWAY_AUDIT_EVENT_ID):
        raise SystemExit(f"{label}: schema $id {schema.get('$id')!r} is not accepted")
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(event)


def main() -> int:
    event = load(ROOT / "contracts" / "fixtures" / "gateway-audit-event.json")
    envelope = load(ROOT / "contracts" / "fixtures" / "evidence-envelope.example.json")
    canonical_gateway = load(ROOT / "contracts" / "schemas" / "gateway-audit-event.schema.json")
    canonical_envelope = load(ROOT / "contracts" / "schemas" / "evidence-envelope.schema.json")

    if canonical_gateway.get("$id") != GATEWAY_AUDIT_EVENT_ID:
        raise SystemExit("canonical gateway-audit-event schema must use the new identifier")
    if not schema_id_accepted(GATEWAY_AUDIT_EVENT_LEGACY_ID, GATEWAY_AUDIT_EVENT_ID):
        raise SystemExit("legacy gateway-audit-event identifier must be accepted")

    validate_gateway(canonical_gateway, event, "new identifier")

    legacy_gateway = copy.deepcopy(canonical_gateway)
    legacy_gateway["$id"] = GATEWAY_AUDIT_EVENT_LEGACY_ID
    validate_gateway(legacy_gateway, event, "old identifier")

    if not schema_document_accepted(canonical_envelope, ENVELOPE_ID):
        raise SystemExit("canonical evidence-envelope $id is not accepted")
    Draft202012Validator(canonical_envelope).validate(envelope)

    ref_schema = event.get("gateway_audit_ref", {}).get("schema")
    if ref_schema and not schema_id_accepted(ref_schema, AUDIT_REF_ID):
        raise SystemExit(f"fixture audit-ref schema identifier rejected: {ref_schema}")

    print("representative fixtures valid under old and new identifier handling")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Schema identifier compatibility for the THREAD contract migration.

Readers accept both the current and legacy identifier for each contract.
New output uses the canonical identifier. Signed records keep the identifier
they were issued with.
"""
from __future__ import annotations

CONTROL_PLANE_IDS = {
    "admission-record": "https://joelwaugh.pages.dev/schemas/control-plane/admission-record.schema.json",
    "audit-ref": "https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json",
    "bundle-manifest": "https://joelwaugh.pages.dev/schemas/control-plane/bundle-manifest.schema.json",
    "evidence-envelope": "https://joelwaugh.pages.dev/schemas/control-plane/evidence-envelope.schema.json",
    "promotion-manifest": "https://joelwaugh.pages.dev/schemas/control-plane/promotion-manifest.schema.json",
    "skill-detonation-verdict": "https://joelwaugh.pages.dev/schemas/control-plane/skill-detonation-verdict.schema.json",
    "skill-trace-event": "https://joelwaugh.pages.dev/schemas/control-plane/skill-trace-event.schema.json",
    "tool-card": "https://joelwaugh.pages.dev/schemas/control-plane/tool-card.schema.json",
}

GATEWAY_AUDIT_EVENT_ID = (
    "https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json"
)
GATEWAY_AUDIT_EVENT_LEGACY_ID = (
    "https://github.com/joeldwaugh/Guardloom/schemas/gateway-audit-event.schema.json"
)

LOOM_LEGACY_PREFIX = "https://github.com/joeldwaugh/Guardloom/schemas/"
LOOM_CANONICAL_PREFIX = "https://joelwaugh.pages.dev/schemas/thread/v1/loom/"
LOOM_NAMES = (
    "engagement-manifest",
    "host-network-event",
    "otel-span",
    "bypass-finding",
    "decoy-event",
)

CHART_LEGACY_ID = "https://atlas-kg.example/schema"
CHART_LEGACY_PREFIX = "https://atlas-kg.example/schema/"
CHART_CANONICAL_ID = "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema"
CHART_CANONICAL_PREFIX = "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/"

# Current and legacy identifiers mapped to the canonical value.
_CANONICAL: dict[str, str] = {}
for _name, _schema_id in CONTROL_PLANE_IDS.items():
    _CANONICAL[_schema_id] = _schema_id
_CANONICAL[GATEWAY_AUDIT_EVENT_ID] = GATEWAY_AUDIT_EVENT_ID
_CANONICAL[GATEWAY_AUDIT_EVENT_LEGACY_ID] = GATEWAY_AUDIT_EVENT_ID
for _name in LOOM_NAMES:
    _legacy = f"{LOOM_LEGACY_PREFIX}{_name}.schema.json"
    _canonical = f"{LOOM_CANONICAL_PREFIX}{_name}.schema.json"
    _CANONICAL[_legacy] = _canonical
    _CANONICAL[_canonical] = _canonical
_CANONICAL[CHART_LEGACY_ID] = CHART_CANONICAL_ID
_CANONICAL[CHART_LEGACY_PREFIX] = CHART_CANONICAL_PREFIX
_CANONICAL[CHART_CANONICAL_ID] = CHART_CANONICAL_ID
_CANONICAL[CHART_CANONICAL_PREFIX] = CHART_CANONICAL_PREFIX


class SchemaIdError(ValueError):
    pass


def canonical_schema_id(identifier: str) -> str:
    """Return the canonical identifier for a current or legacy value."""
    if identifier in _CANONICAL:
        return _CANONICAL[identifier]
    if identifier.startswith(CHART_LEGACY_PREFIX):
        return CHART_CANONICAL_PREFIX + identifier[len(CHART_LEGACY_PREFIX):]
    if identifier.startswith(CHART_CANONICAL_PREFIX):
        return identifier
    raise SchemaIdError(f"unrecognised schema identifier: {identifier}")


def accepted_schema_ids(canonical: str) -> frozenset[str]:
    """Return every identifier a reader must accept for one canonical id."""
    accepted = {key for key, value in _CANONICAL.items() if value == canonical}
    accepted.add(canonical)
    return frozenset(accepted)


def schema_id_accepted(identifier: str | None, canonical: str) -> bool:
    if not identifier:
        return False
    try:
        return canonical_schema_id(identifier) == canonical_schema_id(canonical)
    except SchemaIdError:
        return False


def output_schema_id(name: str) -> str:
    """Identifier written on new output for a named contract."""
    if name in CONTROL_PLANE_IDS:
        return CONTROL_PLANE_IDS[name]
    if name == "gateway-audit-event":
        return GATEWAY_AUDIT_EVENT_ID
    if name in LOOM_NAMES:
        return f"{LOOM_CANONICAL_PREFIX}{name}.schema.json"
    if name == "chart-schema":
        return CHART_CANONICAL_ID
    raise SchemaIdError(f"unknown contract name: {name}")


def schema_document_accepted(schema: dict, canonical: str) -> bool:
    """True when a schema document's $id is the canonical or legacy value."""
    return schema_id_accepted(schema.get("$id"), canonical)

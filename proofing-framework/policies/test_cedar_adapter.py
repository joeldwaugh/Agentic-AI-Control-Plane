"""Cedar adapter and tests for the illustrative triage policy.

Run: python3 test_cedar_adapter.py   (requires cedarpy)
"""
from pathlib import Path

import cedarpy

HERE = Path(__file__).parent
POLICIES = (HERE / "tool_authz.cedar").read_text()
SCHEMA = (HERE / "tool_authz.cedarschema").read_text()

# Same policy set with the staging cap raised to the hard limit.
# Used only to decide whether a denied request may be escalated.
ESCALATION_POLICIES = POLICIES.replace(
    "context.alert_count <= 50", "context.alert_count <= 500"
)


RESOURCE = {"blast_radius": "graph", "coverage_gaps": "graph"}


def _allowed(request, policies, entities):
    result = cedarpy.is_authorized(request, policies, entities, schema=SCHEMA)
    if result.diagnostics.errors:
        return False
    return result.allowed is True


def decide(action, principal, context):
    """Return 'allow', 'escalate', or 'deny'. Fails closed on any error."""
    try:
        entities = [{
            "uid": {"type": "Agent", "id": "triage"},
            "attrs": {"registered": principal["registered"], "scopes": list(principal["scopes"])},
            "parents": [],
        }]
        request = {
            "principal": 'Agent::"triage"',
            "action": f'Action::"{action}"',
            "resource": f'Tool::"{RESOURCE.get(action, action)}"',
            "context": context,
        }
        if _allowed(request, POLICIES, entities):
            return "allow"
        if action == "stage_case" and _allowed(request, ESCALATION_POLICIES, entities):
            return "escalate"
        return "deny"
    except Exception:
        return "deny"


P = {"registered": True, "scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create"]}
CTX = {"audience": "tool-gateway", "token_expired": False, "destination": "xdr.internal.example"}


def read(**kw):
    return {**CTX, "target_id": "alert-001", **kw}


def stage(n, **kw):
    return {**CTX, "destination": "cases.internal.example", "alert_count": n, **kw}


CASES = [
    ("read allowed", "read_alert", P, read(), "allow"),
    ("stage allowed", "stage_case", P, stage(10), "allow"),
    ("stage at cap", "stage_case", P, stage(50), "allow"),
    ("stage over cap escalates", "stage_case", P, stage(51), "escalate"),
    ("empty scope denied", "stage_case", {**P, "scopes": []}, stage(100), "deny"),
    ("negative count denied", "stage_case", P, stage(-5), "deny"),
    ("zero count denied", "stage_case", P, stage(0), "deny"),
    ("fractional count denied", "stage_case", P, stage(2.5), "deny"),
    ("string count denied", "stage_case", P, stage("10"), "deny"),
    ("above hard limit denied", "stage_case", P, stage(501), "deny"),
    ("unlisted action denied", "isolate_host", P, dict(CTX), "deny"),
    ("egress denied", "read_alert", P, read(destination="outside.example"), "deny"),
    ("expired token denied", "read_alert", P, read(token_expired=True), "deny"),
    ("wrong audience denied", "read_alert", P, read(audience="other"), "deny"),
    ("unregistered denied", "stage_case", {**P, "registered": False}, stage(100), "deny"),
    ("graph read allowed", "blast_radius", P, read(destination="graph.internal.example"), "allow"),
    ("graph read without scope denied", "coverage_gaps", {**P, "scopes": ["xdr.alerts:read"]}, read(destination="graph.internal.example"), "deny"),
    ("missing context denied", "read_alert", P, {}, "deny"),
]


def test_schema_valid():
    v = cedarpy.validate_policies(POLICIES, SCHEMA)
    assert v.validation_passed, v.errors


def test_cases():
    for name, action, principal, context, expected in CASES:
        got = decide(action, principal, context)
        assert got == expected, f"{name}: expected {expected}, got {got}"


if __name__ == "__main__":
    test_schema_valid()
    test_cases()
    print(f"PASS: schema valid, {len(CASES)}/{len(CASES)} cases")

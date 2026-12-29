"""Upgrade a workbench starter manifest to Proofing Framework Draft 0.3.

The public workbench still exports schema_version 0.2.0 and omits identity,
evaluation, and several Draft 0.3 required objects. The Draft 0.3 schema is
correct; this helper fills the missing starter fields so the export validates.
Placeholder digests are workbench stand-ins and must be replaced before a
real release gate.
"""
from __future__ import annotations

import hashlib
from copy import deepcopy


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def upgrade_starter_manifest(manifest: dict) -> dict:
    m = deepcopy(manifest)
    m["schema_version"] = "0.3.0"
    if m.get("version") == "0.2.0":
        m["version"] = "0.3.0"
    prompt = m.setdefault("prompt_package", {})
    prompt.setdefault("quality_variant", "structured-v1")
    prompt.setdefault("specificity_variant", "baseline")
    if prompt.get("version") == "0.2.0":
        prompt["version"] = "0.3.0"
    graph = m.setdefault("graph_sources", {})
    graph.setdefault("graph_snapshot_id", "graph-snap-workbench-starter")
    graph.setdefault("policy_facts_snapshot_sha256", _digest("workbench-starter-policy-facts"))
    tools = m.setdefault("tool_surface", {})
    exposed = list(tools.get("exposed_tools") or [])
    tools.setdefault("tool_scopes", {name: "graph:read" for name in exposed})
    tools.setdefault("egress_allowlist", ["graph.internal.example"])
    guard = m.setdefault("guardrails", {})
    if guard.get("enforcement_mode") == "prompt-only":
        guard["enforcement_mode"] = "prompt-only-control-arm"
    guard.setdefault("policy_engine", "opa")
    guard.setdefault("policy_bundle_sha256", _digest("workbench-starter-policy-bundle"))
    guard.setdefault("telemetry_contract", {
        "otel_genai_semconv": "v0.1.0",
        "ocsf_version": "1.9.0",
        "cosai_rfc_version": "0.6",
        "conformance_statement_ref": "conformance/ckg-starter-bundle-0.3.0",
        "digest_algorithm": "sha256",
        "canonicalization": "RFC 8785",
    })
    guard.setdefault("kill_switch_max_seconds", 30)
    m.setdefault("identity", {
        "agent_registration_id": f"agent:{m.get('bundle_id', 'ckg-starter-bundle')}",
        "workload_identity": f"spiffe://example.invalid/agents/{m.get('bundle_id', 'ckg-starter-bundle')}",
        "principal": "role:security-architecture",
        "scopes": sorted(set((tools.get("tool_scopes") or {}).values()) or {"graph:read"}),
        "token_audience": "tool-gateway",
        "max_token_ttl_seconds": 300,
    })
    m.setdefault("evaluation", {
        "rubric_version": "0.3.0",
        "dev_set_sha256": _digest("workbench-starter-dev-set"),
        "holdout_set_sha256": _digest("workbench-starter-holdout-set"),
        "trials_per_task": 8,
        "harness": {"name": "proofing-workbench", "version": "0.3.0", "max_steps": 25, "timeout_s": 120},
        "grader": {"kind": "deterministic", "version": "0.3.0"},
        "thresholds_registered_at": "2026-12-29T00:00:00Z",
    })
    return m

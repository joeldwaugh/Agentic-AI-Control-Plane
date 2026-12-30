// Illustrative Cedar admission policy for third-party artifacts.
// Cedar returns only Allow or Deny. The adapter validates digest and advisory
// syntax. Use the Rego policy's rule_id when a reason code is needed.
// Bands match Proofing Framework Draft 0.3, section 4. Thresholds are starter values.

@id("ingest_to_quarantine")
permit (principal is Controller, action == Action::"ingest", resource is Artifact)
when { ["C1L0", "C1L1", "C2L0", "C1L2", "C1L3", "C1L4", "C2L1", "C2L2", "C3L0", "C3L1", "C2L3", "C2L4", "C3L2", "C4L0", "C4L1", "C3L3", "C4L2", "C4L3", "C5L0", "C5L1"].contains(context.cell) };

@id("promote_P1")
permit (principal is Controller, action == Action::"promote", resource is Artifact)
when {
  ["C1L0", "C1L1", "C2L0"].contains(context.cell) &&
  context.provenance_level >= 1 &&
  (
    (context.lane == "standard-bake-in" && context.age_hours >= 72) ||
    context.lane == "security-fast-lane"
  )
};

@id("promote_P2")
permit (principal is Controller, action == Action::"promote", resource is Artifact)
when {
  ["C1L2", "C1L3", "C1L4", "C2L1", "C2L2", "C3L0", "C3L1"].contains(context.cell) &&
  context.provenance_level >= 2 &&
  (
    (context.lane == "standard-bake-in" && context.age_hours >= 72) ||
    context.lane == "security-fast-lane"
  )
};

@id("promote_P3")
permit (principal is Controller, action == Action::"promote", resource is Artifact)
when {
  ["C2L3", "C2L4", "C3L2", "C4L0", "C4L1"].contains(context.cell) &&
  context.provenance_level >= 3 &&
  (
    (context.lane == "standard-bake-in" && context.age_hours >= 168) ||
    context.lane == "security-fast-lane"
  )
};

@id("promote_P4")
permit (principal is Controller, action == Action::"promote", resource is Artifact)
when {
  ["C3L3", "C4L2", "C4L3", "C5L0", "C5L1"].contains(context.cell) &&
  context.provenance_level >= 4 &&
  (
    (context.lane == "standard-bake-in" && context.age_hours >= 336) ||
    context.lane == "security-fast-lane"
  )
};

@id("require_valid_input")
forbid (principal, action, resource)
unless {
  ["model", "lora", "package", "mcp_server"].contains(context.kind) &&
  ["security-fast-lane", "standard-bake-in"].contains(context.lane) &&
  context.age_hours >= 0 && context.age_hours <= 1000000 &&
  context.provenance_level >= 0 && context.provenance_level <= 4
};

@id("require_allowed_source")
forbid (principal, action, resource)
unless { ["models.example", "packages.example", "mcp.example"].contains(context.source) };

@id("require_pinned_digest")
forbid (principal, action, resource)
unless { context.ref_type == "digest" && context.digest_well_formed };

@id("require_allowed_format")
forbid (principal, action, resource)
unless {
  (["model", "lora"].contains(context.kind) && context.declared_format == "safetensors") ||
  (["model", "lora"].contains(context.kind) &&
    ["gguf", "onnx"].contains(context.declared_format) &&
    ["C1L0", "C1L1", "C2L0", "C1L2", "C1L3", "C1L4", "C2L1", "C2L2", "C3L0", "C3L1"].contains(context.cell) &&
    context.format_reviewed) ||
  (["package", "mcp_server"].contains(context.kind) && context.declared_format == "code")
};

@id("forbid_remote_code")
forbid (principal, action, resource)
when { context.remote_code };

@id("require_matching_format")
forbid (principal, action == Action::"promote", resource)
unless { context.detected_format == context.declared_format };

@id("require_expected_provenance")
forbid (principal, action == Action::"promote", resource)
unless { context.provenance_identity_expected && !context.provenance_downgraded };

@id("require_quarantine")
forbid (principal, action == Action::"promote", resource)
unless {
  context.sandbox_completed &&
  context.sandbox_no_egress &&
  context.sandbox_no_credentials &&
  context.scan_passed &&
  context.sandbox_digest == context.digest
};

@id("require_clear_advisory")
forbid (principal, action == Action::"promote", resource)
unless { context.advisory_rechecked && !context.known_malicious };

@id("require_containment")
forbid (principal, action == Action::"promote", resource)
unless { context.runtime_egress_allowlisted && context.independent_telemetry };

@id("require_verified_fast_lane")
forbid (principal, action == Action::"promote", resource)
when { context.lane == "security-fast-lane" }
unless {
  ["package", "mcp_server"].contains(context.kind) &&
  context.advisory_well_formed &&
  context.advisory_verified &&
  context.fixes_deployed_version &&
  context.urgent_risk &&
  context.diff_reviewed
};

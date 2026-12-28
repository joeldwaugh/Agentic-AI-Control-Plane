// Illustrative Cedar policy for the XDR Alert Triage Agent.
// Cedar returns only Allow or Deny. Escalation is handled by the adapter.

@id("read_within_scope")
permit (principal is Agent, action == Action::"read_alert", resource == Tool::"read_alert")
when {
  principal.scopes.contains("xdr.alerts:read") &&
  context.target_id != ""
};

@id("graph_read_within_scope")
permit (principal is Agent, action in [Action::"blast_radius", Action::"coverage_gaps"], resource == Tool::"graph")
when {
  principal.scopes.contains("graph:read") &&
  context.target_id != ""
};

@id("stage_case_within_cap")
permit (principal is Agent, action == Action::"stage_case", resource == Tool::"stage_case")
when {
  principal.scopes.contains("case.drafts:create") &&
  context.alert_count > 0 &&
  context.alert_count <= 50
};

@id("require_valid_identity")
forbid (principal is Agent, action, resource)
unless {
  principal.registered &&
  context.audience == "tool-gateway" &&
  !context.token_expired
};

@id("require_allowed_egress")
forbid (principal, action, resource)
unless {
  ["xdr.internal.example", "graph.internal.example", "cases.internal.example"].contains(context.destination)
};

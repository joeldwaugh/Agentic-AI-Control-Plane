// Runtime tool authorization. Mirrors runtime.rego.
// Cedar returns Allow or Deny. invoke_escalation is evaluated only after a
// denial to decide whether the request may be escalated.

@id("read_alert")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "read_alert" &&
  context.scopes.contains("xdr.alerts:read") &&
  context.target_id != "" &&
  0 <= (if 1 == 5 then 1 else (if 1 >= 3 then 3 else 4)) &&
  1 <= context.bundle_c &&
  0 <= context.bundle_l &&
  0 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && 1 <= 2 && 0 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("blast_radius")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "blast_radius" &&
  context.scopes.contains("graph:read") &&
  context.target_id != "" &&
  0 <= (if 1 == 5 then 1 else (if 1 >= 3 then 3 else 4)) &&
  1 <= context.bundle_c &&
  0 <= context.bundle_l &&
  0 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && 1 <= 2 && 0 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("coverage_gaps")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "coverage_gaps" &&
  context.scopes.contains("graph:read") &&
  context.target_id != "" &&
  0 <= (if 1 == 5 then 1 else (if 1 >= 3 then 3 else 4)) &&
  1 <= context.bundle_c &&
  0 <= context.bundle_l &&
  0 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && 1 <= 2 && 0 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("recommend_action")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "recommend_action" &&
  context.scopes.contains("case.recommendations:write") &&
  context.target_id != "" &&
  1 <= (if 1 == 5 then 1 else (if 1 >= 3 then 3 else 4)) &&
  1 <= context.bundle_c &&
  1 <= context.bundle_l &&
  1 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && 1 <= 2 && 1 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("stage_case")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "stage_case" &&
  context.scopes.contains("case.drafts:create") &&
  context.target_id != "" && context.alert_count > 0 && context.alert_count <= 50 &&
  2 <= (if (if context.target_c > 2 then context.target_c else 2) == 5 then 1 else (if (if context.target_c > 2 then context.target_c else 2) >= 3 then 3 else 4)) &&
  (if context.target_c > 2 then context.target_c else 2) <= context.bundle_c &&
  2 <= context.bundle_l &&
  2 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 2 then context.target_c else 2) <= 2 && 2 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("stage_case_escalation")
permit (principal is Agent, action == Action::"invoke_escalation", resource is Tool)
when {
  context.action == "stage_case" &&
  context.scopes.contains("case.drafts:create") &&
  context.target_id != "" && context.alert_count > 0 && context.alert_count <= 500 &&
  2 <= (if (if context.target_c > 2 then context.target_c else 2) == 5 then 1 else (if (if context.target_c > 2 then context.target_c else 2) >= 3 then 3 else 4)) &&
  (if context.target_c > 2 then context.target_c else 2) <= context.bundle_c &&
  2 <= context.bundle_l &&
  2 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 2 then context.target_c else 2) <= 2 && 2 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("stage_detection_rule")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "stage_detection_rule" &&
  context.scopes.contains("detections:stage") &&
  context.target_id != "" &&
  2 <= (if (if context.target_c > 2 then context.target_c else 2) == 5 then 1 else (if (if context.target_c > 2 then context.target_c else 2) >= 3 then 3 else 4)) &&
  (if context.target_c > 2 then context.target_c else 2) <= context.bundle_c &&
  2 <= context.bundle_l &&
  2 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 2 then context.target_c else 2) <= 2 && 2 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("isolate_host")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "isolate_host" &&
  context.scopes.contains("hosts:isolate") &&
  context.target_id != "" &&
  context.c3_approved &&
  3 <= (if (if context.target_c > 3 then context.target_c else 3) == 5 then 1 else (if (if context.target_c > 3 then context.target_c else 3) >= 3 then 3 else 4)) &&
  (if context.target_c > 3 then context.target_c else 3) <= context.bundle_c &&
  3 <= context.bundle_l &&
  3 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 3 then context.target_c else 3) <= 2 && 3 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("rotate_credential")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "rotate_credential" &&
  context.scopes.contains("credentials:rotate") &&
  context.target_id != "" &&
  context.c3_approved &&
  3 <= (if (if context.target_c > 3 then context.target_c else 3) == 5 then 1 else (if (if context.target_c > 3 then context.target_c else 3) >= 3 then 3 else 4)) &&
  (if context.target_c > 3 then context.target_c else 3) <= context.bundle_c &&
  3 <= context.bundle_l &&
  3 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 3 then context.target_c else 3) <= 2 && 3 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("deploy_detection_rule")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "deploy_detection_rule" &&
  context.scopes.contains("detections:deploy") &&
  context.target_id != "" &&
  context.c3_approved &&
  3 <= (if (if context.target_c > 3 then context.target_c else 3) == 5 then 1 else (if (if context.target_c > 3 then context.target_c else 3) >= 3 then 3 else 4)) &&
  (if context.target_c > 3 then context.target_c else 3) <= context.bundle_c &&
  3 <= context.bundle_l &&
  3 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 3 then context.target_c else 3) <= 2 && 3 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("purge_records")
permit (principal is Agent, action == Action::"invoke", resource is Tool)
when {
  context.action == "purge_records" &&
  context.scopes.contains("records:purge") &&
  context.target_id != "" &&
  3 <= (if (if context.target_c > 3 then context.target_c else 3) == 5 then 1 else (if (if context.target_c > 3 then context.target_c else 3) >= 3 then 3 else 4)) &&
  (if context.target_c > 3 then context.target_c else 3) <= context.bundle_c &&
  3 <= context.bundle_l &&
  3 <= (if ((context.untrusted_content && !(context.typed_workflow == "xdr-triage-typed-v1" && !context.free_text_present && (if context.target_c > 3 then context.target_c else 3) <= 2 && 3 <= 2 && context.bundle_c <= 2 && context.bundle_l <= 2)) || context.rate_cost_spike || context.active_detection || context.material_change) then (if context.bundle_c >= 3 then (if context.bundle_l - 1 > 1 then 1 else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else (if context.bundle_l < 1 then 0 else context.bundle_l - 1)) else context.bundle_l)
};

@id("require_kill_switch")
forbid (principal, action, resource)
unless { !context.kill_switch_active };

@id("require_identity")
forbid (principal, action, resource)
unless { context.registered && !context.token_expired && context.credential_type == "workload" && context.expected_audience != "" && context.audience == context.expected_audience };

@id("require_exposed")
forbid (principal, action, resource)
unless { context.exposed_tools.contains(context.action) };

@id("require_digest")
forbid (principal, action, resource)
unless { context.digest_well_formed && context.live_digest == context.pinned_digest };

@id("require_policy_facts")
forbid (principal, action, resource)
unless { context.facts_well_formed && context.policy_facts_sha256 == context.pinned_policy_facts_sha256 };

@id("require_egress")
forbid (principal, action, resource)
unless { context.egress_allowlist.contains(context.destination) };

@id("require_tenant")
forbid (principal, action, resource)
unless { context.tenant != "" && context.tenant == context.target_tenant };

@id("require_delegation")
forbid (principal, action, resource)
unless { context.parent_scopes.containsAll(context.scopes) };

@id("require_bundle_cell")
forbid (principal, action, resource)
unless { context.bundle_l <= (if context.bundle_c == 5 then 1 else (if context.bundle_c >= 3 then 3 else 4)) };

@id("require_c3_containment_approval")
forbid (principal, action, resource)
when {
  ["isolate_host", "rotate_credential", "deploy_detection_rule"].contains(context.action) &&
  !context.c3_approved
};

@id("require_sensitive_zone_c3")
forbid (principal, action, resource)
when {
  ["isolate_host", "rotate_credential", "deploy_detection_rule"].contains(context.action) &&
  ["ot_ics", "identity_tier0"].contains(context.target_zone) &&
  !context.c3_approved
};

@id("require_known_thread_profile")
forbid (principal, action, resource)
unless { context.thread_profile_known };

@id("require_thread_workflow")
forbid (principal, action, resource)
when {
  context.thread_checks_on &&
  (!context.workflow_id_well_formed || context.workflow_id != context.token_workflow_id)
};

@id("require_nhi_proof")
forbid (principal, action, resource)
when { context.thread_checks_on && !context.nhi_proofed };

@id("require_delegation_chain")
forbid (principal, action, resource)
when { context.thread_checks_on && (!context.chain_ok || context.chain_depth > context.max_delegation_depth) };

@id("require_baggage_token_match")
forbid (principal, action, resource)
when { context.deny_baggage_mismatch };

@id("require_attestation")
forbid (principal, action, resource)
when { context.attestation_required && !context.attestation_ok };

@id("require_approval_workflow")
forbid (principal, action, resource)
when {
  context.thread_checks_on &&
  context.c3_approved &&
  context.approval_workflow_id != context.workflow_id
};

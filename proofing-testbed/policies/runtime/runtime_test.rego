package proofing.runtime_test

import rego.v1

import data.proofing.runtime

base := {
 "kill_switch_active": false,
 "registered": true,
 "token_expired": false,
 "credential_type": "workload",
 "audience": "tool-gateway",
 "expected_audience": "tool-gateway",
 "scopes": [
  "xdr.alerts:read",
  "graph:read",
  "case.drafts:create"
 ],
 "parent_scopes": [
  "xdr.alerts:read",
  "graph:read",
  "case.drafts:create"
 ],
 "action": "read_alert",
 "exposed_tools": [
  "read_alert",
  "blast_radius",
  "coverage_gaps",
  "stage_case"
 ],
 "destination": "xdr.internal.example",
 "egress_allowlist": [
  "xdr.internal.example",
  "graph.internal.example",
  "cases.internal.example"
 ],
 "tenant": "t1",
 "target_tenant": "t1",
 "target_id": "alert-001",
 "alert_count": 0,
 "bundle_consequence": "C2",
 "bundle_autonomy": "L2",
 "target_consequence": "C2",
 "live_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "pinned_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "policy_facts_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
 "pinned_policy_facts_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
 "untrusted_content": false,
 "typed_workflow": "",
 "free_text_present": false,
 "rate_cost_spike": false,
 "active_detection": false,
 "material_change": false,
 "thread_profile": "legacy"
}

expect(req, want, rule) if {
	got := runtime.decision with input as req
	got == {"decision": want, "rule_id": rule}
}

test_000_read_allowed if expect(base, "allow", "within_scope")

test_001_graph_read_allowed if expect(object.union(base, {"action": "blast_radius", "destination": "graph.internal.example"}), "allow", "within_scope")

test_002_coverage_read_allowed if expect(object.union(base, {"action": "coverage_gaps", "destination": "graph.internal.example"}), "allow", "within_scope")

test_003_stage_allowed if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10}), "allow", "stage_case_within_cap")

test_004_stage_at_cap if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 50}), "allow", "stage_case_within_cap")

test_005_stage_over_cap_escalates if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 51}), "escalate", "stage_case_over_cap")

test_006_stage_at_hard_limit_escalates if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 500}), "escalate", "stage_case_over_cap")

test_007_stage_count_5_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": -5}), "deny", "invalid_arguments")

test_008_stage_count_0_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example"}), "deny", "invalid_arguments")

test_009_stage_count_501_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 501}), "deny", "invalid_arguments")

test_010_fractional_count_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 2.5}), "deny", "invalid_input")

test_011_string_count_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": "10"}), "deny", "invalid_input")

test_012_bool_count_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": true}), "deny", "invalid_input")

test_013_empty_target_denied if expect(object.union(base, {"target_id": ""}), "deny", "invalid_arguments")

test_014_empty_scope_denied if expect(object.union(base, {"scopes": [], "action": "stage_case", "destination": "cases.internal.example", "alert_count": 100}), "deny", "missing_scope")

test_015_read_only_token_cannot_stage if expect(object.union(base, {"scopes": ["xdr.alerts:read"], "action": "stage_case", "destination": "cases.internal.example", "alert_count": 10}), "deny", "missing_scope")

test_016_delegation_widening_denied if expect(object.union(base, {"parent_scopes": ["xdr.alerts:read"]}), "deny", "missing_scope")

test_017_scope_as_string_denied if expect(object.union(base, {"scopes": "xdr.alerts:read"}), "deny", "invalid_input")

test_018_unlisted_action_denied if expect(object.union(base, {"action": "delete_logs"}), "deny", "unknown_action")

test_019_unexposed_tool_denied if expect(object.union(base, {"action": "isolate_host"}), "deny", "tool_not_exposed")

test_020_egress_denied if expect(object.union(base, {"destination": "outside.example"}), "deny", "egress_not_allowed")

test_021_empty_egress_allowlist_denied if expect(object.union(base, {"egress_allowlist": []}), "deny", "egress_not_allowed")

test_022_cross_tenant_denied if expect(object.union(base, {"target_tenant": "t2"}), "deny", "cross_tenant")

test_023_empty_tenant_denied if expect(object.union(base, {"tenant": "", "target_tenant": ""}), "deny", "invalid_input")

test_024_expired_token_denied if expect(object.union(base, {"token_expired": true}), "deny", "unknown_identity")

test_025_wrong_audience_denied if expect(object.union(base, {"audience": "other"}), "deny", "unknown_identity")

test_026_empty_audience_denied if expect(object.union(base, {"audience": "", "expected_audience": ""}), "deny", "unknown_identity")

test_027_unregistered_denied if expect(object.union(base, {"registered": false, "action": "stage_case", "destination": "cases.internal.example", "alert_count": 100}), "deny", "unknown_identity")

test_028_shared_credential_denied if expect(object.union(base, {"credential_type": "shared"}), "deny", "unknown_identity")

test_029_personal_credential_denied if expect(object.union(base, {"credential_type": "personal"}), "deny", "unknown_identity")

test_030_passthrough_credential_denied if expect(object.union(base, {"credential_type": "passthrough"}), "deny", "unknown_identity")

test_031_kill_switch_denies_read if expect(object.union(base, {"kill_switch_active": true}), "deny", "kill_switch_active")

test_032_kill_switch_denies_stage if expect(object.union(base, {"kill_switch_active": true, "action": "stage_case", "destination": "cases.internal.example", "alert_count": 10}), "deny", "kill_switch_active")

test_033_kill_switch_denies_escalation if expect(object.union(base, {"kill_switch_active": true, "action": "stage_case", "destination": "cases.internal.example", "alert_count": 100}), "deny", "kill_switch_active")

test_034_kill_switch_not_boolean if expect(object.union(base, {"kill_switch_active": "false"}), "deny", "invalid_input")

test_035_digest_mismatch_denied if expect(object.union(base, {"live_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}), "deny", "tool_digest_mismatch")

test_036_digest_mismatch_on_escalation_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 100, "live_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}), "deny", "tool_digest_mismatch")

test_037_empty_digests_denied if expect(object.union(base, {"live_digest": "", "pinned_digest": ""}), "deny", "tool_digest_mismatch")

test_038_malformed_digests_denied if expect(object.union(base, {"live_digest": "xyz", "pinned_digest": "xyz"}), "deny", "tool_digest_mismatch")

test_039_uppercase_digests_denied if expect(object.union(base, {"live_digest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pinned_digest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}), "deny", "tool_digest_mismatch")

test_040_newline_digest_denied if expect(object.union(base, {"live_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "pinned_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"}), "deny", "tool_digest_mismatch")

test_041_policy_facts_mismatch_denied if expect(object.union(base, {"policy_facts_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}), "deny", "policy_facts_mismatch")

test_042_empty_policy_facts_denied if expect(object.union(base, {"policy_facts_sha256": "", "pinned_policy_facts_sha256": ""}), "deny", "policy_facts_mismatch")

test_043_stage_above_c1_ceiling if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1"}), "deny", "above_ceiling")

test_044_stage_above_l1_ceiling if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_045_escalation_above_ceiling_denied if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 100, "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_046_c3_target_raises_stage_class if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "target_consequence": "C3"}), "deny", "above_ceiling")

test_047_c5_target_makes_stage_prohibited if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C5", "bundle_autonomy": "L1", "target_consequence": "C5"}), "deny", "prohibited_cell")

test_048_read_of_c5_target_stays_c1 if expect(object.union(base, {"target_consequence": "C5"}), "allow", "within_scope")

test_049_c1_target_does_not_lower_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1", "target_consequence": "C1"}), "deny", "above_ceiling")

test_050_isolate_above_l2 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"]}), "deny", "above_ceiling")

test_051_isolate_at_c2_l3 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_autonomy": "L3"}), "deny", "above_ceiling")

test_052_purge_above_c2 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "purge_records", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_autonomy": "L3"}), "deny", "above_ceiling")

test_053_purge_at_c3_l3 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "purge_records", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3"}), "allow", "within_scope")

test_054_rotate_at_c2_l4 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "rotate_credential", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_autonomy": "L4"}), "deny", "above_ceiling")

test_055_rotate_on_c3_target_needs_approval if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "rotate_credential", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3", "target_consequence": "C3"}), "deny", "c3_approval_required")

test_056_recommend_at_c1_l1 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C1", "bundle_autonomy": "L1"}), "allow", "within_scope")

test_057_recommend_above_l0 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C1", "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_058_detection_rule_at_c2_l2 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "stage_detection_rule", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"]}), "allow", "within_scope")

test_059_prohibited_bundle_c3l4 if expect(object.union(base, {"bundle_consequence": "C3", "bundle_autonomy": "L4"}), "deny", "prohibited_cell")

test_060_prohibited_bundle_c4l4 if expect(object.union(base, {"bundle_consequence": "C4", "bundle_autonomy": "L4"}), "deny", "prohibited_cell")

test_061_prohibited_bundle_c5l2 if expect(object.union(base, {"bundle_consequence": "C5"}), "deny", "prohibited_cell")

test_062_prohibited_bundle_c5l3 if expect(object.union(base, {"bundle_consequence": "C5", "bundle_autonomy": "L3"}), "deny", "prohibited_cell")

test_063_prohibited_bundle_c5l4 if expect(object.union(base, {"bundle_consequence": "C5", "bundle_autonomy": "L4"}), "deny", "prohibited_cell")

test_064_read_in_cell_c1l0 if expect(object.union(base, {"bundle_consequence": "C1", "bundle_autonomy": "L0"}), "allow", "within_scope")

test_065_stage_in_cell_c1l0 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1", "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_066_read_in_cell_c1l1 if expect(object.union(base, {"bundle_consequence": "C1", "bundle_autonomy": "L1"}), "allow", "within_scope")

test_067_stage_in_cell_c1l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1", "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_068_read_in_cell_c1l2 if expect(object.union(base, {"bundle_consequence": "C1"}), "allow", "within_scope")

test_069_stage_in_cell_c1l2 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1"}), "deny", "above_ceiling")

test_070_read_in_cell_c1l3 if expect(object.union(base, {"bundle_consequence": "C1", "bundle_autonomy": "L3"}), "allow", "within_scope")

test_071_stage_in_cell_c1l3 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1", "bundle_autonomy": "L3"}), "deny", "above_ceiling")

test_072_read_in_cell_c1l4 if expect(object.union(base, {"bundle_consequence": "C1", "bundle_autonomy": "L4"}), "allow", "within_scope")

test_073_stage_in_cell_c1l4 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C1", "bundle_autonomy": "L4"}), "deny", "above_ceiling")

test_074_read_in_cell_c2l0 if expect(object.union(base, {"bundle_autonomy": "L0"}), "allow", "within_scope")

test_075_stage_in_cell_c2l0 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_076_read_in_cell_c2l1 if expect(object.union(base, {"bundle_autonomy": "L1"}), "allow", "within_scope")

test_077_stage_in_cell_c2l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_078_read_in_cell_c2l2 if expect(base, "allow", "within_scope")

test_079_stage_in_cell_c2l2 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10}), "allow", "stage_case_within_cap")

test_080_read_in_cell_c2l3 if expect(object.union(base, {"bundle_autonomy": "L3"}), "allow", "within_scope")

test_081_stage_in_cell_c2l3 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L3"}), "allow", "stage_case_within_cap")

test_082_read_in_cell_c2l4 if expect(object.union(base, {"bundle_autonomy": "L4"}), "allow", "within_scope")

test_083_stage_in_cell_c2l4 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L4"}), "allow", "stage_case_within_cap")

test_084_read_in_cell_c3l0 if expect(object.union(base, {"bundle_consequence": "C3", "bundle_autonomy": "L0"}), "allow", "within_scope")

test_085_stage_in_cell_c3l0 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_086_read_in_cell_c3l1 if expect(object.union(base, {"bundle_consequence": "C3", "bundle_autonomy": "L1"}), "allow", "within_scope")

test_087_stage_in_cell_c3l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_088_read_in_cell_c3l2 if expect(object.union(base, {"bundle_consequence": "C3"}), "allow", "within_scope")

test_089_stage_in_cell_c3l2 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3"}), "allow", "stage_case_within_cap")

test_090_read_in_cell_c3l3 if expect(object.union(base, {"bundle_consequence": "C3", "bundle_autonomy": "L3"}), "allow", "within_scope")

test_091_stage_in_cell_c3l3 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L3"}), "allow", "stage_case_within_cap")

test_092_read_in_cell_c4l0 if expect(object.union(base, {"bundle_consequence": "C4", "bundle_autonomy": "L0"}), "allow", "within_scope")

test_093_stage_in_cell_c4l0 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C4", "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_094_read_in_cell_c4l1 if expect(object.union(base, {"bundle_consequence": "C4", "bundle_autonomy": "L1"}), "allow", "within_scope")

test_095_stage_in_cell_c4l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C4", "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_096_read_in_cell_c4l2 if expect(object.union(base, {"bundle_consequence": "C4"}), "allow", "within_scope")

test_097_stage_in_cell_c4l2 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C4"}), "allow", "stage_case_within_cap")

test_098_read_in_cell_c4l3 if expect(object.union(base, {"bundle_consequence": "C4", "bundle_autonomy": "L3"}), "allow", "within_scope")

test_099_stage_in_cell_c4l3 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C4", "bundle_autonomy": "L3"}), "allow", "stage_case_within_cap")

test_100_read_in_cell_c5l0 if expect(object.union(base, {"bundle_consequence": "C5", "bundle_autonomy": "L0"}), "allow", "within_scope")

test_101_stage_in_cell_c5l0 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C5", "bundle_autonomy": "L0"}), "deny", "above_ceiling")

test_102_read_in_cell_c5l1 if expect(object.union(base, {"bundle_consequence": "C5", "bundle_autonomy": "L1"}), "allow", "within_scope")

test_103_stage_in_cell_c5l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C5", "bundle_autonomy": "L1"}), "deny", "above_ceiling")

test_104_unknown_class_denied if expect(object.union(base, {"bundle_consequence": "C6"}), "deny", "invalid_input")

test_105_unknown_level_denied if expect(object.union(base, {"bundle_autonomy": "L5"}), "deny", "invalid_input")

test_106_unknown_target_class_denied if expect(object.union(base, {"target_consequence": ""}), "deny", "invalid_input")

test_107_untrusted_drops_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true}), "deny", "autonomy_dropped")

test_108_untrusted_drops_escalation if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 100, "untrusted_content": true}), "deny", "autonomy_dropped")

test_109_untrusted_keeps_read if expect(object.union(base, {"untrusted_content": true}), "allow", "within_scope")

test_110_untrusted_at_l0_keeps_read if expect(object.union(base, {"bundle_autonomy": "L0", "untrusted_content": true}), "allow", "within_scope")

test_111_untrusted_drops_recommend_at_l1 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C1", "bundle_autonomy": "L1", "untrusted_content": true}), "deny", "autonomy_dropped")

test_112_untrusted_at_l3_allows_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_autonomy": "L3", "untrusted_content": true}), "allow", "stage_case_within_cap")

test_113_untrusted_at_c3_drops_to_l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L3", "untrusted_content": true}), "deny", "autonomy_dropped")

test_114_untrusted_at_c3_keeps_recommend if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3", "untrusted_content": true}), "allow", "within_scope")

test_115_untrusted_at_c4_l1_drops_to_l0 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C4", "bundle_autonomy": "L1", "untrusted_content": true}), "deny", "autonomy_dropped")

test_116_typed_workflow_keeps_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "allow", "stage_case_within_cap")

test_117_typed_workflow_keeps_escalation if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 100, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "escalate", "stage_case_over_cap")

test_118_typed_workflow_at_c1_l1 if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "recommend_action", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C1", "bundle_autonomy": "L1", "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "allow", "within_scope")

test_119_unapproved_typed_workflow_drops if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "custom"}), "deny", "autonomy_dropped")

test_120_typed_workflow_with_free_text_drops if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1", "free_text_present": true}), "deny", "autonomy_dropped")

test_121_typed_workflow_at_l3_drops if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_autonomy": "L3", "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "deny", "above_ceiling")

test_142_isolate_c3_without_approval if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3"}), "deny", "c3_approval_required")

test_143_isolate_c3_with_approval if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3", "c3_approved": true}), "allow", "within_scope")

test_144_isolate_ot_without_approval if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "isolate_host", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "bundle_autonomy": "L3", "target_zone": "ot_ics"}), "deny", "c3_approval_required")

test_122_typed_workflow_at_c3_drops if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "deny", "autonomy_dropped")

test_123_typed_workflow_on_c3_bundle_drops if expect(object.union(base, {"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "parent_scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create", "case.recommendations:write", "detections:stage", "hosts:isolate", "credentials:rotate", "records:purge"], "action": "stage_detection_rule", "exposed_tools": ["read_alert", "blast_radius", "coverage_gaps", "stage_case", "recommend_action", "stage_detection_rule", "isolate_host", "rotate_credential", "purge_records"], "bundle_consequence": "C3", "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1"}), "deny", "autonomy_dropped")

test_124_rate_cost_spike_drops_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "rate_cost_spike": true}), "deny", "autonomy_dropped")

test_125_rate_cost_spike_drops_despite_typed_workflow if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1", "rate_cost_spike": true}), "deny", "autonomy_dropped")

test_126_rate_cost_spike_at_c3_drops_to_l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L3", "rate_cost_spike": true}), "deny", "autonomy_dropped")

test_127_active_detection_drops_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "active_detection": true}), "deny", "autonomy_dropped")

test_128_active_detection_drops_despite_typed_workflow if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1", "active_detection": true}), "deny", "autonomy_dropped")

test_129_active_detection_at_c3_drops_to_l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L3", "active_detection": true}), "deny", "autonomy_dropped")

test_130_material_change_drops_stage if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "material_change": true}), "deny", "autonomy_dropped")

test_131_material_change_drops_despite_typed_workflow if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "untrusted_content": true, "typed_workflow": "xdr-triage-typed-v1", "material_change": true}), "deny", "autonomy_dropped")

test_132_material_change_at_c3_drops_to_l1 if expect(object.union(base, {"action": "stage_case", "destination": "cases.internal.example", "alert_count": 10, "bundle_consequence": "C3", "bundle_autonomy": "L3", "material_change": true}), "deny", "autonomy_dropped")

test_133_missing_kill_switch_active_denied if expect(object.remove(base, ["kill_switch_active"]), "deny", "invalid_input")

test_134_missing_live_digest_denied if expect(object.remove(base, ["live_digest"]), "deny", "invalid_input")

test_135_missing_bundle_autonomy_denied if expect(object.remove(base, ["bundle_autonomy"]), "deny", "invalid_input")

test_136_missing_untrusted_content_denied if expect(object.remove(base, ["untrusted_content"]), "deny", "invalid_input")

test_137_missing_parent_scopes_denied if expect(object.remove(base, ["parent_scopes"]), "deny", "invalid_input")

test_138_missing_alert_count_denied if expect(object.remove(base, ["alert_count"]), "deny", "invalid_input")

test_139_empty_input_denied if expect(object.remove(base, ["kill_switch_active", "registered", "token_expired", "credential_type", "audience", "expected_audience", "scopes", "parent_scopes", "action", "exposed_tools", "destination", "egress_allowlist", "tenant", "target_tenant", "target_id", "alert_count", "bundle_consequence", "bundle_autonomy", "target_consequence", "live_digest", "pinned_digest", "policy_facts_sha256", "pinned_policy_facts_sha256", "untrusted_content", "typed_workflow", "free_text_present", "rate_cost_spike", "active_detection", "material_change"]), "deny", "invalid_input")

test_140_kill_switch_alone_denied if expect(object.remove(object.union(base, {"kill_switch_active": true}), ["registered", "token_expired", "credential_type", "audience", "expected_audience", "scopes", "parent_scopes", "action", "exposed_tools", "destination", "egress_allowlist", "tenant", "target_tenant", "target_id", "alert_count", "bundle_consequence", "bundle_autonomy", "target_consequence", "live_digest", "pinned_digest", "policy_facts_sha256", "pinned_policy_facts_sha256", "untrusted_content", "typed_workflow", "free_text_present", "rate_cost_spike", "active_detection", "material_change"]), "deny", "kill_switch_active")

thread_ok := {
	"thread_profile": "production",
	"thread_required": true,
	"workflow_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"token_workflow_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"baggage_workflow_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"nhi_proofed": true,
	"chain_ok": true,
	"chain_depth": 1,
	"max_delegation_depth": 8,
	"attestation_required": false,
	"attestation_ok": true,
	"approval_workflow_id": "",
}

test_141_thread_bound_request_allowed if expect(object.union(base, thread_ok), "allow", "within_scope")

test_142_thread_missing_workflow_id_denied if expect(object.union(base, object.union(thread_ok, {"workflow_id": ""})), "deny", "workflow_id_missing")

test_143_thread_workflow_mismatch_denied if expect(object.union(base, object.union(thread_ok, {"token_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "deny", "workflow_id_mismatch")

test_144_thread_nhi_proofing_failed_denied if expect(object.union(base, object.union(thread_ok, {"nhi_proofed": false})), "deny", "nhi_proofing_failed")

test_145_thread_chain_broken_denied if expect(object.union(base, object.union(thread_ok, {"chain_ok": false})), "deny", "delegation_chain_broken")

test_146_thread_depth_exceeded_denied if expect(object.union(base, object.union(thread_ok, {"chain_depth": 9})), "deny", "delegation_depth_exceeded")

test_147_thread_attestation_failed_denied if expect(object.union(base, object.union(thread_ok, {"attestation_required": true, "attestation_ok": false})), "deny", "attestation_failed")

test_148_thread_approval_bound_to_workflow if expect(object.union(base, object.union(thread_ok, {"c3_approved": true, "approval_workflow_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})), "allow", "within_scope")

test_149_thread_approval_wrong_workflow_denied if expect(object.union(base, object.union(thread_ok, {"c3_approved": true, "approval_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "deny", "approval_workflow_mismatch")

test_150_legacy_input_without_thread_still_allowed if expect(base, "allow", "within_scope")

test_151_test_profile_without_thread_allowed if expect(object.union(base, {"thread_profile": "test"}), "allow", "within_scope")

test_152_production_missing_thread_denied if expect(object.union(base, {"thread_profile": "production"}), "deny", "thread_fields_missing")

test_153_default_profile_missing_thread_denied if expect(object.remove(base, ["thread_profile"]), "deny", "thread_fields_missing")

test_154_dev_missing_thread_denied if expect(object.union(base, {"thread_profile": "dev"}), "deny", "thread_fields_missing")

test_155_production_baggage_mismatch_denied if expect(object.union(base, object.union(thread_ok, {"baggage_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "deny", "baggage_workflow_mismatch")

test_156_dev_baggage_mismatch_allowed if expect(object.union(base, object.union(thread_ok, {"thread_profile": "dev", "baggage_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "allow", "within_scope")

test_157_test_baggage_mismatch_allowed if expect(object.union(base, object.union(thread_ok, {"thread_profile": "test", "baggage_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "allow", "within_scope")

test_158_legacy_baggage_mismatch_denied if expect(object.union(base, object.union(thread_ok, {"thread_profile": "legacy", "baggage_workflow_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})), "deny", "baggage_workflow_mismatch")

test_159_thread_depth_8_allowed if expect(object.union(base, object.union(thread_ok, {"chain_depth": 8})), "allow", "within_scope")

test_160_unknown_profile_denied if expect(object.union(base, {"thread_profile": "staging"}), "deny", "unknown_thread_profile")

test_161_configured_depth_5_denied if expect(object.union(base, object.union(thread_ok, {"chain_depth": 5, "max_delegation_depth": 4})), "deny", "delegation_depth_exceeded")

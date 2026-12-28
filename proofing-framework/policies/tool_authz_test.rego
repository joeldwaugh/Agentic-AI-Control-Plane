package proofing.tool_authz_test

import rego.v1

import data.proofing.tool_authz

base := {
	"principal": {
		"registered": true,
		"audience": "tool-gateway",
		"token_expired": false,
		"scopes": ["xdr.alerts:read", "graph:read", "case.drafts:create"],
	},
	"action": "read_alert",
	"destination": "xdr.internal.example",
	"arguments": {"target_id": "alert-001"},
}

stage(n) := object.union(base, {
	"action": "stage_case",
	"destination": "cases.internal.example",
	"arguments": {"alert_count": n},
})

outcome(req) := d if {
	d := tool_authz.decision with input as req
}

test_read_allowed if outcome(base).decision == "allow"

test_stage_allowed if outcome(stage(10)).decision == "allow"

test_stage_at_cap_allowed if outcome(stage(50)).decision == "allow"

test_stage_over_cap_escalates if outcome(stage(51)).decision == "escalate"

test_empty_scope_denied if {
	req := json.patch(stage(100), [{"op": "replace", "path": "/principal/scopes", "value": []}])
	outcome(req) == {"decision": "deny", "rule_id": "missing_scope"}
}

test_negative_count_denied if outcome(stage(-5)).rule_id == "invalid_arguments"

test_zero_count_denied if outcome(stage(0)).rule_id == "invalid_arguments"

test_fractional_count_denied if outcome(stage(2.5)).rule_id == "invalid_arguments"

test_string_count_denied if outcome(stage("10")).rule_id == "invalid_arguments"

test_above_hard_limit_denied if outcome(stage(501)).rule_id == "invalid_arguments"

test_unlisted_action_denied if {
	req := object.union(base, {"action": "isolate_host"})
	outcome(req).decision == "deny"
}

test_egress_denied if {
	req := object.union(base, {"destination": "outside.example"})
	outcome(req).rule_id == "egress_not_allowed"
}

test_expired_token_denied if {
	req := object.union(base, {"principal": {"token_expired": true}})
	outcome(req).rule_id == "unknown_identity"
}

test_wrong_audience_denied if {
	req := object.union(base, {"principal": {"audience": "other"}})
	outcome(req).rule_id == "unknown_identity"
}

test_empty_input_denied if outcome({}).decision == "deny"

test_graph_read_allowed if {
	req := object.union(base, {"action": "blast_radius", "destination": "graph.internal.example"})
	outcome(req).decision == "allow"
}

test_graph_read_without_scope_denied if {
	req := json.patch(object.union(base, {"action": "coverage_gaps", "destination": "graph.internal.example"}), [{"op": "replace", "path": "/principal/scopes", "value": ["xdr.alerts:read"]}])
	outcome(req).rule_id == "missing_scope"
}

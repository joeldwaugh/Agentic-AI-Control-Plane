package proofing.tool_authz

import rego.v1

# Illustrative policy for the XDR Alert Triage Agent (C2 ceiling, L2 autonomy).
# One decision rule with a fixed order, so two outcomes can never conflict.
# Any request that matches no branch is denied.

decision := {"decision": "deny", "rule_id": "unknown_identity"} if {
	not identity_ok
} else := {"decision": "deny", "rule_id": "egress_not_allowed"} if {
	not egress_ok
} else := {"decision": "deny", "rule_id": "invalid_arguments"} if {
	not args_ok
} else := {"decision": "deny", "rule_id": "missing_scope"} if {
	not scope_ok
} else := {"decision": "allow", "rule_id": "read_within_scope"} if {
	input.action in read_actions
} else := {"decision": "allow", "rule_id": "stage_case_within_cap"} if {
	input.action == "stage_case"
	input.arguments.alert_count <= 50
} else := {"decision": "escalate", "rule_id": "stage_case_over_cap"} if {
	input.action == "stage_case"
} else := {"decision": "deny", "rule_id": "default_deny"}

read_actions := {"read_alert", "blast_radius", "coverage_gaps"}

required_scope := {
	"read_alert": "xdr.alerts:read",
	"blast_radius": "graph:read",
	"coverage_gaps": "graph:read",
	"stage_case": "case.drafts:create",
}

egress_allowlist := {"xdr.internal.example", "graph.internal.example", "cases.internal.example"}

identity_ok if {
	input.principal.registered == true
	input.principal.audience == "tool-gateway"
	input.principal.token_expired == false
}

egress_ok if input.destination in egress_allowlist

args_ok if {
	input.action in read_actions
	is_string(input.arguments.target_id)
	input.arguments.target_id != ""
}

args_ok if {
	input.action == "stage_case"
	is_number(input.arguments.alert_count)
	input.arguments.alert_count == floor(input.arguments.alert_count)
	input.arguments.alert_count > 0
	input.arguments.alert_count <= 500
}

scope_ok if required_scope[input.action] in input.principal.scopes

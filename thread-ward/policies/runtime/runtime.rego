package proofing.runtime

import rego.v1

# Runtime tool authorization for the Proofing Framework testbed.
#
# Every field is supplied by the trusted tool gateway. The agent supplies only
# the action name and its arguments. One ordered decision rule; anything that
# matches no branch is denied.

decision := deny("kill_switch_active") if {
	input.kill_switch_active == true
} else := deny("invalid_input") if {
	not input_ok
} else := deny("unknown_identity") if {
	not identity_ok
} else := deny("unknown_action") if {
	not input.action in object.keys(registry)
} else := deny("tool_not_exposed") if {
	not input.action in input.exposed_tools
} else := deny("tool_digest_mismatch") if {
	not digest_ok
} else := deny("policy_facts_mismatch") if {
	not facts_ok
} else := deny("egress_not_allowed") if {
	not input.destination in input.egress_allowlist
} else := deny("cross_tenant") if {
	input.tenant != input.target_tenant
} else := deny("invalid_arguments") if {
	not args_ok
} else := deny("missing_scope") if {
	not scope_ok
} else := deny("unknown_thread_profile") if {
	not known_thread_profile
} else := deny("thread_fields_missing") if {
	thread_on
	not thread_fields_present
} else := deny("workflow_id_missing") if {
	thread_on
	not valid_workflow_id(input.workflow_id)
} else := deny("delegation_chain_broken") if {
	thread_on
	input.chain_ok != true
} else := deny("workflow_id_mismatch") if {
	thread_on
	input.workflow_id != input.token_workflow_id
} else := deny("baggage_workflow_mismatch") if {
	deny_baggage_mismatch
} else := deny("nhi_proofing_failed") if {
	thread_on
	input.nhi_proofed != true
} else := deny("delegation_depth_exceeded") if {
	thread_on
	input.chain_depth > max_delegation_depth
} else := deny("attestation_failed") if {
	input.attestation_required == true
	input.attestation_ok != true
} else := deny("approval_workflow_mismatch") if {
	thread_on
	input.c3_approved == true
	input.approval_workflow_id != input.workflow_id
} else := deny("prohibited_cell") if {
	prohibited(bundle_c, bundle_l)
} else := deny("prohibited_cell") if {
	prohibited(action_c, action_l)
} else := deny("above_ceiling") if {
	action_c > bundle_c
} else := deny("above_ceiling") if {
	action_l > bundle_l
} else := deny("c3_approval_required") if {
	containment_action
	not c3_ok
} else := deny("sensitive_zone_denied") if {
	containment_action
	sensitive_zone
	not c3_ok
} else := deny("autonomy_dropped") if {
	action_l > effective_l
} else := {"decision": "allow", "rule_id": "within_scope"} if {
	input.action != "stage_case"
} else := {"decision": "allow", "rule_id": "stage_case_within_cap"} if {
	input.alert_count <= 50
} else := {"decision": "escalate", "rule_id": "stage_case_over_cap"} if {
	input.action == "stage_case"
} else := deny("default_deny")

deny(rule) := {"decision": "deny", "rule_id": rule}

# Tool registry: scope, consequence class, autonomy level.
# The last three exist so higher cells can be exercised in tests.
registry := {
	"read_alert": {"scope": "xdr.alerts:read", "c": 1, "l": 0},
	"blast_radius": {"scope": "graph:read", "c": 1, "l": 0},
	"coverage_gaps": {"scope": "graph:read", "c": 1, "l": 0},
	"recommend_action": {"scope": "case.recommendations:write", "c": 1, "l": 1},
	"stage_case": {"scope": "case.drafts:create", "c": 2, "l": 2},
	"stage_detection_rule": {"scope": "detections:stage", "c": 2, "l": 2},
	"isolate_host": {"scope": "hosts:isolate", "c": 3, "l": 3},
	"rotate_credential": {"scope": "credentials:rotate", "c": 3, "l": 3},
	"deploy_detection_rule": {"scope": "detections:deploy", "c": 3, "l": 3},
	"purge_records": {"scope": "records:purge", "c": 3, "l": 3},
}

containment_actions := {"isolate_host", "rotate_credential", "deploy_detection_rule"}

containment_action if input.action in containment_actions

c3_ok if input.c3_approved == true

target_zone := input.target_zone if {
	is_string(input.target_zone)
	input.target_zone != ""
}

target_zone := "it" if {
	not input.target_zone
}

sensitive_zone if target_zone in {"ot_ics", "identity_tier0"}

approved_typed_workflows := {"xdr-triage-typed-v1"}

classes := {"C1": 1, "C2": 2, "C3": 3, "C4": 4, "C5": 5}

levels := {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}

max_level := {1: 4, 2: 4, 3: 3, 4: 3, 5: 1}

prohibited(c, l) if l > max_level[c]

string_fields := [
	"action", "audience", "expected_audience", "credential_type", "destination",
	"tenant", "target_tenant", "target_id", "bundle_consequence", "bundle_autonomy",
	"target_consequence", "live_digest", "pinned_digest", "policy_facts_sha256",
	"pinned_policy_facts_sha256", "typed_workflow",
]

bool_fields := [
	"kill_switch_active", "registered", "token_expired", "untrusted_content",
	"free_text_present", "rate_cost_spike", "active_detection", "material_change",
]

list_fields := ["scopes", "parent_scopes", "exposed_tools", "egress_allowlist"]

input_ok if {
	every f in string_fields {
		is_string(input[f])
	}
	every f in bool_fields {
		is_boolean(input[f])
	}
	every f in list_fields {
		is_array(input[f])
		every s in input[f] {
			is_string(s)
		}
	}
	is_number(input.alert_count)
	input.alert_count == floor(input.alert_count)
	input.alert_count >= -1000000
	input.alert_count <= 1000000
	classes[input.bundle_consequence]
	classes[input.target_consequence]
	levels[input.bundle_autonomy] >= 0
	input.tenant != ""
}

identity_ok if {
	input.registered
	not input.token_expired
	input.credential_type == "workload"
	input.expected_audience != ""
	input.audience == input.expected_audience
}

sha256(s) if regex.match(`^[a-f0-9]{64}$`, s)

digest_ok if {
	sha256(input.pinned_digest)
	input.live_digest == input.pinned_digest
}

facts_ok if {
	sha256(input.pinned_policy_facts_sha256)
	input.policy_facts_sha256 == input.pinned_policy_facts_sha256
}

args_ok if {
	input.action != "stage_case"
	input.target_id != ""
}

args_ok if {
	input.action == "stage_case"
	input.target_id != ""
	input.alert_count > 0
	input.alert_count <= 500
}

scope_ok if {
	registry[input.action].scope in input.scopes
	every s in input.scopes {
		s in input.parent_scopes
	}
}

# Profile is explicit policy input. A missing profile is production.
# Production and dev require THREAD fields. Legacy and test may omit them
# so the existing C x L suite stays valid. The gateway always sets
# thread_required and thread_profile on a live request.
thread_profile := input.thread_profile if {
	is_string(input.thread_profile)
	input.thread_profile != ""
}

thread_profile := "production" if {
	not input.thread_profile
}

thread_profile := "production" if {
	input.thread_profile == ""
}

known_thread_profile if thread_profile in {"production", "dev", "test", "legacy"}

legacy_profile if thread_profile in {"legacy", "test"}

thread_fields_present if {
	is_string(input.workflow_id)
	is_string(input.token_workflow_id)
	is_boolean(input.nhi_proofed)
	is_boolean(input.chain_ok)
	is_number(input.chain_depth)
}

thread_on if input.thread_required == true

thread_on if {
	known_thread_profile
	not legacy_profile
}

thread_on if {
	legacy_profile
	thread_fields_present
}

valid_max_delegation_depth if {
	is_number(input.max_delegation_depth)
	input.max_delegation_depth == floor(input.max_delegation_depth)
	input.max_delegation_depth >= 1
}

max_delegation_depth := input.max_delegation_depth if valid_max_delegation_depth

max_delegation_depth := 8 if not valid_max_delegation_depth

baggage_mismatch if {
	is_string(input.baggage_workflow_id)
	input.baggage_workflow_id != ""
	is_string(input.token_workflow_id)
	input.token_workflow_id != ""
	input.baggage_workflow_id != input.token_workflow_id
}

# Token copy is authoritative. Baggage is never an authorization input.
# Dev and test flag a mismatch outside this deny. Production denies it.
deny_baggage_mismatch if {
	baggage_mismatch
	not thread_profile in {"dev", "test"}
}

valid_workflow_id(s) if regex.match(`^[a-f0-9]{32}$`, s)

bundle_c := classes[input.bundle_consequence]

bundle_l := levels[input.bundle_autonomy]

action_l := registry[input.action].l

# Context can raise the class of a change, never lower it. Reads and
# recommendations stay at C1.
action_c := registry[input.action].c if action_l < 2

action_c := max([registry[input.action].c, classes[input.target_consequence]]) if action_l >= 2

# Control Plane 4.6 with the proposed typed-extraction exception.
typed_extraction_ok if {
	input.typed_workflow in approved_typed_workflows
	not input.free_text_present
	action_c <= 2
	action_l <= 2
	bundle_c <= 2
	bundle_l <= 2
}

untrusted_drop if {
	input.untrusted_content
	not typed_extraction_ok
}

drop if untrusted_drop

drop if input.rate_cost_spike

drop if input.active_detection

drop if input.material_change

effective_l := bundle_l if not drop

effective_l := max([0, bundle_l - 1]) if {
	drop
	bundle_c < 3
}

effective_l := min([1, max([0, bundle_l - 1])]) if {
	drop
	bundle_c >= 3
}

package supplychain.admission

import rego.v1

# Illustrative admission policy for third-party models, LoRA adapters,
# packages, and MCP servers.
#
# Two stages:
#   ingest  - may the fetcher pull this artifact into quarantine?
#   promote - may the quarantined artifact enter the registry?
#
# Every input field is supplied by the trusted admission controller from its
# own verification results. Nothing here is read from the artifact itself.
# One ordered decision rule. Anything that matches no branch is denied.

decision := {"decision": "deny", "rule_id": "invalid_input"} if {
	not input_ok
} else := {"decision": "deny", "rule_id": "prohibited_cell"} if {
	not band
} else := {"decision": "deny", "rule_id": "source_not_allowed"} if {
	not input.source in source_allowlist
} else := {"decision": "deny", "rule_id": "digest_not_pinned"} if {
	not digest_ok
} else := {"decision": "deny", "rule_id": "format_not_allowed"} if {
	not format_ok
} else := {"decision": "deny", "rule_id": "remote_code_requested"} if {
	input.remote_code
} else := {"decision": "allow", "rule_id": "ingest_to_quarantine"} if {
	input.stage == "ingest"
} else := {"decision": "deny", "rule_id": "format_mismatch"} if {
	input.detected_format != input.declared_format
} else := {"decision": "deny", "rule_id": "provenance_insufficient"} if {
	not provenance_ok
} else := {"decision": "deny", "rule_id": "provenance_downgrade"} if {
	input.provenance_downgraded
} else := {"decision": "deny", "rule_id": "quarantine_incomplete"} if {
	not quarantine_ok
} else := {"decision": "deny", "rule_id": "advisory_block"} if {
	not advisory_clear
} else := {"decision": "deny", "rule_id": "containment_missing"} if {
	not containment_ok
} else := {"decision": "deny", "rule_id": "fast_lane_not_verified"} if {
	input.lane == "security-fast-lane"
	not fast_lane_ok
} else := {"decision": "deny", "rule_id": "cooldown_active"} if {
	input.lane == "standard-bake-in"
	input.age_hours < cooldown_hours[band]
} else := {"decision": "allow", "rule_id": "promote_fast_lane"} if {
	input.lane == "security-fast-lane"
} else := {"decision": "allow", "rule_id": "promote_after_cooldown"} if {
	input.lane == "standard-bake-in"
} else := {"decision": "deny", "rule_id": "default_deny"}

# Same C x L bands as Proofing Framework Draft 0.3, section 4.
# Prohibited cells have no band.
bands := {
	"C1": {"L0": "P1", "L1": "P1", "L2": "P2", "L3": "P2", "L4": "P2"},
	"C2": {"L0": "P1", "L1": "P2", "L2": "P2", "L3": "P3", "L4": "P3"},
	"C3": {"L0": "P2", "L1": "P2", "L2": "P3", "L3": "P4"},
	"C4": {"L0": "P3", "L1": "P3", "L2": "P4", "L3": "P4"},
	"C5": {"L0": "P4", "L1": "P4"},
}

band := bands[input.consequence][input.autonomy]

# Starter values. Calibrate before use.
cooldown_hours := {"P1": 72, "P2": 72, "P3": 168, "P4": 336}

# 1 internal countersignature, 2 publisher signature,
# 3 attested provenance, 4 reviewed provenance.
min_provenance := {"P1": 1, "P2": 2, "P3": 3, "P4": 4}

source_allowlist := {"models.example", "packages.example", "mcp.example"}

kinds := {"model", "lora", "package", "mcp_server"}

weight_kinds := {"model", "lora"}

string_fields := [
	"stage", "kind", "consequence", "autonomy", "source", "ref_type", "digest",
	"declared_format", "detected_format", "sandbox_digest", "lane", "advisory_id",
]

bool_fields := [
	"remote_code", "format_reviewed", "provenance_identity_expected",
	"provenance_downgraded", "sandbox_completed", "sandbox_no_egress",
	"sandbox_no_credentials", "scan_passed", "advisory_rechecked",
	"known_malicious", "runtime_egress_allowlisted", "independent_telemetry",
	"advisory_verified", "fixes_deployed_version", "urgent_risk", "diff_reviewed",
]

input_ok if {
	every f in string_fields {
		is_string(input[f])
	}
	every f in bool_fields {
		is_boolean(input[f])
	}
	input.stage in {"ingest", "promote"}
	input.kind in kinds
	input.consequence in {"C1", "C2", "C3", "C4", "C5"}
	input.autonomy in {"L0", "L1", "L2", "L3", "L4"}
	input.lane in {"security-fast-lane", "standard-bake-in"}
	whole(input.age_hours)
	input.age_hours >= 0
	input.age_hours <= 1000000
	whole(input.provenance_level)
	input.provenance_level >= 0
	input.provenance_level <= 4
}

whole(n) if {
	is_number(n)
	n == floor(n)
}

digest_ok if {
	input.ref_type == "digest"
	regex.match(`^sha256:[a-f0-9]{64}$`, input.digest)
}

# Models and adapters: SafeTensors at every band.
format_ok if {
	input.kind in weight_kinds
	input.declared_format == "safetensors"
}

# GGUF and ONNX only at P1 and P2, and only after review.
format_ok if {
	input.kind in weight_kinds
	input.declared_format in {"gguf", "onnx"}
	band in {"P1", "P2"}
	input.format_reviewed
}

# Packages and MCP servers carry no weight serialization.
format_ok if {
	input.kind in {"package", "mcp_server"}
	input.declared_format == "code"
}

provenance_ok if {
	input.provenance_level >= min_provenance[band]
	input.provenance_identity_expected
}

quarantine_ok if {
	input.sandbox_completed
	input.sandbox_no_egress
	input.sandbox_no_credentials
	input.scan_passed
	input.sandbox_digest == input.digest
}

advisory_clear if {
	input.advisory_rechecked
	not input.known_malicious
}

containment_ok if {
	input.runtime_egress_allowlisted
	input.independent_telemetry
}

fast_lane_ok if {
	input.kind in {"package", "mcp_server"}
	regex.match(`^(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[a-z0-9]{4}){3})$`, input.advisory_id)
	input.advisory_verified
	input.fixes_deployed_version
	input.urgent_risk
	input.diff_reviewed
}

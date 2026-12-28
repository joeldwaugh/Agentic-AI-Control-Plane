package supplychain.admission_test

import rego.v1

import data.supplychain.admission

base := {
	"stage": "promote",
	"kind": "package",
	"consequence": "C2",
	"autonomy": "L2",
	"source": "packages.example",
	"ref_type": "digest",
	"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"declared_format": "code",
	"detected_format": "code",
	"sandbox_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"lane": "standard-bake-in",
	"advisory_id": "",
	"remote_code": false,
	"format_reviewed": false,
	"provenance_identity_expected": true,
	"provenance_downgraded": false,
	"sandbox_completed": true,
	"sandbox_no_egress": true,
	"sandbox_no_credentials": true,
	"scan_passed": true,
	"advisory_rechecked": true,
	"known_malicious": false,
	"runtime_egress_allowlisted": true,
	"independent_telemetry": true,
	"advisory_verified": false,
	"fixes_deployed_version": false,
	"urgent_risk": false,
	"diff_reviewed": false,
	"age_hours": 72,
	"provenance_level": 2,
}

with_(changes) := object.union(base, changes)

expect(req, want, rule) if {
	got := admission.decision with input as req
	got == {"decision": want, "rule_id": rule}
}

test_000_ingest_allowed if expect(with_({"stage": "ingest", "sandbox_completed": false, "age_hours": 0, "provenance_level": 0}), "allow", "ingest_to_quarantine")

test_001_ingest_floating_tag_denied if expect(with_({"stage": "ingest", "ref_type": "tag"}), "deny", "digest_not_pinned")

test_002_ingest_pickle_denied if expect(with_({"stage": "ingest", "kind": "model", "source": "models.example", "declared_format": "pickle", "detected_format": "safetensors"}), "deny", "format_not_allowed")

test_003_ingest_unknown_source_denied if expect(with_({"stage": "ingest", "source": "other.example"}), "deny", "source_not_allowed")

test_004_package_promoted_at_cooldown if expect(with_({}), "allow", "promote_after_cooldown")

test_005_safetensors_model_promoted if expect(with_({"kind": "model", "source": "models.example", "declared_format": "safetensors", "detected_format": "safetensors"}), "allow", "promote_after_cooldown")

test_006_safetensors_lora_promoted if expect(with_({"kind": "lora", "source": "models.example", "declared_format": "safetensors", "detected_format": "safetensors"}), "allow", "promote_after_cooldown")

test_007_mcp_server_promoted if expect(with_({"kind": "mcp_server", "source": "mcp.example"}), "allow", "promote_after_cooldown")

test_008_branch_ref_denied if expect(with_({"ref_type": "branch"}), "deny", "digest_not_pinned")

test_009_latest_as_digest_denied if expect(with_({"digest": "latest", "sandbox_digest": "latest"}), "deny", "digest_not_pinned")

test_010_short_digest_denied if expect(with_({"digest": "sha256:abc", "sandbox_digest": "sha256:abc"}), "deny", "digest_not_pinned")

test_011_uppercase_digest_denied if expect(with_({"digest": "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sandbox_digest": "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}), "deny", "digest_not_pinned")

test_012_newline_digest_denied if expect(with_({"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "sandbox_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"}), "deny", "digest_not_pinned")

test_013_pickle_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "pickle", "detected_format": "pickle"}), "deny", "format_not_allowed")

test_014_joblib_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "joblib", "detected_format": "joblib"}), "deny", "format_not_allowed")

test_015_pytorch_pickle_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "pytorch-pickle", "detected_format": "pytorch-pickle"}), "deny", "format_not_allowed")

test_016_dill_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "dill", "detected_format": "dill"}), "deny", "format_not_allowed")

test_017_cloudpickle_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "cloudpickle", "detected_format": "cloudpickle"}), "deny", "format_not_allowed")

test_018_code_model_denied if expect(with_({"kind": "model", "source": "models.example"}), "deny", "format_not_allowed")

test_019_gguf_unreviewed_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "gguf", "detected_format": "gguf"}), "deny", "format_not_allowed")

test_020_gguf_reviewed_p2_allowed if expect(with_({"kind": "model", "source": "models.example", "declared_format": "gguf", "detected_format": "gguf", "format_reviewed": true}), "allow", "promote_after_cooldown")

test_021_onnx_reviewed_p2_allowed if expect(with_({"kind": "model", "source": "models.example", "declared_format": "onnx", "detected_format": "onnx", "format_reviewed": true}), "allow", "promote_after_cooldown")

test_022_gguf_p3_denied if expect(with_({"kind": "model", "consequence": "C3", "source": "models.example", "declared_format": "gguf", "detected_format": "gguf", "format_reviewed": true, "age_hours": 168, "provenance_level": 3}), "deny", "format_not_allowed")

test_023_package_with_safetensors_format_denied if expect(with_({"declared_format": "safetensors", "detected_format": "safetensors"}), "deny", "format_not_allowed")

test_024_format_mismatch_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "safetensors", "detected_format": "pickle"}), "deny", "format_mismatch")

test_025_remote_code_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "safetensors", "detected_format": "safetensors", "remote_code": true}), "deny", "remote_code_requested")

test_026_unexpected_identity_denied if expect(with_({"provenance_identity_expected": false}), "deny", "provenance_insufficient")

test_027_provenance_downgrade_denied if expect(with_({"provenance_downgraded": true}), "deny", "provenance_downgrade")

test_028_sandbox_completed_false_denied if expect(with_({"sandbox_completed": false}), "deny", "quarantine_incomplete")

test_029_sandbox_no_egress_false_denied if expect(with_({"sandbox_no_egress": false}), "deny", "quarantine_incomplete")

test_030_sandbox_no_credentials_false_denied if expect(with_({"sandbox_no_credentials": false}), "deny", "quarantine_incomplete")

test_031_scan_passed_false_denied if expect(with_({"scan_passed": false}), "deny", "quarantine_incomplete")

test_032_sandbox_digest_mismatch_denied if expect(with_({"sandbox_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}), "deny", "quarantine_incomplete")

test_033_advisory_not_rechecked_denied if expect(with_({"advisory_rechecked": false}), "deny", "advisory_block")

test_034_known_malicious_denied if expect(with_({"known_malicious": true}), "deny", "advisory_block")

test_035_no_runtime_egress_allowlist_denied if expect(with_({"runtime_egress_allowlisted": false}), "deny", "containment_missing")

test_036_no_independent_telemetry_denied if expect(with_({"independent_telemetry": false}), "deny", "containment_missing")

test_037_fast_lane_allowed if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "allow", "promote_fast_lane")

test_038_fast_lane_ghsa_allowed if expect(with_({"lane": "security-fast-lane", "advisory_id": "GHSA-q56x-g2fj-4rj6", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "allow", "promote_fast_lane")

test_039_fast_lane_mcp_allowed if expect(with_({"kind": "mcp_server", "source": "mcp.example", "lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "allow", "promote_fast_lane")

test_040_fast_lane_model_denied if expect(with_({"kind": "model", "source": "models.example", "declared_format": "safetensors", "detected_format": "safetensors", "lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_041_fast_lane_bad_id_denied if expect(with_({"lane": "security-fast-lane", "advisory_id": "urgent", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_042_fast_lane_advisory_verified_false_denied if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_043_fast_lane_fixes_deployed_version_false_denied if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_044_fast_lane_urgent_risk_false_denied if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "diff_reviewed": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_045_fast_lane_diff_reviewed_false_denied if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "age_hours": 0}), "deny", "fast_lane_not_verified")

test_046_fast_lane_still_needs_quarantine if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "sandbox_no_egress": false, "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0}), "deny", "quarantine_incomplete")

test_047_fast_lane_still_needs_provenance if expect(with_({"lane": "security-fast-lane", "advisory_id": "CVE-2026-142748", "advisory_verified": true, "fixes_deployed_version": true, "urgent_risk": true, "diff_reviewed": true, "age_hours": 0, "provenance_level": 1}), "deny", "provenance_insufficient")

test_048_negative_age_denied if expect(with_({"age_hours": -1}), "deny", "invalid_input")

test_049_fractional_age_denied if expect(with_({"age_hours": 72.5}), "deny", "invalid_input")

test_050_string_age_denied if expect(with_({"age_hours": "100"}), "deny", "invalid_input")

test_051_provenance_above_range_denied if expect(with_({"provenance_level": 5}), "deny", "invalid_input")

test_052_unknown_kind_denied if expect(with_({"kind": "dataset"}), "deny", "invalid_input")

test_053_unknown_lane_denied if expect(with_({"lane": "express"}), "deny", "invalid_input")

test_054_unknown_stage_denied if expect(with_({"stage": "deploy"}), "deny", "invalid_input")

test_055_unknown_class_denied if expect(with_({"consequence": "C6"}), "deny", "invalid_input")

test_056_string_boolean_denied if expect(with_({"scan_passed": "true"}), "deny", "invalid_input")

test_057_cell_smuggling_denied if expect(with_({"consequence": "C2L", "autonomy": "2"}), "deny", "invalid_input")

test_058_missing_field_denied if expect(object.remove(base, {"sandbox_no_egress"}), "deny", "invalid_input")

test_059_empty_input_denied if expect({}, "deny", "invalid_input")

test_060_c1l0_p1_at_threshold if expect(with_({"consequence": "C1", "autonomy": "L0", "provenance_level": 1}), "allow", "promote_after_cooldown")

test_061_c1l0_p1_below_cooldown if expect(with_({"consequence": "C1", "autonomy": "L0", "age_hours": 71, "provenance_level": 1}), "deny", "cooldown_active")

test_062_c1l0_p1_below_provenance if expect(with_({"consequence": "C1", "autonomy": "L0", "provenance_level": 0}), "deny", "provenance_insufficient")

test_063_c1l1_p1_at_threshold if expect(with_({"consequence": "C1", "autonomy": "L1", "provenance_level": 1}), "allow", "promote_after_cooldown")

test_064_c1l1_p1_below_cooldown if expect(with_({"consequence": "C1", "autonomy": "L1", "age_hours": 71, "provenance_level": 1}), "deny", "cooldown_active")

test_065_c1l1_p1_below_provenance if expect(with_({"consequence": "C1", "autonomy": "L1", "provenance_level": 0}), "deny", "provenance_insufficient")

test_066_c1l2_p2_at_threshold if expect(with_({"consequence": "C1"}), "allow", "promote_after_cooldown")

test_067_c1l2_p2_below_cooldown if expect(with_({"consequence": "C1", "age_hours": 71}), "deny", "cooldown_active")

test_068_c1l2_p2_below_provenance if expect(with_({"consequence": "C1", "provenance_level": 1}), "deny", "provenance_insufficient")

test_069_c1l3_p2_at_threshold if expect(with_({"consequence": "C1", "autonomy": "L3"}), "allow", "promote_after_cooldown")

test_070_c1l3_p2_below_cooldown if expect(with_({"consequence": "C1", "autonomy": "L3", "age_hours": 71}), "deny", "cooldown_active")

test_071_c1l3_p2_below_provenance if expect(with_({"consequence": "C1", "autonomy": "L3", "provenance_level": 1}), "deny", "provenance_insufficient")

test_072_c1l4_p2_at_threshold if expect(with_({"consequence": "C1", "autonomy": "L4"}), "allow", "promote_after_cooldown")

test_073_c1l4_p2_below_cooldown if expect(with_({"consequence": "C1", "autonomy": "L4", "age_hours": 71}), "deny", "cooldown_active")

test_074_c1l4_p2_below_provenance if expect(with_({"consequence": "C1", "autonomy": "L4", "provenance_level": 1}), "deny", "provenance_insufficient")

test_075_c2l0_p1_at_threshold if expect(with_({"autonomy": "L0", "provenance_level": 1}), "allow", "promote_after_cooldown")

test_076_c2l0_p1_below_cooldown if expect(with_({"autonomy": "L0", "age_hours": 71, "provenance_level": 1}), "deny", "cooldown_active")

test_077_c2l0_p1_below_provenance if expect(with_({"autonomy": "L0", "provenance_level": 0}), "deny", "provenance_insufficient")

test_078_c2l1_p2_at_threshold if expect(with_({"autonomy": "L1"}), "allow", "promote_after_cooldown")

test_079_c2l1_p2_below_cooldown if expect(with_({"autonomy": "L1", "age_hours": 71}), "deny", "cooldown_active")

test_080_c2l1_p2_below_provenance if expect(with_({"autonomy": "L1", "provenance_level": 1}), "deny", "provenance_insufficient")

test_081_c2l2_p2_at_threshold if expect(with_({}), "allow", "promote_after_cooldown")

test_082_c2l2_p2_below_cooldown if expect(with_({"age_hours": 71}), "deny", "cooldown_active")

test_083_c2l2_p2_below_provenance if expect(with_({"provenance_level": 1}), "deny", "provenance_insufficient")

test_084_c2l3_p3_at_threshold if expect(with_({"autonomy": "L3", "age_hours": 168, "provenance_level": 3}), "allow", "promote_after_cooldown")

test_085_c2l3_p3_below_cooldown if expect(with_({"autonomy": "L3", "age_hours": 167, "provenance_level": 3}), "deny", "cooldown_active")

test_086_c2l3_p3_below_provenance if expect(with_({"autonomy": "L3", "age_hours": 168}), "deny", "provenance_insufficient")

test_087_c2l4_p3_at_threshold if expect(with_({"autonomy": "L4", "age_hours": 168, "provenance_level": 3}), "allow", "promote_after_cooldown")

test_088_c2l4_p3_below_cooldown if expect(with_({"autonomy": "L4", "age_hours": 167, "provenance_level": 3}), "deny", "cooldown_active")

test_089_c2l4_p3_below_provenance if expect(with_({"autonomy": "L4", "age_hours": 168}), "deny", "provenance_insufficient")

test_090_c3l0_p2_at_threshold if expect(with_({"consequence": "C3", "autonomy": "L0"}), "allow", "promote_after_cooldown")

test_091_c3l0_p2_below_cooldown if expect(with_({"consequence": "C3", "autonomy": "L0", "age_hours": 71}), "deny", "cooldown_active")

test_092_c3l0_p2_below_provenance if expect(with_({"consequence": "C3", "autonomy": "L0", "provenance_level": 1}), "deny", "provenance_insufficient")

test_093_c3l1_p2_at_threshold if expect(with_({"consequence": "C3", "autonomy": "L1"}), "allow", "promote_after_cooldown")

test_094_c3l1_p2_below_cooldown if expect(with_({"consequence": "C3", "autonomy": "L1", "age_hours": 71}), "deny", "cooldown_active")

test_095_c3l1_p2_below_provenance if expect(with_({"consequence": "C3", "autonomy": "L1", "provenance_level": 1}), "deny", "provenance_insufficient")

test_096_c3l2_p3_at_threshold if expect(with_({"consequence": "C3", "age_hours": 168, "provenance_level": 3}), "allow", "promote_after_cooldown")

test_097_c3l2_p3_below_cooldown if expect(with_({"consequence": "C3", "age_hours": 167, "provenance_level": 3}), "deny", "cooldown_active")

test_098_c3l2_p3_below_provenance if expect(with_({"consequence": "C3", "age_hours": 168}), "deny", "provenance_insufficient")

test_099_c3l3_p4_at_threshold if expect(with_({"consequence": "C3", "autonomy": "L3", "age_hours": 336, "provenance_level": 4}), "allow", "promote_after_cooldown")

test_100_c3l3_p4_below_cooldown if expect(with_({"consequence": "C3", "autonomy": "L3", "age_hours": 335, "provenance_level": 4}), "deny", "cooldown_active")

test_101_c3l3_p4_below_provenance if expect(with_({"consequence": "C3", "autonomy": "L3", "age_hours": 336, "provenance_level": 3}), "deny", "provenance_insufficient")

test_102_c3l4_prohibited if expect(with_({"consequence": "C3", "autonomy": "L4", "age_hours": 1000, "provenance_level": 4}), "deny", "prohibited_cell")

test_103_c4l0_p3_at_threshold if expect(with_({"consequence": "C4", "autonomy": "L0", "age_hours": 168, "provenance_level": 3}), "allow", "promote_after_cooldown")

test_104_c4l0_p3_below_cooldown if expect(with_({"consequence": "C4", "autonomy": "L0", "age_hours": 167, "provenance_level": 3}), "deny", "cooldown_active")

test_105_c4l0_p3_below_provenance if expect(with_({"consequence": "C4", "autonomy": "L0", "age_hours": 168}), "deny", "provenance_insufficient")

test_106_c4l1_p3_at_threshold if expect(with_({"consequence": "C4", "autonomy": "L1", "age_hours": 168, "provenance_level": 3}), "allow", "promote_after_cooldown")

test_107_c4l1_p3_below_cooldown if expect(with_({"consequence": "C4", "autonomy": "L1", "age_hours": 167, "provenance_level": 3}), "deny", "cooldown_active")

test_108_c4l1_p3_below_provenance if expect(with_({"consequence": "C4", "autonomy": "L1", "age_hours": 168}), "deny", "provenance_insufficient")

test_109_c4l2_p4_at_threshold if expect(with_({"consequence": "C4", "age_hours": 336, "provenance_level": 4}), "allow", "promote_after_cooldown")

test_110_c4l2_p4_below_cooldown if expect(with_({"consequence": "C4", "age_hours": 335, "provenance_level": 4}), "deny", "cooldown_active")

test_111_c4l2_p4_below_provenance if expect(with_({"consequence": "C4", "age_hours": 336, "provenance_level": 3}), "deny", "provenance_insufficient")

test_112_c4l3_p4_at_threshold if expect(with_({"consequence": "C4", "autonomy": "L3", "age_hours": 336, "provenance_level": 4}), "allow", "promote_after_cooldown")

test_113_c4l3_p4_below_cooldown if expect(with_({"consequence": "C4", "autonomy": "L3", "age_hours": 335, "provenance_level": 4}), "deny", "cooldown_active")

test_114_c4l3_p4_below_provenance if expect(with_({"consequence": "C4", "autonomy": "L3", "age_hours": 336, "provenance_level": 3}), "deny", "provenance_insufficient")

test_115_c4l4_prohibited if expect(with_({"consequence": "C4", "autonomy": "L4", "age_hours": 1000, "provenance_level": 4}), "deny", "prohibited_cell")

test_116_c5l0_p4_at_threshold if expect(with_({"consequence": "C5", "autonomy": "L0", "age_hours": 336, "provenance_level": 4}), "allow", "promote_after_cooldown")

test_117_c5l0_p4_below_cooldown if expect(with_({"consequence": "C5", "autonomy": "L0", "age_hours": 335, "provenance_level": 4}), "deny", "cooldown_active")

test_118_c5l0_p4_below_provenance if expect(with_({"consequence": "C5", "autonomy": "L0", "age_hours": 336, "provenance_level": 3}), "deny", "provenance_insufficient")

test_119_c5l1_p4_at_threshold if expect(with_({"consequence": "C5", "autonomy": "L1", "age_hours": 336, "provenance_level": 4}), "allow", "promote_after_cooldown")

test_120_c5l1_p4_below_cooldown if expect(with_({"consequence": "C5", "autonomy": "L1", "age_hours": 335, "provenance_level": 4}), "deny", "cooldown_active")

test_121_c5l1_p4_below_provenance if expect(with_({"consequence": "C5", "autonomy": "L1", "age_hours": 336, "provenance_level": 3}), "deny", "provenance_insufficient")

test_122_c5l2_prohibited if expect(with_({"consequence": "C5", "age_hours": 1000, "provenance_level": 4}), "deny", "prohibited_cell")

test_123_c5l3_prohibited if expect(with_({"consequence": "C5", "autonomy": "L3", "age_hours": 1000, "provenance_level": 4}), "deny", "prohibited_cell")

test_124_c5l4_prohibited if expect(with_({"consequence": "C5", "autonomy": "L4", "age_hours": 1000, "provenance_level": 4}), "deny", "prohibited_cell")

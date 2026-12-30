import json
from pathlib import Path

import pytest

from proofing.audit_ref import AuditAuthority
from proofing.oscal_catalog import CatalogError, load_catalog, require_objectives
from proofing.oscal_export import (ExportError, evaluate_checks, export_oscal,
                                   load_mapping, verify_audit_records)
from proofing.signing import generate_ed25519

MAPPING = load_mapping()
OBJECTIVE_IDS = [row["objective_id"] for row in MAPPING["mappings"]]


def stub_catalog(ids=None):
    ids = ids or OBJECTIVE_IDS
    parts = [{"id": oid, "name": "assessment-objective", "prose": oid} for oid in ids]
    return {
        "metadata": {"version": "5.2.0", "oscal-version": "1.2.3"},
        "groups": [{"id": "ac", "controls": [{"id": "ac-3", "parts": parts}]}],
    }


def _audit_window():
    auth = AuditAuthority()
    wid = "a" * 32
    allow = auth.issue(workflow_id=wid, decision="allow", action="read_alert")
    deny = auth.issue(workflow_id=wid, decision="deny", action="unregistered_action")
    return auth, [allow, deny]


def test_mapping_ids_exist_in_stub_and_reviewed():
    catalog = stub_catalog()
    found = require_objectives(catalog, OBJECTIVE_IDS)
    assert set(found) == set(OBJECTIVE_IDS)
    assert all(row["reviewed"] for row in MAPPING["mappings"])
    assert all(row.get("limit") for row in MAPPING["mappings"])
    assert "ia-9_obj" not in OBJECTIVE_IDS
    assert not any(oid.startswith("au-10") for oid in OBJECTIVE_IDS)


def test_pinned_catalog_contains_mapped_objectives():
    try:
        catalog = load_catalog()
    except CatalogError:
        pytest.skip("NIST catalog fetch unavailable")
    found = require_objectives(catalog, OBJECTIVE_IDS)
    assert set(found) == set(OBJECTIVE_IDS)


def test_missing_objective_is_rejected():
    with pytest.raises(CatalogError):
        require_objectives(stub_catalog(["ac-3_obj"]), OBJECTIVE_IDS)


def test_audit_verification_fails_closed():
    auth, records = _audit_window()
    verified = verify_audit_records(records, auth.public_pem)
    assert len(verified) == 2
    bad = dict(records[0])
    bad["signature"] = "AAAA"
    with pytest.raises(ExportError, match="signature verification failed"):
        verify_audit_records([bad], auth.public_pem)
    with pytest.raises(ExportError, match="public key"):
        verify_audit_records(records, None)


def test_inconclusive_and_dormant_are_never_satisfied():
    checks = evaluate_checks(
        mapping=MAPPING,
        audit_records=[],
        registry=[],
        ci={"present": False, "files": [], "suites": {}},
        skilldet=[{"verdict": "INCONCLUSIVE", "strace_attached": True}],
        bundle={"identity": {"scopes": []}},
        inconclusive_as_finding=False,
    )
    sc44 = next(c for c in checks if c["check_id"] == "sc44_skill_detonation")
    assert sc44["outcome"] != "satisfied"
    assert sc44["never_satisfied"] is True
    checks = evaluate_checks(
        mapping=MAPPING,
        audit_records=[],
        registry=[],
        ci={"present": False, "files": [], "suites": {}},
        skilldet=[{"verdict": "DORMANT_CODE", "strace_attached": True}],
        bundle={"identity": {"scopes": []}},
        inconclusive_as_finding=True,
    )
    sc44 = next(c for c in checks if c["check_id"] == "sc44_skill_detonation")
    assert sc44["outcome"] == "not-satisfied"


def test_export_oscal_writes_validated_documents(tmp_path):
    pytest.importorskip("trestle")
    auth, records = _audit_window()
    rec_path = tmp_path / "audit.json"
    rec_path.write_text(json.dumps(records), encoding="utf-8")
    key_path = tmp_path / "gateway.pub"
    key_path.write_bytes(auth.public_pem)
    cat_path = tmp_path / "catalog.json"
    cat_path.write_text(json.dumps({"catalog": stub_catalog()}), encoding="utf-8")
    ci = tmp_path / "ci"
    ci.mkdir()
    (ci / "counts.json").write_text(json.dumps({
        "suite": "pytest", "outcome": "pass", "passed": 1, "failed": 0,
    }), encoding="utf-8")
    skill = tmp_path / "skilldet" / "benign"
    skill.mkdir(parents=True)
    (skill / "verdict.json").write_text(json.dumps({
        "verdict": "PASS", "strace_attached": True, "skill_id": "benign-wordcount",
        "gen_ai.run.id": "b" * 32,
    }), encoding="utf-8")
    out = tmp_path / "oscal"
    result = export_oscal(
        out_dir=out,
        ci_results=ci,
        skilldet=tmp_path / "skilldet",
        audit_records=rec_path,
        public_key=key_path,
        catalog=cat_path,
        ci_run_url="https://github.com/example/repo/actions/runs/1",
        collected_at="2026-12-30T00:00:00Z",
    )
    ar = json.loads((out / "assessment-results.json").read_text())
    observations = ar["assessment-results"]["results"][0]["observations"]
    findings = ar["assessment-results"]["results"][0]["findings"]
    assert observations
    assert findings
    props = {p["name"] for p in observations[0].get("props") or []}
    assert "check-outcome" in props
    assert any(p["name"] == "thread-workflow-id" for o in observations for p in o.get("props") or [])
    resources = ar["assessment-results"]["back-matter"]["resources"]
    assert any("actions/runs/1" in json.dumps(r) for r in resources)
    assert any(
        (r.get("rlinks") or [{}])[0].get("hashes")
        for r in resources if r.get("rlinks")
    )
    finding_states = {f["target"]["status"]["state"] for f in findings}
    assert finding_states <= {"satisfied", "not-satisfied"}
    assert result["coverage"] == "partial"
    # Deterministic UUIDs: a second export matches.
    out2 = tmp_path / "oscal2"
    export_oscal(
        out_dir=out2,
        ci_results=ci,
        skilldet=tmp_path / "skilldet",
        audit_records=rec_path,
        public_key=key_path,
        catalog=cat_path,
        ci_run_url="https://github.com/example/repo/actions/runs/1",
        collected_at="2026-12-30T00:00:00Z",
    )
    ar2 = json.loads((out2 / "assessment-results.json").read_text())
    assert ar["assessment-results"]["uuid"] == ar2["assessment-results"]["uuid"]


def test_runtime_window_aggregates_calls(tmp_path):
    pytest.importorskip("trestle")
    cat_path = tmp_path / "catalog.json"
    cat_path.write_text(json.dumps({"catalog": stub_catalog()}), encoding="utf-8")
    out = tmp_path / "oscal"
    result = export_oscal(
        out_dir=out,
        catalog=cat_path,
        collect_runtime=True,
        collected_at="2026-12-30T00:00:00Z",
        ci_run_url="https://github.com/example/repo/actions/runs/2",
    )
    assert result["audit_records_verified"] >= 2
    ar = json.loads((out / "assessment-results.json").read_text())
    observations = ar["assessment-results"]["results"][0]["observations"]
    # Aggregated per window: one observation per mapped check, not per call.
    assert len(observations) == len(MAPPING["mappings"])

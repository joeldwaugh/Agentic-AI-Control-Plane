import json
from pathlib import Path

from proofing.tool_card import convert_many, to_canonical, to_ckg_authoring
from proofing.util import data, load
from proofing.validation import schema_errors
from proofing.workbench import upgrade_starter_manifest
from proofing.registry import load_card


ROOT = Path(__file__).resolve().parents[2]
LIVE = data("fixtures", "workbench", "starter-manifest.live-0.2.0.json")
STARTER = data("fixtures", "workbench", "starter-manifest.json")


def test_live_workbench_export_has_thirteen_draft_03_errors():
    errs = schema_errors("bundle-manifest.schema.json", load(LIVE))
    assert len(errs) == 13, errs
    joined = " ".join(errs)
    for needle in (
        "schema_version",
        "identity",
        "evaluation",
        "quality_variant",
        "specificity_variant",
        "graph_snapshot_id",
        "policy_facts_snapshot_sha256",
        "tool_scopes",
        "egress_allowlist",
        "policy_engine",
        "policy_bundle_sha256",
        "telemetry_contract",
        "kill_switch_max_seconds",
    ):
        assert needle in joined


def test_canonical_workbench_starter_matches_draft_03():
    assert schema_errors("bundle-manifest.schema.json", load(STARTER)) == []


def test_upgrade_live_workbench_export_validates():
    upgraded = upgrade_starter_manifest(load(LIVE))
    assert schema_errors("bundle-manifest.schema.json", upgraded) == []
    assert upgraded["schema_version"] == "0.3.0"
    assert upgraded["identity"]["scopes"]
    assert upgraded["evaluation"]["rubric_version"] == "0.3.0"


def test_existing_registry_cards_still_canonical():
    for path in sorted((data("fixtures", "tool-cards")).glob("*")):
        if path.suffix.lower() not in {".json", ".yaml", ".yml"}:
            continue
        card = load_card(path)
        assert schema_errors("tool-card.schema.json", card) == []


def test_convert_ckg_authoring_card(tmp_path):
    src = data("fixtures", "tool-card-compat", "ckg-authoring.yaml")
    canonical = to_canonical(load(src))
    assert schema_errors("tool-card.schema.json", canonical) == []
    assert canonical["card"]["coverage_state"] == "not_covered"
    assert canonical["card"]["consequence_class"] == "C3"
    assert "3002" in canonical["links"]["ocsf_classes"]
    assert "T1078" in canonical["links"]["attack_techniques"]
    written = tmp_path / "converted.json"
    written.write_text(json.dumps(canonical))
    loaded = load_card(written)
    assert loaded["card"]["id"] == "tool:example:signin-logs"
    back = to_ckg_authoring(canonical)
    assert back["card"]["domain"] == "identity"
    assert any(link["label"] == "emits" for link in back["links"])


def test_convert_ckg_documents_and_workbench_flat():
    docs = convert_many(load(data("fixtures", "tool-card-compat", "ckg-tools-example.json")))
    assert {c["card"]["id"] for c in docs} == {"tool:example:edr", "tool:example:old"}
    edr = next(c for c in docs if c["card"]["id"] == "tool:example:edr")
    assert edr["card"]["status"] == "active"
    assert "T1059.001" in edr["links"]["attack_techniques"]
    retired = next(c for c in docs if c["card"]["id"] == "tool:example:old")
    assert retired["card"]["status"] == "retired"
    flat = to_canonical(load(data("fixtures", "tool-card-compat", "workbench-siem.json")))
    assert flat["card"]["card_kind"] == "data_source"
    assert flat["card"]["status"] == "active"
    assert "2004" in flat["links"]["ocsf_classes"]
    assert schema_errors("tool-card.schema.json", flat) == []


def test_repo_docs_list_five_siem_detection_families():
    chapter = (ROOT / "09-threat-model-and-response.md").read_text()
    roadmap = (ROOT / "10-adoption-roadmap.md").read_text()
    assert "Five families cover most of the table" in chapter
    assert "Supply-chain drift" in chapter
    assert "all five detection families" in roadmap
    stale = []
    for path in ROOT.rglob("*.md"):
        text = path.read_text()
        for needle in ("4 SIEM", "four SIEM", "all 4 detection", "Four detection families"):
            if needle.lower() in text.lower():
                stale.append(f"{path.relative_to(ROOT)}: {needle}")
    assert stale == []

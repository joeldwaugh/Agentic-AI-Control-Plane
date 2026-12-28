import json

import pytest

from proofing.harness import default_tools
from proofing.registry import (RegistryError, active_cards, active_tool_definitions, load_card,
                               load_registry, routing_table)
from proofing.util import data, digest, load


def test_registry_loads_active_candidate_revoked():
    cards = load_registry()
    statuses = {c["card"]["status"] for c in cards}
    assert statuses == {"candidate", "active", "revoked"}
    active = active_cards(cards)
    assert {c["card"]["tool_name"] for c in active} == {"read_alert", "blast_radius", "coverage_gaps", "stage_case"}
    assert "shadow.scan" not in routing_table(cards)
    assert "legacy_edr" not in routing_table(cards)


def test_default_tools_match_pinned_definitions():
    assert default_tools() == load(data("fixtures", "tool-definitions.json"))
    assert digest(default_tools()) == load(data("fixtures", "xdr-triage-bundle.json"))["tool_surface"]["tool_definitions_sha256"]


def test_candidate_and_revoked_excluded_from_routing():
    cards = load_registry()
    routed = set(routing_table(cards))
    assert routed == set(active_tool_definitions(cards))
    assert all(c["card"]["status"] == "active" for c in active_cards(cards))


def test_secret_card_rejected(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({
        "card": {"id": "tool:x", "tool_name": "x", "name": "x", "status": "candidate",
                 "card_kind": "data_source", "coverage_state": "in_siem",
                 "consequence_class": "C1", "artifact_sha256": "<pinned-by-SC1>",
                 "answers": ["api_key=abcd"]},
    }))
    with pytest.raises(RegistryError):
        load_card(p)

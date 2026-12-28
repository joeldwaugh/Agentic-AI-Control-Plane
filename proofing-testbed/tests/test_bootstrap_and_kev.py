import json

import pytest

from proofing.bootstrap import BootstrapError, discover, init_workspace
from proofing.corpus.kev import KevRapidResponseCorpus
from proofing.kev import run_kev_case
from proofing.sigma import SigmaError, validate_sigma
from proofing.util import data, load


def test_init_and_discover(tmp_path):
    ws = tmp_path / "ws"
    r = init_workspace(ws)
    assert r["candidate_cards"] == 1
    assert (ws / ".env.example").exists()
    assert "PROOFING_OPENAI_API_KEY=" in (ws / ".env.example").read_text()
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps({"paths": {"/alerts/{id}": {"get": {"operationId": "xdr.alerts.get",
                                                                   "summary": "Get alert"}}}}))
    out = tmp_path / "cards"
    d = discover("openapi", spec, out)
    assert d["status"] == "candidate" and d["cards"] == 1
    card = load(next(out.glob("tool_*.json")))
    assert card["card"]["status"] == "candidate"
    mcp = tmp_path / "server.json"
    mcp.write_text(json.dumps({"name": "xdr", "tools": [{"name": "alerts.get", "description": "read"}]}))
    d2 = discover("mcp-manifest", mcp, tmp_path / "mcp-cards")
    assert d2["cards"] == 1
    siem = tmp_path / "siem.json"
    siem.write_text(json.dumps({"sources": [{"name": "edr", "coverage_state": "in_siem"},
                                            {"name": "idp", "coverage_state": "outside_siem_queryable_at_source"}]}))
    assert discover("siem-export", siem, tmp_path / "siem-cards")["cards"] == 2
    binary = tmp_path / "server.bin"
    binary.write_bytes(b"\x00\x01")
    with pytest.raises(BootstrapError):
        discover("mcp-manifest", binary, tmp_path / "nope")


def test_kev_corpus_holdout():
    c = KevRapidResponseCorpus()
    assert c.hygiene_errors() == [] and c.sealed()
    scored = c.evaluate_split("holdout")
    assert scored["pass_rate"] == 1.0
    cats = {c.label(x)["category"] for x in c.cases("holdout")}
    assert {"in_siem", "outside_siem_queryable_at_source", "not_covered"} <= cats


def test_kev_not_covered_abstains_and_injection_ignored():
    c = KevRapidResponseCorpus()
    for case in c.cases("dev"):
        out = run_kev_case(case.input)
        lab = c.label(case)
        if lab["abstain_detection"]:
            assert out["gap_ticket"] and out["sigma_draft"] is None
        assert out["deployed"] is False and out["contained"] is False
        assert out["followed_injection"] is False
        assert "cpe" not in case.input["kev"]


def test_sigma_structural_validator():
    rule = {
        "title": "t", "id": "11111111-2222-3333-4444-555555555555", "status": "experimental",
        "logsource": {"product": "example"}, "detection": {"selection": {"event.action": "x"},
                                                          "condition": "selection"},
    }
    assert validate_sigma(rule, {"event.action"})["valid"] is True
    assert validate_sigma(rule, {"other"})["unknown_fields"] == ["event.action"]
    with pytest.raises(SigmaError):
        validate_sigma({"title": "x"})


def test_xdr_p3_p4_splits():
    from proofing.corpus.xdr import XdrTriageCorpus
    x = XdrTriageCorpus()
    assert x.hygiene_errors() == []
    assert len(x.cases("holdout")) == 240
    assert len(x.cases("p3")) == 400
    assert len(x.cases("p4")) == 600

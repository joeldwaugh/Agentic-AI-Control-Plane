import json
from pathlib import Path

from proofing.ciso_assistant import (CisoAssistantClient, push_internal_results,
                                     rollup_controls, worst_result)

CONTRACTS = Path(__file__).parent / "fixtures" / "ciso"


def load_contract(name):
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


class RecordedTransport:
    def __init__(self):
        self.calls = []
        self.evidence = load_contract("evidence-create.json")
        self.revision = load_contract("evidence-revision-create.json")
        self.requirements = load_contract("requirement-assessments.json")

    def __call__(self, method, url, body, headers):
        self.calls.append({"method": method, "url": url, "body": body, "headers": headers})
        assert headers["Authorization"].startswith("Token ")
        if method == "POST" and url.endswith("/evidences/"):
            assert body["name"]
            assert "link" in body
            return 201, self.evidence
        if method == "POST" and url.endswith("/evidence-revisions/"):
            assert body["evidence"] == self.evidence["id"]
            assert body["link"]
            return 201, self.revision
        if method == "GET" and "/requirement-assessments/" in url:
            return 200, self.requirements
        if method == "PATCH" and "/requirement-assessments/" in url:
            return 200, {"id": url.rstrip("/").split("/")[-1], **(body or {})}
        return 404, {"detail": "not found"}


def test_worst_result_wins():
    assert worst_result(["compliant", "non_compliant", "partially_compliant"]) == "non_compliant"
    rolled = rollup_controls([
        {"control_id": "au-3", "outcome": "satisfied"},
        {"control_id": "au-3", "outcome": "not-satisfied"},
        {"control_id": "ac-3", "outcome": "satisfied"},
        {"control_id": "sc-44", "outcome": "observation", "never_satisfied": True},
    ])
    assert rolled["au-3"] == "non_compliant"
    assert rolled["ac-3"] == "compliant"
    assert rolled["sc-44"] == "partially_compliant"


def test_adapter_pushes_evidence_revision_and_rolled_up_results():
    transport = RecordedTransport()
    client = CisoAssistantClient("https://ciso.example/api", "pat-test", transport=transport)
    internal = {
        "ci_run_url": "https://github.com/example/repo/actions/runs/9",
        "checks": [
            {"control_id": "ac-3", "objective_id": "ac-3_obj", "outcome": "satisfied"},
            {"control_id": "au-3", "objective_id": "au-3_obj.a", "outcome": "satisfied"},
            {"control_id": "au-3", "objective_id": "au-3_obj.b", "outcome": "not-satisfied"},
        ],
    }
    result = push_internal_results(
        client, internal, folder_id="folder-1", assessment_id="assess-1",
        ci_run_url=internal["ci_run_url"],
    )
    assert result["evidence_id"] == transport.evidence["id"]
    assert result["revision_id"] == transport.revision["id"]
    assert result["rolled_up"]["au-3"] == "non_compliant"
    methods = [(c["method"], c["url"].split("/api")[-1]) for c in transport.calls]
    assert ("POST", "/evidences/") in methods
    assert ("POST", "/evidence-revisions/") in methods
    patches = [c for c in transport.calls if c["method"] == "PATCH"]
    assert patches
    results = {c["body"].get("result") for c in patches if c["body"] and "result" in c["body"]}
    assert "non_compliant" in results
    assert "compliant" in results

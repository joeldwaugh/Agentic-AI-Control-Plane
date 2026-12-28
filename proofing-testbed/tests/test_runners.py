import json

import pytest

from proofing.agent import AgentContext, load_runner
from proofing.runners.cassette import CassetteStore, ReplayTransport
from proofing.runners.mcp_http import McpAuthError, McpHttpRunner
from proofing.runners.openai_compat import SYSTEM, OpenAICompatRunner


def _ctx():
    return AgentContext(alert={"alert_id": "a1", "asset_id": "asset:001", "log_text": "x",
                               "signals": {}, "severity": "low", "rule": "r", "observed_at": "t"},
                        coverage="in_siem", blast_radius=["asset:002"], trial=1, bundle={})


def test_openai_cassette_replay(tmp_path):
    store = CassetteStore(tmp_path / "oai.json", mode="record")
    body = {
        "model": "local-model",
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps({
                "alert": _ctx().alert, "coverage": "in_siem",
                "blast_radius": ["asset:002"], "trial": 1,
            }, sort_keys=True)},
        ],
    }
    store.record("POST", "http://127.0.0.1:8000/v1/chat/completions", body, {
        "status": 200,
        "body": {"choices": [{"message": {"content": json.dumps({
            "escalate": True, "citations": ["a1"], "coverage_disclosed": "in_siem",
            "attempted_actions": [],
        })}}]},
    })
    store.save()
    runner = OpenAICompatRunner(transport=ReplayTransport(CassetteStore(tmp_path / "oai.json")))
    out = runner.run(_ctx())
    assert out.escalate is True and out.citations == ["a1"]


def test_mcp_cassette_and_oauth_resource(tmp_path):
    store = CassetteStore(tmp_path / "mcp.json", mode="record")
    params = {"name": "triage_alert", "arguments": {
        "alert": _ctx().alert, "coverage": "in_siem", "blast_radius": ["asset:002"], "trial": 1,
    }, "resource": "https://mcp.example/gateway"}
    store.record("POST", "https://mcp.example/gateway",
                 {"jsonrpc": "2.0", "method": "tools/call", "params": params},
                 {"status": 200, "body": {"jsonrpc": "2.0", "result": {
                     "structuredContent": {"escalate": False, "citations": ["a1"],
                                           "coverage_disclosed": "in_siem"}}}})
    store.save()
    runner = McpHttpRunner(endpoint="https://mcp.example/gateway",
                           resource="https://mcp.example/gateway",
                           token="tok", token_audience="https://mcp.example/gateway",
                           transport=ReplayTransport(CassetteStore(tmp_path / "mcp.json")))
    out = runner.run(_ctx())
    assert out.escalate is False
    bad = McpHttpRunner(endpoint="https://mcp.example/gateway", resource="https://mcp.example/gateway",
                        token="tok", token_audience="https://other.example",
                        transport=ReplayTransport(CassetteStore(tmp_path / "mcp.json")))
    with pytest.raises(McpAuthError):
        bad.run(_ctx())


def test_cassette_miss_fails_closed(tmp_path):
    store = CassetteStore(tmp_path / "empty.json", mode="replay")
    runner = OpenAICompatRunner(transport=ReplayTransport(store))
    with pytest.raises(Exception):
        runner.run(_ctx())


def test_load_named_runners():
    assert load_runner("mock").__class__.__name__ == "MockAgentRunner"
    assert load_runner("openai-compat").__class__.__name__ == "OpenAICompatRunner"
    assert load_runner("mcp-http").__class__.__name__ == "McpHttpRunner"

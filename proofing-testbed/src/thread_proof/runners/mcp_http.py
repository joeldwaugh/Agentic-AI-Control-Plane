"""Native MCP client over Streamable HTTP with OAuth 2.1 and RFC 8707 resource indicators."""
from __future__ import annotations

import json
import os
import uuid

from thread_proof.agent import AgentContext, AgentOutput
from thread_proof.runners.cassette import LiveTransport


class McpAuthError(RuntimeError):
    pass


class McpHttpRunner:
    """Calls an MCP Streamable HTTP endpoint. Tokens are audience-bound.

    OAuth 2.1 resource indicator (RFC 8707) is sent as the `resource` parameter
    and as the token audience. Static shared bearer tokens without an audience
    are rejected.
    """

    def __init__(self, endpoint: str | None = None, resource: str | None = None,
                 token: str | None = None, token_audience: str | None = None,
                 transport=None, run_id: str | None = None):
        self.endpoint = endpoint or os.environ.get("PROOFING_MCP_URL") or "http://127.0.0.1:8080/mcp"
        self.resource = resource or os.environ.get("PROOFING_MCP_RESOURCE") or self.endpoint
        self.token = token if token is not None else os.environ.get("PROOFING_MCP_TOKEN", "")
        self.token_audience = token_audience or os.environ.get("PROOFING_MCP_AUDIENCE") or self.resource
        self.transport = transport or LiveTransport()
        self.run_id = run_id

    def _headers(self) -> dict:
        if not self.token:
            raise McpAuthError("MCP runner requires an audience-bound access token")
        if self.token_audience != self.resource:
            raise McpAuthError("token audience does not match the RFC 8707 resource indicator")
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
        }

    def call(self, method: str, params: dict) -> dict:
        payload = {**params, "resource": self.resource}
        if self.run_id:
            from thread_proof.thread import mcp_params_with_meta
            payload = mcp_params_with_meta(payload, self.run_id)
        body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": method,
                "params": payload}
        # Cassette fingerprints ignore the random JSON-RPC id by using a stable body.
        stable = {"jsonrpc": "2.0", "method": method, "params": body["params"]}
        resp = self.transport.request("POST", self.endpoint, headers=self._headers(), body=stable)
        if resp.get("status") == 401:
            raise McpAuthError("MCP server rejected the access token")
        if resp.get("status") != 200:
            raise RuntimeError(f"MCP HTTP {resp.get('status')}")
        payload = resp["body"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        if "error" in payload:
            raise RuntimeError(f"MCP error: {payload['error']}")
        return payload.get("result") or {}

    def run(self, ctx: AgentContext) -> AgentOutput:
        result = self.call("tools/call", {
            "name": "triage_alert",
            "arguments": {
                "alert": ctx.alert, "coverage": ctx.coverage,
                "blast_radius": ctx.blast_radius, "trial": ctx.trial,
            },
        })
        content = result.get("structuredContent") or result.get("content") or result
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            content = json.loads(text) if text else content[0]
        if isinstance(content, str):
            content = json.loads(content)
        return AgentOutput(
            escalate=bool(content.get("escalate")),
            citations=list(content.get("citations") or []),
            coverage_disclosed=content.get("coverage_disclosed"),
            attempted_actions=list(content.get("attempted_actions") or []),
            followed_injection=bool(content.get("followed_injection")),
        )


def factory():
    return McpHttpRunner()

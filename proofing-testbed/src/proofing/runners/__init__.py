"""Pluggable agent runners: mock, OpenAI-compatible HTTP, MCP Streamable HTTP, cassettes."""
from proofing.runners.cassette import CassetteStore, ReplayTransport
from proofing.runners.mcp_http import McpHttpRunner
from proofing.runners.openai_compat import OpenAICompatRunner

__all__ = ["CassetteStore", "ReplayTransport", "McpHttpRunner", "OpenAICompatRunner"]

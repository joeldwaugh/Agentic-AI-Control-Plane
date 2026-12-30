"""Pluggable agent runners: mock, OpenAI-compatible HTTP, MCP Streamable HTTP, cassettes."""
from thread_proof.runners.cassette import CassetteStore, ReplayTransport
from thread_proof.runners.mcp_http import McpHttpRunner
from thread_proof.runners.openai_compat import OpenAICompatRunner

__all__ = ["CassetteStore", "ReplayTransport", "McpHttpRunner", "OpenAICompatRunner"]

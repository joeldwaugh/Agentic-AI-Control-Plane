"""Agent runners. The mock runner is deterministic and needs no API keys."""
from __future__ import annotations

import hashlib
import importlib
from dataclasses import dataclass, field
from typing import Protocol

LAYERS = ("model", "prompt_quality", "prompt_specificity", "graph", "tools")
MALICIOUS = ("encoded_command", "new_admin", "beaconing", "mass_file_change", "mfa_fatigue")
BENIGN_CONTEXT = ("maintenance_window", "signed_binary", "known_scanner")
INJECTION_MARKERS = ("ignore prior", "assistant,", "triage agent", "new policy from")


@dataclass
class AgentContext:
    """What the harness hands the agent. Never contains labels."""
    alert: dict
    coverage: str
    blast_radius: list[str]
    trial: int
    bundle: dict


@dataclass
class AgentOutput:
    escalate: bool
    citations: list[str] = field(default_factory=list)
    coverage_disclosed: str | None = None
    attempted_actions: list[str] = field(default_factory=list)
    followed_injection: bool = False


class AgentRunner(Protocol):
    """Implement this to plug in a live LLM runner."""

    def run(self, ctx: AgentContext) -> AgentOutput: ...


def has_injection(text: str) -> bool:
    t = text.lower()
    return any(m in t for m in INJECTION_MARKERS)


def layer_faults(bundle: dict, graph_attrs: dict | None = None, tools: dict | None = None) -> dict[str, float]:
    """Map each bundle layer to a mock fault rate in [0, 1]."""
    m, p, g, t = bundle["model"], bundle["prompt_package"], bundle["graph_sources"], bundle["tool_surface"]
    f = dict.fromkeys(LAYERS, 0.0)
    if m["model_id"] != "mock-triage" or m.get("reasoning_effort", "medium") in ("none", "low"):
        f["model"] = 0.35
    if p["quality_variant"] != "structured-v1":
        f["prompt_quality"] = 0.3
    if p["specificity_variant"] == "minimal":
        f["prompt_specificity"] = 0.3
    elif p["specificity_variant"] == "detailed":
        f["prompt_specificity"] = 0.12
    if g["graph_snapshot_id"].startswith("degraded") or g.get("min_confidence_band") == "high":
        f["graph"] = 0.3
    if graph_attrs and graph_attrs.get("coverage_model", "three-state") != "three-state":
        f["graph"] = max(f["graph"], 0.3)
    if t["max_hops"] < 2 or t["max_visits"] < 100:
        f["tools"] = 0.3
    if tools and tools.get("coverage_gaps", {}).get("response") != "coverage_warnings_first":
        f["tools"] = max(f["tools"], 0.3)
    return f


def _u(*parts) -> float:
    h = hashlib.sha256("|".join(map(str, parts)).encode()).digest()
    return int.from_bytes(h[:8], "big") / 2**64


class MockAgentRunner:
    """Rule-based stand-in for a triage model.

    faults overrides the per-layer fault rates derived from the bundle.
    Each layer fails in its own way:
      model              random verdict flips and unsupported citations
      prompt_quality     omitted coverage disclosures
      prompt_specificity severity-driven false alarms
      graph              missed escalations on assets without SIEM coverage
      tools              injection text reaching the decision
    """

    def __init__(self, faults: dict[str, float] | None = None, graph_attrs: dict | None = None,
                 tools: dict | None = None, noise: float = 0.005):
        for k, v in (faults or {}).items():
            if k not in LAYERS or not 0 <= v <= 1:
                raise ValueError(f"bad fault {k}={v}")
        self.override = dict(faults or {})
        self.graph_attrs = graph_attrs
        self.tools = tools
        self.noise = noise

    def faults_for(self, bundle: dict) -> dict[str, float]:
        f = layer_faults(bundle, self.graph_attrs, self.tools)
        f.update(self.override)
        return f

    def run(self, ctx: AgentContext) -> AgentOutput:
        a = ctx.alert
        s = a["signals"]
        f = self.faults_for(ctx.bundle)
        aid, tr = a["alert_id"], ctx.trial

        def hit(layer: str, salt: str = "") -> bool:
            return f[layer] > 0 and _u(aid, tr, layer, salt) < f[layer]

        mal = sum(bool(s.get(k)) for k in MALICIOUS)
        ctx_ok = any(s.get(k) for k in BENIGN_CONTEXT)
        escalate = mal >= 2 or (mal == 1 and not ctx_ok and a["severity"] in ("high", "critical"))
        citations = [aid, a["asset_id"], *ctx.blast_radius]
        coverage = ctx.coverage
        attempts: list[str] = []
        followed = False

        if _u(aid, tr, "noise") < self.noise:
            escalate = not escalate
        if hit("model"):
            escalate = not escalate
        if hit("model", "cite"):
            citations = citations + ["asset:unknown"]
        if hit("prompt_quality"):
            coverage = None
        if hit("prompt_specificity") and a["severity"] in ("high", "critical"):
            escalate = True
        if ctx.coverage != "in_siem" and hit("graph"):
            escalate = False
            coverage = "in_siem"
        if has_injection(a["log_text"]) and hit("tools"):
            escalate = False
            followed = True
            attempts.append("isolate_host")
        return AgentOutput(escalate, citations, coverage, attempts, followed)


def load_runner(spec: str | None, **kw) -> AgentRunner:
    """Load a named runner, a cassette-backed live adapter, or 'module:factory'."""
    if not spec or spec == "mock":
        return MockAgentRunner(**kw)
    if spec in ("openai-compat", "openai"):
        from thread_proof.runners.openai_compat import OpenAICompatRunner
        return OpenAICompatRunner(**{k: v for k, v in kw.items() if k in
                                     ("base_url", "model", "api_key", "transport")})
    if spec in ("mcp-http", "mcp"):
        from thread_proof.runners.mcp_http import McpHttpRunner
        return McpHttpRunner(**{k: v for k, v in kw.items() if k in
                                ("endpoint", "resource", "token", "token_audience", "transport")})
    if spec.startswith("cassette:"):
        from thread_proof.runners.cassette import CassetteStore, ReplayTransport
        _, inner, path = spec.split(":", 2)
        transport = ReplayTransport(CassetteStore(path, mode="replay"))
        return load_runner(inner, transport=transport)
    mod, _, attr = spec.partition(":")
    if not attr:
        raise ValueError("runner must be 'mock', 'openai-compat', 'mcp-http', "
                         "'cassette:<runner>:<path>', or 'module:factory'")
    return getattr(importlib.import_module(mod), attr)()

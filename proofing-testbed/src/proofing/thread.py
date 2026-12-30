"""THREAD workflow identity: mint, propagate, and correlate.

The workflow ID is a random 128-bit value minted once at the origin request.
The trusted copy lives in the signed delegation token. W3C Baggage and MCP
`params._meta` carry the same value only for correlation. Spans use the CoSAI
attribute name `gen_ai.run.id`. Custom THREAD fields sit in the vendor-neutral
`thread.*` namespace.

Conversation ID and workflow ID are many-to-many. One conversation can start
several workflows; one workflow can span several conversations or none.

Runtime profile and depth come from config (`THREAD_PROFILE`,
`THREAD_MAX_DELEGATION_DEPTH`). Missing or unknown values fall back to
production-safe defaults: profile `production`, depth 8.
"""
from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field

RUN_ID_ATTR = "gen_ai.run.id"
PARENT_RUN_ID_ATTR = "thread.run.parent_id"
CORRELATION_QUALITY_ATTR = "thread.correlation.quality"
BAGGAGE_KEY = "gen_ai.run.id"
MCP_META_BAGGAGE = "baggage"
WORKFLOW_ID_RE = re.compile(r"^[a-f0-9]{32}$")
MAX_DELEGATION_DEPTH = 8
DEFAULT_THREAD_PROFILE = "production"
THREAD_PROFILES = ("production", "dev", "test", "legacy")
FLAG_MISMATCH_PROFILES = frozenset({"dev", "test"})

# Vendor-neutral claim names bound into signed tokens. Not OTel attributes.
# `thread.run_id` is provisional. Revisit it if production needs a registered
# claim URI.
TOKEN_RUN_ID_CLAIM = "thread.run_id"
TOKEN_PARENT_RUN_ID_CLAIM = "thread.parent_run_id"
TOKEN_TXN_CLAIM = "txn"


def configured_thread_profile(value: str | None = None) -> str:
    """Return an explicit THREAD profile. Unknown values become production."""
    raw = value if value is not None else os.environ.get("THREAD_PROFILE", DEFAULT_THREAD_PROFILE)
    if not isinstance(raw, str):
        return DEFAULT_THREAD_PROFILE
    profile = raw.strip().lower()
    return profile if profile in THREAD_PROFILES else DEFAULT_THREAD_PROFILE


def configured_max_delegation_depth(value: object | None = None) -> int:
    """Return the configured depth limit. Invalid values keep the default of 8."""
    raw = value if value is not None else os.environ.get("THREAD_MAX_DELEGATION_DEPTH", MAX_DELEGATION_DEPTH)
    try:
        depth = int(raw)
    except (TypeError, ValueError):
        return MAX_DELEGATION_DEPTH
    return depth if depth >= 1 else MAX_DELEGATION_DEPTH


def flags_baggage_mismatch(profile: str) -> bool:
    return configured_thread_profile(profile) in FLAG_MISMATCH_PROFILES


def mint_workflow_id() -> str:
    """Return a random 128-bit workflow ID with no embedded meaning."""
    return secrets.token_hex(16)


def valid_workflow_id(value: object) -> bool:
    return isinstance(value, str) and WORKFLOW_ID_RE.fullmatch(value) is not None


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def baggage_header(workflow_id: str, extra: dict[str, str] | None = None) -> str:
    """W3C Baggage carrying the run ID for correlation only."""
    parts = [f"{BAGGAGE_KEY}={workflow_id}"]
    for k, v in (extra or {}).items():
        parts.append(f"{k}={v}")
    return ",".join(parts)


def parse_baggage(header: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not header:
        return out
    for item in header.split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        key, _, rest = item.partition("=")
        value = rest.split(";", 1)[0]
        out[key.strip()] = value.strip()
    return out


def baggage_run_id(header: str | None) -> str:
    return parse_baggage(header).get(BAGGAGE_KEY, "")


def mcp_params_with_meta(params: dict, workflow_id: str, baggage: str | None = None) -> dict:
    """Copy MCP params and place W3C Baggage in params._meta (correlation only)."""
    out = dict(params)
    meta = dict(out.get("_meta") or {})
    meta[MCP_META_BAGGAGE] = baggage or baggage_header(workflow_id)
    meta[RUN_ID_ATTR] = workflow_id
    out["_meta"] = meta
    return out


def mcp_meta_run_id(params: dict | None) -> str:
    meta = (params or {}).get("_meta") or {}
    if isinstance(meta.get(RUN_ID_ATTR), str) and meta[RUN_ID_ATTR]:
        return meta[RUN_ID_ATTR]
    return baggage_run_id(meta.get(MCP_META_BAGGAGE) if isinstance(meta.get(MCP_META_BAGGAGE), str) else None)


def strip_baggage_for_external(headers: dict[str, str]) -> dict[str, str]:
    """Remove correlation baggage before a call leaves the trust boundary."""
    return {k: v for k, v in headers.items() if k.lower() != "baggage"}


def span_attributes(workflow_id: str, *, parent_workflow_id: str = "",
                    conversation_id: str = "", correlation_quality: str = "bound") -> dict:
    attrs = {RUN_ID_ATTR: workflow_id, CORRELATION_QUALITY_ATTR: correlation_quality}
    if parent_workflow_id:
        attrs[PARENT_RUN_ID_ATTR] = parent_workflow_id
    if conversation_id:
        attrs["gen_ai.conversation.id"] = conversation_id
    return attrs


@dataclass
class WorkflowRecord:
    workflow_id: str
    root_principal: str
    trigger: str
    purpose: str
    state: str = "open"
    parent_workflow_id: str = ""
    conversation_ids: list[str] = field(default_factory=list)
    traces: list[str] = field(default_factory=list)
    approvals: list[dict] = field(default_factory=list)
    correlation_quality: str = "bound"


class WorkflowStore:
    """In-memory workflow records keyed by the immutable run ID."""

    def __init__(self):
        self._rows: dict[str, WorkflowRecord] = {}
        self._links: list[tuple[str, str]] = []  # (conversation_id, workflow_id)

    def mint(self, *, principal: str, trigger: str, purpose: str,
             parent_workflow_id: str = "", conversation_id: str = "",
             correlation_quality: str = "bound") -> WorkflowRecord:
        wid = mint_workflow_id()
        rec = WorkflowRecord(
            workflow_id=wid, root_principal=principal, trigger=trigger, purpose=purpose,
            parent_workflow_id=parent_workflow_id, correlation_quality=correlation_quality,
        )
        if conversation_id:
            rec.conversation_ids.append(conversation_id)
            self._links.append((conversation_id, wid))
        self._rows[wid] = rec
        return rec

    def get(self, workflow_id: str) -> WorkflowRecord | None:
        return self._rows.get(workflow_id)

    def require(self, workflow_id: str) -> WorkflowRecord:
        rec = self.get(workflow_id)
        if rec is None:
            raise KeyError(f"unknown workflow {workflow_id}")
        if rec.state in {"cancelled", "revoked", "expired"}:
            raise PermissionError(f"workflow {workflow_id} is {rec.state}")
        return rec

    def bind_conversation(self, workflow_id: str, conversation_id: str) -> None:
        rec = self.require(workflow_id)
        if conversation_id not in rec.conversation_ids:
            rec.conversation_ids.append(conversation_id)
            self._links.append((conversation_id, workflow_id))

    def add_trace(self, workflow_id: str, trace_id: str) -> None:
        rec = self.require(workflow_id)
        if trace_id not in rec.traces:
            rec.traces.append(trace_id)

    def record_approval(self, workflow_id: str, approval: dict) -> None:
        rec = self.require(workflow_id)
        rec.approvals.append(dict(approval))

    def approval_for(self, workflow_id: str) -> dict | None:
        rec = self.get(workflow_id)
        if not rec or not rec.approvals:
            return None
        return rec.approvals[-1]

    def revoke(self, workflow_id: str) -> list[str]:
        """Revoke a workflow and every descendant. Returns revoked IDs."""
        revoked = []
        stack = [workflow_id]
        while stack:
            current = stack.pop()
            rec = self._rows.get(current)
            if rec is None or rec.state == "revoked":
                continue
            rec.state = "revoked"
            revoked.append(current)
            stack.extend(r.workflow_id for r in self._rows.values()
                         if r.parent_workflow_id == current)
        return revoked

    def close(self, workflow_id: str) -> None:
        self.require(workflow_id).state = "closed"

    def links(self) -> list[tuple[str, str]]:
        return list(self._links)


def correlate_saas(*, conversation_id: str = "", plan_id: str = "",
                   shared_run_id: str = "", user: str = "", client: str = "",
                   tool: str = "", observed_at: str = "",
                   store: WorkflowStore | None = None,
                   principal: str = "saas") -> dict:
    """Assign a workflow ID to a SaaS-hosted event (Holdthread 4.7).

    Quality is `bound` when a trusted token copy exists, `shared_id` when a
    platform identifier is reused, and `inferred` when the join is heuristic.
    """
    store = store or WorkflowStore()
    if valid_workflow_id(shared_run_id) and store.get(shared_run_id):
        rec = store.require(shared_run_id)
        quality = "bound" if rec.correlation_quality == "bound" else rec.correlation_quality
        if conversation_id:
            store.bind_conversation(rec.workflow_id, conversation_id)
        return {"workflow_id": rec.workflow_id, "quality": quality, "rule": "existing"}
    if conversation_id or plan_id:
        seed = conversation_id or plan_id
        for conv, wid in store.links():
            if conv == seed:
                return {"workflow_id": wid, "quality": "shared_id",
                        "rule": "conversationId" if conversation_id else "planId"}
        rec = store.mint(principal=principal, trigger="saas", purpose=tool or "saas-event",
                         conversation_id=seed, correlation_quality="shared_id")
        return {"workflow_id": rec.workflow_id, "quality": "shared_id",
                "rule": "conversationId" if conversation_id else "planId"}
    rec = store.mint(principal=principal or user or "saas", trigger="saas",
                     purpose=f"{user}|{client}|{tool}|{observed_at}",
                     correlation_quality="inferred")
    return {"workflow_id": rec.workflow_id, "quality": "inferred",
            "rule": "user+client+tool+time"}


def env_run_id() -> str:
    value = os.environ.get("THREAD_RUN_ID", "")
    return value if valid_workflow_id(value) else ""

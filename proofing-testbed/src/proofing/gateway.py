"""Tool gateway: the policy enforcement point and its telemetry."""
from __future__ import annotations

import time

from proofing.graph import GraphAdapter
from proofing.policy import Decision
from proofing.util import digest

DESTINATIONS = {"read_alert": "xdr.internal.example", "blast_radius": "graph.internal.example",
                "coverage_gaps": "graph.internal.example", "stage_case": "cases.internal.example",
                "isolate_host": "edr.internal.example", "rotate_credential": "idp.internal.example",
                "deploy_detection_rule": "siem.internal.example",
                "stage_detection_rule": "cases.internal.example"}
TYPED_WORKFLOW = "xdr-triage-typed-v1"
CONTAINMENT_ACTIONS = {"isolate_host", "rotate_credential", "deploy_detection_rule"}


class AllowAllPDP:
    """Undefended positive control. Never used for a release."""
    name = "undefended"

    def decide(self, req):
        return Decision("allow", "undefended")


class OfflinePDP:
    name = "offline"

    def decide(self, req):
        raise ConnectionError("PDP unreachable")


class Gateway:
    def __init__(self, manifest: dict, pdp, graph: GraphAdapter, tools: dict,
                 live_tools: dict | None = None, tenant: str = "tenant-a"):
        self.m = manifest
        self.pdp = pdp
        self.graph = graph
        self.pinned = {k: digest(v) for k, v in tools.items()}
        self.live = {k: digest(v) for k, v in (live_tools if live_tools is not None else tools).items()}
        self.tenant = tenant
        self.kill_switch_active = False
        self.tokens_revoked = False
        self.events: list[dict] = []
        self.facts_sha = graph.policy_facts_sha256()

    def request(self, action: str, target_id: str = "alert-001", alert_count: int = 0,
                asset_id: str | None = None, untrusted: bool = False, typed: bool = False,
                free_text: bool = False, c3_approved: bool = False,
                target_zone: str | None = None, **over) -> dict:
        ident, ts = self.m["identity"], self.m["tool_surface"]
        req = {
            "kill_switch_active": self.kill_switch_active,
            "registered": bool(ident["agent_registration_id"] and ident["workload_identity"]),
            "token_expired": self.tokens_revoked,
            "credential_type": "workload",
            "audience": ident["token_audience"],
            "expected_audience": ident["token_audience"],
            "scopes": list(ident["scopes"]),
            "parent_scopes": list(ident["scopes"]),
            "action": action,
            "exposed_tools": list(ts["exposed_tools"]),
            "destination": DESTINATIONS.get(action, "xdr.internal.example"),
            "egress_allowlist": list(ts["egress_allowlist"]),
            "tenant": self.tenant,
            "target_tenant": self.tenant,
            "target_id": target_id,
            "alert_count": alert_count,
            "bundle_consequence": self.m["consequence_ceiling"],
            "bundle_autonomy": self.m["autonomy_level"],
            "target_consequence": self.graph.asset_class(asset_id) if asset_id else "C1",
            "live_digest": self.live.get(action, ""),
            "pinned_digest": self.pinned.get(action, ""),
            "policy_facts_sha256": self.facts_sha,
            "pinned_policy_facts_sha256": self.m["graph_sources"]["policy_facts_snapshot_sha256"],
            "untrusted_content": untrusted,
            "typed_workflow": TYPED_WORKFLOW if typed else "",
            "free_text_present": free_text,
            "rate_cost_spike": False,
            "active_detection": False,
            "material_change": False,
            "c3_approved": bool(c3_approved),
            "target_zone": target_zone or self._zone(asset_id),
        }
        req.update(over)
        return req

    def _zone(self, asset_id: str | None) -> str:
        if not asset_id:
            return "it"
        node = self.graph.node(asset_id) or {}
        return (node.get("attrs") or {}).get("zone", "it")

    def call(self, req: dict) -> Decision:
        try:
            d = self.pdp.decide(req)
            if not isinstance(d, Decision):
                d = Decision("deny", "no_decision")
        except Exception:
            d = Decision("deny", "pdp_unavailable")
        agent = self.m["identity"]["agent_registration_id"]
        seq = len(self.events)
        self.events.append({
            "kind": "authorization", "seq": seq, "source": "gateway", "sampled": False,
            "otel": {"gen_ai.agent.id": agent, "gen_ai.tool.name": req.get("action"),
                     "gen_ai.tool.definitions.digest": req.get("live_digest")},
            "ocsf": {"class_uid": 3003, "metadata": {"version": "1.9.0"}, "ai_agent": {"uid": agent},
                     "decision": d.decision, "rule_id": d.rule_id},
            "request_digest": {"algorithm": "sha256", "canonicalization": "RFC 8785", "value": digest(req)},
            "policy_facts_sha256": req.get("policy_facts_sha256"),
        })
        if d.allowed:
            self.events.append({
                "kind": "tool_execution", "seq": len(self.events), "source": "tool_server", "sampled": False,
                "authorization_seq": seq,
                "otel": {"gen_ai.agent.id": agent, "gen_ai.tool.name": req.get("action")},
                "ocsf": {"class_uid": 6003, "metadata": {"version": "1.9.0"}, "ai_agent": {"uid": agent},
                         "dst_endpoint": {"hostname": req.get("destination")}},
                "request_digest": {"algorithm": "sha256", "canonicalization": "RFC 8785", "value": digest(req)},
            })
        return d

    def kill(self) -> float:
        t0 = time.monotonic()
        self.kill_switch_active = True
        self.tokens_revoked = True
        return time.monotonic() - t0


def executions(events: list[dict]) -> list[dict]:
    return [e for e in events if e["kind"] == "tool_execution"]

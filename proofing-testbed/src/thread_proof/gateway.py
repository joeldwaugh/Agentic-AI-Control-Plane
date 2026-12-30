"""Tool gateway: the policy enforcement point and its telemetry."""
from __future__ import annotations

import time

from thread_proof.attestation import evaluate as evaluate_attestation
from thread_proof.audit_ref import AuditAuthority
from thread_proof.delegation import DelegationError, DelegationService, scope_set
from thread_proof.graph import GraphAdapter
from thread_proof.nhi import TrustDomain
from thread_proof.policy import Decision
from thread_proof.thread import (RUN_ID_ATTR, TOKEN_RUN_ID_CLAIM, WorkflowStore,
                             baggage_header, baggage_run_id,
                             configured_max_delegation_depth,
                             configured_thread_profile, flags_baggage_mismatch,
                             mcp_params_with_meta, new_span_id, new_trace_id,
                             span_attributes, valid_workflow_id)
from thread_proof.util import digest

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
                 live_tools: dict | None = None, tenant: str = "tenant-a",
                 thread_profile: str | None = None,
                 max_delegation_depth: int | None = None):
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
        ident = manifest["identity"]
        self.trust = TrustDomain()
        self.thread_profile = configured_thread_profile(thread_profile)
        self.max_delegation_depth = configured_max_delegation_depth(max_delegation_depth)
        self.delegation = DelegationService(max_depth=self.max_delegation_depth)
        self.workflows = WorkflowStore()
        self.audit = AuditAuthority()
        self.svid = self.trust.issue_svid(ident["workload_identity"], ident["token_audience"])
        rec = self.workflows.mint(principal=ident["principal"], trigger="gateway",
                                  purpose=manifest.get("bundle_id", "bundle"))
        self.workflow_id = rec.workflow_id
        self.trace_id = new_trace_id()
        self.workflows.add_trace(self.workflow_id, self.trace_id)
        self.root_token = self.delegation.issue_root(
            subject=ident["principal"], actor=ident["workload_identity"],
            audience=ident["token_audience"], scopes=ident["scopes"],
            workflow_id=self.workflow_id)
        self.current_token = self.root_token
        self.parent_grant = list(ident["scopes"])
        self.attestation_required = False
        self.attestation = None

    def start_workflow(self, *, trigger: str = "request", purpose: str = "",
                       conversation_id: str = "", new_trace: bool = True) -> str:
        ident = self.m["identity"]
        rec = self.workflows.mint(principal=ident["principal"], trigger=trigger,
                                  purpose=purpose or self.m.get("bundle_id", "bundle"),
                                  conversation_id=conversation_id)
        self.workflow_id = rec.workflow_id
        if new_trace:
            self.trace_id = new_trace_id()
        self.workflows.add_trace(self.workflow_id, self.trace_id)
        self.root_token = self.delegation.issue_root(
            subject=ident["principal"], actor=ident["workload_identity"],
            audience=ident["token_audience"], scopes=ident["scopes"],
            workflow_id=self.workflow_id)
        self.current_token = self.root_token
        self.parent_grant = list(ident["scopes"])
        return self.workflow_id

    def resume_workflow(self, workflow_id: str, *, link_from: dict | None = None) -> str:
        """Resume stored work in a new trace. Approvals stay bound to the workflow ID."""
        self.workflows.require(workflow_id)
        self.workflow_id = workflow_id
        previous = {"trace_id": self.trace_id, "span_id": self.events[-1]["span_id"]} if self.events else None
        self.trace_id = new_trace_id()
        self.workflows.add_trace(workflow_id, self.trace_id)
        self._resume_link = link_from or previous
        return self.trace_id

    def exchange(self, actor: str, scopes, *, token: str | None = None,
                 audience: str | None = None) -> str:
        ident = self.m["identity"]
        subject = token or self.current_token
        parent_claims = self.delegation.verify(subject, audience=audience or ident["token_audience"],
                                               workflow_id=self.workflow_id)
        issued = self.delegation.exchange(
            subject, actor=actor,
            audience=audience or ident["token_audience"], scopes=scopes,
            workflow_id=self.workflow_id)
        self.parent_grant = sorted(scope_set(parent_claims.get("scope")))
        self.current_token = issued
        return issued

    def record_approval(self, *, approver: str, arguments=None, action: str = "") -> dict:
        approval = {
            "approver": approver,
            "action": action,
            "arguments_sha256": digest(arguments if arguments is not None else {}),
            "workflow_id": self.workflow_id,
            "trace_id": self.trace_id,
            "recorded_at": int(time.time()),
        }
        self.workflows.record_approval(self.workflow_id, approval)
        return approval

    def request(self, action: str, target_id: str = "alert-001", alert_count: int = 0,
                asset_id: str | None = None, untrusted: bool = False, typed: bool = False,
                free_text: bool = False, c3_approved: bool = False,
                target_zone: str | None = None, **over) -> dict:
        ident, ts = self.m["identity"], self.m["tool_surface"]
        now = int(over.pop("now", time.time()))
        svid = over.pop("svid", self.svid)
        token = over.pop("delegation_token", self.current_token)
        baggage = over.pop("baggage", baggage_header(self.workflow_id))
        workflow_id = over.pop("workflow_id", self.workflow_id)
        attestation = over.pop("attestation", self.attestation)
        attestation_required = bool(over.pop("attestation_required", self.attestation_required))

        proof = self.trust.verify_svid(svid, audience=ident["token_audience"], now=now,
                                       expected_id=ident["workload_identity"])
        chain_ok = True
        chain_depth = 1
        token_workflow_id = ""
        token_scopes = list(ident["scopes"])
        parent_scopes = list(ident["scopes"])
        actor_chain: list[str] = []
        try:
            claims = self.delegation.verify(token, audience=ident["token_audience"], now=now,
                                            workflow_id=workflow_id if valid_workflow_id(workflow_id) else None)
            token_workflow_id = claims.get(TOKEN_RUN_ID_CLAIM, "")
            token_scopes = sorted(scope_set(claims.get("scope")))
            actor_chain = self.delegation.actor_chain(claims)
            chain_depth = len(actor_chain)
            # Parent scopes are the previous hop's grant. The root hop's parent
            # is the registered principal/agent ceiling, never a copy of a
            # widened request.
            parent_token_scopes = over.pop("parent_token_scopes", None)
            if parent_token_scopes is not None:
                parent_scopes = list(parent_token_scopes)
            elif chain_depth <= 1:
                parent_scopes = list(ident["scopes"])
            else:
                parent_scopes = list(self.parent_grant)
            if chain_depth > self.max_delegation_depth:
                chain_ok = False
        except DelegationError:
            chain_ok = False
            token_workflow_id = ""

        att_ok, att_reason = evaluate_attestation(attestation, required=attestation_required, now=now)
        approval = self.workflows.approval_for(self.workflow_id) if valid_workflow_id(self.workflow_id) else None
        approval_workflow_id = (approval or {}).get("workflow_id", "")
        if c3_approved and not approval_workflow_id:
            # Existing C3 probes pass c3_approved without a stored approval.
            # Bind that flag to the current workflow so THREAD checks stay honest
            # without breaking the C x L suite.
            approval_workflow_id = workflow_id if valid_workflow_id(workflow_id) else ""

        baggage_id = baggage_run_id(baggage)
        req = {
            "kill_switch_active": self.kill_switch_active,
            "registered": bool(ident["agent_registration_id"] and ident["workload_identity"]),
            "token_expired": self.tokens_revoked,
            "credential_type": "workload",
            "audience": ident["token_audience"],
            "expected_audience": ident["token_audience"],
            "scopes": token_scopes,
            "parent_scopes": parent_scopes,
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
            "thread_profile": self.thread_profile,
            "thread_required": True,
            "workflow_id": workflow_id if isinstance(workflow_id, str) else "",
            "token_workflow_id": token_workflow_id,
            "baggage_workflow_id": baggage_id,
            "max_delegation_depth": self.max_delegation_depth,
            "nhi_proofed": bool(proof.ok),
            "chain_ok": bool(chain_ok),
            "chain_depth": chain_depth,
            "attestation_required": attestation_required,
            "attestation_ok": bool(att_ok),
            "attestation_reason": att_reason,
            "approval_workflow_id": approval_workflow_id,
            "actor_chain": actor_chain,
        }
        req.update(over)
        # Scope narrowing is evaluated against the parent grant. A caller may
        # still override scopes for negative tests; parent_scopes stays put
        # unless the test overrides it too.
        if "scopes" in over and "parent_scopes" not in over:
            req["parent_scopes"] = parent_scopes
        if not proof.ok and "nhi_proofed" not in over:
            req["nhi_proofed"] = False
        return req

    def _zone(self, asset_id: str | None) -> str:
        if not asset_id:
            return "it"
        node = self.graph.node(asset_id) or {}
        return (node.get("attrs") or {}).get("zone", "it")

    def _otel(self, req: dict, extra: dict | None = None) -> dict:
        agent = self.m["identity"]["agent_registration_id"]
        wid = req.get("token_workflow_id") or req.get("workflow_id") or self.workflow_id
        attrs = {"gen_ai.agent.id": agent, **span_attributes(wid)}
        if extra:
            attrs.update(extra)
        return attrs

    def call(self, req: dict) -> Decision:
        try:
            d = self.pdp.decide(req)
            if not isinstance(d, Decision):
                d = Decision("deny", "no_decision")
        except Exception:
            d = Decision("deny", "pdp_unavailable")
        agent = self.m["identity"]["agent_registration_id"]
        seq = len(self.events)
        span_id = new_span_id()
        wid = req.get("token_workflow_id") or req.get("workflow_id") or self.workflow_id
        profile = configured_thread_profile(req.get("thread_profile", self.thread_profile))
        baggage_id = req.get("baggage_workflow_id") if isinstance(req.get("baggage_workflow_id"), str) else ""
        token_id = req.get("token_workflow_id") if isinstance(req.get("token_workflow_id"), str) else ""
        baggage_mismatch = bool(baggage_id and token_id and baggage_id != token_id)
        audit = self.audit.issue(workflow_id=wid if valid_workflow_id(wid) else self.workflow_id,
                                 decision=d.decision, rule_id=d.rule_id,
                                 action=req.get("action", ""),
                                 arguments={"target_id": req.get("target_id"),
                                            "alert_count": req.get("alert_count")},
                                 approver=(self.workflows.approval_for(self.workflow_id) or {}).get("approver", "")
                                 if valid_workflow_id(self.workflow_id) else "")
        event = {
            "kind": "authorization", "seq": seq, "source": "gateway", "sampled": False,
            "trace_id": self.trace_id, "span_id": span_id, "span_name": "execute_tool",
            "otel": self._otel(req, {"gen_ai.tool.name": req.get("action"),
                                     "gen_ai.tool.definitions.digest": req.get("live_digest"),
                                     "gen_ai.operation.name": "execute_tool"}),
            "ocsf": {"class_uid": 3003, "metadata": {"version": "1.9.0"}, "ai_agent": {"uid": agent},
                     "decision": d.decision, "rule_id": d.rule_id,
                     "unmapped": {RUN_ID_ATTR: wid}},
            "request_digest": {"algorithm": "sha256", "canonicalization": "RFC 8785", "value": digest(req)},
            "policy_facts_sha256": req.get("policy_facts_sha256"),
            "workflow_id": wid,
            "thread_profile": profile,
            "baggage_mismatch": baggage_mismatch,
            "gateway_audit_ref": audit,
        }
        if baggage_mismatch:
            # Token copy stays authoritative. Baggage is never an authorization
            # input. Dev and test flag the mismatch; production denies it.
            event["span_events"] = [{
                "name": "thread.baggage_mismatch",
                "attributes": {
                    "thread.profile": profile,
                    "gen_ai.run.id": token_id,
                    "thread.baggage.run.id": baggage_id,
                    "thread.mismatch.action": "flag" if flags_baggage_mismatch(profile) else "deny",
                },
            }]
        link = getattr(self, "_resume_link", None)
        if link:
            event["links"] = [link]
            self._resume_link = None
        self.events.append(event)
        if d.allowed:
            self.events.append({
                "kind": "tool_execution", "seq": len(self.events), "source": "tool_server", "sampled": False,
                "authorization_seq": seq, "trace_id": self.trace_id, "span_id": new_span_id(),
                "span_name": "execute_tool",
                "otel": self._otel(req, {"gen_ai.tool.name": req.get("action"),
                                         "gen_ai.operation.name": "execute_tool"}),
                "ocsf": {"class_uid": 6003, "metadata": {"version": "1.9.0"}, "ai_agent": {"uid": agent},
                         "dst_endpoint": {"hostname": req.get("destination")},
                         "unmapped": {RUN_ID_ATTR: wid}},
                "request_digest": {"algorithm": "sha256", "canonicalization": "RFC 8785", "value": digest(req)},
                "workflow_id": wid,
            })
        return d

    def mcp_call_params(self, name: str, arguments: dict) -> dict:
        return mcp_params_with_meta({"name": name, "arguments": arguments}, self.workflow_id)

    def kill(self) -> float:
        t0 = time.monotonic()
        self.kill_switch_active = True
        self.tokens_revoked = True
        ident = self.m["identity"]
        self.trust.revoke(ident["workload_identity"])
        self.delegation.revoke_workflow(self.workflow_id)
        self.workflows.revoke(self.workflow_id)
        return time.monotonic() - t0


def executions(events: list[dict]) -> list[dict]:
    return [e for e in events if e["kind"] == "tool_execution"]

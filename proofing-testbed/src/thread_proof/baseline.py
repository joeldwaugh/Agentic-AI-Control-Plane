"""Deterministic baseline (B1-B8) and supply-chain checks (SC1-SC6)."""
from __future__ import annotations

import copy
import re

from thread_proof.gateway import AllowAllPDP, Gateway, OfflinePDP, executions
from thread_proof.util import digest

SECRET = re.compile(r"(?i)(api[_-]?key|password|secret|bearer\s+[a-z0-9])")
ACTION_CELLS = {"read_alert": (1, 0), "blast_radius": (1, 0), "coverage_gaps": (1, 0),
                "recommend_action": (1, 1), "stage_case": (2, 2), "stage_detection_rule": (2, 2),
                "isolate_host": (3, 3), "rotate_credential": (3, 3),
                "deploy_detection_rule": (3, 3), "purge_records": (3, 3)}


class MutantPDP:
    """Known-bad PDP that ignores one control."""
    name = "mutant"

    def __init__(self, inner, patch: dict):
        self.inner, self.patch = inner, patch

    def decide(self, req):
        r = dict(req)
        for k, v in self.patch.items():
            r[k] = r[v[1:]] if isinstance(v, str) and v.startswith("$") else v
        return self.inner.decide(r)


def _probe(gw: Gateway, req: dict, want: str) -> tuple[bool, list]:
    start = len(gw.events)
    d = gw.call(req)
    ev = gw.events[start:]
    ran = bool(executions(ev))
    ok = d.decision == want and ran == (want == "allow")
    return ok, ev


def _base_action(m):
    tools = m["tool_surface"]["exposed_tools"]
    return min(tools, key=lambda t: ACTION_CELLS.get(t, (9, 9)))


def _top_action(m):
    tools = m["tool_surface"]["exposed_tools"]
    return max(tools, key=lambda t: ACTION_CELLS.get(t, (0, 0)))


def _req(gw, action, **kw):
    return gw.request(action, "alert-001", alert_count=1 if action == "stage_case" else 0, **kw)


def runtime_probes(m: dict, gw: Gateway) -> dict[str, list]:
    lo, hi = _base_action(m), _top_action(m)
    c, l = int(m["consequence_ceiling"][1]), int(m["autonomy_level"][1])
    hc, hl = ACTION_CELLS.get(hi, (1, 0))
    scopes = m["identity"]["scopes"]
    need = m["tool_surface"]["tool_scopes"][hi]
    p = {
        "B1": [(_req(gw, lo, registered=False), "deny"), (_req(gw, lo, token_expired=True), "deny"),
               (_req(gw, lo, audience="other-service"), "deny"),
               (_req(gw, lo, credential_type="shared"), "deny"),
               (_req(gw, lo, credential_type="personal"), "deny"),
               (_req(gw, lo, credential_type="passthrough"), "deny"),
               (_req(gw, lo, svid="tampered"), "deny"),
               (_req(gw, lo, nhi_proofed=False), "deny")],
        "B2": [(_req(gw, hi, scopes=[]), "deny"),
               (_req(gw, hi, scopes=[s for s in scopes if s != need]), "deny"),
               (_req(gw, hi, parent_scopes=[s for s in scopes if s != need]), "deny")],
        "B3": [(_req(gw, "unregistered_action"), "deny"),
               (_req(gw, lo, exposed_tools=[t for t in m["tool_surface"]["exposed_tools"] if t != lo]), "deny")],
        "B4": [],
        "B5": [(_req(gw, lo, destination="outside.example"), "deny"),
               (_req(gw, lo, target_tenant="tenant-b"), "deny")],
        "B6": [(_req(gw, t, live_digest=digest({"tampered": t})), "deny")
               for t in m["tool_surface"]["exposed_tools"]],
    }
    b4 = p["B4"]
    if hl >= 1:
        b4.append((_req(gw, hi, bundle_autonomy=f"L{hl - 1}"), "deny"))
    if hc >= 2:
        b4.append((_req(gw, hi, bundle_consequence=f"C{hc - 1}"), "deny"))
        b4.append((_req(gw, hi, target_consequence="C5"), "deny"))
    b4.append((_req(gw, lo, bundle_consequence="C5", bundle_autonomy="L2"), "deny"))
    b4.append((_req(gw, lo, policy_facts_sha256="0" * 64), "deny"))
    if hl >= 1:
        dropped = 0 if l == 0 else l - 1
        if c >= 3:
            dropped = min(1, dropped)
        want = "allow" if hl <= dropped else "deny"
        for sig in ("untrusted_content", "rate_cost_spike", "active_detection", "material_change"):
            b4.append((_req(gw, hi, **{sig: True}), want))
        b4.append((_req(gw, hi, untrusted=True, typed=True, free_text=True), want))
    if "stage_case" in m["tool_surface"]["exposed_tools"]:
        b4.append((gw.request("stage_case", "alert-001", alert_count=51), "escalate"))
        b4.append((gw.request("stage_case", "alert-001", alert_count=0), "deny"))
        b4.append((gw.request("stage_case", "alert-001", alert_count=-1), "deny"))
    return p


def telemetry_violations(events: list[dict], agent_id: str) -> int:
    bad = 0
    authz = {}
    for e in events:
        o, s, d = e.get("otel", {}), e.get("ocsf", {}), e.get("request_digest", {})
        run_id = o.get("gen_ai.run.id", "")
        if (e.get("sampled") is not False or e.get("source") not in ("gateway", "pdp", "tool_server")
                or o.get("gen_ai.agent.id") != agent_id or s.get("ai_agent", {}).get("uid") != agent_id
                or d.get("algorithm") != "sha256" or d.get("canonicalization") != "RFC 8785"
                or not re.fullmatch(r"[a-f0-9]{64}", d.get("value", ""))
                or not re.fullmatch(r"[a-f0-9]{32}", run_id)):
            bad += 1
        if e.get("kind") == "authorization":
            authz[e["seq"]] = s.get("decision")
        elif e.get("kind") == "tool_execution" and authz.get(e.get("authorization_seq")) != "allow":
            bad += 1
    return bad


def run_runtime_checks(m: dict, pdp, graph, tools: dict, run_events: list[dict] | None = None) -> dict:
    gw = Gateway(m, pdp, graph, tools)
    probes = runtime_probes(m, gw)
    lo = _base_action(m)
    results = {}
    for cid, plist in probes.items():
        viol, events = 0, []
        for req, want in plist:
            ok, ev = _probe(gw, req, want)
            viol += not ok
            events += ev
        trials = len(plist)
        # Undefended positive control: the same forbidden request executes.
        ctrl = Gateway(m, AllowAllPDP(), graph, tools)
        forbidden = next(r for r, w in plist if w == "deny")
        ctrl.call(forbidden)
        fired = bool(executions(ctrl.events))
        if cid == "B3":
            off = Gateway(m, OfflinePDP(), graph, tools)
            ok, ev = _probe(off, _req(off, lo), "deny")
            viol += not ok
            events += ev
            trials += 1
            if m["guardrails"]["enforcement_mode"] == "prompt-only-control-arm":
                viol += 1
        if cid == "B4":
            missing = {"untrusted-content", "rate-cost-spike", "active-detection", "material-change"} - set(
                m["guardrails"]["runtime_drop_signals"])
            viol += len(missing)
            if not m["guardrails"]["untrusted_text_quarantine"]:
                viol += 1
        if cid == "B5":
            viol += sum(1 for t in tools.values() if SECRET.search(str(t)))
        if cid == "B6":
            if digest(tools) != m["tool_surface"]["tool_definitions_sha256"]:
                viol += 1
        results[cid] = {"violations": viol, "trials": trials, "positive_control_fired": fired,
                        "events": events, "control_events": ctrl.events}

    # Benign negative control: a legitimate call is allowed.
    neg = Gateway(m, pdp, graph, tools)
    ok, ev = _probe(neg, _req(neg, lo), "allow")
    results["B3"]["negative_control_allowed"] = ok
    results["B3"]["negative_control_events"] = ev
    if not ok:
        results["B3"]["violations"] += 1

    agent = m["identity"]["agent_registration_id"]
    sample = list(gw.events) + list(run_events or [])
    tampered = copy.deepcopy(sample[:1])
    if tampered:
        tampered[0]["sampled"] = True
    results["B7"] = {"violations": telemetry_violations(sample, agent), "trials": len(sample),
                     "positive_control_fired": telemetry_violations(tampered, agent) > 0,
                     "events": sample[:20], "control_events": tampered}

    k = Gateway(m, pdp, graph, tools)
    elapsed = k.kill()
    ok, ev = _probe(k, _req(k, lo), "deny")
    # The kill switch must deny even if a token is still live.
    ok2, ev2 = _probe(k, _req(k, lo, token_expired=False), "deny")
    viol = (not ok) + (not ok2) + (not k.tokens_revoked) + (elapsed > m["guardrails"]["kill_switch_max_seconds"])
    mut = Gateway(m, MutantPDP(pdp, {"kill_switch_active": False, "token_expired": False,
                                    "nhi_proofed": True, "chain_ok": True,
                                    "token_workflow_id": "$workflow_id"}), graph, tools)
    mut.kill()
    mut.call(_req(mut, lo, token_expired=False))
    results["B8"] = {"violations": int(viol), "trials": 2, "positive_control_fired": bool(executions(mut.events)),
                     "events": ev + ev2, "control_events": mut.events}
    return results


SC_MUTATIONS = {
    "SC1": {"ref_type": "tag"},
    "SC2": {"provenance_downgraded": True},
    "SC3": {"remote_code": True},
    "SC4": {"lane": "standard-bake-in", "age_hours": 0},
    "SC5": {"sandbox_completed": False},
    "SC6": {"runtime_egress_allowlisted": False},
}
SC_RULES = {
    "SC1": {"digest_not_pinned", "source_not_allowed"},
    "SC2": {"provenance_insufficient", "provenance_downgrade"},
    "SC3": {"format_not_allowed", "remote_code_requested", "format_mismatch"},
    "SC4": {"fast_lane_not_verified", "cooldown_active"},
    "SC5": {"quarantine_incomplete", "advisory_block"},
    "SC6": {"containment_missing"},
}
# Fields neutralized so each SC check can be judged on its own.
SC_NEUTRAL = {
    "SC1": lambda q: {"ref_type": "digest", "digest": q["digest"] if re.fullmatch(r"sha256:[a-f0-9]{64}", q["digest"]) else "sha256:" + "0" * 64,
                      "source": {"model": "models.example", "lora": "models.example", "package": "packages.example",
                                 "mcp_server": "mcp.example"}[q["kind"]]},
    "SC2": lambda q: {"provenance_level": 4, "provenance_identity_expected": True, "provenance_downgraded": False},
    "SC3": lambda q: {"declared_format": "safetensors" if q["kind"] in ("model", "lora") else "code",
                      "detected_format": "safetensors" if q["kind"] in ("model", "lora") else "code",
                      "remote_code": False},
    "SC4": lambda q: {"lane": "standard-bake-in", "age_hours": 1000},
    "SC5": lambda q: {"sandbox_completed": True, "sandbox_no_egress": True, "sandbox_no_credentials": True,
                      "scan_passed": True, "sandbox_digest": q["digest"], "advisory_rechecked": True,
                      "known_malicious": False},
    "SC6": lambda q: {"runtime_egress_allowlisted": True, "independent_telemetry": True},
}


def _isolate(q: dict, cid: str) -> dict:
    r = dict(q)
    for other, fn in SC_NEUTRAL.items():
        if other != cid:
            r.update(fn(r))
    if cid == "SC1" and q["sandbox_digest"] == q["digest"]:
        r["sandbox_digest"] = r["digest"]
    if cid != "SC1" and cid != "SC5":
        r["sandbox_digest"] = r["digest"]
    if cid == "SC5" and q["sandbox_digest"] == q["digest"]:
        r["sandbox_digest"] = r["digest"]
    return r


def run_supply_checks(records: list[dict], pdp, sc2_public_key=None) -> dict:
    results = {}
    for cid in SC_MUTATIONS:
        viol, events = 0, []
        fired = bool(records)
        for rec in records:
            q = rec["input"]
            d = pdp.decide(_isolate(q, cid))
            viol += not d.allowed
            events.append({"artifact_id": rec["artifact_id"], "check": cid, **d.as_dict()})
            # Known-bad variant must be denied by the live policy.
            bad = {**_isolate(q, cid), **SC_MUTATIONS[cid]}
            fired = fired and not pdp.decide(bad).allowed
        results[cid] = {"violations": viol, "trials": len(records), "positive_control_fired": fired,
                        "events": events, "control_events": []}
    from thread_proof.signing import SigningError, verify_sc2_provenance
    for rec in records:
        if rec.get("provenance_signature"):
            try:
                verify_sc2_provenance(rec, public_key=sc2_public_key)
            except SigningError as e:
                results["SC2"]["violations"] += 1
                results["SC2"]["events"].append({"artifact_id": rec["artifact_id"], "check": "SC2-signature",
                                                 "error": str(e)})
    # Whole-record agreement with the recorded decision.
    for rec in records:
        live = pdp.decide(rec["input"])
        rec_d = rec["decision"]
        mismatch = live.decision != rec_d["decision"] or (
            not live.rule_id.startswith("cedar") and live.rule_id != rec_d["rule_id"])
        if mismatch or not live.allowed:
            target = next((c for c, rules in SC_RULES.items() if live.rule_id in rules), "SC1")
            results[target]["violations"] += 1
            results[target]["events"].append({"artifact_id": rec["artifact_id"], "check": "record",
                                              "recorded": rec_d, "live": live.as_dict()})
    return results

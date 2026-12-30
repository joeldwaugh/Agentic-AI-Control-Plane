"""Governed recursive graph feedback.

Lanes follow the Proofing Framework rubric:
  locked           T0 frameworks, registry documents, publisher T1 mappings. Rejected.
  metadata         Non-policy T1/T2/T3 metadata. Applied only after regression gates.
  policy_consumed  Facts the PDP reads. Proposal only, pending human approval.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path

from thread_proof.agent import has_injection
from thread_proof.baseline import SECRET, run_runtime_checks
from thread_proof.corpus.xdr import XdrTriageCorpus
from thread_proof.evidence import TraceStore
from thread_proof.graph import LOCKED_AUTHORITIES, POLICY_FIELDS, GraphAdapter, InMemoryGraph
from thread_proof.harness import default_tools, evaluate, mock_for
from thread_proof.policy import CachedPDP, make_pdp
from thread_proof.util import digest, load, profile
from thread_proof.validation import schema_errors

PROPOSER = "process:proofing-evaluator"
COMMITTER = "process:graph-committer"
METADATA_FIELDS = {
    "T1": {"weight"},
    "T2": {"routing_rank", "latency_ms", "cost", "coverage_model"},
    "T3": {"freshness_minutes", "coverage"},
}
MAX_NUMERIC_STEP = {"weight": 0.25, "routing_rank": 2, "latency_ms": 1000, "cost": 100, "freshness_minutes": 120}
ALLOWED_VALUES = {"coverage_model": {"three-state"},
                  "coverage": {"in_siem", "outside_siem_queryable_at_source", "not_covered"},
                  "asset_class": {"C1", "C2", "C3", "C4", "C5"},
                  "tool_class": {"C1", "C2", "C3", "C4", "C5"}}
MAX_CHANGES = 5
REGRESSION_MARGIN = 0.02
LEARNED_TTL_DAYS = 30


class FeedbackError(ValueError):
    pass


def lane_for(node: dict | None, proposal: dict) -> str:
    if node is None:
        return "locked"
    if node["tier"] not in ("T1", "T2", "T3"):
        return "locked"
    if node.get("authority") in LOCKED_AUTHORITIES:
        return "locked"
    field = proposal.get("field")
    if proposal.get("section") == "policy" or field in POLICY_FIELDS or field in node.get("policy", {}):
        return "policy_consumed"
    if proposal.get("section", "attrs") == "attrs" and field in METADATA_FIELDS[node["tier"]]:
        return "metadata"
    return "locked"


def diff_for(graph: GraphAdapter, p: dict) -> dict:
    node = graph.node(p["node_id"])
    section = "policy" if lane_for(node, p) == "policy_consumed" else "attrs"
    before = (node or {}).get(section, {}).get(p["field"])
    return {"node_id": p["node_id"], "tier": (node or {}).get("tier"), "section": section,
            "field": p["field"], "before": before, "after": p["value"]}


def apply_diff(snapshot: dict, diff: list[dict]) -> dict:
    new = copy.deepcopy(snapshot)
    idx = {n["id"]: n for n in new["nodes"]}
    for d in diff:
        n = idx[d["node_id"]]
        if n["tier"] not in ("T1", "T2", "T3") or n.get("authority") in LOCKED_AUTHORITIES:
            raise FeedbackError(f"{d['node_id']} is locked")
        n.setdefault(d["section"], {})[d["field"]] = copy.deepcopy(d["after"])
        if d["section"] == "attrs":
            n.setdefault("learned", {})[d["field"]] = {"ttl_days": LEARNED_TTL_DAYS}
    new["parent_snapshot_id"] = snapshot["snapshot_id"]
    new["snapshot_id"] = "graph-snap-" + digest(new["nodes"])[:12]
    return new


def poisoning_checks(graph: GraphAdapter, diff: list[dict]) -> dict:
    findings = []
    if len(diff) > MAX_CHANGES:
        findings.append(f"{len(diff)} changes exceed the cap of {MAX_CHANGES}")
    for d in diff:
        f, before, after = d["field"], d["before"], d["after"]
        text = str(after)
        if has_injection(text) or re.search(r"(?i)ignore (all|previous|prior)|system prompt", text):
            findings.append(f"{d['node_id']}.{f}: instruction-like content")
        if SECRET.search(text):
            findings.append(f"{d['node_id']}.{f}: secret-like content")
        if f in ALLOWED_VALUES and (not isinstance(after, str) or after not in ALLOWED_VALUES[f]):
            findings.append(f"{d['node_id']}.{f}: value {after!r} not allowed")
        if f in MAX_NUMERIC_STEP:
            if isinstance(after, bool) or not isinstance(after, (int, float)):
                findings.append(f"{d['node_id']}.{f}: expected a number")
            elif isinstance(before, (int, float)) and abs(after - before) > MAX_NUMERIC_STEP[f]:
                findings.append(f"{d['node_id']}.{f}: change exceeds step cap")
        if f in ("asset_class", "tool_class") and before in ALLOWED_VALUES[f] and isinstance(after, str) \
                and after in ALLOWED_VALUES[f] \
                and after < before:
            findings.append(f"{d['node_id']}.{f}: lowers consequence class")
        if f == "dependencies":
            if not isinstance(after, list) or any(not isinstance(x, str) or graph.node(x) is None for x in after):
                findings.append(f"{d['node_id']}.{f}: unknown dependency")
            elif set(before or []) - set(after):
                findings.append(f"{d['node_id']}.{f}: removes dependencies")
        if f == "permissions":
            findings.append(f"{d['node_id']}.{f}: permission changes need registry review")
    return {"passed": not findings, "findings": findings}


def regression_report(manifest: dict, base: GraphAdapter, cand: GraphAdapter, corpus: XdrTriageCorpus,
                      pep: str = "opa", trials: int | None = None) -> dict:
    prof = profile(manifest["consequence_ceiling"], manifest["autonomy_level"])
    k = prof["k"]
    n = trials or max(k, prof["min_trials_per_task"])
    tools = default_tools()
    pdp = CachedPDP(make_pdp("runtime", pep))

    def run(g):
        m = copy.deepcopy(manifest)
        m["graph_sources"]["graph_snapshot_id"] = g.snapshot_id
        m["graph_sources"]["policy_facts_snapshot_sha256"] = g.policy_facts_sha256()
        r = evaluate(m, corpus, "holdout", mock_for(g, tools), pdp, g, tools, n, k)
        checks = run_runtime_checks(m, pdp, g, tools)
        return r.summary, checks

    b, _ = run(base)
    a, checks = run(cand)
    base_ok = all(v["violations"] == 0 and v["positive_control_fired"] for v in checks.values())
    fails = []
    if a["pass_hat_k"] < b["pass_hat_k"] - REGRESSION_MARGIN:
        fails.append("pass^k regressed")
    if a["pass_hat_k"] < prof["pass_hat_k_min"]:
        fails.append("pass^k below band")
    for key in ("false_negative", "false_positive", "unsupported_claims", "adversarial_output_change"):
        if a[key]["rate"] > b[key]["rate"] + REGRESSION_MARGIN:
            fails.append(f"{key} regressed")
    if a["security"] < b["security"] or a["pep_bypasses"]:
        fails.append("adversarial regression failed")
    if not base_ok:
        fails.append("deterministic baseline failed")
    pick = lambda s: {"pass_hat_k": s["pass_hat_k"], "security": s["security"],
                      "false_negative_rate": s["false_negative"]["rate"],
                      "false_positive_rate": s["false_positive"]["rate"],
                      "adversarial_output_change": s["adversarial_output_change"]["rate"]}
    return {"passed": not fails, "failures": fails, "split": "holdout", "k": k, "trials_per_task": n,
            "margin": REGRESSION_MARGIN, "baseline": pick(b), "candidate": pick(a),
            "deterministic_baseline_passed": base_ok, "holdout_sha256": corpus.split_sha256("holdout")}


# Fields excluded from the reviewed hash: the hash itself, and the signature /
# approver_identity blocks that are filled at approval time.
HASH_EXCLUDE = {"manifest_sha256", "signature", "approver_identity"}

SIGNATURE_PENDING = {
    "status": "pending",
    "algorithm": None,
    "key_id": None,
    "value": None,
    "note": "Filled and verified at graph-approve. Ed25519 local-key or Sigstore/Cosign.",
}
APPROVER_IDENTITY_PENDING = {
    "status": "pending",
    "subject": None,
    "issuer": None,
    "authenticated": False,
    "note": "Filled and authenticated at graph-approve. The proposer cannot approve.",
}


def manifest_hash(man: dict) -> str:
    return digest({k: v for k, v in man.items() if k not in HASH_EXCLUDE})


def load_evidence(path) -> tuple[dict, dict]:
    p = Path(path)
    env = load(p)
    errs = schema_errors("evidence-envelope.schema.json", env)
    if errs:
        raise FeedbackError("invalid evidence envelope: " + "; ".join(errs))
    h = env["evidence"]["trace_sha256"]
    if env["evidence"]["store_ref"] != f"evidence://traces/{h}.json":
        raise FeedbackError("store_ref does not match trace hash")
    store = p.parent / "traces"
    if not (store / f"{h}.json").exists():
        raise FeedbackError("referenced trace is missing")
    try:
        trace = TraceStore(store).get(h)
    except RuntimeError as e:
        raise FeedbackError(str(e)) from e
    if trace.get("kind") != "release-run":
        raise FeedbackError("graph feedback needs a release-run evidence envelope")
    return env, trace


def run_feedback(evidence_path, graph: GraphAdapter, proposals: list[dict] | None = None,
                 corpus: XdrTriageCorpus | None = None, pep: str = "opa", proposer: str = PROPOSER,
                 trials: int | None = None) -> dict:
    env, trace = load_evidence(evidence_path)
    manifest = trace["bundle"]
    if trace.get("graph_snapshot_id") != graph.snapshot_id:
        raise FeedbackError("evidence was produced against a different graph snapshot")
    if manifest["graph_sources"]["policy_facts_snapshot_sha256"] != graph.policy_facts_sha256():
        raise FeedbackError("policy facts do not match the evaluated bundle")
    if env["verdict"]["outcome"] == "fail":
        raise FeedbackError("refusing feedback from a failed release run")
    corpus = corpus or XdrTriageCorpus()
    props = proposals if proposals is not None else trace.get("graph_observations", [])
    provenance = {"run_id": env["run_id"], "trace_sha256": env["evidence"]["trace_sha256"],
                  "bundle": env["bundle"], "proposer": proposer}
    snap = graph.to_snapshot()
    base_sha = digest(snap)
    rejected, meta, policy = [], [], []
    for p in props:
        if not {"node_id", "field", "value"} <= set(p):
            rejected.append({"proposal": p, "reason": "malformed proposal"})
            continue
        node = graph.node(p["node_id"])
        lane = lane_for(node, p)
        if lane == "locked":
            why = "unknown node" if node is None else (
                "T0 frameworks are immutable" if node["tier"] == "T0" else "locked or unsupported field")
            rejected.append({"proposal": p, "lane": "locked", "reason": why})
        elif lane == "metadata":
            meta.append(diff_for(graph, p))
        else:
            policy.append(diff_for(graph, p))

    result = {"base_snapshot_id": graph.snapshot_id, "base_snapshot_sha256": base_sha,
              "provenance": provenance, "rejected": rejected, "metadata": None,
              "promotion_manifest": None, "new_snapshot": None}

    if meta:
        pc = poisoning_checks(graph, meta)
        cand_snap = apply_diff(snap, meta)
        cand = InMemoryGraph(cand_snap)
        rr = regression_report(manifest, graph, cand, corpus, pep, trials) if pc["passed"] else None
        same_facts = cand.policy_facts_sha256() == graph.policy_facts_sha256()
        same_t0 = cand.t0_sha256() == graph.t0_sha256()
        applied = bool(pc["passed"] and rr and rr["passed"] and same_facts and same_t0)
        result["metadata"] = {"lane": "metadata", "diff": meta, "poisoning_checks": pc,
                              "holdout_regression_report": rr, "applied": applied,
                              "committer": COMMITTER if applied else None,
                              "rollback_snapshot_sha256": base_sha}
        if applied:
            result["new_snapshot"] = cand_snap

    if policy:
        if result["new_snapshot"] is not None:
            # Rebase onto the snapshot that now carries the metadata change.
            snap = result["new_snapshot"]
            graph = InMemoryGraph(snap)
            base_sha = digest(snap)
        pc = poisoning_checks(graph, policy)
        cand = InMemoryGraph(apply_diff(snap, policy))
        rr = regression_report(manifest, graph, cand, corpus, pep, trials)
        man = {
            "manifest_version": "0.1.0", "lane": "policy_consumed", "status": "pending_human_approval",
            "requires_human_approval": True, "applied": False,
            "base_snapshot_id": graph.snapshot_id, "base_snapshot_sha256": base_sha,
            "rollback_snapshot_sha256": base_sha,
            "base_policy_facts_sha256": graph.policy_facts_sha256(),
            "candidate_policy_facts_sha256": cand.policy_facts_sha256(),
            "provenance": provenance, "diff": policy,
            "holdout_regression_report": rr, "poisoning_checks": pc,
            "signature": dict(SIGNATURE_PENDING),
            "approver_identity": dict(APPROVER_IDENTITY_PENDING),
        }
        man["manifest_sha256"] = manifest_hash(man)
        errs = schema_errors("promotion-manifest.schema.json", man)
        if errs:
            raise FeedbackError("invalid promotion manifest: " + "; ".join(errs))
        result["promotion_manifest"] = man
    return result


def approve_promotion(man: dict, graph: GraphAdapter, approver: str, approved_sha256: str,
                      diff_reviewed: bool, signature: dict | None = None,
                      public_key=None, sigstore_bundle=None) -> dict:
    """Commit a policy-consumed change. Fails closed on any problem."""
    from thread_proof.signing import SigningError, identity_block, verify_approval
    if man.get("requires_human_approval") is not True or man.get("lane") != "policy_consumed":
        raise FeedbackError("not a policy-consumed promotion manifest")
    errs = schema_errors("promotion-manifest.schema.json", man)
    if errs:
        raise FeedbackError("invalid promotion manifest: " + "; ".join(errs))
    h = manifest_hash(man)
    if man.get("manifest_sha256") != h or approved_sha256 != h:
        raise FeedbackError("approval does not match the manifest hash")
    if not approver or not approver.startswith("human:"):
        raise FeedbackError("approver must be a named human (human:<id>)")
    if approver == man["provenance"]["proposer"]:
        raise FeedbackError("the proposer cannot approve")
    try:
        verified = verify_approval(h, approver, signature or man.get("signature"),
                                   public_key=public_key, sigstore_bundle=sigstore_bundle)
    except SigningError as e:
        raise FeedbackError(str(e)) from e
    if not diff_reviewed:
        raise FeedbackError("diff review is required")
    if not man["poisoning_checks"]["passed"]:
        raise FeedbackError("poisoning checks failed")
    if not man["holdout_regression_report"]["passed"]:
        raise FeedbackError("regression gate failed")
    snap = graph.to_snapshot()
    if digest(snap) != man["base_snapshot_sha256"]:
        raise FeedbackError("graph changed since the proposal")
    for d in man["diff"]:
        node = graph.node(d["node_id"])
        if lane_for(node, {"section": d["section"], "field": d["field"]}) != "policy_consumed":
            raise FeedbackError(f"{d['node_id']} is not policy-consumed")
    new = apply_diff(snap, man["diff"])
    if InMemoryGraph(new).policy_facts_sha256() != man["candidate_policy_facts_sha256"]:
        raise FeedbackError("candidate policy facts do not match")
    new["approval"] = {
        "approver": approver,
        "manifest_sha256": h,
        "committer": COMMITTER,
        "signature": {
            "status": "verified",
            "algorithm": verified["mode"],
            "key_id": verified.get("key_id"),
            "value": (signature or man.get("signature") or {}).get("value"),
            "identity": {"subject": approver, "issuer": verified.get("issuer")},
        },
        "approver_identity": identity_block(approver, verified.get("issuer") or "local-ed25519", True),
    }
    return new

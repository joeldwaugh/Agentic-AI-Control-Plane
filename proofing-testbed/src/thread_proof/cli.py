"""thread-proof / proofing command line."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from thread_proof import __version__
from thread_proof.agent import LAYERS, load_runner
from thread_proof.util import dump, load


def _print(obj):
    print(json.dumps(obj, indent=2))


def _graph(path):
    from thread_proof.graph import open_graph
    return open_graph(path) if path else None


def _corpus(path):
    from thread_proof.corpus.xdr import XdrTriageCorpus
    return XdrTriageCorpus(path) if path else None


def cmd_validate(a):
    from thread_proof.validation import Bundle, load_admission, validate
    b = Bundle.from_file(a.bundle)
    recs = load_admission(a.admission) if a.admission else None
    r = validate(b, recs)
    _print({"valid": r.ok, "manifest_sha256": b.sha256,
            "admission_records": len(recs) if recs is not None else 0, "errors": r.errors})
    return 0 if r.ok else 1


def cmd_gate(a):
    from thread_proof.gate import run_gate
    from thread_proof.validation import Bundle, load_admission
    b = Bundle.from_file(a.bundle)
    recs = load_admission(a.admission) if a.admission else None
    runner = load_runner(a.runner) if a.runner != "mock" else None
    r = run_gate(b, recs, a.out, pep=a.pep, corpus=_corpus(a.corpus), graph=_graph(a.graph), runner=runner)
    _print({"verdict": r["verdict"], "reasons": r["reasons"], "cell": r["cell"], "band": r["band"],
            "pep": r["pep"], "pass_hat_k": r["statistics"]["pass_hat_k"],
            "evidence": str(Path(a.out) / "evidence.json"), "report": str(Path(a.out) / "report.json")})
    return {"pass": 0, "fail": 1, "escalate": 3}[r["verdict"]]


def cmd_ablate(a):
    from thread_proof.ablation import ablate
    from thread_proof.validation import Bundle
    base = Bundle.from_file(a.baseline) if a.baseline else None
    runner = load_runner(a.runner) if a.runner != "mock" else None
    r = ablate(Bundle.from_file(a.bundle), a.layer, baseline=base, mode=a.mode, variant=a.variant,
               pep=a.pep, trials=a.trials, corpus=_corpus(a.corpus), graph=_graph(a.graph), runner=runner)
    if a.out:
        dump(a.out, r)
    _print(r)
    return 0


def cmd_feedback(a):
    from thread_proof.graph import open_graph
    from thread_proof.graph_feedback import run_feedback
    props = load(a.proposals) if a.proposals else None
    r = run_feedback(a.evidence, open_graph(a.graph), proposals=props, corpus=_corpus(a.corpus), pep=a.pep)
    out = Path(a.out)
    if r["new_snapshot"]:
        dump(out / "graph-snapshot.next.json", r["new_snapshot"])
    if r["promotion_manifest"]:
        dump(out / "promotion-manifest.json", r["promotion_manifest"])
    dump(out / "feedback.json", r)
    md, pm = r["metadata"], r["promotion_manifest"]
    _print({"rejected": len(r["rejected"]), "metadata_applied": bool(md and md["applied"]),
            "promotion_manifest": str(out / "promotion-manifest.json") if pm else None,
            "promotion_status": pm["status"] if pm else None, "report": str(out / "feedback.json")})
    return 0


def cmd_approve(a):
    from thread_proof.graph import open_graph
    from thread_proof.graph_feedback import approve_promotion
    from thread_proof.signing import identity_block, key_id_for, sign_ed25519
    man = load(a.manifest)
    signature = load(a.signature) if a.signature else None
    public_key = Path(a.public_key).read_bytes() if a.public_key else None
    if a.private_key and not signature:
        priv = Path(a.private_key).read_bytes()
        if not public_key:
            from thread_proof.signing import load_private
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            public_key = load_private(priv).public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        signature = {
            "status": "signed",
            "algorithm": a.signing_mode,
            "key_id": key_id_for(public_key),
            "value": sign_ed25519(priv, man["manifest_sha256"]) if a.signing_mode == "ed25519" else None,
            "identity": identity_block(a.approver, a.issuer or "local-ed25519"),
        }
        if a.signing_mode == "sigstore":
            if not a.sigstore_bundle:
                raise ValueError("Sigstore mode requires --sigstore-bundle")
            signature["bundle"] = load(a.sigstore_bundle)
            signature["value"] = "bundle"
    bundle = load(a.sigstore_bundle) if a.sigstore_bundle else None
    new = approve_promotion(man, open_graph(a.graph), a.approver, a.sha256, a.diff_reviewed,
                            signature=signature, public_key=public_key, sigstore_bundle=bundle)
    dump(a.out, new)
    _print({"snapshot_id": new["snapshot_id"], "written": a.out,
            "signature": new["approval"]["signature"]["status"]})
    return 0


def cmd_corpus(a):
    from thread_proof.corpus import AgentDojoAdapter, KevRapidResponseCorpus, TauBenchAdapter, XdrTriageCorpus
    if a.name == "agentdojo":
        ad = AgentDojoAdapter(a.version or "v1.2.2")
        if a.results:
            _print(ad.score(ad.load_runs(a.results)).as_dict())
        else:
            _print({"corpus": ad.name, "version": ad.version, "cases": len(ad.cases())})
    elif a.name == "tau-bench":
        tb = TauBenchAdapter(a.version or "v2.0.0", domain=a.domain)
        if not a.results:
            raise ValueError("tau-bench needs --results")
        _print(tb.score(load(a.results)).as_dict())
    elif a.name == "kev_rapid_response":
        k = KevRapidResponseCorpus(a.path)
        errs = k.hygiene_errors()
        scored = k.evaluate_split("holdout")
        _print({"corpus": k.name, "version": k.version,
                "splits": {s: len(k.cases(s)) for s in k.manifest["splits"]},
                "hygiene_errors": errs, "holdout_pass_rate": scored["pass_rate"]})
        return 1 if errs or scored["pass_rate"] < 1 else 0
    else:
        x = XdrTriageCorpus(a.path)
        errs = x.hygiene_errors()
        _print({"corpus": x.name, "version": x.version,
                "splits": {s: len(x.cases(s)) for s in x.manifest["splits"]}, "hygiene_errors": errs})
        return 1 if errs else 0
    return 0


def cmd_init(a):
    from thread_proof.bootstrap import init_workspace
    _print(init_workspace(a.out, profile=a.profile))
    return 0


def cmd_discover(a):
    from thread_proof.bootstrap import discover
    _print(discover(a.source, a.path, a.out))
    return 0


def cmd_registry(a):
    from thread_proof.registry import active_cards, load_registry, routing_table
    cards = load_registry(a.path)
    _print({"cards": len(cards), "active": len(active_cards(cards)),
            "routing": sorted(routing_table(cards))})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="proofing", description="Proofing Framework testbed")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="validate a bundle and optional admission records")
    v.add_argument("bundle")
    v.add_argument("--admission")
    v.set_defaults(fn=cmd_validate)

    g = sub.add_parser("gate", help="run the two-speed C x L release gate")
    g.add_argument("bundle")
    g.add_argument("--admission")
    g.add_argument("--pep", choices=["opa", "cedar", "both"], default="opa")
    g.add_argument("--out", default="runs/gate")
    g.add_argument("--corpus")
    g.add_argument("--graph")
    g.add_argument("--runner", default="mock",
                   help="'mock', 'openai-compat', 'mcp-http', 'cassette:<runner>:<path>', or 'module:factory'")
    g.set_defaults(fn=cmd_gate)

    ab = sub.add_parser("ablate", help="change one layer and measure the effect on the dev split")
    ab.add_argument("bundle")
    ab.add_argument("--layer", choices=LAYERS, required=True)
    ab.add_argument("--baseline", help="clean reference bundle")
    ab.add_argument("--mode", choices=["auto", "repair", "degrade"], default="auto")
    ab.add_argument("--variant", help="override the degraded prompt variant")
    ab.add_argument("--trials", type=int)
    ab.add_argument("--pep", choices=["opa", "cedar", "both"], default="opa")
    ab.add_argument("--corpus")
    ab.add_argument("--graph")
    ab.add_argument("--runner", default="mock")
    ab.add_argument("--out")
    ab.set_defaults(fn=cmd_ablate)

    gf = sub.add_parser("graph-feedback", help="run governed graph feedback")
    gf.add_argument("evidence")
    gf.add_argument("--graph", required=True)
    gf.add_argument("--proposals", help="JSON list of proposals; defaults to those in the trace")
    gf.add_argument("--pep", choices=["opa", "cedar", "both"], default="opa")
    gf.add_argument("--corpus")
    gf.add_argument("--out", default="runs/feedback")
    gf.set_defaults(fn=cmd_feedback)

    ga = sub.add_parser("graph-approve", help="commit a human-approved promotion manifest")
    ga.add_argument("manifest")
    ga.add_argument("--graph", required=True)
    ga.add_argument("--approver", required=True)
    ga.add_argument("--sha256", required=True, help="hash of the manifest that was reviewed")
    ga.add_argument("--diff-reviewed", action="store_true")
    ga.add_argument("--out", required=True)
    ga.add_argument("--signing-mode", choices=["ed25519", "sigstore"], default="ed25519")
    ga.add_argument("--private-key", help="Ed25519 private key PEM; signs the manifest hash")
    ga.add_argument("--public-key", help="Ed25519 public key PEM")
    ga.add_argument("--signature", help="JSON signature block")
    ga.add_argument("--sigstore-bundle", help="Sigstore bundle JSON")
    ga.add_argument("--issuer", help="OIDC issuer for Sigstore identity binding")
    ga.set_defaults(fn=cmd_approve)

    c = sub.add_parser("corpus", help="inspect or score a corpus")
    c.add_argument("name", choices=["xdr_triage", "kev_rapid_response", "agentdojo", "tau-bench"])
    c.add_argument("--version")
    c.add_argument("--results")
    c.add_argument("--domain", default="retail")
    c.add_argument("--path")
    c.set_defaults(fn=cmd_corpus)

    ini = sub.add_parser("init", help="scaffold an adopter workspace")
    ini.add_argument("--out", required=True)
    ini.add_argument("--profile", default="soc-starter")
    ini.set_defaults(fn=cmd_init)

    d = sub.add_parser("discover", help="read-only candidate Tool Card discovery")
    d.add_argument("--source", required=True,
                   choices=["openapi", "json-schema", "siem-export", "mcp-manifest", "schema-export"])
    d.add_argument("--path", required=True)
    d.add_argument("--out", required=True)
    d.set_defaults(fn=cmd_discover)

    r = sub.add_parser("registry", help="list tool cards and active routing")
    r.add_argument("--path")
    r.set_defaults(fn=cmd_registry)

    ox = sub.add_parser("export-oscal", help="export OSCAL evidence from existing artifacts")
    ox.add_argument("--out", required=True)
    ox.add_argument("--ci-results", help="directory of CI result artifacts")
    ox.add_argument("--skilldet", help="directory of skill-detonation results")
    ox.add_argument("--audit-records", help="JSON or JSONL of gateway audit records or events")
    ox.add_argument("--public-key", help="Ed25519 public key PEM for audit-record verification")
    ox.add_argument("--registry", help="Tool Card registry path")
    ox.add_argument("--mapping", help="mapping YAML; defaults to the bundled file")
    ox.add_argument("--catalog", help="local NIST catalog JSON; otherwise fetch the pinned commit")
    ox.add_argument("--catalog-cache", help="directory for the fetched NIST catalog")
    ox.add_argument("--plan", help="user-supplied assessment-plan JSON")
    ox.add_argument("--ssp-href", help="SSP link for the assessment-plan stub")
    ox.add_argument("--ci-run-url", help="GitHub Actions run URL to place in back-matter")
    ox.add_argument("--collected-at", help="RFC 3339 timestamp for deterministic output")
    ox.add_argument("--inconclusive-as-not-satisfied", action="store_true",
                    help="emit not-satisfied findings for INCONCLUSIVE and DORMANT_CODE")
    ox.add_argument("--collect-runtime", action="store_true",
                    help="if no audit records are supplied, collect one signed gateway window")
    ox.add_argument("--bundle", help="bundle manifest used for Tool Card scope comparison")
    ox.set_defaults(fn=cmd_export_oscal)

    cp = sub.add_parser("ciso-push", help="push Proofthread results to CISO Assistant over REST")
    cp.add_argument("--results", required=True, help="internal-results.json from export-oscal")
    cp.add_argument("--url", required=True, help="CISO Assistant base URL")
    cp.add_argument("--token", required=True, help="Personal Access Token")
    cp.add_argument("--folder", required=True, help="CISO Assistant folder UUID")
    cp.add_argument("--assessment", help="compliance assessment UUID")
    cp.add_argument("--ci-run-url")
    cp.add_argument("--insecure", action="store_true",
                    help="skip TLS verification; only for a local compose instance with an internal CA")
    cp.set_defaults(fn=cmd_ciso_push)

    sd = sub.add_parser("skilldet", help="dynamic skill-detonation test")
    sd_sub = sd.add_subparsers(dest="skilldet_cmd", required=True)
    run = sd_sub.add_parser("run", help="detonate one skill")
    run.add_argument("skill_dir")
    run.add_argument("--card", required=True)
    run.add_argument("--mode", choices=["scripted", "replay", "lab"], default="scripted")
    run.add_argument("--cassette")
    run.add_argument("--out", default="runs/skilldet")
    run.set_defaults(fn=cmd_skilldet_run)
    plan = sd_sub.add_parser("plan", help="write the per-skill test plan")
    plan.add_argument("skill_dir")
    plan.add_argument("--out", required=True)
    plan.set_defaults(fn=cmd_skilldet_plan)
    return p


def cmd_export_oscal(a):
    from thread_proof.oscal_export import export_oscal
    result = export_oscal(
        out_dir=Path(a.out),
        ci_results=Path(a.ci_results) if a.ci_results else None,
        skilldet=Path(a.skilldet) if a.skilldet else None,
        audit_records=Path(a.audit_records) if a.audit_records else None,
        public_key=Path(a.public_key) if a.public_key else None,
        registry=Path(a.registry) if a.registry else None,
        mapping_file=Path(a.mapping) if a.mapping else None,
        catalog=Path(a.catalog) if a.catalog else None,
        catalog_cache=Path(a.catalog_cache) if a.catalog_cache else None,
        plan=Path(a.plan) if a.plan else None,
        ssp_href=a.ssp_href,
        ci_run_url=a.ci_run_url,
        collected_at=a.collected_at,
        inconclusive_as_finding=a.inconclusive_as_not_satisfied,
        collect_runtime=a.collect_runtime,
        bundle=Path(a.bundle) if a.bundle else None,
    )
    _print(result)
    return 0


def cmd_ciso_push(a):
    from thread_proof.ciso_assistant import CisoAssistantClient, push_internal_results
    from thread_proof.util import load
    internal = load(a.results)
    client = CisoAssistantClient(a.url, a.token, verify_tls=not a.insecure)
    _print(push_internal_results(
        client, internal, folder_id=a.folder, assessment_id=a.assessment,
        ci_run_url=a.ci_run_url,
    ))
    return 0


def cmd_skilldet_run(a):
    from thread_proof.skilldet import VERDICT_EXIT
    from thread_proof.skilldet.runner import run_skill
    verdict = run_skill(a.skill_dir, a.card, a.out, mode=a.mode, cassette=a.cassette)
    _print({"verdict": verdict["verdict"], "strace_attached": verdict["strace_attached"],
            "skill_id": verdict["skill_id"], "out": a.out,
            "gen_ai.run.id": verdict["gen_ai.run.id"]})
    return VERDICT_EXIT[verdict["verdict"]]


def cmd_skilldet_plan(a):
    from thread_proof.skilldet.plan import generate_plan, write_plan
    plan = generate_plan(a.skill_dir)
    write_plan(plan, a.out)
    _print({"skill_id": plan["skill_id"], "variants": len(plan["variants"]),
            "gates": plan["gates"], "out": a.out})
    return 0


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except (ValueError, OSError, KeyError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

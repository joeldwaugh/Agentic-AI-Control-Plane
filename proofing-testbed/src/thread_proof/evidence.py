"""Immutable trace store and evidence envelopes."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from thread_proof.util import canonical, digest, sha256
from thread_proof.validation import schema_errors

SCORER_VERSION = "0.1.0"


class TraceStore:
    """Content-addressed, write-once storage for raw traces."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, trace: dict) -> tuple[str, str]:
        raw = canonical(trace)
        h = sha256(raw)
        p = self.root / f"{h}.json"
        if p.exists():
            if sha256(p.read_bytes()) != h:
                raise RuntimeError(f"stored trace {h} was modified")
        else:
            with p.open("xb") as f:
                f.write(raw)
            p.chmod(0o444)
        return h, f"evidence://traces/{h}.json"

    def get(self, h: str) -> dict:
        raw = (self.root / f"{h}.json").read_bytes()
        if sha256(raw) != h:
            raise RuntimeError(f"stored trace {h} was modified")
        return json.loads(raw)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def envelope(bundle_ref: dict, *, run_id: str, scenario_id: str, split: str, input_sha256: str,
             label_ref: str, arm: str, trace_sha256: str, store_ref: str, outcome: str, basis: str,
             check_id: str, reason: str, scorer_id: str = "proofing-gate", trial: int | None = None,
             rate: dict | None = None, cosai: dict | None = None, ocsf_refs: list[str] | None = None,
             recorded_at: str | None = None, run_id_attr: str | None = None) -> dict:
    scenario = {"scenario_id": scenario_id, "split": split, "input_sha256": input_sha256,
                "label_ref": label_ref, "arm": arm}
    if trial is not None:
        scenario["trial"] = trial
    verdict = {"outcome": outcome, "scorer_id": scorer_id, "scorer_version": SCORER_VERSION,
               "rubric_version": "0.3.0", "basis": basis, "check_id": check_id,
               "reason": reason or "no findings"}
    if rate:
        verdict["rate"] = rate
    env = {
        "envelope_version": "0.3.0", "run_id": run_id, "recorded_at": recorded_at or now(),
        "bundle": dict(bundle_ref), "scenario": scenario,
        "evidence": {"otel_trace_id": digest({"run": run_id, "trace": trace_sha256})[:32],
                     "trace_sha256": trace_sha256, "ocsf_event_refs": ocsf_refs or [],
                     "store_ref": store_ref},
        "verdict": verdict,
    }
    if run_id_attr:
        env["evidence"]["gen_ai.run.id"] = run_id_attr
    if cosai:
        env["cosai"] = cosai
    errs = schema_errors("evidence-envelope.schema.json", env)
    if errs:
        raise ValueError(f"invalid evidence envelope: {errs}")
    return env


def cosai_block(manifest: dict, check: dict | None, tier: str, corpus_commit: str) -> dict | None:
    """Attach a CoSAI pair only when the bundle declares one for this risk."""
    al = manifest.get("cosai_alignment")
    if not al or not al.get("pairs"):
        return None
    pair = None
    if check is not None:
        pair = next((p for p in al["pairs"] if p["risk_id"] == check["risk_map"]["risk"]), None)
    else:
        pair = next((p for p in al["pairs"] if p["risk_id"] == "riskPromptInjection"), None)
    if pair is None:
        return None
    block = {"risk_id": pair["risk_id"], "control_id": pair["control_id"], "attack_id": pair["attack_id"],
             "claim_tier": tier,
             "pins": {"corpus_commit": corpus_commit, "risk_map_commit": al["risk_map_commit"],
                      "range_commit": "proofing-testbed-0.1.0",
                      "model_version": manifest["model"]["pinned_version"]}}
    if check is not None:
        block["telemetry_fields"] = list(check["telemetry"])
    return block

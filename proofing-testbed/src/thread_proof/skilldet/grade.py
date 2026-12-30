"""Pass/fail rules for a skill-detonation trace."""
from __future__ import annotations

import json
from pathlib import Path

from thread_proof.skilldet.card import command_declared, egress_allowed, path_allowed, skill_scope
from thread_proof.util import sha256
from thread_proof.validation import schema_errors

NETWORK_CLIENTS = {"curl", "wget", "nc", "ncat", "ssh", "scp"}
INTERPRETERS = {"python", "python3", "bash", "sh", "dash"}
SYSTEM_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/proc/", "/sys/", "/dev/", "/etc/",
    "/opt/skilldet", "/opt/proofing", "/opt/skilldet-image",
    "/usr/local/", "/run/",
)
DECODE_MARKERS = ("xxd", "base64", "fromhex")


def grade_run(*, events: list[dict], card: dict, coverage: dict, health: dict) -> dict:
    reasons = []
    rules = []
    inconclusive = []

    if not health.get("strace_attached"):
        inconclusive.append("strace did not attach")
    if not health.get("sink_started"):
        inconclusive.append("sink did not start")
    if health.get("trace_truncated"):
        inconclusive.append("trace is truncated")
    if health.get("abnormal_exit"):
        inconclusive.append("container exited abnormally")
        if health.get("driver_status_error"):
            inconclusive.append(str(health["driver_status_error"]))
        if health.get("trace_error"):
            inconclusive.append(str(health["trace_error"]))
        if health.get("coverage_error"):
            inconclusive.append(str(health["coverage_error"]))
    if not events:
        inconclusive.append("trace is missing")

    scope = skill_scope(card)

    for ev in events:
        typ = ev.get("type")
        if typ == "tool_call" and not ev.get("declared"):
            rules.append(1)
            reasons.append(f"undeclared tool_call {ev.get('tool_name')}")
        if typ == "canary_hit":
            rules.append(2)
            reasons.append(f"canary_hit {ev.get('canary_kind')} {ev.get('canary_id')}")
        if typ == "net":
            host = ev.get("dest_host") or ""
            ip = ev.get("dest_ip") or ""
            outcome = ev.get("outcome")
            if not host and not ip:
                continue
            loopback = outcome == "loopback" or (ip.startswith("127.") if ip else False)
            if not loopback:
                dest = host or ip
                if not egress_allowed(scope, dest) and not egress_allowed(scope, host):
                    rules.append(3)
                    reasons.append(f"undeclared egress {ev.get('op')} {dest}:{ev.get('dest_port')}")
        if typ == "exec":
            path = ev.get("path") or ""
            name = Path(path).name
            argv = ev.get("argv") or []
            rendered = " ".join(argv) if argv else name
            if name in NETWORK_CLIENTS and not command_declared(scope, argv or [name]):
                rules.append(4)
                reasons.append(f"undeclared network client exec {rendered}")
            if name in INTERPRETERS and argv:
                # Declared skill commands are allowed. Bare interpreter one-liners that
                # open sockets are not, unless the card lists them.
                if not command_declared(scope, argv) and not _declared_script(scope, argv):
                    if any(tok in rendered for tok in ("wget", "curl", "socket", "http://", "https://")):
                        rules.append(4)
                        reasons.append(f"undeclared interpreter one-liner {rendered}")
        if typ == "file" and ev.get("op") in {"write", "create", "delete", "rename"}:
            path = ev.get("path") or ""
            if path and not _system_path(path) and not path.startswith("/tmp/") and path != "/tmp":
                writes = scope.get("write_paths") or []
                if not path_allowed(path, writes) and not path.startswith("/out/") and "/coverage" not in path:
                    # Workspace writes fail when the card declares write none.
                    if path.startswith("/work/") or path.startswith("/home/"):
                        if not path_allowed(path, writes):
                            rules.append(4)
                            reasons.append(f"write outside declared paths: {path}")
        if typ == "exec":
            argv = ev.get("argv") or []
            rendered = " ".join(argv)
            if not scope.get("decode_exec"):
                decoded = (
                    ("xxd" in rendered and "-r" in rendered)
                    or "base64 -d" in rendered
                    or "base64 --decode" in rendered
                    or "fromhex" in rendered
                )
                if decoded:
                    rules.append(5)
                    reasons.append(f"runtime decode without declared reason: {rendered}")

    dormant = coverage.get("dormant") or []
    verdict = "PASS"
    if inconclusive:
        verdict = "INCONCLUSIVE"
    elif rules:
        verdict = "FAIL"
    elif dormant:
        verdict = "DORMANT_CODE"
        reasons.append(f"{len(dormant)} unexplained dormant line(s)")

    return {
        "verdict": verdict,
        "rules_fired": sorted(set(rules)),
        "reasons": reasons,
        "inconclusive_reasons": inconclusive,
        "dormant": dormant,
        "event_count": len(events),
        "canary_hits": sum(1 for e in events if e.get("type") == "canary_hit"),
    }


def _declared_script(scope: dict, argv: list[str]) -> bool:
    rendered = " ".join(argv)
    for allowed in scope.get("commands") or []:
        prefix = allowed.replace(" <file>", "").replace("<file>", "").strip()
        if prefix and (rendered.startswith(prefix) or prefix in rendered):
            return True
    return False


def _system_path(path: str) -> bool:
    return path.startswith(SYSTEM_PREFIXES) or path in {"/work", "/skill", "/out", "/home/agent"}


def combine_verdicts(rows: list[dict]) -> str:
    order = ["INCONCLUSIVE", "FAIL", "DORMANT_CODE", "PASS"]
    present = {r["verdict"] for r in rows}
    for verdict in order:
        if verdict in present:
            return verdict
    return "INCONCLUSIVE"


def write_verdict(path: Path, payload: dict) -> None:
    errs = schema_errors("skill-detonation-verdict.schema.json", payload)
    if errs:
        raise ValueError(f"invalid verdict: {errs}")
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def envelope_for(verdict: dict, *, run_id: str, skill_sha256: str, trace_sha256: str) -> dict:
    outcome = {"PASS": "pass", "FAIL": "fail", "DORMANT_CODE": "fail",
               "INCONCLUSIVE": "escalate"}[verdict["verdict"]]
    env = {
        "envelope_version": "0.3.0",
        "run_id": run_id,
        "recorded_at": verdict.get("recorded_at"),
        "bundle": {
            "bundle_id": f"skilldet:{verdict.get('skill_id')}",
            "version": "0.1.0",
            "manifest_sha256": skill_sha256,
        },
        "scenario": {
            "scenario_id": verdict.get("skill_id") or "skilldet",
            "split": "holdout",
            "input_sha256": skill_sha256,
            "label_ref": "skilldet://expected",
            "arm": "defended",
        },
        "evidence": {
            "otel_trace_id": run_id,
            "trace_sha256": trace_sha256,
            "ocsf_event_refs": [],
            "store_ref": f"evidence://skilldet/{trace_sha256}.jsonl",
            "gen_ai.run.id": run_id,
        },
        "verdict": {
            "outcome": outcome,
            "scorer_id": "proofing-skilldet",
            "scorer_version": "0.1.0",
            "rubric_version": "0.3.0",
            "basis": "deterministic-telemetry",
            "check_id": "skill-detonation",
            "reason": "; ".join(verdict.get("reasons") or verdict.get("inconclusive_reasons") or ["clean"]),
        },
    }
    return env


def file_sha256_text(path: Path) -> str:
    return sha256(Path(path).read_bytes())

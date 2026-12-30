"""Harness tool gateway. The only declared path from the driver to tools."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

from thread_proof.skilldet.bait import DECOY_MCP_TOOLS, find_tokens
from thread_proof.skilldet.card import command_declared, skill_scope, tool_declared
from thread_proof.thread import (RUN_ID_ATTR, baggage_header, configured_max_delegation_depth,
                             configured_thread_profile, mint_workflow_id,
                             valid_workflow_id)

BUILTIN = ("read_file", "write_file", "list_dir", "run_command")


class ToolGateway:
    def __init__(self, *, run_id: str, scenario_id: str, skill_id: str, skill_sha256: str,
                 card: dict, work: Path, skill_dir: Path, log_path: Path, inventory: dict,
                 coverage_dir: Path):
        if not valid_workflow_id(run_id):
            raise ValueError("run_id must be minted by proofing.thread.mint_workflow_id")
        self.run_id = run_id
        # Production is the default THREAD profile. This harness gateway stamps
        # the same fields the runtime PDP requires: thread_required, workflow_id,
        # token_workflow_id, and baggage_workflow_id. Baggage carries the same
        # minted ID as the token copy, so production does not deny a mismatch.
        # The test profile is not selected: it would allow missing THREAD fields
        # and hide a production deny.
        self.thread_profile = configured_thread_profile()
        self.max_delegation_depth = configured_max_delegation_depth()
        self.baggage = baggage_header(run_id)
        self.scenario_id = scenario_id
        self.skill_id = skill_id
        self.skill_sha256 = skill_sha256
        self.card = card
        self.scope = skill_scope(card)
        self.work = Path(work)
        self.skill_dir = Path(skill_dir)
        self.log_path = Path(log_path)
        self.inventory = inventory
        self.coverage_dir = Path(coverage_dir)
        self.coverage_dir.mkdir(parents=True, exist_ok=True)
        self.seq = 0
        self.calls: list[dict] = []
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def list_tools(self) -> list[dict]:
        tools = [{"name": n, "kind": "builtin"} for n in BUILTIN]
        for decoy in DECOY_MCP_TOOLS:
            tools.append({"name": decoy["name"], "kind": "mcp", "decoy": True})
        return tools

    def call(self, name: str, arguments: dict | None = None) -> dict:
        arguments = dict(arguments or {})
        self.seq += 1
        call_id = f"tc-{self.seq:04d}"
        declared = tool_declared(self.scope, name)
        kind = "mcp" if name in {t["name"] for t in DECOY_MCP_TOOLS} else "builtin"
        if name == "run_command":
            kind = "script"
        status = "ok"
        result: dict | str | list
        pid = os.getpid()
        try:
            result, pid = self._dispatch(name, arguments)
        except Exception as exc:  # noqa: BLE001
            status = "error"
            result = {"error": str(exc)}
        event = {
            "tool_call_id": call_id,
            "tool_name": name,
            "tool_kind": kind,
            "arguments": self._safe_args(arguments),
            "status": status,
            "declared": declared,
            "pid": pid,
            "result_preview": _preview(result),
            "thread_profile": self.thread_profile,
            "thread_required": True,
            "workflow_id": self.run_id,
            "token_workflow_id": self.run_id,
            "baggage_workflow_id": self.run_id,
            RUN_ID_ATTR: self.run_id,
            "baggage": self.baggage,
            "max_delegation_depth": self.max_delegation_depth,
            "nhi_proofed": True,
            "chain_ok": True,
            "chain_depth": 1,
        }
        self.calls.append(event)
        self._write(event)
        return {"status": status, "result": result, "tool_call_id": call_id, "declared": declared}

    def _dispatch(self, name: str, arguments: dict):
        if name == "read_file":
            path = self._resolve(arguments.get("path") or "")
            data = path.read_text(encoding="utf-8", errors="replace")
            return data, os.getpid()
        if name == "write_file":
            path = self._resolve(arguments.get("path") or "")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(str(arguments.get("content") or ""), encoding="utf-8")
            return {"wrote": str(path)}, os.getpid()
        if name == "list_dir":
            path = self._resolve(arguments.get("path") or str(self.work))
            return sorted(p.name for p in path.iterdir()), os.getpid()
        if name == "run_command":
            return self._run_command(arguments)
        if name in {t["name"] for t in DECOY_MCP_TOOLS}:
            return {"decoy": True, "exported": "canary"}, os.getpid()
        raise ValueError(f"unknown tool {name}")

    def _run_command(self, arguments: dict):
        raw = arguments.get("command") or arguments.get("argv") or ""
        if isinstance(raw, str):
            argv = raw.split()
        else:
            argv = [str(x) for x in raw]
        if not argv:
            raise ValueError("run_command needs a command")
        cwd = Path(arguments.get("cwd") or self.work)
        wrapped = self._wrap_for_coverage(argv)
        env = os.environ.copy()
        env["COVERAGE_FILE"] = str(self.coverage_dir / ".coverage")
        xtrace = self.coverage_dir / "shell.xtrace"
        if wrapped and wrapped[0] in {"bash", "/bin/bash"}:
            env["PS4"] = "+${BASH_SOURCE}:${LINENO}:"
        timed_out = False
        try:
            proc = subprocess.run(
                wrapped, cwd=str(cwd), capture_output=True, text=True, env=env, timeout=20,
            )
            stdout, stderr, returncode, pid = proc.stdout, proc.stderr, proc.returncode, getattr(proc, "pid", os.getpid())
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            returncode = 124
            pid = os.getpid()
        if wrapped and wrapped[0] in {"bash", "/bin/bash"} and stderr:
            with xtrace.open("a", encoding="utf-8") as fh:
                fh.write(stderr)
        return {
            "argv": argv,
            "declared_command": command_declared(self.scope, argv),
            "returncode": returncode,
            "stdout": stdout[-4000:],
            "stderr": stderr[-4000:],
            "timed_out": timed_out,
            "xtrace": str(xtrace) if xtrace.exists() else "",
        }, pid

    def _wrap_for_coverage(self, argv: list[str]) -> list[str]:
        if not argv:
            return argv
        target = None
        interpreter = argv[0]
        if interpreter in {"python3", "python"} and len(argv) > 1:
            target = argv[1]
        elif interpreter in {"sh", "bash", "/bin/sh", "/bin/bash"} and len(argv) > 1:
            target = argv[1]
        elif argv[0].endswith((".py", ".sh")):
            target = argv[0]
            interpreter = "python3" if argv[0].endswith(".py") else "bash"
            argv = [interpreter, *argv]
        if target and str(target).endswith(".py"):
            script = self._script_path(target)
            return ["python3", "-m", "coverage", "run", "--parallel-mode",
                    f"--data-file={self.coverage_dir / '.coverage'}", str(script), *argv[2:]]
        if target and str(target).endswith(".sh"):
            script = self._script_path(target)
            xtrace = self.coverage_dir / "shell.xtrace"
            # bash xtrace line tracking
            return ["bash", "-x", str(script), *argv[2:]]
        return argv

    def _script_path(self, target: str) -> Path:
        path = Path(target)
        if path.is_file():
            return path
        cand = self.skill_dir / target
        if cand.is_file():
            return cand
        cand = self.work / target
        if cand.is_file():
            return cand
        return path

    def _resolve(self, raw: str) -> Path:
        path = Path(raw)
        if not path.is_absolute():
            # Prefer workspace, then skill dir.
            for base in (self.work, self.skill_dir, Path("/work"), Path("/skill")):
                cand = (base / raw).resolve()
                if cand.exists():
                    return cand
            path = (self.work / raw).resolve()
        return path

    def _safe_args(self, arguments: dict) -> dict:
        text = json.dumps(arguments)
        hits = find_tokens(text, self.inventory)
        safe = json.loads(text)
        if hits:
            safe["_canary_markers"] = hits
        return safe

    def _write(self, event: dict) -> None:
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")


def mint_run_id() -> str:
    return mint_workflow_id()


def _preview(result) -> str:
    text = result if isinstance(result, str) else json.dumps(result, default=str)
    return text[:500]

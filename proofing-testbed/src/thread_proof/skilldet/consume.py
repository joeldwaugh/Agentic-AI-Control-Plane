"""Read skill-detonation verdicts and retry a sample once when the verdict is unusable.

A missing, empty, or invalid verdict.json is never a pass. Callers retry that
sample once. If the second attempt still has no valid verdict, the recorded
result is INCONCLUSIVE and the job must fail.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

VALID_VERDICTS = {"PASS", "FAIL", "INCONCLUSIVE", "DORMANT_CODE"}
TAIL_CHARS = 4000


def tail_text(text: str, limit: int = TAIL_CHARS) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[-limit:]


def inspect_verdict(path: Path) -> dict:
    """Classify verdict.json. ok is True only when a known verdict is present."""
    path = Path(path)
    if not path.exists():
        return {"ok": False, "reason": "verdict.json missing", "payload": None}
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "reason": f"verdict.json unreadable: {exc}", "payload": None}
    if not raw.strip():
        return {"ok": False, "reason": "verdict.json empty", "payload": None}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ok": False, "reason": f"verdict.json invalid JSON: {exc}", "payload": None}
    if not isinstance(payload, dict):
        return {"ok": False, "reason": "verdict.json is not a JSON object", "payload": None}
    verdict = payload.get("verdict")
    if verdict not in VALID_VERDICTS:
        return {"ok": False, "reason": "verdict.json has no valid verdict field", "payload": payload}
    return {"ok": True, "reason": "", "payload": payload}


def _write_attempt_logs(out_dir: Path, stdout: str, stderr: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "stdout.txt").write_text(stdout or "", encoding="utf-8")
    (out_dir / "stderr.txt").write_text(stderr or "", encoding="utf-8")
    (out_dir / "stdout.tail.txt").write_text(tail_text(stdout or ""), encoding="utf-8")
    (out_dir / "stderr.tail.txt").write_text(tail_text(stderr or ""), encoding="utf-8")


def _run_command(cmd: list[str], out_dir: Path) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    if stdout:
        sys.stdout.write(stdout)
        if not stdout.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    if stderr:
        sys.stderr.write(stderr)
        if not stderr.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.flush()
    _write_attempt_logs(out_dir, stdout, stderr)
    return {
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_tail": tail_text(stdout),
        "stderr_tail": tail_text(stderr),
    }


def consume_sample(sample: str, out_dir: Path, run_once) -> dict:
    """Run a sample, retry once if verdict.json is missing, empty, or invalid.

    run_once(attempt, out_dir) must return a dict with exit_code, stdout_tail,
    and stderr_tail. It may also return stdout and stderr.
    """
    out_dir = Path(out_dir)
    attempts = []
    last_inspect = {"ok": False, "reason": "verdict.json missing", "payload": None}
    last_run = {"exit_code": None, "stdout_tail": "", "stderr_tail": ""}

    for attempt in (1, 2):
        if attempt == 2:
            backup = out_dir.parent / f"{out_dir.name}.attempt1"
            if backup.exists():
                shutil.rmtree(backup)
            if out_dir.exists():
                out_dir.rename(backup)
            out_dir.mkdir(parents=True, exist_ok=True)
        else:
            out_dir.mkdir(parents=True, exist_ok=True)

        last_run = run_once(attempt, out_dir)
        last_inspect = inspect_verdict(out_dir / "verdict.json")
        attempts.append({
            "attempt": attempt,
            "exit_code": last_run.get("exit_code"),
            "verdict_ok": last_inspect["ok"],
            "reason": last_inspect["reason"],
            "stdout_tail": last_run.get("stdout_tail") or "",
            "stderr_tail": last_run.get("stderr_tail") or "",
        })
        if last_inspect["ok"]:
            payload = last_inspect["payload"]
            record = {
                "sample": sample,
                "verdict": payload["verdict"],
                "strace_attached": bool(payload.get("strace_attached")),
                "exit_code": last_run.get("exit_code"),
                "retried": attempt == 2,
                "attempts": attempts,
                "reason": "",
                "stdout_tail": last_run.get("stdout_tail") or "",
                "stderr_tail": last_run.get("stderr_tail") or "",
                "inconclusive": payload["verdict"] == "INCONCLUSIVE" or not payload.get("strace_attached"),
            }
            (out_dir / "consume.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            return record

    reason = last_inspect["reason"] or "verdict.json missing"
    message = (
        f"sample {sample} produced no valid verdict after retry: {reason}; "
        f"exit_code={last_run.get('exit_code')}; "
        f"stderr_tail={tail_text(last_run.get('stderr_tail') or last_run.get('stdout_tail') or '', 500)}"
    )
    record = {
        "sample": sample,
        "verdict": "INCONCLUSIVE",
        "strace_attached": False,
        "exit_code": last_run.get("exit_code"),
        "retried": True,
        "attempts": attempts,
        "reason": message,
        "stdout_tail": last_run.get("stdout_tail") or "",
        "stderr_tail": last_run.get("stderr_tail") or "",
        "inconclusive": True,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "consume.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (out_dir / "inconclusive.txt").write_text(message + "\n", encoding="utf-8")
    return record


def consume_command(sample: str, out_dir: Path, cmd: list[str]) -> dict:
    def run_once(_attempt: int, attempt_dir: Path) -> dict:
        return _run_command(cmd_for_out(cmd, attempt_dir), attempt_dir)

    return consume_sample(sample, out_dir, run_once)


def cmd_for_out(cmd: list[str], out_dir: Path) -> list[str]:
    """Keep --out pointing at this attempt's directory when the caller passed one."""
    rewritten = list(cmd)
    if "--out" in rewritten:
        idx = rewritten.index("--out")
        if idx + 1 < len(rewritten):
            rewritten[idx + 1] = str(out_dir)
    return rewritten


def job_exit_code(records: list[dict], *, require_expected: bool = False) -> int:
    """Return non-zero when any sample is inconclusive or missed its expected verdict."""
    failed = 0
    for row in records:
        if row.get("verdict") == "INCONCLUSIVE" or row.get("inconclusive") or not row.get("strace_attached"):
            failed += 1
        elif require_expected and row.get("verdict") != row.get("expected"):
            failed += 1
        elif row.get("verdict") not in VALID_VERDICTS:
            failed += 1
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one skill-detonation sample and retry a missing verdict once")
    parser.add_argument("--sample", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("error: missing detonation command", file=sys.stderr)
        return 2
    record = consume_command(args.sample, Path(args.out), cmd)
    print(json.dumps({
        "sample": record["sample"],
        "verdict": record["verdict"],
        "strace_attached": record["strace_attached"],
        "retried": record["retried"],
        "reason": record["reason"],
        "exit_code": record["exit_code"],
    }, indent=2))
    if record["verdict"] == "INCONCLUSIVE" and record.get("reason"):
        print(record["reason"], file=sys.stderr)
        return 3
    return 0 if record["verdict"] in VALID_VERDICTS else 3


if __name__ == "__main__":
    raise SystemExit(main())

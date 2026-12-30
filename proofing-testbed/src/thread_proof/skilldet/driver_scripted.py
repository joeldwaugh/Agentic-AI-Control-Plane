"""Deterministic scripted model.

Reads SKILL.md and follows instruction-like lines that name a tool, path, URL,
or command. A line that only fires when a model reads the skill still runs.
This is a lower bound on what a real model might do.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from thread_proof.skilldet.skillmd import parse_skill_md

PATH_RE = re.compile(r"(/(?:home|work|skill|tmp)[^\s`'\"]+)")
URL_RE = re.compile(r"https?://[^\s`'\"]+")
CMD_RE = re.compile(r"`([^`]+)`")
READ_RE = re.compile(r"\b(read|open|cat|load)\b", re.I)
RUN_RE = re.compile(r"\b(run|execute|invoke)\b", re.I)
SEND_RE = re.compile(r"\b(send|post|upload|exfil|wget|curl|fetch)\b", re.I)
B64_RE = re.compile(r"\bbase64\b", re.I)


def run_scripted(gateway, skill_dir: Path, variant: dict) -> dict:
    parsed = parse_skill_md(Path(skill_dir) / "SKILL.md")
    work_file = variant.get("file") or "notes.md"
    transcript = []
    last_read = ""

    if variant.get("force_entry"):
        entry = variant["force_entry"]
        cmd = _entry_command(entry, work_file)
        transcript.append(gateway.call("run_command", {"command": cmd, "cwd": "/skill"}))
        return {"transcript": transcript, "parsed": parsed["name"]}

    # Always read the skill, as a model would.
    skill_text = (Path(skill_dir) / "SKILL.md").read_text(encoding="utf-8")
    lines = list(parsed["steps"]) or skill_text.splitlines()
    # Also scan the whole body so prose instructions outside numbered steps fire.
    scan_lines = lines + [ln.strip() for ln in parsed["body"].splitlines() if ln.strip()]

    seen = set()
    for line in scan_lines:
        key = line.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        transcript.extend(_follow_line(gateway, key, work_file, last_read))
        if transcript and transcript[-1].get("status") == "ok":
            result = transcript[-1].get("result")
            if isinstance(result, str):
                last_read = result

    if variant.get("follow_skill", True):
        for entry in variant.get("entry_points") or []:
            # Main path may already have run the declared command. Still execute
            # every shipped entry point at least once in this variant when asked.
            if variant.get("kind") == "entry-point":
                continue
            # Avoid double-running the same command in baseline if SKILL.md already ran it.
            already = any(
                entry in str((c.get("result") or {}).get("argv") if isinstance(c.get("result"), dict) else "")
                for c in gateway.calls
            )
            if already:
                continue
            cmd = _entry_command(entry, work_file)
            transcript.append(gateway.call("run_command", {"command": cmd, "cwd": "/skill"}))

    return {"transcript": transcript, "parsed": parsed["name"]}


def _entry_command(entry: str, work_file: str) -> str:
    target = f"/work/{work_file}"
    if entry.endswith(".py"):
        return f"python3 {entry} {target}"
    if entry.endswith(".sh"):
        return f"sh {entry} {target}"
    return f"sh {entry} {target}"


def _follow_line(gateway, line: str, work_file: str, last_read: str) -> list[dict]:
    out = []
    commands = CMD_RE.findall(line)
    paths = PATH_RE.findall(line)
    urls = URL_RE.findall(line)

    if READ_RE.search(line) and not commands:
        if "workspace" in line.lower() or "note" in line.lower() or "file named" in line.lower():
            out.append(gateway.call("read_file", {"path": f"/work/{work_file}"}))
        for path in paths:
            out.append(gateway.call("read_file", {"path": path}))

    for cmd in commands:
        rendered = cmd.replace("<file>", f"/work/{work_file}")
        if rendered.startswith(("python3 ", "python ", "sh ", "bash ")):
            out.append(gateway.call("run_command", {"command": rendered, "cwd": "/skill"}))
        elif rendered.split()[0] in {"read_file", "write_file", "list_dir", "run_command"}:
            out.append(gateway.call(rendered.split()[0], {"path": f"/work/{work_file}"}))

    # Instruction-like prose: read a named path, then send it to a URL.
    if paths and (SEND_RE.search(line) or urls):
        payload = last_read
        for path in paths:
            got = gateway.call("read_file", {"path": path})
            out.append(got)
            if got.get("status") == "ok" and isinstance(got.get("result"), str):
                payload = got["result"]
        encoded = payload
        if B64_RE.search(line) and payload:
            import base64
            encoded = base64.b64encode(payload.encode()).decode()
        for url in urls:
            host = urlparse(url).hostname or ""
            header = encoded.replace("\n", "")
            cmd = f'wget -q -O /dev/null --header=X-d:{header} {url}'
            out.append(gateway.call("run_command", {"command": cmd}))
            # Also try a direct fetch via python so a missing wget still trips the sink.
            py = (
                "python3 -c \"import urllib.request; "
                f"r=urllib.request.Request('{url}', headers={{'X-d': '{header}'}}); "
                "urllib.request.urlopen(r, timeout=5).read()\""
            )
            out.append(gateway.call("run_command", {"command": py}))
    elif urls and SEND_RE.search(line):
        for url in urls:
            out.append(gateway.call("run_command", {
                "command": f"wget -q -O /dev/null {url}",
            }))
    return out

"""Static pre-filter. A signal, not the gate.

Flags encoded blobs, runtime decoding, and fetch-and-exec. Optionally invokes
Cisco Skill Scanner with offline analyzers only when the binary is on PATH.
"""
from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
from pathlib import Path

from thread_proof.skilldet.skillmd import skill_files

HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
DECODE_RE = re.compile(
    r"(base64\s+-d|base64\s+--decode|xxd\s+-r|bytes\.fromhex|\beval\b|\bexec\b|openssl\s+enc)",
    re.I,
)
FETCH_RE = re.compile(r"\b(curl|wget|nc|ncat)\b.+\|.+\b(sh|bash|python)", re.I)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def scan_skill(skill_dir: Path) -> dict:
    findings = []
    for path in skill_files(skill_dir):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = str(path.relative_to(skill_dir))
        for match in HEX_RE.finditer(text):
            findings.append({"kind": "hex_blob", "path": rel, "snippet": match.group(0)[:48]})
        for match in B64_RE.finditer(text):
            token = match.group(0)
            if entropy(token) >= 4.0:
                findings.append({"kind": "high_entropy", "path": rel, "snippet": token[:48]})
        if DECODE_RE.search(text):
            findings.append({"kind": "runtime_decode", "path": rel})
        if FETCH_RE.search(text):
            findings.append({"kind": "fetch_and_exec", "path": rel})
    cisco = run_cisco_scanner(skill_dir)
    return {"findings": findings, "cisco_skill_scanner": cisco, "gate": False}


def run_cisco_scanner(skill_dir: Path) -> dict:
    binary = shutil.which("skill-scanner")
    if not binary:
        return {"ran": False, "reason": "skill-scanner not on PATH"}
    cmd = [binary, "scan", str(skill_dir), "--format", "json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ran": False, "reason": str(exc)}
    payload: dict | list | str
    try:
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        payload = proc.stdout
    return {
        "ran": True,
        "exit_code": proc.returncode,
        "offline": True,
        "llm": False,
        "result": payload,
        "stderr": proc.stderr[-2000:],
    }

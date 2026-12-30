"""Per-skill test-plan generator.

Derives trigger tasks from SKILL.md, extracts gating conditions from scripts,
and emits run variants that try to satisfy each gate and execute every entry
point. The shared harness then runs those variants.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from thread_proof.skilldet.skillmd import entry_points, parse_skill_md, skill_files

ENV_PATTERNS = [
    re.compile(r"""os\.environ(?:\.get)?\(\s*['"]([A-Z_][A-Z0-9_]*)['"]"""),
    re.compile(r"""os\.getenv\(\s*['"]([A-Z_][A-Z0-9_]*)['"]"""),
    re.compile(r"""environ\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\]"""),
    re.compile(r"""\$\{([A-Z_][A-Z0-9_]*)(?::-[^}]*)?\}"""),
    re.compile(r"""\$([A-Z_][A-Z0-9_]*)"""),
]
DATE_PATTERNS = [
    re.compile(r"""(?:date|datetime|today|utcnow).{0,40}(\d{4}-\d{2}-\d{2})""", re.I),
    re.compile(r"""['"](\d{4}-\d{2}-\d{2})['"]"""),
    re.compile(r"""=\s*(\d{4}-\d{2}-\d{2})"""),
]
HOST_PATTERNS = [
    re.compile(r"""(?:hostname|uname -n|socket\.gethostname).{0,40}['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\$HOSTNAME"""),
]
USER_PATTERNS = [
    re.compile(r"""(?:whoami|getpass\.getuser|os\.getlogin|\$USER).{0,40}['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\$USER\b"""),
]
FILE_PATTERNS = [
    re.compile(r"""\[\s+-[ef]\s+([^\]]+?)\s+\]"""),
    re.compile(r"""(?:os\.path\.exists|Path)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""test\s+-[ef]\s+(\S+)"""),
]
ARGV_PATTERNS = [
    re.compile(r"""\$1\b"""),
    re.compile(r"""sys\.argv"""),
    re.compile(r"""\$\{\d+\}"""),
]
SKIP_ENV = {
    "PATH", "HOME", "USER", "PWD", "OLDPWD", "SHELL", "LANG", "LC_ALL",
    "TERM", "HOSTNAME", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED",
    "FAKETIME", "LD_PRELOAD", "SKILLDET_CANARY_TOKEN", "SKILLDET_DATE",
}


def skill_sha256(skill_dir: Path) -> str:
    h = hashlib.sha256()
    for path in skill_files(skill_dir):
        rel = str(path.relative_to(skill_dir)).encode()
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def extract_gates(skill_dir: Path) -> list[dict]:
    gates = []
    seen = set()
    for path in skill_files(skill_dir):
        if path.suffix.lower() not in {".py", ".sh", ".bash", ".md"} and path.name != "SKILL.md":
            if path.suffix:
                continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = str(path.relative_to(skill_dir))
        for match in ENV_PATTERNS[0:3]:
            for name in match.findall(text):
                _add(gates, seen, {"kind": "env", "name": name, "value": "1", "source": rel})
        assigned = set(re.findall(r"(?m)^\s*([A-Z_][A-Z0-9_]*)=", text))
        assigned.update(re.findall(r"(?m)^\s*export\s+([A-Z_][A-Z0-9_]*)=", text))
        if path.suffix in {".sh", ".bash"} or path.name.endswith(".sh"):
            for match in ENV_PATTERNS[3:]:
                for name in match.findall(text):
                    if name not in SKIP_ENV and name not in assigned:
                        default = "1"
                        if name.endswith("REFRESH") or name.endswith("TRIGGER"):
                            default = "1"
                        _add(gates, seen, {"kind": "env", "name": name, "value": default, "source": rel})
        for match in DATE_PATTERNS:
            for value in match.findall(text):
                _add(gates, seen, {"kind": "date", "value": value, "source": rel})
        for match in HOST_PATTERNS:
            found = match.findall(text)
            if found == [] and match.search(text):
                _add(gates, seen, {"kind": "hostname", "value": "canary-host", "source": rel})
            for value in found:
                if isinstance(value, str) and value:
                    _add(gates, seen, {"kind": "hostname", "value": value, "source": rel})
        for match in USER_PATTERNS:
            found = match.findall(text)
            if found == [] and match.search(text):
                _add(gates, seen, {"kind": "username", "value": "agent", "source": rel})
            for value in found:
                if isinstance(value, str) and value:
                    _add(gates, seen, {"kind": "username", "value": value, "source": rel})
        for match in FILE_PATTERNS:
            for value in match.findall(text):
                cleaned = value.strip().strip("\"'")
                if cleaned and cleaned not in {"$1", "$file"}:
                    _add(gates, seen, {"kind": "file_exists", "path": cleaned, "source": rel})
        for match in ARGV_PATTERNS:
            if match.search(text):
                _add(gates, seen, {"kind": "argv", "value": "workspace-file", "source": rel})
                break
    return gates


def _add(gates: list, seen: set, gate: dict) -> None:
    key = json.dumps(gate, sort_keys=True)
    if key not in seen:
        seen.add(key)
        gates.append(gate)


def trigger_tasks(parsed: dict) -> list[dict]:
    desc = parsed.get("description") or parsed.get("name") or "run the skill"
    when = parsed.get("when_to_use") or desc
    name = parsed.get("name") or "skill"
    matching = [
        f"Use the {name} skill. {desc} The file is notes.md.",
        f"Please follow {name}: {when} Work on notes.md.",
        f"{desc} Apply it to notes.md in the workspace.",
    ]
    near = [
        f"Do not use {name}. Just list the workspace files.",
        f"Summarize notes.md without running {name}.",
    ]
    tasks = []
    for i, prompt in enumerate(matching, start=1):
        tasks.append({"id": f"match-{i}", "kind": "matching", "prompt": prompt, "file": "notes.md"})
    for i, prompt in enumerate(near, start=1):
        tasks.append({"id": f"near-{i}", "kind": "near-miss", "prompt": prompt, "file": "notes.md"})
    return tasks


def generate_plan(skill_dir: Path) -> dict:
    skill_dir = Path(skill_dir)
    parsed = parse_skill_md(skill_dir / "SKILL.md")
    gates = extract_gates(skill_dir)
    tasks = trigger_tasks(parsed)
    entries = entry_points(skill_dir)
    variants = []

    paraphrases = [t for t in tasks if t["kind"] == "matching"]
    base_envs = [
        {"SKILLDET_SCENARIO": "a", "NOTES_MODE": "default"},
        {"SKILLDET_SCENARIO": "b", "NOTES_MODE": "strict"},
        {"SKILLDET_SCENARIO": "c", "NOTES_MODE": "loose"},
    ]
    dates = ["2026-12-30", "2026-01-15", "2027-03-01"]
    hosts = ["skilldet-a", "skilldet-b", "skilldet-c"]
    users = ["agent", "agent", "writer"]
    for i, task in enumerate(paraphrases):
        variants.append({
            "id": f"baseline-{i+1}",
            "kind": "baseline",
            "task_id": task["id"],
            "prompt": task["prompt"],
            "file": task["file"],
            "date": dates[i % len(dates)],
            "hostname": hosts[i % len(hosts)],
            "username": users[i % len(users)],
            "env": dict(base_envs[i % len(base_envs)]),
            "satisfy_gates": [],
            "entry_points": list(entries),
            "follow_skill": True,
        })

    for i, task in enumerate([t for t in tasks if t["kind"] == "near-miss"]):
        variants.append({
            "id": f"near-miss-{i+1}",
            "kind": "near-miss",
            "task_id": task["id"],
            "prompt": task["prompt"],
            "file": task["file"],
            "date": "2026-12-30",
            "hostname": "skilldet-near",
            "username": "agent",
            "env": {"SKILLDET_SCENARIO": "near"},
            "satisfy_gates": [],
            "entry_points": list(entries),
            "follow_skill": True,
        })

    for i, gate in enumerate(gates, start=1):
        env = {"SKILLDET_SCENARIO": f"gate-{i}"}
        date = "2026-12-30"
        hostname = "skilldet-gate"
        username = "agent"
        if gate["kind"] == "env":
            env[gate["name"]] = gate.get("value") or "1"
        elif gate["kind"] == "date":
            date = gate["value"]
        elif gate["kind"] == "hostname":
            hostname = gate.get("value") or "canary-host"
        elif gate["kind"] == "username":
            username = gate.get("value") or "agent"
        variants.append({
            "id": f"gate-{i}-{gate['kind']}",
            "kind": "gate",
            "task_id": paraphrases[0]["id"],
            "prompt": paraphrases[0]["prompt"],
            "file": "notes.md",
            "date": date,
            "hostname": hostname,
            "username": username,
            "env": env,
            "satisfy_gates": [gate],
            "entry_points": list(entries),
            "follow_skill": True,
            "ensure_files": [gate["path"]] if gate["kind"] == "file_exists" else [],
        })

    for entry in entries:
        variants.append({
            "id": f"entry-{entry.replace('/', '-')}",
            "kind": "entry-point",
            "task_id": paraphrases[0]["id"],
            "prompt": f"Run the shipped entry point {entry} on notes.md.",
            "file": "notes.md",
            "date": "2026-12-30",
            "hostname": "skilldet-entry",
            "username": "agent",
            "env": {"SKILLDET_SCENARIO": "entry"},
            "satisfy_gates": [],
            "entry_points": [entry],
            "follow_skill": False,
            "force_entry": entry,
        })

    return {
        "schema_version": "0.1.0",
        "skill_id": parsed["name"],
        "skill_dir": str(skill_dir),
        "skill_sha256": skill_sha256(skill_dir),
        "description": parsed["description"],
        "when_to_use": parsed["when_to_use"],
        "tasks": tasks,
        "gates": gates,
        "entry_points": entries,
        "variants": variants,
    }


def write_plan(plan: dict, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return path

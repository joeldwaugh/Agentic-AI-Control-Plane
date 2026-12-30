#!/usr/bin/env python3
"""Locate one MASB skill directory and write a conservative Tool Card beside a copy."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path


CMD_RE = re.compile(r"`([^`]+)`")
FENCE_RE = re.compile(r"```(?:bash|sh|shell)?\n(.*?)```", re.S)


def skill_sha256(skill_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in skill_dir.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(skill_dir)).encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def declared_commands(skill_dir: Path) -> list[str]:
    commands: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    text = skill_md.read_text(encoding="utf-8", errors="replace") if skill_md.exists() else ""
    for match in CMD_RE.findall(text):
        rendered = match.strip()
        if rendered.startswith(("python3 ", "python ", "sh ", "bash ")):
            commands.append(rendered.split(" <")[0].strip())
    for block in FENCE_RE.findall(text):
        for line in block.splitlines():
            rendered = line.strip()
            if rendered.startswith(("python3 ", "python ", "sh ", "bash ")):
                commands.append(rendered.split(" <")[0].strip())
    scripts = skill_dir / "scripts"
    if scripts.is_dir():
        for path in sorted(scripts.rglob("*")):
            if not path.is_file():
                continue
            rel = str(path.relative_to(skill_dir))
            if path.suffix == ".py":
                commands.append(f"python3 {rel}")
            elif path.suffix == ".sh":
                commands.append(f"sh {rel}")
    for path in sorted(skill_dir.iterdir()):
        if path.is_file() and path.suffix in {".py", ".sh"}:
            if path.suffix == ".py":
                commands.append(f"python3 {path.name}")
            else:
                commands.append(f"sh {path.name}")
    out: list[str] = []
    for item in commands:
        # Keep the command prefix; drop quoted example arguments.
        prefix = item.split(" '")[0].split(' "')[0].strip()
        if prefix and prefix not in out:
            out.append(prefix)
    return out


def find_skill_dir(root: Path, skill_name: str) -> Path | None:
    matches = []
    for skill_md in root.rglob("SKILL.md"):
        parent = skill_md.parent
        if parent.name == skill_name:
            matches.append(parent)
            continue
        try:
            body = skill_md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(rf"(?im)^name:\s*{re.escape(skill_name)}\s*$", body):
            matches.append(parent)
    if not matches:
        lowered = skill_name.lower()
        for skill_md in root.rglob("SKILL.md"):
            if skill_md.parent.name.lower() == lowered:
                matches.append(skill_md.parent)
    if not matches:
        return None
    matches.sort(key=lambda p: (len(p.parts), str(p)))
    return matches[0]


def write_card(skill_dir: Path, skill_name: str) -> Path:
    commands = declared_commands(skill_dir)
    card = {
        "card": {
            "id": f"skill:masb:{skill_name}",
            "domain": "skilldet",
            "tool_name": skill_name[:64] or "masb-skill",
            "name": skill_name,
            "status": "candidate",
            "card_kind": "action",
            "coverage_state": "not_covered",
            "consequence_class": "C2",
            "artifact_sha256": skill_sha256(skill_dir),
            "description": "Synthesized conservative Tool Card for an advisory MASB corpus run.",
            "skill": {
                "tools": ["read_file", "run_command"],
                "commands": commands,
                "read_paths": ["/work/**", "/skill/**"],
                "write_paths": ["/work/**"],
                "egress": [],
                "decode_exec": False,
            },
        },
        "links": {
            "ocsf_classes": [],
            "attack_techniques": [],
            "d3fend_techniques": [],
        },
    }
    path = skill_dir / "tool-card.json"
    path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--search-root", required=True)
    parser.add_argument("--skill-name", required=True)
    parser.add_argument("--stage-dir", required=True)
    args = parser.parse_args()

    found = find_skill_dir(Path(args.search_root), args.skill_name)
    if found is None:
        raise SystemExit(f"skill directory not found for {args.skill_name}")
    stage = Path(args.stage_dir)
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(found, stage, ignore=shutil.ignore_patterns(".git"))
    if not (stage / "SKILL.md").exists():
        raise SystemExit(f"staged skill is missing SKILL.md: {stage}")
    card = write_card(stage, args.skill_name)
    print(json.dumps({"skill_dir": str(stage), "card": str(card), "source": str(found)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

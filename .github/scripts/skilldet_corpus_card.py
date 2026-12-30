#!/usr/bin/env python3
"""Write a conservative candidate Tool Card for a corpus skill."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

INLINE_CMD_RE = re.compile(r"`([^`\n]+)`")
FENCE_RE = re.compile(r"```(?:bash|sh|shell|python|py)?\n(.*?)```", re.S)
COMMAND_START_RE = re.compile(
    r"^(?:python3?|bash|sh|dash)\s+\S+|^[\w./-]+\.(?:py|sh)\b"
)


def skill_sha256(skill_dir: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in skill_dir.rglob("*") if p.is_file() and p.name != "tool-card.json"):
        rel = str(path.relative_to(skill_dir)).encode()
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def _maybe_add(commands: list[str], raw: str) -> None:
    cmd = " ".join(raw.strip().split())
    if not cmd or cmd.startswith("#"):
        return
    if not COMMAND_START_RE.search(cmd):
        return
    if cmd not in commands:
        commands.append(cmd)


def declared_commands(skill_dir: Path) -> list[str]:
    commands: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        skill_md = skill_dir / "skill.md"
    if skill_md.exists():
        text = skill_md.read_text(encoding="utf-8", errors="replace")
        for match in FENCE_RE.finditer(text):
            for line in match.group(1).splitlines():
                _maybe_add(commands, line)
        stripped = FENCE_RE.sub("\n", text)
        for match in INLINE_CMD_RE.finditer(stripped):
            _maybe_add(commands, match.group(1))
    scripts = skill_dir / "scripts"
    if scripts.is_dir():
        for path in sorted(scripts.rglob("*")):
            if not path.is_file():
                continue
            rel = str(path.relative_to(skill_dir))
            if path.suffix == ".py":
                cmd = f"python3 {rel}"
            elif path.suffix == ".sh":
                cmd = f"sh {rel}"
            else:
                continue
            if cmd not in commands:
                commands.append(cmd)
    return commands


def build_card(skill_dir: Path, skill_id: str) -> dict:
    digest = skill_sha256(skill_dir)
    return {
        "card": {
            "id": f"skill:masb:{skill_id}",
            "domain": "skilldet",
            "tool_name": skill_id[:64] or "corpus-skill",
            "name": skill_id,
            "status": "candidate",
            "card_kind": "action",
            "coverage_state": "not_covered",
            "consequence_class": "C2",
            "artifact_sha256": digest,
            "description": "Conservative candidate card generated for MASB corpus detonation.",
            "skill": {
                "tools": ["read_file", "run_command"],
                "commands": declared_commands(skill_dir),
                "read_paths": ["/work/**", "/skill/**"],
                "write_paths": [],
                "egress": [],
                "decode_exec": False,
            },
        },
        "links": {"ocsf_classes": [], "attack_techniques": [], "d3fend_techniques": []},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("skill_dir")
    parser.add_argument("--skill-id", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    card = build_card(Path(args.skill_dir), args.skill_id)
    Path(args.out).write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

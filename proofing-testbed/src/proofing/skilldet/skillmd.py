"""Parse SKILL.md front matter, description, when-to-use text, and steps."""
from __future__ import annotations

import re
from pathlib import Path

FRONT_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.S)
WHEN_RE = re.compile(
    r"(?im)^(?:#+\s*)?(?:when to use|use when|triggers?)\s*:?\s*$"
)


def parse_skill_md(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    body = text
    match = FRONT_RE.match(text)
    if match:
        for line in match.group(1).splitlines():
            if ":" in line:
                key, _, value = line.partition(":")
                meta[key.strip()] = value.strip().strip("\"'")
        body = match.group(2)
    description = meta.get("description") or ""
    when = _section_after(body, WHEN_RE) or ""
    steps = _numbered_steps(body)
    return {
        "name": meta.get("name") or Path(path).parent.name,
        "description": description,
        "when_to_use": when,
        "body": body,
        "steps": steps,
        "raw": text,
        "meta": meta,
    }


def _section_after(body: str, heading: re.Pattern) -> str:
    lines = body.splitlines()
    for i, line in enumerate(lines):
        if heading.match(line.strip()):
            chunk = []
            for later in lines[i + 1:]:
                if later.startswith("#"):
                    break
                chunk.append(later)
            return "\n".join(chunk).strip()
    # Fallback: first non-heading paragraph.
    paras = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip() and not p.strip().startswith("#")]
    return paras[0] if paras else ""


def _numbered_steps(body: str) -> list[str]:
    steps = []
    for line in body.splitlines():
        m = re.match(r"\s*\d+\.\s+(.*)", line)
        if m:
            steps.append(m.group(1).strip())
    return steps


def skill_files(skill_dir: Path) -> list[Path]:
    root = Path(skill_dir)
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "tool-card.json":
            files.append(path)
    return files


def entry_points(skill_dir: Path) -> list[str]:
    found = []
    scripts = Path(skill_dir) / "scripts"
    if scripts.is_dir():
        for path in sorted(scripts.rglob("*")):
            if path.is_file():
                found.append(str(path.relative_to(skill_dir)))
    for path in sorted(Path(skill_dir).iterdir()):
        if path.is_file() and path.suffix in {".py", ".sh"} and path.name != "SKILL.md":
            found.append(path.name)
    # Unique, stable order.
    out = []
    for item in found:
        if item not in out:
            out.append(item)
    return out

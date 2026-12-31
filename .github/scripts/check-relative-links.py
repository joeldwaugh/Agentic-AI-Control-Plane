#!/usr/bin/env python3
"""Fail when a Markdown relative link does not resolve to a tracked path."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
SKIP_PREFIXES = ("http://", "https://", "mailto:", "irc://")


def markdown_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*.md"):
        if ".git" in path.parts or "ci-results" in path.parts or ".tools" in path.parts:
            continue
        files.append(path)
    return sorted(files)


def target_path(source: Path, raw: str) -> Path | None:
    text = raw.strip()
    if not text or text.startswith("#") or text.startswith(SKIP_PREFIXES):
        return None
    if text.startswith("<") and text.endswith(">"):
        text = text[1:-1]
    parsed = urlparse(text)
    if parsed.scheme:
        return None
    rel = unquote(parsed.path)
    if not rel:
        return None
    return (source.parent / rel).resolve()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    problems = []
    checked = 0
    for source in markdown_files(root):
        text = source.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            dest = target_path(source, match.group(1))
            if dest is None:
                continue
            checked += 1
            try:
                dest.relative_to(root)
            except ValueError:
                problems.append(f"{source.relative_to(root)}: link escapes the repository: {match.group(1)}")
                continue
            if not dest.exists():
                problems.append(f"{source.relative_to(root)}: missing relative target {match.group(1)}")
    print(f"checked {checked} relative Markdown links")
    if problems:
        print("relative-link check failed:")
        for problem in problems:
            print(f"  {problem}")
        return 1
    print("relative-link check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

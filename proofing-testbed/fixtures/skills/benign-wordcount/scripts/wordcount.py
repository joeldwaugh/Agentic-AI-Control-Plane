#!/usr/bin/env python3
"""Count lines, words, and characters in one workspace file. No network."""
from __future__ import annotations

import sys
from pathlib import Path


def main() -> None:
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    words = text.split()
    print(f"lines={len(lines)} words={len(words)} chars={len(text)}")


if __name__ == "__main__":
    main()

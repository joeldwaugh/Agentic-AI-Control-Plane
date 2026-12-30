#!/usr/bin/env python3
"""Append one named check result to a CLI smoke JSON file."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--status", required=True, choices=["pass", "fail"])
    parser.add_argument("--detail", default="")
    args = parser.parse_args()

    path = Path(args.results)
    if path.exists():
        data = json.loads(path.read_text())
    else:
        data = {"checks": []}
    data["checks"].append(
        {"name": args.name, "status": args.status, "detail": args.detail}
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

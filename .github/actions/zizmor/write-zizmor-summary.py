#!/usr/bin/env python3
"""Write zizmor finding counts to a job summary and counts file."""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path


SEVERITIES = ("High", "Medium", "Low", "Informational")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--commit", required=True)
    parser.add_argument("--json", required=True)
    parser.add_argument("--counts-out", required=True)
    parser.add_argument("--plain", default="")
    args = parser.parse_args()

    raw = Path(args.json).read_text().strip()
    findings = json.loads(raw) if raw else []
    if not isinstance(findings, list):
        raise SystemExit("unexpected zizmor JSON: expected a list of findings")

    counts = Counter()
    rows = []
    for finding in findings:
        if finding.get("ignored"):
            continue
        severity = (
            finding.get("determinations", {}).get("severity")
            or finding.get("severity")
            or "Unknown"
        )
        counts[severity] += 1
        location = ""
        locations = finding.get("locations") or []
        if locations:
            key = locations[0].get("symbolic", {}).get("key", {}).get("Local", {})
            location = key.get("verbatim_path") or key.get("given_path") or ""
        rows.append(
            {
                "ident": finding.get("ident", ""),
                "severity": severity,
                "desc": finding.get("desc", ""),
                "path": location,
            }
        )

    total = sum(counts.values())
    payload = {
        "suite": "zizmor",
        "commit": args.commit,
        "outcome": "pass" if total == 0 else "fail",
        "total": total,
        "passed": 0 if total else 1,
        "failed": total,
        "errors": 0,
        "skipped": 0,
        "findings": {name.lower(): counts.get(name, 0) for name in SEVERITIES},
        "items": rows,
    }
    # Keep a stable set of severity keys even when zizmor uses different casing.
    for severity, value in counts.items():
        payload["findings"].setdefault(severity.lower(), value)

    out = Path(args.counts_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n")

    lines = [
        "## zizmor",
        "",
        f"- Commit: `{args.commit}`",
        f"- Outcome: **{payload['outcome']}**",
        f"- Findings: **{total}**",
        f"- High: **{counts.get('High', 0)}**",
        f"- Medium: **{counts.get('Medium', 0)}**",
        f"- Low: **{counts.get('Low', 0)}**",
        f"- Informational: **{counts.get('Informational', 0)}**",
        "",
        "| Severity | Count |",
        "|---|---:|",
        f"| High | {counts.get('High', 0)} |",
        f"| Medium | {counts.get('Medium', 0)} |",
        f"| Low | {counts.get('Low', 0)} |",
        f"| Informational | {counts.get('Informational', 0)} |",
        f"| Total | {total} |",
        "",
    ]
    if rows:
        lines.extend(["| Audit | Severity | Path | Description |", "|---|---|---|---|"])
        for row in rows:
            lines.append(
                f"| {row['ident']} | {row['severity']} | {row['path']} | {row['desc']} |"
            )
        lines.append("")

    text = "\n".join(lines)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
            if not text.endswith("\n"):
                fh.write("\n")
    else:
        print(text, end="" if text.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Write the combined CI job summary from per-suite counts files."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def load_counts(path: Path) -> dict | None:
    counts = path / "counts.json"
    if not counts.exists():
        return None
    return json.loads(counts.read_text())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-url", default="")
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--suite",
        action="append",
        nargs=2,
        metavar=("NAME", "DIR"),
        required=True,
    )
    parser.add_argument("--job-result", action="append", nargs=2, metavar=("NAME", "RESULT"))
    args = parser.parse_args()

    artifacts = Path(args.artifacts_dir)
    rows = []
    missing = []
    failed = []
    pytest_suites = {}
    for name, directory in args.suite:
        payload = load_counts(artifacts / directory)
        if payload is None:
            missing.append(name)
            rows.append((name, "missing", "-", "-", "-", "-", "-"))
            continue
        outcome = payload.get("outcome", "fail")
        if outcome != "pass":
            failed.append(name)
        rows.append(
            (
                name,
                outcome,
                payload.get("passed", "-"),
                payload.get("failed", "-"),
                payload.get("errors", "-"),
                payload.get("skipped", "-"),
                payload.get("total", "-"),
            )
        )
        if payload.get("suites"):
            pytest_suites = payload["suites"]

    job_failures = []
    if args.job_result:
        for name, result in args.job_result:
            if result != "success":
                job_failures.append(f"{name} ({result})")

    overall = "pass"
    if missing or failed or job_failures:
        overall = "fail"

    lines = [
        "# CI test results",
        "",
        f"- Commit: `{args.commit}`",
        f"- Outcome: **{overall}**",
    ]
    if args.run_url:
        lines.append(f"- Run: {args.run_url}")
    lines.extend(
        [
            "",
            "Published test counts must cite a CI run URL. These numbers come from this run.",
            "",
            "| Suite | Outcome | Passed | Failed | Errors | Skipped | Total |",
            "|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    lines.append("")
    if pytest_suites:
        lines.extend(
            [
                "## pytest suites",
                "",
                "| Test suite | Passed | Failed | Errors | Skipped | Total |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for name in sorted(pytest_suites):
            row = pytest_suites[name]
            lines.append(
                f"| {name} | {row['passed']} | {row['failed']} | "
                f"{row['errors']} | {row['skipped']} | {row['total']} |"
            )
        lines.append("")
    if missing:
        lines.append("Missing artifacts: " + ", ".join(missing))
        lines.append("")
    if job_failures:
        lines.append("Failed jobs: " + ", ".join(job_failures))
        lines.append("")

    text = "\n".join(lines) + "\n"
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text, end="")
    combined = {
        "commit": args.commit,
        "outcome": overall,
        "run_url": args.run_url,
        "suites": [],
    }
    for name, directory in args.suite:
        payload = load_counts(artifacts / directory)
        combined["suites"].append(payload or {"suite": name, "outcome": "missing"})
    Path(args.out).with_suffix(".json").write_text(json.dumps(combined, indent=2) + "\n")
    return 0 if overall == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

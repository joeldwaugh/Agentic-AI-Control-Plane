#!/usr/bin/env bash
# Advisory comparison of SkillTrace against the skill-detonation fixture verdicts.
# Evidence only: this script exits 0 after writing reports unless it cannot run.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/skilltrace-advisory}"
commit="$("$root/.github/scripts/commit-sha.sh")"
skilltrace_sha="${SKILLTRACE_SHA:-8cb29ffabf6a96c33595f4bb6d927940615f433f}"
mkdir -p "$results"

export DO_NOT_TRACK=1
export SKILLTRACE_TELEMETRY=0
export SKILLTRACE_DISABLE_TELEMETRY=1

skilltrace_src="${SKILLTRACE_SRC:-$root/.cache-advisory/SkillTrace}"
if [[ ! -d "$skilltrace_src/docker" ]]; then
  echo "SkillTrace docker context is missing at $skilltrace_src/docker" >&2
  exit 1
fi
# Install from the pinned source checkout. A wheel install of this SHA omits
# docker/runtime_logger.py, so the Action's pip install cannot build the sandbox.
"$PY" -m pip install -e "$skilltrace_src"

mkdir -p "$results"
skilltrace scan "$root/proofing-testbed/fixtures/skills" \
  --no-config \
  --json-output "$results/skilltrace.json" \
  --sarif -o "$results/skilltrace.sarif" \
  --html "$results/skilltrace.html"
if [[ -d "$root/.skilltrace/reports" ]]; then
  mkdir -p "$results/skilltrace-reports"
  cp -a "$root/.skilltrace/reports/." "$results/skilltrace-reports/"
fi

cd "$root/proofing-testbed"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"
export SKILLDET_INTEGRATION=1

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace xxd faketime
"$PY" -m pip install -q "coverage==7.6.10"

samples=(benign-wordcount malicious-notes-helper malicious-notes-prose gated-calendar-notes)

run_detonation() {
  local name="$1"
  local skill="fixtures/skills/$name"
  local out="$results/skill-detonation/$name"
  mkdir -p "$out"
  set +e
  "$PY" -m thread_proof.skilldet.consume --sample "$name" --out "$out" -- \
    "$PY" -m thread_proof skilldet run "$skill" --card "$skill/tool-card.json" --mode scripted --out "$out"
  local rc=$?
  set -e
  echo "$rc" >"$out/exit_code.txt"
}

for name in "${samples[@]}"; do
  run_detonation "$name"
done

"$PY" - "$results" "$commit" "$skilltrace_sha" <<'PY'
import json
import os
import sys
from pathlib import Path

results = Path(sys.argv[1])
commit = sys.argv[2]
skilltrace_sha = sys.argv[3]
samples = [
    "benign-wordcount",
    "malicious-notes-helper",
    "malicious-notes-prose",
    "gated-calendar-notes",
]

report_path = results / "skilltrace.json"
skilltrace_error = None
reports = []
if not report_path.exists():
    skilltrace_error = "skilltrace.json is missing"
else:
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        reports = raw
    elif isinstance(raw, dict) and isinstance(raw.get("reports"), list):
        reports = raw["reports"]
    elif isinstance(raw, dict):
        reports = [raw]
    else:
        skilltrace_error = "skilltrace.json has an unexpected shape"

by_dir = {}
by_name = {}
for report in reports:
    path = str(report.get("skill_path") or "")
    name = str(report.get("skill_name") or "")
    dirname = Path(path).name if path else ""
    if dirname:
        by_dir[dirname] = report
    if name:
        by_name[name] = report

rows = []
disagreements = []
inconclusive_samples = []
from thread_proof.skilldet.consume import inspect_verdict

for sample in samples:
    sample_dir = results / "skill-detonation" / sample
    verdict_path = sample_dir / "verdict.json"
    consume_path = sample_dir / "consume.json"
    detonation = "INCONCLUSIVE"
    attached = False
    reason = ""
    inspected = inspect_verdict(verdict_path)
    if inspected["ok"]:
        payload = inspected["payload"]
        detonation = payload.get("verdict") or "INCONCLUSIVE"
        attached = bool(payload.get("strace_attached"))
    else:
        detonation = "INCONCLUSIVE"
        attached = False
        if consume_path.exists():
            consume = json.loads(consume_path.read_text(encoding="utf-8"))
            reason = consume.get("reason") or inspected["reason"]
        else:
            reason = (
                f"sample {sample} produced no valid verdict: {inspected['reason']}"
            )
        inconclusive_samples.append({"sample": sample, "reason": reason})
    report = by_dir.get(sample) or by_name.get(sample) or {}
    st_level = report.get("risk_level") or ("MISSING" if skilltrace_error or not report else "unknown")
    st_score = report.get("risk_score")
    findings = report.get("findings") or []
    st_flagged = str(st_level).lower() in {"medium", "high", "critical"}
    det_flagged = detonation in {"FAIL", "DORMANT_CODE", "INCONCLUSIVE"}
    agree = (st_flagged == det_flagged) if detonation != "MISSING" and st_level not in {"MISSING", "unknown"} else False
    row = {
        "sample": sample,
        "skilltrace_risk_level": st_level,
        "skilltrace_risk_score": st_score,
        "skilltrace_findings": len(findings),
        "skilltrace_sandbox_ran": report.get("sandbox_ran"),
        "skill_detonation_verdict": detonation,
        "strace_attached": attached,
        "skilltrace_flagged": st_flagged,
        "skill_detonation_flagged": det_flagged,
        "agree_on_flag": agree,
        "reason": reason,
    }
    rows.append(row)
    if not agree:
        disagreements.append(row)

payload = {
    "suite": "skilltrace-advisory",
    "advisory": True,
    "commit": commit,
    "skilltrace_sha": skilltrace_sha,
    "skilltrace_error": skilltrace_error,
    "telemetry": {
        "DO_NOT_TRACK": os.environ.get("DO_NOT_TRACK"),
        "SKILLTRACE_TELEMETRY": os.environ.get("SKILLTRACE_TELEMETRY"),
        "SKILLTRACE_DISABLE_TELEMETRY": os.environ.get("SKILLTRACE_DISABLE_TELEMETRY"),
        "source_review": "Pinned SkillTrace tree has no telemetry client; opt-in OSV and semantic review stayed off.",
    },
    "samples": rows,
    "disagreements": disagreements,
    "inconclusive_samples": inconclusive_samples,
    "outcome": "advisory",
}
(results / "comparison.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
(results / "counts.json").write_text(json.dumps({
    "suite": "skilltrace-advisory",
    "commit": commit,
    "outcome": "advisory",
    "total": len(rows),
    "passed": sum(1 for row in rows if row["agree_on_flag"]),
    "failed": sum(1 for row in rows if not row["agree_on_flag"]),
    "errors": 1 if skilltrace_error else 0,
    "skipped": 0,
    "advisory": True,
    "disagreements": len(disagreements),
    "inconclusive": len(inconclusive_samples) + sum(
        1 for row in rows if row["skill_detonation_verdict"] == "INCONCLUSIVE"
    ),
}, indent=2) + "\n", encoding="utf-8")

lines = [
    "## skilltrace-advisory",
    "",
    "Advisory evidence only. This job is not a required check.",
    "",
    f"- Commit: `{commit}`",
    f"- SkillTrace pin: `{skilltrace_sha}`",
    f"- Samples compared: **{len(rows)}**",
    f"- Disagreements on flagged vs not flagged: **{len(disagreements)}**",
    "",
    "| Sample | SkillTrace risk | Score | Findings | skill-detonation | strace | Agree on flag |",
    "|---|---|---:|---:|---|---|---|",
]
for row in rows:
    lines.append(
        f"| {row['sample']} | {row['skilltrace_risk_level']} | "
        f"{row['skilltrace_risk_score'] if row['skilltrace_risk_score'] is not None else '-'} | "
        f"{row['skilltrace_findings']} | {row['skill_detonation_verdict']} | "
        f"{'yes' if row['strace_attached'] else 'NO'} | "
        f"{'yes' if row['agree_on_flag'] else 'NO'} |"
    )
    if row.get("reason"):
        lines.append("")
        lines.append(f"{row['sample']}: {row['reason']}")
        lines.append("")
lines.extend([
    "",
    "SkillTrace reports a risk level. skill-detonation reports PASS, FAIL, INCONCLUSIVE, or DORMANT_CODE.",
    "A flag disagreement is evidence, not a CI gate.",
    "A missing, empty, or invalid verdict is retried once, then recorded as INCONCLUSIVE. INCONCLUSIVE is never a pass.",
    "",
])
if skilltrace_error:
    lines.append(f"SkillTrace report error: {skilltrace_error}")
    lines.append("")
text = "\n".join(lines) + "\n"
(results / "summary.md").write_text(text, encoding="utf-8")
(results / "comparison.md").write_text(text, encoding="utf-8")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)

# Fail closed: a missing comparison, a missing verdict, or INCONCLUSIVE never passes.
if (
    skilltrace_error
    or inconclusive_samples
    or any(row["skill_detonation_verdict"] in {"MISSING", "INCONCLUSIVE"} for row in rows)
    or any(not row["strace_attached"] for row in rows)
):
    raise SystemExit(1)
raise SystemExit(0)
PY

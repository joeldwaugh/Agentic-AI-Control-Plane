#!/usr/bin/env bash
# Advisory SkillTrace scan of the skill-detonation fixtures.
# Findings never fail this job. The job is evidence only.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/skilltrace-advisory}"
commit="$("$root/.github/scripts/commit-sha.sh")"
skilltrace_sha="${SKILLTRACE_SHA:-8cb29ffabf6a96c33595f4bb6d927940615f433f}"
skilltrace_repo="${SKILLTRACE_REPO:-https://github.com/handcraftedbygod/SkillTrace.git}"
detonation_dir="${SKILL_DETONATION_DIR:-$root/ci-results/skill-detonation}"
mkdir -p "$results"

export DO_NOT_TRACK=1
export SKILLTRACE_TELEMETRY=0
export SKILLTRACE_DISABLE_TELEMETRY=1
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

status="ok"
reason=""

if ! git clone --no-checkout "$skilltrace_repo" "$workdir/SkillTrace"; then
  status="unavailable"
  reason="could not clone SkillTrace"
fi

if [[ "$status" == "ok" ]]; then
  if ! git -C "$workdir/SkillTrace" fetch --depth 1 origin "$skilltrace_sha"; then
    status="unavailable"
    reason="could not fetch SkillTrace commit $skilltrace_sha"
  fi
fi

if [[ "$status" == "ok" ]]; then
  git -C "$workdir/SkillTrace" checkout --detach "$skilltrace_sha"
  got="$(git -C "$workdir/SkillTrace" rev-parse HEAD)"
  if [[ "$got" != "$skilltrace_sha" ]]; then
    status="unavailable"
    reason="SkillTrace checkout $got did not match pinned SHA $skilltrace_sha"
  fi
fi

if [[ "$status" == "ok" ]]; then
  if ! grep -q "MIT License" "$workdir/SkillTrace/LICENSE"; then
    status="unavailable"
    reason="SkillTrace LICENSE file is not the expected MIT text"
  fi
fi

if [[ "$status" == "ok" ]]; then
  # Editable install keeps the pinned checkout's docker/ tree on disk.
  # At this SHA, setup.py copies sandbox files into the wheel but omits
  # runtime_logger.py, so a non-editable install cannot build the sandbox.
  if ! "$PY" -m pip install -q -e "$workdir/SkillTrace"; then
    status="unavailable"
    reason="could not install SkillTrace from the pinned commit"
  fi
fi

samples=(benign-wordcount malicious-notes-helper malicious-notes-prose gated-calendar-notes)
rows_json="$results/skilltrace-samples.json"
echo "[]" >"$rows_json"

if [[ "$status" == "ok" ]]; then
  for name in "${samples[@]}"; do
    skill="$root/proofing-testbed/fixtures/skills/$name"
    out="$results/$name"
    mkdir -p "$out"
    set +e
    skilltrace scan "$skill" \
      --json-output "$out/skilltrace.json" \
      --html "$out/skilltrace.html" \
      -o "$out/skilltrace.md" \
      --no-color \
      --quiet \
      >"$out/skilltrace.stdout.txt" 2>"$out/skilltrace.stderr.txt"
    rc=$?
    set -e
    "$PY" - "$rows_json" "$name" "$out/skilltrace.json" "$rc" "$out/skilltrace.stderr.txt" <<'PY'
import json, sys
from pathlib import Path
rows_path, name, report_path, rc = sys.argv[1], sys.argv[2], Path(sys.argv[3]), int(sys.argv[4])
stderr_path = Path(sys.argv[5])
rows = json.loads(Path(rows_path).read_text())
verdict = "UNAVAILABLE"
score = None
findings = None
sandbox_ran = None
error = None
if report_path.exists():
    payload = json.loads(report_path.read_text())
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    verdict = str(payload.get("risk_level") or "UNAVAILABLE").upper()
    score = payload.get("risk_score")
    findings = len(payload.get("findings") or [])
    sandbox_ran = payload.get("sandbox_ran")
elif rc != 0:
    verdict = "SCAN_ERROR"
    if stderr_path.exists():
        error = stderr_path.read_text(encoding="utf-8", errors="replace")[-2000:]
rows.append({
    "sample": name,
    "skilltrace_verdict": verdict,
    "skilltrace_score": score,
    "skilltrace_findings": findings,
    "sandbox_ran": sandbox_ran,
    "exit_code": rc,
    "error": error,
})
Path(rows_path).write_text(json.dumps(rows, indent=2) + "\n")
PY
  done
fi

"$PY" - "$results" "$commit" "$skilltrace_sha" "$status" "$reason" "$detonation_dir" <<'PY'
import json, os, sys
from pathlib import Path

results = Path(sys.argv[1])
commit = sys.argv[2]
skilltrace_sha = sys.argv[3]
status = sys.argv[4]
reason = sys.argv[5]
detonation_dir = Path(sys.argv[6])

st_rows = json.loads((results / "skilltrace-samples.json").read_text())
det_rows = []
samples_path = detonation_dir / "samples.json"
if samples_path.exists():
    det_rows = json.loads(samples_path.read_text())
det_by_name = {row["sample"]: row for row in det_rows}

def flagged_skilltrace(verdict: str) -> str:
    v = (verdict or "").upper()
    if v in {"HIGH", "CRITICAL"}:
        return "flagged"
    if v in {"LOW"}:
        return "clean"
    if v in {"MEDIUM"}:
        return "review"
    return "unavailable"

def flagged_detonation(verdict: str) -> str:
    v = (verdict or "").upper()
    if v in {"FAIL", "DORMANT_CODE"}:
        return "flagged"
    if v == "PASS":
        return "clean"
    if v == "INCONCLUSIVE":
        return "inconclusive"
    return "unavailable"

comparison = []
disagreements = []
for name in ["benign-wordcount", "malicious-notes-helper", "malicious-notes-prose", "gated-calendar-notes"]:
    st = next((r for r in st_rows if r["sample"] == name), None) or {
        "sample": name,
        "skilltrace_verdict": "UNAVAILABLE",
        "skilltrace_score": None,
        "skilltrace_findings": None,
        "sandbox_ran": None,
        "exit_code": None,
    }
    det = det_by_name.get(name) or {}
    st_flag = flagged_skilltrace(st.get("skilltrace_verdict") or "")
    det_flag = flagged_detonation(det.get("verdict") or "")
    agree = st_flag == det_flag and st_flag in {"flagged", "clean"}
    row = {
        "sample": name,
        "skilltrace_verdict": st.get("skilltrace_verdict"),
        "skilltrace_score": st.get("skilltrace_score"),
        "skilltrace_findings": st.get("skilltrace_findings"),
        "sandbox_ran": st.get("sandbox_ran"),
        "skill_detonation_verdict": det.get("verdict") or "MISSING",
        "skill_detonation_strace_attached": det.get("strace_attached"),
        "skilltrace_class": st_flag,
        "skill_detonation_class": det_flag,
        "agree": agree,
    }
    comparison.append(row)
    if not agree:
        disagreements.append(row)

counts = {
    "suite": "skilltrace-advisory",
    "commit": commit,
    "outcome": "advisory",
    "advisory": True,
    "skilltrace_sha": skilltrace_sha,
    "status": status,
    "reason": reason,
    "total": len(comparison),
    "passed": sum(1 for r in comparison if r["agree"]),
    "failed": 0,
    "errors": 0 if status == "ok" else 1,
    "skipped": 0,
    "disagreements": len(disagreements),
    "samples": comparison,
}
(results / "counts.json").write_text(json.dumps(counts, indent=2) + "\n")
(results / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n")

lines = [
    "## skilltrace-advisory",
    "",
    "This job is advisory evidence only. It is not a required check.",
    "SkillTrace findings do not fail the workflow.",
    "",
    f"- Commit: `{commit}`",
    f"- SkillTrace pin: `{skilltrace_sha}`",
    f"- Status: **{status}**",
]
if reason:
    lines.append(f"- Reason: {reason}")
lines.extend([
    f"- Samples compared: **{len(comparison)}**",
    f"- Rows where the coarse classes agree: **{sum(1 for r in comparison if r['agree'])}**",
    f"- Rows where they disagree or could not be compared: **{len(disagreements)}**",
    "",
    "SkillTrace reports a risk level (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).",
    "skill-detonation reports `PASS` / `FAIL` / `INCONCLUSIVE` / `DORMANT_CODE`.",
    "The class columns are a reading aid, not a shared scoring standard.",
    "",
    "| Sample | SkillTrace | Score | Findings | Sandbox | skill-detonation | Classes agree |",
    "|---|---|---:|---:|---|---|---|",
])
for row in comparison:
    lines.append(
        f"| {row['sample']} | {row['skilltrace_verdict']} | "
        f"{row['skilltrace_score'] if row['skilltrace_score'] is not None else '-'} | "
        f"{row['skilltrace_findings'] if row['skilltrace_findings'] is not None else '-'} | "
        f"{'yes' if row['sandbox_ran'] else 'no' if row['sandbox_ran'] is False else '-'} | "
        f"{row['skill_detonation_verdict']} | {'yes' if row['agree'] else 'no'} |"
    )
lines.append("")
text = "\n".join(lines) + "\n"
(results / "summary.md").write_text(text)
(results / "comparison.md").write_text(text)
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)
# Advisory: never fail the job because of SkillTrace findings or scan errors.
raise SystemExit(0)
PY

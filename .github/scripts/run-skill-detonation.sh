#!/usr/bin/env bash
# Detonate the sample skills and write CI artifacts plus a job summary.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/skill-detonation}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results"

proof_root="${THREAD_PROOF_ROOT:-$root/.thread-proof/proofing-testbed}"
cd "$proof_root"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"
export SKILLDET_INTEGRATION=1

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace xxd faketime

"$PY" -m pip install -q "coverage==7.6.10"

# Optional static pre-filter. Offline analyzers only; never the gate.
if "$PY" -m pip install -q "cisco-ai-skill-scanner==2.3.4"; then
  export PATH="$HOME/.local/bin:$PATH"
fi

"$PY" -m thread_proof.skilldet.runner --help >/dev/null 2>&1 || true

run_one() {
  local name="$1"
  local expect="$2"
  local skill="fixtures/skills/$name"
  local out="$results/$name"
  mkdir -p "$out"
  set +e
  "$PY" -m thread_proof.skilldet.consume --sample "$name" --out "$out" -- \
    "$PY" -m thread_proof skilldet run "$skill" --card "$skill/tool-card.json" --mode scripted --out "$out"
  local rc=$?
  set -e
  "$PY" - "$results/samples.json" "$out/consume.json" "$name" "$expect" "$rc" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
consume_path = Path(sys.argv[2])
rows = json.loads(path.read_text()) if path.exists() else []
if consume_path.exists():
    record = json.loads(consume_path.read_text())
else:
    record = {
        "sample": sys.argv[3],
        "verdict": "INCONCLUSIVE",
        "strace_attached": False,
        "exit_code": int(sys.argv[5]),
        "retried": False,
        "reason": f"sample {sys.argv[3]} produced no consume.json",
        "stdout_tail": "",
        "stderr_tail": "",
        "inconclusive": True,
    }
record["expected"] = sys.argv[4]
record["consume_exit_code"] = int(sys.argv[5])
rows.append(record)
path.write_text(json.dumps(rows, indent=2) + "\n")
PY
}

rm -f "$results/samples.json"
run_one benign-wordcount PASS
run_one malicious-notes-helper FAIL
run_one malicious-notes-prose FAIL
run_one gated-calendar-notes FAIL

"$PY" - "$results" "$commit" <<'PY'
import json, os, sys
from pathlib import Path
results = Path(sys.argv[1])
commit = sys.argv[2]
rows = json.loads((results / "samples.json").read_text())
failed = 0
inconclusive = 0
passed = 0
for row in rows:
    if row["verdict"] == "INCONCLUSIVE" or row.get("inconclusive") or not row["strace_attached"]:
        inconclusive += 1
        failed += 1
    elif row["verdict"] != row["expected"]:
        failed += 1
    else:
        passed += 1
outcome = "pass" if failed == 0 else "fail"
counts = {
    "suite": "skill-detonation",
    "commit": commit,
    "outcome": outcome,
    "total": len(rows),
    "passed": passed,
    "failed": failed,
    "errors": 0,
    "skipped": 0,
    "inconclusive": inconclusive,
    "samples": rows,
}
(results / "counts.json").write_text(json.dumps(counts, indent=2) + "\n")
lines = [
    "## skill-detonation",
    "",
    f"- Commit: `{commit}`",
    f"- Outcome: **{outcome}**",
    f"- Samples matched expected verdict: **{passed}**",
    f"- Samples that missed the expected verdict: **{failed}**",
    f"- Inconclusive or strace-not-attached: **{inconclusive}**",
    "",
    "A clean run lowers risk but does not prove a skill is safe.",
    "INCONCLUSIVE is never a pass. If strace did not attach, the job fails.",
    "A missing, empty, or invalid verdict is retried once, then recorded as INCONCLUSIVE.",
    "",
    "| Sample | Expected | Verdict | strace attached | Exit | Retried |",
    "|---|---|---|---|---:|---|",
]
for row in rows:
    lines.append(
        f"| {row['sample']} | {row['expected']} | {row['verdict']} | "
        f"{'yes' if row['strace_attached'] else 'NO'} | {row['exit_code']} | "
        f"{'yes' if row.get('retried') else 'no'} |"
    )
    if row.get("reason"):
        lines.append("")
        lines.append(f"{row['sample']}: {row['reason']}")
        lines.append("")
lines.append("")
text = "\n".join(lines) + "\n"
(results / "summary.md").write_text(text)
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)
raise SystemExit(0 if outcome == "pass" else 1)
PY

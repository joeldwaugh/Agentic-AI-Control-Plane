#!/usr/bin/env bash
# Advisory MASB corpus detonation. Evidence only; sample FAIL verdicts do not fail the job.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/masb-corpus}"
commit="$("$root/.github/scripts/commit-sha.sh")"
masb_sha="${MASB_SHA:-f7d28b1a9de4eb33d552529cf79d1065d765f6c3}"
masb_repo="${MASB_REPO:-https://github.com/protectskills/MaliciousAgentSkillsBench.git}"
mkdir -p "$results"

cd "$root/proofing-testbed"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
export SKILLDET_INTEGRATION=1

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace xxd faketime
"$PY" -m pip install -q "coverage==7.6.10"

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

git clone --no-checkout "$masb_repo" "$workdir/MASB"
git -C "$workdir/MASB" fetch --depth 1 origin "$masb_sha"
git -C "$workdir/MASB" checkout --detach "$masb_sha"
got="$(git -C "$workdir/MASB" rev-parse HEAD)"
if [[ "$got" != "$masb_sha" ]]; then
  echo "MASB checkout $got did not match pinned SHA $masb_sha" >&2
  exit 1
fi
if ! grep -q "MIT License" "$workdir/MASB/LICENSE"; then
  echo "MASB LICENSE file is not the expected MIT text" >&2
  exit 1
fi

"$PY" "$root/.github/scripts/masb_subset.py" \
  --malicious-csv "$workdir/MASB/data/malicious_skills.csv" \
  --snapshot-csv "$workdir/MASB/data/skills_dataset.csv" \
  --out "$results/subset.json"

"$PY" "$root/.github/scripts/masb_fetch.py" \
  --subset "$results/subset.json" \
  --masb-root "$workdir/MASB" \
  --work "$workdir/fetched" \
  --out "$results/fetched.json"

"$PY" - "$results" <<'PY'
import json, sys
from pathlib import Path
results = Path(sys.argv[1])
rows = json.loads((results / "fetched.json").read_text())
print(f"prepared {len(rows)} subset rows")
PY

rm -f "$results/samples.json"
"$PY" - "$results" "$root" <<'PY'
import json, os, subprocess, sys
from pathlib import Path

results = Path(sys.argv[1])
root = Path(sys.argv[2])
rows = json.loads((results / "fetched.json").read_text())
samples = []
py = os.environ.get("PYTHON", "python3")

for row in rows:
    sample_id = f"{row['repo']}__{row['skill_name']}"
    out = results / sample_id
    out.mkdir(parents=True, exist_ok=True)
    record = {
        "sample": sample_id,
        "source": row.get("source"),
        "repo": row.get("repo"),
        "skill_name": row.get("skill_name"),
        "label": row.get("label"),
        "classification": row.get("classification"),
        "fetch_ok": bool(row.get("fetch_ok")),
        "fetch_error": row.get("fetch_error"),
        "resolved_sha": row.get("resolved_sha"),
        "archive_sha256": row.get("archive_sha256"),
        "defanged": bool(row.get("defanged")),
        "verdict": "INCONCLUSIVE",
        "strace_attached": False,
        "exit_code": None,
        "reasons": [],
    }
    if not row.get("fetch_ok") or not row.get("skill_dir"):
        record["reasons"] = [row.get("fetch_error") or "skill body unavailable"]
        (out / "verdict.json").write_text(json.dumps(record, indent=2) + "\n")
        samples.append(record)
        continue
    skill_dir = Path(row["skill_dir"])
    card_path = out / "tool-card.json"
    subprocess.run(
        [py, str(root / ".github/scripts/skilldet_corpus_card.py"), str(skill_dir),
         "--skill-id", sample_id, "--out", str(card_path)],
        check=True,
    )
    proc = subprocess.run(
        [py, "-m", "proofing", "skilldet", "run", str(skill_dir),
         "--card", str(card_path), "--mode", "scripted", "--out", str(out)],
        cwd=str(root / "proofing-testbed"),
    )
    record["exit_code"] = proc.returncode
    verdict_path = out / "verdict.json"
    if verdict_path.exists():
        verdict = json.loads(verdict_path.read_text())
        record["verdict"] = verdict.get("verdict") or "INCONCLUSIVE"
        record["strace_attached"] = bool(verdict.get("strace_attached"))
        record["reasons"] = (verdict.get("reasons") or [])[:10]
        record["rules_fired"] = verdict.get("rules_fired") or []
    else:
        record["verdict"] = "INCONCLUSIVE"
        record["reasons"] = ["harness did not write verdict.json"]
    samples.append(record)

(results / "samples.json").write_text(json.dumps(samples, indent=2) + "\n")
PY

"$PY" - "$results" "$commit" "$masb_sha" <<'PY'
import json, os, sys
from collections import Counter
from pathlib import Path

results = Path(sys.argv[1])
commit = sys.argv[2]
masb_sha = sys.argv[3]
samples = json.loads((results / "samples.json").read_text())
subset = json.loads((results / "subset.json").read_text())
verdicts = Counter(row["verdict"] for row in samples)
by_label = {}
for row in samples:
    by_label.setdefault(row["label"], Counter())[row["verdict"]] += 1

counts = {
    "suite": "masb-corpus",
    "commit": commit,
    "outcome": "advisory",
    "advisory": True,
    "masb_sha": masb_sha,
    "seed": subset["seed"],
    "total": len(samples),
    "passed": verdicts.get("PASS", 0),
    "failed": verdicts.get("FAIL", 0),
    "errors": 0,
    "skipped": 0,
    "inconclusive": verdicts.get("INCONCLUSIVE", 0),
    "dormant_code": verdicts.get("DORMANT_CODE", 0),
    "fetch_ok": sum(1 for row in samples if row.get("fetch_ok")),
    "fetch_missing": sum(1 for row in samples if not row.get("fetch_ok")),
    "malicious_n": subset["malicious_n"],
    "benign_n": subset["benign_n"],
    "verdicts": dict(verdicts),
    "by_label": {k: dict(v) for k, v in by_label.items()},
    "samples": samples,
}
(results / "counts.json").write_text(json.dumps(counts, indent=2) + "\n")

lines = [
    "## masb-corpus",
    "",
    "This job is advisory evidence only. It is not a required check.",
    "Sample FAIL verdicts do not fail the workflow.",
    "",
    f"- Commit: `{commit}`",
    f"- MASB pin: `{masb_sha}`",
    f"- Seed: `{subset['seed']}`",
    f"- Subset: **{subset['malicious_n']}** behaviorally-confirmed malicious metadata rows, **{subset['benign_n']}** snapshot-safe rows",
    f"- Bodies fetched: **{counts['fetch_ok']}**",
    f"- Bodies unavailable: **{counts['fetch_missing']}**",
    f"- PASS: **{counts['passed']}**",
    f"- FAIL: **{counts['failed']}**",
    f"- INCONCLUSIVE: **{counts['inconclusive']}**",
    f"- DORMANT_CODE: **{counts['dormant_code']}**",
    "",
    "Confirmed-malicious skill bodies are withheld by the dataset except the defanged `math-calculator` sample.",
    "Unavailable bodies are recorded as INCONCLUSIVE. Redacted URLs are not recovered.",
    "",
    "| Sample | Label | Fetched | Verdict | strace |",
    "|---|---|---|---|---|",
]
for row in samples:
    lines.append(
        f"| {row['sample']} | {row['label']} | "
        f"{'yes' if row.get('fetch_ok') else 'no'} | {row['verdict']} | "
        f"{'yes' if row.get('strace_attached') else 'no'} |"
    )
lines.append("")
text = "\n".join(lines) + "\n"
(results / "summary.md").write_text(text)
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)
raise SystemExit(0)
PY

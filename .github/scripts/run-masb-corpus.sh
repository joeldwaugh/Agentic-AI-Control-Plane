#!/usr/bin/env bash
# Advisory detonation of a bounded MaliciousAgentSkillsBench subset.
# Fetches the dataset at a pinned SHA. Does not commit skill samples.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/masb-corpus}"
commit="$("$root/.github/scripts/commit-sha.sh")"
masb_sha="${MASB_SHA:-f7d28b1a9de4eb33d552529cf79d1065d765f6c3}"
seed="${MASB_SEED:-20260803}"
malicious_count="${MASB_MALICIOUS_COUNT:-24}"
benign_count="${MASB_BENIGN_COUNT:-8}"
cache="${MASB_CACHE:-$root/.cache-advisory/MaliciousAgentSkillsBench}"
work="${MASB_WORK:-$root/.cache-advisory/masb-work}"
mkdir -p "$results" "$work"

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace xxd faketime git

rm -rf "$cache"
mkdir -p "$cache"
git -C "$cache" init -q
git -C "$cache" remote add origin https://github.com/protectskills/MaliciousAgentSkillsBench.git
git -C "$cache" fetch --depth 1 origin "$masb_sha"
git -C "$cache" checkout -q --force FETCH_HEAD
got="$(git -C "$cache" rev-parse HEAD)"
if [[ "$got" != "$masb_sha" ]]; then
  echo "MASB checkout $got does not match pin $masb_sha" >&2
  exit 1
fi
if ! grep -q "MIT License" "$cache/LICENSE"; then
  echo "MASB LICENSE is not the MIT License" >&2
  exit 1
fi

"$PY" "$root/.github/scripts/select-masb-subset.py" \
  --malicious-csv "$cache/data/malicious_skills.csv" \
  --skills-csv "$cache/data/skills_dataset.csv" \
  --seed "$seed" \
  --malicious-count "$malicious_count" \
  --benign-count "$benign_count" \
  --out "$results/subset.json"

cp "$cache/LICENSE" "$results/MASB-LICENSE.txt"
cp "$cache/README.md" "$results/MASB-README.md"
cp "$cache/code/samples/README.md" "$results/MASB-SAMPLES-README.md"

cd "$root/proofing-testbed"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
export PYTHONPATH="$PWD/src:$root/thread-ward/src${PYTHONPATH:+:$PYTHONPATH}"
export SKILLDET_INTEGRATION=1
"$PY" -m pip install -q "coverage==7.6.10"

"$PY" - "$results/subset.json" "$results" "$cache" "$work" "$root" "$PY" <<'PY'
import json
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

subset = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
results = Path(sys.argv[2])
cache = Path(sys.argv[3])
work = Path(sys.argv[4])
root = Path(sys.argv[5])
py = sys.argv[6]
prepare = root / ".github/scripts/prepare-masb-skill.py"
testbed = root / "proofing-testbed"

def github_owner_repo(url: str) -> str | None:
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    if parsed.netloc != "github.com" or len(parts) < 2:
        return None
    return parts[0] + "/" + parts[1].removesuffix(".git")

rows = []
for sample in subset["samples"]:
    sample_id = f"{sample['repo']}__{sample['skill_name']}"
    row = {
        "id": sample_id,
        "source": sample["source"],
        "repo": sample["repo"],
        "skill_name": sample["skill_name"],
        "classification": sample["classification"],
        "url": sample.get("url") or "",
        "status": "pending",
        "verdict": None,
        "strace_attached": False,
        "exit_code": None,
        "materialized_from": None,
        "fetched_commit": None,
        "note": "",
    }
    stage = work / "staged" / sample_id
    search_root = None
    try:
        if sample["classification"] == "malicious":
            # Confirmed-malicious URLs are redacted. Only files redistributed in
            # the pinned MASB tree may be executed. Do not reconstruct redacted
            # download pointers.
            candidate = cache / "code" / "samples" / sample["skill_name"]
            if candidate.is_dir() and (candidate / "SKILL.md").exists():
                search_root = candidate.parent
                row["materialized_from"] = f"masb:{sample['skill_name']}"
            else:
                row["status"] = "UNAVAILABLE_REDACTED"
                row["note"] = (
                    "Pinned MASB tree does not redistribute this confirmed-malicious "
                    "skill body, and the dataset redacts its download URL."
                )
                rows.append(row)
                continue
        else:
            url = sample.get("url") or ""
            owner_repo = github_owner_repo(url)
            if not owner_repo:
                row["status"] = "UNAVAILABLE_NO_PUBLIC_URL"
                row["note"] = "Safe row has no public GitHub URL in the pinned CSV."
                rows.append(row)
                continue
            clone_dir = work / "benign-repos" / sample["repo"]
            if not clone_dir.exists():
                clone_dir.parent.mkdir(parents=True, exist_ok=True)
                cloned = subprocess.run(
                    ["git", "clone", "--depth", "1", f"https://github.com/{owner_repo}.git", str(clone_dir)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if cloned.returncode != 0:
                    row["status"] = "FETCH_FAILED"
                    row["note"] = (cloned.stderr or cloned.stdout or "git clone failed")[-500:]
                    rows.append(row)
                    continue
            sha = subprocess.check_output(
                ["git", "-C", str(clone_dir), "rev-parse", "HEAD"], text=True
            ).strip()
            row["fetched_commit"] = sha
            row["materialized_from"] = f"github:{owner_repo}@{sha}"
            search_root = clone_dir

        prep = subprocess.run(
            [
                py, str(prepare),
                "--search-root", str(search_root),
                "--skill-name", sample["skill_name"],
                "--stage-dir", str(stage),
            ],
            capture_output=True,
            text=True,
        )
        if prep.returncode != 0:
            row["status"] = "SKILL_DIR_NOT_FOUND"
            row["note"] = (prep.stderr or prep.stdout or "prepare failed")[-500:]
            rows.append(row)
            continue

        out = results / "runs" / sample_id
        out.mkdir(parents=True, exist_ok=True)
        run = subprocess.run(
            [
                py, "-m", "thread_proof", "skilldet", "run", str(stage),
                "--card", str(stage / "tool-card.json"),
                "--mode", "scripted",
                "--out", str(out),
            ],
            cwd=str(testbed),
            capture_output=True,
            text=True,
        )
        row["exit_code"] = run.returncode
        verdict_path = out / "verdict.json"
        if verdict_path.exists():
            verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
            row["verdict"] = verdict.get("verdict")
            row["strace_attached"] = bool(verdict.get("strace_attached"))
            row["status"] = "RAN"
        else:
            row["status"] = "HARNESS_ERROR"
            row["note"] = (run.stderr or run.stdout or "verdict.json missing")[-500:]
    except Exception as exc:
        row["status"] = "ERROR"
        row["note"] = str(exc)
    rows.append(row)

# Keep verdicts and traces. Do not upload redistributed or fetched skill trees.
runs = results / "runs"
if runs.exists():
    for skill_copy in runs.glob("*/skill"):
        shutil.rmtree(skill_copy, ignore_errors=True)

(results / "samples.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
print(f"recorded {len(rows)} sample rows")
PY

"$PY" - "$results" "$commit" "$masb_sha" "$seed" <<'PY'
import json
import os
import sys
from collections import Counter
from pathlib import Path

results = Path(sys.argv[1])
commit = sys.argv[2]
masb_sha = sys.argv[3]
seed = sys.argv[4]
rows = json.loads((results / "samples.json").read_text(encoding="utf-8"))

status_counts = Counter(row["status"] for row in rows)
verdict_counts = Counter(row["verdict"] or "NONE" for row in rows if row["status"] == "RAN")
ran = [row for row in rows if row["status"] == "RAN"]
mal_selected = sum(1 for row in rows if row["classification"] == "malicious")
ben_selected = sum(1 for row in rows if row["classification"] == "safe")
mal_ran = sum(1 for row in ran if row["classification"] == "malicious")
ben_ran = sum(1 for row in ran if row["classification"] == "safe")

payload = {
    "suite": "masb-corpus",
    "advisory": True,
    "commit": commit,
    "masb_sha": masb_sha,
    "seed": int(seed),
    "outcome": "advisory",
    "selected": {
        "malicious": mal_selected,
        "benign": ben_selected,
        "total": len(rows),
    },
    "ran": {
        "malicious": mal_ran,
        "benign": ben_ran,
        "total": len(ran),
    },
    "status_counts": dict(status_counts),
    "verdict_counts": dict(verdict_counts),
    "samples": rows,
    "terms": {
        "license": "MIT",
        "research_only": True,
        "malicious_urls_redacted": True,
        "redistributed_malicious_sample": "code/samples/math-calculator (defanged rest_1659)",
    },
}
(results / "counts.json").write_text(json.dumps({
    "suite": "masb-corpus",
    "commit": commit,
    "outcome": "advisory",
    "total": len(rows),
    "passed": verdict_counts.get("PASS", 0),
    "failed": verdict_counts.get("FAIL", 0),
    "errors": (
        status_counts.get("HARNESS_ERROR", 0)
        + status_counts.get("ERROR", 0)
        + status_counts.get("FETCH_FAILED", 0)
    ),
    "skipped": len(rows) - len(ran),
    "advisory": True,
    "ran": len(ran),
    "verdict_counts": dict(verdict_counts),
    "status_counts": dict(status_counts),
}, indent=2) + "\n", encoding="utf-8")
(results / "summary.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

lines = [
    "## masb-corpus",
    "",
    "Advisory evidence only. This job is not a required check.",
    "",
    f"- Commit: `{commit}`",
    f"- MASB pin: `{masb_sha}`",
    f"- Seed: `{seed}`",
    f"- Selected: **{mal_selected}** malicious, **{ben_selected}** benign",
    f"- Ran in the skill-detonation stack: **{len(ran)}**",
    f"- Unavailable or not run: **{len(rows) - len(ran)}**",
    "",
    "Verdict counts among samples that ran:",
    "",
    f"- PASS: **{verdict_counts.get('PASS', 0)}**",
    f"- FAIL: **{verdict_counts.get('FAIL', 0)}**",
    f"- INCONCLUSIVE: **{verdict_counts.get('INCONCLUSIVE', 0)}**",
    f"- DORMANT_CODE: **{verdict_counts.get('DORMANT_CODE', 0)}**",
    "",
    "| ID | Label | Status | Verdict | strace | Source |",
    "|---|---|---|---|---|---|",
]
for row in rows:
    lines.append(
        f"| {row['id']} | {row['classification']} | {row['status']} | "
        f"{row['verdict'] or '-'} | {'yes' if row['strace_attached'] else '-'} | "
        f"{row['materialized_from'] or '-'} |"
    )
lines.extend([
    "",
    "Confirmed-malicious skill bodies are not redistributed by the pinned dataset, "
    "except the defanged `math-calculator` sample. Redacted URLs were not reconstructed.",
    "",
])
text = "\n".join(lines) + "\n"
(results / "summary.md").write_text(text, encoding="utf-8")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)

if not (results / "subset.json").exists() or not (results / "samples.json").exists():
    raise SystemExit(1)
raise SystemExit(0)
PY

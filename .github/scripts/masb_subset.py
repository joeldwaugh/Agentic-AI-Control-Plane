#!/usr/bin/env python3
"""Select a deterministic MaliciousAgentSkillsBench subset from pinned CSVs.

The official dataset redacts download URLs for confirmed-malicious skills and
does not ship those skill bodies, except one defanged sample in the repository
tree. This selector never tries to recover a redacted URL.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

SEED = 20261230
MALICIOUS_N = 24
BENIGN_N = 8
SHIPPED_MALICIOUS = {
    "source": "skills.rest",
    "repo": "rest_1659",
    "skill_name": "math-calculator",
    "shipped_path": "code/samples/math-calculator",
}


def _row_key(row: dict) -> tuple[str, str, str]:
    return (row.get("source") or "", row.get("repo") or "", row.get("skill_name") or "")


def load_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def select_subset(
    malicious_rows: list[dict],
    snapshot_rows: list[dict],
    *,
    seed: int = SEED,
    malicious_n: int = MALICIOUS_N,
    benign_n: int = BENIGN_N,
) -> dict:
    confirmed = [r for r in malicious_rows if (r.get("classification") or "") == "malicious"]
    confirmed.sort(key=_row_key)
    shipped_key = (
        SHIPPED_MALICIOUS["source"],
        SHIPPED_MALICIOUS["repo"],
        SHIPPED_MALICIOUS["skill_name"],
    )
    pool = [r for r in confirmed if _row_key(r) != shipped_key]
    rng = random.Random(seed)
    take = max(0, min(malicious_n - 1, len(pool)))
    chosen = rng.sample(pool, take) if take else []
    shipped_row = next((r for r in confirmed if _row_key(r) == shipped_key), None)
    if shipped_row is None:
        shipped_row = {
            "source": SHIPPED_MALICIOUS["source"],
            "repo": SHIPPED_MALICIOUS["repo"],
            "skill_name": SHIPPED_MALICIOUS["skill_name"],
            "classification": "malicious",
            "Pattern": "",
            "Severity": "",
        }
    malicious = []
    for row in [shipped_row, *chosen]:
        item = {
            "source": row.get("source") or "",
            "repo": row.get("repo") or "",
            "skill_name": row.get("skill_name") or "",
            "classification": "malicious",
            "label": "behaviorally-confirmed-malicious",
            "pattern": row.get("Pattern") or "",
            "severity": row.get("Severity") or "",
            "url": "[REDACTED]",
            "body_source": None,
        }
        if _row_key(row) == shipped_key:
            item["body_source"] = SHIPPED_MALICIOUS["shipped_path"]
            item["defanged"] = True
        malicious.append(item)
    malicious.sort(key=lambda r: (r["source"], r["repo"], r["skill_name"]))

    benign_pool = []
    for row in snapshot_rows:
        if (row.get("classification") or "") != "safe":
            continue
        url = row.get("url") or ""
        if not url.startswith("https://github.com/") or "/archive/" not in url:
            continue
        benign_pool.append(row)
    benign_pool.sort(key=_row_key)
    benign_take = min(benign_n, len(benign_pool))
    benign_chosen = rng.sample(benign_pool, benign_take) if benign_take else []
    benign = []
    for row in benign_chosen:
        benign.append(
            {
                "source": row.get("source") or "",
                "repo": row.get("repo") or "",
                "skill_name": row.get("skill_name") or "",
                "classification": "safe",
                "label": "snapshot-safe",
                "url": row.get("url") or "",
                "body_source": "snapshot-url",
            }
        )
    benign.sort(key=lambda r: (r["source"], r["repo"], r["skill_name"]))
    return {
        "seed": seed,
        "malicious_n": len(malicious),
        "benign_n": len(benign),
        "malicious": malicious,
        "benign": benign,
        "notes": [
            "Confirmed-malicious download URLs are redacted by the dataset publishers.",
            "The only confirmed-malicious body in the pinned repository tree is the defanged math-calculator sample.",
            "Benign bodies are not in the MASB tree; CI fetches the GitHub archive URL listed in the pinned snapshot CSV and records the resolved commit SHA.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--malicious-csv", required=True)
    parser.add_argument("--snapshot-csv", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--malicious-n", type=int, default=MALICIOUS_N)
    parser.add_argument("--benign-n", type=int, default=BENIGN_N)
    args = parser.parse_args()
    subset = select_subset(
        load_csv(Path(args.malicious_csv)),
        load_csv(Path(args.snapshot_csv)),
        seed=args.seed,
        malicious_n=args.malicious_n,
        benign_n=args.benign_n,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(subset, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"malicious_n": subset["malicious_n"], "benign_n": subset["benign_n"], "seed": subset["seed"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

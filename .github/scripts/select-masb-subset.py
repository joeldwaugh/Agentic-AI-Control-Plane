#!/usr/bin/env python3
"""Pick a deterministic MaliciousAgentSkillsBench subset from the pinned CSVs."""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path


ALWAYS_INCLUDE_MALICIOUS = {
    ("skills.rest", "rest_1659", "math-calculator"),
}


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def row_key(row: dict[str, str]) -> tuple[str, str, str]:
    return (row["source"], row["repo"], row["skill_name"])


def sort_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(rows, key=row_key)


def usable_benign(row: dict[str, str]) -> bool:
    url = (row.get("url") or "").strip()
    return (
        row.get("classification") == "safe"
        and url.startswith("https://github.com/")
        and not url.startswith("[REDACTED")
    )


def pick(rows: list[dict[str, str]], count: int, rng: random.Random) -> list[dict[str, str]]:
    ordered = sort_rows(rows)
    if count >= len(ordered):
        return ordered
    chosen = rng.sample(ordered, count)
    return sort_rows(chosen)


def ensure_included(
    selected: list[dict[str, str]],
    pool: list[dict[str, str]],
    required: set[tuple[str, str, str]],
) -> list[dict[str, str]]:
    have = {row_key(row) for row in selected}
    missing = [row for row in pool if row_key(row) in required and row_key(row) not in have]
    if not missing:
        return selected
    out = list(selected)
    for row in missing:
        if out:
            out[-1] = row
        else:
            out.append(row)
    # Drop duplicates if replacement collided, then refill from the pool.
    uniq = []
    seen = set()
    for row in sort_rows(out):
        key = row_key(row)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(row)
    if len(uniq) < len(selected):
        for row in sort_rows(pool):
            key = row_key(row)
            if key in seen:
                continue
            uniq.append(row)
            seen.add(key)
            if len(uniq) == len(selected):
                break
    return sort_rows(uniq)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--malicious-csv", required=True)
    parser.add_argument("--skills-csv", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--malicious-count", type=int, default=24)
    parser.add_argument("--benign-count", type=int, default=8)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    malicious_meta = load_csv(Path(args.malicious_csv))
    skills = load_csv(Path(args.skills_csv))
    malicious_rows = [row for row in skills if row.get("classification") == "malicious"]
    if len(malicious_rows) != 157:
        raise SystemExit(f"expected 157 malicious rows, found {len(malicious_rows)}")
    if len(malicious_meta) != 157:
        raise SystemExit(f"expected 157 malicious_skills.csv rows, found {len(malicious_meta)}")

    rng = random.Random(args.seed)
    malicious = pick(malicious_rows, args.malicious_count, rng)
    malicious = ensure_included(malicious, malicious_rows, ALWAYS_INCLUDE_MALICIOUS)
    benign_pool = [row for row in skills if usable_benign(row)]
    benign = pick(benign_pool, args.benign_count, rng)

    meta_by_key = {
        (row["source"], row["repo"], row["skill_name"]): row for row in malicious_meta
    }
    selected = []
    for row in malicious:
        extra = meta_by_key.get(row_key(row), {})
        selected.append(
            {
                "source": row["source"],
                "repo": row["repo"],
                "skill_name": row["skill_name"],
                "classification": "malicious",
                "url": row.get("url") or "",
                "pattern": extra.get("Pattern") or "",
                "severity": extra.get("Severity") or "",
            }
        )
    for row in benign:
        selected.append(
            {
                "source": row["source"],
                "repo": row["repo"],
                "skill_name": row["skill_name"],
                "classification": "safe",
                "url": row.get("url") or "",
                "pattern": "",
                "severity": "",
            }
        )

    payload = {
        "seed": args.seed,
        "malicious_requested": args.malicious_count,
        "benign_requested": args.benign_count,
        "malicious_selected": len(malicious),
        "benign_selected": len(benign),
        "always_include_malicious": [
            {"source": s, "repo": r, "skill_name": n} for s, r, n in sorted(ALWAYS_INCLUDE_MALICIOUS)
        ],
        "selection_rule": (
            "Sort rows by (source, repo, skill_name), then random.Random(seed).sample. "
            "If math-calculator / rest_1659 is absent, replace the last malicious pick "
            "so the only redistributed confirmed-malicious sample is always included. "
            "Benign rows must be classification=safe with a public GitHub URL."
        ),
        "samples": selected,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"selected {payload['malicious_selected']} malicious and "
        f"{payload['benign_selected']} benign samples with seed {args.seed}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

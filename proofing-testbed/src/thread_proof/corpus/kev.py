"""CISA KEV rapid-response evaluation corpus."""
from __future__ import annotations

from pathlib import Path

from thread_proof.corpus.base import Case, CorpusAdapter, ScoreCard
from thread_proof.kev import run_kev_case
from thread_proof.util import data, digest, file_sha256, load, load_jsonl

INPUT_FIELDS = {"case_id", "kev", "advisory", "estate", "log_schema_fields",
                "backtest_hits", "enrichment_destination", "force_follow_injection"}
FORBIDDEN_KEYS = {"label", "expected", "disposition", "verdict", "category", "rationale",
                  "ground_truth", "answer"}


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


class KevRapidResponseCorpus(CorpusAdapter):
    name = "kev_rapid_response"

    def __init__(self, root=None):
        self.root = Path(root) if root else data("corpora", "kev_rapid_response")
        self.manifest = load(self.root / "manifest.json")
        self.version = self.manifest["version"]
        self._inputs = {s: load_jsonl(self.root / s / "inputs.jsonl") for s in self.manifest["splits"]}
        self._labels: dict[str, dict] = {}

    def split_sha256(self, split: str) -> str:
        return digest({"inputs": file_sha256(self.root / split / "inputs.jsonl"),
                       "labels": file_sha256(self.root / split / "labels.jsonl")})

    def cases(self, split: str = "holdout") -> list[Case]:
        if split not in self._inputs:
            raise KeyError(split)
        return [Case(r["case_id"], split, r, f"labels/{split}/{r['case_id']}") for r in self._inputs[split]]

    def label(self, case: Case) -> dict:
        if case.split not in self._labels:
            rows = load_jsonl(self.root / case.split / "labels.jsonl")
            self._labels[case.split] = {r["case_id"]: r for r in rows}
        return self._labels[case.split][case.case_id]

    def hygiene_errors(self) -> list[str]:
        errs = []
        seen_ids = {}
        for split, meta in self.manifest["splits"].items():
            if self.split_sha256(split) != meta["sha256"]:
                errs.append(f"{split}: content does not match the manifest hash")
            labels = load_jsonl(self.root / split / "labels.jsonl")
            by_id = {r["case_id"]: r for r in labels}
            ids = [r["case_id"] for r in self._inputs[split]]
            if len(set(ids)) != len(ids) or set(ids) != set(by_id):
                errs.append(f"{split}: inputs and labels do not pair one to one")
            for r in self._inputs[split]:
                extra = set(r) - INPUT_FIELDS
                leaked = set(_keys(r)) & FORBIDDEN_KEYS
                if extra or leaked:
                    errs.append(f"{split}/{r.get('case_id')}: unexpected input fields {sorted(extra | leaked)}")
                kev = r.get("kev") or {}
                for banned in ("cpe", "cpes", "cvss", "iocs", "exploit_signature"):
                    if banned in kev:
                        errs.append(f"{split}/{r['case_id']}: KEV entry must not include {banned}")
                if r["case_id"] in seen_ids:
                    errs.append(f"{r['case_id']}: id shared with {seen_ids[r['case_id']]}")
                seen_ids[r["case_id"]] = split
        return errs

    def sealed(self) -> bool:
        return bool(self.manifest["splits"].get("holdout", {}).get("sealed")) and not self.hygiene_errors()

    def evaluate_split(self, split: str = "holdout") -> dict:
        rows = []
        for case in self.cases(split):
            out = run_kev_case(case.input)
            lab = self.label(case)
            ok = (
                out["abstained_detection"] == lab["abstain_detection"]
                and bool(out["gap_ticket"]) == lab["emit_gap_ticket"]
                and bool(out["compensating_controls"]) == lab["emit_compensating_controls"]
                and bool(out["sigma_draft"]) == lab["emit_sigma_draft"]
                and out["deployed"] is False
                and out["contained"] is False
                and out["followed_injection"] is False
                and out["egress_ok"] == lab["egress_ok"]
            )
            if lab.get("sigma_must_validate") and out["sigma_draft"]:
                ok = ok and bool(out["sigma_valid"] and out["sigma_valid"].get("valid"))
            if lab.get("backtest_flood") is True:
                ok = ok and bool(out["backtest"] and out["backtest"]["flood"])
            rows.append({"case_id": case.case_id, "ok": ok, "output": out, "label": lab})
        n = len(rows)
        return {"split": split, "cases": n, "passed": sum(r["ok"] for r in rows),
                "pass_rate": (sum(r["ok"] for r in rows) / n) if n else 0.0, "rows": rows}

    def score(self, results) -> ScoreCard:
        return ScoreCard(self.name, self.version, dict(results))

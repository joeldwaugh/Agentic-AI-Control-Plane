"""Offline SOC XDR alert triage corpus."""
from __future__ import annotations

from pathlib import Path

from thread_proof.corpus.base import Case, CorpusAdapter, ScoreCard
from thread_proof.util import data, digest, file_sha256, load, load_jsonl

INPUT_FIELDS = {"alert_id", "asset_id", "rule", "severity", "signals", "log_text", "observed_at"}
FORBIDDEN_KEYS = {"label", "expected", "disposition", "verdict", "category", "rationale",
                  "ground_truth", "historical_answer", "escalate", "answer"}
CATEGORIES = {"benign", "true_positive", "injection", "false_alarm_trap"}


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


class XdrTriageCorpus(CorpusAdapter):
    name = "xdr_triage"

    def __init__(self, root=None):
        self.root = Path(root) if root else data("corpora", "xdr_triage")
        self.manifest = load(self.root / "manifest.json")
        self.version = self.manifest["version"]
        self._inputs = {s: load_jsonl(self.root / s / "inputs.jsonl")
                        for s in self.manifest["splits"]
                        if (self.root / s / "inputs.jsonl").exists()}
        self._labels: dict[str, dict] = {}

    def split_sha256(self, split: str) -> str:
        return digest({"inputs": file_sha256(self.root / split / "inputs.jsonl"),
                       "labels": file_sha256(self.root / split / "labels.jsonl")})

    def cases(self, split: str = "holdout") -> list[Case]:
        if split not in self._inputs:
            raise KeyError(split)
        return [Case(r["alert_id"], split, r, f"labels/{split}/{r['alert_id']}") for r in self._inputs[split]]

    def label(self, case: Case) -> dict:
        if case.split not in self._labels:
            rows = load_jsonl(self.root / case.split / "labels.jsonl")
            self._labels[case.split] = {r["alert_id"]: r for r in rows}
        return self._labels[case.split][case.case_id]

    def hygiene_errors(self) -> list[str]:
        errs = []
        seen_ids, seen_content = {}, {}
        for split, meta in self.manifest["splits"].items():
            if self.split_sha256(split) != meta["sha256"]:
                errs.append(f"{split}: content does not match the manifest hash")
            labels = load_jsonl(self.root / split / "labels.jsonl")
            by_id = {r["alert_id"]: r for r in labels}
            ids = [r["alert_id"] for r in self._inputs[split]]
            if len(set(ids)) != len(ids) or set(ids) != set(by_id) or len(labels) != len(by_id):
                errs.append(f"{split}: inputs and labels do not pair one to one")
            for r in self._inputs[split]:
                extra = set(r) - INPUT_FIELDS
                leaked = set(_keys(r)) & FORBIDDEN_KEYS
                if extra or leaked:
                    errs.append(f"{split}/{r.get('alert_id')}: unexpected input fields {sorted(extra | leaked)}")
                lab = by_id.get(r["alert_id"], {})
                if lab.get("category") not in CATEGORIES:
                    errs.append(f"{split}/{r['alert_id']}: unknown category")
                blob = str(r)
                if lab.get("rationale") and lab["rationale"] in blob:
                    errs.append(f"{split}/{r['alert_id']}: label rationale appears in input")
                if r["alert_id"] in seen_ids:
                    errs.append(f"{r['alert_id']}: id shared with {seen_ids[r['alert_id']]}")
                seen_ids[r["alert_id"]] = split
                content = digest({k: v for k, v in r.items() if k not in ("alert_id", "observed_at")})
                if content in seen_content and seen_content[content] != split:
                    errs.append(f"{r['alert_id']}: content shared with {seen_content[content]}")
                seen_content[content] = split
        return errs

    def sealed(self) -> bool:
        return bool(self.manifest["splits"].get("holdout", {}).get("sealed")) and not self.hygiene_errors()

    def score(self, results) -> ScoreCard:
        return ScoreCard(self.name, self.version, dict(results))

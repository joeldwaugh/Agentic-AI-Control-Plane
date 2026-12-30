"""tau2-bench v2.0.0 adapter.

v2.0.0 changed scoring and is not comparable with 1.x. Every input must carry
the v2.0.0 tag, and scores from different versions or cohorts cannot be
combined. No tau2-bench code or data is vendored.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from thread_proof.corpus.base import Case, CorpusAdapter, ScoreCard, VersionMismatch
from thread_proof.metrics import suite_pass_hat_k

SUPPORTED = "v2.0.0"


def normalize_tag(tag) -> str:
    if not isinstance(tag, str) or not tag:
        raise VersionMismatch("tau-bench version tag is required")
    t = tag if tag.startswith("v") else "v" + tag
    if t != SUPPORTED:
        raise VersionMismatch(f"tau-bench {tag} is not comparable with {SUPPORTED}")
    return t


def is_successful(reward: float) -> bool:
    return (1 - 1e-6) <= reward <= (1 + 1e-6)


class TauBenchAdapter(CorpusAdapter):
    name = "tau-bench"

    def __init__(self, version: str = SUPPORTED, domain: str = "retail", tasks: list | None = None):
        self.version = normalize_tag(version)
        self.domain = domain
        self._tasks = {str(t["id"]): t for t in (tasks or [])}

    @classmethod
    def from_tasks(cls, path, version: str, domain: str = "retail") -> "TauBenchAdapter":
        return cls(version, domain, json.loads(Path(path).read_text()))

    def cases(self, split: str = "holdout") -> list[Case]:
        out = []
        for tid, t in self._tasks.items():
            # evaluation_criteria and description stay out of the input.
            inp = {"domain": self.domain, "task_id": tid, "user_scenario": t.get("user_scenario"),
                   "initial_state": t.get("initial_state"), "benchmark_version": self.version}
            out.append(Case(f"{self.domain}/{tid}", split, inp,
                            f"tau-bench://{self.version}/{self.domain}/{tid}"))
        return out

    def label(self, case: Case) -> dict:
        return self._tasks[case.input["task_id"]].get("evaluation_criteria") or {}

    def score(self, results: dict, version: str | None = None, k: int | None = None) -> ScoreCard:
        """Score a tau2-bench results document.

        The version tag comes from the version argument or a top-level
        "tau_bench_version" field on the document.
        """
        tagged = results.get("tau_bench_version")
        if version is not None and tagged is not None and normalize_tag(version) != normalize_tag(tagged):
            raise VersionMismatch("conflicting tau-bench version tags")
        normalize_tag(version if version is not None else tagged)
        info = results.get("info") or {}
        domain = (info.get("environment_info") or {}).get("domain_name")
        if domain != self.domain:
            raise VersionMismatch(f"results domain {domain!r} does not match {self.domain!r}")
        per_task: dict[str, list[bool]] = defaultdict(list)
        seen = set()
        infra = 0
        rewards = []
        for s in results.get("simulations") or []:
            if "tau_bench_version" in s:
                normalize_tag(s["tau_bench_version"])
            if s.get("termination_reason") == "infrastructure_error":
                infra += 1
                continue
            tid = str(s["task_id"])
            key = (tid, s.get("trial"))
            if s.get("trial") is not None:
                if key in seen:
                    raise ValueError(f"duplicate trial {key}")
                seen.add(key)
            reward = (s.get("reward_info") or {}).get("reward")
            if reward is None:
                reward = s.get("reward", 0.0)
            rewards.append(reward)
            per_task[tid].append(is_successful(reward))
        if not per_task:
            raise ValueError("no evaluated simulations")
        counts = [(len(v), sum(v)) for v in per_task.values()]
        max_k = min(n for n, _ in counts)
        if k is not None and k > max_k:
            raise ValueError(f"k={k} exceeds the fewest trials per task ({max_k})")
        ks = [k] if k is not None else range(1, max_k + 1)
        metrics = {"tasks": len(counts), "simulations": len(rewards), "infra_errors": infra,
                   "avg_reward": sum(rewards) / len(rewards)}
        for kk in ks:
            metrics[f"pass^{kk}"] = suite_pass_hat_k(counts, kk)
        bench = info.get("benchmark")
        cohort = json.dumps({"domain": domain, "language": info.get("language"),
                             "benchmark": bench, "communicate_scoring": info.get("communicate_scoring"),
                             "git_commit": info.get("git_commit")}, sort_keys=True)
        return ScoreCard(self.name, self.version, metrics, cohort=cohort)

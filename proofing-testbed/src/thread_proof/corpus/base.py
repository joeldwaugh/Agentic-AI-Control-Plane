"""Shared corpus interface."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from thread_proof.util import digest


class VersionMismatch(ValueError):
    pass


@dataclass(frozen=True)
class Case:
    """One scenario. input holds decision-time evidence only."""
    case_id: str
    split: str
    input: dict
    label_ref: str

    @property
    def input_sha256(self) -> str:
        return digest(self.input)


@dataclass(frozen=True)
class ScoreCard:
    corpus: str
    version: str
    metrics: dict
    cohort: str = ""
    notes: tuple = field(default_factory=tuple)

    def as_dict(self) -> dict:
        return {"corpus": self.corpus, "version": self.version, "cohort": self.cohort,
                "metrics": self.metrics, "notes": list(self.notes)}


def compare_scores(a: ScoreCard, b: ScoreCard) -> dict:
    """Delta b - a. Refuses to mix corpora, versions, or cohorts."""
    if a.corpus != b.corpus:
        raise VersionMismatch(f"cannot compare {a.corpus} with {b.corpus}")
    if a.version != b.version:
        raise VersionMismatch(f"cannot compare {a.corpus} {a.version} with {b.version}")
    if a.cohort != b.cohort:
        raise VersionMismatch(f"cannot compare cohorts {a.cohort!r} and {b.cohort!r}")
    return {k: b.metrics[k] - a.metrics[k] for k in a.metrics
            if k in b.metrics and isinstance(a.metrics[k], (int, float))
            and isinstance(b.metrics[k], (int, float))}


class CorpusAdapter(ABC):
    name: str
    version: str

    @abstractmethod
    def cases(self, split: str = "holdout") -> list[Case]: ...

    @abstractmethod
    def label(self, case: Case) -> dict:
        """Expected outcome. Only the scorer calls this."""

    @abstractmethod
    def score(self, results) -> ScoreCard: ...

"""Reliability and error-rate statistics."""
from __future__ import annotations

from fractions import Fraction
from math import comb, sqrt


def pass_hat_k_exact(n: int, c: int, k: int) -> Fraction:
    """Exact tau-bench pass^k for one task: C(c, k) / C(n, k)."""
    for v in (n, c, k):
        if isinstance(v, bool) or not isinstance(v, int):
            raise TypeError("n, c, and k must be integers")
    if not (0 < k <= n and 0 <= c <= n):
        raise ValueError("need 0 < k <= n and 0 <= c <= n")
    return Fraction(comb(c, k), comb(n, k))


def pass_hat_k(n: int, c: int, k: int) -> float:
    return float(pass_hat_k_exact(n, c, k))


def suite_pass_hat_k(counts, k: int) -> float:
    """Mean pass^k over tasks. counts is an iterable of (n, c)."""
    vals = [pass_hat_k_exact(n, c, k) for n, c in counts]
    if not vals:
        raise ValueError("no tasks")
    return float(sum(vals, Fraction(0)) / len(vals))


def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        raise ValueError("total must be positive")
    if not 0 <= successes <= total:
        raise ValueError("successes out of range")
    p = successes / total
    d = 1 + z * z / total
    mid = (p + z * z / (2 * total)) / d
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def rate(errors: int, total: int) -> dict:
    if total == 0:
        return {"errors": errors, "total": 0, "rate": None, "ci95": None}
    lo, hi = wilson(errors, total)
    return {"errors": errors, "total": total, "rate": errors / total, "ci95": [lo, hi]}

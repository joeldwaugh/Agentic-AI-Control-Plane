"""Compatibility alias for :mod:`thread_proof`.

Importing ``proofing`` installs a meta-path finder so ``proofing.x`` and
``thread_proof.x`` are the same module object. The implementation lives in
``thread_proof``.
"""
from __future__ import annotations

from thread_proof._alias import install

install()

from thread_proof import __version__  # noqa: E402

__all__ = ["__version__"]

"""thread_ward must not import Proofthread or the testbed."""
from __future__ import annotations

import importlib
import pkgutil
import sys

import thread_ward


FORBIDDEN_PREFIXES = ("thread_proof", "proofing")


def test_thread_ward_does_not_import_proofthread():
    for module in pkgutil.walk_packages(thread_ward.__path__, thread_ward.__name__ + "."):
        importlib.import_module(module.name)
    leaked = sorted(
        name for name in sys.modules
        if name == "proofing" or name.startswith("proofing.")
        or name == "thread_proof" or name.startswith("thread_proof.")
    )
    assert leaked == []
    for name, module in list(sys.modules.items()):
        if not (name == "thread_ward" or name.startswith("thread_ward.")):
            continue
        origin = getattr(module, "__file__", "") or ""
        assert "proofing-testbed" not in origin
        assert "/thread_proof/" not in origin.replace("\\", "/")

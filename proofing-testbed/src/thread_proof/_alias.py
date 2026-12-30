"""Map the compatibility package ``proofing`` onto ``thread_proof``.

A meta-path finder makes every old module name resolve to the same module
object as the matching ``thread_proof`` module, including subpackages.
The implementation lives only under ``thread_proof``.
"""
from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import sys
from pathlib import Path

OLD = "proofing"
NEW = "thread_proof"


class _AliasLoader(importlib.abc.Loader):
    def __init__(self, real_name: str):
        self.real_name = real_name

    def create_module(self, spec):
        return importlib.import_module(self.real_name)

    def exec_module(self, module):
        return None

    def get_code(self, fullname):
        """Allow ``python -m proofing`` and ``python -m proofing.sub``."""
        real_mod = importlib.import_module(self.real_name)
        loader = getattr(real_mod, "__loader__", None)
        if loader is not None and hasattr(loader, "get_code"):
            return loader.get_code(self.real_name)
        origin = getattr(real_mod, "__file__", None)
        if not origin:
            return None
        source = Path(origin).read_text(encoding="utf-8")
        return compile(source, origin, "exec", dont_inherit=True)


class ProofingAliasFinder(importlib.abc.MetaPathFinder):
    """Resolve ``proofing`` and ``proofing.*`` to the matching ``thread_proof`` module."""

    def find_spec(self, fullname, path, target=None):
        if fullname != OLD and not fullname.startswith(OLD + "."):
            return None
        # The compatibility package itself is a real package on disk so that
        # ``python -m proofing`` and package discovery keep working. Submodules
        # are aliases only.
        if fullname == OLD:
            return None
        real_name = NEW + fullname[len(OLD) :]
        real_spec = importlib.util.find_spec(real_name)
        if real_spec is None:
            return None
        is_package = real_spec.submodule_search_locations is not None
        spec = importlib.machinery.ModuleSpec(
            fullname,
            _AliasLoader(real_name),
            origin=getattr(real_spec, "origin", None),
            is_package=is_package,
        )
        if is_package:
            spec.submodule_search_locations = real_spec.submodule_search_locations
        spec.has_location = getattr(real_spec, "has_location", False)
        return spec


def install() -> None:
    if any(isinstance(finder, ProofingAliasFinder) for finder in sys.meta_path):
        _bind_loaded_modules()
        return
    sys.meta_path.insert(0, ProofingAliasFinder())
    _bind_loaded_modules()


def _bind_loaded_modules() -> None:
    """Point already-imported ``thread_proof`` modules at the old names too."""
    for name, module in list(sys.modules.items()):
        if name == NEW or name.startswith(NEW + "."):
            alias = OLD + name[len(NEW) :]
            sys.modules.setdefault(alias, module)
            parent_name, _, child = alias.rpartition(".")
            parent = sys.modules.get(parent_name)
            if parent is not None and child:
                setattr(parent, child, module)

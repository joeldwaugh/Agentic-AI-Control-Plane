"""Map compatibility packages onto the modules that implement them.

``proofing`` remains a compatibility alias for Proofthread. Moved Wardthread
modules resolve to the same module object under ``thread_ward``,
``thread_proof``, and ``proofing``. The implementation lives in ``thread_ward``
for those modules and in ``thread_proof`` for the rest of Proofthread.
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
WARD = "thread_ward"

# Modules extracted into the Wardthread distribution. util stays split:
# thread_proof.util is Proofthread's data loader and is not the same object
# as thread_ward.util.
WARD_MODULES = frozenset({
    "thread",
    "gateway",
    "audit_ref",
    "nhi",
    "delegation",
    "signing",
    "jws",
    "policy",
    "attestation",
    "graph",
    "schema_ids",
})


def _ward_target(fullname: str) -> str | None:
    """Return the thread_ward module name for a moved Proofthread/legacy name."""
    for prefix in (NEW, OLD):
        if fullname == prefix:
            continue
        head = prefix + "."
        if fullname.startswith(head):
            rest = fullname[len(head) :]
            top = rest.split(".", 1)[0]
            if top in WARD_MODULES:
                return WARD + "." + rest
    return None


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


def _alias_spec(fullname: str, real_name: str):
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


class WardAliasFinder(importlib.abc.MetaPathFinder):
    """Resolve moved modules to the matching ``thread_ward`` module."""

    def find_spec(self, fullname, path, target=None):
        real_name = _ward_target(fullname)
        if real_name is None:
            return None
        return _alias_spec(fullname, real_name)


class ProofingAliasFinder(importlib.abc.MetaPathFinder):
    """Resolve ``proofing`` and ``proofing.*`` to the matching implementation."""

    def find_spec(self, fullname, path, target=None):
        if fullname != OLD and not fullname.startswith(OLD + "."):
            return None
        # The compatibility package itself is a real package on disk so that
        # ``python -m proofing`` and package discovery keep working. Submodules
        # are aliases only.
        if fullname == OLD:
            return None
        if _ward_target(fullname) is not None:
            return None
        real_name = NEW + fullname[len(OLD) :]
        return _alias_spec(fullname, real_name)


def install() -> None:
    finders = {type(finder) for finder in sys.meta_path}
    if WardAliasFinder not in finders:
        sys.meta_path.insert(0, WardAliasFinder())
    if ProofingAliasFinder not in finders:
        sys.meta_path.insert(0, ProofingAliasFinder())
    _bind_loaded_modules()


def _bind_loaded_modules() -> None:
    """Point already-imported implementation modules at the alias names too."""
    for name, module in list(sys.modules.items()):
        if name == WARD or name.startswith(WARD + "."):
            rest = name[len(WARD) :]
            top = rest[1:].split(".", 1)[0] if rest.startswith(".") else ""
            if rest == "" or top in WARD_MODULES:
                for prefix in (NEW, OLD):
                    alias = prefix + rest
                    sys.modules.setdefault(alias, module)
                    parent_name, _, child = alias.rpartition(".")
                    parent = sys.modules.get(parent_name)
                    if parent is not None and child:
                        setattr(parent, child, module)
        if name == NEW or name.startswith(NEW + "."):
            rest = name[len(NEW) :]
            top = rest[1:].split(".", 1)[0] if rest.startswith(".") else ""
            if top in WARD_MODULES:
                continue
            alias = OLD + rest
            sys.modules.setdefault(alias, module)
            parent_name, _, child = alias.rpartition(".")
            parent = sys.modules.get(parent_name)
            if parent is not None and child:
                setattr(parent, child, module)

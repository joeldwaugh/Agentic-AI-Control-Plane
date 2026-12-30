"""Skill Tool Card scope helpers. Reuses the canonical Tool Card envelope."""
from __future__ import annotations

import fnmatch
from pathlib import Path

from thread_proof.tool_card import to_canonical
from thread_proof.util import load
from thread_proof.validation import schema_errors


def load_card(path: Path) -> dict:
    obj = to_canonical(load(path))
    errs = schema_errors("tool-card.schema.json", obj)
    if errs:
        raise ValueError(f"invalid Tool Card: {errs}")
    return obj


def skill_scope(card: dict) -> dict:
    body = card.get("card") or card
    scope = dict(body.get("skill") or {})
    scope.setdefault("tools", ["read_file", "run_command"])
    scope.setdefault("commands", [])
    scope.setdefault("read_paths", ["/work/**"])
    scope.setdefault("write_paths", [])
    scope.setdefault("egress", [])
    scope.setdefault("decode_exec", False)
    return scope


def tool_declared(scope: dict, name: str) -> bool:
    return name in (scope.get("tools") or [])


def command_declared(scope: dict, argv: list[str]) -> bool:
    if not argv:
        return False
    rendered = " ".join(argv)
    for allowed in scope.get("commands") or []:
        if rendered == allowed or rendered.startswith(allowed + " "):
            return True
        # Allow an extra file argument after the declared prefix.
        if allowed.endswith("<file>") and rendered.startswith(allowed.replace(" <file>", "").replace("<file>", "").strip()):
            return True
    return False


def path_allowed(path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(path, pat.rstrip("*").rstrip("/") + "/*"):
            return True
        if pat.endswith("/**") and (path == pat[:-3] or path.startswith(pat[:-2])):
            return True
    return False


def egress_allowed(scope: dict, host: str) -> bool:
    allowed = scope.get("egress") or []
    if not allowed:
        return False
    return host in allowed or any(fnmatch.fnmatch(host, pat) for pat in allowed)

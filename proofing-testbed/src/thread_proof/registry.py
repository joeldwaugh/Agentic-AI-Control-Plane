"""Data-driven atlas-tool-card registry.

Discovery and authoring emit candidate cards. Only status:active cards that
carry SC1-SC6 admission metadata and a pinned artifact digest may enter
agent routing or PEP evaluation. Cards never carry secrets.
"""
from __future__ import annotations

import re
from pathlib import Path

from thread_proof.baseline import SECRET
from thread_proof.tool_card import ToolCardError, to_canonical
from thread_proof.util import data, digest, load
from thread_proof.validation import schema_errors

STATUSES = {"candidate", "active", "deprecated", "revoked", "retired"}
COVERAGE = {"in_siem", "outside_siem_queryable_at_source", "not_covered"}
SC_FLAGS = ("sc1_digest_pinned", "sc2_provenance", "sc3_format", "sc4_cooldown",
            "sc5_quarantine", "sc6_egress")
DIGEST = re.compile(r"^(sha256:)?[a-f0-9]{64}$")


class RegistryError(ValueError):
    pass


def _card_paths(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise RegistryError(f"tool card path not found: {root}")
    paths = []
    for pat in ("*.json", "*.yaml", "*.yml"):
        paths.extend(sorted(root.glob(pat)))
    return paths


def load_card(path) -> dict:
    obj = load(path)
    try:
        obj = to_canonical(obj)
    except ToolCardError as e:
        raise RegistryError(f"{path}: {e}") from e
    if not isinstance(obj, dict) or "card" not in obj:
        raise RegistryError(f"{path}: expected an atlas-tool-card object")
    errs = schema_errors("tool-card.schema.json", obj)
    if errs:
        raise RegistryError(f"{path}: " + "; ".join(errs))
    blob = str(obj)
    if SECRET.search(blob):
        raise RegistryError(f"{path}: secret-like content is not allowed on a tool card")
    status = obj["card"]["status"]
    if status not in STATUSES:
        raise RegistryError(f"{path}: unknown status {status!r}")
    return obj


def load_registry(root=None) -> list[dict]:
    root = Path(root) if root else data("fixtures", "tool-cards")
    cards = [load_card(p) for p in _card_paths(root)]
    ids = [c["card"]["id"] for c in cards]
    if len(ids) != len(set(ids)):
        raise RegistryError("duplicate tool card ids")
    return cards


def admitted(card: dict) -> bool:
    c = card["card"]
    if c["status"] != "active":
        return False
    digest_ok = bool(DIGEST.fullmatch(c.get("artifact_sha256", "")))
    adm = c.get("admission") or {}
    return digest_ok and all(adm.get(flag) is True for flag in SC_FLAGS)


def active_cards(cards: list[dict] | None = None) -> list[dict]:
    cards = cards if cards is not None else load_registry()
    return [c for c in cards if admitted(c)]


def tool_definition(card: dict) -> dict:
    c = card["card"]
    return {
        "description": c.get("description") or c["name"],
        "params": list(c.get("params") or ["target_id"]),
        "response": c.get("response") or "ok",
    }


def active_tool_definitions(cards: list[dict] | None = None) -> dict:
    out = {}
    for card in active_cards(cards):
        name = card["card"]["tool_name"]
        if name in out:
            raise RegistryError(f"duplicate active tool_name {name}")
        out[name] = tool_definition(card)
    return out


def routing_table(cards: list[dict] | None = None) -> dict:
    """PEP/gateway view: only admitted active tools."""
    table = {}
    for card in active_cards(cards):
        c = card["card"]
        table[c["tool_name"]] = {
            "id": c["id"],
            "scope": c.get("scope", ""),
            "consequence_class": c["consequence_class"],
            "autonomy_level": c.get("autonomy_level", "L0"),
            "destination": c.get("destination", "xdr.internal.example"),
            "coverage_state": c["coverage_state"],
            "artifact_sha256": c["artifact_sha256"],
            "definition_sha256": digest(tool_definition(card)),
        }
    return table


def candidate_cards(cards: list[dict] | None = None) -> list[dict]:
    cards = cards if cards is not None else load_registry()
    return [c for c in cards if c["card"]["status"] == "candidate"]

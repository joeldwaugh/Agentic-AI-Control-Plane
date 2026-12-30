"""Swappable graph access for the testbed.

GraphAdapter is the only seam the harness uses. InMemoryGraph reads the
testbed's snapshot format. CyberKnowledgeGraphAdapter reads a
joeldwaugh/Cyber-Knowledge-Graph export (atlas-jsonl/1) or one of its
synthetic example files. Neither writes back to an upstream graph.
"""
from __future__ import annotations

import copy
from abc import ABC, abstractmethod
from pathlib import Path

from thread_proof.util import digest, file_sha256, load, load_jsonl

POLICY_FIELDS = {"asset_class", "blast_radius", "dependencies", "permissions", "tool_class"}
LOCKED_AUTHORITIES = {"publisher", "cosai"}


class GraphAdapter(ABC):
    @property
    @abstractmethod
    def snapshot_id(self) -> str: ...

    @abstractmethod
    def node(self, node_id: str) -> dict | None: ...

    @abstractmethod
    def nodes(self, tier: str | None = None) -> list[dict]: ...

    @abstractmethod
    def policy_facts(self) -> dict: ...

    @abstractmethod
    def to_snapshot(self) -> dict: ...

    def policy_facts_sha256(self) -> str:
        return digest(self.policy_facts())

    def t0_sha256(self) -> str:
        return digest(sorted(self.nodes("T0"), key=lambda n: n["id"]))

    def blast_radius(self, asset_id: str, max_hops: int = 4) -> list[str]:
        facts = self.policy_facts()
        seen, frontier = [], [asset_id]
        for _ in range(max_hops):
            nxt = []
            for a in frontier:
                for d in facts.get(a, {}).get("dependencies", []):
                    if d != asset_id and d not in seen:
                        seen.append(d)
                        nxt.append(d)
            frontier = nxt
        return seen

    def coverage(self, asset_id: str) -> str:
        n = self.node(asset_id)
        return (n or {}).get("attrs", {}).get("coverage", "not_covered")

    def asset_class(self, asset_id: str) -> str:
        """Unknown is high: an unclassified asset is treated as C3."""
        return self.policy_facts().get(asset_id, {}).get("asset_class", "C3")


class InMemoryGraph(GraphAdapter):
    def __init__(self, snapshot: dict):
        self._snap = copy.deepcopy(snapshot)
        self._nodes = {n["id"]: n for n in self._snap["nodes"]}
        if len(self._nodes) != len(self._snap["nodes"]):
            raise ValueError("duplicate node ids in graph snapshot")
        self._facts = {n["id"]: dict(n["policy"]) for n in self._snap["nodes"] if n.get("policy")}

    @classmethod
    def from_file(cls, path) -> "InMemoryGraph":
        return cls(load(path))

    @property
    def snapshot_id(self) -> str:
        return self._snap["snapshot_id"]

    def node(self, node_id):
        return self._nodes.get(node_id)

    def nodes(self, tier=None):
        return [n for n in self._snap["nodes"] if tier is None or n["tier"] == tier]

    def policy_facts(self):
        return self._facts

    def to_snapshot(self):
        return copy.deepcopy(self._snap)


CKG_COVERAGE = {
    "covered": "in_siem",
    "queryable_at_source": "outside_siem_queryable_at_source",
    "partial": "not_covered",
    "not_covered": "not_covered",
    "unknown": "not_covered",
}
# Starter mapping from Cyber-Knowledge-Graph criticality to a consequence class.
CKG_CLASS = {"critical": "C3", "high": "C2", "medium": "C2", "low": "C1", "unknown": "C3"}
DEPENDENCY_EDGES = {"depends_on", "runs_on"}


class CyberKnowledgeGraphAdapter(InMemoryGraph):
    """Read-only view of a Cyber-Knowledge-Graph export.

    Accepts a directory written by atlas_kg.export.export_all (manifest.json
    plus JSON Lines, hashes verified) or a JSON file with a "documents" list.
    """

    def __init__(self, documents: list[dict], source: str = "ckg"):
        super().__init__(self.convert(documents, source))

    @classmethod
    def from_path(cls, path) -> "CyberKnowledgeGraphAdapter":
        p = Path(path)
        if p.is_dir():
            manifest = load(p / "manifest.json")
            if manifest.get("format") != "atlas-jsonl/1":
                raise ValueError(f"unsupported export format {manifest.get('format')!r}")
            docs = []
            for f in manifest["files"]:
                fp = (p / f["file"]).resolve()
                if fp.parent != p.resolve():
                    raise ValueError("export file escapes its directory")
                if file_sha256(fp) != f["sha256"]:
                    raise ValueError(f"hash mismatch for {f['file']}")
                docs.extend(load_jsonl(fp))
            return cls(docs, "ckg-" + digest(manifest["files"])[:12])
        obj = load(p)
        docs = obj["documents"] if isinstance(obj, dict) else obj
        return cls(docs, "ckg-" + file_sha256(p)[:12])

    @staticmethod
    def convert(documents: list[dict], source: str) -> dict:
        nodes: dict[str, dict] = {}
        for d in documents:
            kind = d.get("doc_type")
            if kind == "vertex":
                tier = d.get("tier", "registry")
            elif kind == "edge":
                if d.get("derived"):
                    continue
                tier = d.get("owner_tier", "registry")
            else:
                tier = "registry"
            attrs = {k: v for k, v in d.items() if k not in ("id", "tier", "owner_tier", "authority")}
            n = {"id": d["id"], "tier": tier, "kind": d.get("label", kind),
                 "authority": d.get("authority", "publisher" if tier == "T0" else "sync"),
                 "attrs": attrs}
            if kind == "vertex" and tier == "T3":
                covs = [v for k, v in d.items() if k.startswith("cov_")]
                mapped = [CKG_COVERAGE.get(v, "not_covered") for v in covs] or ["not_covered"]
                attrs["coverage"] = ("not_covered" if "not_covered" in mapped else
                                     "outside_siem_queryable_at_source"
                                     if "outside_siem_queryable_at_source" in mapped else "in_siem")
                n["policy"] = {"asset_class": CKG_CLASS.get(d.get("criticality", "unknown"), "C3"),
                               "dependencies": []}
            if kind == "vertex" and tier == "T2":
                attrs.setdefault("routing_rank", 1)
                n["policy"] = {"permissions": d.get("gateway_tool_ref", "")}
            nodes[d["id"]] = n
        for n in list(nodes.values()):
            a = n["attrs"]
            if a.get("doc_type") == "edge" and n["kind"] in DEPENDENCY_EDGES and n["tier"] == "T3":
                # Impact flows from the dependency to the dependent.
                dst = nodes.get(a.get("dst"))
                if dst is not None and "policy" in dst and a.get("dep_type", "hard") == "hard":
                    dst["policy"]["dependencies"].append(a["src"])
                n["policy"] = {"dependencies": [a.get("src"), a.get("dst")]}
        return {"snapshot_id": source, "origin": "cyber-knowledge-graph", "nodes": list(nodes.values())}


def open_graph(path) -> GraphAdapter:
    p = Path(path)
    if p.is_dir():
        return CyberKnowledgeGraphAdapter.from_path(p)
    obj = load(p)
    if isinstance(obj, list) or "documents" in obj:
        return CyberKnowledgeGraphAdapter.from_path(p)
    return InMemoryGraph(obj)

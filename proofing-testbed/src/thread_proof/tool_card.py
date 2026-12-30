"""Canonical Tool Card conversion.

The testbed registry, the public workbench builder, and the Cyber Knowledge
Graph T2 cards use different envelopes. This module converts each of those
shapes into the canonical `{card, links}` object validated by
`tool-card.schema.json`.
"""
from __future__ import annotations

from copy import deepcopy

STATUS_MAP = {
    "candidate": "candidate",
    "active": "active",
    "deprecated": "deprecated",
    "revoked": "revoked",
    "retired": "retired",
    "pilot": "candidate",
    "planned": "candidate",
}
KIND_MAP = {
    "data_source": "data_source",
    "gateway": "gateway",
    "pipeline": "pipeline",
    "action": "action",
    "tool_registry_card": "data_source",
}
COVERAGE_MAP = {
    "in_siem": "in_siem",
    "outside_siem_queryable_at_source": "outside_siem_queryable_at_source",
    "queryable_at_source": "outside_siem_queryable_at_source",
    "covered": "in_siem",
    "not_covered": "not_covered",
    "partial": "not_covered",
    "unknown": "not_covered",
}
LINK_BUCKETS = {
    "emits": "ocsf_classes",
    "tool_detects": "attack_techniques",
    "detects": "attack_techniques",
    "tool_implements": "d3fend_techniques",
    "implements": "d3fend_techniques",
}


class ToolCardError(ValueError):
    pass


def detect_format(obj) -> str:
    if isinstance(obj, dict) and "documents" in obj:
        return "ckg-documents"
    if isinstance(obj, list) and obj and isinstance(obj[0], dict) and obj[0].get("doc_type"):
        return "ckg-documents"
    if isinstance(obj, dict) and "cards" in obj:
        return "ckg-authoring-list"
    if isinstance(obj, dict) and "card" in obj:
        links = obj.get("links")
        if isinstance(links, list):
            return "ckg-authoring"
        return "canonical"
    if isinstance(obj, dict) and obj.get("doc_type") == "vertex" and obj.get("label") == "Tool":
        return "ckg-vertex"
    if isinstance(obj, dict) and "tool_name" in obj and "id" in obj and "card" not in obj:
        return "workbench-flat"
    raise ToolCardError("unrecognized Tool Card format")


def to_canonical(obj) -> dict:
    kind = detect_format(obj)
    if kind == "canonical":
        return _normalize_canonical(obj)
    if kind == "ckg-authoring":
        return _from_ckg_authoring(obj)
    if kind == "workbench-flat":
        return _from_workbench(obj)
    if kind == "ckg-vertex":
        return _from_ckg_vertex(obj, [])
    raise ToolCardError(f"{kind} holds more than one card; convert each card separately")


def convert_many(obj) -> list[dict]:
    kind = detect_format(obj) if not (isinstance(obj, dict) and "cards" in obj) else "ckg-authoring-list"
    if kind == "ckg-authoring-list":
        return [_from_ckg_authoring(item) for item in obj["cards"]]
    if kind == "ckg-documents":
        docs = obj["documents"] if isinstance(obj, dict) else obj
        edges = [d for d in docs if d.get("doc_type") == "edge"]
        cards = []
        for d in docs:
            if d.get("doc_type") == "vertex" and d.get("label") == "Tool":
                cards.append(_from_ckg_vertex(d, [e for e in edges if e.get("src") == d.get("id")]))
        return cards
    return [to_canonical(obj)]


def to_ckg_authoring(canonical: dict) -> dict:
    """Emit the Cyber-Knowledge-Graph authoring envelope from a canonical card."""
    card = canonical["card"]
    links = canonical.get("links") or {}
    out_links = []
    if isinstance(links, list):
        out_links = deepcopy(links)
    else:
        for cls in links.get("ocsf_classes") or []:
            target = cls if ":" in str(cls) else f"ocsf@1.9.0:class:{cls}"
            out_links.append({"label": "emits", "target": target})
        for tech in links.get("attack_techniques") or []:
            target = tech if "@" in str(tech) else f"attack-ent@v20.0:{tech}"
            out_links.append({"label": "tool_detects", "target": target})
        for tech in links.get("atlas_techniques") or []:
            target = tech if "@" in str(tech) else f"atlas@v2026.12:{tech}"
            out_links.append({"label": "tool_detects", "target": target})
        for tech in links.get("d3fend_techniques") or []:
            target = tech if "@" in str(tech) else f"d3fend@1.6.0:{tech}"
            out_links.append({"label": "tool_implements", "target": target})
    status = card["status"]
    if status == "revoked":
        status = "retired"
    body = {
        "id": card["id"],
        "domain": card.get("domain") or "discovered",
        "tool_name": card["tool_name"],
        "name": card["name"],
        "status": status if status != "revoked" else "retired",
        "card_kind": card["card_kind"],
        "answers": list(card.get("answers") or []),
        "coverage_state": card["coverage_state"],
        "consequence_class": card["consequence_class"],
        "artifact_sha256": card["artifact_sha256"],
    }
    for key in ("summary", "mcp_server", "call_template", "gateway_tool_ref",
                "requires_approval_hint", "owner_ref", "license_required",
                "retention_native", "typical_latency", "normalization",
                "ocsf_targets", "facts_checked_at", "facts_source",
                "valid_from", "valid_to"):
        if key in card:
            body[key] = card[key]
    return {"card": body, "links": out_links}


def _normalize_canonical(obj: dict) -> dict:
    card = dict(obj["card"])
    card["status"] = _status(card.get("status"))
    card["card_kind"] = _kind(card.get("card_kind"))
    card["coverage_state"] = _coverage(card.get("coverage_state"))
    card.setdefault("name", card.get("tool_name") or card.get("id"))
    card.setdefault("consequence_class", "C3")
    card.setdefault("artifact_sha256", "<pinned-by-SC1>")
    if "ocsf_targets" in card:
        card["ocsf_targets"] = [str(x) for x in card["ocsf_targets"]]
    links = obj.get("links")
    if isinstance(links, list):
        links = _links_from_ckg(links)
    elif not isinstance(links, dict):
        links = {"ocsf_classes": [], "attack_techniques": [], "d3fend_techniques": []}
    return {"card": card, "links": links}


def _from_ckg_authoring(obj: dict) -> dict:
    raw = dict(obj["card"])
    links = obj.get("links") or []
    if not isinstance(links, list):
        raise ToolCardError("Cyber-Knowledge-Graph authoring links must be a list")
    return _normalize_canonical({"card": raw, "links": links})


def _from_workbench(obj: dict) -> dict:
    card = {
        "id": obj["id"],
        "domain": _domain_from_pk(obj.get("pk")),
        "tool_name": obj.get("tool_name") or obj["id"],
        "name": obj.get("name") or obj.get("tool_name") or obj["id"],
        "status": _status(obj.get("status")),
        "card_kind": _kind(obj.get("card_kind")),
        "coverage_state": _coverage(obj.get("coverage_state")),
        "consequence_class": obj.get("consequence_class") or "C3",
        "artifact_sha256": obj.get("artifact_sha256") or "<pinned-by-SC1>",
        "gateway_tool_ref": obj.get("gateway_tool_ref"),
        "answers": list(obj.get("answers") or []),
        "license_required": obj.get("license_required"),
        "retention_native": obj.get("retention_native"),
        "typical_latency": obj.get("typical_latency"),
        "normalization": obj.get("normalization"),
        "ocsf_targets": list(obj.get("ocsf_targets") or []),
        "facts_source": obj.get("facts_source"),
        "facts_checked_at": obj.get("facts_checked_at"),
    }
    card = {k: v for k, v in card.items() if v is not None}
    ocsf = []
    for item in obj.get("ocsf_targets") or []:
        digits = "".join(ch for ch in str(item) if ch.isdigit())
        if digits:
            ocsf.append(digits)
    return {"card": card, "links": {"ocsf_classes": ocsf, "attack_techniques": [], "d3fend_techniques": []}}


def _from_ckg_vertex(vertex: dict, edges: list[dict]) -> dict:
    card = {
        "id": vertex["id"],
        "domain": _domain_from_pk(vertex.get("pk")),
        "tool_name": vertex.get("tool_name") or vertex.get("name") or vertex["id"],
        "name": vertex.get("name") or vertex.get("tool_name") or vertex["id"],
        "status": _status(vertex.get("status")),
        "card_kind": _kind(vertex.get("card_kind") or "data_source"),
        "coverage_state": _coverage(vertex.get("coverage_state")),
        "consequence_class": vertex.get("consequence_class") or "C3",
        "artifact_sha256": vertex.get("artifact_sha256") or vertex.get("definition_digest") or "<pinned-by-SC1>",
        "answers": list(vertex.get("answers") or []),
    }
    for key in ("mcp_server", "call_template", "gateway_tool_ref", "requires_approval_hint",
                "owner_ref", "license_required", "retention_native", "typical_latency",
                "normalization", "ocsf_targets", "facts_checked_at", "facts_source",
                "valid_from", "valid_to", "summary"):
        if key in vertex:
            card[key] = vertex[key]
    links = []
    for edge in edges:
        links.append({
            "label": edge.get("label"),
            "target": edge.get("dst"),
            **({"how": edge["props"]["how"]} if isinstance(edge.get("props"), dict) and edge["props"].get("how") else {}),
        })
    return _normalize_canonical({"card": card, "links": links or {"ocsf_classes": [], "attack_techniques": [], "d3fend_techniques": []}})


def _links_from_ckg(links: list) -> dict:
    out = {"ocsf_classes": [], "attack_techniques": [], "d3fend_techniques": [], "atlas_techniques": []}
    for link in links:
        if not isinstance(link, dict):
            continue
        bucket = LINK_BUCKETS.get(link.get("label"))
        target = str(link.get("target") or "")
        ident = target.split(":")[-1] if target else ""
        if "atlas@" in target or ident.startswith("AML."):
            out["atlas_techniques"].append(ident)
        elif bucket:
            out[bucket].append(ident or target)
    return out


def _status(value) -> str:
    mapped = STATUS_MAP.get(value)
    if not mapped:
        raise ToolCardError(f"unknown Tool Card status {value!r}")
    return mapped


def _kind(value) -> str:
    mapped = KIND_MAP.get(value or "data_source")
    if not mapped:
        raise ToolCardError(f"unknown card_kind {value!r}")
    return mapped


def _coverage(value) -> str:
    if not value:
        return "not_covered"
    mapped = COVERAGE_MAP.get(value)
    if not mapped:
        raise ToolCardError(f"unknown coverage_state {value!r}")
    return mapped


def _domain_from_pk(pk) -> str:
    if isinstance(pk, str) and pk.startswith("tools:"):
        return pk.split(":", 1)[1]
    if isinstance(pk, str) and pk.startswith("tool:"):
        return pk.split(":")[1]
    return "discovered"

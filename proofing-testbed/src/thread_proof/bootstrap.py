"""Adopter bootstrap: proofing init and read-only proofing discover.

Discovery never executes untrusted MCP server binaries, never live-probes
arbitrary endpoints, and never auto-promotes tools. Output cards are
status: candidate and secret-free.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from thread_proof.baseline import SECRET
from thread_proof.util import data, dump, load, sha256

ENV_EXAMPLE = """# Copy to .env. Do not put real secrets in git.
# Leave values empty until an adopter supplies them out of band.
PROOFING_OPENAI_BASE_URL=
PROOFING_OPENAI_MODEL=
PROOFING_OPENAI_API_KEY=
PROOFING_MCP_URL=
PROOFING_MCP_RESOURCE=
PROOFING_MCP_TOKEN=
PROOFING_MCP_AUDIENCE=
OPA=opa
# THREAD profile. Leave unset for production-safe defaults.
THREAD_PROFILE=production
THREAD_MAX_DELEGATION_DEPTH=8
"""

OPA_CONFIG = """# Deny-by-default local OPA config for the adopter quick-start.
# Bind to loopback only. Do not expose the PDP on a public interface.
services: {}
labels:
  profile: soc-starter
decision_logs:
  console: false
"""

CEDAR_NOTE = """# Cedar PEP sidecar notes
# Evaluate the same runtime and admission policies as OPA.
# A disagreement between engines is a deny.
engine: cedar
fail_closed: true
"""


class BootstrapError(ValueError):
    pass


def _reject_secrets(obj, where: str) -> None:
    if SECRET.search(str(obj)):
        raise BootstrapError(f"{where}: secret-like content is not allowed")


def init_workspace(dest, profile: str = "soc-starter") -> dict:
    root = Path(dest)
    if root.exists() and any(root.iterdir()):
        raise BootstrapError(f"{root} is not empty")
    root.mkdir(parents=True, exist_ok=True)
    (root / "tool-cards").mkdir()
    (root / "policy").mkdir()
    (root / "inventory").mkdir()
    sample = {
        "card": {
            "id": "tool:discovered:xdr-alerts-read",
            "domain": "endpoint",
            "tool_name": "xdr.alerts.get",
            "name": "Discovered XDR Alert Reader",
            "status": "candidate",
            "card_kind": "data_source",
            "coverage_state": "in_siem",
            "mcp_server": "mcp://xdr-gateway.example",
            "artifact_sha256": "<pinned-by-SC1>",
            "gateway_tool_ref": "pending-admission",
            "consequence_class": "C1",
            "answers": ["fetch normalized OCSF detection finding by alert_id"],
        },
        "links": {"ocsf_classes": ["2004"], "attack_techniques": [], "d3fend_techniques": ["D3-DA"]},
    }
    dump(root / "tool-cards" / "xdr-alerts-read.candidate.json", sample)
    dump(root / "policy-facts.snapshot.json", {
        "snapshot_id": "adopter-unpinned",
        "note": "Replace with a pinned policy-facts snapshot after SC1-SC6 admission.",
        "facts": {},
    })
    (root / ".env.example").write_text(ENV_EXAMPLE)
    (root / "policy" / "opa-config.yaml").write_text(OPA_CONFIG)
    (root / "policy" / "cedar-notes.yaml").write_text(CEDAR_NOTE)
    compose_src = data("bootstrap", "docker-compose.yml")
    if compose_src.exists():
        shutil.copy(compose_src, root / "docker-compose.yml")
    dump(root / "workspace.json", {
        "profile": profile,
        "status": "scaffolded",
        "discovery": "read-only candidate cards only",
        "admission": "human-gated SC1-SC6 required before status active",
    })
    return {"workspace": str(root), "profile": profile, "candidate_cards": 1}


def _candidate(tool_name: str, name: str, source: str, coverage: str = "not_covered",
               kind: str = "data_source", ocsf: list[str] | None = None) -> dict:
    slug = tool_name.replace(".", "-").replace("/", "-")
    card = {
        "card": {
            "id": f"tool:discovered:{slug}",
            "domain": "discovered",
            "tool_name": tool_name,
            "name": name,
            "status": "candidate",
            "card_kind": kind,
            "coverage_state": coverage,
            "artifact_sha256": "<pinned-by-SC1>",
            "gateway_tool_ref": "pending-admission",
            "consequence_class": "C1",
            "answers": [f"discovered from {source}"],
        },
        "links": {"ocsf_classes": ocsf or [], "attack_techniques": [], "d3fend_techniques": []},
    }
    _reject_secrets(card, tool_name)
    return card


def discover_openapi(path) -> list[dict]:
    spec = load(path)
    _reject_secrets(spec, str(path))
    cards = []
    for p, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if method.startswith("x-") or not isinstance(op, dict):
                continue
            op_id = op.get("operationId") or f"{method}:{p}"
            cards.append(_candidate(op_id, op.get("summary") or op_id, "openapi"))
    return cards


def discover_json_schema(path) -> list[dict]:
    spec = load(path)
    _reject_secrets(spec, str(path))
    title = spec.get("title") or Path(path).stem
    return [_candidate(f"schema.{title}", title, "json-schema")]


def discover_siem_export(path) -> list[dict]:
    spec = load(path)
    _reject_secrets(spec, str(path))
    cards = []
    for src in spec.get("sources") or spec.get("indexes") or []:
        if isinstance(src, str):
            src = {"name": src, "coverage_state": "in_siem"}
        name = src.get("name") or src.get("index")
        cov = src.get("coverage_state") or src.get("coverage") or "in_siem"
        if cov not in ("in_siem", "outside_siem_queryable_at_source", "not_covered"):
            cov = "not_covered"
        cards.append(_candidate(f"siem.{name}", f"SIEM source {name}", "siem-export", cov,
                                ocsf=["2004"]))
    return cards


def discover_mcp_manifest(path) -> list[dict]:
    """Read a local MCP server.json / tools manifest. Does not execute the server."""
    spec = load(path)
    _reject_secrets(spec, str(path))
    cards = []
    tools = spec.get("tools") or spec.get("capabilities", {}).get("tools") or []
    server = spec.get("name") or spec.get("server") or Path(path).stem
    for t in tools:
        if isinstance(t, str):
            t = {"name": t}
        name = t.get("name")
        cards.append(_candidate(f"mcp.{server}.{name}", t.get("description") or name,
                                "mcp-manifest", kind="gateway"))
        cards[-1]["card"]["mcp_server"] = f"mcp://{server}"
    return cards


def discover(source: str, path, out_dir) -> dict:
    path = Path(path)
    if not path.exists():
        raise BootstrapError(f"discovery source not found: {path}")
    # Refuse to treat a binary as a discovery source.
    if path.is_file() and path.suffix.lower() in {".exe", ".bin", ".so", ".dll"}:
        raise BootstrapError("discover refuses to execute or inspect untrusted server binaries")
    dispatch = {
        "openapi": discover_openapi,
        "json-schema": discover_json_schema,
        "siem-export": discover_siem_export,
        "mcp-manifest": discover_mcp_manifest,
        "schema-export": discover_openapi,
    }
    if source not in dispatch:
        raise BootstrapError(f"unknown discovery source {source!r}")
    cards = dispatch[source](path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for card in cards:
        if card["card"]["status"] != "candidate":
            raise BootstrapError("discover may only emit status: candidate")
        dest = out / f"{card['card']['id'].replace(':', '_')}.json"
        dump(dest, card)
        written.append(str(dest))
    report = {"source": source, "path": str(path), "cards": len(written),
              "status": "candidate", "files": written,
              "sha256": sha256(json.dumps(written).encode())}
    dump(out / "discovery-report.json", report)
    return report

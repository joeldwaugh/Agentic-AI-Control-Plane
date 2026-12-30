# Canonical Tool Card schema

**Status:** Project 10 hardening note, 29 December 2026.  
**Canonical schema:** [`../../contracts/schemas/tool-card.schema.json`](../../contracts/schemas/tool-card.schema.json)  
**Runtime copy:** [`../schemas/tool-card.schema.json`](../schemas/tool-card.schema.json)  
**Converter:** [`../src/thread_proof/tool_card.py`](../src/thread_proof/tool_card.py)

This repository now treats one Tool Card shape as canonical. The Cyber Knowledge Graph repository is unchanged by this note. A follow-up pull request there should adopt the same shape.

## Why the formats diverged

| Source | Envelope | Status values | Links | Admission fields |
|---|---|---|---|---|
| Proofing testbed registry | `{card, links}` with `links` as an object of identifier arrays | `candidate`, `active`, `revoked` | `ocsf_classes`, `attack_techniques`, `d3fend_techniques` | `coverage_state`, `consequence_class`, `artifact_sha256`, SC1–SC6 flags |
| Cyber-Knowledge-Graph T2 authoring | `{card, links}` with `links` as a list of `{label, target}` | `candidate`, `active`, `deprecated`, `retired` | Graph edges (`emits`, `tool_detects`, `tool_implements`) | Graph vertex fields; no admission digest required |
| Cyber-Knowledge-Graph compiled export | Flat `Tool` vertex plus separate edge documents | same as authoring | Edges in `documents` | `definition_digest` optional |
| Public workbench Tool Card builder | Flat object, `card_kind: tool_registry_card` | `active`, `pilot`, `planned`, `deprecated` | `ocsf_targets` as display strings | No digest, no consequence class |

## Canonical shape

Keep the testbed envelope `{card, links}`:

- Required `card` fields stay `id`, `tool_name`, `name`, `status`, `card_kind`, `coverage_state`, `consequence_class`, `artifact_sha256`.
- `status` accepts the union: `candidate`, `active`, `deprecated`, `revoked`, `retired`. Only `active` cards with a pinned digest and SC1–SC6 flags enter routing.
- `card_kind` stays `data_source | gateway | pipeline | action`.
- `links` may be the testbed object **or** the graph authoring list. The converter normalizes a list into the object form and keeps ATLAS identifiers in `atlas_techniques`.
- Graph routing fields (`answers`, `call_template`, `mcp_server`, `gateway_tool_ref`, retention, and similar) are optional on `card`.
- Cards still must not contain secrets.

Unknown coverage maps to `not_covered`. Unknown consequence maps to `C3`. Workbench `pilot` and `planned` map to `candidate`. Graph `retired` stays `retired` on import; export maps testbed `revoked` to graph `retired`.

## Converter

```python
from proofing.tool_card import convert_many, to_canonical, to_ckg_authoring
from proofing.util import load

canonical = to_canonical(load("card.yaml"))
cards = convert_many(load("tools-example.json"))  # CKG documents list
authoring = to_ckg_authoring(canonical)
```

The registry calls `to_canonical` before schema validation, so a graph authoring file or a workbench export can be loaded without rewriting the fixture set.

## What Cyber-Knowledge-Graph needs to change

Do this in a follow-up pull request on `joeldwaugh/Cyber-Knowledge-Graph`. Do not mix it into the Control Plane pull request.

1. **OI-01, placeholder schema namespace.** `schema/atlas-schema.yaml` still sets `id: https://atlas-kg.example/schema` and prefix `atlas: https://atlas-kg.example/schema/`. Replace both with the THREAD Chartthread identifiers recorded in [`../../contracts/registry.json`](../../contracts/registry.json): `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema` and prefix `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/`. Then run `tools/gen_artifacts.py` so `generated/atlas-schema.json` and the Pydantic models pick up the new `$id`. Close OI-01 when that regeneration lands. Until Chartthread switches, readers accept both the legacy `.example` values and the new identifiers.
2. **Adopt the canonical Tool Card fields on class `Tool`.** Add slots `coverage_state`, `consequence_class`, and `artifact_sha256` (or treat `definition_digest` as the same digest and emit `artifact_sha256` on export). Keep `answers`, `call_template`, `mcp_server`, and `gateway_tool_ref`.
3. **Align status values.** Either add `revoked` to `ToolStatus`, or document that Control Plane `revoked` equals graph `retired`. Prefer adding `revoked` so a containment action does not look like a planned retirement.
4. **Keep authoring YAML, emit canonical JSON.** `atlas-tool-card compile` can keep writing graph documents for Cosmos. Add a `--canonical` export that writes `{card, links}` objects matching `tool-card.schema.json`.
5. **Point Tool Card `$id` at the canonical schema.** Graph-side validation of exported cards should use `https://joelwaugh.pages.dev/schemas/control-plane/tool-card.schema.json` or a copy generated from [`../../contracts/schemas/tool-card.schema.json`](../../contracts/schemas/tool-card.schema.json).
6. **Update** `docs/TOOL-CARD-AUTHORING.md` so the example includes `coverage_state`, `consequence_class`, and `artifact_sha256`, and so `status` lists `revoked` if that value is added.
7. **Do not change OI-01 by leaving the `.example` host in generated JSON Schema.** Any leftover `atlas-kg.example` URI after regeneration means OI-01 is still open.

Until that follow-up lands, this repository's converter is the compatibility shim.

## Workbench follow-up (site, not this repository)

The public workbench at `/presentations/proofing-framework` still exports a Draft 0.2 starter manifest (13 schema errors) and a flat Tool Card. After this pull request, the site should:

- Export `proofing-testbed/fixtures/workbench/starter-manifest.json` or call the same Draft 0.3 fields.
- Export canonical `{card, links}` Tool Cards, or keep the flat builder and convert with `to_canonical`.

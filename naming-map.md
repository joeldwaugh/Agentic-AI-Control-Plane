# Naming map

This repository uses a two-layer naming convention.

| Layer | Names |
|---|---|
| Public names | Wardthread, Proofthread, Chartthread, Guardloom, Lurethread |
| Code names | `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, `thread_lure` |

This repository holds the THREAD Architecture paper, the THREAD Run ID specification, and shared contracts. Wardthread is the runtime trust boundary and gateway in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Proofthread is the proofing framework and testbed in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Chartthread is the Cyber Knowledge Graph in [joeldwaugh/thread-chart](https://github.com/joeldwaugh/thread-chart). Guardloom is the Agentic SOC in [joeldwaugh/thread-loom](https://github.com/joeldwaugh/thread-loom). Lurethread is the honeypot and deception capability inside Guardloom.

The Wardthread distribution is `thread-ward`. The import package is `thread_ward`. Source lives in `thread-ward/src/thread_ward/` in that repository. Runtime and admission policies live in `thread-ward/policies/`.

The Proofthread distribution is `thread-proof`. The import package is `thread_proof`. The previous import package `proofing` remains as a compatibility alias: `proofing.x` and `thread_proof.x` resolve to the same module object. Moved Wardthread modules also resolve as `thread_ward.x`, `thread_proof.x`, and `proofing.x` to that same module object. Those aliases ship only in the Proofthread distribution. The `proofing` CLI remains, and `thread-proof` is the new CLI.

`proofing-framework/` and `proofing-testbed/` in this repository are pointers to thread-proof. `thread-ward/` is a pointer to thread-ward.

## Reserved retired names

| Retired name | Current name | Notes |
|---|---|---|
| `Agentic-AI-Control-Plane` | `thread-architecture` | GitHub repository rename. The old URL redirects. Do not reuse `Agentic-AI-Control-Plane` as a new repository name. |
| `Cyber-Knowledge-Graph` | `thread-chart` | GitHub repository rename. The old URL redirects. Do not reuse `Cyber-Knowledge-Graph` as a new repository name. |
| `Guardloom` | `thread-loom` | Retired repository slug only. The public product name stays Guardloom. The old URL redirects. Do not reuse `Guardloom` as a new repository name. |

## Frozen wire identifiers

These identifiers are part of tokens, telemetry, policy, OSCAL, or public documentation. They MUST NOT change with the package rename:

- Token claims `thread.run_id` and `thread.parent_run_id`
- OpenTelemetry `thread.*` attributes
- Environment variables `THREAD_PROFILE`, `THREAD_MAX_DELEGATION_DEPTH`, and `THREAD_RUN_ID`
- Baggage field `thread.baggage.run.id`
- Rego and Cedar rule IDs, including `thread_fields_missing`, `thread_profile`, and `thread_required`
- OSCAL property `thread-workflow-id`
- Documented module path `proofing.thread`

Schema `$id` values stay unchanged:

- `https://joelwaugh.pages.dev/schemas/control-plane/admission-record.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/audit-ref.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/bundle-manifest.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/evidence-envelope.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/promotion-manifest.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/skill-detonation-verdict.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/skill-trace-event.schema.json`
- `https://joelwaugh.pages.dev/schemas/control-plane/tool-card.schema.json`

## Schema identifier registry

[`contracts/registry.json`](contracts/registry.json) maps every current and legacy schema identifier to its owner. Readers accept both values during the compatibility period. New output uses the canonical identifier. Signed records are never rewritten.

Chartthread (`joeldwaugh/thread-chart` at `63af0b0116326a92652502c704a4b46a25d089e7`) and Guardloom (`joeldwaugh/thread-loom` at `e61bb6ae61b456ce6bbe0e9e413962d43c343536`) have switched to the THREAD Architecture identifiers. Those mappings are marked switched. Legacy identifiers remain accepted aliases:

| Consumer | Legacy identifier | Canonical identifier |
|---|---|---|
| Chartthread | `https://atlas-kg.example/schema` | `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema` |
| Chartthread prefix | `https://atlas-kg.example/schema/` | `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/` |
| Guardloom | `https://github.com/joeldwaugh/Guardloom/schemas/<name>.schema.json` | `https://joelwaugh.pages.dev/schemas/thread/v1/loom/<name>.schema.json` |
| Guardloom gateway audit | `https://github.com/joeldwaugh/Guardloom/schemas/gateway-audit-event.schema.json` | `https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json` |

Guardloom holds a byte-identical pinned copy of `contracts/schemas/gateway-audit-event.schema.json` from Control Plane `a7828740d8b32e95ccb8f9b6e5b9b854d7746fd9` (SHA-256 `38a9c09ef567da2862148b112b562b08ec36b62612d5c32a71f26a9acc08cf6e`). The two outpace lab schemas stay on their Guardloom GitHub identifiers and are not in this registry.

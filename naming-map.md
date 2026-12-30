# Naming map

This repository uses a two-layer naming convention.

| Layer | Names |
|---|---|
| Public names | Wardthread, Proofthread, Chartthread, Guardloom, Lurethread |
| Code names | `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, `thread_lure` |

Wardthread is the Agentic AI Control Plane in this repository. Proofthread is the proofing framework and testbed. Chartthread is the Cyber Knowledge Graph. Guardloom and Lurethread follow in later work.

The Python distribution is `thread-proof`. The import package is `thread_proof`. The previous import package `proofing` remains as a compatibility alias: `proofing.x` and `thread_proof.x` resolve to the same module object. The `proofing` CLI remains, and `thread-proof` is the new CLI.

Repository directory names `proofing-framework/` and `proofing-testbed/` stay as they are.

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

# OSCAL evidence export

Proofthread can export a thin OSCAL evidence package from artifacts that already exist: CI results, skill-detonation results, THREAD-stamped gateway audit records (`gateway_audit_ref`), and the Tool Card registry.

The exporter is optional. Install the extra, then run:

```sh
pip install -e "./proofing-testbed[oscal]"
proofing export-oscal --out runs/oscal --collect-runtime \
  --ci-results ci-results --skilldet ci-results/skill-detonation \
  --ci-run-url https://github.com/joeldwaugh/Agentic-AI-Control-Plane/actions/runs/<run-id>
```

OSCAL models and validation come from [compliance-trestle](https://github.com/oscal-compass/compliance-trestle) (Apache-2.0), originally contributed by IBM. This repository does not hand-roll OSCAL models. Controls and SP 800-53A assessment objectives are fetched from [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content) (CC0) at a pinned commit. This repository had no existing catalog loader; the exporter fetches the catalog the same way the companion graph repository fetches public framework files.

The package writes:

1. A hand-authored OSCAL `component-definition` for Wardthread.
2. Generated `assessment-results` for the evidence window.
3. A minimal `assessment-plan` stub, because OSCAL requires results to reference a plan. You can supply your own plan and SSP link with `--plan` and `--ssp-href`.

POA&M and SSP are deferred.

## What the export is

The default output is observations. A finding is emitted only for a check with a reviewed mapping, and coverage is marked partial. OSCAL findings are only `satisfied` or `not-satisfied`. `INCONCLUSIVE` and `DORMANT_CODE` are never treated as satisfied: they stay observations with a `check-outcome` property, unless `--inconclusive-as-not-satisfied` is set, in which case they become `not-satisfied`.

IDs sit in namespaced properties: `thread-workflow-id` (from `gen_ai.run.id` / `thread.run_id`), `gateway-audit-id`, and `tool-card-id`. Runtime evidence is aggregated per window rather than written as one observation per call.

Back-matter resources carry SHA-256 hashes and the CI run URL.

Audit-record signatures are verified before emit. Verification fails closed.

UUIDs are deterministic.

**Evidence supports an assessor's judgment; it does not replace it.**

## Mapping table

Objective IDs were checked against NIST SP 800-53 catalog release 5.2.0. All of the IDs below exist in that catalog. IA-9 is omitted: this repository verifies locally issued JWT-SVIDs as a testbed stand-in, and production SPIRE workload identity is not implemented. AU-10 is omitted on purpose.

| Objective | Check | Limit |
|---|---|---|
| `ac-3_obj` | Out-of-scope tool call denied, with THREAD ID and audit ID | gateway-routed calls only |
| `ac-6_obj` | Tool Card scope versus granted permissions | declared scope versus granted scopes, not every runtime call |
| `ac-6.9_obj` | Signed audit of privileged calls | gateway-routed calls only |
| `au-3_obj.a` | Audit records contain event type | gateway-routed calls only |
| `au-3_obj.b` | Audit records contain event time | gateway-routed calls only |
| `au-3_obj.e` | Audit records contain event outcome | gateway-routed calls only |
| `au-9.3_obj` | Cryptographic integrity of audit records | Ed25519 verification of `gateway_audit_ref`; fails closed |
| `cm-7.5_obj.b` | Deny tools without an approved Tool Card | registry admission and gateway routing only |
| `cm-8_obj.a.1` | Tool Card registry export | Tool Card inventory, not a full system inventory |
| `sa-11_obj.c-2` | Stored CI results | shows that results were stored, not an independent assessment |
| `cm-4.2_obj-3` | Post-change regression gate | this repository's CI after a change |
| `sc-44_obj` | Skill detonation run with tracing | shows capability exists, not that a skill is safe |

The mapping file is [`proofing-testbed/oscal/mapping.yaml`](../proofing-testbed/oscal/mapping.yaml). Organization-defined parameter placeholders are for the adopter to fill.

## Viewing the output

Open the JSON files in the [Easy Dynamics OSCAL Viewer](https://viewer.oscal.io) ([EasyDynamics/oscal-viewer](https://github.com/EasyDynamics/oscal-viewer)). Choose the matching model, then drag the file onto the page. Processing stays in the browser.

You can also validate locally:

```sh
trestle validate -f runs/oscal/assessment-results.json
```

## CI artifact retention

GitHub Actions artifacts for this repository are kept for 90 days. After that window the CI run URL may still resolve, but the uploaded OSCAL JSON and the suite artifacts it hashes may no longer be downloadable. Keep a copy if you need the evidence after 90 days.

The `oscal-export` CI job runs the exporter on that run's artifacts, validates the output with trestle, and uploads `oscal-export-results`. It is not a required check.

## CISO Assistant adapter

`proofing ciso-push` sends the same internal result set to [CISO Assistant community](https://github.com/intuitem/ciso-assistant-community) over its REST API. The adapter does not vendor CISO Assistant code. CISO Assistant community is AGPL-3.0; calling the API does not change this repository's license.

The adapter:

- creates an evidence record and an evidence revision with a link, typically the CI run URL;
- rolls objective results up to controls, with the worst result winning;
- uses community endpoints only (`/api/evidences/`, `/api/evidence-revisions/`, `/api/requirement-assessments/`).

PRO-only features such as custom document PDF layouts and some portal options are not used. Personal Access Tokens are a community feature. Creating a token still requires a user who is allowed to use PATs.

An optional `workflow_dispatch` job, `CISO Assistant integration`, starts the official compose file at tag `v4.5.1`. It creates the local admin with that release's `createsuperuser --noinput` path (`DJANGO_SUPERUSER_EMAIL` / `DJANGO_SUPERUSER_PASSWORD`), then signs in through the headless login API and creates a PAT. It needs no repository secrets. It is not a required check.

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. The exporter, mapping file, and adapter are licensed under Apache-2.0. See [LICENSE](../LICENSE).

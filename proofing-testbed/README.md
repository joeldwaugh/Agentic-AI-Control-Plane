# Proofthread Testbed

A runnable, offline testbed for the Control Plane Proofing Framework (Draft 0.3). It checks an agent bundle before release with a deterministic security baseline and a statistical quality gate, both scaled to the bundle's consequence class and autonomy level (C×L).

The distribution name is `thread-proof`. The import package is `thread_proof`. `proofing` remains a compatibility alias for imports, `python -m proofing`, and the `proofing` CLI.

The bundled XDR alert triage example uses synthetic data and a deterministic mock agent. It needs no API keys and no network access. Its scores show that the machinery works. They say nothing about any real model.

## Install

Requires Python 3.11+ and [OPA](https://www.openpolicyagent.org/) 1.x on `PATH` (or set `OPA=/path/to/opa`). Runtime dependencies include `cryptography` (Ed25519) and PyYAML (tool cards and Sigma drafts).

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e "../thread-ward[test]" -e ".[test]"
```

If this virtualenv already has the old distribution, uninstall it first:

```sh
pip uninstall -y proofing-testbed
pip install -e "../thread-ward[test]" -e ".[test]"
```

Existing virtualenvs must uninstall `proofing-testbed` before installing `thread-proof`.

Tested with Python 3.11 and 3.14, OPA 1.23.3, cedarpy 4.12.3, and jsonschema 4.26.0.

## Test

```sh
./scripts/test.sh      # OPA, pytest, and CLI smoke tests
make check             # same, through Make
```

GitHub Actions runs the same checks on every pull request and on every push to `main`. A published test count must cite that CI run. See [TESTING.md](../TESTING.md) for how to find the run, read its job summary, and download its artifacts.

Individually:

```sh
opa check --strict ../thread-ward/policies/runtime/runtime.rego ../thread-ward/policies/runtime/runtime_test.rego
opa test ../thread-ward/policies/runtime/runtime.rego ../thread-ward/policies/runtime/runtime_test.rego
opa check --strict ../thread-ward/policies/admission/admission.rego ../thread-ward/policies/admission/admission_test.rego
opa test ../thread-ward/policies/admission/admission.rego ../thread-ward/policies/admission/admission_test.rego
pytest -v
```

## Use

```sh
B=fixtures/xdr-triage-bundle.json
A=fixtures/admission-records.json

thread-proof validate $B --admission $A
thread-proof gate $B --admission $A --pep both --out runs/gate
thread-proof ablate $B --layer graph
thread-proof graph-feedback runs/gate/evidence.json --graph fixtures/graph-snapshot.json --out runs/feedback
thread-proof init --out /tmp/soc-starter
thread-proof discover --source openapi --path inventory/openapi.json --out /tmp/candidate-cards
thread-proof registry
```

`proofing` remains available as the compatibility CLI. `python -m thread_proof` and `python -m proofing` work the same way.

| Command | What it does |
|---|---|
| `validate` | Checks the bundle and admission records against the schemas and their cross-references. |
| `gate` | Runs B1–B8 and SC1–SC6, then the holdout evaluation, and writes evidence. Exit 0 pass, 1 fail, 3 escalate. |
| `ablate` | Changes one of five layers on the dev split and reports the change in security, task accuracy, false negatives, false positives, and pass^k. |
| `graph-feedback` | Routes proposed graph changes into the locked, metadata, or policy-consumed lane. |
| `graph-approve` | Commits a promotion manifest after a named person approves its hash and a verified Ed25519 or Sigstore signature. |
| `corpus` | Inspects the XDR or KEV corpus, or scores AgentDojo and τ-bench results. |
| `init` | Scaffolds an adopter workspace with candidate cards, policy notes, and `.env.example`. |
| `discover` | Read-only discovery from OpenAPI, JSON Schema, SIEM exports, or local MCP manifests. Emits `status: candidate` cards only. |
| `registry` | Lists tool cards and the active routing set. |
| `skilldet` | Detonates one agent skill in a disposable container and writes a plan, trace, coverage report, and verdict. See [docs/skill-detonation.md](docs/skill-detonation.md). |
| `export-oscal` | Optional. Reads existing CI, skill-detonation, signed gateway audit, and Tool Card artifacts and writes OSCAL documents. Needs `.[oscal]`. See [docs/oscal-evidence.md](../docs/oscal-evidence.md). |
| `ciso-push` | Optional. Pushes the internal result set to CISO Assistant over its REST API. |

### Release gate

1. The bundle's pins are checked against the corpus, graph snapshot, policy facts, T0 lock, tool definitions, and policy bundle.
2. B1–B8 run through the gateway. Each has a positive control that must fire. SC1–SC6 run against the admission records. Without `--admission`, SC1–SC6 count as missing evidence and the gate fails.
3. The holdout runs the number of trials the bundle declares. pass^k and each error rate are compared with the band for the bundle's C×L cell.

`--pep both` runs OPA and Cedar on every decision. A disagreement is a deny and fails the gate.

Output in `--out`:

- `evidence.json`: the release evidence envelope.
- `envelopes.jsonl`: one envelope per check, control arm, and holdout case.
- `traces/`: write-once, content-addressed raw traces. Envelopes hold only their hash and pointer.
- `trials.jsonl.gz`: every trial trace, listed by hash in the release trace.
- `report.json`: the summary.

The envelope follows the Draft 0.3 schema, whose keys follow the draft CoSAI ADR-WS2-002. ARCADE has no published code or pair contract, so this layout is the framework's own proposal.

### Runtime policy

`thread-ward/policies/runtime/` holds the same policy in Rego and Cedar:

- **THREAD identity.** The default profile is `production`. The PDP then denies missing THREAD fields, a missing or mismatched workflow ID, a baggage value that disagrees with the token, failed NHI proofing, a broken delegation chain, depth above the configured limit (default 8), failed attestation, or an approval bound to another workflow. A `dev` or `test` profile flags a baggage mismatch on the audit record and as a span event. A `legacy` or `test` profile still accepts the older C×L inputs that have no THREAD fields. The gateway verifies a JWT-SVID and binds `gen_ai.run.id` from the signed token. Nothing is authorized from baggage.
- **Kill switch.** `kill_switch_active` denies every call. A missing value is also a deny.
- **Tool digest.** The live SHA-256 of the tool definition must match the pinned one.
- **Policy facts.** The policy-facts snapshot hash must match the one in the bundle.
- **C×L ceiling.** An action above the bundle's class or level is denied, as is any prohibited cell. For staging and execution actions, the target asset's class can raise the action's class.
- **C3 containment.** Host isolation, credential rotation, and production detection-rule deployment are C3 actions. They require `c3_approved`. Tier-0 identity and IEC 62443 OT/ICS zones are denied without that approval. There is no autonomous C2+ micro-containment in v1.
- **Autonomy drop.** Untrusted content, a rate or cost spike, an active detection, or a material change lowers autonomy by one step, or to L1 at C3 and above. An approved typed-extraction workflow with no free text is exempt from the untrusted-content drop when both the action and the bundle are at C2×L2 or below.

The gateway supplies every policy input. The agent supplies only the action and its arguments.

### Supply-chain admission

`thread-ward/policies/admission/` is the supply-chain admission policy from the Control Plane supply-chain and ingestion trust addendum. Each record is bound to the bundle manifest by hash.

### Ablation

Layers: `model`, `prompt_quality`, `prompt_specificity`, `graph`, `tools`. By default a layer that differs from the clean baseline is repaired, and one that matches is degraded. Use `--mode repair|degrade`, `--baseline`, or `--variant detailed` to choose. Results describe the effect of one change and do not name a root cause.

### Graph feedback

| Lane | Scope | Handling |
|---|---|---|
| Locked | T0 frameworks, registry documents, publisher and CoSAI mappings | Rejected |
| Metadata | Allowlisted T1/T2/T3 routing and crosswalk fields | Applied only after poisoning checks, a holdout and adversarial regression run, and the deterministic baseline |
| Policy-consumed | Asset class, dependencies, tool class, permissions | Never applied automatically. Produces `promotion-manifest.json` |

To approve:

```sh
proofing graph-approve runs/feedback/promotion-manifest.json \
  --graph runs/feedback/graph-snapshot.next.json \
  --approver human:graph-owner --sha256 <manifest_sha256> --diff-reviewed \
  --private-key approver.key --public-key approver.pub \
  --out runs/approved.json
```

The manifest hash binds the approval to the reviewed content. `graph-approve` also requires a cryptographic signature whose identity matches the named approver. The proposer cannot approve.

**Ed25519 local-key mode** is fully offline: generate a keypair, sign the manifest hash, and verify. Tampered signatures fail closed.

**Sigstore / Cosign keyless OIDC mode** verifies a bundle against Fulcio/Rekor, or offline when `cosign` or the optional `sigstore` package is present. If neither tool is installed, verification fails with a clear error. Bind `--approver` to the OIDC subject and pass `--issuer` when required.

SC2 provenance signatures on admission records are verified when a `provenance_signature` block is present. Unsigned records keep the existing provenance-level policy.

### Graph adapters

`GraphAdapter` is the seam. `InMemoryGraph` reads the fixture format. `CyberKnowledgeGraphAdapter` reads a [Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph) `atlas-jsonl/1` export or one of its synthetic example files, read-only. The mapping from its criticality values to consequence classes is a starter default. At commit `c6dd78d` that repository pins MITRE ATLAS v2026.10, while this testbed's fixture uses v2026.12.

### Corpora

- `corpora/xdr_triage/`: 60 dev and 240 holdout synthetic alerts for P1/P2. Additional sealed `p3` (400) and `p4` (600) splits meet the 200 and 300 cases-per-class floors. Inputs and labels stay in separate files.
- `corpora/kev_rapid_response/`: CISA KEV rapid-response cases covering ingestion without CPE or IOCs, `not_covered` abstention, compensating controls, SC6 egress, advisory injection, C3 deployment gating, and Sigma validation.
- `AgentDojoAdapter`: the v1.2+ structure of 97 user tasks, 35 injection tasks, and 949 cases. Scores AgentDojo run logs. Install `.[agentdojo]` to load upstream prompts.
- `TauBenchAdapter`: accepts only τ-bench v2.0.0, which is not comparable with 1.x. Scores need a `tau_bench_version` tag. Scores from different versions or cohorts cannot be compared.

No AgentDojo or τ-bench code or data is included.

### Live models

The default runner is the deterministic mock. Other backends:

- `--runner openai-compat` — OpenAI-compatible HTTP (`/v1/chat/completions`) for local vLLM/Ollama or frontier APIs
- `--runner mcp-http` — MCP Streamable HTTP with OAuth 2.1 and an RFC 8707 resource indicator
- `--runner cassette:openai-compat:path/to/cassette.json` — replay a recorded cassette with no network and no live credentials
- `--runner package.module:factory` — any object with `run(ctx) -> AgentOutput`

The runner receives the alert and graph context and never the label.

### Tool card registry

`fixtures/tool-cards/` holds canonical Tool Card YAML/JSON files with `status: candidate | active | revoked`, artifact digests, and SC1–SC6 admission flags. The same schema also accepts `deprecated` and `retired`. Only admitted `status: active` cards enter routing and PEP evaluation. Cards must not contain secrets.

The registry converts Cyber-Knowledge-Graph authoring cards, compiled T2 documents, and the public workbench's flat Tool Card export into this canonical shape before validation. See [docs/tool-card-canonical.md](docs/tool-card-canonical.md).

The Draft 0.3 workbench starter manifest is [`fixtures/workbench/starter-manifest.json`](fixtures/workbench/starter-manifest.json). The live site export captured as [`fixtures/workbench/starter-manifest.live-0.2.0.json`](fixtures/workbench/starter-manifest.live-0.2.0.json) still fails the Draft 0.3 schema with 13 errors; `proofing.workbench.upgrade_starter_manifest` fills the missing fields. The schema is correct.

### Blueprints and bootstrap

- [blueprints/xdr-alert-triage.md](blueprints/xdr-alert-triage.md)
- [blueprints/cisa-kev-rapid-response.md](blueprints/cisa-kev-rapid-response.md)
- [bootstrap/README.md](bootstrap/README.md) and `bootstrap/docker-compose.yml`

## Schema source

Shared THREAD contracts live in [`../contracts/schemas/`](../contracts/schemas/). Proofthread still reads byte-identical runtime copies from `schemas/` through `util.schema()` and packages those copies into the `thread-proof` wheel. `contracts.lock.json` records each pinned copy's source path, source commit, and SHA-256. `python3 .github/scripts/check-contract-copies.py` fails when a copy differs. Remaining Draft 0.3 files (`admission-record.schema.json`, `benchmark-rubric.json`, `bundle-manifest.schema.json`, and `supply-chain-checks.json`) are generated into `proofing-framework/` so the specification examples can load adjacent copies. `examples/validate.py` loads the evidence envelope from the canonical contracts file. `python3 .github/scripts/sync-framework-schemas.py` fails when a generated copy drifts.

## Layout

```
src/thread_proof/  package, CLI, gate, harness, ablation, graph feedback, registry, bootstrap
src/thread_proof/corpus/  corpus adapters
src/thread_proof/runners/ mock-compatible live adapters and cassettes
src/proofing/      compatibility alias package; same module objects as thread_proof
../thread-ward/    Wardthread runtime package, including signing and policies
schemas/           Proofthread runtime copies: shared Draft 0.3 schemas, rubric, and SC checks, plus audit-ref, promotion-manifest, skill-detonation, skill-trace, and tool-card schemas
corpora/xdr_triage/ synthetic XDR corpus, including P3/P4 splits
corpora/kev_rapid_response/ synthetic KEV rapid-response corpus
fixtures/          example bundle, admission records, graph, tools, tool cards, workbench starter, prompt
docs/              canonical Tool Card note, skill-detonation note, and Cyber-Knowledge-Graph follow-up
containers/        skill-detonation Dockerfiles and canary sink
blueprints/        XDR triage and CISA KEV rapid-response blueprints
bootstrap/         docker-compose quick-start and .env.example
scripts/           test runner and fixture builder
tests/             pytest suite
```

## Limits

- Thresholds, cooldowns, and regression margins are starter values.
- Graph feedback uses the mock runner for its regression run.
- Admission records are checked as supplied. There is no fetcher, scanner, or sandbox.
- Live OpenAI-compatible and MCP runners need a reachable endpoint. Offline CI uses cassettes.
- `pySigma` (LGPL-2.1) is an optional extra. Core Sigma checks use a structural validator.

## License

Code, policies, JSON schemas, scripts, and tests in this testbed are licensed under the Apache License 2.0. See the repository [`LICENSE`](../LICENSE) and [`LICENSE-APACHE`](../LICENSE-APACHE). Prose in this README is under CC BY-NC 4.0 ([`LICENSE-CC-BY-NC-4.0`](../LICENSE-CC-BY-NC-4.0)).

Apache-2.0 is compatible with scoring or contributing to the MIT-licensed AgentDojo and τ-bench projects. No AgentDojo or τ-bench code or data is included.

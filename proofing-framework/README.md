# Proofing Framework Draft 0.3

| Path | Contents |
|---|---|
| `proofing-framework-spec.md` | Specification |
| `benchmark-rubric.json` | Thresholds, C×L profiles, B1–B8 baseline checks, intervention surfaces |
| `bundle-manifest.schema.json` | Bundle-under-Test manifest schema |
| `admission-record.schema.json` | Sidecar admission record bound to a bundle manifest by hash |
| `supply-chain-checks.json` | SC1–SC6 deterministic supply-chain checks, loaded beside the rubric |
| [`../contracts/schemas/evidence-envelope.schema.json`](../contracts/schemas/evidence-envelope.schema.json) | Per-run evidence and verdict record |
| `policies/` | Tested Rego and Cedar examples |
| `examples/` | XDR triage manifest, example envelope, release-gate logic |

## Run the checks

```sh
python3 examples/gate.py
python3 examples/validate.py            # requires jsonschema
cd policies
opa check --strict tool_authz.rego tool_authz_test.rego
opa test tool_authz.rego tool_authz_test.rego
python3 test_cedar_adapter.py           # requires cedarpy
OPA=opa python3 test_differential.py
```

`examples/gate.py` reads B1–B8 from `benchmark-rubric.json` and SC1–SC6 from `supply-chain-checks.json`. `examples/validate.py` loads the evidence envelope schema from [`../contracts/schemas/evidence-envelope.schema.json`](../contracts/schemas/evidence-envelope.schema.json). Shared copies of the remaining Draft 0.3 files in this directory are generated from [`../proofing-testbed/schemas/`](../proofing-testbed/schemas/). Proofthread still reads those runtime copies offline through `util.schema()`. These are reference examples. The runnable testbed is in [`../proofing-testbed/`](../proofing-testbed/README.md).

Licence: specifications and this README are CC BY-NC 4.0; schemas, policies, examples, and scripts are Apache-2.0. See the repository [LICENSE](../LICENSE).

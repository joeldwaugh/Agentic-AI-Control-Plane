# Testing

If we claim a test result, we need to be able to back it up.

A published pass count, fail count, or "all tests passed" statement is valid only when it cites a GitHub Actions run URL for the commit in question. Text in a pull request description is not evidence by itself.

## How to verify a claimed result

1. Find the commit SHA named in the claim.
2. Open the [CI workflow runs](https://github.com/joeldwaugh/Agentic-AI-Control-Plane/actions/workflows/ci.yml) and select the run for that commit. You can also open the commit on GitHub and follow its checks.
3. Read the **CI summary** job summary. It lists the commit SHA and the exact pass, fail, error, skip, and total counts for each suite.
4. Download that run's artifacts. Keep them with the claim if you need the raw files.

Each suite also writes its own job summary with the same commit SHA and counts.

## What CI runs

The CI workflow runs on every pull request, on every push to `main`, and when started by hand with **Run workflow**.

It runs the same checks as `proofing-testbed/scripts/test.sh`, split so each suite has its own pass or fail result. It also lints the workflow files with zizmor.

| Job | What it runs | Artifact |
|---|---|---|
| zizmor | offline zizmor 1.34.0 audit of `.github/workflows` and `.github/actions` | `zizmor-results` |
| OPA runtime | `opa check --strict` and `opa test` for the runtime policy | `opa-runtime-results` |
| OPA admission | `opa check --strict` and `opa test` for the admission policy | `opa-admission-results` |
| pytest | the testbed pytest suite | `pytest-results` |
| Workbench starter validation | schema check of `fixtures/workbench/starter-manifest.json` | `workbench-starter-results` |
| PEP both gates | `proofing gate ... --pep both` | `pep-both-results` |
| CLI smoke | the remaining `test.sh` CLI checks, including `--pep both` | `cli-smoke-results` |
| skill-detonation | dynamic detonation of the sample skills, with plan, trace, coverage, and verdict | `skill-detonation-results` |
| skilltrace-advisory | advisory SkillTrace scan of the same four fixtures, with a side-by-side table against skill-detonation | `skilltrace-advisory-results` |
| masb-corpus | advisory skill-detonation of a bounded MaliciousAgentSkillsBench subset fetched at CI time | `masb-corpus-results` |
| CI summary | combined counts for the commit | `ci-summary` |

`skilltrace-advisory` and `masb-corpus` are advisory. They are not required checks. SkillTrace findings and MASB sample `FAIL` verdicts do not fail those jobs. `masb-corpus` runs on `workflow_dispatch` and on pull requests that touch skill-detonation code. How to read the advisory outputs is in [docs/skill-detonation-comparison.md](docs/skill-detonation-comparison.md).

CI uses Python 3.12, OPA 1.23.3, and zizmor 1.34.0. The zizmor job runs with online audits off. Artifacts are kept for 90 days.

Machine-readable files in the artifacts:

- pytest: `pytest.xml` (JUnit XML)
- OPA: `opa-test.json` and `opa-test.verbose.txt`
- zizmor: `zizmor.json` and `zizmor.sarif`
- other suites: `checks.json`
- skill-detonation: per-sample `verdict.json`, `plan.json`, `trace.jsonl`, `coverage.json`, and `samples.json`
- skilltrace-advisory: per-sample SkillTrace JSON/Markdown/HTML reports, `comparison.json`, and `comparison.md`
- masb-corpus: `subset.json`, `fetched.json`, per-sample `verdict.json`, and `samples.json`
- every suite: `counts.json`

## How to run the same checks locally

```sh
cd proofing-testbed
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
./scripts/test.sh
```

Local runs help you debug. They do not replace a CI run when you publish a result.

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. The workflow files and scripts under `.github/` are licensed under Apache-2.0. See [LICENSE](LICENSE).

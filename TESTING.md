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

The **security-scan** workflow runs on the same events, and weekly. The **scorecard** workflow runs on the same events and publishes results only from `main`. Neither is a required check yet. Read [docs/security-scanning.md](docs/security-scanning.md) before citing a finding count.

It runs the same checks as `proofing-testbed/scripts/test.sh`, split so each suite has its own pass or fail result. It also lints the workflow files with zizmor.

| Job | What it runs | Artifact |
|---|---|---|
| zizmor | offline zizmor 1.34.0 audit of `.github/workflows` and `.github/actions` | `zizmor-results` |
| OPA runtime | `opa check --strict` and `opa test` for the runtime policy | `opa-runtime-results` |
| OPA admission | `opa check --strict` and `opa test` for the admission policy | `opa-admission-results` |
| pytest | the Proofthread pytest suite | `pytest-results` |
| Ward pytest | the Wardthread pytest suite | `ward-pytest-results` |
| Workbench starter validation | schema check of `fixtures/workbench/starter-manifest.json` | `workbench-starter-results` |
| PEP both gates | `proofing gate ... --pep both` | `pep-both-results` |
| Ward PEP both gates | Wardthread runtime and admission cases through OPA and Cedar together | `ward-pep-both-results` |
| CLI smoke | the remaining `test.sh` CLI checks, including `--pep both` | `cli-smoke-results` |
| skill-detonation | dynamic detonation of the sample skills, with plan, trace, coverage, and verdict | `skill-detonation-results` |
| package | build the `thread-ward` and `thread-proof` wheels and sdists, install `thread-ward` alone and fail if it imports Proofthread, then install both wheels and run old and new imports plus both CLIs | `package-results` |
| contract copies | pinned contract copies match `contracts.lock.json`, and representative fixtures validate under old and new schema identifiers | `contract-copies-results` |
| oscal-export | optional OSCAL export of this run's artifacts, validated with trestle | `oscal-export-results` |
| CI summary | combined counts for the commit | `ci-summary` |

`oscal-export` is not a required check and is not part of the CI summary job. The optional `CISO Assistant integration` workflow runs only when started by hand.

The security-scan workflow writes these 90-day artifacts: `codeql-results`, `semgrep-results`, `bandit-results`, `osv-scanner-results`, `pip-audit-results`, `dependency-review-results`, `gitleaks-results`, `gitleaks-history-results`, `trivy-results`, `hadolint-results`, `language-coverage-results`, `issue-sync-results`, and `security-scan-summary`. The scorecard workflow writes `scorecard-results`. The `language-coverage` job fails when a new language or package manifest has no entry in `security/language-coverage.yml`. The `findings-to-issues` job runs the issue-sync unit tests on every security-scan, dry-runs the root-cause mapping on pull requests, and updates GitHub Issues on `main`, the weekly schedule, and `workflow_dispatch`.

Two extra workflows are advisory. They are not required checks, and they do not change the `skill-detonation` job.

| Job | What it runs | Artifact |
|---|---|---|
| skilltrace-advisory | SkillTrace, pinned by commit SHA, against the four skill-detonation fixtures, plus a side-by-side verdict table | `skilltrace-advisory-results` |
| masb-corpus | skill-detonation against a bounded MaliciousAgentSkillsBench subset fetched at a pinned commit | `masb-corpus-results` |

`masb-corpus` runs on `workflow_dispatch` and on pull requests that touch the skill-detonation code. How to read both advisory outputs: [docs/skill-detonation-comparison.md](docs/skill-detonation-comparison.md).

CI uses Python 3.12, OPA 1.23.3, and zizmor 1.34.0. The zizmor job runs with online audits off. Artifacts are kept for 90 days.

Machine-readable files in the artifacts:

- pytest: `pytest.xml` (JUnit XML)
- Ward pytest: `ward-pytest.xml` (JUnit XML)
- OPA: `opa-test.json` and `opa-test.verbose.txt`
- zizmor: `zizmor.json` and `zizmor.sarif`
- other suites: `checks.json`
- skill-detonation: per-sample `verdict.json`, `plan.json`, `trace.jsonl`, `coverage.json`, `samples.json`, and per-sample stdout/stderr tails
- oscal-export: `oscal/assessment-results.json`, `oscal/assessment-plan.json`, `oscal/wardthread-component-definition.json`, and `oscal/internal-results.json`
- every suite: `counts.json`

## How to run the same checks locally

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e "./thread-ward[test]" -e "./proofing-testbed[test]"
cd proofing-testbed
./scripts/test.sh
```

Local runs help you debug. They do not replace a CI run when you publish a result.

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. The workflow files and scripts under `.github/` are licensed under Apache-2.0. See [LICENSE](LICENSE).

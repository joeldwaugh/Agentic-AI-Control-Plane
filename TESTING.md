# Testing

If we claim a test result, we need to be able to back it up.

A published pass count, fail count, or "all tests passed" statement is valid only when it cites a GitHub Actions run URL for the commit in question. Text in a pull request description is not evidence by itself.

## How to verify a claimed result

1. Find the commit SHA named in the claim.
2. Open the [CI workflow runs](https://github.com/joeldwaugh/thread-architecture/actions/workflows/ci.yml) and select the run for that commit. You can also open the commit on GitHub and follow its checks.
3. Read the **CI summary** job summary. It lists the commit SHA and the exact pass, fail, error, skip, and total counts for each suite.
4. Download that run's artifacts. Keep them with the claim if you need the raw files.

Each suite also writes its own job summary with the same commit SHA and counts.

## What CI runs

The CI workflow runs on every pull request, on every push to `main`, and when started by hand with **Run workflow**.

The **security-scan** workflow runs on the same events, and weekly. The **scorecard** workflow runs on the same events and publishes results only from `main`. Neither is a required check yet. Read [docs/security-scanning.md](docs/security-scanning.md) before citing a finding count.

This repository is the THREAD Architecture umbrella. Wardthread suites run in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Proofthread suites run in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Control Plane CI keeps the umbrella checks.

| Job | What it runs | Artifact |
|---|---|---|
| zizmor | offline zizmor 1.34.0 audit of `.github/workflows` and `.github/actions` | `zizmor-results` |
| contracts | canonical contract schemas, registry identifiers, and representative fixtures under old and new schema identifiers | `contracts-results` |
| relative links | relative Markdown links resolve inside this repository | `relative-links-results` |
| license-map coverage | every tracked file matches the dual-licence map | `license-map-results` |
| contract copies | canonical contract schemas match `contracts.lock.json`, and representative fixtures validate under old and new schema identifiers | `contract-copies-results` |
| CI summary | combined counts for the remaining umbrella suites; fails closed if any needed job or artifact is missing or failed | `ci-summary` |

The security-scan workflow writes these 90-day artifacts: `codeql-results`, `semgrep-results`, `bandit-results`, `osv-scanner-results`, `pip-audit-results`, `dependency-review-results`, `gitleaks-results`, `gitleaks-history-results`, `trivy-results`, `hadolint-results`, `language-coverage-results`, `issue-sync-results`, and `security-scan-summary`. The scorecard workflow writes `scorecard-results`. The `language-coverage` job fails when a new language or package manifest has no entry in `security/language-coverage.yml`. The `findings-to-issues` job runs the issue-sync unit tests on every security-scan, dry-runs the root-cause mapping on pull requests, and updates GitHub Issues on `main`, the weekly schedule, and `workflow_dispatch`.

Advisory SkillTrace and MaliciousAgentSkillsBench workflows run in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). They are not Control Plane required checks.

CI uses Python 3.12 and zizmor 1.34.0. The zizmor job runs with online audits off. Artifacts are kept for 90 days.

The zizmor install and run, and the combined CI summary, live in [`.github/actions/`](.github/actions/README.md). Companion repositories pin those composite actions to a full commit SHA on `main`. Calling the matching reusable workflows would rename the checks to `<caller> / zizmor` and `<caller> / CI summary`, so required-check callers use the composite actions instead.

Machine-readable files in the artifacts:

- zizmor: `zizmor.json` and `zizmor.sarif`
- other suites: `checks.json`
- every suite: `counts.json`

## How to run the same checks locally

```sh
python3 .github/scripts/check-contract-copies.py --root .
python3 .github/scripts/validate-contract-fixtures.py
python3 .github/scripts/check-relative-links.py --root .
python3 .github/scripts/check-license-map.py --root .
```

Local runs help you debug. They do not replace a CI run when you publish a result.

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. The workflow files and scripts under `.github/` are licensed under Apache-2.0. See [LICENSE](LICENSE).

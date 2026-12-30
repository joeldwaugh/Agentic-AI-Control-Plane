# Security scanning

This repository scans every pull request and every push to `main`. A weekly
schedule repeats the same ingest scans and adds a full-history secret scan
plus OpenSSF Scorecard.

The aggregating check is **security-scan summary**. It is not a required
check yet. Ruleset 30851550 is unchanged.

Published finding counts are valid only when they cite a GitHub Actions run
URL for that commit. See [TESTING.md](../TESTING.md).

## What blocks and what is advisory

The gate fails only on:

- a **new** high or critical finding that is not in [`security/baseline.json`](../security/baseline.json)
- any secret finding that is not a documented fixture exclusion or a triaged baseline entry

Everything else is advisory and is uploaded to GitHub code scanning as SARIF
when the tool can emit SARIF. Each tool also stores its raw report as a
90-day workflow artifact.

A baseline entry is allowed only after triage, and each entry has a one-line
justification. Rules are never disabled globally.

## Path exclusions

These paths are excluded because they are intentionally malicious or gated
test fixtures, or generated canary bait. Scanning them as production code
would report expected true positives.

| Path | Why it is excluded |
|---|---|
| `proofing-testbed/fixtures/skills/malicious-notes-helper/` | Skill-detonation sample with a hex-encoded local payload and fake canary credentials. |
| `proofing-testbed/fixtures/skills/malicious-notes-prose/` | Skill-detonation sample with exfil instructions in prose and fake canary credentials. |
| `proofing-testbed/fixtures/skills/gated-calendar-notes/` | Gated skill-detonation sample that reads fake canary credentials on a trigger date. |
| `proofing-testbed/src/proofing/skilldet/bait.py` | Planter for unique per-run canary tokens. Secret scanners only. |
| `proofing-testbed/tests/test_skilldet.py` | Unit test uses a fake `canary_aws_deadbeef` marker. Secret scanners only. |
| `.cache-advisory/` | Runtime fetch cache for MaliciousAgentSkillsBench. Samples are never committed. |

Benign fixtures stay in scope.

## Tools

| Tool | License | What it catches | Blocks | Advisory |
|---|---|---|---|---|
| [CodeQL](https://github.com/github/codeql-action) `security-extended` | MIT (action); CodeQL CLI terms apply | Python and GitHub Actions bugs: injection, path issues, workflow injection | New high/critical | Medium and low |
| [Semgrep CE](https://github.com/semgrep/semgrep) with `p/python`, `p/secrets`, `p/owasp-top-ten`, `p/dockerfile`, `p/github-actions` | LGPL-2.1 | Python, secrets, OWASP Top 10, Dockerfile, and Actions patterns | New high/critical and secret-rule hits | Warnings and info |
| [Bandit](https://github.com/PyCQA/bandit) | Apache-2.0 | Python AST issues such as `chmod 777`, shell use, and unverified TLS | New high | Medium and low, including test `assert` noise |
| [OSV-Scanner](https://github.com/google/osv-scanner) via `google/osv-scanner-action` | Apache-2.0 | Known vulns in the resolved Python extras | New high/critical | Medium and low |
| [pip-audit](https://github.com/pypa/pip-audit) | Apache-2.0 | PyPI advisories in the same resolved extras | New high/critical | Medium and low |
| [dependency-review-action](https://github.com/actions/dependency-review-action) | MIT | New vulnerable dependencies introduced by a pull request | High or critical (`fail-on-severity: high`) | Lower severities |
| [gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Secrets in the PR diff or current tree; weekly full history | Any remaining secret hit | None |
| [Trivy](https://github.com/aquasecurity/trivy) via `aquasecurity/trivy-action` | Apache-2.0 | Filesystem vulns/secrets and Dockerfile/compose/IaC misconfig | New high/critical and secrets | Medium and low |
| [hadolint](https://github.com/hadolint/hadolint) | GPL-3.0 | Dockerfile best-practice issues | New high/critical | Warnings and info |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard-action) | Apache-2.0 | Supply-chain posture: pinning, token permissions, SAST, Dependabot | Never; weekly SARIF only | All Scorecard findings |
| [Dependabot](https://docs.github.com/en/code-security/dependabot) | GitHub service | Weekly version updates for pip, Actions, and Docker | Not a CI gate | Update PRs |

Python dependencies are version ranges in `proofing-testbed/pyproject.toml`.
There is no hashed lockfile. CI resolves the extras into a temporary freeze
file for OSV-Scanner and pip-audit. That freeze is an artifact, not a
committed lockfile.

GitHub dependency review needs the repository dependency graph. If that
setting is off, the workflow records the API failure and falls back to a
base-versus-head pip-audit of the resolved extras. Enable Dependency Graph
under the repository Advanced Security settings so the official action can
run.

`compliance-trestle==5.2.2` pulls `orjson==3.13.0`. As of 30 December 2026
that is the latest orjson release, and the December 2026 advisories have no
fixed version. This repository's own code uses the standard library `json`
module. The optional OSCAL exporter calls trestle `oscal_serialize_json()`,
and trestle uses `orjson.dumps()` for that output. Do not pin around the
advisory without an upstream fix or a trestle change.

## How to triage

1. Open the **security-scan summary** job for the commit and download the
   90-day artifacts.
2. Read the tool job summary. It lists severity, rule id, path, and line.
3. If the finding is a true positive in production code, fix it.
4. If it is a false positive or an accepted fixture/harness constraint, add
   one baseline row with a one-line justification. Do not disable the rule.
5. If it is an unfixed dependency advisory, record whether a fixed version
   exists and whether this repository's code path uses the vulnerable API.
6. Re-run the workflow and cite the new run URL.

## Repo-specific notes for copying this pattern

- Languages in this repo are Python, GitHub Actions YAML, Dockerfile,
  Compose, Rego, and Cedar. CodeQL covers Python and Actions only.
- There is no `requirements.txt` or lockfile. Dependency scans must resolve
  extras first.
- The `[oscal]` extra is optional and is installed by the `oscal-export` CI
  job. Default test jobs do not install `orjson`.
- Skill-detonation fixtures and MASB handling are unique to this repo.
- zizmor already requires SHA-pinned actions and offline workflow lint with
  zero findings.

## Local commands

```sh
# After installing the pinned tools:
.github/scripts/install-gitleaks.sh .tools
.tools/gitleaks detect --source . --config .gitleaks.toml --redact
python3 -m pip install 'bandit[sarif]==1.9.4' 'semgrep==1.190.0' 'pip-audit==2.10.1'
```

Local runs help you debug. They do not replace a CI run when you publish a
count.

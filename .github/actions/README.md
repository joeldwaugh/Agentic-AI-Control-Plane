# Shared CI building blocks

These composite actions and reusable workflows live in
[joeldwaugh/thread-architecture](https://github.com/joeldwaugh/thread-architecture).
Companion repositories pin every remote reference to a full commit SHA on
`main`.

## Keep required check names

A job that calls a reusable workflow reports its check as
`<caller job name> / <called job name>`. Rulesets that require `zizmor` or
`CI summary` would then need new contexts.

Call the composite actions from the existing caller jobs instead. The job
name stays unchanged, and each repository still uploads its own 90-day
artifacts with the commit SHA and test counts.

```yaml
- uses: joeldwaugh/thread-architecture/.github/actions/zizmor@<full-sha>
  with:
    commit: ${{ github.event.pull_request.head.sha || github.sha }}
```

```yaml
- uses: joeldwaugh/thread-architecture/.github/actions/ci-summary@<full-sha>
  with:
    commit: ${{ github.event.pull_request.head.sha || github.sha }}
    run-url: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
    suites: |
      zizmor|zizmor-results
      pytest|pytest-results
    job-results: |
      zizmor|${{ needs.zizmor.result }}
      pytest|${{ needs.pytest.result }}
```

## Reusable workflows

`.github/workflows/zizmor.yml` and `.github/workflows/ci-summary.yml` wrap
the same composite actions for callers that do not have a required check
name to preserve. Pin those workflow files to a full commit SHA as well.

The reusable workflows check out this repository at `job.workflow_sha`, so
the action sources match the workflow pin. Same-repository callers use
`$/.github/actions/...`, which resolves to the running commit. Semgrep
reports that syntax as a mutable tag; those two `ci.yml` hits are triaged
false positives in `security/baseline.json`.

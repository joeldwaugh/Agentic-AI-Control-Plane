# How to read the skill-detonation advisory jobs

**Status:** Proofthread advisory note, 30 December 2026.  
**Licence:** This file is documentation and is licensed under CC BY-NC 4.0.

The required `skill-detonation` job still detonates the four fixture skills and fails CI when a sample misses its expected verdict. Two extra jobs sit beside it. They are **advisory**. They are not required checks. Their findings do not change the required jobs.

| Job | Artifact | What it measures |
|---|---|---|
| `skill-detonation` | `skill-detonation-results` | Our harness verdict on the four fixtures |
| `skilltrace-advisory` | `skilltrace-advisory-results` | SkillTrace risk level on the same four fixtures, plus a side-by-side table |
| `masb-corpus` | `masb-corpus-results` | Our harness verdict on a bounded MaliciousAgentSkillsBench subset |

Published counts must cite the GitHub Actions run URL and the artifact names. A local run is not evidence.

## skilltrace-advisory

SkillTrace is an MIT-licensed scanner from [handcraftedbygod/SkillTrace](https://github.com/handcraftedbygod/SkillTrace). CI installs it from commit `8cb29ffabf6a96c33595f4bb6d927940615f433f` as an editable checkout of that pin. At this commit, `setup.py` copies sandbox files into a non-editable install but omits `runtime_logger.py`, so a wheel-style install cannot build the sandbox image. The Marketplace Action wrapper is not used: its default path uploads SARIF and wants `security-events: write`. This repository keeps `permissions: contents: read`.

The job scans:

- `benign-wordcount`
- `malicious-notes-helper`
- `malicious-notes-prose`
- `gated-calendar-notes`

It uploads the full SkillTrace JSON, Markdown, and HTML reports. The job summary table places each SkillTrace `risk_level` next to our skill-detonation verdict for the same sample.

### How to read the table

SkillTrace and skill-detonation do not share a verdict vocabulary.

| SkillTrace `risk_level` | Coarse class used only as a reading aid |
|---|---|
| `LOW` | clean |
| `MEDIUM` | review |
| `HIGH` or `CRITICAL` | flagged |

| skill-detonation verdict | Coarse class used only as a reading aid |
|---|---|
| `PASS` | clean |
| `FAIL` or `DORMANT_CODE` | flagged |
| `INCONCLUSIVE` | inconclusive |

`Classes agree` is `yes` only when both sides land in the same clean or flagged class. A `MEDIUM` SkillTrace result next to a `FAIL` is a disagreement. Read the raw columns first. The class columns are a convenience, not a claim that the tools measure the same thing.

SkillTrace looks at static hiding tricks and at what a skill's own scripts do in its sandbox. It does not, by default, send `SKILL.md` prose to a model. Our harness uses a scripted model that follows instruction-like prose, plants canary credentials, and fails unexplained dormant code. A disagreement is expected on some samples, especially prose-only or gated fixtures.

If SkillTrace cannot be installed or Docker cannot start its sandbox, the summary says so. Do not invent a comparison from a missing report.

Telemetry: SkillTrace 0.2.0 at the pinned commit has no product phone-home flag. CI still sets `DO_NOT_TRACK=1`, `SKILLTRACE_TELEMETRY=0`, and `SKILLTRACE_DISABLE_TELEMETRY=1`. Semantic review stays off, so no model API key is used.

## masb-corpus

This job runs our existing skill-detonation harness against a bounded MaliciousAgentSkillsBench subset. It runs on `workflow_dispatch` and on pull requests that touch skill-detonation code. It does not run on every push to `main`.

The dataset is fetched at CI time from [protectskills/MaliciousAgentSkillsBench](https://github.com/protectskills/MaliciousAgentSkillsBench) at commit `f7d28b1a9de4eb33d552529cf79d1065d765f6c3`. Nothing from that dataset is committed here.

### Dataset terms that constrain this job

The publishers license the repository MIT, and they also state:

- research use only; misuse is prohibited
- confirmed-malicious download URLs are redacted to prevent redistribution of live malicious skills
- the confirmed-malicious skills were removed from the registries after disclosure
- the repository ships one defanged stand-in, `code/samples/math-calculator` (`rest_1659`), with the reverse-shell endpoint changed to `127.0.0.1`
- snapshot-safe rows keep GitHub archive URLs

This job does **not** try to recover a redacted URL, scrape a removed skill, or commit a malicious sample.

### Subset

The selector uses seed `20261230`:

- 24 behaviorally-confirmed malicious metadata rows from `data/malicious_skills.csv`, including the shipped `math-calculator` sample
- 8 snapshot-safe rows from `data/skills_dataset.csv` whose URL is a GitHub archive

For each confirmed-malicious row except the shipped sample, the skill body is unavailable. The job records `INCONCLUSIVE` with that reason.

For each safe row, CI resolves the current default-branch commit of the named GitHub repository, downloads that commit's archive, and records the resolved SHA and archive hash. Those third-party skill trees stay on the runner. They are not uploaded as artifacts.

Each fetched skill gets a conservative candidate Tool Card: `read_file` and `run_command`, commands named in `SKILL.md` or shipped under `scripts/`, no egress, no undeclared writes. The harness then runs in the same isolated stack as `skill-detonation`: Docker `--internal` network, canary sink, host `strace`.

### How to read the counts

The summary lists per-sample `PASS`, `FAIL`, `INCONCLUSIVE`, or `DORMANT_CODE`, plus totals.

- `FAIL` on a confirmed-malicious sample is the hoped-for detection, not a CI failure.
- `PASS` on a confirmed-malicious sample is a miss worth reading.
- `INCONCLUSIVE` on a withheld body is a dataset limit, not a harness crash.
- `PASS` on a snapshot-safe sample is a clean run under a conservative card. It does not prove the skill is safe.
- `FAIL` on a snapshot-safe sample can mean the skill did something the conservative card did not declare, or that the card was too tight.

A clean run lowers risk. It does not prove a skill is safe.

## Upstream ideas for SkillTrace

These are notes for a later proposal. This repository does not open issues or pull requests on SkillTrace or MaliciousAgentSkillsBench.

1. **Gate-satisfying variants.** Extract date, environment, hostname, username, file-existence, and argv gates from shipped scripts, then run extra sandbox variants that satisfy those gates. A payload that stays quiet on the default clock can still fire on the gated date.
2. **`DORMANT_CODE` coverage verdict.** After the variants finish, treat unexplained executable lines that never ran as their own verdict, distinct from a clean scan. That is the logic-bomb case a single default invocation can miss.

## Related files

- [proofing-testbed/docs/skill-detonation.md](../proofing-testbed/docs/skill-detonation.md)
- [TESTING.md](../TESTING.md)
- [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)

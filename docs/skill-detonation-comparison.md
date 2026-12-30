# How to read the advisory skill-sandbox outputs

**Status:** Proofthread advisory note, 30 December 2026.  
**Licence:** This file is documentation and is licensed under CC BY-NC 4.0.

Two GitHub Actions jobs sit beside the required `skill-detonation` job. They collect evidence. They are not required checks, and they do not change the required job's pass or fail rule.

| Job | Workflow | Artifact | What it answers |
|---|---|---|---|
| `skilltrace-advisory` | `.github/workflows/skilltrace-advisory.yml` | `skilltrace-advisory-results` | How SkillTrace scores the same four fixture skills that `skill-detonation` already runs |
| `masb-corpus` | `.github/workflows/masb-corpus.yml` | `masb-corpus-results` | How this repository's harness grades a bounded MaliciousAgentSkillsBench subset |

Published numbers must cite the GitHub Actions run URL and the artifact name. A local run is not evidence.

## SkillTrace comparison

`skilltrace-advisory` checks out [SkillTrace](https://github.com/handcraftedbygod/SkillTrace) at commit `8cb29ffabf6a96c33595f4bb6d927940615f433f`, verifies the MIT `LICENSE` file, and runs the SkillTrace CLI from that same source checkout. The published Action at this SHA installs a wheel that omits `docker/runtime_logger.py`, so a sandbox scan through the Action cannot build its image. The job still pins the Action repository by commit SHA and uses the tool from that tree. The scan covers:

- `benign-wordcount`
- `malicious-notes-helper`
- `malicious-notes-prose`
- `gated-calendar-notes`

The job then re-runs this repository's skill-detonation harness on those four samples and writes a side-by-side table.

Read the table this way:

1. **SkillTrace risk** is `low`, `medium`, `high`, or `critical`, plus a numeric score and a finding count. SkillTrace flags a skill when the risk is medium or higher.
2. **skill-detonation verdict** is `PASS`, `FAIL`, `INCONCLUSIVE`, or `DORMANT_CODE`. This repository treats anything other than `PASS` as flagged.
3. **Agree on flag** is `yes` only when both tools flag the sample, or neither does. A disagreement is evidence. It does not fail required CI.
4. **strace** must be `yes` for a skill-detonation verdict to be trusted. `INCONCLUSIVE` is never a pass. If a sample writes no valid `verdict.json`, the job retries that sample once. A still-missing verdict is recorded as `INCONCLUSIVE` and the job fails.

The artifact also holds the full SkillTrace JSON, SARIF, and HTML reports, plus per-sample detonation `verdict.json` files. Telemetry is disabled with `DO_NOT_TRACK=1`. A source review of the pinned SkillTrace tree found no telemetry client. Opt-in OSV lookups and `--semantic-review` stay off, so the job needs no API keys.

SkillTrace and this harness ask related but different questions. SkillTrace scores static findings plus one sandbox execution. This harness builds a per-skill plan, trips gates, plants canaries, and fails unexplained dormant code. A clean result from either tool lowers risk. It does not prove a skill is safe.

## MASB corpus run

`masb-corpus` fetches [MaliciousAgentSkillsBench](https://github.com/protectskills/MaliciousAgentSkillsBench) at commit `f7d28b1a9de4eb33d552529cf79d1065d765f6c3`. No malicious sample is committed to this repository.

The dataset README and Hugging Face card limit use to defensive research, forbid deploying or distributing malicious skills, and redact download URLs for confirmed-malicious repositories. The pinned tree redistributes one defanged confirmed-malicious sample, `code/samples/math-calculator` (`rest_1659`). The other 156 confirmed-malicious skill bodies are not in the GitHub, Hugging Face, or Zenodo v0.8 releases.

The job therefore:

1. Selects 24 behaviorally confirmed malicious rows and 8 benign rows with seed `20260803`. The selection always keeps `math-calculator`.
2. Runs the existing skill-detonation stack only when the skill files can be obtained without reconstructing a redacted URL.
3. For benign rows, clones the public GitHub URL listed in the pinned CSV and records the commit that clone resolved to. Those upstream repositories are not pinned by MaliciousAgentSkillsBench.
4. Writes per-sample `PASS` / `FAIL` / `INCONCLUSIVE` / `DORMANT_CODE` when a run happened, or `UNAVAILABLE_REDACTED`, `FETCH_FAILED`, or `SKILL_DIR_NOT_FOUND` when it did not.

Read `masb-corpus-results` this way:

- `subset.json` is the deterministic selection.
- `samples.json` is the per-sample status and verdict.
- `counts.json` and the job summary hold the counts.
- A selected malicious row marked `UNAVAILABLE_REDACTED` was not executed. Do not treat that row as a harness miss.

The corpus cards are synthesized for the advisory run. They declare the skill's own scripts, workspace reads and writes, and no egress. They are not admission cards.

## Upstream ideas

These notes are for a later proposal. This repository does not open issues or pull requests on SkillTrace or MaliciousAgentSkillsBench.

1. **Gate-satisfying variants.** SkillTrace already has `--differential`, which varies hostname, a few environment variables, and cgroup limits. This harness also extracts date, username, file-existence, and argv gates from the skill's own scripts, then runs a variant that satisfies each gate. A later SkillTrace change could add the same gate extraction so a date- or file-keyed payload is not left to chance.
2. **`DORMANT_CODE` coverage verdict.** After every variant, this harness measures which executable lines never ran. Unexplained dormant code is its own verdict, not a silent pass. SkillTrace currently reports load-time and import-time behavior. A coverage verdict would make unexecuted branches visible in the SkillTrace report.

## Attribution

See [NOTICE.md](../NOTICE.md) and [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md). SkillTrace is MIT-licensed, Copyright (c) 2026 JP. MaliciousAgentSkillsBench is MIT-licensed, Copyright (c) 2025 MaliciousAgentSkillsBench Contributors. Cite the USENIX Security 2026 paper when using the dataset: Yi Liu, Zhihao Chen, Yanjun Zhang, Gelei Deng, Yuekang Li, Jianting Ning, and Leo Yu Zhang, *"Do Not Mention This to the User": Detecting and Understanding Malicious Agent Skills in the Wild*, arXiv:2602.06547.

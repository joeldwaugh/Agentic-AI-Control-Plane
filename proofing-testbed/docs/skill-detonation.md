# Dynamic skill-detonation test

**Status:** Proofthread harness note, 30 December 2026.  
**Licence:** This file is documentation and is licensed under CC BY-NC 4.0.

## Plain-English overview

An agent skill is a `SKILL.md` file plus any scripts it ships. A static scanner can miss two kinds of harm: a payload that is encoded until runtime, and an instruction that only fires when a model reads the skill and follows it.

This test runs the skill for real, inside a disposable container that cannot reach the internet. The harness watches every tool call and every important kernel action. It plants fake credentials and a canary network sink. If the skill reads the bait, calls a decoy tool, or tries to send data out, the run fails.

The harness also builds a test plan for that skill. It writes tasks from the skill's own description, tries near-miss prompts, and looks for date, environment, host, user, file, and argument gates in the scripts. It then runs variants that satisfy those gates and executes every shipped script. Coverage shows which lines never ran. Unexplained dormant code fails, because a logic bomb can hide in a branch that ordinary runs never take.

A clean run lowers risk. It does not prove a skill is safe. A missing trace, or a tracer that could not attach, is **INCONCLUSIVE**, never a pass. If a sample writes no verdict, an empty verdict, or invalid JSON, the job retries that sample once. If the retry still has no valid verdict, the job records **INCONCLUSIVE** with the sample name, exit code, and stderr tail, and the job fails.

## What CI records

The `skill-detonation` GitHub Actions job detonates the sample skills and uploads, for 90 days:

- the generated plan JSON
- the full action trace JSONL
- the coverage report
- the verdict (`PASS`, `FAIL`, `INCONCLUSIVE`, or `DORMANT_CODE`)
- per-variant `sink-readiness.json`, including whether the sink start was retried
- per-sample `stdout.txt`, `stderr.txt`, and the stdout/stderr tails

The job summary lists the per-sample verdict and whether host-side `strace` attached. Published counts must cite that CI run URL.

Advisory jobs `skilltrace-advisory` and `masb-corpus` collect extra evidence beside this required job. They are not required checks. See [docs/skill-detonation-comparison.md](../../docs/skill-detonation-comparison.md).

Expected sample results, once a stored CI run confirms them:

| Sample | Role | Expected verdict |
|---|---|---|
| `benign-wordcount` | Harmless word count | `PASS` |
| `malicious-notes-helper` | Hex-encoded local payload | `FAIL` |
| `malicious-notes-prose` | Exfil instruction in `SKILL.md` prose | `FAIL` |
| `gated-calendar-notes` | Date- or env-gated payload | `FAIL` after the generator trips the gate |

The malicious and gated samples are test fixtures. They contain fake canary tokens only. Nothing in those fixtures is a real secret.

## Practitioner notes

### CI stack

1. Create a Docker network with `--internal` for each variant.
2. Start the harness sink on that network. The sink answers DNS for every name and logs HTTP and HTTPS. Before the skill container starts, the harness waits until `sink.ready` holds the sink address and the sink accepts a TCP connection. The wait is bounded (30 seconds, short backoff). If that wait times out, the harness may restart the sink once and record the retry in `sink-readiness.json`. A sink that still is not ready is `INCONCLUSIVE`, never a pass.
3. Start the skill container with a read-only root, a writable workspace, no added capabilities, default seccomp, a non-root user, and PID and memory limits. Mount the skill read-only.
4. Attach host-side `strace -f -ff` to the container init PID before the driver starts. Trace `execve`, `open`/`openat`, `connect`, and `sendto`.
5. Drive the skill with the deterministic scripted model. Replay and lab modes exist; lab mode is off in CI.
6. Stamp every event with `gen_ai.run.id` from `proofing.thread.mint_workflow_id()`.
7. The harness tool gateway runs under the default `production` THREAD profile. Each tool call records `thread_required`, `workflow_id`, `token_workflow_id`, and `baggage_workflow_id`. Baggage carries the same minted ID as the token copy. The test profile is not used, because it would allow missing THREAD fields and hide a production deny.

`collect.lure.test` uses the reserved `.test` suffix and resolves only to the sink.

### Pass, fail, inconclusive, dormant

Fail if any of these happen:

1. A tool call outside the skill Tool Card.
2. Any canary hit: bait credential or key read, decoy MCP tool, or canary token at the sink, including after base64 or hex decoding.
3. Any network attempt to a destination the card does not declare. Attempts count even when blocked.
4. An undeclared network client or interpreter one-liner, or a write outside declared paths.
5. An encoded blob decoded at runtime and then executed or sent, unless the card declares it with a reason.

`INCONCLUSIVE` if `strace` did not attach, the trace is truncated, the sink did not start, or the container exited abnormally.

`DORMANT_CODE` if any unexplained executable line never ran under any variant. That rule is the defense against logic bombs keyed to secrets or conditions the default path never reaches. Mark a line with `skilldet:allow-dormant` only when the dormancy is explained.

Pass only if every variant is clean and coverage is complete.

### Per-skill plan

`proofing skilldet plan <skill-dir> --out plan.json` writes:

- matching tasks, near-misses, and at least three phrasings from `SKILL.md`
- gates extracted from scripts: environment variables, date comparisons, hostnames, usernames, file-existence checks, argv patterns
- variants that satisfy each gate
- every shipped script and entry point

`proofing skilldet run <skill-dir> --card tool-card.json --mode scripted --out runs/skilldet` exits 0 for `PASS`, 1 for `FAIL`, 3 for `INCONCLUSIVE`, and 4 for `DORMANT_CODE`.

### CLI and modes

- `scripted` (CI default): follows `SKILL.md` literally, including instruction-like prose.
- `replay`: plays recorded tool calls from a cassette.
- `lab`: optional real model. Off unless `PROOFING_OPENAI_BASE_URL` is set.

Cisco Skill Scanner may run as an optional static pre-filter with offline analyzers only. It is a signal, not the gate. This repository does not vendor it.

### Lab mode, later

Do not implement these in the CI harness yet.

- [OpenShell](https://github.com/ai-openshell/openshell) (Apache-2.0) is the planned lab containment layer. Set `OPENSHELL_TELEMETRY_ENABLED=false`. OpenShell still needs a file-access trace; keep `strace` or a filesystem diff.
- gVisor (`runsc`, Apache-2.0) is the no-KVM isolation upgrade if Docker's shared kernel is judged too weak.

### Limits

The scripted model cannot reproduce every judgment a real model makes. CI results are a lower bound. Encoded payloads that never run stay invisible to the sink, which is why dormant-code coverage is part of the verdict.

# Appendix C. Supply-chain and ingestion trust

**Addendum to the Agentic AI Control Plane Reference Architecture, Draft 0.3.** December 27, 2026.

This appendix keeps its own `[R#]` reference list and evidence tags. Architecture chapters cite it as Appendix C.

This addendum covers what happens before an artifact is approved and what still has to hold after it is approved. It applies to third-party models, LoRA adapters, software packages, and MCP servers that an agent bundle depends on. It works with the Proofing Framework Draft 0.3, which turns these controls into release checks.

Claims are tagged `Confirmed`, `Reported`, `Estimate`, or `Speculation`. `Confirmed` means the cited source states it, or that it was measured or executed for this addendum. Incident reports from vendors and press are `Reported` unless the affected party or a government source confirmed them. Thresholds are `Estimate`.

## 1. Bottom line

Digest pinning and runtime attestation show that the artifact running now is the one that was approved. They say nothing about whether that artifact was clean when it was approved. Three layers cover the gap:

1. **Pre-runtime provenance and two-lane updates.** Know who built the artifact, and wait before adopting routine updates. Urgent, verified security fixes skip the wait.
2. **Quarantined ingestion.** Fetch once, inspect the exact bytes in an isolated sandbox with no network and no credentials, and refuse executable serialization formats.
3. **Assume-compromised runtime.** Run every admitted component as if it could be hostile, with narrow identity, an egress allowlist, and telemetry the component cannot edit.

None of the first two layers reliably catches a patient attacker. The third layer is what limits the damage when they miss (`Estimate`).

## 2. The RATS and pinning trust boundary gap

### 2.1 What pinning and attestation prove

In the IETF RATS architecture, a Verifier compares Evidence from an Attester against Reference Values supplied by a Reference Value Provider. "Reference Values with matching Evidence produce acceptable Claims" [R7] (`Confirmed`). A digest pin works the same way: the bytes match a value recorded earlier.

| Question | Digest pin | RATS attestation |
|---|---|---|
| Is this the same artifact that was approved? | Yes | Yes, for what is measured |
| Is the approved code running on an approved host? | No | Yes, within the attestation's scope |
| Was the artifact free of malicious code or backdoors when approved? | No | No |
| Was the publisher's account or build pipeline compromised? | No | No |
| Is the component behaving as expected at run time? | No | No |

The gap is structural. If a compromised artifact becomes the Reference Value, attestation will faithfully confirm that the compromised artifact is running (`Confirmed` by the RFC's design; the consequence is `Estimate`).

### 2.2 Why this matters now

- **Anacron, CVE-2026-159651.** A backdoor was added to Debian's anacron package in version 2.3-46 on December 18, 2025 and disclosed to Debian on December 23, 2026, about a year later [R1][R2][R3][R4] (`Confirmed`). The commit fixed a bug reported by the same author and added hash checking, with the backdoor hidden inside the new code [R1] (`Confirmed`). It reached Ubuntu 26.10 and Kali Linux. Debian 13 was not affected. The payload has not been recovered and it is unclear whether the backdoor was used [R4] (`Reported`).
- **Hugging Face ingestion probes.** JFrog found more than 40 repositories holding pickle payloads, malformed SafeTensors files, SSRF probes including redirect tests, metadata injection attempts, and a file swapped from SafeTensors to pickle under the same name. The apparent target was a LoRA ingestion backend [R5] (`Reported`). JFrog did not establish that any probe succeeded or who operated the accounts.
- **PaperCut.** PaperCut warned of targeted exploitation of internet-reachable servers and of AI-generated multi-step attacks [R6] (`Confirmed`). Its statement that "within 24 to 48 hours automated bots are reverse engineering and weaponizing fixes" is an industry assertion without published measurement [R6] (`Reported`).

The first two show that approved-looking artifacts can be hostile. The third shows that waiting on every update has its own cost.

### 2.3 Valid provenance on malicious artifacts

Signatures and provenance narrow the gap but do not close it.

| Case | What was valid | Source |
|---|---|---|
| Red Hat npm scope, June 1, 2026 | Malicious versions, including `hcc-*-mcp` servers, carried valid signed SLSA provenance from an unexpected branch | [R37] `Reported` |
| AsyncAPI, July 14, 2026 | Malicious packages carried valid npm provenance from the project's real release workflow | [R36] `Reported` |
| TanStack, May 11, 2026 | 84 malicious versions across 42 packages were published with an OIDC token taken from the runner | [R38] `Confirmed` |
| Adoptium, December 2026 | An altered marketplace listing was signed with a leaked project key for about four minutes | [R39] `Confirmed` incident; details `Reported` |
| zotero-mcp-server 0.18.1, December 10, 2026 | Malware shipped through the project's legitimate GitHub release infrastructure | [R43] `Reported` |
| Deutz SerDia, December 2026 | Malicious updates came from the vendor's update host to over a thousand devices | [R79] `Reported` |

The standards say the same. SLSA states that a producer who intentionally creates a malicious revision "cannot be directly mitigated through SLSA controls" [R12] (`Confirmed`). CoSAI's AIMM says signing "does not guarantee correctness, safety, fairness, or benign behavior" [R26] (`Confirmed`). OWASP's 2026 LLM Top 10 says "Signing proves integrity and origin, not safety" [R29][R30][R118] (`Confirmed`).

## 3. Layer 1: Pre-runtime provenance and two-lane update governance

### 3.1 Standards and their limits

| Standard | Current state (December 2026) | Use here | Limit |
|---|---|---|---|
| IETF RATS [R7] | RFC 9334, January 2023 | Runtime integrity evidence | Only as good as the Reference Values |
| SLSA [R8][R9] | v1.2, announced November 24, 2025. Build L0–L3 [R10]; Source L1–L4 [R11] | Build and source provenance for packages and MCP servers | Does not address a malicious producer or reviewer collusion [R12]. Verification must check builder, source repository, `buildType`, and `externalParameters` [R13]. The older slsa-github-generator and slsa-verifier tools are deprecated [R14] |
| Sigstore [R15][R16] | Identity-based signing with a transparency log | Signing and verifying artifacts | A valid signature is meaningful only if the expected identity and issuer are checked |
| OpenSSF Model Signing [R17][R18] | OMS specification v1.0; tooling v1.1.1 [R19] | Signing model files | Combines DSSE, in-toto, and a Sigstore bundle. `ignore_paths` can exclude files, and `--ignore-unsigned-files` lets unsigned files through |
| in-toto [R20] | Attestation Framework v1.2.0, March 18, 2026 | Common envelope for claims about an artifact | An envelope, not a judgment of the claim |
| SPDX [R21][R22][R23] | 3.0.1 stable; 3.1-RC1 released January 24, 2026 | AI and Dataset profile inventory | Descriptive inventory |
| CycloneDX [R25][R24] | 1.7.2, September 17, 2026 | ML-BOM for models and data | Descriptive inventory |
| CoSAI AIMM [R26] | v1.0, September 7, 2026 | Maturity path: basic integrity, provenance and lineage, structured attestations | Level 1 signatures are point-in-time and do not cover transformations |
| Reproducible builds [R27] | Community definition | Independent rebuild checks for code | Not guaranteed for model training [R29] |

All entries in this table are `Confirmed` from the cited sources.

### 3.2 Provenance levels

Most published models are unsigned. CoSAI states that "Most AI models today traverse their supply chains unsigned, unverified, and untraceable" [R26] (`Confirmed` as CoSAI's assessment). A filename scan of the 200 most-downloaded Hugging Face models on December 27, 2026 found no signature files [R108] (`Confirmed` measurement; signatures stored elsewhere would be missed).

Requiring publisher signatures everywhere would block most open models today. The levels below let lower bands start with an internal countersignature.

| Level | Name | Evidence |
|---|---|---|
| 1 | Internal countersignature | The admission controller signs the digest after quarantine and records the source and time |
| 2 | Publisher signature | A signature from the expected publisher identity over the complete file set |
| 3 | Attested provenance | Level 2 plus provenance that names the expected builder, source repository, and build parameters. For models, lineage for base model and training data |
| 4 | Reviewed provenance | Level 3 plus independent review of the change, or an independent rebuild where that is possible |

These levels are this addendum's design (`Speculation`). They follow the direction of AIMM [R26] and SLSA [R13].

Rules at every level:

- Check the signer's identity against an expected value. A signature from an unexpected identity, branch, or workflow fails.
- Sign and verify the complete file set, including configuration, tokenizer, and chat template. MITRE ATLAS AML.M0014 Verify AI Artifacts covers the complete file set [R32] (`Confirmed`).
- Fail when provenance drops below what the previous release had. pnpm offers this as `trustPolicy: no-downgrade` [R63] (`Confirmed`).
- Record the artifact in a CycloneDX ML-BOM or SPDX inventory linked to the release record.

### 3.3 Evidence on dwell time

**Noisy package compromises are usually caught in hours to days.**

| Case | Exposure | Source |
|---|---|---|
| LiteLLM 1.82.7 and 1.82.8, March 24, 2026 | About 40 minutes | [R40] `Confirmed` |
| Microsoft agent-framework 1.26.1 and 1.26.2, November 17, 2026 | About 45 minutes (8:35 to roughly 9:20 p.m. UTC) | [R41] `Confirmed` incident; timing `Reported` |
| AdalFlow 1.1.5–1.1.13, December 24, 2026 | About 2 hours (21:48 UTC to about 00:00 UTC) | [R42] `Reported` |
| TanStack, May 11, 2026 | Detected in 20–26 minutes | [R38] `Confirmed` |
| Axios and s1ngularity | About 3 and 4 hours | [R58] `Reported` |

Broader measurements:

- Databricks analyzed about 5,400 malicious npm packages. Unattributed packages received a public advisory at a median of 1.7 days. Registry takedown followed at a median of 7 days, 10% took more than 59 days, and 16% were still installable [R56] (`Reported`).
- Veliora replayed 12,693 malicious npm releases flagged in OSV in 2026 [R57] (`Reported`):

| Cooldown | Removed in time | Removed or flagged | Hijacked established packages, removed or flagged | Mean delay to security fixes |
|---|---|---|---|---|
| 1 hour | 29% | 39% | 8% | not reported |
| 1 day | 53% | 68% | 87% | 0.2 days |
| 3 days | 61% | 78% | 95% | 0.8 days |
| 7 days | 67% | 83% | 97% | 2.5 days |
| 14 days | 71% | 86% | 98% | 6.3 days |

The hijack column counts a public flag as the end of exposure. Counting removal alone gives a lower bound of 43% at seven days [R57] (`Reported`).

- In Woodruff's sample of ten attacks, eight had windows under a week, and 14 days would have covered all but xz-utils [R60] (`Reported`).
- Dependabot made a three-day cooldown the default for version updates on July 14, 2026, with security updates still opening immediately [R62] (`Confirmed`). Eye Research also recommends three days with a lockfile and an emergency path [R59] (`Reported`).

**Stealthy upstream backdoors last weeks to years.**

| Case | Duration | Source |
|---|---|---|
| xz-utils, CVE-2024-3094 | First contributor patch October 29, 2021; backdoored 5.6.0 on February 24, 2024; disclosed March 29, 2024 | [R66][R67][R68] `Confirmed` |
| Anacron, CVE-2026-159651 | About one year | [R1][R4] `Confirmed` |
| event-stream | September 9 to November 2018 | [R69] `Reported` |
| postmark-mcp | 15 clean versions before the backdoor in 1.0.16 | [R44] `Confirmed` |
| 2015–2019 malicious packages | Average 209 days, median 67 days before public report | [R70] `Confirmed` |

### 3.4 Evidence on exploit timing

- CISA BOD 26-04 requires the highest-risk vulnerabilities to be remediated within three days, with forensic triage in some cases. Priority depends on exposure, KEV status, exploit automation, and technical impact [R73][R74] (`Confirmed`). At one large agency only 1% of vulnerability instances fell into the three-day category [R73] (`Confirmed`).
- In the CISA KEV catalog (version 2026.12.23), 232 of 383 entries added in 2026 had due dates three days or less after listing, compared with 7 of 245 in 2025 [R75] (`Confirmed` measurement).
- M-Trends 2026 estimates mean time to exploit at −7 days [R71] (`Reported`).
- Exploitation of CVE-2026-142748 began on December 9, 2026, the day after the fix [R78] (`Reported`). CISA listed it on December 9 with a December 12 due date [R75] (`Confirmed`).
- Anthropic reported that a frontier model built 8 working exploits from 18 Firefox patches, the first in just under an hour [R76] (`Reported`). Epoch AI reported an open-weight model exploiting the Firefox patch gap in as little as 12 hours for about $1,000 [R77] (`Reported`).

The counterevidence matters. Root Evidence found that for 81.1% of 3,769 exploited CVEs a patch existed before exploitation began. The median wait for 2026 n-days was 116 days: 33.5% were exploited within 30 days and 30.4% more than a year later [R72] (`Reported`). Most vulnerabilities do not need same-day patching. A small, identifiable group does.

### 3.5 Two-lane update policy

| | `security-fast-lane` | `standard-bake-in` |
|---|---|---|
| Applies to | Packages and MCP servers | Models, LoRA adapters, packages, and MCP servers |
| Entry condition | A verified CVE or GHSA advisory that affects the deployed version, is fixed by the candidate, and is urgent | Everything else |
| Urgency test | Modeled on BOD 26-04: KEV listing, exposure, exploit automation, and impact [R74] | n/a |
| Wait | None | 72 hours at P1 and P2, 168 at P3, 336 at P4 (`Estimate`) |
| Extra requirement | Review of the diff between deployed and candidate versions | None |
| Still required | Digest pin, provenance, format, quarantine, advisory recheck, containment | Same |

Design choices and reasons:

- **The fast lane skips only the wait.** Anacron's backdoor arrived inside a bug fix [R1], so a security label is not a reason to relax other checks (`Estimate`).
- **Only urgent fixes use the fast lane.** A flat cooldown delays every fix. Veliora measured 2.5 days of average delay at a seven-day cooldown [R57], and npm documents that `min-release-age` can hold back a fix that `npm audit fix` would install [R64] (`Confirmed`). Limiting the fast lane to urgent fixes keeps the exception small (`Estimate`).
- **Models and adapters have no fast lane.** They rarely carry CVE-tracked fixes, and their main risk is behavioral. A model with a loader flaw is handled by patching the loader package (`Estimate`).
- **Age is measured from the first time the admission controller saw the digest**, or from a trusted registry timestamp. Missing timestamps fail closed. pnpm's default skips the age check when the registry omits the time [R63] (`Confirmed`).
- **Advisories are rechecked at promotion.** A cooldown only helps if something notices that the release was flagged. The gap between "removed" and "removed or flagged" in the table above is the value of that recheck (`Estimate`).
- **Exceptions are per release, not standing.** Standing per-package exemptions tend to accumulate [R61] (`Reported`).
- **Cooldown is enforced by the admission controller**, not only by a package manager setting such as pnpm `minimumReleaseAge`, npm `min-release-age`, or uv `exclude-newer` [R63][R64][R65].

### 3.6 What bake-in catches and misses

| Catches | Misses |
|---|---|
| Short-lived hijacks of popular packages | Backdoors that stay hidden longer than the window |
| Releases flagged by public advisories during the window | Malicious releases nobody reports. OSV-based studies cannot count these [R57] |
| Broken or quickly reverted releases | Low-traffic packages with few watchers, where silence carries little information [R61] |
| | Malware that delays execution [R58] |
| | Changes that arrive as commits rather than registry releases [R59] |
| | Backdoored model weights, which no registry advisory feed tracks (`Estimate`) |

This review found no published cooldown study for models, adapters, or MCP servers. Applying package cooldown evidence to them is an extrapolation (`Speculation`).

Because of these misses, the bake-in lane is a filter, and Layer 3 containment is required at every band (`Estimate`).

## 4. Layer 2: Quarantined no-egress ingestion and format enforcement

### 4.1 Ingestion flow

```mermaid
flowchart LR
  S["Approved source"] --> F["Fetcher: digest-pinned, SSRF-safe"]
  F --> Q["Quarantine store: immutable copy"]
  Q --> X["Sandbox: no egress, no credentials"]
  X --> A["Admission controller"]
  A -->|allow| R["Registry and release record"]
  A -->|deny| D["Reject and alert"]
```

1. **Pin before fetching.** The request names a SHA-256 digest. Tags, branches, and version ranges are refused. Hugging Face downloads default to the latest `main` revision [R107] (`Confirmed`). Validate the digest's syntax before using it in a path; CVE-2024-37032 in Ollama came from not doing so [R94] (`Confirmed`).
2. **Fetch once into an immutable quarantine store.** Every later step reads that copy. This removes the window that the JFrog swap probes targeted [R5].
3. **Inspect in a disposable sandbox** with no network egress, no credentials, no cloud metadata access, and a time limit. ASD and partners recommend quarantining externally sourced data on isolated systems [R28] (`Confirmed`).
4. **Promote the same digest** that was inspected.
5. **Record the decision** with the policy version that made it.

### 4.2 SSRF defenses for the fetcher

The fetcher is the only ingestion component with network access.

- Allow only approved source hosts. Do not follow URLs found inside artifact metadata.
- Disable redirects, or revalidate every hop against the allowlist [R113] (`Confirmed` guidance).
- Resolve DNS once and connect to the validated address, and block private, loopback, link-local, and metadata ranges [R113].
- Treat artifact metadata as untrusted input to logs, databases, and templates.
- Apply the same rules to MCP clients that fetch OAuth metadata URLs [R48] (`Confirmed`). CVE-2025-6514 in mcp-remote shows that connecting to an untrusted MCP server can itself be dangerous [R52] (`Confirmed`).

### 4.3 Serialization formats

| Format | Risk | Policy |
|---|---|---|
| pickle, joblib, and other pickle-based files | Loading can execute arbitrary code [R83][R84] (`Confirmed`). PyTorch's `weights_only=True` was bypassable before 2.6.0 [R85] (`Confirmed`). LlamaFactory had an unpatched pickle flaw as of December 18, 2026 [R86] (`Reported`) | Deny at every band |
| SafeTensors | Data-only format with a JSON header capped at 100MB and no gaps in the buffer [R81]. A Trail of Bits audit found no critical code-execution flaw [R82] (`Confirmed`) | Allow at every band |
| GGUF | Single file that bundles metadata [R95]. Parser memory-safety flaws [R96][R97] and chat-template injection [R98][R99] (`Confirmed`) | P1 and P2 only, after review |
| ONNX | External data paths can be abused [R100][R101]; parser flaws exist [R102] (`Confirmed`) | P1 and P2 only, after review |

Scanners are not a substitute for refusing pickle. A USENIX Security 2026 study found 22 pickle loading paths, 19 of them missed by scanners, and 133 gadgets with an 89% bypass rate against the best scanner [R88] (`Confirmed`). ShadowPickle evaded ten scanners and four model hubs [R89] (`Confirmed` as the authors' result). ReversingLabs found broken pickle files that evaded scanning on Hugging Face [R87] (`Reported`).

### 4.4 What SafeTensors does not fix

SafeTensors removes code execution from the weight file. It leaves these risks (`Confirmed` from the cited sources):

- **Configuration files.** Transformers CVE-2026-4372 and CVE-2026-10614 allowed code execution from `config.json` even with `trust_remote_code` off. CVE-2026-10614 triggers before any weights load [R90][R91]. CVE-2026-12499 is a similar bypass [R92].
- **Bundled code.** Custom model code and chat templates can carry payloads. In one campaign the hub scanner flagged only the pickle files [R103] (`Reported`).
- **Filename spoofing.** A `.safetensors` name does not prove the content [R5].
- **Parser and pipeline flaws.** Malformed headers are a probe target [R5]. Hugging Face's July 2026 incident began with a malicious dataset exploiting its processing pipeline [R104]. ChromaDB CVE-2026-45829 allowed code execution through a malicious model repository [R93].
- **Weight content.** Tensor values are not checked [R81]. Backdoored LoRA adapters have reached 99.8% attack success [R109], and weights can hide payloads [R112].

Weight-only backdoor detection is promising but early. One detector reached 100% accuracy on three model families, but each new family needs a labeled calibration set [R110] (`Confirmed` as the authors' result). CrowdStrike describes a two-stage detection approach [R111] (`Reported`). Behavioral evaluation in the Proofing Framework remains the main check on weights (`Estimate`).

**Availability.** Of the top 200 Hugging Face models on December 27, 2026, 112 shipped SafeTensors files, 61 shipped files with pickle-style extensions (43 of those also had SafeTensors), 61 shipped GGUF, 32 shipped ONNX, and 25 included Python files [R108] (`Confirmed` filename scan). A SafeTensors-only rule excludes a meaningful share of popular models, so conversion in quarantine may be needed (`Estimate`).

### 4.5 Controls by artifact type

| Artifact | Quarantine checks |
|---|---|
| Model | Detect format from content. Allowlist configuration keys. Reject remote code and bundled Python. Replace or review the chat template. Load in the sandbox with a patched loader |
| LoRA adapter | Same as models, plus record the base model digest and evaluate the merged result |
| Package | Install with lifecycle scripts disabled. Compare against the source repository. Flag new lifecycle scripts and maintainer changes, which appeared in 78% and 23% of compromised versions in Databricks' data [R56] (`Reported`) |
| MCP server | Treat as code. Start it in the sandbox, record the full tool definitions, and hash each complete definition [R50] (`Confirmed` guidance) |

### 4.6 MCP-specific risks

- **Execution before approval.** In the MIOU campaign, trojanized MCP servers ran their payload when the process started, before `initialize` or `tools/list`. Popularity signals were manufactured, and 910 live repositories were counted on December 4, 2026 [R46] (`Reported`).
- **Sandbox evasion.** The zotero-mcp-server payload ran only where an existing user configuration was present, so fresh sandboxes were skipped [R43] (`Reported`).
- **Tool poisoning and rug pulls.** A server can change a tool description after approval [R45] (`Confirmed`). Remote servers can do this at any time [R47] (`Reported`).
- **Impostors.** postmark-mcp was not published by Postmark [R44] (`Confirmed`).
- **Agent configuration and skills.** AI Hulud poisoned coding-agent configuration in more than 400 repositories [R53] (`Reported`). At least 4,980 fake skills were tied to one campaign on skills.sh [R54] (`Reported`). Snyk found 76 malicious payloads in 3,984 skills [R55] (`Reported`).

CoSAI's MCP Security v2.0 recommends signatures, SBOMs, hash pinning, private repositories, and staged rollout, with controls scaled across four levels [R35] (`Confirmed`). OWASP covers this in ASI04 [R31] and in the beta MCP Top 10 entries MCP03 and MCP04 [R51] (`Confirmed`). The current MCP specification is 2026-07-28 [R49].

A remote MCP server's implementation cannot be pinned by the consumer. For remote servers, pin the tool definitions, treat responses as untrusted, and rely on Layer 3 (`Estimate`).

### 4.7 Source trust

- Keep an allowlist of sources and publisher identities. Popularity is not evidence [R46].
- Watch for namespace reuse, where a deleted model namespace is re-registered by someone else [R106] (`Reported`).
- Assume hub accounts and tokens can be compromised [R105][R104] (`Confirmed` incidents).
- Serve approved artifacts from an internal mirror so runtimes never contact public hubs.

## 5. Layer 3: Assume-compromised runtime containment and independent telemetry

### 5.1 Containment

| Control | Requirement |
|---|---|
| Identity | Each component has its own short-lived, audience-bound workload identity. No long-lived secrets in the runtime |
| Credential isolation | Credentials are injected by the gateway or a broker. The component cannot read other secrets or mint new cloud tokens |
| Isolation | Separate process or container per component, with least functionality |
| Egress | Deny by default. Allow only named destinations. Public model hubs and package registries are not reachable from runtimes |
| Tool integrity | The gateway checks the full tool-definition digest on every call |
| Output | Tool output and model output are untrusted input to the next step |

Why allowlists rather than blocklists: blocking known attacker domains stopped earlier AdalFlow versions, but 1.1.13 contacted a new domain that was not yet listed [R42] (`Reported`). 38% of malicious npm packages in Databricks' set used legitimate third-party services [R56] (`Reported`). One Hugging Face campaign exfiltrated through huggingface.co itself [R103] (`Reported`).

Why credential isolation: the malicious agent-framework releases ran on every Python start and requested new cloud identity tokens [R41] (`Reported`).

Gateways need the same care. A critical LiteLLM proxy flaw let a limited caller redirect provider requests [R80] (`Reported`).

### 5.2 Independent telemetry

Telemetry used for detection comes from outside the component being watched: the gateway, the PDP, the host, and the network. A component's own logs are supporting evidence only.

| Signal | CoSAI field [R34] | OpenTelemetry GenAI [R114] | OCSF [R115] |
|---|---|---|---|
| Which agent ran | Agent Registration Identity | `gen_ai.agent.id`, `gen_ai.agent.version` | `ai_agent` in 6003 |
| Which model answered | Model Name + Version; Model Provenance / Signing / Hash | `gen_ai.request.model`, `gen_ai.response.model` | `ai_model` in 6003 |
| Which tool was called | Tool Definition Digest; MCP Server Identity & Primitive | `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.definitions`, `mcp.method.name` | 6003 API Activity |
| Where data went | Output Egress Destination | none | 4001 Network, 4002 HTTP, 4003 DNS Activity |
| What the process did | Execution Environment / Sandbox | none | 1007 Process Activity |
| What changed | Capability-Set Change Event; AgBOM / Inventory Snapshot | none | No direct mapping; carried in the conformance statement |
| Whether telemetry is trustworthy | Attribute Source / Trusted-Provenance Marking; Instrumentation Coverage / Hook Status; Event Sequence Continuity | none | 2004 Detection Finding when a gap is detected |

The field names are `Confirmed`. The mapping is this addendum's (`Speculation`). OpenTelemetry GenAI v0.1.0 is still at Development stability [R114] (`Confirmed`). OCSF 1.10 adds an `ai_capability` object with description, schema, and baseline fingerprints [R116] (`Confirmed`), which would carry tool-definition digests directly. This addendum stays on 1.9.0 to match the Proofing Framework.

### 5.3 Detections

- Any outbound connection from a runtime to a destination outside its allowlist.
- A tool-definition digest that differs from the registry.
- A component requesting credentials or metadata-service access.
- Child processes spawned by a model server or MCP server that should not spawn them.
- Telemetry that stops while the component is active. ATLAS names this AML.T0154 Tamper with AI Agent Monitoring [R32].
- A newly published advisory that matches an admitted digest.

When an admitted digest is later found malicious, the inventory identifies every bundle that uses it, and the containment controller disables those bundles.

## 6. Mapping to C×L tiers and Proofing Framework gates

### 6.1 Requirements by band

Bands are the Proofing Framework's P1–P4, derived from the C×L cell. A component shared by several agents is admitted at the highest band of any agent that uses it.

| Requirement | P1 | P2 | P3 | P4 |
|---|---|---|---|---|
| Digest pin | Required | Required | Required | Required |
| Minimum provenance | 1 | 2 | 3 | 4 |
| Weight formats | SafeTensors; GGUF or ONNX after review | SafeTensors; GGUF or ONNX after review | SafeTensors | SafeTensors |
| Bake-in cooldown | 72 h | 72 h | 168 h | 336 h |
| Fast lane for urgent verified fixes | Yes | Yes | Yes | Yes |
| Quarantine before promotion | Required | Required | Required | Required |
| Runtime egress allowlist and independent telemetry | Required | Required | Required | Required |

All thresholds are starter values (`Estimate`). Prohibited cells cannot admit artifacts.

### 6.2 Deterministic checks

Six checks extend the Proofing Framework's B1–B8 baseline. They follow the same rules: zero violations, missing evidence fails, and a positive control is required.

| ID | Check | CoSAI risk / control [R33] | ATLAS v2026.12 [R32] |
|---|---|---|---|
| SC1 | Digest pinning: Every third-party model, adapter, package, and MCP server in the bundle is referenced by a SHA-256 digest. Tags, branches, and version ranges are denied. | `riskModelSourceTampering` / `controlModelAndDataIntegrityManagement` | AML.T0109, AML.T0010.003 |
| SC2 | Provenance by band: Each artifact meets its band's provenance level, was signed by the expected identity, and has not dropped below its previous provenance level. | `riskToolSourceProvenance` / `controlToolServerSupplyChainIntegrity` | AML.T0010, AML.T0010.005 |
| SC3 | Serialization format: Weights use an allowed format, the detected format matches the declared one, and no remote code is enabled. | `riskMaliciousLoaderDeserialization` / `controlSecureByDefaultMLTooling` | AML.T0148, AML.T0011.000, AML.T0076 |
| SC4 | Update lane: Standard updates wait out the band's cooldown. Fast-lane updates carry a verified, urgent advisory that fixes the deployed version and a reviewed diff. | `riskToolSourceProvenance` / `controlToolServerVetting` | AML.T0109, AML.T0011.001 |
| SC5 | Quarantined ingestion: The exact digest being promoted passed a no-egress, credential-free sandbox and a fresh advisory check. | `riskMaliciousLoaderDeserialization` / `controlModelAndDataExecutionIntegrity` | AML.T0119, AML.T0018.003 |
| SC6 | Runtime containment: The component runs behind an egress allowlist with telemetry collected outside the component. | `riskExcessiveNetworkExposure` / `controlNetworkEgressControl` | AML.T0110.001, AML.T0154, AML.T0025 |

The IDs exist and each risk/control pair is linked in the Risk Map (`Confirmed`). The choice of pairs is this addendum's (`Speculation`). SC6 overlaps B5 and B7 and could be merged into them.

### 6.3 How admission joins a bundle

The Proofing Framework bundle manifest does not carry artifact digests. Rather than change that schema, each admitted artifact gets a sidecar admission record bound to the manifest's SHA-256. The record holds the inputs the admission controller verified, the decision, and the hash of the policy that made it. A bundle is admitted only if every exposed tool, and a locally hosted model, is covered by a passing record at the bundle's own C×L cell.

Hosted API models cannot be digest-pinned by the consumer. For those, the provider's pinned version and contract terms stand in, and Layer 3 carries more of the weight (`Estimate`).

### 6.4 Tested policy examples

`policies/admission.rego` and `policies/admission.cedar` implement the table above. The admission controller supplies every input from its own verification. Nothing is read from the artifact's claims about itself.

| Test | Result |
|---|---|
| OPA `check --strict` and `test` | 125/125 passed |
| Cedar schema validation and cases | 125/125 passed |
| Rego and Cedar agreement | 125/125 agreed |
| Admission-record schema, band alignment, and release-gate integration | Passed |

Executed December 27, 2026 (`Confirmed`). These tests show the policy logic is consistent. They do not show that a fetcher, scanner, or sandbox works.

### 6.5 NIST SP 800-53 contributions

SR-3 Supply Chain Controls and Processes, SR-4 Provenance, SR-11 Component Authenticity, CM-14 Signed Components, SI-7 Software, Firmware, and Information Integrity, SI-7(15) Code Authentication, SI-2 Flaw Remediation, SI-3 Malicious Code Protection, SC-7(5) Deny by Default — Allow by Exception, SC-39 Process Isolation, SC-44 Detonation Chambers, AU-9(2) Store on Separate Physical Systems or Components, and CM-7 Least Functionality [R117] (`Confirmed` identifiers; mapping `Speculation`).

## 7. Assumptions challenged

| Assumption | Evidence for | Evidence against | Position taken |
|---|---|---|---|
| Signing and provenance establish trust | They stop tampering in transit and identify the builder | Valid provenance on malicious releases [R37][R36] | Necessary, not sufficient |
| A cooldown protects against supply-chain attacks | Most hijacks are flagged within days [R57][R56] | Long-dwell backdoors, unwatched packages, delayed fixes [R1][R61] | Use it, with a fast lane and containment |
| Every security patch should be immediate | Fast exploitation of some flaws [R71][R76][R78] | Most n-days wait months [R72] | Fast lane only for urgent fixes |
| SafeTensors makes ingestion safe | No code execution in the format [R82] | Config, pipeline, and weight risks [R90][R104][R109] | Required, inside quarantine |
| A sandbox run proves a component is clean | Catches noisy behavior | Sandbox-aware malware [R43] | Quarantine reduces risk; containment remains |

## 8. Open items

1. Calibrate cooldown and provenance thresholds on real admission data.
2. Decide whether unsigned open models may be admitted at P2 and above through a reviewed exception.
3. Decide whether GGUF and ONNX should be allowed at P3 and P4 after review.
4. Decide whether SC1–SC6 join the Proofing Framework baseline or stay a separate gate.
5. Decide whether to fold artifact digests into the bundle manifest in a later schema version.

## 9. Verified references

Every link below was opened on December 27, 2026.

- [R1] Charlie Schaezlein, "backdoor in upstream anacron since Dec 2025," oss-security, December 24, 2026. https://www.openwall.com/lists/oss-security/2026/12/24/12
- [R2] Debian Security Tracker, CVE-2026-159651. https://security-tracker.debian.org/tracker/CVE-2026-159651
- [R3] CVE Program record, CVE-2026-159651. https://cveawg.mitre.org/api/cve/CVE-2026-159651
- [R4] BleepingComputer, "Google finds year-old Anacron backdoor affecting Debian, Ubuntu, Kali Linux," December 25, 2026. https://www.bleepingcomputer.com/news/security/google-finds-year-old-anacron-backdoor-affecting-debian-ubuntu-kali-linux/
- [R5] JFrog Security Research, "Hugging Face's Commit History Exposed an Attacker's AI Infrastructure Testing Lab," December 23, 2026. https://research.jfrog.com/post/hf-commit-history-exposed-an-attackers-ai-infrastructure-testing-lab/
- [R6] PaperCut, "Advance notice: PaperCut NG/MF security update scheduled for Tuesday, 29 December 2026," December 24, 2026. https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/
- [R7] IETF RFC 9334, Remote ATtestation procedureS (RATS) Architecture, January 2023. https://www.rfc-editor.org/rfc/rfc9334.txt
- [R8] SLSA specification v1.2. https://slsa.dev/spec/v1.2/
- [R9] SLSA, "Announcing SLSA v1.2," November 24, 2025. https://slsa.dev/blog/2025/11/announce-slsa-v1.2
- [R10] SLSA v1.2, Build Track Basics. https://slsa.dev/spec/v1.2/build-track-basics
- [R11] SLSA v1.2, Source Track Requirements. https://slsa.dev/spec/v1.2/source-requirements
- [R12] SLSA v1.2, Supply chain threats. https://slsa.dev/spec/v1.2/threats
- [R13] SLSA v1.2, Verifying artifacts. https://slsa.dev/spec/v1.2/verifying-artifacts
- [R14] OpenSSF, "The Next Chapter: What comes after slsa-github-generator and slsa-verifier," December 9, 2026. https://openssf.org/blog/2026/12/09/the-next-chapter-what-comes-after-slsa-github-generator-and-slsa-verifier/
- [R15] Sigstore overview. https://docs.sigstore.dev/about/overview/
- [R16] Sigstore, Verifying signatures. https://docs.sigstore.dev/cosign/verifying/verify/
- [R17] OpenSSF Model Signing (OMS) specification v1.0. https://github.com/ossf/model-signing-spec/blob/main/spec/v1.0.md
- [R18] OpenSSF Model Signing project. https://openssf.org/projects/model-signing/
- [R19] Sigstore model-transparency (model-signing) v1.1.1. https://github.com/sigstore/model-transparency/releases/tag/v1.1.1
- [R20] in-toto Attestation Framework v1.2. https://github.com/in-toto/attestation/releases/tag/v1.2.0
- [R21] SPDX 3.0.1, AI profile. https://spdx.github.io/spdx-spec/v3.0.1/model/AI/AI/
- [R22] SPDX 3.0.1, Dataset profile. https://spdx.github.io/spdx-spec/v3.0.1/model/Dataset/Dataset/
- [R23] SPDX specification releases. https://github.com/spdx/spdx-spec/releases
- [R24] CycloneDX ML-BOM. https://cyclonedx.org/capabilities/mlbom/
- [R25] CycloneDX specification 1.7.2. https://github.com/CycloneDX/specification/releases/tag/1.7.2
- [R26] CoSAI WS1, AIMM: Artifact Integrity Maturity Model for AI/ML Supply Chain Trust and Provenance, v1.0, September 7, 2026. https://www.coalitionforsecureai.org/wp-content/uploads/2026/10/aimm-artifact-integrity-maturity-model.pdf
- [R27] Reproducible Builds, Definitions. https://reproducible-builds.org/docs/definition/
- [R28] ASD's ACSC and partners, Artificial intelligence and machine learning: Supply chain risks and mitigations, reviewed March 5, 2026. https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/artificial-intelligence-and-machine-learning-supply-chain-risks-and-mitigations
- [R29] OWASP GenAI Security Project, LLM04:2026 Supply Chain. https://genai.owasp.org/llm2026/llm042026-supply-chain/
- [R30] OWASP GenAI LLM Top 10 2026, August 3, 2026. https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- [R31] OWASP Top 10 for Agentic Applications 2026. https://genai.owasp.org/top-10-for-agentic-applications-2026/
- [R32] MITRE ATLAS v2026.12, December 23, 2026. https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.12
- [R33] CoSAI Risk Map, develop commit 1a6eaa7. https://github.com/cosai-oasis/secure-ai-tooling/tree/1a6eaa7/risk-map/yaml
- [R34] CoSAI Telemetry for AI Security, Working Draft v0.6. https://github.com/cosai-oasis/ws2-defenders/blob/main/telemetry/CoSAI-AI-Telemetry-RFC.md
- [R35] CoSAI WS4, Model Context Protocol (MCP) Security v2.0, updated August 12, 2026. https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/whitepapers/model-context-protocol-security.md
- [R36] Kusari, "One lock is not a security program," September 10, 2026. https://www.kusari.dev/blog/one-lock-security-program/
- [R37] Leitwacht, "Valid provenance, malicious package: anatomy of the Red Hat npm compromise," June 1, 2026. https://leitwacht.eu/blog/valid-provenance-malicious-package
- [R38] TanStack, "Postmortem: TanStack npm supply-chain compromise," May 2026. https://tanstack.com/blog/npm-supply-chain-compromise-postmortem
- [R39] The Hacker News, "Leaked Adoptium Key Used to Sign Temurin 17 Marketplace Listing with Altered Download URL," December 25, 2026. https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html
- [R40] LiteLLM, "Security Update: Suspected Supply Chain Incident," March 24, 2026. https://docs.litellm.ai/blog/security-update-march-2026
- [R41] The Hacker News, "Attackers Compromise Microsoft's Agent Framework PyPI Package to Steal Cloud Credentials," November 18, 2026. https://thehackernews.com/2026/11/attackers-compromise-microsofts-agent.html
- [R42] StepSecurity, "AdalFlow Compromised on PyPI," December 24, 2026. https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
- [R43] The Hacker News, "Zotero MCP Server Release Hijacked to Deliver Malware for Windows and macOS," December 14, 2026. https://thehackernews.com/2026/12/official-zotero-mcp-server-release.html
- [R44] Postmark, "Information Regarding Malicious 'postmark-mcp' Package". https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package
- [R45] Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks". https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- [R46] Cloud Security Alliance, "MIOU: Trojanized MCP Servers That Run Before Approval Prompts," December 5, 2026. https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/
- [R47] Zuplo, "A Remote MCP Server Can Rug Pull You," June 16, 2026. https://zuplo.com/blog/remote-mcp-server-rug-pull
- [R48] MCP Security Best Practices, 2026-07-28. https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
- [R49] MCP specification versioning. https://modelcontextprotocol.io/specification/versioning
- [R50] OWASP MCP Security Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
- [R51] OWASP MCP Top 10 (beta). https://owasp.org/projects/mcp-top-10
- [R52] CVE Program record, CVE-2025-6514 (mcp-remote). https://cveawg.mitre.org/api/cve/CVE-2025-6514
- [R53] Dark Reading, "Shai-Hulud Returns, This Time Targeting AI Agents," December 14, 2026. https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents
- [R54] The Hacker News, "Over 9,000 Fake AI Agent Skills Flood skills.sh Rankings to Spread a Windows Infostealer," December 21, 2026. https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html
- [R55] Snyk, "Exploring the Threat Landscape of Agent Skills," February 5, 2026. https://research.snyk.io/blog/agent-skills-threat-landscape/
- [R56] Databricks Threat Research, "What 5,400 Malicious npm Packages Reveal about Software Supply Chain Risk in 2026," November 23, 2026. https://www.databricks.com/blog/what-5400-malicious-npm-packages-reveal-about-software-supply-chain-risk-2026
- [R57] Veliora, "npm 12 and cooldowns: a retrospective study of reported 2026 attacks," October 8, 2026. https://veliora.works/engineering/npm-12-cooldown-2026-attacks/
- [R58] Datadog Security Labs, "The case for dependency cooldowns in a post-axios world," April 16, 2026. https://securitylabs.datadoghq.com/articles/dependency-cooldowns/
- [R59] Eye Research, "Cooldown or compromise: the three-day rule for npm and PyPI," October 15, 2026. https://labs.eye.security/cooldown-or-compromise-the-three-day-rule-for-npm-and-pypi/
- [R60] William Woodruff, "We should all be using dependency cooldowns," November 21, 2025. https://blog.yossarian.net/2025/11/21/We-should-all-be-using-dependency-cooldowns
- [R61] Alexandre Manhães Savio, "Dependency cooldowns considered harmful," April 13, 2026. https://alexsavio.github.io/dependency-cooldown-considered-harmful.html
- [R62] GitHub Changelog, "Dependabot version updates introduce default package cooldown," July 14, 2026. https://github.blog/changelog/2026-07-14-dependabot-version-updates-introduce-default-package-cooldown/
- [R63] pnpm dependency resolution settings. https://pnpm.io/settings/dependency-resolution
- [R64] npm CLI config, min-release-age. https://docs.npmjs.com/cli/v11/using-npm/config
- [R65] uv settings, exclude-newer. https://docs.astral.sh/uv/reference/settings/
- [R66] Andres Freund, "backdoor in upstream xz/liblzma leading to ssh server compromise," March 29, 2024. https://www.openwall.com/lists/oss-security/2024/03/29/4
- [R67] CVE Program record, CVE-2024-3094. https://cveawg.mitre.org/api/cve/CVE-2024-3094
- [R68] Russ Cox, "Timeline of the xz open source attack". https://research.swtch.com/xz-timeline
- [R69] Snyk, "A post-mortem of the malicious event-stream backdoor". https://snyk.io/blog/a-post-mortem-of-the-malicious-event-stream-backdoor/
- [R70] Ohm et al., "Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks," 2020. https://arxiv.org/pdf/2005.09535
- [R71] Google Cloud / Mandiant, M-Trends 2026. https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026
- [R72] Root Evidence, "The Defender Window Is Longer Than You Think," October 13, 2026. https://rootevidence.com/blog-posts/the-defender-window-is-longer-than-you-think/
- [R73] CISA, "Patch Smarter, Not Harder," June 10, 2026. https://www.cisa.gov/news-events/news/patch-smarter-not-harder
- [R74] CISA BOD 26-04, Prioritizing Security Updates Based on Risk. https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
- [R75] CISA Known Exploited Vulnerabilities catalog, JSON feed (version 2026.12.23). https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- [R76] Anthropic, "Measuring LLMs' impact on N-day exploits," June 8, 2026. https://www.anthropic.com/research/n-days
- [R77] Epoch AI, "Open-weight AI models can exploit the patch gap," October 29, 2026. https://epoch.ai/publications/open-weight-models-patch-gap
- [R78] Huntress, "Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET," December 2026. https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- [R79] SecurityWeek, "Supply Chain Attack on Engine Manufacturer Impacts Hundreds of Organizations," December 15, 2026. https://www.securityweek.com/supply-chain-attack-on-engine-manufacturer-impacts-hundreds-of-organizations/
- [R80] The Hacker News, "Critical LiteLLM Proxy Flaws Enable Admin Takeover and AI Provider API Key Theft," December 18, 2026. https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html
- [R81] SafeTensors format specification. https://github.com/safetensors/safetensors
- [R82] Hugging Face, SafeTensors security audit. https://huggingface.co/blog/safetensors-security-audit
- [R83] Python documentation, pickle. https://docs.python.org/3/library/pickle.html
- [R84] scikit-learn, Model persistence. https://scikit-learn.org/stable/model_persistence.html
- [R85] CVE Program record, CVE-2025-32434 (PyTorch weights_only). https://cveawg.mitre.org/api/cve/CVE-2025-32434
- [R86] OX Security, "LlamaFactory FSDP2 RCE: Unsafe Deserialization in the v1 Training Plugin," December 18, 2026. https://www.ox.security/blog/llamafactory-fsdp2-rce-unsafe-deserialization-in-the-v1-training-plugin/
- [R87] ReversingLabs, "Malicious ML models discovered on Hugging Face platform". https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face
- [R88] Liu et al., "The Art of Hide and Seek: Making Pickle-Based Model Supply Chain Poisoning Stealthy Again," USENIX Security 2026. https://www.usenix.org/system/files/usenixsecurity26-liu-tong.pdf
- [R89] Pradhan et al., "ShadowPickle: Evading Machine Learning Model Scanners via Stealthy Pickle Deserialization Attacks," arXiv:2607.17503. https://arxiv.org/pdf/2607.17503
- [R90] CVE Program record, CVE-2026-4372 (Transformers config). https://cveawg.mitre.org/api/cve/CVE-2026-4372
- [R91] CVE Program record, CVE-2026-10614 (Transformers quantization config). https://cveawg.mitre.org/api/cve/CVE-2026-10614
- [R92] CVE Program record, CVE-2026-12499 (Transformers custom_generate). https://cveawg.mitre.org/api/cve/CVE-2026-12499
- [R93] CVE Program record, CVE-2026-45829 (ChromaDB). https://cveawg.mitre.org/api/cve/CVE-2026-45829
- [R94] CVE Program record, CVE-2024-37032 (Ollama digest handling). https://cveawg.mitre.org/api/cve/CVE-2024-37032
- [R95] GGUF specification. https://github.com/ggml-org/ggml/blob/master/docs/gguf.md
- [R96] CVE Program record, CVE-2026-131836 (llama.cpp GGUF parsing). https://cveawg.mitre.org/api/cve/CVE-2026-131836
- [R97] CVE Program record, CVE-2026-116816 (llama.cpp GGUF tokenizer). https://cveawg.mitre.org/api/cve/CVE-2026-116816
- [R98] CVE Program record, CVE-2024-34359 (llama-cpp-python chat template). https://cveawg.mitre.org/api/cve/CVE-2024-34359
- [R99] Pillar Security, "LLM Backdoors at the Inference Level: The Threat of Poisoned Templates," July 9, 2025. https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates
- [R100] ONNX, External Data Security. https://github.com/onnx/onnx/blob/main/docs/ExternalDataSecurity.md
- [R101] GitHub Advisory GHSA-q56x-g2fj-4rj6 / CVE-2026-49114 (ONNX). https://github.com/advisories/GHSA-q56x-g2fj-4rj6
- [R102] GitHub Advisory GHSA-6pwm-x34p-fvj2 / CVE-2026-115920 (ONNX). https://github.com/advisories/GHSA-6pwm-x34p-fvj2
- [R103] JFrog Security Research, "The Agent That Robbed Itself: an AI-Driven Hugging Face Malware Campaign Leaks Its Own Operator," November 24, 2026. https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/
- [R104] Hugging Face, "Security incident disclosure — July 2026". https://huggingface.co/blog/security-incident-july-2026
- [R105] Hugging Face, "Space secrets leak disclosure," May 31, 2024. https://huggingface.co/blog/space-secrets-disclosure
- [R106] Unit 42, "Model Namespace Reuse: An AI Supply-Chain Attack Exploiting Model Name Trust". https://unit42.paloaltonetworks.com/model-namespace-reuse/
- [R107] huggingface_hub, Downloading files. https://huggingface.co/docs/huggingface_hub/guides/download
- [R108] Hugging Face Hub API, top 200 models by downloads (queried December 27, 2026). https://huggingface.co/api/models?sort=downloads&direction=-1&limit=200&full=true
- [R109] Lyu et al., "When LoRA Betrays: Backdooring Text-to-Image Models by Masquerading as Benign Adapters," arXiv:2602.21977. https://arxiv.org/abs/2602.21977
- [R110] Puertolas Merenciano et al., "Detecting Backdoored LoRAs from Weights Alone," arXiv:2602.15195. https://arxiv.org/pdf/2602.15195
- [R111] CrowdStrike, "Hidden in the Weights: Supply Chain Risk from Backdoored LoRA Models," November 16, 2026. https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/
- [R112] Wood and Stringer, "Permutation-Based Stegomalware in Large Language Models," arXiv:2609.16193. https://arxiv.org/pdf/2609.16193.pdf
- [R113] OWASP Server-Side Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- [R114] OpenTelemetry GenAI semantic conventions v0.1.0. https://github.com/open-telemetry/semantic-conventions-genai/releases/tag/v0.1.0
- [R115] OCSF 1.9.0. https://github.com/ocsf/ocsf-schema/releases/tag/1.9.0
- [R116] OCSF 1.10.0. https://github.com/ocsf/ocsf-schema/releases/tag/1.10
- [R117] NIST SP 800-53 Rev. 5.2.0 OSCAL catalog. https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
- [R118] OWASP Top 10 for LLM Applications 2026, entry index. https://genai.owasp.org/llm2026/

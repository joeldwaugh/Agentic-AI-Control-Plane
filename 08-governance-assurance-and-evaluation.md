# 8. Governance, assurance and evaluation

## 8.1 Roles

| Role | Accountable for |
|---|---|
| **Executive sponsor** | Risk appetite for agent autonomy; accepts residual risk for C3 and above |
| **Control plane owner** | The registry, delegation service, PDP, gateway, approval service and knowledge graph working as designed |
| **Agent owner** (one per agent) | What the agent is for, its evaluation results, its telemetry conformance, and switching it off when needed |
| **System owner** (one per target system) | The consequence class of the system and which agent actions it accepts |
| **Safety authority** (per site with C4 or C5 assets) | Confirming classes for physical assets; signing off any agent that reads from C4 or C5 data |
| **Security operations** | Detection, containment and investigation of agent activity |
| **Risk, audit and assurance** | Independent testing that controls work; read access to the evidence store |

These map to the "Govern" function of the NIST AI Risk Management Framework (AI RMF) [S6] and can sit inside an ISO/IEC 42001 AI management system where one exists [S32]. NIST's Generative AI Profile (AI 600-1) adds risks and suggested actions specific to generative AI that the agent owner should review for each agent [S7]. NIST's draft Cyber AI Profile (IR 8596, initial preliminary draft) organizes cybersecurity work on AI into three focus areas: Securing AI System Components (Secure), Conducting AI-Enabled Cyber Defense (Defend), and Thwarting AI-enabled Cyber Attacks (Thwart) [S11]. A cyber-first control plane covers Secure and Defend at once: it secures the agents, and its first agents are defenders.

## 8.2 Lifecycle

```mermaid
flowchart LR
  P["Propose: purpose, owner, tools wanted"] --> C["Classify: consequence ceiling, hosting pattern, autonomy requested"]
  C --> B["Build: pinned model, prompts, tools, policies"]
  B --> E["Evaluate: quality, security, red team (depth by class)"]
  E --> R["Release decision"]
  R --> O["Operate: telemetry, monitoring, periodic review"]
  O -->|"material change"| E
  O -->|"incident or drift"| S["Suspend"]
  S --> E
  O --> X["Retire: revoke identity, remove tools, keep evidence"]
```

*Figure 8-1. Agent lifecycle. A material change sends the agent back to evaluation.*

**Release record.** Each release of an agent is recorded in the registry as one versioned unit: model and version, system prompt and instructions, tool list with tool definition hashes, policies, memory and retrieval sources, evaluation set and results, consequence ceiling, autonomy level, hosting pattern, owner, conformance statement, admitted artifact digests and admission decisions, and the policy-facts snapshot hash. CycloneDX's machine learning bill of materials (ML-BOM) is one suitable format for the model and data parts [S41].

**What counts as a material change** (triggers re-evaluation): a new model or model version; a changed system prompt; any added, removed or changed tool; a changed policy; a new data or memory source; a higher autonomy level or consequence ceiling; a new policy-facts snapshot; a changed artifact digest. Many of these changes involve no code, so they would slip past normal software release control. NIST SP 800-218A extends secure development practices to generative AI for this reason [S40].

## 8.3 Evaluation by class

| Class ceiling | Before first release | Before each material change | In operation |
|---|---|---|---|
| C1 | Task quality tests; basic prompt-injection tests | Re-run the same tests | Sampled review of outputs |
| C2 | Above, plus tool-misuse tests and rollback test for each action type | Full re-run | Weekly review of actions; alert on anomalies |
| C3 | Above, plus independent red team covering OWASP Agentic Top 10 categories [S14] and relevant ATLAS techniques [S18]; approval-flow test | Full re-run plus targeted red team | Monthly review; quarterly containment drill |
| C4 and C5 (advice only) | Above, plus hazard review with the safety authority, accuracy testing of recommendations against known historical events, and network test proving no write path | Full re-run plus hazard review update | Quarterly review with the safety authority |

Evaluation sets are versioned and kept apart from training and prompt-tuning material, so an agent is never tested on what it was tuned on. The CoSAI Risk Map names "Evaluation/Benchmark Manipulation" as a risk for exactly this reason [S2].

**Thresholds** (pass marks) are set per agent by its owner and approved by the control plane owner. This paper does not propose numbers; they depend on the task. It does require that thresholds are written down before testing starts.

## 8.4 Raising autonomy

An agent moves up one autonomy level at a time, never skipping. Each step needs:

1. Evaluation results at or above threshold at the new level.
2. Operating evidence at the current level: a stated period with no unresolved incidents, and telemetry conformance.
3. A successful containment drill for that agent (Section 9).
4. Sign-off from the agent owner and the control plane owner; for C3, the executive sponsor too.

This applies principle P7 and the AI RMF's "Measure" and "Manage" functions [S6].

## 8.5 Assurance evidence

Auditors will ask whether each control was designed correctly and whether it operated over time. The evidence store holds both:

| Control | Design evidence | Operating evidence |
|---|---|---|
| Every agent registered | Registry schema and onboarding procedure | Discovery scans matched to the registry; unregistered agents found and closed |
| Gateway in the path | Architecture and network rules | "Mediation Coverage & Bypass Path" records [S1]; zero unexplained bypasses |
| Per-call policy | Policy code and tests | Authorization decision records; sample re-checked by audit |
| Human approval | Approval service design | Approval records bound to argument hashes; approval-rate metrics |
| Containment | Runbook and CACAO playbook [S35] | Drill results with time to contain |
| C5 separation | Zone and conduit design [S26] | Periodic network test results |

Controls are described in OSCAL [S38] where possible so the evidence can be assembled by machine. NIST's planned SP 800-53 overlays for AI and agent systems, COSIS (formerly COSAiS), are not yet final [S12]; Appendix A maps to the base SP 800-53 Rev. 5 catalog [S8] until they are.

## 8.6 Shadow agents

Agents will appear outside this process: browser extensions, SaaS features switched on by default, scripts calling model APIs with personal keys. The CoSAI Risk Map lists "Shadow and Unknown Agents" and "Zombie / Shadow MCP Servers" as risks [S2]. Controls:

- Discovery from network egress to model providers, SaaS admin consoles and endpoint inventories.
- A short, fast registration path for low-consequence agents, so registering is easier than hiding.
- Unregistered agents found touching C3 or higher systems are contained first and discussed second.

## Assumed current state

- An AI governance group reviews new AI use cases, but on paper and without technical enforcement.
- Model and prompt changes in pilot agents are not tracked as releases.
- No red team capability for agents exists in-house.

## Target state

- The registry is the single record of approved agents and their release records.
- Evaluation depth follows the consequence ceiling.
- Assurance evidence is generated by the platform, not assembled by hand before audits.

## Gaps

- Red team skills for agents are scarce; early phases will rely on external testers.
- Several frameworks this section depends on are drafts (NIST overlays, CoSAI telemetry, OWASP guidance revisions). Mappings will need annual review.

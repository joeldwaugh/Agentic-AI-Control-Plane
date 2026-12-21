# 2. Principles

Ten principles. Each one is short, testable, and used later to justify a specific control. Where a public source states the same idea, it is cited.

| # | Principle | What it means in practice | Source |
|---|---|---|---|
| P1 | **Consequence sets the controls** | Classify every action by the worst outcome it could cause. The highest class an agent can reach sets the controls for the whole agent, the same way a system's security category takes the highest impact of its information types. | High-water mark [S28] |
| P2 | **The model proposes; policy decides** | A language model's output is a request, never an authorization. Allow, deny and "needs a human" are decided by deterministic policy outside the model. | Policy decision and enforcement points [S9]; OWASP "Excessive Agency" [S15] |
| P3 | **Treat all content as untrusted input** | Anything an agent reads (email, tickets, web pages, tool results, other agents' messages) can carry instructions. Untrusted content can inform an action but cannot by itself authorize one. | OWASP ASI01 [S14]; CoSAI telemetry principle "Untrusted instruction is the attack state" [S1]; ATLAS mitigation AML.M0030 [S18] |
| P4 | **Every agent has an identity and an owner** | No shared or borrowed credentials. Each agent has its own workload identity, a named accountable human, and a record of whose authority it is using at any moment. | NCCoE agent identity concept paper [S13]; OWASP ASI03 [S14] |
| P5 | **Least privilege, for the shortest time** | Agents get narrow, short-lived, audience-bound tokens for one task, not standing access. | NIST SP 800-53 AC-6 [S8]; MCP authorization [S16] |
| P6 | **Enforce where you sit in the path** | A control is only enforceable at a point the organization operates. Where an agent runs inside a vendor's platform, the organization can configure and observe, but may not be able to block a single call. Autonomy is capped accordingly. | Zero trust enforcement points [S9] |
| P7 | **Autonomy follows evidence** | An agent moves to a higher autonomy level only after it has met evaluation thresholds and the organization has shown it can observe, stop and reverse that agent's actions. | NIST AI RMF "Measure" and "Manage" [S6] |
| P8 | **Safety functions stay independent** | No agent gets a control path into a safety instrumented system, protective relay, fire or life-safety system, or a medical device's therapy function. Advice only. | IEC 61508 and 61511 independence [S24][S25]; AI-in-OT guidance [S23] |
| P9 | **Record once, use many times** | One stream of standard telemetry serves detection, investigation, cost, quality and audit. A missing record is treated as a finding, not as "nothing happened." | CoSAI telemetry principle "A missing verdict is not an allow" [S1] |
| P10 | **Pin, version and review what agents rely on** | Models, prompts, tools, policies and reference frameworks are versioned. Changing any of them goes through review, even when no code changed. | NIST SP 800-218A [S40]; OWASP ASI04 [S14] |

## Two consequences worth stating plainly

**Agents are not the only problem.** Ordinary automation (scripts, runbooks, robotic process automation) can cause the same harm. The control plane is built for agents because their next step is decided at run time from content an attacker may control. Deterministic automation with a fixed, reviewed path can often stay under existing change control.

**Autonomy is a dial per action, not per agent.** One agent can read freely, draft changes for review, and be refused outright on a third action. The tiers in Section 4 apply to each tool call, and the agent's overall ceiling is the highest class among the tools it can reach (P1).

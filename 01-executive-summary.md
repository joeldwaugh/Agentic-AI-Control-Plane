# 1. Executive summary

## The problem

AI agents are software that use a large language model (LLM) to decide which steps to take and which tools to call. They are useful because they act. That is also what makes them risky. An agent that reads a poisoned web page or ticket can be talked into doing something its owner never intended. The OWASP Top 10 for Agentic Applications ranks this first ("Agent Goal Hijack") and notes that the model "cannot reliably distinguish instructions from related content" [S14]. MITRE ATLAS now lists dozens of agent-specific techniques and documented case studies, including data exfiltration through tools exposed over the Model Context Protocol (MCP) [S18].

Most organizations already have agents arriving from three directions at once: features inside software-as-a-service (SaaS) products, agents built by internal teams, and agents in security tools themselves. Each brings its own permissions and logs. Nobody sees the whole picture, and nothing ties an agent's action to the consequence it could cause.

## The answer in one page

An **agentic AI control plane** is the shared layer that every agent action passes through before it touches a real system. It does five things:

1. **Knows who is acting.** Every agent has its own identity, an accountable human owner, and when it acts for a person, a record of whose authority it is using (Section 7).
2. **Knows what an action could cause.** Every target system and tool is assigned a consequence class, from "read-only information" up to "life safety." The highest class an agent can reach sets its controls (Section 4).
3. **Decides with deterministic policy, not the model.** The model proposes. A policy engine that the model cannot rewrite decides whether the call is allowed, needs a human, or is refused (Sections 3 and 7).
4. **Tells agents where to look.** A knowledge graph maps questions to the right tool and to standard frameworks, so agents stop guessing which system holds the answer (Section 5).
5. **Records everything in standard formats.** Agent activity is logged with OpenTelemetry and the Open Cybersecurity Schema Framework (OCSF), following the CoSAI telemetry draft, so the security operations center (SOC) can detect misuse and auditors can reconstruct events (Section 6).

## Life safety is the high-water mark

The architecture is calibrated against the hardest case: an agent working near systems where a wrong action could injure or kill someone, such as a safety instrumented system, a fire alarm panel, a medical device, or an industrial robot cell. In that class:

- Agents may observe, explain and recommend. They never actuate.
- Any physical change is made by a qualified person through the safety system's own engineered interface, with a second qualified person approving.
- The safety system stays independent of the AI system. There is no network path from the agent to the safety function, and that is enforced by network architecture, not only by policy.

This follows the direction of joint government guidance on AI in operational technology (OT), which calls for human oversight of critical decisions and fail-safe mechanisms [S23], and the long-standing functional safety principle that safety functions stay independent of the systems they protect [S24][S25]. Lower consequence classes inherit a subset of these controls (Section 4). Designing down from the top is simpler and safer than bolting safety on later.

## What changes for the business

- Teams can use agents broadly for reading, analysis and drafting from the first phase, because those uses carry low consequence and need little ceremony.
- Agents that change production systems wait until the control plane can enforce, observe and reverse what they do. The roadmap (Section 10) ties each increase in autonomy to evidence that the controls work.
- The same telemetry serves security, cost management, quality and audit. It is collected once.

## The example company

The paper uses **Quillmarren Group**, a fictional company with business units in logistics, health services, energy and retail payments. It has the usual mix of corporate IT, two public clouds, SaaS, and OT at plants, warehouses and clinics. Section 3 describes it. Nothing in it describes a real organization.

## Decisions to make first

| Decision | Why it comes first | Section |
|---|---|---|
| Adopt the consequence classes and the highest-class-wins rule | Every other control is sized from them | 4 |
| Name an accountable owner for the control plane and for each business unit's agent portfolio | Agents without an owner cannot be governed or switched off | 8 |
| Require all agent tool calls in scope to pass through the control plane's enforcement point | Controls you do not sit in the path of are advisory only | 3, 7 |
| Fund telemetry before autonomy | You cannot raise autonomy for what you cannot see | 6, 10 |
| Confirm that no agent gets a write path to a life-safety system | This is the one rule with no exception process | 4 |

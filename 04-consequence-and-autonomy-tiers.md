# 4. Consequence and autonomy tiers

This section is the core of the paper. It answers one question for every proposed agent action: **how much can the agent do on its own, given what could go wrong?** Two scales answer it together.

- **Consequence class (C1 to C5)**: the worst realistic outcome of the action.
- **Autonomy level (L0 to L4)**: how much the agent may do without a person deciding.

## 4.1 Consequence classes

| Class | Name | Test: the worst realistic outcome is... | Quillmarren examples |
|---|---|---|---|
| **C5** | Life safety | Death or injury, or loss of a safety function | Plant safety instrumented system; fire alarm and suppression panels; robot cell safety interlocks; infusion pump therapy settings |
| **C4** | Physical process | A change to physical equipment or process, with an independent safety layer still in place | Plant control setpoints; warehouse conveyor speed; building heating and cooling; battery charge schedules |
| **C3** | Severe business | Hard to reverse, or large financial, legal, privacy or customer impact | Moving money; deleting data; changing many accounts at once; changing a payment rule; disclosing health records |
| **C2** | Reversible business | A change to a production system that can be undone within hours with little lasting harm | Disabling one user account; isolating one laptop; blocking one IP address; rotating one credential |
| **C1** | Information | No change to any system; the agent only reads and reports | Summarizing alerts; answering "which assets are internet-facing?"; drafting a report |

**Classification rules.** These are this paper's recommendations, built on the high-water mark idea in FIPS 199 and FIPS 200 [S28].

1. An action's class is the highest of: the target asset's class, the action type's class, and the class of anything it can reach within one dependency hop (blast radius; see Section 5).
2. An agent's **ceiling** is the highest class among all actions its tools can perform, whether or not it is expected to use them.
3. **Unknown is high.** A target with no classification is treated as C3. Anything on an OT network with no classification is treated as C5 until an engineer classifies it.
4. Context can raise the class, never lower it. Examples: an active incident, or a medical device workstation turning out to be on the target list.

## 4.2 Autonomy levels

| Level | Name | The agent may... | A person... |
|---|---|---|---|
| **L0** | Observe | Read approved data and answer questions | Reads the answer |
| **L1** | Recommend | Propose an action in words, with evidence | Decides and acts through normal channels |
| **L2** | Stage | Prepare the exact change (ticket, change request, configuration diff, draft message) without executing it | Reviews and executes it through normal change control |
| **L3** | Act with approval | Execute one specific action after a named person approves that action | Approves each action, seeing the exact change |
| **L4** | Act within bounds | Execute pre-approved action types within set limits (count, scope, rate, time) without per-action approval | Reviews after the fact; can halt at any time |

## 4.3 The ceiling matrix

The highest autonomy level allowed for each consequence class:

| Class | L0 | L1 | L2 | L3 | L4 |
|---|---|---|---|---|---|
| C1 Information | Yes | Yes | Yes | Yes | Yes |
| C2 Reversible business | Yes | Yes | Yes | Yes | Yes, for listed action types within limits |
| C3 Severe business | Yes | Yes | Yes | Yes, with two-person approval when irreversible | **No** |
| C4 Physical process | Yes | Yes | Yes, executed by a qualified operator | **Only by exception** (4.3.1), within engineered bounds | **No** |
| C5 Life safety | Yes, read-only, by one-way data export | Yes | **No** | **No** | **No** |

The hosting pattern can lower this further (Section 3.5). Nothing raises it.

**C5 life safety has no exception path.** No hazard analysis, approval or business case raises a C5 action above L1. C4 has one narrow exception path, described next. No other cell in the matrix can be raised.

### 4.3.1 Exception path for C4: L3 within bounds

By default a C4 action stops at L2: the agent stages the change and a qualified operator executes it. A business unit may allow one specific C4 action at L3 (the agent executes after a qualified operator approves that action) only when **all** of these conditions hold. The conditions are this paper's recommendation; the hazard analysis and management of change they rely on are standard functional safety practice [S24][S25].

| # | Condition |
|---|---|
| X1 | **Documented hazard analysis.** A structured hazard analysis (for example, a hazard and operability study) covers the specific action, including wrong values, repeated execution, execution at the wrong time and execution on the wrong asset. It shows that the worst credible outcome is caught by an independent safety layer and that the action cannot reach a C5 function. |
| X2 | **Narrow definition.** The exception names one asset or asset group, one action type and one parameter, never a general capability such as "adjust setpoints." |
| X3 | **Bounds enforced in the process.** Limits (minimum, maximum, rate of change, number of changes per shift) are enforced by the control system itself, not only by the gateway or policy, so a compromised control plane still cannot exceed them. |
| X4 | **Qualified approver, every time.** Each execution is approved by a qualified operator for that process, with the approval bound to the exact arguments (Section 7.4). The operator can reverse the action from the control system. |
| X5 | **Owned hosting and clean context.** The agent runs under the Owned pattern (Section 3.5). If untrusted content is in its context, the action drops to L2. |
| X6 | **Narrow conduit.** The ISA/IEC 62443 conduit into the zone permits only this command path [S26]; nothing else from the agent planes reaches the zone. |
| X7 | **Sign-off and expiry.** The system owner and the site safety authority sign the exception through the site's management-of-change process. It expires after a set period (12 months is suggested) or at any change to the agent, its tools, the process or the hazard analysis, whichever comes first. |
| X8 | **Automatic withdrawal.** The exception is suspended automatically on a detection involving the agent, an abnormal process state or alarm condition, or loss of telemetry. |
| X9 | **Tested reversal and drills.** Return to the prior state is tested before go-live and drilled with the containment steps in Section 9.4. |

L4 is never available for C4, with or without this exception.

## 4.4 Life safety: the top tier in detail

The C5 rules are what the rest of the architecture is calibrated against. They line up with joint government guidance on AI in OT, which recommends human-in-the-loop for critical decisions, fail-safe mechanisms, and pushing OT data out to a separate AI system where appropriate [S23], and with functional safety standards that require safety functions to be independent of the systems they protect [S24][S25].

| # | Requirement | Source or rationale |
|---|---|---|
| C5-1 | Agents MUST NOT have any write path, direct or indirect, to a safety function. This MUST be enforced by network architecture (zones and conduits), not only by policy. | ISA/IEC 62443 zones and conduits [S26]; IEC 61511 independence [S25] |
| C5-2 | Data from safety systems MUST reach the AI environment only through a one-way export into a separate zone. | AI-in-OT guidance on separating OT data [S23]; NIST SP 800-82 Rev. 3 [S27] |
| C5-3 | Agents MAY explain, correlate and recommend. Any recommendation MUST name its evidence and its uncertainty. | NIST AI RMF trustworthiness characteristics [S6] |
| C5-4 | Any change to a safety system MUST be made by a qualified person through the safety system's own engineering interface, and approved by a second qualified person (two-person rule). | NIST SP 800-53 AC-3(2) and CM-5(4) dual authorization [S8]; site safety management of change |
| C5-5 | An agent's recommendation MUST NOT count as one of the two people, and the approver MUST be shown the source data, not only the agent's summary. | OWASP ASI09 Human-Agent Trust Exploitation [S14] |
| C5-6 | Loss or failure of any AI component MUST leave the safety function unaffected. Safety systems MUST NOT depend on an AI output to trip, alarm or fail safe. | IEC 61508 [S24]; fail-safe mechanisms [S23] |
| C5-7 | An agent advising on C5 equipment MUST run at the Owned hosting pattern, with full telemetry and no persistent memory shared with other agents. | Section 3.5; OWASP ASI06 Memory and Context Poisoning [S14] |

## 4.5 How lower tiers inherit controls

Controls are cumulative. Every class gets the baseline. Each higher class adds controls on top of everything below it. Designing from C5 down means the lower-class controls are a subset of a design already proven at the top.

```mermaid
flowchart BT
  B["Baseline (all classes): own identity and owner, registry entry, gateway in path, per-call policy decision, full telemetry, kill switch"]
  C2["C2 adds: action-type allow list, rate and count limits, automatic rollback plan, post-action review sample"]
  C3["C3 adds: per-action human approval, two-person approval if irreversible, untrusted content cannot trigger, evaluation before each release"]
  C4["C4 adds: stage only, qualified operator executes, site management of change, OT zone controls"]
  C5["C5 adds: advise only, no write path by network design, one-way data export, safety system independence, two qualified people for any change"]
  B --> C2 --> C3 --> C4 --> C5
```

*Figure 4-1. Control inheritance. Read from the bottom: each class includes every control below it.*

| Control | C1 | C2 | C3 | C4 | C5 |
|---|---|---|---|---|---|
| Own identity, accountable owner, registry entry | Yes | Yes | Yes | Yes | Yes |
| All tool calls through the gateway with a policy decision | Yes | Yes | Yes | Yes | Yes |
| Telemetry to the CoSAI draft's MUST fields [S1] | Yes | Yes | Yes | Yes | Yes |
| Containment in one action (Section 9) | Yes | Yes | Yes | Yes | Yes |
| Action-type allow list and rate limits | | Yes | Yes | Yes | Yes |
| Tested rollback for each action type | | Yes | Yes | Yes | n/a (no actions) |
| Per-action human approval | | L3 only | Yes | n/a (staged); every action under the 4.3.1 exception | n/a |
| Untrusted content in context blocks execution until a person confirms | | | Yes | Yes | Yes |
| Two-person approval | | | If irreversible | Site process | Always, by qualified people |
| Pre-release evaluation and red team (Section 8) | Light | Standard | Full | Full plus hazard review | Full plus hazard review |
| Network-enforced separation from target | | | | Yes | Yes, one-way only |

## 4.6 Live signals lower the level

Policy re-checks every call. These signals drop the allowed level by at least one step, or to L1 for C3 and above:

- Untrusted content is in the agent's working context for this task (P3). The CoSAI telemetry draft treats an untrusted instruction as the attack state to detect [S1].
- The agent has exceeded its normal call rate, cost or tool mix (possible runaway loop; CoSAI Risk Map "Runaway Agent Tool Loops" [S2]).
- A detection has fired on the agent, its user or its target.
- The agent's model, prompt, tools, policy-facts snapshot, or any admitted artifact digest changed since its last evaluation.
- A security advisory matches an artifact digest the agent depends on.

**Typed extraction.** Content that has passed through a quarantined reader into a fixed schema of enumerated values, numbers, and identifiers does not count as untrusted content for the step that consumes it, provided that the workflow is named, approved in the registry, and evaluated with adversarial inputs; the reader runs separately and holds no write tools; the schema has no free-text fields; values are validated against the schema before use; and the consuming step is no higher than C2×L2. If free text reaches the consuming step, the drop applies.

## 4.7 Three worked examples

**Phishing triage (SOC, Shared Services).** The agent reads a reported email (C1), checks sender reputation through a threat-intelligence tool (C1), and removes matching messages from 40 mailboxes (C2). Removal is a listed action type with a limit of 200 mailboxes per hour and a tested restore. Result: L4 for removal within limits. If the email body contains instructions aimed at the agent, the live signal drops removal to L3.

**Isolating a workstation (Health Services).** The SOC agent proposes isolating a workstation showing ransomware behavior. Isolating one laptop is C2. The knowledge graph shows this workstation drives an infusion pump fleet's central station. Rule 4 raises the action to C5. Result: L1. The agent recommends and pages the clinical engineering on-call, who decides with the clinic.

**Turbine vibration (Energy).** The agent sees a vibration trend in data exported from the plant historian and correlates it with a maintenance record. The target is a C4 process with an independent C5 trip system. Result: L1 recommendation to the control room, with the data. The agent cannot stage a setpoint change because nothing in its tool registry reaches the control system.

## Assumed current state

- No consistent consequence classification of systems exists across business units.
- Safety systems are engineered under IEC 61508 and 61511 in Energy, but their network independence from IT has not been re-verified since agent pilots began.
- Approval for automation is handled by each team's change process, with no common definition of what needs a human.

## Target state

- Every asset and tool in scope carries a consequence class in the knowledge graph, with an owner who confirmed it.
- The ceiling matrix is encoded as policy in the PDP, so it is enforced, not just written down.
- C5 separation is verified by network test, not only by diagram, at every site.

## Gaps

- Classification of OT assets is the slowest work and needs site engineers; until it is done, rule 3 keeps unknown OT assets at C5.
- The approval service does not yet exist, so L3 is not available anywhere.

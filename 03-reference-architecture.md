# 3. Reference architecture

## 3.1 The example company

**Quillmarren Group** (fictional) is a diversified company with four business units and a shared services group:

| Business unit | What it runs | Systems that matter here |
|---|---|---|
| Logistics | Regional warehouses and a delivery fleet | Warehouse management, automated sortation and robot cells, fleet telematics |
| Health Services | Outpatient clinics and home care | Electronic health records, connected infusion pumps and monitors, scheduling |
| Energy | Solar and battery storage sites and one small gas-fired plant | Plant control systems, a safety instrumented system (SIS), grid interconnection |
| Retail and Payments | Stores, e-commerce and a payments arm | Point of sale, card processing, customer data |
| Shared Services | Corporate IT, security operations, two public clouds, many SaaS applications | Identity provider, security tooling, ticketing, collaboration |

That mix matters. Each unit has at least one system where an agent's mistake could cause physical harm (robot cells, infusion pumps, the plant SIS, building fire systems) next to many where the worst case is a bad report. One architecture has to cover both.

## 3.2 Planes

The architecture separates five planes. A plane is a group of components with one job and one set of owners.

```mermaid
flowchart TB
  subgraph EXP["Interaction plane"]
    U["People: analysts, engineers, approvers"]
    CH["Chat, tickets, SOC console"]
  end
  subgraph RUN["Agent runtime plane"]
    AG["Agents and orchestrators"]
    MG["Model gateway"]
  end
  subgraph CTL["Control plane"]
    REG["Agent and tool registry"]
    DEL["Delegation service"]
    PDP["Policy decision point"]
    APR["Approval service"]
    KG["Knowledge graph and router"]
    KILL["Containment controller"]
  end
  subgraph TOOL["Tool plane"]
    GW["Tool gateway (enforcement point)"]
    MCP["MCP servers and connectors"]
    SYS["Enterprise systems"]
  end
  subgraph OBS["Observability and evidence plane"]
    TP["Telemetry pipeline"]
    SIEM["SIEM and detection"]
    EV["Write-once evidence store"]
  end
  subgraph SAFE["Safety zone (separate conduit)"]
    SIS["Safety systems"]
  end
  U --> CH --> AG
  AG --> MG
  AG -->|"every tool call"| GW
  GW --> PDP
  PDP --> REG
  PDP --> APR
  AG --> KG
  DEL --> GW
  GW --> MCP --> SYS
  SIS -. "one-way data export" .-> TP
  AG --> TP
  GW --> TP
  PDP --> TP
  TP --> SIEM
  TP --> EV
  KILL --> DEL
  KILL --> GW
```

*Figure 3-1. Planes and main flows. The safety zone sends data out; nothing in the agent planes has a path in.*

| Plane | Job | Main owner |
|---|---|---|
| Interaction | Where people ask agents for work and approve or reject proposed actions | Business units |
| Agent runtime | Where agents plan and call models | Platform engineering; vendors for embedded agents |
| Control | Identity, policy, approvals, routing, containment | Control plane team (security and platform jointly) |
| Tool | The only path from an agent to a system that can change state | System owners, behind the gateway |
| Observability and evidence | Telemetry, detection, investigation, audit evidence | Security operations; audit has read access |

## 3.3 Components

| Component | What it does | Why it exists |
|---|---|---|
| **Agent and tool registry** | Inventory of every approved agent and tool: owner, purpose, model, version, consequence ceiling, autonomy level, evaluation results, status. For each model, adapter, package, and tool server it also records the artifact digest, provenance level, admission decision, and the update lane used | You cannot govern or switch off what you have not listed. CoSAI Risk Map control "Agent Inventory Management" [S2] |
| **Admission controller** | Fetches third-party models, adapters, packages, and tool servers by digest, inspects them in an isolated quarantine, and promotes them to the registry only when admission policy allows | Pinning and attestation confirm that an artifact is the approved one. They do not show it was clean when approved (Appendix C) |
| **Delegation service** | Issues short-lived, audience-bound tokens for each tool call, exchanging the user's and agent's identities rather than passing tokens through. Multi-hop chains nest the `act` claim, shrink scope, and bind the THREAD workflow ID | MCP forbids token passthrough [S16][S17]; OAuth token exchange [S30]; [thread-spec.md](thread-spec.md) |
| **Policy decision point (PDP)** | Evaluates each proposed call against the agent's registry entry, the target's consequence class, the user's rights and live risk signals; returns allow, deny or "needs approval" | Zero trust policy engine [S9] |
| **Tool gateway** | The policy enforcement point (PEP). All in-scope tool calls pass through it. It validates arguments, applies rate and cost limits, calls the PDP, and logs the decision | Without a single enforcement point, policy is advisory |
| **Approval service** | Presents a proposed action to the right human(s) with a plain summary, the exact change, and its consequence class; records the decision | ATLAS mitigation "Human In-the-Loop for AI Agent Actions" (AML.M0029) [S18]; EU AI Act Art. 14 human oversight [S33] |
| **Knowledge graph and router** | Tells an agent which tool answers a question and how to call it, and links tools, assets and frameworks | Section 5 |
| **Model gateway** | Single route to approved models; applies content filters, logs prompts and responses by hash, meters cost | OWASP "Unbounded Consumption" [S15]; CoSAI Risk Map "Economic Denial of Wallet" [S2] |
| **Containment controller** | Revokes an agent's tokens, disables its registry entry, and blocks it at the gateway in one action | OWASP ASI10 Rogue Agents [S14] |
| **Telemetry pipeline** | Collects OpenTelemetry traces and converts security events to OCSF | Section 6 |
| **Write-once evidence store** | Keeps decisions, approvals and key telemetry where no agent or administrator can alter them during the retention period | NIST SP 800-53 AU-9 and AU-10 [S8] |

## 3.4 Trust boundaries

Data and control cross between parties that should not fully trust each other at the points below. Each crossing needs a named control.

| Boundary | Crossing | Main risk | Primary control |
|---|---|---|---|
| Person to agent | Requests and approvals | Approver is misled by a confident summary (OWASP ASI09) | Approval screens show the raw change and its class, not only the agent's summary |
| Content to agent | Email, tickets, web pages, files, tool results | Indirect prompt injection (ASI01, LLM01:2026) | Untrusted-content tagging; untrusted content cannot authorize a higher-class call (P3) |
| Agent to model | Prompts and responses | Data leakage, cost abuse | Model gateway, data classification, metering |
| Agent to agent | Delegated tasks and messages | Spoofed or manipulated messages (ASI07) | Mutual authentication; the receiving agent re-checks policy on its own identity |
| Agent to tool gateway | Every tool call | Over-privileged or forged calls (ASI02, ASI03) | Delegation tokens, PDP decision per call |
| Gateway to tool server | Calls to MCP servers and APIs | Poisoned or impostor tools (ASI04) | Tool registry with pinned digests and verified provenance; audience-bound tokens |
| Upstream source to registry | Models, adapters, packages, tool servers | Compromised or backdoored artifacts (ASI04) | Digest pinning, provenance checks, quarantined ingestion, admission policy (Appendix C) |
| Organization to vendor platform | Embedded SaaS agents | Actions the organization cannot block in-line | Configuration baselines, vendor logs into the SIEM, autonomy cap (P6) |
| IT to OT, and OT to safety zone | Industrial networks | Agent reaches a control or safety function | ISA/IEC 62443 zones and conduits [S26]; one-way export from the safety zone |

## 3.5 Hosting patterns and the autonomy cap

Where an agent runs decides which controls the organization can actually enforce (P6).

| Pattern | Example at Quillmarren | Can the organization block a single action in-line? | Highest autonomy level allowed (Section 4) |
|---|---|---|---|
| **Owned**: agent runs on the company's platform and calls tools only through the gateway | SOC triage agent | Yes | Up to L4, subject to class |
| **Connected**: agent runs in a vendor platform but reaches company tools through the gateway | A SaaS assistant calling an internal MCP server | Yes, for calls into company tools; no, for actions inside the vendor platform | L3 for calls through the gateway; L1 for actions inside the vendor platform |
| **Embedded**: agent and its actions live entirely inside a vendor platform | A productivity suite's built-in agent | No. Configure, restrict and monitor only | L1 unless the vendor offers an enforceable approval step the organization controls |

This is a recommendation of this paper, derived from the zero trust requirement that access decisions be enforced at a policy enforcement point in the request path [S9].

## Assumed current state

- Several SaaS products already include agent features, switched on by default in some units.
- Security operations uses automation playbooks but no LLM agents in production.
- Each cloud and SaaS product has its own logs and permission model; there is no common agent inventory.
- OT networks are segmented from IT, but segmentation quality varies by site.

## Target state

- All owned and connected agents call tools only through the tool gateway.
- Embedded agents are inventoried, configured to a baseline, and capped at L1 unless an enforceable approval step exists.
- Safety zones export data one way and accept no inbound connection from any agent plane.

## Gaps

- No enforcement point exists yet for tool calls.
- No single inventory of agents, their owners or their reach.
- OT zone and conduit documentation is incomplete at some sites, so the reach of a proposed agent cannot always be proven.

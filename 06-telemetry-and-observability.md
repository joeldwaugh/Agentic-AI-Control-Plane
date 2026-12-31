# 6. Telemetry and observability

## 6.1 Why agent telemetry is different

Traditional logs show which account called which API. For an agent, that is not enough to investigate anything. A responder needs the request the agent received, the content it read, which tools it saw, what it decided to call and with which arguments, what policy decided, who approved, and what came back. The CoSAI telemetry draft is built around this need and states six principles: detection first; evidence sets the tier; untrusted instruction is the attack state; the agent might be lying; a missing verdict is not an allow; record your boundary, not their internals [S1].

Two of those principles shape this architecture directly:

- **The agent might be lying.** An agent's own account of why it acted is self-reported and can be manipulated. Authoritative records come from the gateway, the PDP and the tool server, not from the agent.
- **A missing verdict is not an allow.** If a guardrail or policy check produced no record, treat that as a failure to investigate, not as a pass.

## 6.2 Formats

| Need | Standard | How it is used here |
|---|---|---|
| Traces of agent work | OpenTelemetry semantic conventions for generative AI [S21] | Agent invocation and tool execution spans (operation names such as `invoke_agent` and `execute_tool`), with attributes such as `gen_ai.agent.id`, `gen_ai.tool.name`, `gen_ai.tool.call.id` and `gen_ai.conversation.id`. THREAD Run ID adds `gen_ai.run.id` on `invoke_agent`, `execute_tool`, MCP, and A2A spans. That name tracks the CoSAI/OTel ask (open-telemetry/semantic-conventions-genai, CoSAI #739 ask 5) and may be renamed if upstream picks another name. Custom fields use the `thread.*` namespace. These conventions are still marked Development, so pin the version used |
| Security events | OCSF 1.9.0 [S22] | API Activity (6003) for tool calls, Authentication (3002) and Authorize Session (3003) for agent sign-in and token issue, Account Change (3001) for changes agents make to accounts, Detection Finding (2004) for alerts. OCSF 1.9.0 also defines AI Agent and AI Model objects and an AI Operation profile, which carry agent and model identity on any event |
| Which fields matter for detection | CoSAI telemetry draft v0.6 [S1] | Field catalog with MUST, SHOULD and MAY tiers, a conformance statement, sampling rules and content hashing |
| Response playbooks | OASIS CACAO v2.0 [S35] | Machine-readable playbooks for containment (Section 9) |

## 6.3 What every in-scope agent must emit

This list applies the CoSAI draft's field catalog [S1] to the architecture in Section 3. Field names in quotes are the draft's.

| Record | Emitted by | Notes |
|---|---|---|
| Stable identifiers for agent, session, conversation, trace, and THREAD Run ID (`gen_ai.run.id`) | Gateway and agent runtime | Conversation and workflow are many-to-many. The trusted workflow ID comes from the signed token. Baggage and MCP `params._meta` carry it only for correlation. If baggage disagrees with the token, production denies the call. Dev and test flag the mismatch on the audit record and as a span event |
| Model identity and version | Model gateway | Lets an investigation tie behavior to a model change |
| Content trust labels and content hashes for inputs | Agent runtime and gateway | Marks which context was untrusted (P3). The draft requires a content hash on every content-bearing field and a declared hashing scheme |
| "Tool Call I/O", "Tool Name", "Tool Execution ID" | Tool gateway and tool server | Full arguments and outputs of each call, or their hashes where policy limits raw content |
| "Tool Definition Digest" | Tool gateway | Hash of the complete tool definition the agent saw, compared with the approved version in the registry. Catches tool poisoning and silent tool changes |
| "Model Provenance / Signing / Hash" | Admission controller | Digest, provenance, and signing evidence for each admitted model, adapter, package, and tool server |
| "Output Egress Destination" | Network layer | Destination of outbound traffic from admitted components, compared with the egress allowlist |
| "MCP Server Identity & Primitive" | Tool gateway | Which server, which version, which transport |
| "Authorization Decision Record" | PDP and gateway | Decision, reason, rule and deciding authority for every call |
| "Human Approval / Elicitation Event" | Approval service | Who approved, verified by the identity provider, and whether the approval covered the exact arguments executed. The draft tiers this SHOULD; the draft also says a SHOULD field binds like a MUST for any deployment that runs the modality it serves. Here it is required for every L3 action |
| "Mediation Coverage & Bypass Path" | Gateway | Whether a call went through the enforcement point. A call that reached a tool without a gateway record is itself an alert |
| Delegation records | Delegation service | Whose authority the agent used (Section 7) |
| Cost and token counts | Model gateway | Feeds cost management and runaway-loop detection |

**Sampling.** Security-relevant events (guardrail verdicts, refusals, tool errors, authorization denials, capability changes, and per-invocation tool activity) are never head-sampled, as the CoSAI draft requires [S1]. Lower-value spans can be sampled. The sampling configuration in force is itself logged.

**Conformance statement.** Each agent's registry entry links to a conformance statement in the form the CoSAI draft describes: which required fields it emits, which do not apply and why, the sampling setup, and the hashing scheme [S1].

## 6.4 Where telemetry goes

```mermaid
flowchart LR
  AR["Agent runtime (OTel)"] --> P["Telemetry pipeline"]
  GW["Tool gateway"] --> P
  PDP["Policy decision point"] --> P
  APR["Approval service"] --> P
  MG["Model gateway"] --> P
  V["Vendor platform logs (embedded agents)"] --> P
  P -->|"OCSF security events"| SIEM["SIEM and detections"]
  P -->|"decisions, approvals, hashes"| EV["Write-once evidence store"]
  P -->|"cost and quality metrics"| OPS["Cost and quality dashboards"]
  KG["Knowledge graph"] -. "telemetry coverage per asset" .-> SIEM
```

*Figure 6-1. One pipeline, several consumers (P9).*

The same records serve four teams:

| Consumer | Uses |
|---|---|
| Security operations | Detection, investigation, containment (Section 9) |
| Platform and cost owners | Spend per agent, per model and per business unit; runaway-loop alerts |
| AI quality owners | Error rates, refusal rates, drift between evaluation and production behavior |
| Audit and assurance | Evidence that controls operated: approvals, denials, containment tests (Section 8) |

## 6.5 Coverage is a first-class signal

The knowledge graph records telemetry coverage for each asset and each agent (Section 5). That supports two checks the SOC runs continuously:

- **Expected but missing.** An agent that should produce gateway records for every tool call but produced none in an hour, while its runtime shows activity, is either broken or bypassing the gateway.
- **Blind spots by consequence.** A list of C3 to C5 assets with low telemetry coverage, ranked by class. This list drives logging investment.

## 6.6 Privacy and retention

Prompts and tool outputs can contain personal, health or payment data. The CoSAI draft makes content hashing mandatory and leaves raw-content retention to deployment policy [S1]. This paper recommends:

- Hashes always; raw content only for C3 and above, held in the evidence store with access limited to investigators.
- Retention set by the strictest legal or contractual rule that applies to the business unit's data (for example, health or payment rules), decided with legal counsel.
- Redaction at the pipeline, before data reaches general-purpose dashboards.

## Assumed current state

- The SIEM ingests cloud, identity and endpoint logs, but nothing from agents.
- Vendor SaaS agent logs vary in detail; some products expose no per-action log.
- No pipeline converts AI traces to OCSF.

## Target state

- Every owned and connected agent emits the records in 6.3 and has a conformance statement.
- Embedded agents feed whatever logs the vendor provides, and gaps are recorded as risk.
- Coverage checks run continuously and feed the roadmap.

## Gaps

- The CoSAI draft and the OpenTelemetry GenAI conventions are both still changing. Pin versions and plan for field changes.
- Some vendors cannot produce tool-level records; those agents stay capped (Section 3.5).

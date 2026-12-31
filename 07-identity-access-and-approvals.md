# 7. Identity, access and approvals for agents

## 7.1 Three identities in every action

Every agent action involves up to three identities, and the control plane must know all three:

| Identity | Question it answers | How it is established |
|---|---|---|
| **The agent** | Which piece of software is acting? | A workload identity issued to that agent instance, for example a SPIFFE ID [S39] or a cloud-managed identity. Never a shared service account or a person's credentials |
| **The principal** | On whose authority? | The signed-in user who asked, or for scheduled work, the accountable owner in the registry |
| **The owner** | Who answers for this agent? | A named person in the registry, with a named deputy |

Wardthread proofs that identity at every hop. The gateway verifies a SPIFFE-style JWT-SVID (or an equivalent signed workload credential) before the PDP sees the call. A registry flag is not proof. Optional host attestation (TPM, Keylime, RATS) can deny issuance when the verdict is failed, missing, or stale. The THREAD Run ID specification is [thread-spec.md](thread-spec.md).

The NIST National Cybersecurity Center of Excellence (NCCoE) concept paper on software and AI agent identity frames the same problem and lists the standards in play: MCP, OAuth 2.0 and 2.1, OpenID Connect, SPIFFE/SPIRE, SCIM and Next Generation Access Control [S13]. The NCCoE project is still at an early stage, so this architecture uses established standards underneath and keeps record formats easy to change.

Tool servers and model runtimes follow the same rule. Each has its own workload identity, and credentials reach them through the gateway or a broker so that a compromised component cannot read or mint other credentials.

## 7.2 Delegation without token passthrough

When an agent acts for a user, it must not reuse the user's token. The MCP specification forbids token passthrough: an MCP server must only accept tokens issued for itself, and must obtain a separate token for any upstream call [S16][S17].

The delegation service does this with OAuth 2.0 Token Exchange [S30]:

```mermaid
sequenceDiagram
  participant U as User
  participant A as Agent
  participant D as Delegation service
  participant GW as Tool gateway
  participant T as Tool server
  U->>A: Request (user token, audience = agent)
  A->>D: Exchange: user token + agent identity, for tool T, scope S
  D->>D: Check registry: agent allowed T and S? user allowed S?
  D-->>A: Short-lived token: subject = user, actor = agent, audience = T, scope = S
  A->>GW: Tool call with that token
  GW->>T: Call (token audience checked by T)
```

*Figure 7-1. Delegation. The issued token names both the user (subject) and the agent (the "act" actor claim in RFC 8693), is bound to one audience with a resource indicator [S31], and carries only the scope this task needs.*

Rules:

1. **Scope is the intersection.** The agent gets no more than the user could do, and no more than the registry allows the agent to do. Whichever is narrower wins.
2. **Short-lived.** Tokens last minutes, not hours, and are tied to one task.
3. **Narrow at every hop.** When one agent hands work to another, the second token's scope must be equal to or smaller than the first. Scope never widens down a chain. Nested `act` claims record the actor chain. The THREAD Run ID is bound into every token as the provisional claim `thread.run_id` and MUST stay the same across hops. Parent scopes come from the previous grant, not from a copy of the current request. The default maximum delegation depth is 8, and that limit is configurable. This addresses "Agent Delegation Chain Opacity" and "Agentic Delegation Confused Deputy" in the CoSAI Risk Map [S2].
4. **No standing secrets in agents.** Agents hold no long-lived API keys. ATLAS documents attackers harvesting credentials from agent configurations and tools (AML.T0083, AML.T0098) [S18].

## 7.3 Authorization at run time

The PDP evaluates every tool call. The THREAD Run ID profile is part of that input and of gateway config. The default is `production`: missing THREAD Run ID fields are denied, and a baggage value that disagrees with the token is denied. A `dev` or `test` profile flags that mismatch and does not authorize anything from baggage. A `legacy` or `test` profile may accept older PDP inputs that have no THREAD Run ID fields. Inputs:

| Input | From |
|---|---|
| Agent identity, version, autonomy level, consequence ceiling, evaluation status | Registry |
| Principal and their entitlements | Identity provider |
| Tool, action type, arguments | Gateway |
| Target asset class and blast radius | Pinned policy-facts snapshot of the knowledge graph |
| Admitted artifact digests and admission status | Registry |
| Live signals: untrusted content in context, rate, cost, active detections | Gateway and SIEM |

NIST SP 800-207 grants access to each resource per session and has a policy decision point evaluate each request before an enforcement point lets it through [S9]. Applied to agents, every tool call is its own authorization event, and the decision considers the delegation (whose authority, through which agents) as well as the specific parameters of the request. The MCP authorization rules on token audience and no passthrough make the same point at the protocol level [S16]. Treating the model's output as an untrusted request is principle P3 applied to access control. A practical build order is per-call authorization at the gateway first, then token exchange at every hop, then policies that read the full delegation chain; this order is this paper's recommendation.

Output: **allow**, **deny**, or **needs approval** (with the approval type). The decision and its reason are logged (Section 6). Policies are written as code, versioned, tested, and changed through review (P10). This follows the zero trust split between policy decision and enforcement in NIST SP 800-207 [S9] and the Identity and Applications and Workloads pillars of the CISA Zero Trust Maturity Model [S10].

**Policy-consumed graph facts.** The PDP reads graph facts only from a pinned, reviewed snapshot identified by its hash. The snapshot hash is part of the release record and is logged with each decision. A change to any fact in the snapshot is a proposal until it has passed diff review and a regression gate and has been approved by a person other than the proposer. If the snapshot is missing or its hash does not match the release record, the PDP denies the call.

**Runtime integrity as a policy input.** For owned agents with a C3 ceiling or higher, the PDP can also require evidence that the agent is running the approved code on an approved host. The IETF Remote ATtestation procedureS (RATS) architecture defines the roles: the agent's host is the attester, a verifier appraises its evidence, and the PDP is the relying party that uses the result [S29]. Attestation shows what is running. It does not show what the agent did, so it adds to telemetry and never replaces it. It also does not show that the approved code was clean. RATS compares evidence with reference values [S29], and a compromised artifact that was approved will match its reference value. Reference values therefore come only from artifacts that passed admission (5.6), and attested components still run with egress limits and independent telemetry.

| ID | Requirement | Basis |
|---|---|---|
| SC-R1 | The PDP MUST read graph facts only from the pinned policy-facts snapshot named in the release record | Proofing Framework §10.1 |
| SC-R2 | A change to a policy-consumed fact MUST be approved by a person other than the proposer | Proofing Framework §10.2 |
| SC-R3 | Third-party artifacts MUST be admitted by digest through the admission controller | Appendix C |
| SC-R4 | Admitted components MUST run behind a deny-by-default egress allowlist | NIST SP 800-53 SC-7(5) [S8] |

## 7.4 Human approval that means something

An approval step is only a control if the approver can actually catch a bad action. The OWASP Agentic Top 10 lists "Human-Agent Trust Exploitation" (ASI09) because polished agent explanations can lead people to approve harmful actions [S14]. Approval design rules:

| Rule | Why |
|---|---|
| Show the exact change (the arguments that will run), the target, its consequence class and its blast radius, before the agent's explanation | The approver judges the action, not the story |
| Bind the approval to a hash of the exact arguments; any change voids it | Stops "approve one thing, run another" |
| Approvals expire in minutes | Stale approvals are reused approvals |
| Record the approval against the THREAD Run ID | An approval wait often starts a new trace; the workflow ID is the join key |
| The requester cannot approve; for two-person approvals, the second approver is from a different role | Separation of duties, NIST SP 800-53 AC-5 [S8] |
| Approvers authenticate with phishing-resistant multi-factor authentication at approval time | The approval is only as strong as the approver's sign-in |
| Track approval rate and time-to-approve per approver; near-100% approval in seconds is a finding | Rubber-stamping is a control failure |
| Approval requests that came from untrusted content say so in plain words | P3 |

For C5, approvals are not given to agents at all: people act through the safety system's own process (Section 4.4).

## 7.5 Agent-to-agent communication

Multi-agent work multiplies the identities in play. Each receiving agent:

- authenticates the sender (mutual TLS or signed messages);
- treats the message as untrusted content (P3), even from an internal agent;
- runs its own policy check on its own identity and the narrowed delegation token, never inheriting the sender's approvals.

This addresses OWASP ASI07 Insecure Inter-Agent Communication and ASI08 Cascading Failures [S14], and ATLAS AML.T0118 Autonomous AI Agent Communication [S18].

## Assumed current state

- Workforce identity is mature (single sign-on, multi-factor authentication for staff).
- Non-human identities are managed per platform, with many long-lived service-account secrets.
- Some pilot agents run under the identity of the engineer who built them.

## Target state

- Every agent has its own workload identity and an owner in the registry.
- All delegated calls use token exchange with audience-bound, short-lived tokens.
- The PDP decides every in-scope call; approvals follow 7.4.

## Gaps

- Not every SaaS platform supports token exchange or audience-bound tokens; those integrations stay at lower autonomy until it does.
- Agent identity guidance (the NCCoE project) is still early; expect change.

# 9. Threat model and response

## 9.1 Approach

The threat model starts from the public catalogs, not from scratch: the OWASP Top 10 for Agentic Applications 2026 [S14] and for LLM Applications 2025 [S15], MITRE ATLAS v2026.10 for adversary techniques against AI systems [S18], MITRE ATT&CK v20.0 for enterprise and industrial control system (ICS) techniques [S19], and the CoSAI Risk Map for risks and controls by AI system component [S2]. Countermeasures reference MITRE D3FEND 1.6.0 [S20]. All identifiers below were checked against those releases.

## 9.2 Threats, controls and signals

| Threat | Catalog references | Main controls in this architecture | Detection signal |
|---|---|---|---|
| **Goal hijack by injected instructions** in email, tickets, web pages, files or tool output | OWASP ASI01, LLM01; ATLAS AML.T0051 LLM Prompt Injection; CoSAI "Prompt Injection" | P3 untrusted content cannot authorize; live signal lowers autonomy (4.6); approval shows raw change (7.4) | Untrusted-content label present on a session that then calls a C2+ tool |
| **Tool misuse**: a legitimate tool used for harm | ASI02, LLM06 Excessive Agency; AML.T0053 AI Agent Tool Invocation; AML.T0101 Data Destruction via AI Agent Tool Invocation | Action-type allow lists, rate limits, per-call PDP (7.3) | Unusual tool mix or volume per agent (D3FEND D3-UBA User Behavior Analysis) |
| **Identity and privilege abuse** | ASI03; ATT&CK T1078 Valid Accounts, T1528 Steal Application Access Token; AML.T0083 Credentials from AI Agent Configuration; CoSAI "Agentic Delegation Confused Deputy" | Own identity per agent, token exchange, no passthrough, scope narrows per hop (7.2) | Token used outside its audience; agent using another identity |
| **Poisoned or impostor tools and supply chain** | ASI04, LLM03; AML.T0110 AI Agent Tool Poisoning; ATT&CK T1195 Supply Chain Compromise; CoSAI "Tool Source Provenance", "Tool Registry Tampering" | Registry with pinned, hashed tool definitions; read-only routing graph (5.4) | "Tool Definition Digest" differs from the approved baseline [S1] |
| **Unexpected code execution** | ASI05; AML.T0105 Escape to Host | Sandboxed runtimes with no default egress; code execution is a C3 action type | Sandbox escape attempts; egress from runtime outside allow list |
| **Memory and context poisoning** | ASI06, LLM08; AML.T0080 AI Agent Context Poisoning; AML.T0070 RAG Poisoning; CoSAI "Retrieval/Vector Store Poisoning" | Provenance on stored memory; no shared memory for C5 advisors (4.4); memory sources are part of the release record (8.2) | Writes to memory from untrusted sessions; retrieval of items with no provenance |
| **Insecure agent-to-agent messages** | ASI07; AML.T0118 Autonomous AI Agent Communication | Mutual authentication; receiver re-checks policy (7.5) | Messages from unregistered agents |
| **Cascading failures and runaway loops** | ASI08; AML.T0034.002 Agentic Resource Consumption; LLM10 Unbounded Consumption; CoSAI "Runaway Agent Tool Loops" | Rate, count and cost limits at gateway and model gateway | Call rate or spend above baseline (D3FEND D3-AZET Authorization Event Thresholding) |
| **Approver manipulation** | ASI09 | Approval design rules (7.4) | Approval rate and time-to-approve anomalies |
| **Rogue or compromised agent** | ASI10; CoSAI "Shadow and Unknown Agents" | Registry, discovery, containment in one action | Activity from an agent not in the registry; bypass of the gateway |
| **Data exfiltration through tools** | LLM02 Sensitive Information Disclosure; AML.T0086 Exfiltration via AI Agent Tool Invocation | Data classification in PDP inputs; egress controls; output checks | Sensitive data in tool arguments to external destinations |
| **Agent reaches physical control or safety function** | ATT&CK for ICS T0831 Manipulation of Control, T0836 Modify Parameter, T0880 Loss of Safety | C5 rules: no write path by network design, one-way export, two qualified people (4.4); ISA/IEC 62443 zones and conduits [S26] | Any connection attempt from an agent zone toward an OT or safety zone is a critical alert |

ATLAS also lists mitigations written for agents, which line up with the controls above: AML.M0026 Manage AI Agent Service Access, AML.M0029 Human In-the-Loop for AI Agent Actions, AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data, AML.M0032 Segmentation of AI Agent Components, AML.M0037 AI Agent Authority Expansion Controls, and AML.M0038 AI Agent Scope Drift Detection [S18].

## 9.3 Detection

Detections run in the SIEM over the OCSF events and traces from Section 6. Four families cover most of the table:

1. **Content-to-action**: untrusted content in context followed by a higher-class tool call.
2. **Identity misuse**: tokens used outside their audience, scope or time; agents acting under human credentials.
3. **Behavior drift**: tool mix, volume, targets or cost outside the agent's baseline.
4. **Control bypass**: tool calls with no gateway record, missing authorization decision records, telemetry that stops while the runtime is active (P9).

## 9.4 Containment

Containment takes the smallest step that stops the harm, and every step is one action in the containment controller:

| Step | Effect | D3FEND technique [S20] |
|---|---|---|
| 1. Lower autonomy to L1 | Agent can only recommend | n/a (policy change) |
| 2. Remove specific tools | Agent loses the tools involved | Application Configuration Hardening (D3-ACH) |
| 3. Revoke tokens | Outstanding delegated tokens stop working | Credential Revocation (D3-CR) |
| 4. Disable the agent identity | Agent cannot authenticate anywhere | Account Locking (D3-AL) |
| 5. Stop and isolate the runtime | Processes stop; host isolated | Process Termination (D3-PT), Execution Isolation (D3-EI) |

**Capture first, unless people or physical equipment are at risk.** For C1 to C3 incidents, snapshot the agent's runtime state, memory, recent context and tool definitions before step 5, because some of that evidence exists only in memory. For anything touching C4 or C5, contain immediately and capture what survives. This ordering is this paper's recommendation.

Each step has a CACAO playbook [S35] and is drilled (Section 8.4). Time to contain is a tracked metric.

## 9.5 Response and recovery

Agent incidents follow the organization's incident response plan, aligned to NIST SP 800-61 Rev. 3, which places incident response within the NIST Cybersecurity Framework (CSF) 2.0 [S34], with containment and recovery steps written as OASIS CACAO playbooks [S35]. ATLAS case studies of real agent incidents are useful material for tabletop exercises [S18]. Agent-specific recovery steps:

- Restore known-good tool definitions, prompts and policies from the release record (D3FEND Restore Configuration, D3-RC).
- Purge or quarantine poisoned memory and retrieval items, using provenance to find everything written in the affected window.
- Rotate any credential the agent could reach.
- Use the knowledge graph's history to list everything the agent could have touched, at the time it ran.
- Re-evaluate before re-release; the agent restarts one autonomy level below where it was.

## Assumed current state

- The SOC has playbooks for accounts, endpoints and email, none for agents.
- No detections exist for agent behavior.

## Target state

- The four detection families run on all owned and connected agents.
- Containment steps 1 to 5 work in one action each and are drilled quarterly for C3 agents.

## Gaps

- Detection quality depends on telemetry conformance (Section 6); early detections will be noisy.
- Embedded agents cannot be contained in-line; the only lever is the vendor's admin controls.

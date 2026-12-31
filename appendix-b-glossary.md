# Appendix B. Glossary

| Term | Meaning in this paper |
|---|---|
| **Admission controller** | The component that fetches third-party models, adapters, packages and tool servers by digest, inspects them in quarantine, and promotes them to the registry only when admission policy allows (Sections 3.3 and 5.6; Appendix C) |
| **Agent** | Software that uses a language model to decide which steps to take and which tools to call to complete a task |
| **Approval service** | The component that shows a proposed action to the right people and records their decision |
| **Autonomy level (L0 to L4)** | How much an agent may do without a person deciding: Observe, Recommend, Stage, Act with approval, Act within bounds (Section 4.2) |
| **Blast radius** | What else could be affected by an action, found by following dependency links one hop out |
| **CACAO** | Collaborative Automated Course of Action Operations: an OASIS standard for machine-readable security playbooks |
| **Ceiling** | The highest consequence class among all actions an agent's tools can perform |
| **Consequence class (C1 to C5)** | The worst realistic outcome of an action: Information, Reversible business, Severe business, Physical process, Life safety (Section 4.1) |
| **Containment controller** | The component that lowers autonomy, removes tools, revokes tokens or disables an agent in one action |
| **CoSAI** | Coalition for Secure AI, an OASIS Open Project |
| **Crosswalk** | A reviewed mapping between items in two frameworks |
| **Delegation service** | The component that issues short-lived, audience-bound tokens naming both the user and the agent |
| **Embedded / Connected / Owned** | Hosting patterns describing where an agent runs and how much the organization can enforce in-line (Section 3.5) |
| **Evidence store** | Write-once storage for decisions, approvals and key telemetry |
| **High-water mark** | Taking the highest impact level among the parts of a system as the level for the whole |
| **ICS** | Industrial control system |
| **LLM** | Large language model |
| **MCP** | Model Context Protocol: an open protocol for connecting AI applications to tools and data |
| **ML-BOM** | Machine learning bill of materials (CycloneDX) |
| **NCCoE** | NIST National Cybersecurity Center of Excellence |
| **OCSF** | Open Cybersecurity Schema Framework |
| **OSCAL** | Open Security Controls Assessment Language (NIST) |
| **OT** | Operational technology: systems that monitor or control physical equipment and processes |
| **OWASP** | Open Worldwide Application Security Project |
| **PDP / PEP** | Policy decision point / policy enforcement point, as in NIST SP 800-207 |
| **Policy-facts snapshot** | A pinned, reviewed copy of the graph facts the policy engine may read, identified by its hash (Sections 5.3 and 7.3) |
| **Principal** | The person on whose authority an agent is acting |
| **Release record** | The versioned registry record of everything that defines an agent release: model, prompts, tools, policies, data sources, evaluation results |
| **RFC** | Request for Comments (an IETF document, or the CoSAI telemetry draft's status) |
| **SaaS** | Software as a service |
| **SIEM** | Security information and event management |
| **SIL** | Safety integrity level (IEC 61508), 1 to 4 |
| **SIS** | Safety instrumented system: an engineered system that brings a process to a safe state when limits are exceeded |
| **SOC** | Security operations center |
| **SPIFFE** | Secure Production Identity Framework for Everyone: a standard for workload identity |
| **THREAD Run ID** | Trusted Human-Reviewed Enforcement for Agentic Defense: the workflow-ID and delegation-chain specification. A workflow ID is not a conversation thread |
| **THREAD Architecture** | The umbrella Secure Agentic Architecture |
| **Wardthread** | Runtime trust boundary and gateway |
| **Proofthread** | Proofing framework and testbed |
| **Chartthread** | Cyber Knowledge Graph |
| **Guardloom** | Agentic SOC |
| **Lurethread** | Honeypot and deception capability inside Guardloom |
| **`gen_ai.run.id`** | Span attribute for the THREAD Run ID. It tracks the CoSAI/OTel ask (open-telemetry/semantic-conventions-genai, CoSAI #739 ask 5) and may be renamed if upstream picks another name |
| **`thread.run_id`** | Provisional token claim that holds the trusted THREAD Run ID. Revisit the name if production needs a registered claim URI |
| **THREAD Run ID profile** | Runtime mode named in policy input and config. `production` is the default and denies missing THREAD Run ID fields and baggage/token mismatches. `dev` and `test` flag a mismatch. `legacy` and `test` may accept PDP inputs that have no THREAD Run ID fields |
| **Token exchange** | OAuth 2.0 mechanism (RFC 8693) for swapping one token for another with a different audience, scope or actor |
| **Tool gateway** | The enforcement point every in-scope agent tool call passes through |
| **Two-person rule** | A change needs two authorized people: one to make it and another to approve it (dual authorization) |
| **Untrusted content** | Any content an agent reads that did not come from its own instructions or a trusted control-plane source |
| **Zone and conduit** | ISA/IEC 62443 terms for grouping assets with common security needs and controlling the connections between groups |

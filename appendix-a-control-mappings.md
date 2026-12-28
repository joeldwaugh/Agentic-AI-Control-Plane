# Appendix A. Control mappings

This appendix maps the architecture's main controls to public frameworks. Identifiers were checked against these releases: NIST SP 800-53 Rev. 5 catalog release 5.2.0 [S8], OWASP Top 10 for Agentic Applications 2026 [S14], MITRE ATLAS v2026.12 [S18], and the CoSAI Risk Map at commit 1a6eaa7 [S2]. NIST's SP 800-53 overlays for AI and agent systems, COSIS (formerly COSAiS), were not final on 30 October 2026 [S12]; remap when they are.

Mappings show where a control **contributes**. They are not claims of full coverage.

## A.1 Architecture controls

| Control (section) | NIST SP 800-53 Rev. 5 | NIST AI RMF function [S6] | OWASP Agentic 2026 | MITRE ATLAS mitigation | CoSAI Risk Map control | CISA ZTMM 2.0 pillar [S10] |
|---|---|---|---|---|---|---|
| Agent and tool registry (3.3, 8.2) | CM-8 System Component Inventory; AC-2 Account Management | Govern, Map | ASI04, ASI10 | AML.M0026 Manage AI Agent Service Access | Agent Inventory Management; Tool Registry and Discovery Integrity | Applications and Workloads |
| Consequence classes and ceiling (4) | RA-3 Risk Assessment; SA-8 Security and Privacy Engineering Principles | Map | ASI02, ASI08 | AML.M0037 AI Agent Authority Expansion Controls | Agent Execution Bounds; Risk Governance | Governance (cross-cutting) |
| Per-agent workload identity (7.1) | IA-9 Service Identification and Authentication; IA-5 Authenticator Management | Govern | ASI03 | AML.M0026 | Component Identity Provenance; Agent Credential Isolation | Identity |
| Delegation by token exchange, no passthrough (7.2) | AC-6 Least Privilege; IA-2 Identification and Authentication (Organizational Users) | Manage | ASI03 | AML.M0027 Manage User-Delegated AI Agent Access | Agent Permissions; Agent Credential Isolation | Identity |
| Per-call policy decision at gateway (7.3) | AC-3(2) Dual Authorization (where approval is required); AC-4 Information Flow Enforcement; SI-10 Information Input Validation | Manage | ASI01, ASI02 | AML.M0028 Enforce Access Controls for AI Agent Tools; AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data | Application Access and Resource Management; Input Validation and Sanitization | Applications and Workloads |
| Human approval and two-person rule (4.4, 7.4) | AC-3(2) Dual Authorization; CM-5(4) Dual Authorization; AC-5 Separation of Duties | Manage | ASI09 | AML.M0029 Human In-the-Loop for AI Agent Actions | Agent User Control; User Transparency and Controls | Identity |
| Pinned, hashed tool definitions (5.4, 8.2) | CM-3 Configuration Change Control; SR-3 Supply Chain Controls and Processes | Manage | ASI04 | AML.M0028 | Tool Registry and Discovery Integrity; Agent Integrity Management | Applications and Workloads |
| Segmentation of agent components and safety zones (3.4, 4.4) | SC-7 Boundary Protection; SC-3 Security Function Isolation; AC-4 | Manage | ASI05, ASI08 | AML.M0032 Segmentation of AI Agent Components | Isolated and Confidential Computing; Inter-Component Transport Security | Networks |
| Telemetry and conformance (6) | AU-12 Audit Record Generation; AU-6 Audit Record Review, Analysis, and Reporting; AC-6(9) Log Use of Privileged Functions | Measure | ASI10 | AML.M0038 AI Agent Scope Drift Detection | Agent Observability; Threat Detection | Visibility and Analytics (cross-cutting) |
| Write-once evidence store (3.3, 8.5) | AU-9 Protection of Audit Information; AU-10 Non-repudiation | Govern | n/a | n/a | Risk Governance | Visibility and Analytics |
| Evaluation and red team by class (8.3) | SA-11 Developer Testing and Evaluation; CA-8 Penetration Testing | Measure | All | n/a | Red Teaming; Adversarial Training and Testing | n/a |
| Continuous monitoring and autonomy gates (8.4) | CA-7 Continuous Monitoring; SI-4 System Monitoring | Measure, Manage | ASI10 | AML.M0038 | Agent Observability | Visibility and Analytics |
| Memory provenance (9.2) | SI-10; SI-4 | Manage | ASI06 | AML.M0031 Memory Hardening | Retrieval and Vector System Integrity Management | Data |
| Containment controller and playbooks (9.4) | IR-4 Incident Handling; IR-8 Incident Response Plan | Manage | ASI10 | n/a | Incident Response Management | Automation and Orchestration (cross-cutting) |
| Recovery from release record (9.5) | CP-10 System Recovery and Reconstitution | Manage | ASI06, ASI10 | n/a | Agent Integrity Management | n/a |
| Admission controller (3.3, 5.6) | SR-3, SR-4, SR-11, CM-14, SI-7 | Map, Manage | ASI04 | AML.M0014 Verify AI Artifacts | Third-Party Capability Admission Control; Tool-Server Supply Chain Integrity | Applications and Workloads |
| Quarantined ingestion (5.6) | SC-44, SC-39, SI-3 | Measure | ASI04, ASI05 | AML.M0011 Restrict Library Loading | Model and Data Execution Integrity; Secure-by-Default ML Tooling | Applications and Workloads |
| Runtime egress allowlist (7.3) | SC-7(5) | Manage | ASI04, ASI05 | AML.M0032 | Network Egress Control | Networks |
| Policy-facts snapshot (7.3) | SI-7 | Govern | ASI06 | AML.M0024 | Tool Registry and Discovery Integrity | Data |

## A.2 Safety and industrial alignment for C4 and C5

| Requirement (Section 4.4) | Standard or guidance |
|---|---|
| C5-1 No write path, enforced by network architecture | ISA/IEC 62443-3-2 (zones and conduits) and 62443-3-3 (system security requirements) [S26]; NIST SP 800-82 Rev. 3 [S27] |
| C5-2 One-way data export to a separate zone | Joint guidance on AI in OT, which recommends pushing OT data to a separate AI system where appropriate [S23] |
| C5-4 Two qualified people for any change | NIST SP 800-53 AC-3(2), CM-5(4) [S8]; the site's functional safety management of change under IEC 61511 [S25] |
| C5-6 Safety function unaffected by AI failure | IEC 61508 safety integrity requirements [S24]; IEC 61511 independence of the safety instrumented system [S25]; fail-safe mechanisms in joint AI-in-OT guidance [S23] |
| Human oversight of high-impact AI decisions | EU AI Act Article 14 where applicable [S33]; joint AI-in-OT guidance on human-in-the-loop for critical decisions [S23] |

## A.3 Telemetry crosswalk examples

| Event | OpenTelemetry GenAI [S21] | OCSF 1.9.0 class [S22] | CoSAI telemetry draft field [S1] |
|---|---|---|---|
| Agent calls a tool | `execute_tool` span; `gen_ai.tool.name`, `gen_ai.tool.call.id` | API Activity (6003), with the AI Operation profile | Tool Name; Tool Execution ID; Tool Call I/O |
| Gateway decides on a call | (custom attribute on the tool span) | API Activity (6003) or Authorize Session (3003) | Authorization Decision Record |
| Agent obtains a delegated token | n/a | Authorize Session (3003) | Delegation records (identity section of the draft) |
| Detection fires on agent behavior | n/a | Detection Finding (2004) | Fields carrying a fired detection are never sampled out (§5.2 of the draft) |
| Agent changes a user account | `execute_tool` span | Account Change (3001) | Tool Call I/O; Authorization Decision Record |

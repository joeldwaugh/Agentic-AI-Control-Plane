# Agentic AI Control Plane: A Reference Architecture

[![CI](https://github.com/joeldwaugh/thread-architecture/actions/workflows/ci.yml/badge.svg)](https://github.com/joeldwaugh/thread-architecture/actions/workflows/ci.yml)

**Public Draft 0.4.** 30 December 2026 (Draft 0.2 published December 20, 2026; Draft 0.3 December 28, 2026; Draft 0.4 approved December 30, 2026).

**Author:** Joel D. Waugh

*Acknowledgement: this paper was drafted with AI assistance and reviewed and edited by the author.*

**Licence:** Dual-licensed. Prose, specifications, and documentation are under Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0). Code, policies, JSON schemas, scripts, and tests are under Apache License 2.0. See [LICENSE](LICENSE).

This is a vendor-neutral reference architecture for running AI agents safely inside a large organization. It starts with cybersecurity operations and is built to extend to every technology team. It is written around a fictional company, Quillmarren Group, so the ideas can be read without any one organization's systems in the way.

**Names.** THREAD Architecture is the umbrella (*Secure Agentic Architecture*). This repository is the THREAD Architecture paper, the THREAD Run ID specification, and the shared contracts. Wardthread, the runtime trust boundary and gateway, lives in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Proofthread is the proofing framework and testbed in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Chartthread is the Cyber Knowledge Graph (`joeldwaugh/thread-chart`). Guardloom is the Agentic SOC in [joeldwaugh/thread-loom](https://github.com/joeldwaugh/thread-loom). Lurethread is the honeypot and deception capability inside Guardloom. THREAD Run ID is the workflow-ID and delegation-chain specification.

**THREAD Architecture names.** Public names are Wardthread, Proofthread, Chartthread, Guardloom, and Lurethread. Code names are `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, and `thread_lure`. The testbed distribution is `thread-proof` and the import package is `thread_proof`. The previous `proofing` import path and CLI remain as compatibility aliases. See [naming-map.md](naming-map.md). Existing virtualenvs must uninstall `proofing-testbed` before installing `thread-proof`.

The design rule that runs through every section: **the worst thing an agent could physically or financially cause sets the controls it gets.** Life safety sits at the top of that scale. If a control pattern holds up where a mistake could hurt someone, it can be relaxed with care for lower-consequence work. The reverse is not true.

## Contents

| # | File | What it covers |
|---|---|---|
| 1 | [01-executive-summary.md](01-executive-summary.md) | The problem, the answer in one page, and what to decide first |
| 2 | [02-principles.md](02-principles.md) | Ten design principles every other section applies |
| 3 | [03-reference-architecture.md](03-reference-architecture.md) | Planes, components, trust boundaries, the fictional company |
| 4 | [04-consequence-and-autonomy-tiers.md](04-consequence-and-autonomy-tiers.md) | Consequence classes, autonomy levels, life safety at the top, control inheritance |
| 5 | [05-knowledge-graph-and-tool-routing.md](05-knowledge-graph-and-tool-routing.md) | The knowledge graph that tells agents which tool to use and how |
| 6 | [06-telemetry-and-observability.md](06-telemetry-and-observability.md) | What to record, in which formats, and how the SOC uses it |
| 7 | [07-identity-access-and-approvals.md](07-identity-access-and-approvals.md) | Agent identity, delegation, authorization, human approval |
| 8 | [08-governance-assurance-and-evaluation.md](08-governance-assurance-and-evaluation.md) | Agent lifecycle, evaluation, red teaming, evidence, roles |
| 9 | [09-threat-model-and-response.md](09-threat-model-and-response.md) | Threats mapped to OWASP and MITRE ATLAS, detection, containment, recovery |
| 10 | [10-adoption-roadmap.md](10-adoption-roadmap.md) | Phases, exit criteria, what to fund first |
| A | [appendix-a-control-mappings.md](appendix-a-control-mappings.md) | Control mappings to NIST, OWASP, ATLAS, CoSAI, IEC |
| B | [appendix-b-glossary.md](appendix-b-glossary.md) | Terms and acronyms |
| C | [appendix-c-supply-chain-and-ingestion-trust.md](appendix-c-supply-chain-and-ingestion-trust.md) | Supply-chain and ingestion trust: provenance, quarantine, admission, and runtime containment |
| — | [proofing-framework/](proofing-framework/README.md) | Pointer to Proofthread in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) |
| — | [proofing-testbed/](proofing-testbed/README.md) | Pointer to the runnable Proofthread testbed in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) |
| — | [thread-ward/](thread-ward/README.md) | Pointer to Wardthread in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward) |
| — | [naming-map.md](naming-map.md) | THREAD Architecture public names, code names, and frozen wire identifiers |
| — | [contracts/](contracts/README.md) | Shared THREAD Run ID contract schemas and the identifier registry |
| — | [TESTING.md](TESTING.md) | How to verify a claimed test result against a GitHub Actions run |
| — | [docs/security-scanning.md](docs/security-scanning.md) | Open-source vulnerability scanning, gating, and triage |
| — | [docs/oscal-evidence.md](docs/oscal-evidence.md) | Pointer to Proofthread OSCAL evidence export in thread-proof |
| — | [docs/skill-detonation-comparison.md](docs/skill-detonation-comparison.md) | Pointer to Proofthread skill-detonation comparison notes in thread-proof |
| — | [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | Third-party dependencies, datasets, and referenced frameworks, with licenses and attribution |
| — | [NOTICE.md](NOTICE.md) | Short third-party credit list, including SkillTrace and MaliciousAgentSkillsBench |
| — | [thread-spec.md](thread-spec.md) | THREAD Run ID: workflow ID, multi-hop delegation, and per-step identity proofing |
| — | [chartthread-audit-ref-contract.md](chartthread-audit-ref-contract.md) | Signed gateway audit reference that Chartthread Admin MCP must verify |

## How to read it

- Executives: Sections 1, 4 and 10.
- Architects and engineers: Sections 3, 5, 6 and 7, then Appendix C, the Proofing Framework, and the testbed.
- Risk, audit and assurance: Sections 4, 8, Appendix A, and the Proofing Framework.
- Security operations: Sections 6 and 9, and Appendix C.

Sections 3 through 9 each end with the same three headings: **Assumed current state** (what we assume the fictional company has today), **Target state**, and **Gaps**. That keeps facts about the example separate from the design.

## Why this structure

The section list follows the order a reader needs to make decisions, not the order ideas were found. Two choices differ from a plain topic list:

1. **Tiers come before the technology (Section 4 before 5 to 7).** Every later control is justified by a consequence class. Readers who skip the tiers misread the rest.
2. **Detection and response sit with the threat model (Section 9).** Threat catalogs such as MITRE ATLAS [S18] and the OWASP Top 10 for Agentic Applications [S14] describe threats together with their mitigations, and NIST SP 800-61 Rev. 3 [S34] ties response to detection. Keeping them together lets each threat point to its signal and its playbook in one place.

Appendices A and B hold control mappings and the glossary. Appendix C holds the supply-chain and ingestion trust addendum, with its own evidence and `[R#]` references, so the architecture chapters can stay short. The Proofing Framework and the runnable testbed live in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Adopters can start from that repository's `proofing init` command and its XDR Alert Triage and CISA KEV Rapid-Response blueprints.

## Pattern credits

The OSCAL exporter borrows published patterns and does not copy those projects' code:

- [agent-flight-recorder](https://github.com/Mihirajmera/agent-flight-recorder) (MIT, verified 30 December 2026): MCP gateway logs mapped to NIST SP 800-53A.
- [Colophon](https://github.com/joseruiz1571/colophon) (MIT, verified 30 December 2026): session ID carried in OSCAL.
- [cloud-evidence-pack](https://github.com/heyvaldemar/cloud-evidence-pack) (MIT, verified 30 December 2026): CI run URL carried in OSCAL.
- [DSPy Security Bench](https://github.com/immu4989/dspy-security-bench) (Apache-2.0, verified 30 December 2026): OpenTelemetry evidence exported to OSCAL.

## Testing

If we claim a test result, we need to be able to back it up. Published test counts must cite a GitHub Actions run URL for that commit.

To verify a claim:

1. Find the CI run for the commit.
2. Read the run's job summary. It shows the commit SHA and the pass/fail counts for each suite.
3. Download the run's artifacts if you need the raw pytest, OPA, CLI, or zizmor result files.

See [TESTING.md](TESTING.md) for the job names, artifact names, and local commands.

Advisory SkillTrace and MaliciousAgentSkillsBench jobs run in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). They are not Control Plane required checks. Read that repository's skill-detonation comparison notes before citing those artifacts.

## Third-party skill-sandbox credits

This repository does not vendor the following projects. CI fetches each one at a pinned commit.

- **SkillTrace**, by JP (`handcraftedbygod`). MIT License, Copyright (c) 2026 JP. https://github.com/handcraftedbygod/SkillTrace. Advisory job `skilltrace-advisory` pins commit `8cb29ffabf6a96c33595f4bb6d927940615f433f`.
- **MaliciousAgentSkillsBench**, by Yi Liu, Zhihao Chen, Yanjun Zhang, Gelei Deng, Yuekang Li, Jianting Ning, and Leo Yu Zhang. MIT License, Copyright (c) 2025 MaliciousAgentSkillsBench Contributors. https://github.com/protectskills/MaliciousAgentSkillsBench. Advisory job `masb-corpus` pins commit `f7d28b1a9de4eb33d552529cf79d1065d765f6c3`. Please cite: Yi Liu et al., *"Do Not Mention This to the User": Detecting and Understanding Malicious Agent Skills in the Wild*, USENIX Security 2026, arXiv:2602.06547, https://arxiv.org/abs/2602.06547.

See [NOTICE.md](NOTICE.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Status and conventions

- **Draft.** Facts and standard versions were checked on 30 October 2026. Draft 0.3 rechecked MITRE ATLAS (v2026.12), the OWASP LLM Top 10 (2026), the CoSAI Risk Map (commit 1a6eaa7), and OpenTelemetry GenAI conventions (v0.1.0) on 27 December 2026. Several sources are drafts themselves (marked "draft" where cited). Re-check before publishing.
- **Fictional example.** Quillmarren Group is invented. A web search on 30 October 2026 found no notable company with that name.
- **No product endorsements.** Open standards are named; commercial products are not.
- **Citations** use [S#] and resolve to the list below. Where no public source supports a claim, the text says it is this paper's recommendation.
- **Keywords.** MUST, SHOULD and MAY are used in the RFC 2119 sense only in the requirement tables of Sections 4 and 7.

## Sources

Public sources only. Versions are those current on 30 October 2026.

**Coalition for Secure AI (CoSAI), an OASIS Open Project**
- [S1] CoSAI Workstream 2, *Telemetry for AI Security*, Working Draft v0.6 (Request for Comments), with the Attack Detection and Cross-Mapping addenda. https://github.com/cosai-oasis/ws2-defenders/tree/main/telemetry (read at commit 1d4af89)
- [S2] CoSAI, *CoSAI Risk Map* (risks, controls, components). https://github.com/cosai-oasis/secure-ai-tooling (read at commit 1a6eaa7)

**NIST and CISA**
- [S6] NIST AI 100-1, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, January 2023. https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf
- [S7] NIST AI 600-1, *AI RMF: Generative Artificial Intelligence Profile*, July 2024. https://doi.org/10.6028/NIST.AI.600-1
- [S8] NIST SP 800-53 Rev. 5, *Security and Privacy Controls for Information Systems and Organizations*, catalog release 5.2.0 (OSCAL). https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final and https://github.com/usnistgov/oscal-content
- [S9] NIST SP 800-207, *Zero Trust Architecture*, August 2020. https://doi.org/10.6028/NIST.SP.800-207
- [S10] CISA, *Zero Trust Maturity Model*, Version 2.0, April 2023. https://www.cisa.gov/zero-trust-maturity-model
- [S11] NIST IR 8596 (Initial Preliminary Draft), *Cybersecurity Framework Profile for Artificial Intelligence (Cyber AI Profile)*, 16 December 2025. Draft. https://csrc.nist.gov/pubs/ir/8596/iprd
- [S12] NIST, *SP 800-53 Control Overlays*, COSIS (formerly COSAiS), project page; renamed on 20 October 2026; overlays not yet final. https://csrc.nist.gov/projects/cosis
- [S13] NIST NCCoE, *Accelerating the Adoption of Software and AI Agent Identity and Authorization*, concept paper, February 2026. https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf
- [S23] CISA, ASD's ACSC, NSA AISC, FBI and international partners, *Principles for the Secure Integration of Artificial Intelligence in Operational Technology*, 3 December 2025. https://www.cisa.gov/sites/default/files/2025-12/joint-guidance-principles-for-the-secure-integration-of-artificial-intelligence-in-operational-technology-508c.pdf
- [S27] NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*, September 2023. https://doi.org/10.6028/NIST.SP.800-82r3
- [S28] NIST FIPS 199 (2004) and FIPS 200 (2006), security categorization and the high-water mark. https://csrc.nist.gov/pubs/fips/199/final and https://csrc.nist.gov/pubs/fips/200/final
- [S34] NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management*, April 2025. https://doi.org/10.6028/NIST.SP.800-61r3
- [S40] NIST SP 800-218A, *Secure Software Development Practices for Generative AI and Dual-Use Foundation Models*, July 2024. https://doi.org/10.6028/NIST.SP.800-218A

**OWASP**
- [S14] OWASP GenAI Security Project, *OWASP Top 10 for Agentic Applications 2026*, December 2025. https://genai.owasp.org/initiatives/agentic-security-initiative/
- [S15] OWASP GenAI Security Project, *OWASP Top 10 for LLM Applications 2026*, August 3, 2026. https://genai.owasp.org/llm2026/
- [S41] OWASP CycloneDX, Machine Learning Bill of Materials (ML-BOM). https://cyclonedx.org/capabilities/mlbom/

**Model Context Protocol (MCP)**
- [S16] MCP Specification, version 2026-07-28, *Authorization* and *Security Considerations*. https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- [S17] MCP, *Security Best Practices* (2026-07-28 docs). https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices

**MITRE**
- [S18] MITRE ATLAS, data release v2026.12. https://atlas.mitre.org and https://github.com/mitre-atlas/atlas-data
- [S19] MITRE ATT&CK v20.0 (Enterprise and ICS). https://attack.mitre.org
- [S20] MITRE D3FEND 1.6.0. https://d3fend.mitre.org

**Telemetry and data standards**
- [S21] OpenTelemetry, *GenAI Semantic Conventions* v0.1.0. https://github.com/open-telemetry/semantic-conventions-genai/releases/tag/v0.1.0
- [S22] Open Cybersecurity Schema Framework (OCSF) 1.9.0, August 2026. https://schema.ocsf.io/1.9.0/
- [S35] OASIS, *CACAO Security Playbooks Version 2.0*. https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html
- [S36] LinkML, Linked Data Modeling Language. https://linkml.io
- [S37] W3C, *PROV-O: The PROV Ontology*, Recommendation, 30 April 2013. https://www.w3.org/TR/prov-o/
- [S38] NIST, Open Security Controls Assessment Language (OSCAL). https://pages.nist.gov/OSCAL/

**Safety and industrial standards**
- [S24] IEC 61508 series, *Functional safety of electrical/electronic/programmable electronic safety-related systems* (safety integrity levels SIL 1 to 4).
- [S25] IEC 61511 series, *Functional safety: safety instrumented systems for the process industry sector*.
- [S26] ISA/IEC 62443 series, *Security for industrial automation and control systems* (zones, conduits, security levels), notably 62443-3-2 and 62443-3-3.

**Identity, attestation and governance**
- [S29] IETF RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*, January 2023. https://www.rfc-editor.org/rfc/rfc9334
- [S30] IETF RFC 8693, *OAuth 2.0 Token Exchange*, January 2020. https://www.rfc-editor.org/rfc/rfc8693
- [S31] IETF RFC 8707, *Resource Indicators for OAuth 2.0*, February 2020. https://www.rfc-editor.org/rfc/rfc8707
- [S39] SPIFFE, *Secure Production Identity Framework for Everyone* (CNCF). https://spiffe.io
- [S32] ISO/IEC 42001:2023, *Information technology: Artificial intelligence: Management system*.
- [S33] Regulation (EU) 2024/1689 (EU AI Act), Article 14, *Human oversight*. https://eur-lex.europa.eu/eli/reg/2024/1689/oj

**Supply chain, provenance, and proofing (Draft 0.3)**
- [S42] SLSA specification v1.2. https://slsa.dev/spec/v1.2/
- [S43] OpenSSF Model Signing (OMS) specification v1.0. https://github.com/ossf/model-signing-spec/blob/main/spec/v1.0.md
- [S44] CoSAI WS1, *AIMM: Artifact Integrity Maturity Model for AI/ML Supply Chain Trust and Provenance*, v1.0, September 7, 2026. https://www.coalitionforsecureai.org/wp-content/uploads/2026/10/aimm-artifact-integrity-maturity-model.pdf
- [S45] CoSAI WS4, *Model Context Protocol (MCP) Security* v2.0, updated August 12, 2026. https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/whitepapers/model-context-protocol-security.md
- [S46] Control Plane Proofing Framework Draft 0.3, in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof): `proofing-framework/proofing-framework-spec.md`

OCSF stays at 1.9.0 to match the Proofing Framework. OCSF 1.10's `ai_capability` fingerprints are a future option.

## Licence and attribution

© 2026 Joel D. Waugh.

This repository is dual-licensed. Which license applies depends on the kind of file. See [LICENSE](LICENSE).

- **CC BY-NC 4.0** for prose, specifications, and documentation, including the architecture chapters, appendices, `README.md`, Markdown specifications, and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Full text: [LICENSE-CC-BY-NC-4.0](LICENSE-CC-BY-NC-4.0). https://creativecommons.org/licenses/by-nc/4.0/
- **Apache License 2.0** for code, JSON schemas, scripts, and tests, including `contracts/`. Full text: [LICENSE-APACHE](LICENSE-APACHE).

Apache-2.0 on the code keeps this repository compatible with contributions that use or score the MIT-licensed AgentDojo and τ-bench projects. Those upstream projects are not vendored here.

Public Draft 0.4: architecture prose published under CC BY-NC 4.0 for public review and use; accompanying code and schemas under Apache-2.0.

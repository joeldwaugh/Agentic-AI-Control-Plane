# 5. Knowledge graph and tool routing

## 5.1 What the graph is for

Agents waste time and make mistakes when they guess where an answer lives. The knowledge graph is a **translation layer**: it tells an agent which tool answers a question, how to call it, and how the answer relates to standard frameworks and to the rest of the estate. It is not a data lake. It holds pointers and relationships, and the facts stay in their systems of record.

It answers three kinds of operational question:

| Question | What the graph contributes |
|---|---|
| Which assets are exposed to the internet? | Which tools report exposure for which asset types, and how to query each |
| If this asset goes down, what else is affected? | Dependency edges between assets and business services, with confidence |
| What does this proposed change touch? | The assets, services and consequence classes within reach of the change (Section 4.1, rule 1) |

The same structure later supports enterprise architecture and assessment-and-authorization work, because it already links assets to controls and frameworks.

## 5.2 Four layers

```mermaid
flowchart TB
  R["Reference layer: versioned, locked public frameworks (ATT&CK, ATLAS, D3FEND, OCSF, OpenTelemetry GenAI, NIST SP 800-53 via OSCAL, CoSAI telemetry fields and Risk Map)"]
  X["Crosswalk layer: reviewed mappings between frameworks (technique to countermeasure, technique to OCSF event class, telemetry field to event class)"]
  T["Tool layer: one card per tool: what it answers, how to call it, which event classes it emits, which techniques it detects, which asset types it covers, its consequence class"]
  E["Estate layer: thin index of assets, identities, services and dependencies, each with a pointer to its system of record, a confidence score and telemetry coverage"]
  R --> X --> T --> E
```

*Figure 5-1. The four layers. Each layer may point to the layers above it; reference content never points down to company data.*

| Layer | Contents | Change rule |
|---|---|---|
| **Reference** | Public frameworks loaded from their publishers' official machine-readable releases, one locked, versioned copy per release | New versions load alongside old ones. Making a new version "current" is a reviewed change with two people (author and approver). Old versions are archived, not deleted |
| **Crosswalk** | Mappings between frameworks, including those the publishers provide (for example, D3FEND's mappings to ATT&CK [S20]) and ones the organization writes | Every mapping records its source, author and confidence. Organization-written mappings need review |
| **Tool** | Tool cards, generated from the tool registry | The registry is the source of truth; the graph copies from it. A tool enters the registry only through the admission controller (3.3). Each card carries the approved artifact digest and tool-definition digest. Tool permissions and consequence class are policy-consumed facts (5.4) |
| **Estate** | Assets, identities, services, dependencies, exposure, consequence class | Synced from systems of record; every item carries when it was seen, where it came from, and how confident the sync is |

The Proofing Framework calls these layers T0 (Frameworks), T1 (Crosswalks), T2 (Tool Registry), and T3 (Estate). Evaluation evidence is kept in a separate store outside the graph.

## 5.3 Design choices and why

| Choice | Reason |
|---|---|
| **One schema, written in LinkML** [S36] | A single, readable schema generates validation rules and code. Changing the database later means rewriting queries, not redesigning the model |
| **Provenance on every node and edge** using W3C PROV-O terms [S37] | Agents and auditors can see where each fact came from and when |
| **Confidence score on every node and edge** | Asset data is rarely complete. Showing confidence lets teams build useful views now and see which answers are weak, instead of waiting for perfect data |
| **Telemetry coverage on every asset** | An asset with no logging is a blind spot. The graph shows it, which feeds the "missing telemetry is a finding" rule (P9) |
| **Controls and baselines in OSCAL** [S38] | Machine-readable controls let the graph answer "which controls apply to this asset?" for assessment work |
| **Pinned framework versions** | Agents and analysts get the same answer tomorrow as today. Upgrades are deliberate |
| **History kept** | The graph records when each fact was valid, plus periodic write-once snapshots, so an investigation can ask "what did the agent see at the time?" |
| **Separate policy-facts snapshot** | Facts the policy engine reads are published as a pinned, reviewed snapshot identified by its hash. The rest of the graph can change more often |

The storage engine is a local choice. A property graph database, a document database with application-side traversal, or a triple store can all implement this model. Pick the one the platform team can run well.

## 5.4 How an agent uses it: tool routing

```mermaid
sequenceDiagram
  participant A as Agent
  participant KG as Knowledge graph (read-only MCP server)
  participant GW as Tool gateway
  participant PDP as Policy decision point
  participant T as Tool (MCP server)
  A->>KG: Which tool tells me if asset X is internet-facing?
  KG-->>A: Tool card: name, how to call, consequence class C1, confidence
  A->>GW: Call tool with arguments
  GW->>PDP: Agent, user, tool, target class, live signals
  PDP-->>GW: Allow
  GW->>T: Call with audience-bound token
  T-->>GW: Result
  GW-->>A: Result (tagged as tool output, untrusted)
```

*Figure 5-2. Routing. The graph advises; the gateway and policy decide.*

Rules for the graph's own interface:

- **Read-only for agents.** The graph is exposed to agents as a read-only MCP server. Agents never write to it. This removes a path for an attacker to poison routing (CoSAI Risk Map "Tool Registry Tampering" and "Orchestrator/Route Hijack" [S2]; ATLAS "AI Agent Tool Poisoning" AML.T0110 [S18]).
- **Bounded queries.** Every traversal has caps on hops, fan-out, rows and cost, so a confused or hostile agent cannot run the graph into the ground.
- **Answers carry confidence and provenance.** An agent must pass them on to the person, especially for blast-radius answers used in approval decisions.
- **The graph is advice, not authority.** A tool card saying a call is C1 does not authorize it. The PDP re-checks against the registry. Where the PDP uses graph facts, it reads only the pinned policy-facts snapshot (7.3), never the live graph.

**Changing graph facts.** Agents stay read-only. An evaluation process may propose changes, and a separate process commits them. Each change is a versioned diff with provenance, a base snapshot, and a rollback snapshot.

| Lane | Scope | Rule |
|---|---|---|
| Locked | Reference layer and publisher-supplied crosswalks | No automatic updates. New releases follow the two-person review in 5.2 |
| Metadata | Routing and crosswalk metadata the PDP does not read | May be promoted automatically after a holdout gate, an adversarial regression run, a passing deterministic baseline, and a cap on change size. Learned metadata expires or is revalidated |
| Policy-consumed | Any fact the PDP reads | Proposal only. Promotion needs diff review, a regression gate, and approval by a person other than the proposer |

A promoted change creates a new snapshot and therefore a new release record (8.2).

## 5.5 Telemetry crosswalks

The crosswalk layer is where frameworks become operational. For example, starting from an ATLAS technique the graph can return: the D3FEND countermeasures mapped to related ATT&CK techniques, the OCSF event classes that would show the activity, the CoSAI telemetry fields needed to detect it, and the tools that emit those events for a given asset. This is what lets an agent answer "can we see this attack on this system today?" with a list of gaps rather than a guess.

Where public crosswalks do not exist, the organization authors them, seeded from public community mappings, with each mapping reviewed and given a confidence score.

## 5.6 Admitting tools and models

Third-party models, adapters, packages, and tool servers reach the registry through the admission controller.

1. The artifact is requested by digest from an approved source.
2. It is fetched once into an immutable quarantine store and inspected in a sandbox with no network access and no credentials.
3. Model weights use a data-only format. Pickle-based files and remote code are refused.
4. Provenance meets the level required for the highest C×L cell that will use the artifact.
5. Routine updates wait out a cooldown. Urgent, verified security fixes may skip the wait but no other check.
6. The promoted digest is the one that was inspected, and the decision is recorded with the release record.

Appendix C gives the evidence, thresholds, and limits.

## Assumed current state

- Asset data is spread across a configuration management database, cloud inventories, endpoint tools and OT asset lists, with known gaps and duplicates.
- Dependency data between applications and infrastructure is partial.
- No shared reference copy of the frameworks exists; teams use different versions.

## Target state

- The reference and crosswalk layers are loaded from official sources and pinned.
- Every in-scope tool has a card, and every asset in scope has a consequence class, an owner, a confidence score and telemetry coverage.
- Agents in the SOC route through the graph by default.

## Gaps

- Low-confidence dependency data will limit blast-radius answers at first. The graph shows this rather than hiding it.
- Organization-specific crosswalks (for example, technique to event class for each tool) do not exist and need analyst time.

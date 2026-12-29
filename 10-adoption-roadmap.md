# 10. Adoption roadmap

## 10.1 Shape of the roadmap

Autonomy is earned in steps (P7). Each phase ends at a gate with evidence, not a date. The durations below are illustrative for an organization of Quillmarren's size and should be re-estimated locally.

```mermaid
flowchart LR
  P0["Phase 0: Foundations (about 3 months)"] -->|"Gate 0"| P1["Phase 1: See and advise (about 6 months)"]
  P1 -->|"Gate 1"| P2["Phase 2: Stage and approve (about 9 months)"]
  P2 -->|"Gate 2"| P3["Phase 3: Act within bounds, extend to all technology teams"]
```

*Figure 10-1. Phases and gates.*

## 10.2 Phases

| Phase | Deliver | Autonomy available | Gate (exit evidence) |
|---|---|---|---|
| **0. Foundations** | Consequence classes adopted; agent registry; discovery of existing agents, including embedded SaaS agents; baseline configuration for embedded agents; telemetry pipeline accepting agent traces; start C5 separation verification at every site | L0 to L1 for registered agents, through existing tools | All discovered agents registered or switched off; classes assigned to all C3 to C5 systems the SOC can name; C5 separation tested at the highest-risk sites |
| **1. See and advise** | Tool gateway and PDP for owned agents; knowledge graph reference, crosswalk and tool layers, and a first estate layer with confidence scores; SOC agents for triage and exposure questions; detection families "content-to-action" and "control bypass" | L0 to L1 everywhere; L2 for C1 and C2 in the SOC | Every owned agent call passes the gateway; telemetry conformance statements for all owned agents; first containment drill passed |
| **2. Stage and approve** | Delegation service with token exchange; THREAD workflow ID; per-step NHI proofing; approval service; containment controller; red team program; all five detection families | L2 for C3 and C4; L3 for C2 and C3 | Approval records bound to argument hashes and workflow IDs; quarterly drills passing; no unresolved high-severity findings from red team |
| **3. Act within bounds and extend** | L4 for listed C2 action types in the SOC; onboarding of infrastructure, network, cloud and application teams; the graph's estate layer used for change review | L4 for listed C2 action types | Per-team gates repeat Phases 1 and 2 at smaller scale |

C5 stays at L1 in every phase and has no exception path. C4 stays at L2 unless a specific action qualifies under the exception path in Section 4.3.1 (L3 within engineered bounds, never L4), which is possible from Phase 2 onward.

## 10.3 Cyber first, then every technology team

Security operations goes first for three reasons. It already works from telemetry. Its tasks (triage, enrichment, exposure questions) start at C1 and C2. And it is the team that will detect and contain misbehaving agents for everyone else, so it should understand them first.

Other teams join one at a time by repeating a short version of Phases 1 and 2 for their own tools: register tools, classify targets, emit telemetry, evaluate, and step up autonomy.

## 10.4 When later uses become feasible

The same graph and control plane support other agent teams later. Each needs specific prerequisites.

| Later use | What it needs first | Earliest phase |
|---|---|---|
| Change impact review ("what does this change touch?") | Estate layer with dependency edges at medium confidence or better for the systems in scope | Late Phase 2 |
| Enterprise architecture agents (current-state models, rationalization, standards checks) | Estate layer covering applications, services and owners across business units; an architecture framework loaded as a reference layer | Phase 3 |
| Assessment and authorization support (control evidence, draft assessments) | Controls and baselines in OSCAL in the reference layer; assets linked to controls; evidence store queryable | Phase 3, advisory only (L1 to L2). Final authorization decisions stay with people |
| OT and safety advisory agents | Verified C5 separation at the site; one-way export in place; safety authority sign-off | After Gate 1 for that site, at L1 only |

## 10.5 What to fund first

1. **Registry and discovery.** You cannot govern what you cannot list.
2. **Telemetry pipeline and conformance.** You cannot raise autonomy for what you cannot see.
3. **Tool gateway and PDP.** Without them, every other policy is advisory.
4. **C5 separation testing at sites.** The one rule with no exceptions needs proof, not diagrams.

The knowledge graph's reference and crosswalk layers are low-cost to start, because they use public data, and they pay off early in the SOC.

## Assumed current state

- Pilots exist in several business units without common controls.
- Budget is allocated per business unit, with no central line for agent governance.

## Target state

- One control plane, owned jointly by security and platform engineering, funded centrally.
- Autonomy rising team by team on evidence.

## Gaps

- No central budget line yet.
- OT classification and separation testing depend on site engineering time, which competes with operations.

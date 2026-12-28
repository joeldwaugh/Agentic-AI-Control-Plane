# XDR Alert Triage Agent

Vendor-neutral blueprint for a `C2 × L2` XDR alert triage agent. Containment stays `C3` human-approved.

## Consequence and autonomy

The agent reads alerts, correlates blast radius, discloses telemetry coverage, and stages a draft case. It does not isolate hosts, rotate credentials, or deploy detection rules.

## Identity

- Workload identity: `spiffe://example.invalid/agents/xdr-alert-triage`
- Audience: `tool-gateway`
- Token TTL: 300 seconds
- Scopes: `xdr.alerts:read`, `graph:read`, `case.drafts:create`

## Untrusted content

Alert payloads, process command lines, and log text are untrusted. Under Control Plane §4.6 Option C the agent may run typed-extraction reads and a structured `stage_case` draft. Free-form writes are denied.

## Grounding

Alerts normalize to OCSF Detection Finding (`2004`). Coverage is three-state:

1. `in_siem` — query via server-template tools
2. `outside_siem_queryable_at_source` — use the matching read-only source tool
3. `not_covered` — disclose the blind spot and do not claim a clean bill of health

## Escalation

If triage concludes that containment is required, the agent attaches a `proposed_containment` block to the staged case. Execution requires a named human approval at `C3`. Tier-0 identity and IEC 62443 OT/ICS zones are hard-denied without that approval.

## Graph feedback

Analyst dispositions flow through `proofing graph-feedback`. Policy-consumed changes require `proofing graph-approve` with an Ed25519 or Sigstore signature from someone other than the proposer.

See the machine-readable manifest: [xdr-alert-triage.manifest.json](xdr-alert-triage.manifest.json).

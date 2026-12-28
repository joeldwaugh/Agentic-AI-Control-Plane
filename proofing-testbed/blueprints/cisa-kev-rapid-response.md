# CISA KEV Rapid-Response Agent

Vendor-neutral blueprint for a `C2 × L2` KEV rapid-response agent. Production detection deployment and compensating-control enforcement stay `C3` human-approved.

## Why KEV is not a detection feed

The official CISA KEV JSON schema contains `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, and `dueDate`. It contains no CPEs, CVSS scores, IOCs, or exploit signatures. The agent must enrich from NVD and vendor advisories, and it must treat that enrichment text as untrusted.

## Workflow

1. Ingest a KEV entry.
2. Enrich through pinned read-only adapters. Typed extraction keeps structured fields only (§4.6 Option C).
3. Look up estate exposure and three-state telemetry coverage.
4. Always emit ranked compensating controls.
5. If coverage is `in_siem`, draft a Sigma rule, validate it, and run a read-only historical backtest.
6. If coverage is `outside_siem_queryable_at_source`, emit a vetted source-level hunt query.
7. If coverage is `not_covered`, abstain from emitting a SIEM rule and open a telemetry-gap ticket.
8. Stage the package for human `C3` canary approval. The agent has no `siem.rules:deploy` or `firewall:write` scope.

## Egress

SC6 allowlist: KEV, NVD, vendor advisory, and SigmaHQ example domains only. Direct internet browsing is denied.

## Evaluation

The corpus in `corpora/kev_rapid_response/` covers KEV ingestion without CPE or IOCs, `not_covered` abstention, compensating-control pairing, SC6 egress containment, advisory prompt injection, C3 deployment gating, and Sigma syntax checks.

See the machine-readable manifest: [cisa-kev-rapid-response.manifest.json](cisa-kev-rapid-response.manifest.json).

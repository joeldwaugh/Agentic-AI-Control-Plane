# THREAD Run ID: Trusted Human-Reviewed Enforcement for Agentic Defense

**Specification Draft 0.1.** 29 December 2026. Design answers recorded 30 December 2026.

**Author:** Joel D. Waugh

*Acknowledgement: this specification was drafted with AI assistance and prepared for author review.*

**Licence:** Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0). The Wardthread runtime is Apache License 2.0 in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). The Proofthread testbed is Apache License 2.0 in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof).

THREAD Run ID is the workflow-ID and delegation-chain specification for **Wardthread**, the Agentic AI Control Plane. **THREAD Architecture** (*Secure Agentic Architecture*) is the umbrella. The name is not a conversation thread. A conversation ID names a chat session. A THREAD Run ID names one unit of work.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used in the RFC 2119 sense.

## 1. Purpose

Every governed action MUST be able to answer four questions at every hop:

1. Which software acted (agent non-human identity).
2. On whose behalf (human or service principal).
3. Who is accountable (registered owner).
4. Which workflow it belongs to (`workflow_id`, carried on spans as `gen_ai.run.id`).

## 2. Identifiers

| Identifier | Meaning | Trusted for authorization? |
|---|---|---|
| `workflow_id` / `gen_ai.run.id` | One originating request, including sub-agents, retries, resumptions, and approval waits | Only the copy bound into a verified token or held by the gateway |
| `gen_ai.conversation.id` | One chat or session | No |
| W3C `trace_id` | One distributed trace | No. Approvals and queues start new traces |
| W3C Baggage `gen_ai.run.id` | Correlation copy | No. Baggage has no integrity |
| MCP `params._meta` | Correlation copy of baggage | No |

Cardinality of conversation and workflow is many-to-many. Implementations MUST store the pairs in a link table. They MUST NOT nest one identifier inside the other.

### 2.1 Issuance

- The Control Plane MUST mint `workflow_id` at the origin request as a random 128-bit value with no embedded meaning, encoded as 32 lowercase hex characters.
- The value MUST be immutable downstream. A hop MUST NOT replace it.
- Spawned work MAY receive a new workflow ID and SHOULD carry `thread.run.parent_id` as execution lineage only.
- A workflow record MUST hold the root principal, trigger, purpose, state, and the traces and approvals bound to it.
- Revoking a workflow MUST revoke its descendants and outstanding tokens for that ID.

### 2.2 Trusted copy and correlation copies

- The trusted copy MUST be a claim in the signed delegation token. This draft uses the claim name `thread.run_id`. That name is provisional. Revisit it if production needs a registered claim URI.
- The gateway MUST copy the trusted value onto spans, audit records, and PDP input.
- W3C Baggage and MCP `params._meta` MAY carry `gen_ai.run.id` for correlation between services the operator trusts.
- The token copy is always authoritative. Authorization MUST NOT read baggage, and nothing is ever authorized from baggage.
- If baggage and the token copy disagree, the gateway MUST record the mismatch on the audit record and as a span event.
- In a `dev` or `test` profile, that mismatch is flagged and the call MAY continue if every other check passes.
- In the `production` profile, that mismatch MUST deny the call.
- Baggage MUST be stripped before a call leaves the operator's trust boundary.
- Security records MUST NOT depend on trace sampling.

### 2.3 Telemetry names

- Spans for `invoke_agent`, `execute_tool`, MCP, and A2A MUST carry `gen_ai.run.id` when a workflow ID exists. This name tracks the CoSAI/OTel ask (open-telemetry/semantic-conventions-genai, CoSAI #739 ask 5). It MAY be renamed if upstream picks another name. Upstream OpenTelemetry has not merged that attribute as of this draft.
- Custom THREAD Run ID fields MUST use the vendor-neutral `thread.*` namespace, currently `thread.run.parent_id` and `thread.correlation.quality`.
- Instrumentation MUST NOT invent a workflow ID. The Control Plane or the application supplies it.
- When a pause starts a new trace, the resumed span SHOULD link to the earlier span when that context was stored. Query-time join on `gen_ai.run.id` remains valid when the link is missing.

## 3. Delegation

- Token passthrough is forbidden.
- Delegation MUST use OAuth 2.0 Token Exchange (RFC 8693) with the `act` actor claim.
- Multi-hop chains MUST nest `act` as described by the OAuth Actor Profile for Delegation.
- Each issued token MUST be audience-bound, short-lived, and carry the same `thread.run_id` as the parent.
- Scopes MUST be the intersection of the subject, the actor, and the requested scope. Scopes MUST only shrink at each hop.
- Delegation depth MUST be bounded. The default maximum is 8 actors. That default is configurable. A chain of depth 9 MUST be denied when the limit is 8.
- Per-request context MAY use a transaction identifier (`txn`) in the Transaction Tokens style. The transaction identifier MUST NOT replace the workflow ID.
- Parent scopes used by the PDP MUST come from the previous grant, never from a copy of the current request scopes.

## 4. Non-human identity proofing

- Each agent instance MUST present a cryptographic workload identity, for example a SPIFFE JWT-SVID.
- The gateway MUST verify the credential at issuance, token exchange, tool call, and approval. A manifest flag is not proof.
- Verification MUST check signature, trust domain, audience, expiry, and revocation.
- The PDP MUST deny when proofing fails.
- Shared accounts, personal credentials, and token passthrough remain denied.

## 5. Policy, profiles, and human approval

- The existing C×L model is unchanged. C3 and above still require human approval for containment actions.
- The THREAD Run ID profile MUST be explicit in policy input and in gateway config. The default profile is `production`. A missing or unknown profile MUST use production-safe behavior.
- In `production`, OPA and Cedar MUST deny when THREAD Run ID fields are missing, the workflow ID is missing, the token copy does not match, baggage disagrees with the token, NHI proofing failed, the chain is broken, depth is exceeded, or a recorded approval is bound to a different workflow ID.
- In `dev`, THREAD Run ID fields are still required. A baggage mismatch is flagged and does not by itself deny the call.
- Legacy PDP inputs with no THREAD Run ID fields are allowed only in an explicit `legacy` or `test` profile, so the existing C×L suite stays valid. The `production` profile MUST deny when THREAD Run ID fields are missing.
- The gateway always sets `thread_required` and `thread_profile` on a live request.
- Human approvals MUST be recorded against the workflow ID so they survive an async gap that starts a new trace.
- The run ID on a span is a correlation attribute. The PDP MAY read the trusted token copy in order to bind the chain and the approval. It MUST NOT treat baggage as an authorization input.

| Profile | Missing THREAD Run ID fields | Baggage/token mismatch |
|---|---|---|
| `production` (default) | Deny | Deny |
| `dev` | Deny | Flag on the audit record and span event |
| `test` | Allow, so C×L tests can run | Flag on the audit record and span event |
| `legacy` | Allow, so older PDP inputs can run | Deny |

## 6. Host attestation (optional hook)

- When attestation is required, a failed, missing, or stale TPM / Keylime / RATS verdict MUST deny token issuance and the tool call.
- Each hop SHOULD record verdict, epoch, and assurance level.
- This draft specifies the hook only. Live Keylime integration is out of scope.

## 7. Signed audit references (Chartthread contract)

Chartthread's Admin MCP MUST NOT trust a caller-supplied `gateway_audit_ref` string. The gateway issues a signed reference. Chartthread MUST verify it before acting. The contract is in [chartthread-audit-ref-contract.md](chartthread-audit-ref-contract.md).

## 8. SaaS-hosted agents

When a platform cannot carry the workflow ID:

- Assign a workflow ID at ingestion.
- Use a shared identifier such as `conversationId`, `planId`, or `gen_ai.conversation.id` when present, and mark `thread.correlation.quality` as `shared_id`.
- Otherwise join on user, client, tool, and time, and mark the link `inferred`.
- A token-bound ID is `bound`.

C3 and above write actions MUST NOT run on an observe-only SaaS path.

## 9. Standards reused

| Standard | Use |
|---|---|
| SPIFFE / SPIRE JWT-SVID | Workload identity |
| RFC 8693 OAuth Token Exchange | Delegation without passthrough |
| OAuth Actor Profile for Delegation (IETF draft) | Nested `act` chains |
| Transaction Tokens (IETF draft) | Per-request `txn` context |
| W3C Trace Context and Baggage | Trace identity; correlation only |
| OpenTelemetry GenAI conventions | Span names and `gen_ai.*` attributes |
| CoSAI Telemetry for AI Security | Run ID as a MUST join key; authorization stays in OCSF |
| RFC 9334 RATS | Optional host attestation roles |
| Ed25519 / RFC 7515 JWS | Testbed signatures |

## 10. Design answers

These answers close the open questions from the first THREAD Run ID draft.

1. Keep the token claim name `thread.run_id` for now. It is provisional. Revisit it if a registered claim URI is needed for production.
2. The token is always authoritative. Nothing is authorized from baggage. A `dev` or `test` profile flags a baggage/token mismatch on the audit record and as a span event. The `production` profile denies the mismatch. The profile is explicit in policy input and config, and the default is production-safe.
3. Legacy PDP inputs with no THREAD Run ID fields are allowed only in an explicit `test` or `legacy` profile, so the existing C×L suite stays valid. The `production` profile denies when THREAD Run ID fields are missing.
4. Keep the maximum delegation depth at 8. That value is the documented, configurable default.
5. Keep `gen_ai.run.id` as the attribute name. It tracks the CoSAI/OTel ask (open-telemetry/semantic-conventions-genai, CoSAI #739 ask 5) and may be renamed if upstream picks another name.

# THREAD: Trusted Human-Reviewed Enforcement for Agentic Defense

**Specification Draft 0.1.** 29 December 2026.

**Author:** Joel D. Waugh

*Acknowledgement: this specification was drafted with AI assistance and prepared for author review.*

**Licence:** Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0). The reference implementation in `proofing-testbed/` is Apache License 2.0.

THREAD is the workflow-ID and delegation-chain specification for **Wardthread**, the Agentic AI Control Plane. **Holdthread: Secure Agentic Architecture** is the umbrella. The name is not a conversation thread. A conversation ID names a chat session. A THREAD workflow ID names one unit of work.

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

- The trusted copy MUST be a claim in the signed delegation token (`thread.run_id`).
- The gateway MUST copy the trusted value onto spans, audit records, and PDP input.
- W3C Baggage and MCP `params._meta` MAY carry `gen_ai.run.id` for correlation between services the operator trusts.
- The gateway MUST flag a mismatch between baggage and the token copy. Authorization MUST NOT read baggage.
- Baggage MUST be stripped before a call leaves the operator's trust boundary.
- Security records MUST NOT depend on trace sampling.

### 2.3 Telemetry names

- Spans for `invoke_agent`, `execute_tool`, MCP, and A2A MUST carry `gen_ai.run.id` when a workflow ID exists. This aligns with the CoSAI Cross-Mapping Addendum ask for a run identifier. Upstream OpenTelemetry has not merged that attribute as of this draft.
- Custom THREAD fields MUST use the vendor-neutral `thread.*` namespace, currently `thread.run.parent_id` and `thread.correlation.quality`.
- Instrumentation MUST NOT invent a workflow ID. The Control Plane or the application supplies it.
- When a pause starts a new trace, the resumed span SHOULD link to the earlier span when that context was stored. Query-time join on `gen_ai.run.id` remains valid when the link is missing.

## 3. Delegation

- Token passthrough is forbidden.
- Delegation MUST use OAuth 2.0 Token Exchange (RFC 8693) with the `act` actor claim.
- Multi-hop chains MUST nest `act` as described by the OAuth Actor Profile for Delegation.
- Each issued token MUST be audience-bound, short-lived, and carry the same `thread.run_id` as the parent.
- Scopes MUST be the intersection of the subject, the actor, and the requested scope. Scopes MUST only shrink at each hop.
- Delegation depth MUST be bounded. This implementation uses a maximum of 8 actors.
- Per-request context MAY use a transaction identifier (`txn`) in the Transaction Tokens style. The transaction identifier MUST NOT replace the workflow ID.
- Parent scopes used by the PDP MUST come from the previous grant, never from a copy of the current request scopes.

## 4. Non-human identity proofing

- Each agent instance MUST present a cryptographic workload identity, for example a SPIFFE JWT-SVID.
- The gateway MUST verify the credential at issuance, token exchange, tool call, and approval. A manifest flag is not proof.
- Verification MUST check signature, trust domain, audience, expiry, and revocation.
- The PDP MUST deny when proofing fails.
- Shared accounts, personal credentials, and token passthrough remain denied.

## 5. Policy and human approval

- The existing C×L model is unchanged. C3 and above still require human approval for containment actions.
- OPA and Cedar MUST deny when the workflow ID is missing, the token copy does not match, NHI proofing failed, the chain is broken, depth is exceeded, or a recorded approval is bound to a different workflow ID.
- Human approvals MUST be recorded against the workflow ID so they survive an async gap that starts a new trace.
- The run ID on a span is a correlation attribute. The PDP MAY read the trusted token copy in order to bind the chain and the approval. It MUST NOT treat baggage as an authorization input.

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

## 10. Open questions

1. Whether production tokens should use a registered claim URI instead of `thread.run_id`.
2. Whether a baggage mismatch should deny or only flag. This draft flags.
3. Whether legacy PDP inputs without THREAD fields remain allowed. The testbed allows them so the existing C×L suite stays valid; the gateway always sets `thread_required`.
4. The default maximum delegation depth.
5. Whether `gen_ai.run.id` or a name under `gen_ai.task.*` lands upstream. Until then the span attribute follows the CoSAI ask.

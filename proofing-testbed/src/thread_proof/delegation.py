"""RFC 8693 token exchange with nested `act` claims and narrowing scopes.

Follows OAuth 2.0 Token Exchange (RFC 8693), the nested actor model in the
OAuth Actor Profile for Delegation, and per-request transaction context from
the Transaction Tokens draft. Scopes can only shrink. The THREAD workflow ID
is bound into every issued token. Token passthrough is refused.
"""
from __future__ import annotations

import time
import uuid

from thread_proof.jws import JwsError, encode, verify
from thread_proof.signing import generate_ed25519, key_id_for
from thread_proof.thread import (TOKEN_RUN_ID_CLAIM, TOKEN_TXN_CLAIM,
                             configured_max_delegation_depth, valid_workflow_id)

GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
DEFAULT_TTL = 300


class DelegationError(ValueError):
    pass


def scope_set(value) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return {s for s in value.split() if s}
    if isinstance(value, (list, tuple, set)):
        return {str(s) for s in value if s}
    raise DelegationError("scope must be a string or list")


def nest_act(actor: str, previous: dict | None) -> dict:
    """Build a nested `act` claim. The current actor is outermost."""
    node = {"sub": actor}
    if previous:
        node["act"] = previous
    return node


def walk_act(act: dict | None) -> list[str]:
    chain = []
    node = act
    seen = set()
    while isinstance(node, dict):
        sub = node.get("sub")
        if not isinstance(sub, str) or not sub:
            raise DelegationError("act claim missing subject")
        if sub in seen:
            raise DelegationError("delegation chain cycle")
        seen.add(sub)
        chain.append(sub)
        node = node.get("act")
    return chain


def chain_depth(act: dict | None) -> int:
    return len(walk_act(act))


class DelegationService:
    """Issues audience-bound, workflow-bound tokens. Never passes tokens through."""

    def __init__(self, issuer: str = "https://wardthread.example/delegation",
                 max_depth: int | None = None):
        self.issuer = issuer
        self.max_depth = configured_max_delegation_depth(max_depth)
        self.private_pem, self.public_pem = generate_ed25519()
        self.kid = key_id_for(self.public_pem)
        self._revoked_jti: set[str] = set()
        self._revoked_workflows: set[str] = set()

    def issue_root(self, *, subject: str, actor: str, audience: str, scopes,
                   workflow_id: str, ttl: int = DEFAULT_TTL, now: int | None = None,
                   txn: str | None = None) -> str:
        if not valid_workflow_id(workflow_id):
            raise DelegationError("root token requires a workflow ID")
        issued = int(now if now is not None else time.time())
        claims = {
            "iss": self.issuer,
            "sub": subject,
            "aud": audience,
            "iat": issued,
            "nbf": issued,
            "exp": issued + ttl,
            "jti": uuid.uuid4().hex,
            "scope": " ".join(sorted(scope_set(scopes))),
            "act": {"sub": actor},
            TOKEN_RUN_ID_CLAIM: workflow_id,
            TOKEN_TXN_CLAIM: txn or uuid.uuid4().hex,
            "token_type": TOKEN_TYPE_ACCESS,
        }
        return encode(self.private_pem, claims, kid=self.kid)

    def exchange(self, subject_token: str, *, actor: str, audience: str, scopes,
                 workflow_id: str, ttl: int = DEFAULT_TTL, now: int | None = None,
                 txn: str | None = None, max_depth: int | None = None) -> str:
        """RFC 8693 exchange. Nested act, narrowed scopes, same workflow ID."""
        parent = self.verify(subject_token, now=now)
        if parent[TOKEN_RUN_ID_CLAIM] != workflow_id:
            raise DelegationError("workflow ID is immutable across token exchange")
        requested = scope_set(scopes)
        held = scope_set(parent.get("scope"))
        if not requested:
            raise DelegationError("exchange requires a non-empty scope")
        if not requested <= held:
            raise DelegationError("scopes can only shrink at each hop")
        previous_act = parent.get("act") if isinstance(parent.get("act"), dict) else None
        act = nest_act(actor, previous_act)
        limit = configured_max_delegation_depth(max_depth if max_depth is not None else self.max_depth)
        if chain_depth(act) > limit:
            raise DelegationError("delegation depth exceeded")
        issued = int(now if now is not None else time.time())
        claims = {
            "iss": self.issuer,
            "sub": parent["sub"],
            "aud": audience,
            "iat": issued,
            "nbf": issued,
            "exp": issued + ttl,
            "jti": uuid.uuid4().hex,
            "scope": " ".join(sorted(requested)),
            "act": act,
            TOKEN_RUN_ID_CLAIM: workflow_id,
            TOKEN_TXN_CLAIM: txn or uuid.uuid4().hex,
            "may_act": {"sub": actor},
            "token_type": TOKEN_TYPE_ACCESS,
            "parent_jti": parent.get("jti"),
        }
        return encode(self.private_pem, claims, kid=self.kid)

    def verify(self, token: str, *, audience: str | None = None, now: int | None = None,
               workflow_id: str | None = None) -> dict:
        try:
            claims = verify(self.public_pem, token,
                            now=int(now if now is not None else time.time()),
                            audience=audience)
        except JwsError as e:
            raise DelegationError(str(e)) from e
        if claims.get("iss") != self.issuer:
            raise DelegationError("untrusted token issuer")
        jti = claims.get("jti")
        if jti in self._revoked_jti:
            raise DelegationError("token revoked")
        run_id = claims.get(TOKEN_RUN_ID_CLAIM, "")
        if not valid_workflow_id(run_id):
            raise DelegationError("token missing workflow ID")
        if run_id in self._revoked_workflows:
            raise DelegationError("workflow revoked")
        if workflow_id and run_id != workflow_id:
            raise DelegationError("token workflow ID mismatch")
        act = claims.get("act")
        if not isinstance(act, dict) or not act.get("sub"):
            raise DelegationError("token missing actor")
        walk_act(act)
        if chain_depth(act) > self.max_depth:
            raise DelegationError("delegation depth exceeded")
        return claims

    def revoke_token(self, jti: str) -> None:
        self._revoked_jti.add(jti)

    def revoke_workflow(self, workflow_id: str) -> None:
        self._revoked_workflows.add(workflow_id)

    def parent_scopes(self, claims: dict) -> list[str]:
        return sorted(scope_set(claims.get("scope")))

    def actor_chain(self, claims: dict) -> list[str]:
        return walk_act(claims.get("act") if isinstance(claims.get("act"), dict) else None)

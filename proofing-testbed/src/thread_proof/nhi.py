"""Per-step non-human identity proofing with SPIFFE-style JWT-SVIDs.

The testbed issues and verifies JWT-SVIDs locally. A production Wardthread
deployment should obtain SVIDs from SPIRE (or an equivalent workload API)
and must not treat a manifest flag as proof of identity.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from thread_proof.jws import JwsError, TYP_SVID, encode, verify
from thread_proof.signing import generate_ed25519, key_id_for

SPIFFE_PREFIX = "spiffe://"
DEFAULT_TTL = 300


class NhiError(ValueError):
    pass


def spiffe_id(trust_domain: str, path: str) -> str:
    path = path if path.startswith("/") else f"/{path}"
    return f"{SPIFFE_PREFIX}{trust_domain}{path}"


def is_spiffe_id(value: object) -> bool:
    return isinstance(value, str) and value.startswith(SPIFFE_PREFIX) and "/" in value[9:]


@dataclass
class ProofResult:
    ok: bool
    spiffe_id: str
    reason: str
    audience: str = ""
    expires_at: int = 0


class TrustDomain:
    """Local stand-in for a SPIRE trust domain. Signs JWT-SVIDs with Ed25519."""

    def __init__(self, trust_domain: str = "example.invalid"):
        self.trust_domain = trust_domain
        self.private_pem, self.public_pem = generate_ed25519()
        self.kid = key_id_for(self.public_pem)
        self._revoked: set[str] = set()

    def issue_svid(self, workload_id: str, audience: str, *, ttl: int = DEFAULT_TTL,
                   now: int | None = None) -> str:
        if not is_spiffe_id(workload_id):
            raise NhiError("workload identity must be a SPIFFE ID")
        issued = int(now if now is not None else time.time())
        claims = {
            "iss": f"spiffe://{self.trust_domain}",
            "sub": workload_id,
            "aud": [audience],
            "iat": issued,
            "nbf": issued,
            "exp": issued + ttl,
        }
        return encode(self.private_pem, claims, typ=TYP_SVID, kid=self.kid)

    def revoke(self, workload_id: str) -> None:
        self._revoked.add(workload_id)

    def verify_svid(self, token: str | None, *, audience: str, now: int | None = None,
                    expected_id: str | None = None) -> ProofResult:
        if not token:
            return ProofResult(False, "", "missing_svid")
        try:
            claims = verify(self.public_pem, token, now=int(now if now is not None else time.time()),
                            audience=audience, required_typ=TYP_SVID)
        except JwsError as e:
            return ProofResult(False, "", str(e))
        sub = claims.get("sub", "")
        if not is_spiffe_id(sub):
            return ProofResult(False, sub, "subject_not_spiffe")
        if expected_id and sub != expected_id:
            return ProofResult(False, sub, "spiffe_id_mismatch")
        if sub in self._revoked:
            return ProofResult(False, sub, "svid_revoked")
        iss = claims.get("iss", "")
        if iss != f"spiffe://{self.trust_domain}":
            return ProofResult(False, sub, "untrusted_issuer")
        return ProofResult(True, sub, "verified", audience=audience, expires_at=int(claims["exp"]))

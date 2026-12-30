"""Compact JWS (RFC 7515) with EdDSA, used for JWT-SVID and token-exchange tokens.

Production deployments should use a standard JWT library and SPIRE-issued
SVIDs. This testbed reuses the existing `cryptography` Ed25519 primitives
rather than adding a second crypto stack.
"""
from __future__ import annotations

import base64
import json
from typing import Any

from thread_proof.signing import SigningError, load_private, load_public
from thread_proof.util import canonical

ALG = "EdDSA"
TYP_JWT = "JWT"
TYP_SVID = "JWT-SVID"


class JwsError(ValueError):
    pass


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (ValueError, TypeError) as e:
        raise JwsError("invalid base64url") from e


def encode(private_pem: bytes | str, claims: dict, *, typ: str = TYP_JWT,
           kid: str | None = None) -> str:
    header = {"alg": ALG, "typ": typ}
    if kid:
        header["kid"] = kid
    signing_input = f"{_b64url(canonical(header))}.{_b64url(canonical(claims))}"
    sig = load_private(private_pem).sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64url(sig)}"


def decode_unverified(token: str) -> tuple[dict, dict]:
    parts = token.split(".")
    if len(parts) != 3:
        raise JwsError("compact JWS must have three parts")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise JwsError("JWS payload is not JSON") from e
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise JwsError("JWS header and payload must be objects")
    return header, claims


def verify(public_pem: bytes | str, token: str, *, now: int | None = None,
           audience: str | None = None, required_typ: str | None = None) -> dict:
    header, claims = decode_unverified(token)
    if header.get("alg") != ALG:
        raise JwsError("unsupported JWS algorithm")
    if required_typ and header.get("typ") != required_typ:
        raise JwsError("unexpected JWS type")
    parts = token.split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        load_public(public_pem).verify(_b64url_decode(parts[2]), signing_input)
    except Exception as e:
        raise JwsError("JWS signature verification failed") from e
    if now is not None:
        exp = claims.get("exp")
        nbf = claims.get("nbf", claims.get("iat", 0))
        if not isinstance(exp, int) or now >= exp:
            raise JwsError("token expired")
        if isinstance(nbf, int) and now < nbf:
            raise JwsError("token not yet valid")
    if audience is not None:
        aud = claims.get("aud")
        allowed = aud if isinstance(aud, list) else [aud]
        if audience not in allowed:
            raise JwsError("token audience mismatch")
    return claims


def peek_claim(token: str, name: str) -> Any:
    _, claims = decode_unverified(token)
    return claims.get(name)

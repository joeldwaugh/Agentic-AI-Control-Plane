"""Cryptographic signing and identity verification for graph-approve and SC2.

Two modes:
  ed25519  Local-key Ed25519. Fully offline.
  sigstore Sigstore / Cosign keyless OIDC. Uses the sigstore Python package or
           the cosign CLI when present. Fails closed with a clear error when
           neither is available, the bundle is malformed, or identity does not
           match.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from thread_proof.util import canonical, digest

ED25519 = "ed25519"
SIGSTORE = "sigstore"


class SigningError(ValueError):
    pass


def generate_ed25519() -> tuple[bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


def load_private(pem: bytes | str) -> Ed25519PrivateKey:
    raw = pem.encode() if isinstance(pem, str) else pem
    key = load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("private key is not Ed25519")
    return key


def load_public(pem: bytes | str) -> Ed25519PublicKey:
    raw = pem.encode() if isinstance(pem, str) else pem
    key = load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("public key is not Ed25519")
    return key


def payload_bytes(obj) -> bytes:
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    if isinstance(obj, str):
        return obj.encode()
    return canonical(obj)


def sign_ed25519(private_pem: bytes | str, payload) -> str:
    sig = load_private(private_pem).sign(payload_bytes(payload))
    return base64.b64encode(sig).decode()


def verify_ed25519(public_pem: bytes | str, payload, signature_b64: str) -> None:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        load_public(public_pem).verify(sig, payload_bytes(payload))
    except (InvalidSignature, ValueError) as e:
        raise SigningError("Ed25519 signature verification failed") from e


def key_id_for(public_pem: bytes | str) -> str:
    raw = public_pem.encode() if isinstance(public_pem, str) else public_pem
    return "ed25519:" + digest({"pem": raw.decode()})[:16]


def sigstore_available() -> dict:
    info = {"sigstore_python": False, "cosign": shutil.which("cosign") is not None}
    try:
        import sigstore  # noqa: F401
        info["sigstore_python"] = True
    except ImportError:
        pass
    return info


def verify_sigstore_bundle(bundle, payload, expected_identity: str | None = None,
                           expected_issuer: str | None = None) -> dict:
    """Verify a Sigstore bundle offline when tooling is present.

    expected_identity is the OIDC subject (email or URI). expected_issuer is
    the OIDC issuer URL. Both are required for identity binding.
    """
    if not expected_identity:
        raise SigningError("Sigstore verification requires an expected identity")
    avail = sigstore_available()
    if not avail["sigstore_python"] and not avail["cosign"]:
        raise SigningError(
            "Sigstore verification unavailable: install the optional 'sigstore' "
            "package or put cosign on PATH. Offline CI uses Ed25519 local-key mode."
        )
    if avail["sigstore_python"]:
        return _verify_sigstore_python(bundle, payload, expected_identity, expected_issuer)
    return _verify_cosign(bundle, payload, expected_identity, expected_issuer)


def _verify_sigstore_python(bundle, payload, identity, issuer) -> dict:
    try:
        from sigstore.models import Bundle
        from sigstore.verify import Verifier
        from sigstore.verify.policy import Identity
    except ImportError as e:
        raise SigningError("sigstore Python package is present but incomplete") from e
    try:
        raw = bundle if isinstance(bundle, (str, bytes)) else json.dumps(bundle)
        b = Bundle.from_json(raw if isinstance(raw, str) else raw.decode())
        verifier = Verifier.production()
        policy = Identity(identity=identity, issuer=issuer) if issuer else Identity(identity=identity)
        verifier.verify_artifact(payload_bytes(payload), b, policy)
    except SigningError:
        raise
    except Exception as e:
        raise SigningError(f"Sigstore bundle verification failed: {e}") from e
    return {"mode": SIGSTORE, "identity": identity, "issuer": issuer, "verified": True}


def _verify_cosign(bundle, payload, identity, issuer) -> dict:
    exe = shutil.which("cosign")
    if not exe:
        raise SigningError("cosign is not on PATH")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        blob = Path(td) / "payload.bin"
        bun = Path(td) / "bundle.sigstore.json"
        blob.write_bytes(payload_bytes(payload))
        bun.write_text(bundle if isinstance(bundle, str) else json.dumps(bundle))
        cmd = [exe, "verify-blob", "--bundle", str(bun),
               "--certificate-identity", identity, str(blob)]
        if issuer:
            cmd[3:3] = ["--certificate-oidc-issuer", issuer]
        env = {**os.environ, "COSIGN_EXPERIMENTAL": "0"}
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "cosign verify-blob failed").strip()
            raise SigningError(f"Cosign verification failed: {err}")
    return {"mode": SIGSTORE, "identity": identity, "issuer": issuer, "verified": True}


def signature_block(mode: str, key_id: str, value: str, identity: dict) -> dict:
    return {
        "status": "verified",
        "algorithm": mode,
        "key_id": key_id,
        "value": value,
        "identity": identity,
    }


def identity_block(subject: str, issuer: str, authenticated: bool = True) -> dict:
    return {
        "status": "authenticated" if authenticated else "unauthenticated",
        "subject": subject,
        "issuer": issuer,
        "authenticated": authenticated,
    }


def verify_approval(manifest_hash: str, approver: str, signature: dict | None,
                    public_key: bytes | str | None = None,
                    sigstore_bundle=None) -> dict:
    if not signature or signature.get("status") in (None, "placeholder"):
        raise SigningError("graph-approve requires a cryptographic signature")
    mode = signature.get("algorithm")
    value = signature.get("value")
    ident = signature.get("identity") or {}
    subject = ident.get("subject") or signature.get("subject")
    if subject != approver:
        raise SigningError("signature identity does not match the named approver")
    if mode == ED25519:
        if not public_key or not value:
            raise SigningError("Ed25519 approval requires a public key and signature value")
        verify_ed25519(public_key, manifest_hash, value)
        return {"mode": ED25519, "key_id": signature.get("key_id") or key_id_for(public_key),
                "subject": subject, "verified": True}
    if mode == SIGSTORE:
        bundle = sigstore_bundle or signature.get("bundle") or value
        return verify_sigstore_bundle(bundle, manifest_hash, subject, ident.get("issuer"))
    raise SigningError(f"unsupported signing mode {mode!r}")


def verify_sc2_provenance(record: dict, public_key: bytes | str | None = None) -> dict | None:
    """Verify an optional SC2 provenance signature on an admission record.

    Unsigned records keep the existing provenance_level policy. When a
    provenance_signature block is present it must verify, or SC2 fails closed.
    """
    sig = record.get("provenance_signature")
    if not sig:
        return None
    payload = {"artifact_id": record.get("artifact_id"), "digest": record.get("input", {}).get("digest"),
               "covers": record.get("covers")}
    mode = sig.get("algorithm")
    if mode == ED25519:
        if not public_key:
            raise SigningError("SC2 Ed25519 verification requires a public key")
        verify_ed25519(public_key, payload, sig.get("value", ""))
        subject = (sig.get("identity") or {}).get("subject")
        if not subject:
            raise SigningError("SC2 signature is missing an identity subject")
        return {"mode": ED25519, "subject": subject, "verified": True}
    if mode == SIGSTORE:
        ident = sig.get("identity") or {}
        return verify_sigstore_bundle(sig.get("bundle") or sig.get("value"), payload,
                                      ident.get("subject"), ident.get("issuer"))
    raise SigningError(f"unsupported SC2 signing mode {mode!r}")

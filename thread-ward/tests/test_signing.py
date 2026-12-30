"""Standalone Wardthread signing unit tests."""
from __future__ import annotations

import pytest

from thread_ward.signing import (SigningError, generate_ed25519, identity_block, key_id_for,
                              sign_ed25519, verify_ed25519, verify_sc2_provenance,
                              verify_sigstore_bundle)


def test_ed25519_roundtrip_and_tamper():
    priv, pub = generate_ed25519()
    payload = "abc123"
    sig = sign_ed25519(priv, payload)
    verify_ed25519(pub, payload, sig)
    with pytest.raises(SigningError):
        verify_ed25519(pub, payload + "x", sig)
    other_priv, other_pub = generate_ed25519()
    with pytest.raises(SigningError):
        verify_ed25519(other_pub, payload, sig)


def test_sigstore_fails_closed_without_tooling_or_identity():
    with pytest.raises(SigningError):
        verify_sigstore_bundle({"mediaType": "x"}, "payload", expected_identity=None)
    try:
        verify_sigstore_bundle({"not": "a-bundle"}, "payload", expected_identity="human:owner",
                               expected_issuer="https://accounts.example")
    except SigningError as e:
        assert "Sigstore" in str(e) or "unavailable" in str(e) or "failed" in str(e).lower()
    else:
        pytest.fail("malformed Sigstore bundle must fail closed")


def test_sc2_ed25519_provenance(tmp_path):
    priv, pub = generate_ed25519()
    rec = {"artifact_id": "xdr-mcp", "covers": ["read_alert"],
           "input": {"digest": "sha256:" + "ab" * 32}}
    payload = {"artifact_id": rec["artifact_id"], "digest": rec["input"]["digest"], "covers": rec["covers"]}
    rec["provenance_signature"] = {
        "algorithm": "ed25519", "value": sign_ed25519(priv, payload),
        "identity": identity_block("human:release", "local-ed25519"),
        "key_id": key_id_for(pub),
    }
    assert verify_sc2_provenance(rec, pub)["verified"] is True
    rec["input"]["digest"] = "sha256:" + "cd" * 32
    with pytest.raises(SigningError):
        verify_sc2_provenance(rec, pub)

import copy

import pytest

from proofing.graph import InMemoryGraph
from proofing.graph_feedback import FeedbackError, approve_promotion, run_feedback
from proofing.signing import (SigningError, generate_ed25519, identity_block, key_id_for,
                              sign_ed25519, verify_ed25519, verify_sc2_provenance,
                              verify_sigstore_bundle)
from proofing.util import load
from conftest import sign_manifest


@pytest.fixture(scope="module")
def fb(gate_run):
    from conftest import GRAPH
    from proofing.graph import open_graph
    out, _ = gate_run
    return run_feedback(out / "evidence.json", open_graph(GRAPH))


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


def test_graph_approve_requires_signature(fb, tmp_path):
    pm = fb["promotion_manifest"]
    g = InMemoryGraph(fb["new_snapshot"])
    with pytest.raises(FeedbackError):
        approve_promotion(pm, g, "human:graph-owner", pm["manifest_sha256"], True)
    _, pub, signature = sign_manifest(pm["manifest_sha256"], "human:graph-owner", tmp_path)
    new = approve_promotion(pm, g, "human:graph-owner", pm["manifest_sha256"], True,
                            signature=signature, public_key=pub)
    assert new["approval"]["signature"]["status"] == "verified"
    assert new["approval"]["approver_identity"]["authenticated"] is True


def test_tampered_signature_and_sod(fb, tmp_path):
    pm = fb["promotion_manifest"]
    g = InMemoryGraph(fb["new_snapshot"])
    _, pub, signature = sign_manifest(pm["manifest_sha256"], "human:graph-owner", tmp_path)
    bad = copy.deepcopy(signature)
    bad["value"] = signature["value"][:-4] + "AAAA"
    with pytest.raises(FeedbackError):
        approve_promotion(pm, g, "human:graph-owner", pm["manifest_sha256"], True,
                          signature=bad, public_key=pub)
    selfp = copy.deepcopy(pm)
    selfp["provenance"]["proposer"] = "human:graph-owner"
    from proofing.graph_feedback import manifest_hash
    selfp["manifest_sha256"] = manifest_hash(selfp)
    _, pub2, sig2 = sign_manifest(selfp["manifest_sha256"], "human:graph-owner", tmp_path)
    with pytest.raises(FeedbackError):
        approve_promotion(selfp, g, "human:graph-owner", selfp["manifest_sha256"], True,
                          signature=sig2, public_key=pub2)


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

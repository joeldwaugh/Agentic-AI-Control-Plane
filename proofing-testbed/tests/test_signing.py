import copy

import pytest

from proofing.graph import InMemoryGraph
from proofing.graph_feedback import FeedbackError, approve_promotion, run_feedback
from conftest import sign_manifest


@pytest.fixture(scope="module")
def fb(gate_run):
    from conftest import GRAPH
    from proofing.graph import open_graph
    out, _ = gate_run
    return run_feedback(out / "evidence.json", open_graph(GRAPH))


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

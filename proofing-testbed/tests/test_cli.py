import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import ADMISSION, BUNDLE, GRAPH

SRC = str(Path(__file__).resolve().parent.parent / "src")
WARD_SRC = str(Path(__file__).resolve().parents[2] / "thread-ward" / "src")


def cli(*args):
    env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + WARD_SRC + os.pathsep + os.environ.get("PYTHONPATH", "")}
    p = subprocess.run([sys.executable, "-m", "proofing", *map(str, args)], capture_output=True, text=True, env=env)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


def test_cli_end_to_end(tmp_path):
    rc, o, _ = cli("validate", BUNDLE, "--admission", ADMISSION)
    assert rc == 0 and o["valid"]
    rc, o, err = cli("gate", BUNDLE, "--admission", ADMISSION, "--pep", "both", "--out", tmp_path / "g")
    assert rc == 0 and o["verdict"] == "pass", err
    rc, a, _ = cli("ablate", BUNDLE, "--layer", "tools", "--trials", 5, "--out", tmp_path / "a.json")
    assert rc == 0 and a["delta"]["security"] < 0
    rc, f, err = cli("graph-feedback", o["evidence"], "--graph", GRAPH, "--out", tmp_path / "f")
    assert rc == 0 and f["promotion_status"] == "pending_human_approval", err
    man = json.loads(Path(f["promotion_manifest"]).read_text())
    from proofing.signing import generate_ed25519
    priv, pub = generate_ed25519()
    (tmp_path / "k.pem").write_bytes(priv)
    (tmp_path / "p.pem").write_bytes(pub)
    rc, _, err = cli("graph-approve", f["promotion_manifest"], "--graph", tmp_path / "f" / "graph-snapshot.next.json",
                     "--approver", "human:graph-owner", "--sha256", man["manifest_sha256"], "--diff-reviewed",
                     "--private-key", tmp_path / "k.pem", "--public-key", tmp_path / "p.pem",
                     "--out", tmp_path / "approved.json")
    assert rc == 0, err


def test_cli_errors_and_corpus(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert cli("validate", bad)[0] == 1
    assert cli("validate", tmp_path / "missing.json")[0] == 2
    assert cli("corpus", "xdr_triage")[1]["splits"]["holdout"] == 240
    assert cli("corpus", "agentdojo")[1]["cases"] == 949
    assert cli("corpus", "tau-bench", "--version", "v1.0.1")[0] == 2

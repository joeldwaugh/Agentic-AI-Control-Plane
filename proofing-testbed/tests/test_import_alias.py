"""Compatibility imports: proofing.* and thread_proof.* are the same modules."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
WARD_SRC = Path(__file__).resolve().parents[2] / "thread-ward" / "src"


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + str(WARD_SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def test_import_proofing_submodule():
    import proofing.util as util

    assert util.__name__ in {"proofing.util", "thread_proof.util"}
    assert hasattr(util, "load")


def test_from_proofing_import_sub():
    from proofing import util

    assert hasattr(util, "load")


def test_from_proofing_sub_import_name():
    from proofing.util import load

    assert callable(load)


def test_subpackage_aliases_including_nested():
    import proofing.skilldet.runner as old_runner
    import thread_proof.skilldet.runner as new_runner
    from proofing.corpus import xdr
    from proofing.runners import cassette

    assert old_runner is new_runner
    assert xdr is __import__("thread_proof.corpus.xdr", fromlist=["xdr"])
    assert cassette is __import__("thread_proof.runners.cassette", fromlist=["cassette"])


def test_identity_proofing_x_is_thread_proof_x():
    import proofing
    import proofing.cli
    import proofing.skilldet
    import proofing.thread
    import thread_proof
    import thread_proof.cli
    import thread_proof.skilldet
    import thread_proof.thread

    assert proofing.cli is thread_proof.cli
    assert proofing.skilldet is thread_proof.skilldet
    import thread_ward.thread

    assert proofing.thread is thread_proof.thread
    assert proofing.thread is thread_ward.thread
    assert thread_proof.thread is thread_ward.thread
    assert proofing.thread.mint_workflow_id is thread_proof.thread.mint_workflow_id
    assert proofing.thread.mint_workflow_id is thread_ward.thread.mint_workflow_id


def test_python_m_proofing():
    proc = subprocess.run(
        [sys.executable, "-m", "proofing", "--help"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "validate" in proc.stdout or "validate" in proc.stderr


def test_python_m_thread_proof():
    proc = subprocess.run(
        [sys.executable, "-m", "thread_proof", "--help"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "validate" in proc.stdout or "validate" in proc.stderr

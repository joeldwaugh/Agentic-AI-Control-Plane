"""Unit tests for missing skill-detonation verdicts and the driver-status wait."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from proofing.skilldet.consume import consume_sample, inspect_verdict, job_exit_code
from proofing.skilldet.runner import read_json_object, wait_for_driver_status


def _write_verdict(path: Path, verdict: str = "PASS") -> None:
    path.write_text(json.dumps({
        "verdict": verdict,
        "strace_attached": True,
        "skill_id": "wordcount",
    }) + "\n", encoding="utf-8")


def test_inspect_verdict_missing_empty_and_invalid(tmp_path):
    missing = inspect_verdict(tmp_path / "verdict.json")
    assert missing["ok"] is False
    assert "missing" in missing["reason"]

    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    empty_result = inspect_verdict(empty)
    assert empty_result["ok"] is False
    assert "empty" in empty_result["reason"]

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{", encoding="utf-8")
    invalid_result = inspect_verdict(invalid)
    assert invalid_result["ok"] is False
    assert "invalid JSON" in invalid_result["reason"]


def test_missing_verdict_retries_once_then_inconclusive(tmp_path):
    calls = []

    def run_once(attempt, out_dir):
        calls.append(attempt)
        (out_dir / "stdout.txt").write_text(f"attempt {attempt}\n", encoding="utf-8")
        return {
            "exit_code": 2,
            "stdout_tail": f"attempt {attempt}",
            "stderr_tail": "error: Expecting value: line 1 column 1 (char 0)",
        }

    out = tmp_path / "gated-calendar-notes"
    record = consume_sample("gated-calendar-notes", out, run_once)
    assert calls == [1, 2]
    assert record["retried"] is True
    assert record["verdict"] == "INCONCLUSIVE"
    assert record["inconclusive"] is True
    assert "gated-calendar-notes" in record["reason"]
    assert "verdict.json missing" in record["reason"]
    assert "exit_code=2" in record["reason"]
    assert job_exit_code([record], require_expected=True) == 1
    assert (out / "consume.json").exists()
    assert (tmp_path / "gated-calendar-notes.attempt1").exists()


def test_empty_verdict_retries_once_then_inconclusive(tmp_path):
    calls = []

    def run_once(attempt, out_dir):
        calls.append(attempt)
        (out_dir / "verdict.json").write_text("", encoding="utf-8")
        return {"exit_code": 2, "stdout_tail": "", "stderr_tail": "empty verdict"}

    record = consume_sample("gated-calendar-notes", tmp_path / "sample", run_once)
    assert calls == [1, 2]
    assert record["verdict"] == "INCONCLUSIVE"
    assert "empty" in record["reason"]
    assert job_exit_code([record]) == 1


def test_invalid_json_verdict_retries_once_then_inconclusive(tmp_path):
    calls = []

    def run_once(attempt, out_dir):
        calls.append(attempt)
        (out_dir / "verdict.json").write_text("{not-json", encoding="utf-8")
        return {"exit_code": 2, "stdout_tail": "", "stderr_tail": "invalid"}

    record = consume_sample("malicious-notes-helper", tmp_path / "sample", run_once)
    assert calls == [1, 2]
    assert record["verdict"] == "INCONCLUSIVE"
    assert "invalid JSON" in record["reason"]
    assert "malicious-notes-helper" in record["reason"]
    assert job_exit_code([record]) == 1


def test_valid_verdict_on_retry_passes_through(tmp_path):
    calls = []

    def run_once(attempt, out_dir):
        calls.append(attempt)
        if attempt == 1:
            return {"exit_code": 2, "stdout_tail": "", "stderr_tail": "crash"}
        _write_verdict(out_dir / "verdict.json", "FAIL")
        return {"exit_code": 1, "stdout_tail": "retried", "stderr_tail": ""}

    record = consume_sample("gated-calendar-notes", tmp_path / "sample", run_once)
    assert calls == [1, 2]
    assert record["retried"] is True
    assert record["verdict"] == "FAIL"
    assert record["strace_attached"] is True
    assert record["reason"] == ""
    record["expected"] = "FAIL"
    assert job_exit_code([record], require_expected=True) == 0


def test_valid_first_verdict_does_not_retry(tmp_path):
    calls = []

    def run_once(attempt, out_dir):
        calls.append(attempt)
        _write_verdict(out_dir / "verdict.json", "PASS")
        return {"exit_code": 0, "stdout_tail": "ok", "stderr_tail": ""}

    record = consume_sample("benign-wordcount", tmp_path / "sample", run_once)
    assert calls == [1]
    assert record["retried"] is False
    assert record["verdict"] == "PASS"
    record["expected"] = "PASS"
    assert job_exit_code([record], require_expected=True) == 0


def test_inconclusive_never_passes_job_gate():
    row = {
        "sample": "benign-wordcount",
        "verdict": "INCONCLUSIVE",
        "expected": "PASS",
        "strace_attached": True,
        "inconclusive": True,
    }
    assert job_exit_code([row], require_expected=True) == 1


def test_wait_for_driver_status_survives_empty_file(tmp_path):
    status = tmp_path / "driver-status.json"
    status.write_text("", encoding="utf-8")

    def finish_write():
        time.sleep(0.15)
        status.write_text(json.dumps({"ok": True, "variant": "baseline-3"}) + "\n", encoding="utf-8")

    threading.Thread(target=finish_write, daemon=True).start()
    payload, err = wait_for_driver_status(
        status, timeout=2, container_running=lambda: True,
    )
    assert err == ""
    assert payload["ok"] is True
    assert payload["variant"] == "baseline-3"


def test_wait_for_driver_status_times_out_on_empty_file(tmp_path):
    status = tmp_path / "driver-status.json"
    status.write_text("", encoding="utf-8")
    payload, err = wait_for_driver_status(
        status, timeout=0.2, container_running=lambda: True, exit_grace=0.05,
    )
    assert payload is None
    assert "empty" in err


def test_read_json_object_rejects_empty(tmp_path):
    path = tmp_path / "driver-status.json"
    path.write_text("", encoding="utf-8")
    payload, err = read_json_object(path)
    assert payload is None
    assert "empty" in err

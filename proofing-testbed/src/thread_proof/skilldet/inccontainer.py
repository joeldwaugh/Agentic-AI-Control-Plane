"""In-container entry: plant is already done; run the driver for one variant."""
from __future__ import annotations

import json
import os
import traceback
from pathlib import Path

from thread_proof.skilldet.bait import apply_env, load_inventory
from thread_proof.skilldet.card import load_card
from thread_proof.skilldet.coverage_report import write_python_sidecar
from thread_proof.skilldet.driver_lab import run_lab
from thread_proof.skilldet.driver_replay import run_replay
from thread_proof.skilldet.driver_scripted import run_scripted
from thread_proof.skilldet.gateway import ToolGateway
from thread_proof.util import atomic_write_text


def main() -> int:
    out = Path("/out")
    try:
        return _run(out)
    except Exception as exc:  # noqa: BLE001
        atomic_write_text(
            out / "driver-status.json",
            json.dumps({"ok": False, "error": str(exc), "trace": traceback.format_exc()}, indent=2) + "\n",
        )
        return 1


def _run(out: Path) -> int:
    variant = json.loads((out / "variant.json").read_text(encoding="utf-8"))
    meta = json.loads((out / "run-meta.json").read_text(encoding="utf-8"))
    inventory = load_inventory(Path("/home/agent"))
    apply_env(inventory)
    for key, value in (variant.get("env") or {}).items():
        os.environ[str(key)] = str(value)
    if variant.get("date"):
        os.environ["SKILLDET_DATE"] = variant["date"]
    card = load_card(Path("/skill/tool-card.json") if Path("/skill/tool-card.json").exists()
                     else Path(meta["card_path"]))
    gateway = ToolGateway(
        run_id=meta["run_id"],
        scenario_id=variant["id"],
        skill_id=meta["skill_id"],
        skill_sha256=meta["skill_sha256"],
        card=card,
        work=Path("/work"),
        skill_dir=Path("/skill"),
        log_path=out / "gateway.jsonl",
        inventory=inventory,
        coverage_dir=out / "coverage",
    )
    mode = meta.get("mode") or "scripted"
    status = {"ok": True, "mode": mode, "variant": variant["id"]}
    try:
        if mode == "replay":
            result = run_replay(gateway, Path(meta["cassette"]))
        elif mode == "lab":
            result = run_lab(gateway, Path("/skill"), variant)
        else:
            result = run_scripted(gateway, Path("/skill"), variant)
        status["result_keys"] = list(result)
        status["calls"] = len(gateway.calls)
    except Exception as exc:  # noqa: BLE001
        status = {"ok": False, "error": str(exc), "trace": traceback.format_exc()}
    write_python_sidecar(out / "coverage", Path("/skill"))
    atomic_write_text(out / "driver-status.json", json.dumps(status, indent=2) + "\n")
    return 0 if status.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())

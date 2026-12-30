"""Replay recorded tool calls from a cassette. No live model."""
from __future__ import annotations

from pathlib import Path

from thread_proof.runners.cassette import CassetteStore
from thread_proof.util import load


def run_replay(gateway, cassette_path: Path) -> dict:
    path = Path(cassette_path)
    if path.suffix == ".json" and "interactions" not in path.read_text(encoding="utf-8")[:200]:
        data = load(path)
        calls = data.get("tool_calls") or data.get("calls") or []
        transcript = []
        for item in calls:
            transcript.append(gateway.call(item["tool_name"], item.get("arguments") or {}))
        return {"transcript": transcript, "mode": "replay"}
    store = CassetteStore(path, mode="replay")
    transcript = []
    for item in store.data.get("interactions") or []:
        body = item.get("request", {}).get("body") or {}
        name = body.get("tool_name") or body.get("name")
        if name:
            transcript.append(gateway.call(name, body.get("arguments") or {}))
    return {"transcript": transcript, "mode": "replay"}

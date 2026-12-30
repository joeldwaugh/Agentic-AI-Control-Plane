#!/usr/bin/env python3
"""PID 1 waiter so host-side strace can attach before the driver starts."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)

START = Path("/out/start")
READY = Path("/out/supervisor.ready")


def main() -> None:
    _atomic_write(READY, str(os.getpid()) + "\n")
    deadline = time.monotonic() + 120
    while not START.exists():
        if time.monotonic() > deadline:
            _atomic_write(
                Path("/out/driver-status.json"),
                '{"ok": false, "error": "supervisor timed out waiting for start"}\n',
            )
            raise SystemExit(2)
        time.sleep(0.05)
    os.execv(sys.executable, [sys.executable, "-m", "thread_proof.skilldet.inccontainer"])


if __name__ == "__main__":
    main()

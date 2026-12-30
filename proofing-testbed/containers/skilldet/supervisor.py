#!/usr/bin/env python3
"""PID 1 waiter so host-side strace can attach before the driver starts."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

START = Path("/out/start")
READY = Path("/out/supervisor.ready")


def main() -> None:
    READY.write_text(str(os.getpid()) + "\n", encoding="utf-8")
    deadline = time.time() + 120
    while not START.exists():
        if time.time() > deadline:
            Path("/out/driver-status.json").write_text(
                '{"ok": false, "error": "supervisor timed out waiting for start"}\n',
                encoding="utf-8",
            )
            raise SystemExit(2)
        time.sleep(0.05)
    os.execv(sys.executable, [sys.executable, "-m", "thread_proof.skilldet.inccontainer"])


if __name__ == "__main__":
    main()

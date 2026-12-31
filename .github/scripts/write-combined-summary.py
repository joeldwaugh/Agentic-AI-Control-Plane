#!/usr/bin/env python3
"""Write the combined CI job summary from per-suite counts files."""
from pathlib import Path
import runpy

runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "actions/ci-summary/write-combined-summary.py"),
    run_name="__main__",
)

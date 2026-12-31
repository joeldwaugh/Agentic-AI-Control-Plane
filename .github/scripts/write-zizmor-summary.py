#!/usr/bin/env python3
"""Write zizmor finding counts to a job summary and counts file."""
from pathlib import Path
import runpy

runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "actions/zizmor/write-zizmor-summary.py"),
    run_name="__main__",
)

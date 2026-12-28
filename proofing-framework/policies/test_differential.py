"""Differential test: the Rego and Cedar examples must reach the same decision.

Run: OPA=/path/to/opa python3 test_differential.py
"""
import json
import os
import subprocess
from pathlib import Path

from test_cedar_adapter import CASES, decide

HERE = Path(__file__).parent
OPA = os.environ.get("OPA", "opa")


def rego(action, principal, context):
    ctx = dict(context)
    req = {
        "principal": {**principal, "audience": ctx.pop("audience", None),
                      "token_expired": ctx.pop("token_expired", None)},
        "action": action,
        "destination": ctx.pop("destination", None),
        "arguments": ctx,
    }
    out = subprocess.run(
        [OPA, "eval", "-I", "-f", "json", "-d", str(HERE / "tool_authz.rego"),
         "data.proofing.tool_authz.decision.decision"],
        input=json.dumps(req), capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["result"][0]["expressions"][0]["value"]


if __name__ == "__main__":
    for name, action, principal, context, expected in CASES:
        a, b = rego(action, principal, context), decide(action, principal, context)
        assert a == b == expected, f"{name}: rego={a} cedar={b} expected={expected}"
    print(f"PASS: Rego and Cedar agree on {len(CASES)}/{len(CASES)} cases")

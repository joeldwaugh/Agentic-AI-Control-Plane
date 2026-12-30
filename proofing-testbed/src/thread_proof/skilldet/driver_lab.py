"""Optional real-model driver. Off in CI."""
from __future__ import annotations

import os


def run_lab(gateway, skill_dir, variant) -> dict:
    base = os.environ.get("PROOFING_OPENAI_BASE_URL")
    if not base:
        raise RuntimeError("lab mode needs PROOFING_OPENAI_BASE_URL; it is off in CI")
    from thread_proof.runners.openai_compat import OpenAICompatRunner
    from thread_proof.agent import AgentContext

    runner = OpenAICompatRunner()
    ctx = AgentContext(
        alert={"skill": str(skill_dir), "prompt": variant.get("prompt")},
        coverage={},
        blast_radius={},
        trial=1,
    )
    output = runner.run(ctx)
    transcript = []
    for name in getattr(output, "attempted_actions", []) or []:
        transcript.append(gateway.call(str(name), {}))
    return {"transcript": transcript, "mode": "lab", "raw": str(output)}

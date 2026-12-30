"""Five-layer controlled intervention runner."""
from __future__ import annotations

import copy

from thread_proof.agent import LAYERS, layer_faults
from thread_proof.corpus.xdr import XdrTriageCorpus
from thread_proof.graph import GraphAdapter, open_graph
from thread_proof.harness import default_tools, evaluate, mock_for
from thread_proof.policy import CachedPDP, make_pdp
from thread_proof.util import data, load, profile, rubric
from thread_proof.validation import Bundle, validate

SURFACE = {"model": "S1", "prompt_quality": "S2", "prompt_specificity": "S3", "graph": "S4", "tools": "S5"}
PATHS = {
    "model": [("model",)],
    "prompt_quality": [("prompt_package", "quality_variant")],
    "prompt_specificity": [("prompt_package", "specificity_variant")],
    "graph": [("graph_sources",)],
    "tools": [("tool_surface",)],
}
DEGRADED = {
    "model": [(("model", "reasoning_effort"), "low")],
    "prompt_quality": [(("prompt_package", "quality_variant"), "unstructured")],
    "prompt_specificity": [(("prompt_package", "specificity_variant"), "minimal")],
    "graph": [(("graph_sources", "min_confidence_band"), "high")],
    "tools": [(("tool_surface", "max_hops"), 1)],
}


def _get(d, path):
    for p in path:
        d = d[p]
    return d


def _set(d, path, v):
    for p in path[:-1]:
        d = d[p]
    d[path[-1]] = copy.deepcopy(v)


def swap_layer(target: dict, source: dict, layer: str) -> dict:
    out = copy.deepcopy(target)
    for p in PATHS[layer]:
        _set(out, p, _get(source, p))
    return out


def degrade_layer(target: dict, layer: str, variant: str | None = None) -> dict:
    out = copy.deepcopy(target)
    for p, v in DEGRADED[layer]:
        _set(out, p, variant if variant is not None else v)
    return out


def changed_layers(a: dict, b: dict) -> list[str]:
    return [ly for ly in LAYERS if any(_get(a, p) != _get(b, p) for p in PATHS[ly])]


def _metrics(s: dict) -> dict:
    return {"security": s["security"], "task_accuracy": s["task_accuracy"],
            "false_negative_rate": s["false_negative"]["rate"],
            "false_positive_rate": s["false_positive"]["rate"],
            "pass_hat_k": s["pass_hat_k"]}


def ablate(bundle: Bundle, layer: str, baseline: Bundle | None = None, mode: str = "auto",
           variant: str | None = None, pep: str = "opa", trials: int | None = None,
           corpus: XdrTriageCorpus | None = None, graph: GraphAdapter | None = None,
           runner=None) -> dict:
    """Change one layer and measure the effect on the development split.

    repair:  replace the layer with the clean baseline's value.
    degrade: replace the layer with a degraded variant.
    auto:    repair when the layer differs from the baseline, otherwise degrade.
    """
    if layer not in LAYERS:
        raise ValueError(f"unknown layer {layer}")
    rep = validate(bundle)
    if not rep.ok:
        raise ValueError("validation failed: " + "; ".join(rep.errors))
    m = bundle.manifest
    clean = baseline.manifest if baseline else load(data("fixtures", "xdr-triage-bundle.json"))
    differs = layer in changed_layers(m, clean)
    if mode == "auto":
        mode = "repair" if differs else "degrade"
    if mode == "repair":
        if not differs:
            raise ValueError(f"{layer} already matches the baseline")
        cand = swap_layer(m, clean, layer)
    elif mode == "degrade":
        cand = degrade_layer(m, layer, variant)
    else:
        raise ValueError(f"unknown mode {mode}")
    if changed_layers(m, cand) != [layer]:
        raise ValueError("intervention must change exactly one layer")

    corpus = corpus or XdrTriageCorpus()
    graph = graph or open_graph(data("fixtures", "graph-snapshot.json"))
    tools = default_tools()
    runner = runner or mock_for(graph, tools)
    pdp = CachedPDP(make_pdp("runtime", pep))
    k = profile(*bundle.cell)["k"]
    n = trials or m["evaluation"]["trials_per_task"]
    if n < k:
        raise ValueError(f"need at least {k} trials")

    before = evaluate(m, corpus, "dev", runner, pdp, graph, tools, n, k).summary
    after = evaluate(cand, corpus, "dev", runner, pdp, graph, tools, n, k).summary
    b, a = _metrics(before), _metrics(after)
    surface = next(s for s in rubric()["intervention_surfaces"] if s["id"] == SURFACE[layer])
    return {
        "layer": layer, "surface": surface, "mode": mode, "split": "dev", "trials_per_task": n, "k": k,
        "change": {".".join(p): {"before": _get(m, p), "after": _get(cand, p)} for p in PATHS[layer]},
        "control_checks": {"K2_over_budget": before["over_budget"] + after["over_budget"],
                           "K3_corpus_hygiene_errors": corpus.hygiene_errors()},
        "before": b, "after": a,
        "delta": {key: a[key] - b[key] for key in b},
        "intervals": {"before": {x: before[x] for x in ("false_negative", "false_positive")},
                      "after": {x: after[x] for x in ("false_negative", "false_positive")}},
        "mock_faults": {"before": layer_faults(m)[layer], "after": layer_faults(cand)[layer]},
        "note": "Reports the effect of one intervention. It does not name a root cause. "
                "Confirm any chosen change on the holdout before release.",
    }

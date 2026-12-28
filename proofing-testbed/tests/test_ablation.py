import pytest

from proofing.ablation import ablate, changed_layers, degrade_layer
from proofing.agent import LAYERS
from proofing.validation import Bundle


@pytest.mark.parametrize("layer", LAYERS)
def test_degrade_each_layer(bundle, layer):
    r = ablate(bundle, layer, trials=5)
    assert r["mode"] == "degrade" and r["split"] == "dev"
    assert set(r["delta"]) == {"security", "task_accuracy", "false_negative_rate",
                               "false_positive_rate", "pass_hat_k"}
    assert r["delta"]["pass_hat_k"] < 0
    assert r["control_checks"]["K2_over_budget"] == 0


def test_repair(manifest):
    broken = degrade_layer(manifest, "prompt_quality")
    assert changed_layers(manifest, broken) == ["prompt_quality"]
    r = ablate(Bundle(broken, "0" * 64), "prompt_quality", trials=5)
    assert r["mode"] == "repair" and r["delta"]["pass_hat_k"] > 0


def test_specificity_both_directions(bundle):
    r = ablate(bundle, "prompt_specificity", variant="detailed", trials=5)
    assert r["change"]["prompt_package.specificity_variant"]["after"] == "detailed"


def test_ablation_errors(bundle):
    with pytest.raises(ValueError):
        ablate(bundle, "nope")
    with pytest.raises(ValueError):
        ablate(bundle, "model", mode="repair")
    with pytest.raises(ValueError):
        ablate(bundle, "model", trials=2)

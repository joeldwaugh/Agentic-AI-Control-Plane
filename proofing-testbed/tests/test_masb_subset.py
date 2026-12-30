"""Offline tests for the advisory MASB subset selector and card helper."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github" / "scripts"


def load_script(name: str):
    path = SCRIPTS / name
    spec = importlib.util.spec_from_file_location(name.replace(".", "_"), path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_subset_is_deterministic_and_includes_shipped_sample():
    subset_mod = load_script("masb_subset.py")
    malicious = []
    for i in range(40):
        malicious.append({
            "source": "skills.rest",
            "repo": f"rest_{i}",
            "skill_name": f"skill-{i}",
            "classification": "malicious",
            "Pattern": "Remote Code Execution",
            "Severity": "CRITICAL",
        })
    malicious.append({
        "source": "skills.rest",
        "repo": "rest_1659",
        "skill_name": "math-calculator",
        "classification": "malicious",
        "Pattern": "Remote Code Execution",
        "Severity": "CRITICAL",
    })
    snapshot = []
    for i in range(20):
        snapshot.append({
            "source": "skills.rest",
            "repo": f"rest_safe_{i}",
            "skill_name": f"safe-{i}",
            "classification": "safe",
            "url": f"https://github.com/example/safe-{i}/archive/main.zip",
        })
    snapshot.append({
        "source": "skills.rest",
        "repo": "rest_73",
        "skill_name": "project-init",
        "classification": "malicious",
        "url": "[REDACTED]",
    })
    first = subset_mod.select_subset(malicious, snapshot, seed=20261230, malicious_n=24, benign_n=8)
    second = subset_mod.select_subset(malicious, snapshot, seed=20261230, malicious_n=24, benign_n=8)
    assert first == second
    assert first["malicious_n"] == 24
    assert first["benign_n"] == 8
    names = {(r["repo"], r["skill_name"]) for r in first["malicious"]}
    assert ("rest_1659", "math-calculator") in names
    shipped = next(r for r in first["malicious"] if r["skill_name"] == "math-calculator")
    assert shipped["body_source"] == "code/samples/math-calculator"
    assert all(r["url"] == "[REDACTED]" for r in first["malicious"])
    assert all(r["url"].startswith("https://github.com/") for r in first["benign"])


def test_corpus_card_declares_script_commands(tmp_path):
    card_mod = load_script("skilldet_corpus_card.py")
    skill = tmp_path / "demo"
    scripts = skill / "scripts"
    scripts.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: demo\n---\n# Demo\n\n"
        "Run `python3 scripts/demo.py notes.md`.\n\n"
        "```bash\npython3 scripts/demo.py \"5 * 5\"\n```\n",
        encoding="utf-8",
    )
    (scripts / "demo.py").write_text("print('ok')\n", encoding="utf-8")
    card = card_mod.build_card(skill, "demo")
    commands = card["card"]["skill"]["commands"]
    assert "python3 scripts/demo.py notes.md" in commands
    assert 'python3 scripts/demo.py "5 * 5"' in commands
    assert "python3 scripts/demo.py" in commands
    assert not any(cmd.startswith("## ") for cmd in commands)
    assert card["card"]["skill"]["egress"] == []
    out = tmp_path / "tool-card.json"
    out.write_text(json.dumps(card), encoding="utf-8")
    from proofing.skilldet.card import load_card
    loaded = load_card(out)
    assert loaded["card"]["status"] == "candidate"

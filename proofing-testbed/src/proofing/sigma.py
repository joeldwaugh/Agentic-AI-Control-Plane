"""Structural Sigma validator with optional pySigma integration.

pySigma is LGPL-2.1 and is an optional extra. Core validation is a clean
structural check so the Apache-2.0 package does not take a copyleft runtime
dependency.
"""
from __future__ import annotations

import re

REQUIRED = ("title", "id", "status", "logsource", "detection")
ID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class SigmaError(ValueError):
    pass


def parse_sigma(text: str) -> dict:
    try:
        import yaml
    except ImportError as e:
        raise SigmaError("PyYAML is required to parse Sigma rules") from e
    docs = list(yaml.safe_load_all(text))
    if not docs or not isinstance(docs[0], dict):
        raise SigmaError("Sigma rule is not a YAML mapping")
    return docs[0]


def validate_sigma(rule: dict | str, allowed_fields: set[str] | None = None) -> dict:
    obj = parse_sigma(rule) if isinstance(rule, str) else rule
    missing = [k for k in REQUIRED if k not in obj]
    if missing:
        raise SigmaError("missing Sigma fields: " + ", ".join(missing))
    if not isinstance(obj["logsource"], dict) or not obj["logsource"]:
        raise SigmaError("logsource must be a non-empty mapping")
    det = obj["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("detection.condition is required")
    if not ID_RE.match(str(obj["id"])):
        raise SigmaError("Sigma id is not a UUID-like identifier")
    fields = set()
    for key, val in det.items():
        if key == "condition":
            continue
        if isinstance(val, dict):
            fields.update(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, dict):
                    fields.update(item)
    unknown = sorted(fields - allowed_fields) if allowed_fields is not None else []
    pysigma = _optional_pysigma(obj)
    return {"valid": not unknown, "fields": sorted(fields), "unknown_fields": unknown,
            "pysigma": pysigma, "title": obj["title"]}


def _optional_pysigma(rule: dict) -> dict:
    try:
        from sigma.rule import SigmaRule
    except ImportError:
        return {"available": False, "ok": None}
    try:
        import yaml
        SigmaRule.from_yaml(yaml.safe_dump(rule))
        return {"available": True, "ok": True}
    except Exception as e:
        return {"available": True, "ok": False, "error": str(e)}

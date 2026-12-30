"""Schema and consistency validation for bundles and admission records."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from thread_proof.util import data, file_sha256, load, profile, schema, sha256


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    s = schema(name)
    Draft202012Validator.check_schema(s)
    return Draft202012Validator(s, format_checker=FormatChecker())


def schema_errors(name: str, obj) -> list[str]:
    out = []
    for e in sorted(validator(name).iter_errors(obj), key=lambda e: list(map(str, e.path))):
        loc = "/".join(map(str, e.path)) or "<root>"
        out.append(f"{loc}: {e.message}")
    return out


@dataclass
class Bundle:
    manifest: dict
    sha256: str
    path: Path | None = None

    @classmethod
    def from_file(cls, path) -> "Bundle":
        raw = Path(path).read_bytes()
        import json
        return cls(json.loads(raw), sha256(raw), Path(path))

    @property
    def ref(self) -> dict:
        return {"bundle_id": self.manifest["bundle_id"], "version": self.manifest["version"],
                "manifest_sha256": self.sha256}

    @property
    def cell(self) -> tuple[str, str]:
        return self.manifest["consequence_ceiling"], self.manifest["autonomy_level"]


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def load_admission(path) -> list[dict]:
    obj = load(path)
    return obj if isinstance(obj, list) else [obj]


def bundle_errors(m: dict) -> list[str]:
    errs = schema_errors("bundle-manifest.schema.json", m)
    if errs:
        return errs
    prof = profile(m["consequence_ceiling"], m["autonomy_level"])
    ev = m["evaluation"]
    if prof["status"] == "prohibited":
        errs.append("prohibited C x L cell")
    elif ev["trials_per_task"] < prof["min_trials_per_task"]:
        errs.append(f"evaluation/trials_per_task below {prof['min_trials_per_task']} for {prof['band']}")
    if ev["dev_set_sha256"] == ev["holdout_set_sha256"]:
        errs.append("evaluation: dev and holdout sets are identical")
    ts = m["tool_surface"]
    if set(ts["tool_scopes"]) != set(ts["exposed_tools"]):
        errs.append("tool_surface: tool_scopes must cover exactly the exposed tools")
    missing = set(ts["tool_scopes"].values()) - set(m["identity"]["scopes"])
    if missing:
        errs.append(f"identity: missing scopes {sorted(missing)}")
    return errs


def admission_errors(bundle: Bundle, records: list[dict]) -> list[str]:
    errs: list[str] = []
    m = bundle.manifest
    from thread_ward.util import policy_data
    policy = file_sha256(policy_data("admission", "admission.rego"))
    covered: set[str] = set()
    ids = set()
    for i, r in enumerate(records):
        se = schema_errors("admission-record.schema.json", r)
        if se:
            errs += [f"admission[{i}]/{e}" for e in se]
            continue
        aid = r["artifact_id"]
        if aid in ids:
            errs.append(f"{aid}: duplicate admission record")
        ids.add(aid)
        if r["bundle"] != bundle.ref:
            errs.append(f"{aid}: bound to another manifest")
        if r["policy_sha256"] != policy:
            errs.append(f"{aid}: stale admission policy")
        q = r["input"]
        if (q["consequence"], q["autonomy"]) != bundle.cell:
            errs.append(f"{aid}: cell differs from bundle")
        if q["stage"] != "promote":
            errs.append(f"{aid}: not a promotion record")
        covered.update(r["covers"])
    needed = set(m["tool_surface"]["exposed_tools"])
    if m["model"]["deployment_tier"] == "local-private":
        needed.add("model")
    errs += [f"{p}: no admission record" for p in sorted(needed - covered)]
    return errs


def validate(bundle: Bundle, records: list[dict] | None = None) -> Report:
    rep = Report(bundle_errors(bundle.manifest))
    if rep.ok and records is not None:
        rep.errors += admission_errors(bundle, records)
    return rep

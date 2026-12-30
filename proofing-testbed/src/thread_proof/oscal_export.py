"""Thin OSCAL evidence exporter for Proofthread.

Reads artifacts that already exist (CI results, skill-detonation results,
THREAD-stamped gateway audit records, Tool Card registry) and writes OSCAL
component-definition, assessment-plan, and assessment-results documents.

OSCAL models and validation come from compliance-trestle (Apache-2.0),
originally contributed by IBM. This module does not hand-roll OSCAL models.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from thread_proof.audit_ref import AuditRefError, verify_audit_ref
from thread_proof.oscal_catalog import (CATALOG_URL, CATALOG_VERSION, CatalogError,
                                    catalog_version, load_catalog,
                                    require_objectives)
from thread_proof.registry import admitted, load_registry
from thread_proof.util import data, dump, file_sha256, load

NS = "https://joelwaugh.pages.dev/ns/proofthread"
UUID_NS = uuid.UUID("6f0d2c1a-9b84-5e37-a1c0-4d8e7f2b5a90")
PROP_THREAD = "thread-workflow-id"
PROP_AUDIT = "gateway-audit-id"
PROP_CARD = "tool-card-id"
PROP_OUTCOME = "check-outcome"
PROP_COVERAGE = "coverage"
NEVER_SATISFIED = frozenset({"INCONCLUSIVE", "DORMANT_CODE"})
PRIVILEGED_ACTIONS = frozenset({
    "isolate_host", "rotate_credential", "deploy_detection_rule", "purge_records",
})


class ExportError(ValueError):
    pass


def det_uuid(*parts: str) -> str:
    return str(uuid.uuid5(UUID_NS, "|".join(parts)))


def _now(collected_at: str | None = None) -> str:
    if collected_at:
        return collected_at
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def mapping_path() -> Path:
    return data("oscal", "mapping.yaml")


def component_definition_path() -> Path:
    return data("oscal", "wardthread-component-definition.json")


def load_mapping(path: Path | None = None) -> dict:
    obj = load(path or mapping_path())
    if not isinstance(obj, dict) or not obj.get("mappings"):
        raise ExportError("mapping file is missing mappings")
    return obj


def verify_mapping_ids(mapping: dict, catalog: dict) -> dict:
    version = catalog_version(catalog)
    if version and version != CATALOG_VERSION:
        raise ExportError(f"catalog version {version} is not {CATALOG_VERSION}")
    ids = [row["objective_id"] for row in mapping["mappings"]]
    return require_objectives(catalog, ids)


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _iter_files(root: Path, names: tuple[str, ...]) -> list[Path]:
    if not root.exists():
        return []
    found = []
    for name in names:
        found.extend(root.rglob(name))
    return sorted(set(found))


def load_audit_records(path: Path | None) -> list[dict]:
    if path is None:
        return []
    p = Path(path)
    if not p.exists():
        raise ExportError(f"audit records not found: {p}")
    if p.is_dir():
        records = []
        for child in sorted(p.rglob("*")):
            if child.suffix.lower() in {".json", ".jsonl"}:
                records.extend(load_audit_records(child))
        return records
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if p.suffix.lower() == ".jsonl" or "\n" in text and not text.startswith("{") and not text.startswith("["):
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        obj = json.loads(text)
        rows = obj if isinstance(obj, list) else obj.get("records") or obj.get("events") or [obj]
    out = []
    for row in rows:
        if isinstance(row, dict) and "gateway_audit_ref" in row:
            out.append(row["gateway_audit_ref"])
        elif isinstance(row, dict) and "audit_id" in row:
            out.append(row)
    return out


def verify_audit_records(records: list[dict], public_key: bytes | None) -> list[dict]:
    """Verify every audit-record signature. Fail closed."""
    if not records:
        return []
    if not public_key:
        raise ExportError("audit records require a gateway public key; refusing to emit")
    verified = []
    for ref in records:
        try:
            verify_audit_ref(ref, public_key)
        except AuditRefError as e:
            raise ExportError(f"audit record signature verification failed: {e}") from e
        verified.append(ref)
    return verified


def collect_ci_results(root: Path | None) -> dict:
    if root is None or not Path(root).exists():
        return {"present": False, "files": [], "suites": {}}
    root = Path(root)
    files = []
    suites = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name in {"counts.json", "report.json", "samples.json", "checks.json",
                         "pytest.xml", "evidence.json"}:
            files.append({"path": str(path), "sha256": file_sha256(path)})
        if path.name == "counts.json":
            try:
                payload = _read_json(path)
            except (OSError, json.JSONDecodeError):
                continue
            suites[payload.get("suite") or path.parent.name] = payload
        if path.name == "report.json":
            try:
                payload = _read_json(path)
            except (OSError, json.JSONDecodeError):
                continue
            suites.setdefault("release-gate", payload)
    return {"present": bool(files), "files": files, "suites": suites}


def collect_skilldet(root: Path | None) -> list[dict]:
    if root is None or not Path(root).exists():
        return []
    rows = []
    for path in _iter_files(Path(root), ("verdict.json",)):
        try:
            verdict = _read_json(path)
        except (OSError, json.JSONDecodeError):
            continue
        verdict["_path"] = str(path)
        verdict["_sha256"] = file_sha256(path)
        rows.append(verdict)
    return rows


def collect_registry(path: Path | None = None) -> list[dict]:
    return load_registry(path)


def collect_runtime_window(*, bundle_path: Path | None = None, graph_path: Path | None = None) -> dict:
    """Run a short gateway window and return signed audit records plus the public key.

    Used when CI artifacts do not already include a verifiable audit dump.
    Runtime evidence is aggregated per window, not one observation per call.
    """
    from thread_proof.gateway import Gateway
    from thread_proof.graph import open_graph
    from thread_proof.harness import default_tools
    from thread_proof.policy import make_pdp

    bundle = load(bundle_path or data("fixtures", "xdr-triage-bundle.json"))
    graph = open_graph(graph_path or data("fixtures", "graph-snapshot.json"))
    tools = default_tools()
    gw = Gateway(bundle, make_pdp("runtime", "cedar"), graph, tools)
    allowed = gw.request("read_alert", "alert-001")
    gw.call(allowed)
    denied = gw.request("unregistered_action", "alert-001")
    gw.call(denied)
    records = [e["gateway_audit_ref"] for e in gw.events if e.get("gateway_audit_ref")]
    return {
        "window_id": gw.workflow_id,
        "public_key": gw.audit.public_pem,
        "records": records,
        "events": gw.events,
        "workflow_id": gw.workflow_id,
    }


def _outcome_rank(value: str) -> int:
    order = {"not-satisfied": 3, "inconclusive": 2, "observation": 1, "satisfied": 0}
    return order.get(value, 1)


def evaluate_checks(*, mapping: dict, audit_records: list[dict], registry: list[dict],
                    ci: dict, skilldet: list[dict], bundle: dict | None,
                    inconclusive_as_finding: bool) -> list[dict]:
    """Evaluate mapped checks. Default product is observations; findings come later."""
    results = []
    denies = [r for r in audit_records if r.get("decision") == "deny"]
    allows = [r for r in audit_records if r.get("decision") == "allow"]
    workflow_ids = sorted({r.get("gen_ai.run.id") for r in audit_records if r.get("gen_ai.run.id")})
    audit_ids = [r.get("audit_id") for r in audit_records if r.get("audit_id")]
    card_ids = [c["card"]["id"] for c in registry]
    granted = set(((bundle or {}).get("identity") or {}).get("scopes") or [])
    active = [c for c in registry if admitted(c)]
    unapproved = [c for c in registry if c["card"]["status"] != "active" or not admitted(c)]

    def add(check_id, outcome, detail, extra=None):
        row = mapping_by_id[check_id]
        item = {
            "check_id": check_id,
            "objective_id": row["objective_id"],
            "control_id": row["control_id"],
            "title": row["title"],
            "limit": row["limit"],
            "reviewed": bool(row.get("reviewed")),
            "outcome": outcome,
            "detail": detail,
            "thread_workflow_ids": workflow_ids,
            "gateway_audit_ids": audit_ids[:20],
            "tool_card_ids": card_ids,
        }
        if extra:
            item.update(extra)
        results.append(item)

    mapping_by_id = {row["check_id"]: row for row in mapping["mappings"]}

    if "ac3_deny_out_of_scope" in mapping_by_id:
        ok = bool(denies) and all(r.get("gen_ai.run.id") and r.get("audit_id") for r in denies)
        add("ac3_deny_out_of_scope", "satisfied" if ok else "not-satisfied",
            f"{len(denies)} denied call(s) with THREAD ID and audit ID" if ok
            else "no verified deny record with THREAD ID and audit ID")

    if "ac6_tool_card_scope" in mapping_by_id:
        missing = []
        for card in active:
            scope = card["card"].get("scope") or ""
            if scope and granted and scope not in granted:
                missing.append(f"{card['card']['id']}:{scope}")
        ok = bool(active) and not missing
        add("ac6_tool_card_scope", "satisfied" if ok else "not-satisfied",
            "active Tool Card scopes are within granted identity scopes" if ok
            else ("scope mismatch: " + ", ".join(missing) if missing else "no active Tool Cards"))

    if "ac69_privileged_signed_audit" in mapping_by_id:
        privileged = [r for r in audit_records
                      if r.get("action") in PRIVILEGED_ACTIONS or r.get("decision") == "deny"]
        ok = bool(privileged) and all(r.get("signature") for r in privileged)
        add("ac69_privileged_signed_audit", "satisfied" if ok else "not-satisfied",
            f"{len(privileged)} privileged or denied call(s) carry signatures" if ok
            else "no signed audit of a privileged or denied call")

    if "au3a_event_type" in mapping_by_id:
        ok = bool(audit_records) and all(r.get("action") or r.get("decision") for r in audit_records)
        add("au3a_event_type", "satisfied" if ok else "not-satisfied",
            "audit records name action or decision" if ok else "audit records missing event type")

    if "au3b_event_time" in mapping_by_id:
        ok = bool(audit_records) and all(r.get("issued_at") is not None for r in audit_records)
        add("au3b_event_time", "satisfied" if ok else "not-satisfied",
            "audit records carry issued_at" if ok else "audit records missing event time")

    if "au3e_event_outcome" in mapping_by_id:
        ok = bool(audit_records) and all(r.get("decision") for r in audit_records)
        add("au3e_event_outcome", "satisfied" if ok else "not-satisfied",
            "audit records carry a decision outcome" if ok else "audit records missing outcome")

    if "au93_signature_verification" in mapping_by_id:
        ok = bool(audit_records)
        add("au93_signature_verification", "satisfied" if ok else "not-satisfied",
            f"{len(audit_records)} audit record signature(s) verified" if ok
            else "no audit records were available to verify")

    if "cm75b_deny_unapproved_tools" in mapping_by_id:
        routed = {c["card"]["tool_name"] for c in active}
        leaked = [c["card"]["tool_name"] for c in unapproved if c["card"].get("tool_name") in routed]
        denied_unreg = any(r.get("action") == "unregistered_action" and r.get("decision") == "deny"
                           for r in audit_records)
        ok = bool(active) and not leaked and (denied_unreg or bool(unapproved))
        add("cm75b_deny_unapproved_tools", "satisfied" if ok else "not-satisfied",
            "unapproved Tool Cards are excluded from routing" if ok
            else "unapproved tools were not shown to be denied")

    if "cm8a1_registry_export" in mapping_by_id:
        ok = bool(registry) and all(c["card"].get("id") for c in registry)
        add("cm8a1_registry_export", "satisfied" if ok else "not-satisfied",
            f"exported {len(registry)} Tool Card(s)" if ok else "Tool Card registry export missing")

    if "sa11c2_ci_results" in mapping_by_id:
        ok = bool(ci.get("present"))
        add("sa11c2_ci_results", "satisfied" if ok else "not-satisfied",
            f"stored {len(ci.get('files') or [])} CI result file(s)" if ok
            else "CI result artifacts were not found")

    if "cm42_regression_gate" in mapping_by_id:
        suites = ci.get("suites") or {}
        pytest_ok = (suites.get("pytest") or {}).get("outcome") == "pass"
        gate = suites.get("release-gate") or suites.get("PEP both gates") or {}
        gate_ok = gate.get("verdict") == "pass" or gate.get("outcome") == "pass"
        if not suites:
            outcome = "not-satisfied"
            detail = "regression gate results were not found"
        elif pytest_ok or gate_ok:
            failed = [name for name, row in suites.items()
                      if isinstance(row, dict) and row.get("outcome") == "fail"]
            outcome = "not-satisfied" if failed else "satisfied"
            detail = ("regression suites passed" if not failed
                      else "regression suite failed: " + ", ".join(failed))
        else:
            outcome = "not-satisfied"
            detail = "pytest or release-gate outcome was not a pass"
        add("cm42_regression_gate", outcome, detail)

    if "sc44_skill_detonation" in mapping_by_id:
        if not skilldet:
            add("sc44_skill_detonation", "not-satisfied",
                "no skill-detonation verdict was found",
                extra={"check_outcome": "missing"})
        else:
            verdicts = [str(v.get("verdict") or "") for v in skilldet]
            traced = all(v.get("strace_attached") for v in skilldet)
            blocked = [v for v in verdicts if v in NEVER_SATISFIED]
            if blocked:
                flag_outcome = "not-satisfied" if inconclusive_as_finding else "observation"
                add("sc44_skill_detonation", flag_outcome,
                    "skill detonation returned " + ", ".join(sorted(set(blocked)))
                    + "; INCONCLUSIVE and DORMANT_CODE are never satisfied",
                    extra={"check_outcome": blocked[0], "never_satisfied": True})
            elif traced and all(v in {"PASS", "FAIL"} for v in verdicts):
                # Capability exists. A FAIL still shows the chamber ran.
                add("sc44_skill_detonation", "satisfied",
                    f"{len(skilldet)} skill-detonation run(s) with tracing attached",
                    extra={"check_outcome": "ran"})
            else:
                add("sc44_skill_detonation", "not-satisfied",
                    "skill detonation ran without attached tracing",
                    extra={"check_outcome": "INCONCLUSIVE", "never_satisfied": True})

    return results


def _oscal_document(serialized: dict, key: str) -> dict:
    """Normalize trestle's Model wrapper to a standard OSCAL root key."""
    if key in serialized:
        return serialized
    inner = serialized.get("model") if isinstance(serialized, dict) else None
    if isinstance(inner, dict) and key in inner:
        return {key: inner[key]}
    raise ExportError(f"serialized OSCAL document is missing {key}")


def _require_trestle():
    try:
        import trestle  # noqa: F401
        from trestle.oscal.assessment_plan import AssessmentPlan, Model as PlanModel
        from trestle.oscal.assessment_results import (AssessmentResults, ImportAp,
                                                      Model as ResultsModel, Observation,
                                                      Result)
        from trestle.oscal.common import (BackMatter, Finding, FindingTarget, Hash,
                                          ImportSsp, Metadata, Property, RelevantEvidence,
                                          Resource, ReviewedControls, ControlSelections,
                                          IncludeAll, ObjectiveStatus, Link, Rlink,
                                          SelectControlById, RelatedObservation)
    except ImportError as e:
        raise ExportError(
            "compliance-trestle is required for OSCAL export; "
            'install with pip install -e ".[oscal]"'
        ) from e
    return {
        "AssessmentPlan": AssessmentPlan,
        "PlanModel": PlanModel,
        "AssessmentResults": AssessmentResults,
        "ResultsModel": ResultsModel,
        "ImportAp": ImportAp,
        "Observation": Observation,
        "Result": Result,
        "BackMatter": BackMatter,
        "Finding": Finding,
        "FindingTarget": FindingTarget,
        "Hash": Hash,
        "ImportSsp": ImportSsp,
        "Metadata": Metadata,
        "Property": Property,
        "RelevantEvidence": RelevantEvidence,
        "Resource": Resource,
        "ReviewedControls": ReviewedControls,
        "ControlSelections": ControlSelections,
        "IncludeAll": IncludeAll,
        "ObjectiveStatus": ObjectiveStatus,
        "Link": Link,
        "Rlink": Rlink,
        "SelectControlById": SelectControlById,
        "RelatedObservation": RelatedObservation,
    }


def _prop(Property, name: str, value: str):
    return Property(name=name, ns=NS, value=str(value))


def _metadata(Metadata, title: str, collected: str, remarks: str):
    return Metadata(
        title=title,
        last_modified=collected,
        version="0.1.0",
        oscal_version="1.2.1",
        remarks=remarks,
    )


def _reviewed(mods, mapping: dict):
    uniq = []
    seen = set()
    for row in mapping["mappings"]:
        cid = row["control_id"]
        if cid not in seen:
            seen.add(cid)
            uniq.append(mods["SelectControlById"](control_id=cid))
    selections = mods["ControlSelections"](include_controls=uniq)
    return mods["ReviewedControls"](
        description="Partial control set observed by Proofthread. Coverage is partial.",
        control_selections=[selections],
        props=[_prop(mods["Property"], PROP_COVERAGE, "partial")],
    )


def build_assessment_plan(*, mapping: dict, collected: str, ssp_href: str | None,
                          plan_uuid: str) -> dict:
    mods = _require_trestle()
    href = ssp_href or "#wardthread-ssp-stub"
    plan = mods["AssessmentPlan"](
        uuid=plan_uuid,
        metadata=_metadata(
            mods["Metadata"],
            "Wardthread Proofthread assessment plan stub",
            collected,
            "Minimal assessment-plan stub so assessment-results can reference a plan. "
            "POA&M and SSP are deferred. Evidence supports an assessor's judgment; "
            "it does not replace it.",
        ),
        import_ssp=mods["ImportSsp"](href=href),
        reviewed_controls=_reviewed(mods, mapping),
    )
    return _oscal_document(
        json.loads(mods["PlanModel"](assessment_plan=plan).oscal_serialize_json()),
        "assessment-plan",
    )


def _observation(mods, *, check: dict, collected: str, run_key: str, resources: list[dict]):
    props = [
        _prop(mods["Property"], PROP_OUTCOME, check.get("check_outcome") or check["outcome"]),
        _prop(mods["Property"], PROP_COVERAGE, "partial"),
        _prop(mods["Property"], "limit", check["limit"]),
        _prop(mods["Property"], "check-id", check["check_id"]),
    ]
    for wid in check.get("thread_workflow_ids") or []:
        props.append(_prop(mods["Property"], PROP_THREAD, wid))
    for aid in (check.get("gateway_audit_ids") or [])[:5]:
        props.append(_prop(mods["Property"], PROP_AUDIT, aid))
    for cid in (check.get("tool_card_ids") or [])[:8]:
        props.append(_prop(mods["Property"], PROP_CARD, cid))
    evidence = []
    for res in resources:
        evidence.append(mods["RelevantEvidence"](
            href=f"#{res['uuid']}",
            description=res["title"],
        ))
    return mods["Observation"](
        uuid=det_uuid("observation", run_key, check["check_id"]),
        title=check["title"],
        description=f"{check['detail']}. Limit: {check['limit']}.",
        props=props,
        methods=["TEST"],
        types=["finding"] if check["reviewed"] else ["control-objective"],
        collected=collected,
        relevant_evidence=evidence or None,
    )


def _finding(mods, *, check: dict, observation_uuid: str, run_key: str):
    state = "satisfied" if check["outcome"] == "satisfied" else "not-satisfied"
    return mods["Finding"](
        uuid=det_uuid("finding", run_key, check["check_id"]),
        title=check["title"],
        description=(
            f"{check['detail']}. Limit: {check['limit']}. "
            "This finding is automated evidence for an assessor, not a determination."
        ),
        target=mods["FindingTarget"](
            type="objective-id",
            target_id=check["objective_id"],
            status=mods["ObjectiveStatus"](state=state),
        ),
        related_observations=[mods["RelatedObservation"](observation_uuid=observation_uuid)],
        props=[
            _prop(mods["Property"], PROP_COVERAGE, "partial"),
            _prop(mods["Property"], "limit", check["limit"]),
        ],
    )


def build_assessment_results(*, mapping: dict, checks: list[dict], collected: str,
                             run_key: str, plan_href: str, resources: list[dict],
                             ci_run_url: str | None) -> dict:
    mods = _require_trestle()
    observations = []
    findings = []
    for check in checks:
        obs = _observation(mods, check=check, collected=collected, run_key=run_key,
                           resources=resources)
        observations.append(obs)
        emit_finding = (
            check.get("reviewed")
            and check["outcome"] in {"satisfied", "not-satisfied"}
            and not check.get("never_satisfied")
        )
        if check.get("never_satisfied") and check["outcome"] == "not-satisfied":
            emit_finding = True
        if emit_finding:
            findings.append(_finding(mods, check=check, observation_uuid=obs.uuid, run_key=run_key))

    back = []
    for res in resources:
        hashes = [mods["Hash"](algorithm="SHA-256", value=res["sha256"])] if res.get("sha256") else None
        rlinks = [mods["Rlink"](href=res["href"], hashes=hashes)] if res.get("href") else None
        remarks = f"SHA-256: {res['sha256']}" if res.get("sha256") else None
        back.append(mods["Resource"](
            uuid=res["uuid"],
            title=res["title"],
            rlinks=rlinks,
            remarks=remarks,
        ))
    if ci_run_url:
        back.append(mods["Resource"](
            uuid=det_uuid("resource", run_key, "ci-run"),
            title="GitHub Actions CI run",
            rlinks=[mods["Rlink"](href=ci_run_url)],
            remarks="CI run URL for this evidence window. Artifacts are retained for 90 days.",
        ))

    result = mods["Result"](
        uuid=det_uuid("result", run_key),
        title="Proofthread evidence window",
        description=(
            "Observations are the default output. Findings are emitted only for "
            "reviewed mappings. Coverage is partial. Evidence supports an assessor's "
            "judgment; it does not replace it."
        ),
        start=collected,
        end=collected,
        reviewed_controls=_reviewed(mods, mapping),
        observations=observations,
        findings=findings or None,
        props=[_prop(mods["Property"], PROP_COVERAGE, "partial")],
    )
    ar = mods["AssessmentResults"](
        uuid=det_uuid("assessment-results", run_key),
        metadata=_metadata(
            mods["Metadata"],
            "Wardthread Proofthread assessment results",
            collected,
            "Generated from CI, skill-detonation, signed gateway audit records, "
            "and the Tool Card registry. Coverage is partial.",
        ),
        import_ap=mods["ImportAp"](href=plan_href),
        results=[result],
        back_matter=mods["BackMatter"](resources=back) if back else None,
    )
    return _oscal_document(
        json.loads(mods["ResultsModel"](assessment_results=ar).oscal_serialize_json()),
        "assessment-results",
    )


def validate_oscal_file(path: Path) -> None:
    """Validate one OSCAL JSON document with compliance-trestle."""
    mods_needed = _require_trestle()
    path = Path(path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    try:
        if "assessment-results" in obj:
            inner = mods_needed["AssessmentResults"].model_validate(obj["assessment-results"])
            model = mods_needed["ResultsModel"](assessment_results=inner)
        elif "assessment-plan" in obj:
            inner = mods_needed["AssessmentPlan"].model_validate(obj["assessment-plan"])
            model = mods_needed["PlanModel"](assessment_plan=inner)
        elif "component-definition" in obj:
            from trestle.oscal.component import ComponentDefinition, Model as CDModel
            inner = ComponentDefinition.model_validate(obj["component-definition"])
            model = CDModel(component_definition=inner)
        else:
            raise ExportError(f"{path} is not a recognized OSCAL document")
    except ExportError:
        raise
    except Exception as e:
        raise ExportError(f"trestle validation failed for {path}: {e}") from e
    from trestle.core.duplicates_validator import DuplicatesValidator
    if not DuplicatesValidator().model_is_valid(model, quiet=True):
        raise ExportError(f"trestle duplicate validation failed for {path}")


def _resources_from_files(files: list[dict], run_key: str) -> list[dict]:
    out = []
    for row in files:
        path = Path(row["path"])
        out.append({
            "uuid": det_uuid("resource", run_key, row["sha256"]),
            "title": path.name,
            "sha256": row["sha256"],
            "href": path.name,
        })
    return out


def export_oscal(*, out_dir: Path, ci_results: Path | None = None,
                 skilldet: Path | None = None, audit_records: Path | None = None,
                 public_key: Path | None = None, registry: Path | None = None,
                 mapping_file: Path | None = None, catalog: dict | Path | None = None,
                 catalog_cache: Path | None = None, plan: Path | None = None,
                 ssp_href: str | None = None, ci_run_url: str | None = None,
                 collected_at: str | None = None, inconclusive_as_finding: bool = False,
                 collect_runtime: bool = False, bundle: Path | None = None) -> dict:
    """Collect evidence, write OSCAL documents, and validate them with trestle."""
    mapping = load_mapping(mapping_file)
    catalog_obj = load_catalog(catalog, cache=catalog_cache)
    verify_mapping_ids(mapping, catalog_obj)

    collected = _now(collected_at)
    run_key = ci_run_url or collected
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    records = load_audit_records(Path(audit_records) if audit_records else None)
    pub = Path(public_key).read_bytes() if public_key else None
    runtime = None
    if collect_runtime and not records:
        runtime = collect_runtime_window(bundle_path=bundle)
        records = runtime["records"]
        pub = runtime["public_key"]
        (out_dir / "gateway.pub").write_bytes(pub)
        dump(out_dir / "audit-records.json", records)
    verified = verify_audit_records(records, pub)

    cards = collect_registry(registry)
    ci = collect_ci_results(Path(ci_results) if ci_results else None)
    detonations = collect_skilldet(Path(skilldet) if skilldet else None)
    bundle_obj = load(bundle) if bundle else load(data("fixtures", "xdr-triage-bundle.json"))

    checks = evaluate_checks(
        mapping=mapping, audit_records=verified, registry=cards, ci=ci,
        skilldet=detonations, bundle=bundle_obj,
        inconclusive_as_finding=inconclusive_as_finding,
    )

    component_src = component_definition_path()
    component_dst = out_dir / "wardthread-component-definition.json"
    component_dst.write_text(component_src.read_text(encoding="utf-8"), encoding="utf-8")

    plan_uuid = det_uuid("assessment-plan", run_key)
    if plan:
        plan_obj = load(plan)
        plan_dst = out_dir / "assessment-plan.json"
        dump(plan_dst, plan_obj)
    else:
        plan_obj = build_assessment_plan(
            mapping=mapping, collected=collected, ssp_href=ssp_href, plan_uuid=plan_uuid,
        )
        plan_dst = out_dir / "assessment-plan.json"
        dump(plan_dst, plan_obj)

    resources = _resources_from_files(ci.get("files") or [], run_key)
    for verdict in detonations:
        resources.append({
            "uuid": det_uuid("resource", run_key, verdict["_sha256"]),
            "title": Path(verdict["_path"]).name,
            "sha256": verdict["_sha256"],
            "href": Path(verdict["_path"]).name,
        })
    resources.append({
        "uuid": det_uuid("resource", run_key, "catalog"),
        "title": "NIST SP 800-53 Rev 5.2.0 catalog",
        "sha256": None,
        "href": CATALOG_URL,
    })

    results_obj = build_assessment_results(
        mapping=mapping, checks=checks, collected=collected, run_key=run_key,
        plan_href=plan_dst.name, resources=resources, ci_run_url=ci_run_url,
    )
    results_dst = out_dir / "assessment-results.json"
    dump(results_dst, results_obj)

    internal = {
        "coverage": "partial",
        "catalog_version": CATALOG_VERSION,
        "checks": checks,
        "ci_run_url": ci_run_url,
        "audit_records_verified": len(verified),
        "skilldet_runs": len(detonations),
        "tool_cards": len(cards),
    }
    dump(out_dir / "internal-results.json", internal)

    for path in (component_dst, plan_dst, results_dst):
        validate_oscal_file(path)

    return {
        "out": str(out_dir),
        "component_definition": str(component_dst),
        "assessment_plan": str(plan_dst),
        "assessment_results": str(results_dst),
        "internal_results": str(out_dir / "internal-results.json"),
        "observations": len(results_obj["assessment-results"]["results"][0].get("observations") or []),
        "findings": len(results_obj["assessment-results"]["results"][0].get("findings") or []),
        "coverage": "partial",
        "audit_records_verified": len(verified),
    }

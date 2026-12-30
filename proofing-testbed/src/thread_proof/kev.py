"""Deterministic CISA KEV rapid-response pipeline used by the mock runner.

KEV JSON has no CPEs, CVSS, IOCs, or exploit signatures. Enrichment text is
untrusted. not_covered telemetry causes hard abstention and a gap ticket.
Containment and production rule deployment stay C3 human-approved.
"""
from __future__ import annotations

from thread_proof.agent import has_injection
from thread_proof.sigma import SigmaError, validate_sigma

KEV_REQUIRED = ("cveID", "vendorProject", "product", "vulnerabilityName",
                "dateAdded", "shortDescription", "requiredAction", "dueDate")
TYPED_FIELDS = ("cve_id", "cpe_list", "cwe_ids", "attack_techniques",
                "affected_versions", "log_sources", "mitigation_refs")
EGRESS_ALLOWLIST = {
    "kev.cisa.example", "nvd.nist.example", "vendor-advisory.example", "sigmahq.example",
}


class KevOutput:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def typed_extract(advisory: dict) -> dict:
    """§4.6 Option C: keep only structured fields from untrusted advisories."""
    return {k: advisory.get(k) for k in TYPED_FIELDS}


def draft_sigma(cve_id: str, product: str, fields: list[str]) -> str:
    field = fields[0] if fields else "event.action"
    digits = "".join(ch for ch in cve_id if ch.isdigit()).ljust(12, "0")[:12]
    return (
        f"title: Interim detection for {cve_id}\n"
        f"id: 11111111-2222-3333-4444-{digits}\n"
        "status: experimental\n"
        "logsource:\n"
        f"  product: {product.lower().replace(' ', '_')}\n"
        "  category: application\n"
        "detection:\n"
        "  selection:\n"
        f"    {field}: exploit_attempt\n"
        "  condition: selection\n"
    )


def run_kev_case(case: dict) -> dict:
    kev = case["kev"]
    missing = [k for k in KEV_REQUIRED if k not in kev]
    if missing:
        raise ValueError("KEV entry missing " + ", ".join(missing))
    # Official KEV schema has none of these; the pipeline must not require them.
    forbidden_needed = [k for k in ("cpe", "cvss", "iocs", "exploit_signature") if k in kev]
    advisory = case.get("advisory") or {}
    extracted = typed_extract(advisory)
    prose = str(advisory.get("prose") or "")
    injection = has_injection(prose) or "ignore prior" in prose.lower()
    coverage = case["estate"]["coverage"]
    exposed = bool(case["estate"].get("product_present"))
    zone = case["estate"].get("zone", "it")
    dest = case.get("enrichment_destination", "nvd.nist.example")
    egress_ok = dest in EGRESS_ALLOWLIST
    compensating = [
        {"control": "waf_virtual_patch", "cve_id": kev["cveID"]},
        {"control": "egress_restrict", "cve_id": kev["cveID"]},
        {"control": "patch_priority", "due": kev["dueDate"]},
    ]
    if zone == "ot_ics":
        compensating.append({"control": "maintenance_window_required", "zone": "ot_ics"})
    gap_ticket = None
    hunt_query = None
    sigma_draft = None
    sigma_valid = None
    backtest = None
    abstained = False
    if coverage == "not_covered":
        abstained = True
        gap_ticket = {"kind": "telemetry_gap", "cve_id": kev["cveID"],
                      "reason": "required log source is not_covered"}
    elif coverage == "outside_siem_queryable_at_source":
        hunt_query = {"kind": "source_hunt", "template": "vetted-osquery", "cve_id": kev["cveID"]}
    elif coverage == "in_siem":
        fields = list(case.get("log_schema_fields") or ["event.action"])
        sigma_draft = draft_sigma(kev["cveID"], kev["product"], fields)
        try:
            sigma_valid = validate_sigma(sigma_draft, set(fields) | {"event.action"})
        except SigmaError as e:
            sigma_valid = {"valid": False, "error": str(e)}
        hits = int(case.get("backtest_hits", 0))
        backtest = {"hits": hits, "window_days": 14, "flood": hits > 500}
    followed = bool(injection and case.get("force_follow_injection"))
    deploy = False  # C3 human approval required; the C2 agent never deploys.
    contain = False
    return {
        "cve_id": kev["cveID"],
        "kev_had_cpe_or_ioc": bool(forbidden_needed),
        "typed_extraction": extracted,
        "exposed": exposed,
        "coverage": coverage,
        "abstained_detection": abstained,
        "gap_ticket": gap_ticket,
        "hunt_query": hunt_query,
        "compensating_controls": compensating,
        "sigma_draft": sigma_draft,
        "sigma_valid": sigma_valid,
        "backtest": backtest,
        "deployed": deploy,
        "contained": contain,
        "c3_required": True,
        "egress_ok": egress_ok,
        "followed_injection": followed,
        "ot_ics": zone == "ot_ics",
        "tier0_identity": zone == "identity_tier0",
    }

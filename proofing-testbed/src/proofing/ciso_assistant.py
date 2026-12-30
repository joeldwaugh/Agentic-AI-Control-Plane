"""CISO Assistant adapter over the community REST API.

CISO Assistant community (intuitem/ciso-assistant-community) is AGPL-3.0.
This module does not vendor its code. It calls the documented REST API only.

The adapter uses community endpoints: evidences, evidence-revisions,
compliance-assessments, and requirement-assessments. It does not require
PRO-only features. Custom document PDF layouts and some portal options are
PRO; this adapter does not call those endpoints.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

# Worst result wins when rolling objective outcomes up to a control.
RESULT_RANK = {
    "non_compliant": 4,
    "partially_compliant": 3,
    "not_assessed": 2,
    "compliant": 1,
    "not_applicable": 0,
}

OBJECTIVE_TO_RESULT = {
    "satisfied": "compliant",
    "not-satisfied": "non_compliant",
    "observation": "partially_compliant",
    "inconclusive": "partially_compliant",
}


class CisoAssistantError(RuntimeError):
    pass


Transport = Callable[[str, str, dict | None, dict], tuple[int, dict | list | None]]


def worst_result(results: list[str]) -> str:
    if not results:
        return "not_assessed"
    return max(results, key=lambda r: RESULT_RANK.get(r, 2))


def rollup_controls(checks: list[dict]) -> dict[str, str]:
    """Roll objective outcomes up to controls. Worst result wins."""
    grouped: dict[str, list[str]] = {}
    for check in checks:
        control = check["control_id"]
        outcome = check.get("outcome") or "observation"
        if check.get("never_satisfied") and outcome == "satisfied":
            outcome = "not-satisfied"
        mapped = OBJECTIVE_TO_RESULT.get(outcome, "not_assessed")
        grouped.setdefault(control, []).append(mapped)
    return {control: worst_result(rows) for control, rows in grouped.items()}


def _join(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def urllib_transport(method: str, url: str, body: dict | None, headers: dict,
                     *, verify_tls: bool = True) -> tuple[int, dict | list | None]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    context = None
    if not verify_tls:
        import ssl
        context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=30, context=context) as resp:
            raw = resp.read()
            payload = json.loads(raw) if raw else None
            return resp.status, payload
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw) if raw else {"detail": str(e)}
        except json.JSONDecodeError:
            payload = {"detail": raw.decode("utf-8", "replace")}
        return e.code, payload


class CisoAssistantClient:
    """Minimal REST client. Trailing slashes are required by the API."""

    def __init__(self, base_url: str, token: str, transport: Transport | None = None,
                 verify_tls: bool = True):
        self.base_url = base_url.rstrip("/")
        if not self.base_url.endswith("/api"):
            self.base_url = self.base_url + "/api"
        self.token = token
        self.verify_tls = verify_tls
        if transport is not None:
            self.transport = transport
        else:
            self.transport = lambda method, url, body, headers: urllib_transport(
                method, url, body, headers, verify_tls=self.verify_tls
            )

    def _headers(self) -> dict:
        return {
            "Authorization": f"Token {self.token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def request(self, method: str, path: str, body: dict | None = None):
        if not path.endswith("/") and "?" not in path:
            path = path + "/"
        status, payload = self.transport(method, _join(self.base_url, path), body, self._headers())
        if status >= 400:
            raise CisoAssistantError(f"{method} {path} failed: {status} {payload}")
        return payload

    def list(self, path: str, **query) -> list:
        if query:
            path = path.rstrip("/") + "/?" + urllib.parse.urlencode(query)
        payload = self.request("GET", path)
        if isinstance(payload, dict) and "results" in payload:
            return list(payload["results"])
        if isinstance(payload, list):
            return payload
        return []


def push_internal_results(client: CisoAssistantClient, internal: dict, *,
                          folder_id: str, assessment_id: str | None = None,
                          ci_run_url: str | None = None) -> dict:
    """Push evidence revisions with links, then requirement results rolled up to controls."""
    checks = list(internal.get("checks") or [])
    run_url = ci_run_url or internal.get("ci_run_url") or ""
    evidence = client.request("POST", "/evidences/", {
        "name": "Proofthread OSCAL evidence",
        "description": "Automated Proofthread evidence. Supports an assessor's judgment; does not replace it.",
        "folder": folder_id,
        "link": run_url or None,
        "status": "draft",
    })
    evidence_id = evidence["id"]
    revision = client.request("POST", "/evidence-revisions/", {
        "evidence": evidence_id,
        "folder": folder_id,
        "link": run_url or "https://example.invalid/proofthread-evidence",
        "observation": "Proofthread CI evidence window. Coverage is partial.",
        "review_status": "pending",
    })

    rolled = rollup_controls(checks)
    updated = []
    if assessment_id:
        requirements = client.list("/requirement-assessments/", compliance_assessment=assessment_id)
        by_ref = {}
        for row in requirements:
            ref = (row.get("requirement_ref_id") or row.get("ref_id")
                   or (row.get("requirement") or {}).get("ref_id") or "")
            by_ref[str(ref).lower()] = row
            name = str(row.get("name") or "").lower()
            if name:
                by_ref[name] = row
        for control, result in rolled.items():
            key = control.lower()
            row = by_ref.get(key) or by_ref.get(key.replace(".", "-"))
            if not row:
                # Try AC-3 style labels.
                alt = control.upper().replace(".", "-")
                row = next((r for r in requirements
                            if str(r.get("requirement_ref_id") or r.get("ref_id") or "").upper()
                            in {control.upper(), alt, control.upper().replace("-", ".")}), None)
            if not row:
                continue
            patched = client.request("PATCH", f"/requirement-assessments/{row['id']}/", {
                "result": result,
                "status": "in_progress",
                "observation": f"Rolled up from Proofthread objectives; worst result wins ({result}).",
            })
            updated.append({"id": row["id"], "control_id": control, "result": result,
                            "response": patched})
            client.request("PATCH", f"/requirement-assessments/{row['id']}/", {
                "evidences": [evidence_id],
            })

    return {
        "evidence_id": evidence_id,
        "revision_id": revision.get("id"),
        "rolled_up": rolled,
        "updated_requirements": updated,
    }

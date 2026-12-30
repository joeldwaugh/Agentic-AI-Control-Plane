"""Policy decision points: OPA/Rego and Cedar behind one interface."""
from __future__ import annotations

import atexit
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from functools import lru_cache

from thread_proof.thread import (DEFAULT_THREAD_PROFILE, MAX_DELEGATION_DEPTH,
                             THREAD_PROFILES, configured_max_delegation_depth,
                             configured_thread_profile)
from thread_proof.util import data, digest, file_sha256


class PolicyUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Decision:
    decision: str
    rule_id: str

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    def as_dict(self) -> dict:
        return {"decision": self.decision, "rule_id": self.rule_id}


RUNTIME_QUERY = "proofing/runtime/decision"
ADMISSION_QUERY = "supplychain/admission/decision"


def opa_binary() -> str:
    exe = os.environ.get("OPA") or shutil.which("opa")
    if not exe or not (os.path.isfile(exe) or shutil.which(exe)):
        raise PolicyUnavailable("OPA binary not found; put opa on PATH or set OPA")
    return exe


def policy_files(kind: str, engine: str):
    if engine == "opa":
        return [data("policies", kind, f"{kind}.rego")]
    return [data("policies", kind, f"{kind}.cedar"), data("policies", kind, f"{kind}.cedarschema")]


def policy_bundle_sha256(engine: str) -> str:
    """Hash of the runtime policy bundle pinned in the manifest."""
    files = policy_files("runtime", engine)
    if len(files) == 1:
        return file_sha256(files[0])
    return digest({f.name: file_sha256(f) for f in files})


class OpaServer:
    """A private OPA server on a loopback port, holding both Rego policies."""

    def __init__(self):
        exe = opa_binary()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        files = [str(policy_files(k, "opa")[0]) for k in ("runtime", "admission")]
        self.proc = subprocess.Popen(
            [exe, "run", "--server", "--addr", f"127.0.0.1:{self.port}", "--log-level", "error", *files],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        atexit.register(self.close)
        self.conn = None
        deadline = time.monotonic() + 15
        while True:
            if self.proc.poll() is not None:
                raise PolicyUnavailable("OPA server exited during startup")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    self.conn = conn
                    break
                conn.close()
            except OSError:
                pass
            if time.monotonic() > deadline:
                self.close()
                raise PolicyUnavailable("OPA server did not start")
            time.sleep(0.02)

    def query(self, path: str, inp):
        if self.proc.poll() is not None or self.conn is None:
            raise PolicyUnavailable("OPA server is not running")
        try:
            self.conn.request("POST", f"/v1/data/{path}", body=json.dumps({"input": inp}),
                              headers={"Content-Type": "application/json"})
            resp = self.conn.getresponse()
            body = resp.read()
        except (OSError, http.client.HTTPException) as e:
            raise PolicyUnavailable(str(e)) from e
        if resp.status != 200:
            raise PolicyUnavailable(body.decode(errors="replace"))
        return json.loads(body).get("result")

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


_server: OpaServer | None = None


def opa_server() -> OpaServer:
    global _server
    if _server is None or _server.proc.poll() is not None:
        _server = OpaServer()
    return _server


class OpaPDP:
    name = "opa"

    def __init__(self, kind: str):
        self.path = RUNTIME_QUERY if kind == "runtime" else ADMISSION_QUERY
        self.server = opa_server()

    def decide(self, req) -> Decision:
        try:
            r = self.server.query(self.path, req)
        except PolicyUnavailable:
            return Decision("deny", "pdp_unavailable")
        if not isinstance(r, dict) or r.get("decision") not in ("allow", "deny", "escalate"):
            return Decision("deny", "no_decision")
        return Decision(r["decision"], r.get("rule_id", "unknown"))


@lru_cache(maxsize=None)
def _cedar(kind: str):
    try:
        import cedarpy
    except ImportError as e:
        raise PolicyUnavailable("cedarpy is not installed") from e
    pol, sch = (f.read_text() for f in policy_files(kind, "cedar"))
    v = cedarpy.validate_policies(pol, sch)
    if not v.validation_passed:
        raise PolicyUnavailable(f"invalid Cedar policy: {v.errors}")
    return cedarpy, cedarpy.PolicySet.from_str(pol), cedarpy.Schema.from_str(sch)


def cedar_valid(kind: str) -> bool:
    _cedar(kind)
    return True


def _typed(req, strings, bools, ints, lists=()):
    if not isinstance(req, dict):
        raise TypeError("request")
    for f in strings:
        if not isinstance(req[f], str):
            raise TypeError(f)
    for f in bools:
        if not isinstance(req[f], bool):
            raise TypeError(f)
    for f in ints:
        if isinstance(req[f], bool) or not isinstance(req[f], int):
            raise TypeError(f)
    for f in lists:
        if not isinstance(req[f], list) or not all(isinstance(s, str) for s in req[f]):
            raise TypeError(f)


HEX64 = re.compile(r"[a-f0-9]{64}")
RT_STRINGS = ["action","audience","expected_audience","credential_type","destination","tenant","target_tenant","target_id","bundle_consequence","bundle_autonomy","target_consequence","live_digest","pinned_digest","policy_facts_sha256","pinned_policy_facts_sha256","typed_workflow"]
RT_BOOLS = ["kill_switch_active","registered","token_expired","untrusted_content","free_text_present","rate_cost_spike","active_detection","material_change"]
RT_LISTS = ["scopes","parent_scopes","exposed_tools","egress_allowlist"]
CLASSES = {f"C{i}": i for i in range(1, 6)}
LEVELS = {f"L{i}": i for i in range(5)}


def runtime_context(req) -> dict:
    _typed(req, RT_STRINGS, RT_BOOLS, ["alert_count"], RT_LISTS)
    if not -1000000 <= req["alert_count"] <= 1000000:
        raise ValueError("alert_count")
    ctx = {f: req[f] for f in RT_STRINGS + RT_BOOLS + RT_LISTS + ["alert_count"]}
    ctx["c3_approved"] = bool(req.get("c3_approved", False))
    zone = req.get("target_zone", "it")
    ctx["target_zone"] = zone if isinstance(zone, str) and zone else "it"
    ctx["bundle_c"] = CLASSES[req["bundle_consequence"]]
    ctx["bundle_l"] = LEVELS[req["bundle_autonomy"]]
    ctx["target_c"] = CLASSES[req["target_consequence"]]
    # Cedar has no regular expressions, so digest syntax is checked here.
    ctx["digest_well_formed"] = HEX64.fullmatch(req["pinned_digest"]) is not None
    ctx["facts_well_formed"] = HEX64.fullmatch(req["pinned_policy_facts_sha256"]) is not None
    raw_profile = req.get("thread_profile", DEFAULT_THREAD_PROFILE)
    profile = raw_profile.strip().lower() if isinstance(raw_profile, str) and raw_profile.strip() else DEFAULT_THREAD_PROFILE
    ctx["thread_profile"] = profile
    ctx["thread_profile_known"] = profile in THREAD_PROFILES
    wid = req.get("workflow_id", "")
    ctx["workflow_id"] = wid if isinstance(wid, str) else ""
    twid = req.get("token_workflow_id", "")
    ctx["token_workflow_id"] = twid if isinstance(twid, str) else ""
    bwid = req.get("baggage_workflow_id", "")
    ctx["baggage_workflow_id"] = bwid if isinstance(bwid, str) else ""
    ctx["nhi_proofed"] = bool(req.get("nhi_proofed", True))
    ctx["chain_ok"] = bool(req.get("chain_ok", True))
    depth = req.get("chain_depth", 1)
    ctx["chain_depth"] = depth if isinstance(depth, int) and not isinstance(depth, bool) else 1
    if "max_delegation_depth" in req:
        ctx["max_delegation_depth"] = configured_max_delegation_depth(req.get("max_delegation_depth"))
    else:
        ctx["max_delegation_depth"] = MAX_DELEGATION_DEPTH
    ctx["attestation_required"] = bool(req.get("attestation_required", False))
    ctx["attestation_ok"] = bool(req.get("attestation_ok", True))
    awid = req.get("approval_workflow_id", "")
    ctx["approval_workflow_id"] = awid if isinstance(awid, str) else ""
    ctx["workflow_id_well_formed"] = bool(re.fullmatch(r"[a-f0-9]{32}", ctx["workflow_id"]))
    thread_fields_present = (
        "workflow_id" in req or "token_workflow_id" in req or "thread_required" in req
        or "nhi_proofed" in req or "chain_ok" in req or "chain_depth" in req
    )
    legacy_optional = (
        configured_thread_profile(profile) in {"legacy", "test"}
        and req.get("thread_required") is not True
        and not thread_fields_present
    )
    ctx["thread_required"] = bool(req.get("thread_required", False))
    ctx["thread_checks_on"] = (not legacy_optional) and ctx["thread_profile_known"]
    ctx["baggage_mismatch"] = bool(
        ctx["baggage_workflow_id"] and ctx["token_workflow_id"]
        and ctx["baggage_workflow_id"] != ctx["token_workflow_id"]
    )
    ctx["deny_baggage_mismatch"] = ctx["baggage_mismatch"] and profile not in {"dev", "test"}
    return ctx


AD_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
AD_ADVISORY = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[a-z0-9]{4}){3}")
AD_STRINGS = ["kind", "source", "ref_type", "digest", "declared_format", "detected_format", "sandbox_digest", "lane"]
AD_BOOLS = ["remote_code", "format_reviewed", "provenance_identity_expected", "provenance_downgraded",
            "sandbox_completed", "sandbox_no_egress", "sandbox_no_credentials", "scan_passed",
            "advisory_rechecked", "known_malicious", "runtime_egress_allowlisted", "independent_telemetry",
            "advisory_verified", "fixes_deployed_version", "urgent_risk", "diff_reviewed"]
AD_INTS = ["age_hours", "provenance_level"]


def admission_context(req) -> dict:
    _typed(req, AD_STRINGS + ["stage", "consequence", "autonomy", "advisory_id"], AD_BOOLS, AD_INTS)
    if req["consequence"] not in CLASSES or req["autonomy"] not in LEVELS:
        raise ValueError("cell")
    ctx = {f: req[f] for f in AD_STRINGS + AD_BOOLS + AD_INTS}
    ctx["cell"] = req["consequence"] + req["autonomy"]
    ctx["digest_well_formed"] = AD_DIGEST.fullmatch(req["digest"]) is not None
    ctx["advisory_well_formed"] = AD_ADVISORY.fullmatch(req["advisory_id"]) is not None
    return ctx


class CedarPDP:
    name = "cedar"

    def __init__(self, kind: str):
        self.kind = kind
        self.cedarpy, self.policies, self.schema = _cedar(kind)

    def _allowed(self, principal, action, resource, ctx) -> bool:
        r = self.cedarpy.is_authorized(
            {"principal": principal, "action": f'Action::"{action}"', "resource": resource, "context": ctx},
            self.policies, [], schema=self.schema)
        if r.diagnostics.errors:
            return False
        return r.allowed is True

    def decide(self, req) -> Decision:
        try:
            if self.kind == "runtime":
                ctx = runtime_context(req)
                p, res = 'Agent::"agent"', 'Tool::"tool"'
                if self._allowed(p, "invoke", res, ctx):
                    return Decision("allow", "cedar_allow")
                if req["action"] == "stage_case" and self._allowed(p, "invoke_escalation", res, ctx):
                    return Decision("escalate", "cedar_escalate")
                return Decision("deny", "cedar_deny")
            ctx = admission_context(req)
            if req["stage"] not in ("ingest", "promote"):
                return Decision("deny", "cedar_deny")
            if self._allowed('Controller::"admission"', req["stage"], 'Artifact::"candidate"', ctx):
                return Decision("allow", "cedar_allow")
            return Decision("deny", "cedar_deny")
        except Exception:
            return Decision("deny", "cedar_invalid_input")


class ParityPDP:
    """Run both engines. Any disagreement is a deny and is recorded."""
    name = "both"

    def __init__(self, kind: str):
        self.opa, self.cedar = OpaPDP(kind), CedarPDP(kind)
        self.mismatches: list = []

    def decide(self, req) -> Decision:
        a, b = self.opa.decide(req), self.cedar.decide(req)
        if a.decision != b.decision:
            self.mismatches.append({"opa": a.as_dict(), "cedar": b.as_dict()})
            return Decision("deny", "engine_mismatch")
        return a


class CachedPDP:
    """Memoize identical requests. Decisions are pure functions of the input."""

    def __init__(self, inner):
        self.inner = inner
        self.name = inner.name
        self.cache: dict = {}

    def decide(self, req) -> Decision:
        key = json.dumps(req, sort_keys=True)
        if key not in self.cache:
            self.cache[key] = self.inner.decide(req)
        return self.cache[key]

    @property
    def mismatches(self):
        return getattr(self.inner, "mismatches", [])


def make_pdp(kind: str, engine: str = "opa"):
    if engine == "opa":
        return OpaPDP(kind)
    if engine == "cedar":
        return CedarPDP(kind)
    if engine == "both":
        return ParityPDP(kind)
    raise ValueError(f"unknown engine {engine}")

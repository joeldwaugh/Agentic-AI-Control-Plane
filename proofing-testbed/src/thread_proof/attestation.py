"""Optional host-attestation hook (TPM / Keylime / RATS). Design and stub only.

OPA is the relying party. When attestation is required, a failed, missing, or
stale verdict denies token issuance and the tool call. This matches CRAF's
heartbeat / anti-silence idea: if fresh evidence stops, the host is untrusted.

This module does not talk to a TPM or Keylime. Tests inject verdicts.
"""
from __future__ import annotations

from dataclasses import dataclass

PASS = "pass"
FAIL = "fail"
MISSING = "missing"
STALE = "stale"


@dataclass(frozen=True)
class AttestationVerdict:
    verdict: str
    epoch: int
    assurance: str
    fresh_until: int
    source: str = "keylime-stub"

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "epoch": self.epoch,
            "assurance": self.assurance,
            "fresh_until": self.fresh_until,
            "source": self.source,
        }


def stub_verdict(*, verdict: str = PASS, epoch: int = 1, assurance: str = "tpm-measured-boot",
                 fresh_until: int = 2**31 - 1, source: str = "keylime-stub") -> AttestationVerdict:
    return AttestationVerdict(verdict, epoch, assurance, fresh_until, source)


def evaluate(verdict: AttestationVerdict | dict | None, *, required: bool,
             now: int) -> tuple[bool, str]:
    """Return (ok, reason). Missing evidence fails closed when required."""
    if not required:
        return True, "attestation_not_required"
    if verdict is None:
        return False, "attestation_missing"
    row = verdict.as_dict() if isinstance(verdict, AttestationVerdict) else dict(verdict)
    status = row.get("verdict", MISSING)
    fresh_until = row.get("fresh_until", 0)
    if status == FAIL:
        return False, "attestation_failed"
    if status in {MISSING, ""}:
        return False, "attestation_missing"
    if status == STALE or not isinstance(fresh_until, int) or now > fresh_until:
        return False, "attestation_stale"
    if status != PASS:
        return False, "attestation_failed"
    return True, "attestation_ok"

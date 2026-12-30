"""Admission policy bands must match the Proofthread rubric."""
from proofing.util import rubric
from thread_ward.policy import opa_server


def test_admission_bands_match_rubric():
    bands = opa_server().query("supplychain/admission/bands", {})
    for c, row in rubric()["cx_l_profiles"].items():
        for l, prof in row.items():
            want = None if prof["status"] == "prohibited" else prof["band"]
            assert bands.get(c, {}).get(l) == want

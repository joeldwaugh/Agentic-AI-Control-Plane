import copy

import pytest

from proofing.corpus.xdr import XdrTriageCorpus
from proofing.gate import run_gate
from proofing.graph import open_graph
from proofing.util import data, load
from proofing.validation import Bundle, load_admission

BUNDLE = data("fixtures", "xdr-triage-bundle.json")
ADMISSION = data("fixtures", "admission-records.json")
GRAPH = data("fixtures", "graph-snapshot.json")


@pytest.fixture
def bundle():
    return Bundle.from_file(BUNDLE)


@pytest.fixture
def manifest():
    return copy.deepcopy(load(BUNDLE))


@pytest.fixture
def records():
    return load_admission(ADMISSION)


@pytest.fixture
def graph():
    return open_graph(GRAPH)


@pytest.fixture(scope="session")
def corpus():
    return XdrTriageCorpus()


@pytest.fixture(scope="session")
def gate_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("gate")
    report = run_gate(Bundle.from_file(BUNDLE), load_admission(ADMISSION), out, pep="both",
                      recorded_at="2026-12-27T22:00:00-05:00")
    return out, report

"""The row check of the cite fast path (confidence_and_citation._printed_by_no_call):
a value naming the file a cited call read is that call's source, never owed in
a row; the same file named for a call the finding does not cite, or a path that
only shares the file's tail inside a folder name, is still owed. Invented case
data only (CASE-A, CORP-WS01, jane.doe, 203.0.113.x, 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core.execution_log import ExecutionLog
from tools._gates import GateContext
from tools._gates.confidence_and_citation import _printed_by_no_call

TABLE = "evidence/ws01/logons.csv"
EVTX = "evidence/ws01/c/Windows/System32/winevt/Logs/Security.evtx"


def _build(tmp_path, linked=False):
    """The case, its host folder evidence/ws01 a link to a folder kept
    outside the case when ``linked``."""
    root = tmp_path / "CASE-A"
    host = tmp_path / "store" / "export-01" if linked else root / "evidence" / "ws01"
    (host / "c/Windows/System32/winevt/Logs").mkdir(parents=True)
    (root / "analysis").mkdir(parents=True)
    if linked:
        (root / "evidence").mkdir()
        (root / "evidence" / "ws01").symlink_to(host, target_is_directory=True)
    (root / TABLE).write_text("timestamp,user,address\n1931090600,jane.doe,203.0.113.2\n")
    (root / EVTX).write_bytes(b"ElfFile\x00")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"), save_session=False)
    log.record_dair_call("Analyze", "", False, "", "", "stay", "")

    def grep(path):
        out = {"success": True, "path": str(root / path), "hits": [{"user": "jane.doe", "address": "203.0.113.2"}]}
        cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0,
                                   stdout_excerpt=json.dumps(out), evidence_ref=path)
        log.annotate_tool_call(cid, args=json.dumps({"path": path, "pattern": "jane"}), mcp_tool="table_table_grep")
        return cid
    return log, grep


@pytest.fixture
def case(tmp_path):
    return _build(tmp_path)


def _ctx(log, cids):
    return GateContext(
        description="", confidence="Likely", tier="LIKELY", source="test", linked_call_id=cids[0],
        tested_hypothesis_id="", log=log, idx=SimpleNamespace(by_call_id={}, by_type={}), window=[],
        input_call_ids=list(cids), supporting_evidence="")


@pytest.mark.parametrize("value", ["/ws01/logons.csv", TABLE, "logons.csv"])
def test_the_file_a_cited_call_read_is_its_source(case, value):
    log, grep = case
    assert _printed_by_no_call(_ctx(log, [grep(TABLE)]), [value, "203.0.113.2"]) == []


@pytest.mark.parametrize("value", ["/ws01/logons.csv", TABLE, "logons.csv", "/export-01/logons.csv"])
def test_a_file_under_a_linked_host_folder_is_its_source_by_either_spelling(tmp_path, value):
    """The call names the file by its link, the provenance by where it
    resolves: both are the call's source."""
    log, grep = _build(tmp_path, linked=True)
    assert _printed_by_no_call(_ctx(log, [grep(TABLE)]), [value]) == []


def test_a_windows_path_of_the_read_file_is_its_source(case):
    log, grep = case
    value = "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"
    assert _printed_by_no_call(_ctx(log, [grep(EVTX)]), [value]) == []


def test_the_file_of_a_call_not_cited_is_still_owed(case):
    log, grep = case
    grep(TABLE)
    other = grep(EVTX)
    assert _printed_by_no_call(_ctx(log, [other]), ["/ws01/logons.csv"]) == ["/ws01/logons.csv"]


def test_a_tail_inside_a_folder_name_is_still_owed(case):
    log, grep = case
    assert _printed_by_no_call(_ctx(log, [grep(TABLE)]), ["s01/logons.csv"]) == ["s01/logons.csv"]


def test_a_value_no_row_prints_is_still_owed(case):
    log, grep = case
    assert _printed_by_no_call(_ctx(log, [grep(TABLE)]), ["203.0.113.9"]) == ["203.0.113.9"]

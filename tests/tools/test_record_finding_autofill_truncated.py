"""A call the citation auto-fill adds to a finding's lineage, because its
output holds a value the finding names, is no basis for the finding's
universal or negative statement: the analyst did not rest the statement on
it and cannot take it out again, since the auto-fill adds it back."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core.execution_log import ExecutionLog

LNK = "C:\\Users\\jdoe\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\Plan.lnk"
FINDING = (f"Anti-forensics on HOST-A: Eraser was installed and {LNK} still points to the "
           "deleted share file. No log-clear events were recorded.")
EVIDENCE = "Security log query for event 1102: matched_rows 0."


@pytest.fixture(autouse=True)
def _no_side_helpers():
    with patch("tools.misc.tool_program",
               side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        yield


@pytest.fixture
def case(tmp_path):
    (tmp_path / ".atlas").mkdir()
    (tmp_path / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    return tmp_path


@pytest.fixture
def log(case):
    lg = ExecutionLog()
    lg.configure("AUTOFILL", str(case / "trace.json"), save_session=False)
    lg.record_dair_call("Analyze", "", False, "", "", "stay", "")
    return lg


def _record(log, case, **kw):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        return record_finding(**kw)


def _calls(log, lnk_truncated):
    lnk = log.record_tool_call(
        "dotnet /opt/zimmermantools/LECmd.dll -d mnt/host/fs/Users", True, lnk_truncated, 0, 0,
        stdout_excerpt=f"SourceFile: {LNK} Target: share file (deleted)")
    query = log.record_tool_call(
        "<py>:table_table_query", True, False, 0, 0,
        stdout_excerpt='{"success": true, "path": "analysis/security.csv", "where": "EventId=1102", '
                       '"matched_rows": 0, "returned_rows": 0, "rows": []}')
    return lnk, query


def test_the_negative_records_when_only_the_autofill_cites_the_cut_call(log, case, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    lnk, query = _calls(log, lnk_truncated=True)
    result = _record(log, case, description=FINDING, confidence="SUSPECTED", source="lnk+evtx",
                     linked_call_id=query, input_call_ids=[query], supporting_evidence=EVIDENCE,
                     host="HOST-A")
    assert result.get("gate") != "universal_from_truncated", result
    assert result.get("success") is True, result


def test_the_negative_is_refused_when_the_analyst_cites_the_cut_call(log, case, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    lnk, query = _calls(log, lnk_truncated=True)
    result = _record(log, case, description=FINDING, confidence="SUSPECTED", source="lnk+evtx",
                     linked_call_id=query, input_call_ids=[query, lnk], supporting_evidence=EVIDENCE,
                     host="HOST-A")
    assert result.get("success") is False and result.get("gate") == "universal_from_truncated"
    assert result.get("incomplete_call_id") == lnk


# ── the host a record carries is settled once, before its gates ──────────

def _links(case, labels):
    (case / "evidence" / "disk").mkdir(parents=True, exist_ok=True)
    (case / "evidence" / "firewall").mkdir(parents=True, exist_ok=True)
    for h in labels:
        (case / "evidence" / "disk" / f"{h.lower()}.raw").write_bytes(b"\0")
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": h, "kind": "disk", "path": f"evidence/disk/{h.lower()}.raw"} for h in labels]}), encoding="utf-8")


def _grep(log, out, **args):
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt=out)
    log.annotate_tool_call(cid, args=json.dumps(args), mcp_tool="table_table_grep")
    return cid


def _claim_host(case, claim_id):
    from core.claim_graph import load_graph
    return load_graph(case)["nodes"][claim_id]["host"]


def test_a_label_that_is_no_case_host_is_dropped_and_the_result_says_so(log, case, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    _links(case, ["CORP-WS01", "CORP-DC01"])
    fw = _grep(log, "2031-02-04 10:00 allow 203.0.113.7 tcp/443", path="evidence/firewall/2031-02-04.log",
               pattern="203.0.113.7")
    result = _record(log, case, description="The firewall export shows allowed traffic to 203.0.113.7 on tcp/443.",
                     confidence="SUSPECTED", source="firewall", linked_call_id=fw, input_call_ids=[fw],
                     supporting_evidence="call %d: 2031-02-04 10:00 allow 203.0.113.7 tcp/443" % fw,
                     host="LAB-NETWORK")
    assert result.get("success") is True, result
    assert "'LAB-NETWORK' dropped" in result["host_note"] and "CORP-WS01, CORP-DC01" in result["host_note"]
    assert result["host_note"].endswith("The finding takes no host.")
    assert _claim_host(case, result["claim_id"]) == ""
    # The description names one case host: it is taken, and the note keeps why the label went
    # and ends with the host the record has.
    named = _record(log, case, description="The firewall export shows CORP-WS01 reaching 203.0.113.7 on tcp/443.",
                    confidence="SUSPECTED", source="firewall", linked_call_id=fw, input_call_ids=[fw],
                    supporting_evidence="call %d: 2031-02-04 10:00 allow 203.0.113.7 tcp/443" % fw,
                    host="LAB-NETWORK")
    assert named.get("success") is True, named
    assert "'LAB-NETWORK' dropped" in named["host_note"] and "no host" not in named["host_note"]
    assert named["host_note"].endswith("The finding takes host='CORP-WS01', the one case host its description names.")
    assert _claim_host(case, named["claim_id"]) == "CORP-WS01"


def test_the_gates_judge_the_host_the_record_takes(log, case, monkeypatch):
    """A label that is no case host, on calls that read one host's evidence:
    the record takes that host before the gates run, so an absence is
    judged against that host's index, and the refusal says which host."""
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    _links(case, ["CORP-WS01", "CORP-DC01"])
    asked = []

    def candidates(case_dir, host, words):
        asked.append(host)
        return [{"path": "inetpub/logs/LogFiles/W3SVC1/u_ex310204.log", "handle": ""}] if host == "CORP-WS01" else []
    monkeypatch.setattr("core.contents_index.index_on", lambda: True)
    monkeypatch.setattr("core.contents_index.class_absence_candidates", candidates)
    ws = _grep(log, "0 rows", image="evidence/disk/corp-ws01.raw", pattern="W3SVC1")
    fw = _grep(log, "0 rows", path="evidence/firewall/2031-02-04.log", pattern="W3SVC1")
    kw = dict(description="No W3SVC1 log files were found.", confidence="SUSPECTED", source="listing",
              supporting_evidence="the listing returned 0 rows", host="workstation-9")
    refused = _record(log, case, linked_call_id=ws, input_call_ids=[ws], **kw)
    assert refused.get("success") is False and "log files' on CORP-WS01" in refused["error"], refused
    assert "'workstation-9'" in refused["host_note"] and "'CORP-WS01'" in refused["host_note"]
    assert asked and set(asked) == {"CORP-WS01"}
    # Cited beside a call that read no case host, the record takes no host and names none to the index.
    del asked[:]
    other = _record(log, case, linked_call_id=fw, input_call_ids=[fw, ws], **kw)
    assert "The case's index lists" not in str(other.get("error")) and not asked, other
    assert "'workstation-9' dropped" in other["host_note"]

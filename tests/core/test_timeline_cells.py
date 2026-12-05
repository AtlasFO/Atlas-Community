"""The cells a timeline or evidence row is built from: a row's account
(core.table_rows.account_cell), a store event's fields, a line of a
delimited table read with its header, a sentence that names a row of a
cited call, and what the cross-source reconciliation reads of them.

Fixtures written here from scratch: CORP-WS01 / CORP-DC01, jane.doe,
203.0.113.x, dates in 2031."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from core.evidence_resolver import (
    _event_from_timeline,
    _read_one_artifact_file,
    _row_event,
    _sentence_record,
    _supporting_evidence_prose_events,
    resolve_claim_evidence,
)
from core.forensic_citation import evtxecmd_fields
from core.table_rows import account_cell

SID = " (S-1-5-21-1111111111-2222222222-3333333333-1105)"
ROW = ("1000,1000,2031-02-04 12:00:00.0000000,4720,LogAlways,Microsoft-Windows-Security-Auditing,Security,600,700,"
       "sql02.corp.local,10,,A new account was created,CORP\\john.roe" + SID + ",-")
HEADER = ("RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,"
          "ChunkNumber,UserId,MapDescription,UserName,RemoteHost")


# -- the account cell ------------------------------------------------------

def test_the_target_a_map_labels_comes_before_the_subject():
    assert account_cell({"UserName": "-\\-", "PayloadData1": "Target: CORP\\jane.doe"}) == "CORP\\jane.doe"
    assert account_cell({"UserName": "NT AUTHORITY\\SYSTEM", "PayloadData1": "Target: CORP\\jane.doe" + SID}) \
        == "CORP\\jane.doe"
    assert account_cell({"SubjectUserName": "svc", "TargetUserName": "jane.doe"}) == "jane.doe"


def test_a_number_a_placeholder_or_a_bare_sid_is_no_account():
    for value in ("1", "4096", "-", "-\\-", "\\-", "N/A", "", "S-1-5-18", "CORP\\4096"):
        assert account_cell({"UserName": value}) == "", value
    assert account_cell({"UserName": "CORP\\john.roe" + SID}) == "CORP\\john.roe"
    # A display name is an account column's value; a program or a sentence is not.
    assert account_cell({"User": "Jane Doe"}) == "Jane Doe"
    assert account_cell({"User": "powershell.exe"}) == "" and account_cell({"User": "the user who logged on"}) == ""


def test_a_target_cell_that_holds_a_path_is_no_account():
    assert account_cell({"UserName": "CORP\\jane.doe", "PayloadData1": "Target: \\\\CORP-DC01\\ADMIN$"}) \
        == "CORP\\jane.doe"
    assert account_cell({"UserName": "-", "PayloadData2": "Target: C:\\Windows\\System32\\cmd.exe"}) == ""
    assert account_cell({"UserName": "-", "PayloadData1": "Target: \\Device\\HarddiskVolume2\\tools\\x.exe"}) == ""


def test_an_exporters_line_is_read_as_csv_also_behind_a_search_prefix():
    assert evtxecmd_fields(ROW)["user"] == "CORP\\john.roe"
    hit = evtxecmd_fields("analysis/ws01/sec.csv:17:" + ROW)
    assert (hit["event_id"], hit["user"], hit["computer"]) == ("4720", "CORP\\john.roe", "sql02.corp.local")
    quoted = ('9,9,2031-02-04 12:30:00.0,4624,L,P,Security,1,1,sql02.corp.local,1,,"Successful, logon",-\\-,-,'
              "Target: CORP\\jane.doe")
    assert (evtxecmd_fields(quoted)["description"], evtxecmd_fields(quoted)["user"]) == (
        "Successful, logon", "CORP\\jane.doe")
    assert evtxecmd_fields("17:not,a,row") == {}


# -- a store event and a table's line carry fields ---------------------------

def test_a_store_event_gives_typed_cells_whatever_its_text_holds():
    stored = {"timestamp": "2031-05-17 13:42:07", "host": "CORP-WS01", "user": "CORP\\jane.doe",
              "event_type": "successful_logon", "title": "User logged on",
              "description": "UserName: -\\-; PayloadData1: Target: CORP\\jane.doe; PayloadData2: a\tb, c",
              "source_artifact": "Windows Security Event Log (Event ID 4624)",
              "record_ref": "analysis/ws01/sec.csv:7:4624",
              "facts": {"line": 7, "fields": {"UserName": "-\\-", "PayloadData1": "Target: CORP\\jane.doe",
                                              "PayloadData2": "a\tb, c", "ExecutableInfo": "x" * 900}}}
    ev = _event_from_timeline(stored)
    assert (ev.user, ev.event, ev.host, ev.timestamp) == ("CORP\\jane.doe", "User logged on", "CORP-WS01",
                                                          "2031-05-17 13:42:07")
    assert ev.fields["PayloadData2"] == "a\tb, c" and len(ev.fields["ExecutableInfo"]) == 512
    from core.report_assemble import _build_attack_timeline_rows
    rows = _build_attack_timeline_rows(
        [{"id": "C1", "finding_id": "F-001", "statement": "x", "host": "CORP-WS01"}],
        {"C1": {"events": [{**ev.to_dict(), "relevance": 3}]}})
    assert [(r["user"], r["event"]) for r in rows] == [("CORP\\jane.doe", "User logged on")]
    assert _event_from_timeline({"timestamp": "2031-05-17 13:42:07", "title": "t", "facts": {}}).fields == {}


def test_a_line_of_a_table_is_read_with_the_tables_header(tmp_path):
    path = tmp_path / "analysis" / "sec.csv"
    path.parent.mkdir()
    comma = ('1001,1001,2031-02-04 12:01:00.0,4624,L,P,Security,1,1,sql02.corp.local,1,,"Successful, logon",'
             "CORP\\jane.doe,-")
    path.write_text("\n".join([HEADER, ROW, comma]) + "\n", encoding="utf-8")
    [ev] = _read_one_artifact_file(tmp_path, path, line_no=2)
    assert ev.text == ROW and ev.user == "CORP\\john.roe" and ev.fields["EventId"] == "4720"
    assert ev.timestamp == "2031-02-04 12:00:00" and ev.time_label == "TimeCreated" and ev.event == ""
    [ev] = _read_one_artifact_file(tmp_path, path, line_no=3)
    assert ev.fields["MapDescription"] == "Successful, logon" and ev.user == "CORP\\jane.doe"
    assert ev.fields["Computer"] == "sql02.corp.local"
    # The header line itself and a file that is no table stay text.
    assert _read_one_artifact_file(tmp_path, path, line_no=1)[0].fields == {}
    note = tmp_path / "analysis" / "note.txt"
    note.write_text(ROW + "\n", encoding="utf-8")
    assert _read_one_artifact_file(tmp_path, note, line_no=1)[0].fields == {}


def test_a_file_tables_record_shows_no_number_as_a_user():
    row = {"_row": 12, "EntryNumber": 4096, "SequenceNumber": 1, "ParentPath": ".\\Users\\jane.doe",
           "FileName": "README_RESTORE.txt", "FileSize": 4096, "Created0x10": "2031-05-17 13:42:07",
           "UserId": 1, "SiFlags": 1}
    ev = _row_event(7, 0, row, needles=["readme_restore.txt"], component="general", source="analysis/ws01/mft.csv",
                    table_host="CORP-WS01", hosts=["CORP-WS01"])
    assert ev.user == "" and ev.timestamp == "2031-05-17 13:42:07" and ev.time_label == "Created0x10"
    assert ev.event.startswith("FileName=README_RESTORE.txt") and "_row" not in ev.event and ev.record == "row 12"


# -- a sentence that names a row of a cited call -----------------------------

@pytest.fixture
def case(tmp_path):
    root = tmp_path / "case"
    for sub in ("analysis/ws01", "reports", ".atlas", "evidence/ws01"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID**: CASE-A\n", encoding="utf-8")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/ws01", "kind": "folder"}], "hosts": ["CORP-WS01"]}))
    (root / "analysis" / "ws01" / "sec.csv").write_text("x")
    from core import provenance
    from core.evidence_resolver import _CALL_ROWS, _TRACE_CALLS
    provenance.reset_cache()
    _CALL_ROWS.clear()
    _TRACE_CALLS.clear()
    return root


def _query(case: Path, cid: int, rows: list[dict], **more):
    body = json.dumps({"success": True, "path": "analysis/ws01/sec.csv", "rows": rows})
    entry = {"call_id": cid, "type": "tool_call", "cmd": "<py>:table_table_query", "mcp_tool": "table_table_query",
             "success": True, "args": json.dumps({"path": "analysis/ws01/sec.csv"}),
             "evidence_ref": "analysis/ws01/sec.csv", "stdout_excerpt": body,
             "view_ordinals": {str(i + 1): r["_row"] for i, r in enumerate(rows)}, **more}
    (case / "analysis" / "CASE-A_trace.json").write_text(json.dumps({"entries": [entry]}), encoding="utf-8")
    return entry


def _logon(n, user="CORP\\jane.doe", minute=42, address="203.0.113.9"):
    return {"_sheet": "-", "_row": n, "TimeCreated": f"2031-05-17 13:{minute:02d}:07", "EventId": 4624,
            "Computer": "CORP-WS01", "UserName": "-\\-", "PayloadData1": f"Target: {user}",
            "RemoteHost": f"- ({address})"}


def test_a_sentence_naming_a_row_becomes_that_record(case):
    _query(case, 7, [_logon(11, user="CORP\\other", minute=10), _logon(12, minute=20), _logon(13)])
    ev = _sentence_record(case, "call 7 row #3 shows the logon of jane.doe at 2031-05-17 13:42", [7], ["CORP-WS01"])
    assert (ev.record, ev.user, ev.call_id, ev.timestamp) == ("row 13", "CORP\\jane.doe", 7, "2031-05-17 13:42:07")
    node = {"id": "C0001", "kind": "claim", "statement": "jane.doe logged on from 203.0.113.9 at 2031-05-17 13:42.",
            "host": "CORP-WS01", "confidence": "LIKELY", "input_call_ids": [7],
            "evidence": [{"artifact": "supporting_evidence",
                          "locator": "call 7 row #3 shows the logon of jane.doe from 203.0.113.9"}]}
    events = _supporting_evidence_prose_events(node, case_dir=case)
    assert [(e.record, e.source) for e in events] == [("row 13", "analysis/ws01/sec.csv")]
    # The record the sentence names and the same record of its call are one row.
    pack = resolve_claim_evidence(case, node)
    assert sum(1 for e in pack.events if e.record == "row 13") == 1


def test_a_miscounted_row_number_leaves_the_sentence_a_line_of_text(case):
    _query(case, 7, [_logon(11, user="CORP\\other", minute=10, address="10.0.0.5"), _logon(12)])
    cited = [7]
    # No such row in the view, and a row that shares nothing with the sentence.
    assert _sentence_record(case, "call 7 row #99 shows the logon of jane.doe", cited, []) is None
    assert _sentence_record(case, "call 7 row #1 shows the logon of jane.doe from 203.0.113.9", cited, []) is None
    assert _sentence_record(case, "call 8 row #2 shows the logon of jane.doe", cited, []) is None
    node = {"id": "C0001", "kind": "claim", "statement": "jane.doe logged on.", "host": "CORP-WS01",
            "confidence": "LIKELY", "input_call_ids": [7],
            "evidence": [{"artifact": "supporting_evidence", "locator": "call 7 row #99 shows the logon of jane.doe"}]}
    [ev] = _supporting_evidence_prose_events(node, case_dir=case)
    assert ev.record == "" and ev.source == "supporting_evidence" and ev.text.startswith("call 7 row #99")


def test_the_report_stays_ready_when_a_sentence_names_no_row(case, monkeypatch):
    """Readiness rests on the cited call the trace holds, not on whether a
    sentence about it resolves: the verdict and its words are the same for
    a sentence that names a row and for one that miscounts it."""
    from core import report_assemble as ra
    _query(case, 7, [_logon(12)])
    finding = {"id": "C0001", "finding_id": "F-001", "kind": "claim", "status": "new",
               "statement": "jane.doe logged on from 203.0.113.9.", "host": "CORP-WS01", "confidence": "LIKELY",
               "analyst_call_ids": [7], "input_call_ids": [7], "evidence": []}
    monkeypatch.setattr("core.finding_index.nodes_for_report", lambda *a, **k: [finding])
    monkeypatch.setattr("core.finding_index.ensure_finding_ids", lambda *a, **k: None)
    monkeypatch.setattr("core.report_projection.bind_claims_to_sections", lambda *a, **k: None)
    verdicts = []
    for locator in ("", "call 7 row #99 shows the logon of jane.doe",
                    "call 7 row #1 shows the logon of jane.doe from 203.0.113.9"):
        finding["evidence"] = [{"artifact": "supporting_evidence", "locator": locator}] if locator else []
        ready = ra.attack_timeline_readiness(case)
        verdicts.append((ready["ok"], ready["error"]))
    assert verdicts == [(True, "")] * 3


# -- value-holding records: most claim values first ---------------------------

def test_the_record_that_holds_most_of_the_claim_comes_first(case):
    rows = [{"_sheet": "-", "_row": i + 1, "TimeCreated": f"2031-05-17 13:{i:02d}:00", "EventId": 5156,
             "Computer": "CORP-WS01", "Message": f"option negotiation with 203.0.113.9 flow {i}"} for i in range(40)]
    rows[29]["Message"] = "session of CORP\\jane.doe from 203.0.113.9"
    _query(case, 7, rows)
    node = {"id": "C0001", "kind": "claim", "host": "CORP-WS01", "confidence": "LIKELY", "input_call_ids": [7],
            "statement": "CORP\\jane.doe connected from 203.0.113.9."}
    from core.evidence_resolver import _resolve_call_id, _trace_calls
    from tools._gates.citation_support import claim_terms
    terms = claim_terms(node["statement"], ["CORP-WS01"], host="CORP-WS01")
    out, _, _ = _resolve_call_id(case, 7, _trace_calls(case)[7], claim=(node["statement"], terms))
    assert out[0][0].record == "row 30" and len(out) == 24
    assert [e.record for e, _ in out[1:4]] == ["row 1", "row 2", "row 3"]


# -- the reconciliation reads the same cells ----------------------------------

def test_the_reconciliation_takes_a_logons_target_and_skips_summary_rows(tmp_path):
    from core.cross_source_reconciliation import _csv_to_events, _timeline_to_events
    table = tmp_path / "sec_evtx.csv"
    with open(table, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeCreated", "EventId", "Computer", "UserName", "PayloadData1", "IpAddress"])
        w.writerow(["2031-05-17 13:42:07", "4624", "CORP-WS01", "-\\-", "Target: CORP\\jane.doe", "203.0.113.9"])
    [ev] = _csv_to_events(table, "successful_logon", {4624}, "evtx_csv")
    assert ev.user == "CORP\\jane.doe" and ev.src_ip == "203.0.113.9"
    from plugins.timeline_builder.aggregate import ROUTINE_TITLE, SUMMARY_TITLE
    tsv = tmp_path / "master_timeline.tsv"
    lines = ["Timestamp\tMachine\tUser\tEvent\tSource\tDescription",
             "2031-05-17 13:42:07\tCORP-WS01\tCORP\\jane.doe\tUser logged on\tWindows Security Event Log "
             "(Event ID 4624)\tRemoteHost: - (203.0.113.9)",
             f"2031-05-17 13:00:00\tCORP-WS01\t\t{SUMMARY_TITLE}30\u00d7 successful logon\tWindows Security Event Log "
             "(Event ID 4624)\tAggregated 30 successful_logon events. Addresses: 203.0.113.7 (30).",
             f"2031-05-17 12:00:00\tCORP-WS01\t\t{ROUTINE_TITLE}400\u00d7 successful logon\tWindows Security Event Log "
             "(Event ID 4624)\t400 successful_logon events. Addresses: 203.0.113.8 (3).",
             "2031-05-17 14:00:00\tCORP-WS01\tjane.doe\t~26 more events in this eventchain\tTimeline Builder "
             "(collapsed chain)\tCollapsed 26 similar 'successful_logon' events (source/peer 203.0.113.6)"]
    tsv.write_text("\n".join(lines) + "\n", encoding="utf-8")
    events = _timeline_to_events(tsv, "successful_logon", {4624})
    assert [(e.user, e.src_ip) for e in events] == [("CORP\\jane.doe", "203.0.113.9")]

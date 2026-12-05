"""A wrapper that returns a dict of its own after its executor entries gets a
result record holding that dict: the entry the result is stamped with holds
what the model read. The record is the call's second entry, so every reader
that counts entries one by one counts the call once. Invented fixtures only
(CORP-WS01, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import middleware
from core.execution_log import ExecutionLog, args_record, is_result_record

IMG = "evidence/corp-ws01.raw"
ARGS = {"image": IMG, "inode": "5"}
DICT = {"success": True, "summary": "one outbound peer", "peer": "203.0.113.7", "returned_rows": 1}


@pytest.fixture
def log(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / IMG).write_bytes(b"\0")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return log


def _wrapper_call(log, tool="tsk_tsk_istat", result=None, action=5, *, ok=True, **stamp):
    """One model action as a wrapper leaves it: an executor entry, then the
    baseline over the wrapper's own dict. Returns (executor id, added)."""
    before = len(log._entries)
    eid = log.record_tool_call(f"istat {IMG} 5", ok, False, 0, 0 if ok else 1, action_id=action,
                               stdout_excerpt="raw program output", **stamp)
    log.annotate_tool_call(eid, mcp_tool=tool)
    middleware._trace_success_baseline(tool, 0.2, before, result=dict(DICT) if result is None else result,
                                       args=ARGS, action_id=action)
    return eid, log._entries[before:]


def test_an_unstamped_dict_gets_one_record_that_holds_what_the_model_read(log):
    from agent.toolbox import _primary_call_id
    from core.indicators import printed_text
    from tools._gates._citation import held_form
    eid, added = _wrapper_call(log)
    assert [e["cmd"] for e in added] == [f"istat {IMG} 5", "<py>:tsk_tsk_istat"]
    exe, rec = added
    assert is_result_record(rec) and not is_result_record(exe)
    assert rec["input_call_ids"] == [eid] and rec["success"] is True and rec["action_id"] == 5
    # The executor entry stays the call's own entry, stamped as without the record.
    assert exe["args"] == args_record(ARGS) == rec["args"] and exe["result_meta"] == {"returned_rows": 1}
    assert _primary_call_id([eid, rec["call_id"]], DICT) == rec["call_id"]
    assert held_form("203.0.113.7", printed_text(rec).lower())
    assert not held_form("203.0.113.7", printed_text(exe).lower())


def test_no_record_where_an_entry_already_is_the_calls_result(log, monkeypatch):
    # The executor's own dict handed back (its stamp names the entry).
    before = len(log._entries)
    eid = log.record_tool_call(f"istat {IMG} 5", True, False, 0, 0, action_id=5)
    middleware._trace_success_baseline("tsk_tsk_istat", 0.1, before,
                                       result={"success": True, "_atlas_call_id": eid}, args=ARGS, action_id=5)
    assert len(log._entries) == before + 1
    # A Python marker of the action, an input read in part, an input that
    # failed, a record of another kind, another action's entry only, a
    # deferred reply: the entries the call wrote stand as they are.
    before = len(log._entries)
    log.record_tool_call(f"istat {IMG} 5", True, False, 0, 0, action_id=6)
    log.record_tool_call("<py>:network_marker", True, False, 0, 0, action_id=6)
    middleware._trace_success_baseline("tsk_tsk_istat", 0.1, before, result=dict(DICT), args=ARGS, action_id=6)
    assert len(log._entries) == before + 2
    scan = {"file": IMG, "tool": "t", "query": {}, "args": {}, "from": [0, 0], "to": [1, 1]}
    for n, kw in enumerate(({"scan": scan}, {"ok": False}), start=7):
        _eid, added = _wrapper_call(log, action=n, **kw)
        assert len(added) == 1, kw
    before = len(log._entries)
    log.record_tool_call(f"istat {IMG} 5", True, False, 0, 0, action_id=9)
    log.record_reason_call("reason_evaluate_finding", True, "VERDICT: SUPPORTED", {})
    middleware._trace_success_baseline("misc_record_finding", 0.1, before, result=dict(DICT), args={}, action_id=9)
    assert [e["type"] for e in log._entries[before:]] == ["tool_call", "reason_call"]
    before = len(log._entries)
    log.record_tool_call(f"fls -r {IMG}", True, False, 0, 0, action_id=10)
    middleware._trace_success_baseline("tsk_tsk_istat", 0.1, before, result=dict(DICT), args=ARGS, action_id=11)
    assert len(log._entries) == before + 1
    _eid, added = _wrapper_call(log, result={"success": True, "deferred": True, "job_id": "j1"}, action=12)
    assert len(added) == 1
    monkeypatch.setenv("ATLAS_RESULT_CALL_ID", "0")
    _eid, added = _wrapper_call(log, action=13)
    assert len(added) == 1


def test_a_row_tools_record_keeps_its_shape(log):
    """The allow-listed row tools' record is as it was: no mark on it, and
    its executor entries without the call's arguments."""
    before = len(log._entries)
    eid = log.record_tool_call("strings -a evidence/corp-ws01.raw", True, False, 0, 0, action_id=5)
    middleware._trace_success_baseline("strings_strings_grep", 0.1, before,
                                       result={"success": True, "matches": ["203.0.113.7"]},
                                       args={"file_path": IMG, "pattern": "203"}, action_id=5)
    exe, rec = log._entries[before:]
    assert rec["cmd"] == "<py>:strings_strings_grep" and rec["input_call_ids"] == [eid]
    assert "result_record" not in rec and "args" not in exe and "result_meta" not in exe


def test_the_file_a_wrapper_wrote_belongs_to_the_program_that_wrote_it(log, monkeypatch):
    seen = {}
    monkeypatch.setattr("core.provenance.output_snapshot", lambda _case: {"analysis/out.csv": (1, 1)})
    monkeypatch.setattr("core.provenance.record_outputs",
                        lambda _case, batch, _b, _a: seen.setdefault("batch", [e["call_id"] for e in batch]) and [])
    eid, added = _wrapper_call(log)
    assert len(added) == 2
    middleware._attribute_outputs({}, len(log._entries) - 2)
    assert seen["batch"] == [eid]


def test_the_stall_score_reads_one_call_once(log):
    from agent.review import STALL_LOOP_WINDOW, detect_stall
    for n in range(STALL_LOOP_WINDOW):
        log.record_tool_call(f"fls -r evidence/part{n}.raw", n % 2 == 0, False, 0, n % 2, action_id=100 + n)
    plain = detect_stall(list(log._entries))
    with_records = list(log._entries)
    for n in range(STALL_LOOP_WINDOW):
        with_records.append({"type": "tool_call", "call_id": 9000 + n, "cmd": "<py>:tsk_tsk_fls", "success": True,
                             "result_record": True, "action_id": 100 + n, "input_call_ids": [n + 1]})
    assert detect_stall(with_records) == plain


def test_a_call_near_an_item_is_one_attempt(log):
    item = log.add_work_item("join_hit", [], "", {"host": "CORP-WS01", "path": IMG}, "values reach CORP-WS01")
    _eid, (exe, rec) = _wrapper_call(log)
    assert log.close_items_for_call("tsk_tsk_istat", ARGS, [exe, rec]) == []
    assert item["status"] == "due" and item["attempts"] == [exe["call_id"]]
    # A record whose call left no attempt of its own still counts.
    item["attempts"] = []
    log.close_items_for_call("tsk_tsk_istat", ARGS, [rec])
    assert item["attempts"] == [rec["call_id"]]


def test_the_counters_of_calls_skip_the_record(log, monkeypatch):
    from agent.belief_starvation import findings_recorded
    from tools.coverage_audit import evidence_coverage
    eid, (exe, rec) = _wrapper_call(log)
    log.annotate_tool_call(eid, mcp_tool="tsk_tsk_istat")
    entries = list(log._entries)
    monkeypatch.setattr("tools.coverage_audit._trace_entries", lambda: entries + [
        {"type": "finding", "call_id": 99, "input_call_ids": [rec["call_id"]]}])
    cov = evidence_coverage()
    # One producing call, and a finding that rests on its record rests on it.
    assert cov["producing_calls"] == 1 and cov["unaccounted_count"] == 0
    assert findings_recorded([{"type": "tool_call", "cmd": "<py>:misc_record_finding", "success": True,
                               "result_record": True}]) == 0
    # One sample a call: the program's seconds, not a second sample for its record.
    from core.evidence_depth import reader_seconds
    exe["elapsed_seconds"], rec["elapsed_seconds"] = 2.0, 0.2
    assert list(reader_seconds(entries).values()) == [2.0]


def test_a_value_one_call_printed_is_seen_once(log):
    """A value in a program's output and in the dict its wrapper made of it
    was shown by one call: the recurrence count is by call."""
    from core import ioc_pivots
    before = len(log._entries)
    eid = log.record_tool_call("tshark -r evidence/a.pcap", True, False, 0, 0, action_id=5,
                               stdout_excerpt="08:12 tcp 10.0.0.5 -> 203.0.113.7:443 len 60")
    log.annotate_tool_call(eid, mcp_tool="network_pcap_peers")
    middleware._trace_success_baseline("network_pcap_peers", 0.2, before, result=dict(DICT),
                                       args={"pcap": "evidence/a.pcap"}, action_id=5)
    assert len(log._entries) == before + 2 and is_result_record(log._entries[-1])
    ioc_pivots._EXTRACTED_MEMO.clear()
    seen = ioc_pivots._seen_by_calls(list(log._entries))
    hits = {k: v for k, v in seen.items() if "203.0.113.7" in k}
    assert hits and all(v == {eid} for v in hits.values())


def test_the_progress_line_counts_one_read_for_one_wrapper_call(tmp_path, monkeypatch):
    from agent.loop import Agent
    from core.middleware import DAIR_WINDOW
    from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox
    root = tmp_path / "CASE-B"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": "open", "text": "Which account logged on?"}]}), encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-B", str(root / "analysis" / "CASE-B_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=root, quiet=True)
    agent.case_dir = str(root)
    agent._log = lambda _e: None
    for i in range(DAIR_WINDOW - 1):       # entries of no analyst tool: no read
        log.record_tool_call(f"mmls evidence/part{i}.raw", True, False, 0, 0, action_id=200 + i)
    before = len(log._entries)
    eid = log.record_tool_call("<py>:strings_strings_read_text", True, False, 0, 0, action_id=300,
                               stdout_excerpt="x")
    log._entries[-1]["cmd"] = "strings -a evidence/new.log"
    log.annotate_tool_call(eid, mcp_tool="strings_strings_read_text")
    middleware._trace_success_baseline("strings_strings_read_text", 0.1, before, result=dict(DICT),
                                       args={"file": "evidence/new.log"}, action_id=300)
    assert is_result_record(log._entries[-1])
    assert "1 reads of new sources (0 failed)" in agent._progress_line(1)

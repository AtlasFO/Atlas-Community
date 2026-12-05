"""A due series item in the loop: the finish readers and the label settle it
against the series check first, so a series made whole since the planner's
tick holds no finish and sets no label. Invented fixtures only (CASE-A,
dates in 2031)."""
from __future__ import annotations

import pytest

from agent.loop import Agent
from core import question_plan as Q
from core import source_sets as ss
from core.execution_log import ExecutionLog, args_record
from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox

DIR = "evidence/firewall"
DAYS = [f"{DIR}/2031-02-{d:02d}.log" for d in range(1, 9)]


@pytest.fixture
def run(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", DIR, ".atlas"):
        (root / sub).mkdir(parents=True)
    for rel in DAYS:
        (root / rel).write_text("row\n", encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    ss._SCAN_MEMO.clear()
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=root, quiet=True)
    agent.case_dir = str(root)
    agent._log = lambda _e: None
    return root, log, agent


def _read(log, rel):
    cid = log.record_tool_call("<py>:strings_read_text", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=args_record({"file_path": rel}), mcp_tool="strings_read_text")


def _due_series_read_whole_since_the_tick(root, log):
    _read(log, DAYS[0])
    Q.proposal_items(log, str(root))
    (item,) = [e for e in log.work_items() if e["origin"] == "series"]
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    for rel in DAYS[1:]:
        _read(log, rel)
    assert item["status"] == "due"
    return item


def test_the_finish_readers_settle_the_series_first(run):
    root, log, agent = run
    item = _due_series_read_whole_since_the_tick(root, log)
    assert agent._stall_work_order() == (True, [])
    assert item["status"] == "resolved" and agent.work_order_settled() is True


def test_a_series_still_in_part_holds_the_finish(run):
    root, log, agent = run
    _read(log, DAYS[0])
    Q.proposal_items(log, str(root))
    (item,) = [e for e in log.work_items() if e["origin"] == "series"]
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    _read(log, DAYS[1])
    assert agent.work_order_settled() is False
    assert item["status"] == "due" and item["why"] == f"2 of 8 #-#-#.log under {DIR} read"


def test_the_label_is_set_on_the_settled_order(run, monkeypatch):
    root, log, agent = run
    item = _due_series_read_whole_since_the_tick(root, log)
    from core import investigation_exit as X
    seen = {}

    def label(reason, **kw):
        seen["due"] = X._due_reads(kw["case_dir"])
        return reason
    monkeypatch.setattr(X, "classify_finish_status", label)
    assert agent._finish_status("finished") == "finished"
    assert seen == {"due": 0} and item["status"] == "resolved"


def test_a_due_series_read_member_by_member_is_movement(run, monkeypatch):
    from agent import loop as loop_mod
    root, log, agent = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 3)
    _read(log, DAYS[0])
    Q.proposal_items(log, str(root))
    (item,) = [e for e in log.work_items() if e["origin"] == "series"]
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    events = []
    agent._log = events.append
    for turn, rel in enumerate(DAYS[1:6], start=1):
        _read(log, rel)
        Q.proposal_items(log, str(root))                 # the planner's tick settles the count
        agent._work_order_turn(turn, False)
    assert item["status"] == "due" and item["call_id"] in agent._wo_shown
    assert item["why"] == f"6 of 8 #-#-#.log under {DIR} read"
    assert not [e for e in events if e.get("event") == "work_order_neglected"]
    for turn in range(6, 10):                            # no member read: no movement
        agent._work_order_turn(turn, False)
    assert [e for e in events if e.get("event") == "work_order_neglected"]

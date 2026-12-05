"""The work order in the loop: the closing hook, the
per-turn block, neglect by streak, and the report ladder keyed on items.
Invented fixtures only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from agent import loop as loop_mod
from agent.loop import Agent
from core.execution_log import ExecutionLog
from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox

CSV = "evidence/corp-ws01_timeline.csv"


@pytest.fixture
def run(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / CSV).write_text("date,time,desc\n", encoding="utf-8")
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": "open", "text": "Which account logged on?"},
                   {"id": "task-0002", "status": "open", "text": "When?"}]}), encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=root, quiet=True)
    agent.case_dir = str(root)
    events = []
    agent._log = events.append
    return root, log, agent, events


def _read(log, path=CSV):
    cid = log.record_tool_call("<py>:strings_strings_read_text", True, False, 0, 0, stdout_excerpt="x")
    log.annotate_tool_call(cid, args=json.dumps({"file": path}), mcp_tool="strings_strings_read_text")
    return cid


def test_the_hook_closes_the_item_a_call_reached(run):
    root, log, agent, _events = run
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    mark = agent._trace_length()
    _read(log)
    agent._close_work_items("strings_strings_read_text", {"file": CSV}, mark)
    assert item["status"] == "resolved" and agent._wo_moved == {item["call_id"]}
    assert ("item", item["call_id"]) in agent._report_done()


def test_a_replayed_call_closes_by_the_original_entry(run):
    root, log, agent, _events = run
    cid = _read(log)
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": "evidence/x.txt"}, "x")
    (root / "evidence" / "x.txt").write_text("x")
    cid2 = _read(log, "evidence/x.txt")
    item["status"] = "due"
    agent._close_work_items("strings_strings_read_text", {"file": "evidence/x.txt"}, 0, replay_of=cid2)
    assert item["status"] == "resolved" and item["basis_call_id"] == cid2 and cid


def test_the_block_is_shown_last_and_neglect_fires_after_the_streak(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 3)
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    for turn in range(1, 5):
        agent._work_order_turn(turn, False)
    assert agent.messages and "[work order]" in agent.messages[-1]["content"]
    assert [e for e in events if e.get("event") == "work_order_neglected"]
    assert agent.work_order_settled() is True


def test_one_movement_ends_the_streak(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 3)
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    other = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": "evidence/y.txt"}, "y")
    (root / "evidence" / "y.txt").write_text("y")
    agent._work_order_turn(1, False)
    agent._work_order_turn(2, False)
    mark = agent._trace_length()
    _read(log, "evidence/y.txt")
    agent._close_work_items("strings_strings_read_text", {"file": "evidence/y.txt"}, mark)
    agent._work_order_turn(3, False)
    agent._work_order_turn(4, False)
    assert other["status"] == "resolved"
    assert not [e for e in events if e.get("event") == "work_order_neglected"]
    assert agent.work_order_settled() is False


def test_the_finish_names_the_open_work_once_and_ends_when_called_again_right_away(run):
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    msg = agent._finish_coverage_check(wall_expired=False)
    assert "atlas_finish deferred: work is still open" in msg and "strings_read_text" in msg
    assert "task-0001: read evidence for Which account logged on?" in msg and "task-0002: read evidence for When?" in msg
    assert "or limit one the evidence cannot answer with its basis" in msg and "link the finding" not in msg  # no binding invited
    assert agent._finish_coverage_check(wall_expired=False) == ""          # no model call since: ends


def test_after_model_work_the_finish_is_deferred_again_only_for_open_work_not_named_yet(run):
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    assert agent._finish_coverage_check(wall_expired=False) != ""
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1            # the model worked, nothing new
    assert agent._finish_coverage_check(wall_expired=False) == ""
    (root / "evidence" / "y.txt").write_text("y", encoding="utf-8")
    log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": "evidence/y.txt"}, "y")
    agent._model_calls += 1                                                # more work, a new item
    msg = agent._finish_coverage_check(wall_expired=False)
    assert "evidence/y.txt" in msg
    assert agent._finish_coverage_check(wall_expired=False) == ""


def test_a_new_open_item_without_a_model_call_since_the_deferral_does_not_defer_again(run):
    root, log, agent, _events = run
    assert agent._finish_coverage_check(wall_expired=False) != ""
    (root / "evidence" / "y.txt").write_text("y", encoding="utf-8")
    log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": "evidence/y.txt"}, "y")
    assert agent._finish_coverage_check(wall_expired=False) == ""          # new, but no model call since


def test_the_finish_passes_on_an_empty_list_and_on_the_wall_clock(run):
    root, log, agent, _events = run
    assert agent._finish_coverage_check(wall_expired=True) == ""
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": []}), encoding="utf-8")
    assert agent._finish_coverage_check(wall_expired=False) == ""


def test_moot_items_do_not_hold_the_run(run):
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": "answered", "text": "q"}]}), encoding="utf-8")
    assert agent._finish_coverage_check(wall_expired=False) == ""
    assert agent.work_order_settled() is True


def test_switch_off_keeps_todays_path(run, monkeypatch):
    root, log, agent, _events = run
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    agent._work_order_turn(1, False)
    mark = agent._trace_length()
    _read(log)
    agent._close_work_items("strings_strings_read_text", {"file": CSV}, mark)
    assert item["status"] == "due" and not agent.messages and agent.work_order_settled() is True
    assert "UNRESOLVABLE" in agent._report_stall_msg()


def test_the_stall_ladder_waits_for_the_order():
    from core.run_budget import StallState, messages_for_turn, STALL_HARD_TURNS, STALL_FORCE_REPORT_GRACE
    st = StallState()
    st.hard_injected = True
    st.no_progress_streak = STALL_HARD_TURNS + STALL_FORCE_REPORT_GRACE
    out = messages_for_turn(st, turn=9, report_written=False, work_order=(False, ['tsk_icat(image="x")']))
    assert "[stall work-order redirect]" in out[-1]["content"] and 'tsk_icat(image="x")' in out[-1]["content"]
    st2 = StallState()
    st2.hard_injected = True
    st2.no_progress_streak = STALL_HARD_TURNS + STALL_FORCE_REPORT_GRACE
    out2 = messages_for_turn(st2, turn=9, report_written=False, work_order=(True, []))
    assert "[stall force-report]" in out2[-1]["content"]


def test_a_loop_review_moves_the_phase_parses_its_reads_and_leaves_one_line(run, monkeypatch):
    root, log, agent, events = run
    (root / "evidence" / "corp-ws01.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"links": [{"label": "CORP-WS01", "path": "evidence/corp-ws01.raw"}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    calls = []

    def fake(summary, phase_stack=None, **_kw):
        calls.append(summary)
        return {"current_phase": "Analyze", "_atlas_call_id": 5,
                "directives": {"priority_tools": ["ez.pecmd | CORP-WS01 C/Windows/Prefetch"]}}
    monkeypatch.setattr("tools.dair.dair_assess", fake)
    agent._dair_phase = "Collect"
    agent._director_event(3, "neglected")
    assert calls and calls[0].startswith("[loop review: neglected]")
    assert agent._dair_phase == "Analyze"
    assert [i["origin"] for i in log.work_items()] == ["director"]
    assert agent._wo_director_line.startswith("[director] phase Analyze (was Collect); added 1 items")
    # A review point is counted apart from the proposed items the director rules.
    log.add_work_item("blocker", [], "", None, "the logon is not dated", status="proposed", extra_key="point:p1",
                      source_ref={"kind": "reason_call", "call_id": 9, "point": "evidence", "key": "p1"})
    agent._director_event(4, "neglected")
    assert "0 proposed, 1 review points (no ruling applies)." in calls[-1]
    assert "proposed kept" not in agent._wo_director_line


def test_a_failed_review_is_logged_and_skipped(run, monkeypatch):
    root, log, agent, events = run

    def boom(*_a, **_k):
        raise RuntimeError("provider down")
    monkeypatch.setattr("tools.dair.dair_assess", boom)
    agent._director_event(3, "due_set_empty")
    assert [e for e in events if e.get("event") == "work_order_director_review_failed"]


def test_the_plan_runs_once_the_inventory_gate_holds(run, monkeypatch):
    root, log, agent, events = run
    seen = []
    monkeypatch.setattr("core.evidence_inventory_gate.inventory_satisfied", lambda _c: True)
    monkeypatch.setattr("core.question_plan.reading_tools", lambda: [("ez.pecmd", "Prefetch")])

    def plan(_log, _case, task, tools=None, extra="", **_kw):
        seen.append(task["id"])
        return {"items": [], "invalid": 0, "empty": True, "reads": 0, "reason": "the plan reply held no read"}
    monkeypatch.setattr("core.question_plan.plan_question", plan)
    agent._derive_work_items(1)
    agent._derive_work_items(2)
    assert sorted(seen) == ["task-0001", "task-0002"]
    empty = [e for e in events if e.get("event") == "work_order_plan_empty"]
    assert empty and all(e["reason"] == "the plan reply held no read" for e in empty)



def test_the_progress_line_comes_every_twenty_actions_without_a_director_call(run):
    root, log, agent, _events = run
    for i in range(19):
        log.record_tool_call(f"<py>:strings_strings_read_text_{i}", True, False, 0, 0)
    assert agent._progress_line(1) == ""
    log.record_tool_call("<py>:strings_strings_read_text_x", True, False, 0, 0)
    line = agent._progress_line(2)
    assert line.startswith("[progress] last 20 actions:") and "Questions:" in line
    assert agent._progress_line(3) == ""


def test_the_progress_line_counts_neither_a_running_job_nor_a_call_of_no_analyst_tool(run):
    """A background job's start reads nothing while the job runs, and an
    entry the pre-run pass wrote is no analyst's read (the read rule)."""
    root, log, agent, _events = run
    for i in range(18):
        log.record_tool_call(f"<py>:strings_strings_read_text_{i}", True, False, 0, 0)
    cid = log.record_tool_call("[background job 20310301T081200_plaso_targeted_7_0] log2timeline.py "
                               "evidence/CORP-WS01.raw", True, False, 0, 0)
    log.annotate_tool_call(cid, mcp_tool="plaso_plaso_create_targeted")
    log.record_tool_call("mmls evidence/CORP-WS01.raw", True, False, 0, 0)
    assert "18 reads of new sources (0 failed)" in agent._progress_line(1)


def test_the_intake_count_opens_the_next_block(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setenv("ATLAS_ESTATE_COUNT_ASYNC", "0")
    (root / CSV).write_text("date,time,desc\n03/01/2031,08:12:00,connect 203.0.113.9\n", encoding="utf-8")
    from core.ioc_pivots import record_counts
    record_counts(root, {"ip:203.0.113.9": {}})
    monkeypatch.setattr("core.evidence_inventory_gate.inventory_satisfied", lambda _c: True)
    monkeypatch.setattr(agent, "_estate_tables", lambda: [CSV])
    agent._estate_count_turn(1)
    assert any(line.startswith("- ip 203.0.113.9: 1 rows") for line in agent._wo_count_lines)
    entry = [e for e in log._entries if e.get("kind") == "count"][-1]
    assert entry["cmd"] == "<py>:coverage_count_indicators"
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    agent._work_order_turn(2, False)
    assert "[estate counts]" in agent.messages[-1]["content"]


def test_a_resume_over_a_map_that_lost_its_views_declares_the_plans_views_without_a_plan_call(run, monkeypatch):
    from core import incident_map as IM
    root, log, agent, events = run
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "status": "open", "text": "Which hosts did the attacker reach?",
         "parts": [{"id": "p1", "text": "the hosts", "status": "open", "claim_ids": []}]}]}), encoding="utf-8")
    spec = {"part": "p1", "over": "host", "columns": ["inbound.src"]}
    log.record_reason_call(tool="reason_plan_question", success=True, directives={},
                           conclusion=json.dumps({"reads": [], "views": [spec]}),
                           inputs={"user_message": "QUESTION task-0001\nWhich hosts did the attacker reach?"})
    assert [v["declared_by"] for v in IM.open(root).views()] == ["default"]
    calls = []
    monkeypatch.setattr("core.evidence_inventory_gate.inventory_satisfied", lambda _c: True)
    monkeypatch.setattr("core.question_plan.reading_tools", lambda: [("ez.pecmd", "Prefetch")])
    monkeypatch.setattr("core.question_plan.plan_question", lambda _l, _c, t, *a, **k: calls.append(t["id"]))
    agent._derive_work_items(1)
    assert calls == [] and [(v["part_id"], v["declared_by"]) for v in IM.open(root).declared_views()] == [("p1", "plan")]
    assert [e["replayed"] for e in events if e.get("event") == "work_order_plan_views_replayed"] == [1]
    agent._wo_plan_done = False                       # a later resume: the map kept the view
    agent._derive_work_items(2)
    with IM.open(root)._read() as con:
        assert con.execute("SELECT COUNT(*) FROM views WHERE declared_by = 'plan'").fetchone()[0] == 1
    assert len([e for e in events if e.get("event") == "work_order_plan_views_replayed"]) == 1


def test_a_replan_of_reads_already_done_exhausts_the_question(run, monkeypatch):
    root, log, agent, events = run
    agent._wo_plan_done = True
    done = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    mark = agent._trace_length()
    _read(log)
    agent._close_work_items("strings_strings_read_text", {"file": CSV}, mark)
    assert done["status"] == "resolved"
    calls = []

    def replan(_log, case, task, tools=None, extra=""):
        calls.append(task["id"])
        again = _log.add_work_item("plan", [task["id"]], "ez_evtxecmd", {"path": CSV}, "same file, other parser")
        return {"items": [again], "invalid": 0, "empty": False, "reads": 1}
    monkeypatch.setattr("core.question_plan.plan_question", replan)
    monkeypatch.setattr(agent, "_director_event", lambda *_a: None)
    agent._plan_questions(5, str(root), [{"id": "task-0001", "status": "open"}])
    agent._plan_questions(6, str(root), [{"id": "task-0001", "status": "open"}])
    assert calls == ["task-0001"]
    assert [e for e in events if e.get("event") == "work_order_plan_exhausted"]


def test_a_question_closing_is_movement(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 2)
    monkeypatch.setattr(agent, "_director_event", lambda *_a: None)
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": "evidence/y.txt"}, "y")
    agent._work_order_turn(1, False)
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": "answered", "text": "q"},
                   {"id": "task-0002", "status": "open", "text": "q"}]}), encoding="utf-8")
    agent._work_order_turn(2, False)
    assert agent._wo_streak == 0


def test_the_count_reads_beside_the_analyst_and_its_lines_follow(run, monkeypatch):
    import threading
    root, log, agent, events = run
    (root / CSV).write_text("date,time,desc\n03/01/2031,08:12:00,connect 203.0.113.9\n", encoding="utf-8")
    from core.ioc_pivots import record_counts
    record_counts(root, {"ip:203.0.113.9": {}})
    monkeypatch.setattr("core.evidence_inventory_gate.inventory_satisfied", lambda _c: True)
    monkeypatch.setattr(agent, "_estate_tables", lambda: [CSV])
    gate = threading.Event()
    import tools.tabular as tab
    real = tab.count_indicators
    monkeypatch.setattr(tab, "count_indicators", lambda *a, **k: (gate.wait(5), real(*a, **k))[1])
    agent._estate_count_turn(1)                          # returns while the pass waits
    assert not getattr(agent, "_wo_count_lines", None)
    assert agent._work_order_headers(1)[-1].startswith("[estate counts] counting 1 tables for 1 indicators")
    gate.set()
    agent._estate_jobs[0]["thread"].join(5)
    agent._estate_count_turn(2)
    assert any(line.startswith("- ip 203.0.113.9: 1 rows") for line in agent._wo_count_lines)
    assert [e for e in log._entries if e.get("kind") == "count"] and not agent._estate_pending()


def test_a_pass_still_reading_is_applied_before_the_report(run, monkeypatch):
    import threading
    root, log, agent, events = run
    (root / CSV).write_text("date,time,desc\n03/01/2031,08:12:00,connect 203.0.113.9\n", encoding="utf-8")
    gate = threading.Event()
    import tools.tabular as tab
    real = tab.count_indicators
    monkeypatch.setattr(tab, "count_indicators", lambda *a, **k: (gate.wait(5), real(*a, **k))[1])
    agent._estate_count(1, ["ip:203.0.113.9"], [CSV], why="intake")
    threading.Timer(0.2, gate.set).start()
    agent._estate_join(2)                                 # the report's entry waits for the pass
    from core.ioc_pivots import load_pivots
    assert load_pivots(root)["pivots"]["ip:203.0.113.9"]["counts"][CSV]["full"] == 1
    assert not agent._estate_jobs


def test_a_failed_pass_is_recorded_and_releases_its_indicators(run, monkeypatch):
    root, log, agent, events = run
    import tools.tabular as tab
    monkeypatch.setattr(tab, "count_indicators", lambda *a, **k: (_ for _ in ()).throw(OSError("unreadable")))
    agent._estate_count(1, ["ip:203.0.113.9"], [CSV], why="intake")
    agent._estate_join(2)
    failed = [e for e in log._entries if e.get("cmd") == "<py>:coverage_count_indicators" and not e.get("success")]
    assert failed and "unreadable" in failed[-1]["stderr"] and "ip:203.0.113.9" not in agent._estate_counted


def test_the_progress_line_counts_no_count_pass(run, monkeypatch):
    """A count pass the loop writes, finished or failed, is no model
    action: it takes no window slot and is no read of the analyst's."""
    root, log, agent, _events = run
    (root / CSV).write_text("date,time,desc\n03/01/2031,08:12:00,connect 203.0.113.9\n", encoding="utf-8")
    import tools.tabular as tab
    real = tab.count_indicators
    for i in range(19):
        log.record_tool_call(f"<py>:strings_strings_read_text_{i}", True, False, 0, 0)
    agent._estate_count(1, ["ip:203.0.113.9"], [CSV], why="intake")
    agent._estate_join(1)
    monkeypatch.setattr(tab, "count_indicators", lambda *a, **k: (_ for _ in ()).throw(OSError("unreadable")))
    agent._estate_count(2, ["ip:203.0.113.9"], [CSV], why="intake")
    agent._estate_join(2)
    counts = [e for e in log._entries if e.get("cmd") == "<py>:coverage_count_indicators"]
    assert [e.get("source") for e in counts] == ["count", "count"]
    assert counts[0]["success"] and counts[0].get("kind") == "count" and real is not tab.count_indicators
    assert not counts[1]["success"] and "unreadable" in counts[1]["stderr"]
    assert agent._progress_line(2) == ""
    log.record_tool_call("<py>:strings_strings_read_text_x", True, False, 0, 0)
    assert "20 reads of new sources (0 failed), 0 findings, 0 other calls" in agent._progress_line(3)


def test_the_tables_that_appeared_in_one_turn_are_counted_in_one_pass(run, monkeypatch):
    """A parser that writes one table per log leaves dozens at once; the
    turn's new tables go into one pass (one thread, one trace entry, one
    block naming each indicator's tables), not one pass per table, which
    filled the recent-action window with counts."""
    import threading
    root, log, agent, events = run
    other = "evidence/corp-dc01_timeline.csv"
    (root / CSV).write_text("date,time,desc\n03/01/2031,08:12:00,connect 203.0.113.9\n", encoding="utf-8")
    (root / other).write_text("date,time,desc\n03/02/2031,09:00:00,connect 203.0.113.9\n"
                              "03/02/2031,09:01:00,connect 203.0.113.9\n", encoding="utf-8")
    from core.ioc_pivots import record_counts
    record_counts(root, {"ip:203.0.113.9": {}})
    agent._estate_intake_done = True
    agent._estate_tables_seen = set()
    monkeypatch.setattr(agent, "_estate_tables", lambda: [CSV, other])
    gate = threading.Event()
    import tools.tabular as tab
    real = tab.count_indicators
    monkeypatch.setattr(tab, "count_indicators", lambda *a, **k: (gate.wait(5), real(*a, **k))[1])
    agent._estate_count_turn(1)
    assert len(agent._estate_jobs) == 1 and agent._estate_tables_seen == {CSV, other}
    assert agent._estate_pending().startswith("[estate counts] counting 2 tables for 1 indicators")
    assert [e for e in events if e.get("event") == "estate_count_started"] == [
        {"event": "estate_count_started", "turn": 1, "why": "new tables", "indicators": 1, "tables": 2}]
    gate.set()
    agent._estate_jobs[0]["thread"].join(5)
    agent._estate_count_turn(2)
    counted = [e for e in log._entries if e.get("kind") == "count"]
    assert len(counted) == 1 and json.loads(counted[0]["stdout_excerpt"])["tables"] == 2
    assert any(line.startswith(f"- new tables: 203.0.113.9 2 rows {other}") and f"1 rows {CSV}" in line
               for line in agent._wo_count_lines)
    agent._estate_count_turn(3)                           # nothing new: no pass
    assert len(agent._estate_jobs) == 0 and len([e for e in log._entries if e.get("kind") == "count"]) == 1


def _carve(root, log):
    """One extracted output, exports/carve (jpg/a.jpg, gif/d.gif), its
    producer given every file by the attribution ledger."""
    from core.coverage_ledger import register_derived_outputs
    from core.provenance import reset_cache
    reset_cache()
    names = ("jpg/a.jpg", "gif/d.gif")
    for n in names:
        (root / "exports" / "carve" / n).parent.mkdir(parents=True, exist_ok=True)
        (root / "exports" / "carve" / n).write_bytes(b"x")
    made = log.record_tool_call(f"foremost -o {root}/exports/carve evidence/corp-ws01.raw", True, False, 0, 0)
    log.annotate_tool_call(made, mcp_tool="carve_foremost_carve")
    (root / ".atlas" / "output_provenance.json").write_text(json.dumps({"files": {
        f"exports/carve/{n}": {"call": made, "class": "derived"} for n in names}}), encoding="utf-8")
    assert register_derived_outputs(root, tool_name="carve_foremost_carve",
                                    arguments={"image_path": "evidence/corp-ws01.raw", "output_dir": "exports/carve"},
                                    result_text='{"success": true}') == ["exports/carve"]


def _blocks(agent):
    return [m["content"] for m in agent.messages if m.get("role") == "user"
            and str(m.get("content") or "").startswith("Extracted file classes no call has read")]


def test_the_unread_classes_come_back_each_turn_after_the_due_items_only_from_the_finish_deferral_on(run):
    from core.coverage_ledger import extracted_open_head
    root, log, agent, _events = run
    _carve(root, log)
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    agent._work_order_turn(1, False)
    assert not _blocks(agent)                                        # no deferral yet: the order alone
    assert agent._finish_coverage_check(wall_expired=False) != ""    # the first deferral names the classes
    agent._work_order_turn(2, False)
    agent._work_order_turn(3, False)
    (block,) = _blocks(agent)                                        # the standing copy replaced, never stacked
    assert block.startswith(extracted_open_head()) and "read \"exports/carve/jpg/a.jpg\" (jpg, 0 of 1 read)" in block
    assert agent.messages[-1]["content"] == block                    # last, after the due items
    assert "[work order]" in agent.messages[-2]["content"]
    _read(log, "exports/carve/jpg/a.jpg")
    agent._work_order_turn(4, False)
    (block,) = _blocks(agent)
    assert "jpg" not in block and "read \"exports/carve/gif/d.gif\" (gif, 0 of 1 read)" in block
    _read(log, "exports/carve/gif/d.gif")
    agent._work_order_turn(5, False)
    assert not _blocks(agent)                                        # every class read: the block is gone


def test_a_class_whose_only_file_failed_two_reads_leaves_the_turn_block_one_failure_does_not(run):
    root, log, agent, _events = run
    _carve(root, log)
    assert agent._finish_coverage_check(wall_expired=False) != ""
    _read(log, "exports/carve/jpg/a.jpg")

    def fail():
        cid = log.record_tool_call("<py>:strings_strings_read_text", False, False, 0, 0, stdout_excerpt="unreadable")
        log.annotate_tool_call(cid, args=json.dumps({"file": "exports/carve/gif/d.gif"}),
                               mcp_tool="strings_strings_read_text")
    fail()
    agent._work_order_turn(1, False)
    assert 'read "exports/carve/gif/d.gif"' in _blocks(agent)[0]       # one failure: still offered
    fail()
    agent._work_order_turn(2, False)
    assert not _blocks(agent)            # two failures: nothing left to offer; the report still counts gif


# -- the readers the class block names load with the due items' tools, in one load --

class _LoadingToolbox(_StubToolbox):
    """A toolbox with one free slot: a load evicts a loaded namespace not
    kept (as the budgeted loader does), so a second load in the same turn
    with its own keep set would evict what the first brought in."""

    def __init__(self):
        from types import SimpleNamespace as NS
        self.tools = {"table_table_grep": NS(namespace="table", listed="table_grep"),
                      "steg_steg_extract": NS(namespace="steg", listed="steg_extract"),
                      "strings_strings_exiftool_metadata": NS(namespace="strings",
                                                               listed="strings_exiftool_metadata")}
        self.loaded = {"misc"}
        self.control_names = frozenset()
        self.loads = []

    def resolve(self, name):
        listed = str(name).replace(".", "_")                 # the dotted alias a work item carries
        return next((k for k, i in self.tools.items() if listed in (k, i.listed)), None)

    def load_with_budget(self, namespaces, *, keep=(), evict=True):
        self.loads.append({"wanted": list(namespaces), "keep": list(keep), "evict": evict})
        evicted = []
        for ns in namespaces:
            if ns in self.loaded:
                continue
            victim = next((v for v in sorted(self.loaded) if v not in keep), None)
            if victim is not None and evict:
                self.loaded.discard(victim)
                evicted.append(victim)
            self.loaded.add(ns)
        return {"newly_loaded": list(namespaces), "refused": [], "evicted": evicted}


READERS = [
    ("steg_steg_extract", {"properties": {"image_path": {"type": "string"}, "output_dir": {"type": "string"}},
                           "required": ["image_path", "output_dir"]}, "Extract hidden data.",
     {"reads": ["image/jpeg", "image/gif"]}),
    ("strings_strings_exiftool_metadata", {"properties": {"file_path": {"type": "string"}},
                                           "required": ["file_path"]}, "Extract metadata.",
     {"reads": ["image/*"], "depth": "metadata"}),
]


def test_the_class_blocks_readers_load_with_the_due_items_tools_in_one_load(run, monkeypatch):
    root, log, agent, _events = run
    monkeypatch.setenv("ATLAS_TOOL_ARRAY_STABLE", "0")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: READERS)
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    agent.toolbox = _LoadingToolbox()
    agent._tools_ok_at = 0
    _carve(root, log)
    log.add_work_item("plan", ["task-0001"], "table_grep", {"path": CSV, "pattern": "jane.doe"}, "x")
    assert agent._finish_coverage_check(wall_expired=False) != ""
    agent._work_order_turn(2, False)
    (block,) = _blocks(agent)
    assert "read \"exports/carve/jpg/a.jpg\" with steg_extract or strings_exiftool_metadata (metadata only)" in block
    assert len(agent.toolbox.loads) == 1                              # one load for the turn
    load = agent.toolbox.loads[0]
    assert load["wanted"] == ["table", "steg", "strings"] and load["keep"] == ["table", "steg", "strings"]
    assert {"table", "steg", "strings"} <= agent.toolbox.loaded      # the due item's namespace survived


def _refuse(log, desc, objected="No other note exists.", gate="universal_from_truncated"):
    from core import middleware
    before = len(log._entries)
    middleware._trace_success_baseline(
        "misc_record_finding", 0.1, before,
        result={"success": False, "gate": gate, "detail_gate": gate, "error": "refused", "description": desc,
                "objected_sentences": [objected] if objected else []},
        args={"description": desc, "confidence": "LIKELY"})
    return log._entries[-1]["call_id"]


def test_one_deferral_names_every_refused_finding_with_the_open_work_then_the_run_ends(run):
    """Every open refused finding comes in the first deferral, each with its
    step and its objected sentence, and alone: no ready read stands beside
    them; all are marked at once. A finish right after ends the run. After a
    model call that moved nothing, one deferral lists them before the rest
    and the due reads; the next finish with nothing new ends the run; a new
    refusal after a model call defers once more, naming it."""
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    ids = [_refuse(log, f"README_RESTORE.txt on CORP-WS0{i} names 203.0.113.{i}. No other note exists.")
           for i in (1, 2, 3)]
    first = agent._finish_coverage_check(wall_expired=False)
    assert first.startswith("atlas_finish deferred: work is still open")
    assert agent.FINISH_REFUSED_HEAD in first and agent.FINISH_REST_HEAD not in first
    assert "strings_read_text" not in first
    for rid in ids:
        assert f"call {rid} (universal_from_truncated)" in first
        assert f'claim.supersede(old_id="{rid}", reason="<why>")' in first
        assert log.index().by_call_id[rid]["finish_deferred"] is True
    assert first.count('Objected: "No other note exists."') == 3
    assert agent._finish_coverage_check(wall_expired=False) == ""
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    whole = agent._finish_coverage_check(wall_expired=False)                  # nothing moved: the whole list, once
    assert whole.index(agent.FINISH_REFUSED_HEAD) < whole.index(agent.FINISH_REST_HEAD) < whole.index("strings_read_text")
    for rid in ids:
        assert f"call {rid} (universal_from_truncated)" in whole
        assert f'claim.supersede(old_id="{rid}", reason="<why>")' in whole
    assert agent._finish_coverage_check(wall_expired=False) == ""
    agent._model_calls += 1
    assert agent._finish_coverage_check(wall_expired=False) == ""             # nothing new
    late = _refuse(log, "A second note on CORP-WS04 names 203.0.113.9. No other note exists.")
    agent._model_calls += 1
    again = agent._finish_coverage_check(wall_expired=False)
    assert again.startswith("atlas_finish deferred: work is still open") and f"call {late} " in again


def test_the_same_refused_text_again_is_not_pending_and_a_reworded_one_is(run):
    """The refused finding's deferral state belongs to its text: the same
    text refused again is listed with the open work but marks nothing new;
    a reworded finding is a new one."""
    from core import work_order as W
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    desc = "README_RESTORE.txt on CORP-WS01 names 203.0.113.7. No other note exists."
    _refuse(log, desc)
    assert agent._finish_coverage_check(wall_expired=False).startswith("atlas_finish deferred: work is still open")
    _refuse(log, desc)
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    assert W.refused_pending(log, W.open_work(log, str(root))["refused"]) == []
    assert agent._finish_coverage_check(wall_expired=False).startswith("atlas_finish deferred: work is still open")
    _refuse(log, "README_RESTORE.txt on CORP-WS01 names 203.0.113.7 and 0042-7781. No other note exists.")
    agent._model_calls += 1
    assert len(W.refused_pending(log, W.open_work(log, str(root))["refused"])) == 1
    assert agent._finish_coverage_check(wall_expired=False).startswith("atlas_finish deferred: work is still open")


NOTE_R = "README_RESTORE.txt on CORP-WS01 names 203.0.113.7. No other note exists."


def _read_due(agent, log, path=CSV):
    """A model call that reads a due item's target: traced, closed by the
    loop's closing rule, counted as model work."""
    mark = agent._trace_length()
    _read(log, path)
    agent._close_work_items("strings_strings_read_text", {"file": path}, mark)
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1


def _withdraw(log, rid, reason):
    """claim.supersede on a refused finding, as the wrapped tool leaves it
    (one no gate named a sentence of: nothing unobjected is lost with it)."""
    from core import middleware
    from tools.claim_tools import _withdraw_refused
    before = len(log._entries)
    result = _withdraw_refused(str(rid), "", reason)
    assert result["success"] is True
    middleware._trace_success_baseline("claim_supersede", 0.1, before, result=result,
                                       args={"old_id": str(rid), "new_id": "", "reason": reason})


def _led(agent, text) -> bool:
    """The deferral that lists the refused findings alone."""
    return (text.startswith(agent.FINISH_HEAD) and agent.FINISH_REFUSED_HEAD in text
            and agent.FINISH_REST_HEAD not in text and "[work order]" not in text)


def test_with_a_refused_finding_open_the_deferral_lists_the_refused_findings_alone(run):
    """A refused finding and a due read: the deferral holds the refused
    finding in full and the rest as counts, with no ready call; the due
    item is neither counted as shown nor named, so the whole list can still
    show it."""
    root, log, agent, _events = run
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, NOTE_R)
    first = agent._finish_coverage_check(wall_expired=False)
    assert _led(agent, first) and f"- call {rid} (universal_from_truncated)" in first
    assert "strings_read_text" not in first and f"#{item['call_id']} " not in first
    assert first.endswith("2. The rest of the open work, not listed here: 2 question part(s) in 2 question(s) "
                          "(task-0001 the question; task-0002 the question); 1 planned read(s) due. Once the "
                          "refused findings above are handled, atlas_finish lists it.")
    assert item["presented"] == 0 and agent._finish_shown == []
    assert agent._finish_named == {("refused", rid)}
    assert agent._closing_stage() is True


def test_every_finish_after_a_read_lists_the_refused_findings_again_until_they_are_handled(run):
    """The reads stand in front of the model every turn; so does the
    refused finding at every finish the open work moved before, while a
    finish with no call since the last deferral ends the run."""
    root, log, agent, _events = run
    (root / "evidence" / "y.txt").write_text("y", encoding="utf-8")
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": "evidence/y.txt"}, "y")
    rid = _refuse(log, NOTE_R, objected="")
    assert "2 planned read(s) due" in agent._finish_coverage_check(wall_expired=False)
    _read_due(agent, log)
    second = agent._finish_coverage_check(wall_expired=False)
    assert _led(agent, second) and f"- call {rid} " in second and "1 planned read(s) due" in second
    assert agent._finish_coverage_check(wall_expired=False) == ""            # no call since: the run ends
    _read_due(agent, log, "evidence/y.txt")
    third = agent._finish_coverage_check(wall_expired=False)
    assert _led(agent, third) and f"- call {rid} " in third and "planned read(s) due" not in third
    _withdraw(log, rid, "no cited output shows another note or its absence")
    agent._model_calls += 1
    rest = agent._finish_coverage_check(wall_expired=False)                  # handled: the rest, without it
    assert rest.startswith(agent.FINISH_HEAD) and "Refused" not in rest and "task-0001: read evidence for" in rest


@pytest.mark.parametrize("handle", ["record", "withdraw"])
def test_a_handled_refused_finding_gives_way_to_the_rest_with_the_due_block_then_the_run_ends(run, handle):
    root, log, agent, _events = run
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, NOTE_R, objected="")
    assert _led(agent, agent._finish_coverage_check(wall_expired=False))
    if handle == "record":
        log.record_finding("README_RESTORE.txt on CORP-WS01 names 203.0.113.7.", "LIKELY", "strings",
                           _read(log, "evidence/note.txt"), "")
    else:
        _withdraw(log, rid, "no cited output shows another note or its absence")
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    rest = agent._finish_coverage_check(wall_expired=False)
    assert rest.startswith(agent.FINISH_HEAD) and f"call {rid} " not in rest and agent.FINISH_REFUSED_HEAD not in rest
    assert "task-0001: read evidence for" in rest and f"#{item['call_id']} " in rest and "strings_read_text" in rest
    assert agent._finish_coverage_check(wall_expired=False) == ""
    agent._model_calls += 1
    assert agent._finish_coverage_check(wall_expired=False) == ""            # every key named: it passes


def test_calls_that_move_nothing_get_the_whole_list_once_and_then_the_run_ends(run):
    """Termination is behaviour: the refused findings' own deferral comes
    again only when the open work moved. A call that moves nothing gets the
    whole list once (it names every key), and the finish after a further
    such call passes."""
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, NOTE_R)
    assert _led(agent, agent._finish_coverage_check(wall_expired=False))
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1                # a call that moves nothing
    whole = agent._finish_coverage_check(wall_expired=False)
    assert not _led(agent, whole) and f"call {rid} " in whole and agent.FINISH_REST_HEAD in whole
    assert "strings_read_text" in whole
    agent._model_calls += 1                                                   # a further one
    assert agent._finish_coverage_check(wall_expired=False) == ""
    assert W_refused(log, root) == [rid]                                      # still open: its report gap line


def W_refused(log, root):
    from core import work_order as W
    return [r["call_id"] for r in W.open_work(log, str(root))["refused"]]


def test_a_refused_finding_alone_defers_once(run, tmp_path):
    """With nothing else open, a call that moves nothing leaves nothing
    unnamed: the finish passes."""
    root, log, agent, _events = run
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": []}), encoding="utf-8")
    _refuse(log, NOTE_R)
    first = agent._finish_coverage_check(wall_expired=False)
    assert _led(agent, first) and "2. The rest" not in first
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    assert agent._finish_coverage_check(wall_expired=False) == ""


def test_a_partial_cover_and_the_same_text_refused_again_are_movement(run):
    root, log, agent, _events = run
    rid = _refuse(log, NOTE_R)
    first = agent._finish_coverage_check(wall_expired=False)
    assert "not yet on the record: 203.0.113.7, ip=203.0.113.7, readme_restore.txt, ws01. Objected" in first
    log.record_finding("README_RESTORE.txt is on CORP-WS01.", "LIKELY", "strings", _read(log, "evidence/note.txt"), "")
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    second = agent._finish_coverage_check(wall_expired=False)                 # its missing names shrank
    assert _led(agent, second) and f"- call {rid} " in second
    assert "not yet on the record: 203.0.113.7, ip=203.0.113.7. Objected" in second
    again = _refuse(log, NOTE_R)                                              # the same text: a new call
    agent._model_calls += 1
    third = agent._finish_coverage_check(wall_expired=False)
    assert _led(agent, third) and f"- call {again} " in third and f"call {rid} " not in third


def test_the_refused_findings_deferral_counts_every_kind_of_the_rest_and_keeps_the_class_clause(run, monkeypatch):
    """No kind of open work goes unsaid at a finish that lists the refused
    findings alone: each has its count, the open parts their ids; with a
    class undecided the head keeps the clause on how the run then ends; and
    atlas_finish is named only as the step after the handling."""
    from core import work_order as W
    root, log, agent, _events = run
    _carve(root, log)
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    monkeypatch.setattr(W, "parsed_outputs", lambda _case: [
        {"output": "analysis/evtx_csv/CORP-WS01.csv", "no_rows": False, "overwritten": False,
         "classes": ["CORP-WS01: Windows event logs"], "filters": []}])
    monkeypatch.setattr(W, "open_points", lambda _log, _case: [{"id": "P1", "state": "open", "step": "read it"}])
    monkeypatch.setattr(W, "open_classes", lambda _case: [
        {"label": "Prefetch", "tier": "cheap", "hosts": [("CORP-WS01", 3, "CORP-WS01|prefetch", "cheap"),
                                                         ("CORP-WS02", 1, "CORP-WS02|prefetch", "cheap")]}])
    rid = _refuse(log, NOTE_R)
    first = agent._finish_coverage_check(wall_expired=False)
    assert first.startswith(agent.FINISH_HEAD + agent.FINISH_CLASS_CLAUSE) and f"- call {rid} " in first
    line = first.split("\n")[-1]
    assert line == ("2. The rest of the open work, not listed here: 2 question part(s) in 2 question(s) (task-0001 "
                    "the question; task-0002 the question); 1 planned read(s) due; 2 unread file class(es) in 1 "
                    "extracted output(s); 1 parsed class(es) no row of which was looked at; 1 review point(s) not "
                    "established; 2 content class(es) on 2 host(s) with neither a read nor a reason. Once the "
                    "refused findings above are handled, atlas_finish lists it.")
    assert W.CLASS_HEAD not in first and "exports/carve" not in first      # counted, never listed
    assert not getattr(agent, "_finish_classes_named", None)               # the classes are not named yet


class _ClaimToolbox(_LoadingToolbox):
    def __init__(self):
        from types import SimpleNamespace as NS
        super().__init__()
        self.tools["claim_supersede"] = NS(namespace="claim", listed="claim_supersede")


def test_the_withdraw_call_the_refused_lines_name_loads_with_the_deferral_and_stays_for_the_turn(run, monkeypatch):
    """claim.supersede is each refused line's way out, and its namespace is
    in neither the core set nor the control plane: the deferral loads it,
    and the turn's one load keeps it while the standing line names it."""
    from agent.toolbox import CONTROL_TOOLS, CORE_NAMESPACES
    assert "claim" not in CORE_NAMESPACES and "claim_supersede" not in CONTROL_TOOLS
    root, log, agent, _events = run
    monkeypatch.setenv("ATLAS_TOOL_ARRAY_STABLE", "0")
    agent.toolbox = _ClaimToolbox()
    agent._tools_ok_at = 0
    log.add_work_item("plan", ["task-0001"], "table_grep", {"path": CSV, "pattern": "jane.doe"}, "x")
    _refuse(log, NOTE_R)
    assert agent._finish_coverage_check(wall_expired=False) != ""
    assert agent.toolbox.loads[0]["wanted"] == ["claim"] and "claim" in agent.toolbox.loaded
    agent._work_order_turn(2, False)
    assert agent.toolbox.loads[-1]["keep"] == ["table", "claim"] and "claim" in agent.toolbox.loaded


def test_the_refused_findings_line_heads_the_closing_stages_last_block(run):
    """From the first deferral on, while a refused finding is open, the
    turn's last block opens with the line that puts the refused findings
    before any read: the work-order block, or the class block when one
    stands (then the work-order block before it carries none). Before the
    closing stage and once none is open, there is no line."""
    root, log, agent, _events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, NOTE_R, objected="")
    line = (f"Before any read listed above or below, handle the refused findings: 1 refused finding(s) not recorded "
            f"again (calls {rid}): record each again, or withdraw it with "
            'claim.supersede(old_id="<call>", reason=...).')
    agent._work_order_turn(1, False)
    assert agent.REFUSED_STANDING not in agent.messages[-1]["content"]        # not closing yet
    assert agent._finish_coverage_check(wall_expired=False) != ""
    agent._work_order_turn(2, False)
    last = agent.messages[-1]["content"]
    assert last.startswith(line + "\n[work order]") and last.index(line) < last.index("strings_read_text")
    _carve(root, log)                                                         # an unread class: the class block stands
    agent._work_order_turn(3, False)
    order, classes = agent.messages[-2]["content"], agent.messages[-1]["content"]
    assert order.startswith("[work order]") and agent.REFUSED_STANDING not in order
    assert classes.startswith(line + "\nExtracted file classes no call has read")
    assert classes.index(line) < classes.index('read "exports/carve/')        # before any ready read
    _withdraw(log, rid, "no cited output shows another note or its absence")
    agent._work_order_turn(4, False)
    assert not [m for m in agent.messages[-2:] if agent.REFUSED_STANDING in m["content"]]
    assert agent.messages[-1]["content"].startswith("Extracted file classes no call has read")


def test_the_refused_findings_line_stands_alone_when_no_read_is_due(run):
    """Every read done and no class open: the turn's block is the line on
    the refused findings by itself, so a model that works on without
    finishing still has them last in front of it; handled, the block goes."""
    root, log, agent, _events = run
    rid = _refuse(log, NOTE_R, objected="")
    assert _led(agent, agent._finish_coverage_check(wall_expired=False))
    agent._work_order_turn(2, False)
    last = agent.messages[-1]["content"]
    assert last.startswith(agent.REFUSED_STANDING + f"1 refused finding(s) not recorded again (calls {rid})")
    assert "[work order]" not in last and "Run these next" not in last
    _withdraw(log, rid, "no cited output shows another note or its absence")
    agent._work_order_turn(3, False)
    assert not [m for m in agent.messages if agent.REFUSED_STANDING in (m.get("content") or "")]


def test_the_close_out_holds_for_the_refused_findings_then_the_whole_list_then_closes(run):
    """A model that never calls atlas_finish gets the same steps from the
    close-out: the refused findings under a head that names them as the
    next step; after a call that moved nothing the whole list; and the turn
    after a further such call is closed out."""
    from core import work_order as W
    root, log, agent, events = run
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, NOTE_R)

    def reply():
        agent._model_calls = getattr(agent, "_model_calls", 0) + 1
        agent._model_replies = getattr(agent, "_model_replies", 0) + 1
    reply()
    assert agent._close_out_held(2, wall_expired=False) is True
    shown = agent.messages[-1]["content"]
    assert shown.startswith(W.CLOSE_OUT_HEAD + " Next: handle the refused findings listed first below")
    assert "Next: read" not in shown and _led(agent, shown.split("\n", 1)[1]) and f"- call {rid} " in shown
    reply()                                                                   # a call that moved nothing
    assert agent._close_out_held(3, wall_expired=False) is True
    whole = agent.messages[-1]["content"]
    assert agent.FINISH_REST_HEAD in whole and "strings_read_text" in whole and f"- call {rid} " in whole
    reply()                                                                   # a further one: nothing left to name
    assert agent._close_out_held(4, wall_expired=False) is False
    assert [e["event"] for e in events if e["event"].startswith("close_out")] == ["close_out_deferred"] * 2


def test_parsed_outputs_come_in_the_one_deferral_once_per_set(run, monkeypatch):
    """While a refused finding is open the parsed outputs no row of which
    was looked at are counted in its deferral and not marked; the whole
    list names them with the refused findings and the due reads, each with
    its query step; a class no output holds a row of says so. With the
    refused finding withdrawn, the same outputs again defer nothing; a new
    output after a model call defers once more, naming them all."""
    from core import work_order as W
    root, log, agent, _events = run
    outs = [{"output": "analysis/evtx_csv/CORP-WS01.csv", "no_rows": False, "overwritten": False,
             "classes": ["CORP-WS01: Windows event logs"], "filters": ["event ids 4624"]},
            {"output": "", "no_rows": True, "overwritten": False, "classes": ["CORP-WS01: Windows event logs"],
             "filters": ["event ids 4720"]}]
    monkeypatch.setattr(W, "parsed_outputs", lambda _case: list(outs))
    log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    rid = _refuse(log, "README_RESTORE.txt on CORP-WS01 names 203.0.113.7. No other note exists.", objected="")
    led = agent._finish_coverage_check(wall_expired=False)
    assert f"call {rid} " in led and W.PARSED_HEAD not in led and "evtx_csv" not in led
    assert "2 parsed class(es) no row of which was looked at" in led
    assert W.parsed_pending(log, W.open_work(log, str(root))["parsed"])   # counted, not marked as named
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    first = agent._finish_coverage_check(wall_expired=False)
    assert f"call {rid} " in first and W.PARSED_HEAD in first
    assert '- "analysis/evtx_csv/CORP-WS01.csv": 1 class(es) (parsed with event ids 4624 only)' in first
    assert "0 rows matched event ids 4720" in first and "strings_read_text" in first
    assert agent._finish_coverage_check(wall_expired=False) == ""
    _withdraw(log, rid, "no cited output shows another note or its absence")
    _read(log)
    agent._model_calls += 1
    assert agent._finish_coverage_check(wall_expired=False) == ""          # the same outputs: no new deferral
    outs.append({"output": "analysis/evtx_csv/CORP-WS02.csv", "no_rows": False, "overwritten": False,
                 "classes": ["CORP-WS02: Windows event logs"], "filters": []})
    agent._model_calls += 1
    again = agent._finish_coverage_check(wall_expired=False)
    assert '"analysis/evtx_csv/CORP-WS01.csv"' in again and '"analysis/evtx_csv/CORP-WS02.csv"' in again


def test_a_next_page_is_movement_and_the_same_page_again_is_none(run):
    root, log, agent, _events = run
    evtx = "evidence/Security.evtx"
    (root / evtx).write_bytes(b"ElfFile\x00")
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": evtx}, "x")

    def page(to):
        scan = {"file": str((root / evtx).resolve()), "tool": "misc.evtx_filter", "query": {"event_ids": "4624"},
                "args": {"evtx_path": evtx, "event_ids": "4624"}, "from": [0, 0], "to": list(to), "end": False,
                "done": None, "total": None}
        mark = agent._trace_length()
        cid = log.record_tool_call(f"<py>:evtx_filter {evtx}", True, True, 0, 0, stdout_excerpt="x", scan=scan)
        log.annotate_tool_call(cid, args=json.dumps({"evtx_path": evtx, "event_ids": "4624"}))
        agent._close_work_items("misc_evtx_filter", {"evtx_path": evtx}, mark)
    page((1, 1))
    assert item["status"] == "due" and agent._wo_moved == {item["call_id"]}
    agent._wo_moved = set()
    page((1, 1))
    assert agent._wo_moved == set()
    page((2, 0))
    assert agent._wo_moved == {item["call_id"]}


def test_the_parser_a_read_in_part_goes_on_with_is_listed_for_the_turn(run, monkeypatch):
    root, log, agent, _events = run
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    evtx = "evidence/Security.evtx"
    (root / evtx).write_bytes(b"ElfFile\x00")
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": evtx}, "x")
    scan = {"file": str((root / evtx).resolve()), "tool": "misc.evtx_filter", "query": {"event_ids": "4624"},
            "args": {"evtx_path": evtx, "event_ids": "4624"}, "from": [0, 0], "to": [1, 1], "end": False,
            "done": 11, "total": 30, "step": 11, "whole": "ez.evtxecmd"}
    mark = agent._trace_length()
    cid = log.record_tool_call(f"<py>:evtx_filter {evtx}", True, True, 0, 0, stdout_excerpt="x", scan=scan)
    log.annotate_tool_call(cid, args=json.dumps({"evtx_path": evtx, "event_ids": "4624"}))
    agent._close_work_items("misc_evtx_filter", {"evtx_path": evtx}, mark)
    asked: list = []
    agent._load_namespaces_for = lambda refs, turn=None: asked.append(list(refs)) or []
    agent._work_order_turn(1, False)
    assert item["status"] == "due" and len(asked[-1]) == 2 and asked[-1][1] == "ez_evtxecmd"
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})
    agent._work_order_turn(2, False)
    assert "ez_evtxecmd" not in asked[-1]


def test_the_finish_names_only_the_due_items_its_block_showed(run):
    """The deferral's block holds BLOCK_ITEMS: a due item it did not show is
    not named, so after model work the next deferral lists the rest alone,
    and the finish passes once every item was shown; called again right
    away it always passes."""
    from core import work_order as W
    root, log, agent, _events = run
    items = []
    for k in range(1, 10):
        (root / "evidence" / f"f{k}.txt").write_text("x", encoding="utf-8")
        items.append(log.add_work_item("plan", ["task-0001"], "strings_read_text",
                                       {"path": f"evidence/f{k}.txt"}, f"read file {k} " * 4))
    first = agent._finish_coverage_check(wall_expired=False)
    shown = [i["call_id"] for i in items if f"#{i['call_id']} " in first]
    assert len(shown) == W.BLOCK_ITEMS and "3 more due" in first
    assert {k[1] for k in agent._finish_named if k[0] == "item"} == set(shown)
    assert [i["presented"] for i in items] == [1] * 6 + [0] * 3
    assert agent._finish_coverage_check(wall_expired=False) == ""            # called again right away: ends
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    second = agent._finish_coverage_check(wall_expired=False)
    rest = [i["call_id"] for i in items if i["call_id"] not in shown]
    order = sorted((second.index(f"#{i['call_id']} "), i["call_id"]) for i in items if f"#{i['call_id']} " in second)
    assert [cid for _at, cid in order] == rest and "6 more due" in second   # the items not shown yet, alone
    assert {k[1] for k in agent._finish_named if k[0] == "item"} == {i["call_id"] for i in items}
    agent._model_calls += 1
    assert agent._finish_coverage_check(wall_expired=False) == ""            # every item shown once: passes


def test_the_turn_after_a_deferral_lists_its_items_until_the_model_calls(run):
    """The turn's block comes last: with no model call since a deferral it
    lists the deferral's items alone, so a rank-order list never stands
    below the deferral's; after a call it is the rank order again."""
    root, log, agent, _events = run
    items = []
    for k in range(1, 10):
        (root / "evidence" / f"f{k}.txt").write_text("x", encoding="utf-8")
        items.append(log.add_work_item("plan", ["task-0001"], "strings_read_text",
                                       {"path": f"evidence/f{k}.txt"}, f"read file {k} " * 4))
    ids = [i["call_id"] for i in items]
    agent._work_order_turn(1, False)
    assert agent._wo_shown == ids[:6]
    agent._model_calls = getattr(agent, "_model_calls", 0) + 1
    assert agent._finish_coverage_check(wall_expired=False) != ""
    agent._model_calls += 1
    second = agent._finish_coverage_check(wall_expired=False)
    assert agent._finish_shown == ids[6:] and f"#{ids[0]} " not in second
    agent._work_order_turn(2, False)
    assert agent._wo_shown == ids[6:]                                        # no call yet: the deferral's items
    agent._model_calls += 1
    agent._work_order_turn(3, False)
    assert agent._wo_shown == ids[:6]                                        # after a call: the rank order


def test_the_finish_keeps_its_block_when_the_counts_write_fails(run, monkeypatch):
    """The showing's count is written apart from the block: a trace that
    cannot be written loses the count, never the block or its naming."""
    from core import work_order as W
    root, log, agent, _events = run
    items = [log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": f"evidence/f{k}.txt"},
                               f"read file {k} " * 4) for k in range(1, 10)]
    for k in range(1, 10):
        (root / "evidence" / f"f{k}.txt").write_text("x", encoding="utf-8")

    def failing(*_a, **_k):
        raise OSError("read-only")
    monkeypatch.setattr("core.work_order.mark_presented", failing)
    text = agent._finish_coverage_check(wall_expired=False)
    shown = [i["call_id"] for i in items if f"#{i['call_id']} " in text]
    assert len(shown) == W.BLOCK_ITEMS and "3 more due" in text
    assert {k[1] for k in agent._finish_named if k[0] == "item"} == set(shown)
    assert [i["presented"] for i in items] == [0] * 9


def test_a_turn_writes_the_trace_once_for_its_counts(run, monkeypatch):
    """The unattended pass (before the block, which ranks on it) and the
    shown pass (after it) reach the trace in one write."""
    _root, log, agent, _events = run
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    agent._work_order_turn(1, False)
    writes = []
    monkeypatch.setattr(log, "_flush", lambda: writes.append(1))
    agent._work_order_turn(2, False)
    assert (item["presented"], item["unattended"]) == (2, 1) and len(writes) == 1


def test_a_showing_counts_when_it_is_shown_and_unattended_at_the_next_turn(run):
    from core import work_order as W
    root, log, agent, _events = run
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    agent._work_order_turn(1, False)
    assert (item["presented"], item["unattended"]) == (1, 0)                 # shown: counted now
    agent._work_order_turn(2, False)
    assert (item["presented"], item["unattended"]) == (2, 1)                 # not moved since: unattended once
    assert agent._finish_coverage_check(wall_expired=False) != ""
    assert (item["presented"], item["unattended"]) == (3, 1)                 # the deferral's block counts too
    assert any("shown 3 times" in ln for ln in W.report_lines(log, str(root)))

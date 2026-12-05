"""A director's read of one period carries it as the item's window
(time_start/time_end), never as pattern text: the item is closed by reads
whose windows cover its own, one or several, a covered re-add is the same
item, and a tool that takes no period refuses one. Invented fixtures only
(CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

from core import work_order as W
from core.question_plan import check_reads
from tests.agent.test_work_order_loop import CSV, run  # noqa: F401 - the fixture

TQ = "table.table_query"
WIN = {"from": "2031-03-04 10:00", "to": "2031-03-04 11:00"}
QUERY_SCHEMA = {"properties": {k: {"type": "string"} for k in ("path", "where", "time_start", "time_end")}}


def _read(root, **more):
    read = {"task_ids": ["task-0001"], "tool": TQ, "host": "", "source": CSV, "pattern": "", "why": "w", **more}
    with patch("core.question_plan._input_schema", return_value=QUERY_SCHEMA):
        return check_reads(str(root), read, {TQ})


def _call(log, agent, args: dict, **meta) -> None:
    mark = agent._trace_length()
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt="x")
    log.annotate_tool_call(cid, args=json.dumps({"path": CSV, **args}), mcp_tool="table_table_query",
                           **({"result_meta": meta} if meta else {}))
    agent._close_work_items("table_table_query", {"path": CSV, **args}, mark)


def _item(log, window=WIN, pattern=""):
    return log.add_work_item("director", ["task-0001"], TQ, {"path": CSV, "pattern": pattern, "window": window}, "w")


def test_a_period_is_the_items_window_and_its_ready_call(run):
    root, log, _agent, _events = run
    reads, why = _read(root, time_start=WIN["from"], time_end=WIN["to"])
    assert not why and reads[0]["target"]["window"] == WIN
    item = log.add_work_item("director", [], reads[0]["tool"], reads[0]["target"], "w")
    call = W.ready_call(item, ["path", "where", "time_start", "time_end"])
    assert 'time_start="2031-03-04 10:00"' in call and 'time_end="2031-03-04 11:00"' in call


def test_a_period_in_the_pattern_or_on_a_tool_that_takes_none_is_refused(run):
    root, _log, _agent, _events = run
    assert _read(root, pattern="2031-03-04 10:00 to 11:00")[1] == "a period goes in time_start/time_end, never in pattern"
    with patch("core.question_plan._input_schema", return_value={"properties": {
            "path": {"type": "string"}, "pattern": {"type": "string"}}}):
        reads, why = check_reads(str(root), {"tool": "table.table_grep", "source": CSV, "pattern": "upd.exe",
                                             "time_start": WIN["from"], "time_end": WIN["to"]}, {"table.table_grep"})
    assert reads == [] and why.startswith("table.table_grep takes no time_start/time_end")
    assert _read(root, time_start="yesterday", time_end=WIN["to"])[1] == "'yesterday' is not a date or a date and time"


def test_a_covering_read_closes_the_item_by_one_call_or_by_a_union(run):
    root, log, agent, _events = run
    item = _item(log)
    _call(log, agent, {"time_start": "2031-03-04 10:30", "time_end": "2031-03-04 12:00"})
    assert item["status"] == "due"                                         # the later half only
    _call(log, agent, {"time_start": "2031-03-04 09:00", "time_end": "2031-03-04 10:30"})
    assert item["status"] == "resolved"
    other = _item(log, {"from": "2031-03-05 10:00", "to": "2031-03-05 11:00"})
    _call(log, agent, {"time_start": "2031-03-05 09:00", "time_end": "2031-03-05 12:00"})
    assert other["status"] == "resolved"


def test_an_item_with_no_terms_is_not_reached_by_a_filtered_read(run):
    root, log, agent, _events = run
    item = _item(log)
    _call(log, agent, {"where": ["User=jane.doe"], "time_start": WIN["from"], "time_end": WIN["to"]})
    assert item["status"] == "due" and item.get("window_parts") is None
    _call(log, agent, {})                                                   # the whole file covers every window
    assert item["status"] == "resolved"


def test_a_covered_re_add_is_the_same_item_and_no_window_covers_none(run):
    root, log, _agent, _events = run
    wide = _item(log, {"from": "2031-03-04 09:00", "to": "2031-03-04 12:00"})
    assert _item(log)["call_id"] == wide["call_id"]
    wide["status"] = "resolved"
    assert _item(log)["call_id"] == wide["call_id"]                         # a resolved one included
    plain = log.add_work_item("director", [], TQ, {"path": "evidence/other.csv"}, "w")
    windowed = log.add_work_item("director", [], TQ, {"path": "evidence/other.csv", "window": WIN}, "w")
    assert windowed["call_id"] != plain["call_id"]


def test_a_capped_read_with_no_window_covers_none_of_the_window(run):
    root, log, agent, _events = run
    item = _item(log)
    _call(log, agent, {}, matched_rows=4000, returned_rows=50)             # file order: maybe no row of it
    assert item["status"] == "due" and item.get("window_parts") is None
    _call(log, agent, {}, matched_rows=40, returned_rows=40)               # every row of the file
    assert item["status"] == "resolved"


def test_a_free_text_window_reads_as_none():
    assert W.target_window({"window": "the morning of the attack"}) is None and W.target_window({}) is None
    assert W.fingerprint("plan", TQ, {"path": CSV, "window": "the morning"}) == W.fingerprint("plan", TQ, {"path": CSV})
    assert W.fingerprint("plan", TQ, {"path": CSV, "window": WIN}) != W.fingerprint("plan", TQ, {"path": CSV})

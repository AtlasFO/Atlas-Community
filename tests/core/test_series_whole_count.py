"""A count over a series' members, credited by the tables its result names
(core.middleware._result_meta ``sources``, core.source_sets._credit_reads):
read when it counted every row of each (core.work_order.counts_whole),
examined otherwise; and the line a due series item shows in the work order
(core.work_order._series_line). Invented fixtures only (CASE-A, CORP-GW05,
jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import question_plan as Q
from core import source_sets as ss
from core import work_order as W
from core.execution_log import ExecutionLog, args_record
from core.middleware import COUNTED_SOURCES, _result_meta

DIR = "evidence/CORP-GW05/vpn"
DAYS = [f"{DIR}/session_2031-07-{d:02d}.csv" for d in range(1, 6)]
KEY = (DIR, "session_#-#-#.csv")
HEADER = "ts,user,src,result"


def _build(root, monkeypatch, days=DAYS):
    for sub in ("analysis", DIR, ".atlas"):
        (root / sub).mkdir(parents=True)
    for n, rel in enumerate(days, start=1):
        (root / rel).write_text(HEADER + "\n" + "".join(f"2031-07-{(n - 1) % 28 + 1:02d} 0{h}:00,jane.doe,10.0.0.{h},ok\n"
                                                         for h in range(1, 5)), encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    ss._SCAN_MEMO.clear()
    return root, log


@pytest.fixture
def case(tmp_path, monkeypatch):
    return _build(tmp_path / "CASE-A", monkeypatch)


def _call(log, tool, args, *, ok=True, failure_class="", stderr="", **stamps):
    cid = log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1, stdout_excerpt="out",
                               failure_class=failure_class, stderr=stderr)
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool, **stamps)
    return log.index().by_call_id[cid]


def _pivot(log, path, sources, **extra):
    """A count as the trace holds it: its arguments and the tables its
    result reported it counted, kept as the middleware keeps them."""
    meta = _result_meta({"success": True, "sources": [{"source": s, "rows": 4} for s in sources],
                         **extra.pop("payload", {})}, "table_pivot")
    return _call(log, "table_table_pivot", {"path": path, "group_by": ["user"], **extra}, result_meta=meta)


def _state(root, key=KEY):
    return ss.series_states(root).series[key]


def _due(root, log, days=None):
    _call(log, "strings_read_text", {"file_path": (days or DAYS)[0]})
    Q.proposal_items(log, str(root))
    (item,) = [e for e in log.work_items() if e["origin"] == "series"]
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    W.settle_series(log, str(root))
    return item


def test_the_trace_keeps_a_counts_tables_whole_and_only_a_counts():
    deep = "evidence/CORP-GW05/" + "/".join(["archive-of-the-gateway-sessions"] * 3) + "/session_2031-07-01.csv"
    assert len(deep) >= 120
    payload = {"success": True, "sources": [{"source": deep}, {"source": "index"}, {"source": "call:12"},
                                            {"source": "evidence/b.csv"}],
               "errors": ["evidence/b.csv: no column user"]}
    meta = _result_meta(payload, "table_table_pivot")
    assert W.counted_sources(meta) == ([deep], set()) and "sources_cut" not in meta
    assert "sources" not in _result_meta(payload, "table_query")          # not a count
    assert "sources" not in _result_meta(payload)                         # no tool named
    # Another result's ``sources`` (names, or rows of another shape) is no count's tables.
    assert "sources" not in _result_meta({"success": True, "sources": ["evidence/a.csv"]}, "table_pivot")
    assert "sources" not in _result_meta({"success": True, "sources": [{"source": 3}]}, "table_pivot")
    many = _result_meta({"success": True, "sources": [{"source": f"evidence/t{i}.csv"}
                                                      for i in range(COUNTED_SOURCES + 5)]}, "table_pivot")
    assert len(W.counted_sources(many)[0]) == COUNTED_SOURCES and many["sources_cut"] == 5
    # Kept under their common folder: the names below it.
    assert many["sources"]["dir"] == "evidence" and many["sources"]["names"][0] == "t0.csv"
    assert COUNTED_SOURCES >= 365                                         # a year of daily logs


def test_a_count_of_every_row_reads_the_tables_it_names(case):
    root, log = case
    _pivot(log, DAYS[1:3], DAYS[1:3])
    s = _state(root)
    assert (s["examined"], s["read"]) == (2, 2)
    # A glob: its tables by the result's report, not by the literal glob.
    _pivot(log, f"{DIR}/session_*.csv", DAYS[3:])
    s = _state(root)
    assert (s["examined"], s["read"]) == (4, 4) and s["unread"] == [DAYS[0]]
    # One table, whose result names no sources: the table it was given.
    _call(log, "table_table_pivot", {"path": DAYS[0], "group_by": ["user"]},
          result_meta={"scanned_rows": 4, "scan_capped": False})
    assert _state(root)["read"] == len(DAYS)


def test_a_member_path_of_120_characters_is_credited(case):
    root, log = case
    deep = "evidence/CORP-GW05/" + "/".join(["archive-of-the-gateway-sessions"] * 3)
    (root / deep).mkdir(parents=True)
    names = [f"{deep}/session_2031-07-{d:02d}.csv" for d in range(1, 4)]
    for rel in names:
        (root / rel).write_text(HEADER + "\n2031-07-01 01:00,jane.doe,10.0.0.1,ok\n", encoding="utf-8")
    assert min(len(n) for n in names) >= 120
    _pivot(log, names, names)
    s = ss.series_states(root).series[(deep, "session_#-#-#.csv")]
    assert (s["read"], s["total"]) == (3, 3)


@pytest.mark.parametrize("extra", [
    {"where": ["user=jane.doe"]}, {"time_start": "2031-07-02"}, {"time_end": "2031-07-03"},
    {"columns": ["user"]}, {"payload": {"scan_capped": True}}])
def test_a_count_that_selected_or_stopped_examines_and_reads_none(case, extra):
    root, log = case
    _pivot(log, DAYS[1:3], DAYS[1:3], **extra)
    s = _state(root)
    assert (s["examined"], s["read"]) == (2, 0)


def test_a_count_whose_record_the_trace_cut_reads_none(case):
    root, log = case
    meta = _result_meta({"success": True, "sources": [{"source": s} for s in DAYS[1:3]]}, "table_pivot")
    cid = log.record_tool_call("<py>:table_table_pivot", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, args='{"group_by": ["user"], "path": ["' + DAYS[1], mcp_tool="table_table_pivot",
                           result_meta=meta)
    s = _state(root)
    assert s["read"] == 0 and s["examined"] >= 2


def test_a_table_the_count_left_out_is_not_credited(case):
    root, log = case
    meta = _result_meta({"success": True, "sources": [{"source": DAYS[1]}, {"source": DAYS[2]}],
                         "errors": [f"{DAYS[2]}: no column user"]}, "table_pivot")
    _call(log, "table_table_pivot", {"path": DAYS[1:3], "group_by": ["user"]}, result_meta=meta)
    assert _state(root)["unread"] == [DAYS[0], DAYS[2], DAYS[3], DAYS[4]]


def test_a_count_of_every_row_of_the_rest_resolves_the_due_item(case):
    root, log = case
    item = _due(root, log)
    assert item["status"] == "due"
    _pivot(log, DAYS[1:], DAYS[1:])
    W.settle_series(log, str(root))
    assert item["status"] == "resolved"


def test_a_count_refused_for_too_many_values_credits_and_closes_nothing(case):
    root, log = case
    item = _due(root, log)
    e = _call(log, "table_table_pivot", {"path": f"{DIR}/session_*.csv", "group_by": ["ts"]}, ok=False,
              failure_class="gate_refusal", stderr="[stack_too_many_values] too many distinct values in ts")
    log.close_items_for_call("table_table_pivot", {"path": f"{DIR}/session_*.csv", "group_by": ["ts"]}, [e])
    W.settle_series(log, str(root))
    assert (_state(root)["read"], item["status"]) == (1, "due")


def _line(root, log) -> str:
    block = W.work_order_block(log, str(root))[0]
    return next(ln.strip() for ln in block.splitlines() if ln.strip().startswith("unread: "))


def _named_path(line: str):
    return json.loads(line.split("table_pivot(path=", 1)[1].split(", group_by=", 1)[0])


def test_the_series_line_names_the_glob_when_the_stored_members_are_not_every_unread_one(case, monkeypatch):
    root, log = case
    monkeypatch.setattr("core.stack._gawk", lambda: "/usr/bin/gawk")
    _due(root, log)
    line = _line(root, log)
    path = _named_path(line)
    assert path == f"{DIR}/session_*-*-*.csv" and " and 1 more;" in line
    # The time column is named apart: a count by it groups row by row.
    assert 'group_by=[one column of its header: "user", "src", "result"]) (not "ts": a time column' in line
    assert "no where, no time window" in line and "coverage.set_evidence_disposition" in line
    # The count the line names credits every member it is given.
    _pivot(log, path, DAYS)
    W.settle_series(log, str(root))
    assert _state(root)["read"] == len(DAYS)


def test_the_series_line_names_each_unread_member_when_they_are_all_stored(case, monkeypatch):
    root, log = case
    monkeypatch.setattr("core.stack._gawk", lambda: "/usr/bin/gawk")
    item = _due(root, log)
    _call(log, "strings_read_text", {"file_path": DAYS[1]})
    W.settle_series(log, str(root))
    assert item["source_ref"]["unread_n"] == 3
    path = _named_path(_line(root, log))
    assert path == DAYS[2:]
    _pivot(log, path, path)
    W.settle_series(log, str(root))
    assert item["status"] == "resolved"


def test_the_series_line_names_one_member_with_stack_off(case, monkeypatch):
    root, log = case
    monkeypatch.setenv("ATLAS_STACK", "0")
    monkeypatch.setattr("core.stack._gawk", lambda: "/usr/bin/gawk")
    _due(root, log)
    assert _named_path(_line(root, log)) == DAYS[1]


def test_with_no_native_pass_the_line_names_the_glob_and_its_real_count_reads_every_member(case, monkeypatch):
    # No gawk on the host: the stack counts several tables by its row loop,
    # so the line names the form a gawk host shows and that call, run for
    # real, credits every member.
    from core.stack import stack
    root, log = case
    monkeypatch.setattr("core.stack._gawk", lambda: "")
    item = _due(root, log)
    line = _line(root, log)
    path = _named_path(line)
    assert path == f"{DIR}/session_*-*-*.csv" and " and 1 more;" in line
    result = stack(str(root), path, ["user"], None, "common", None, 25, 0)
    assert result["success"] and "errors" not in result, result
    assert [s["source"] for s in result["sources"]] == DAYS and {s["counted"] for s in result["sources"]} == {"rows"}
    _call(log, "table_table_pivot", {"path": path, "group_by": ["user"]},
          result_meta=_result_meta(result, "table_pivot"))
    W.settle_series(log, str(root))
    assert _state(root)["read"] == len(DAYS) and item["status"] == "resolved"


def test_the_series_line_of_text_members_names_the_text_readers_call(case):
    root, log = case
    for rel in DAYS:
        (root / rel).write_text("".join(f"2031-07-01 0{h}:00 login jane.doe from 10.0.0.{h} ok\n"
                                        for h in range(1, 5)), encoding="utf-8")
    item = _due(root, log)
    line = _line(root, log)
    assert line.startswith(f'unread: "{DAYS[1]}", "{DAYS[2]}", "{DAYS[3]}" and 1 more; ')
    assert f'a member is text the table tools do not read: read whole by strings_read_text(file_path="{DAYS[1]}")' \
        in line and "one member per call, no grep" in line and "table_pivot" not in line
    # The call the line names reads that member.
    _call(log, "strings_read_text", {"file_path": DAYS[1]})
    W.settle_series(log, str(root))
    assert DAYS[1] not in _state(root)["unread"] and item["source_ref"]["unread_n"] == 3


def test_the_series_line_of_binary_members_names_no_text_reader(case):
    root, log = case
    for rel in DAYS:
        (root / rel).write_bytes(b"\x00\x01\x02\x03SCCA\x00" * 64)
    _due(root, log)
    line = _line(root, log)
    assert "a member is read whole by a read of its content with no filter or pattern (no grep)" in line
    assert "strings_read_text" not in line and "table_pivot" not in line


def _records(n, h):
    return {"ts": f"2031-07-0{n} 0{h}:00", "user": "jane.doe", "src": f"10.0.0.{h}", "result": "ok"}


@pytest.mark.parametrize("ext, body", [
    ("json", lambda n: json.dumps([_records(n, h) for h in range(1, 5)], indent=2)),
    ("ndjson", lambda n: "".join(json.dumps(_records(n, h)) + "\n" for h in range(1, 5))),
])
def test_json_records_members_get_the_count_line_and_that_count_reads_every_member(tmp_path, monkeypatch, ext, body):
    # JSON records are no delimited text, yet the table tools count them by
    # rows: the count line, never the text reader's paging.
    from core.stack import stack
    days = [f"{DIR}/session_2031-07-{d:02d}.{ext}" for d in range(1, 6)]
    root, log = _build(tmp_path / "CASE-A", monkeypatch, days=[])
    for n, rel in enumerate(days, start=1):
        (root / rel).write_text(body(n), encoding="utf-8")
    monkeypatch.setattr("core.stack._gawk", lambda: "")
    item = _due(root, log, days)
    line = _line(root, log)
    path = _named_path(line)
    assert path == f"{DIR}/session_*-*-*.{ext}" and "strings_read_text" not in line, line
    assert 'group_by=[one column of its header: "user", "src", "result"]) (not "ts"' in line, line
    result = stack(str(root), path, ["user"], None, "common", None, 25, 0)
    assert [(s["source"], s["rows"]) for s in result["sources"]] == [(d, 4) for d in days] and "errors" not in result
    _call(log, "table_table_pivot", {"path": path, "group_by": ["user"]},
          result_meta=_result_meta(result, "table_pivot"))
    W.settle_series(log, str(root))
    assert _state(root, (DIR, f"session_#-#-#.{ext}"))["read"] == len(days) and item["status"] == "resolved"


def test_a_json_document_that_is_no_records_gets_the_text_readers_line(tmp_path, monkeypatch):
    days = [f"{DIR}/session_2031-07-{d:02d}.json" for d in range(1, 6)]
    root, log = _build(tmp_path / "CASE-A", monkeypatch, days=[])
    for rel in days:
        (root / rel).write_text(json.dumps({"session": {"user": "jane.doe", "hops": [1, 2]}}, indent=2))
    _due(root, log, days)
    line = _line(root, log)
    assert f'strings_read_text(file_path="{days[1]}")' in line and "table_pivot" not in line, line


def test_a_read_item_keeps_the_rows_shown_rule(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": DAYS[2]}, "one log")
    e = _pivot(log, DAYS[2], [DAYS[2]])
    log.close_items_for_call("table_table_pivot", {"path": DAYS[2], "group_by": ["user"]}, [e])
    assert item["status"] == "due" and e["call_id"] in item["attempts"]
    assert W._not_closed(log, str(root), item).startswith(f"not closed by call {e['call_id']} (")


def test_a_member_whose_grouped_column_held_no_value_is_examined_only(case):
    root, log = case
    # A stack's per-source void columns: no row of DAYS[2] holds a user.
    _pivot(log, DAYS[1:3], DAYS[1:3], payload={"group_by": ["user"], "void_sources": {DAYS[2]: ["user"]}})
    s = _state(root)
    assert (s["examined"], s["read"]) == (2, 1) and DAYS[2] in s["unread"]
    # A column of the count that holds values there is a read.
    _pivot(log, [DAYS[2]], [DAYS[2]], payload={"group_by": ["user", "src"], "void_sources": {DAYS[2]: ["user"]}})
    assert DAYS[2] not in _state(root)["unread"]
    # One table, its grouped column void (void_columns): examined only.
    meta = _result_meta({"success": True, "path": DAYS[3], "group_by": ["user"], "void_columns": ["user"]},
                        "table_pivot")
    assert meta["group_void"] is True
    _call(log, "table_table_pivot", {"path": DAYS[3], "group_by": ["user"]}, result_meta=meta)
    s = _state(root)
    assert DAYS[3] in s["unread"] and s["examined"] == 3


def test_a_real_stack_result_credits_through_the_trace(case):
    from core.stack import stack
    root, log = case
    # A one-table list: the stack counts it with no native pass.
    result = stack(str(root), [DAYS[1]], ["user"], None, "common", None, 25, 0)
    assert result["success"] and [s["source"] for s in result["sources"]] == [DAYS[1]]
    _call(log, "table_table_pivot", {"path": [DAYS[1]], "group_by": ["user"]},
          result_meta=_result_meta(result, "table_pivot"))
    assert DAYS[1] not in _state(root)["unread"]


def test_one_count_over_the_glob_reads_a_series_of_seventy_five(tmp_path, monkeypatch):
    days = [f"{DIR}/session_2031-{7 + d // 28:02d}-{d % 28 + 1:02d}.csv" for d in range(75)]
    root, log = _build(tmp_path / "CASE-[A]", monkeypatch, days)   # a "[" in the case path is no class
    monkeypatch.setattr("core.stack._gawk", lambda: "/usr/bin/gawk")
    _call(log, "strings_read_text", {"file_path": days[0]})
    Q.proposal_items(log, str(root))
    (item,) = [e for e in log.work_items() if e["origin"] == "series"]
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    W.settle_series(log, str(root))
    path = _named_path(_line(root, log))
    assert path == f"{DIR}/session_*-*-*.csv"
    _pivot(log, path, days)
    W.settle_series(log, str(root))
    assert item["status"] == "resolved"


def test_a_scan_resolves_a_counts_tables_once_per_entry(case, monkeypatch):
    from core.evidence_identity import Resolver
    root, log = case
    count = _pivot(log, f"{DIR}/session_*.csv", DAYS[1:])
    asked: list[str] = []
    real = Resolver.name
    monkeypatch.setattr(Resolver, "name", lambda self, token, tool="": asked.append(token) or real(self, token, tool))
    assert _state(root)["read"] == 4
    assert set(DAYS[1:]) <= set(asked)
    asked.clear()
    # One unrelated call later: the count's tables are not resolved again.
    _call(log, "strings_read_text", {"file_path": "analysis/notes.txt"})
    assert _state(root)["read"] == 4 and not set(DAYS) & set(asked)
    # The count's entry edited (a new revision): its tables are resolved again.
    log.annotate_tool_call(count["call_id"], result_meta=dict(count["result_meta"]))
    assert _state(root)["read"] == 4 and set(DAYS[1:]) <= set(asked)


def test_a_series_item_is_not_failed_by_one_call_on_its_folder(case):
    root, log = case
    item = _due(root, log)
    e = _call(log, "strings_read_text", {"file_path": DIR}, ok=False, failure_class="tool_error",
              stderr="is a directory")
    log.close_items_for_call("strings_read_text", {"file_path": DIR}, [e])
    # The failure reached the item's folder as a read; it is an attempt.
    assert W._reach(item, W._call_view(e), str(root)) == "read"
    assert item["status"] == "due" and e["call_id"] in item["attempts"]
    _pivot(log, DAYS[1:], DAYS[1:])
    W.settle_series(log, str(root))
    assert item["status"] == "resolved"


def test_a_stored_failed_series_item_is_due_again_and_settles(case):
    root, log = case
    item = _due(root, log)
    item.update(status="failed", basis_call_id=7, closed_by_tool="strings_read_text", outcome="is a directory")
    assert item["call_id"] in W.settle_series(log, str(root))
    assert (item["status"], item["basis_call_id"], item["outcome"]) == ("due", None, "") and 7 in item["attempts"]
    _pivot(log, DAYS[1:], DAYS[1:])
    W.settle_series(log, str(root), due_only=True)
    assert item["status"] == "resolved"

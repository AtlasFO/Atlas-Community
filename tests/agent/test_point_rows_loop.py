"""Review points in the per-turn work order: an owed point is a ranked row
whose tools are loaded, counted on its own item and part of the neglect
streak; a gap's look is a row that is never owed (no streak, no due set).
Invented fixtures only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

from agent import loop as loop_mod
from core import work_order as W
from tests.agent.test_work_order_loop import run  # noqa: F401 - the fixture

OLD = "On CORP-WS01 jane.doe ran upd.exe at 2031-03-04 10:02 and sent data.7z to 203.0.113.9."


def _wording(root, log) -> int:
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": {
        "id": "C0001", "kind": "claim", "status": "new", "confidence": "LIKELY", "statement": OLD,
        "host": "CORP-WS01"}}, "edges": []}), encoding="utf-8")
    rc = log.record_reason_call("reason_synthesize", True, "BLOCKERS:\n- WORDING | C0001 | data.7z is not shown", {})
    item = log.add_work_item("blocker", [], "", None, "data.7z is not shown", status="proposed",
                             extra_key="point:wording|c0001",
                             source_ref={"kind": "reason_call", "call_id": rc, "point": "wording",
                                         "finding": "C0001", "key": "wording|c0001", "seen_by": rc, "basis": "-"})
    return item["call_id"]


def _query(log, lo: str, hi: str, ok: bool = True, **more) -> int:
    cid = log.record_tool_call("<py>:table_table_query", ok, False, 0, 0 if ok else 1)
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/ws01_logons.csv", "time_start": lo,
                                                 "time_end": hi, **more}))
    return cid


def _look(log, root, pid) -> list:
    return next(x for x in W.open_points(log, str(root)) if x["id"] == pid)["look"]


def _gap(root, log, key: str = "gap|corp-ws01|c1..c2") -> int:
    out = root / "analysis" / "ws01_logons.csv"
    out.write_text("TimeCreated,EventId,User\n2031-03-04 10:05:00,4624,jane.doe\n", encoding="utf-8")
    led = {"units": {}, "items": {"i1": {"id": "i1", "path": "evidence/ws01.raw", "kind": "image",
                                         "host": "CORP-WS01", "state": "read"}},
           "classes": {"c1": {"id": "c1", "item": "i1", "host": "CORP-WS01", "label": "event logs",
                              "state": "read", "files": 1, "empty": 0, "outputs": ["analysis/ws01_logons.csv"]}}}
    from core.coverage_ledger import save_ledger
    save_ledger(root, led)
    rc = log.record_reason_call("reason_synthesize", True, "BLOCKERS:\n- GAP | CORP-WS01 | C1..C2 | no step", {})
    item = log.add_work_item("blocker", [], "", None, "what happened between the two claims is not shown",
                             status="proposed", extra_key="point:" + key,
                             source_ref={"kind": "reason_call", "call_id": rc, "point": "gap", "host": "CORP-WS01",
                                         "window": {"a": "C1", "b": "C2", "from": "2031-03-04 10:00",
                                                    "to": "2031-03-04 11:00"},
                                         "key": key, "seen_by": rc, "basis": "-"})
    return item["call_id"]


def test_an_owed_point_is_a_row_its_tools_load_and_it_joins_the_neglect_streak(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 3)
    pid = _wording(root, log)
    loaded: list = []
    agent._load_namespaces_for = lambda refs, turn=None: loaded.extend(refs) or []
    agent._work_order_turn(1, False)
    assert f"P{pid} finding C0001" in agent.messages[-1]["content"]
    assert agent._wo_shown == [pid] and agent._wo_had_due is False
    # The claim has no finding, so no call stands behind it: its row names the withdrawal, not a re-record.
    assert {"claim.supersede", "claim.revalidate"} <= set(loaded)
    for turn in range(2, 6):
        agent._work_order_turn(turn, False)
    assert [e for e in events if e.get("event") == "work_order_neglected"]
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    assert item["presented"] >= 4 and item["unattended"] >= 3


def test_a_look_is_shown_but_never_owed(run, monkeypatch):
    root, log, agent, events = run
    monkeypatch.setattr(loop_mod, "REPORT_STALL_TURNS", 3)
    pid = _gap(root, log)
    p = next(x for x in W.open_points(log, str(root)) if x["id"] == pid)
    assert p["look"] == ["analysis/ws01_logons.csv"] and not W.is_owed(p)
    for turn in range(1, 6):
        agent._work_order_turn(turn, False)
    assert f"P{pid} CORP-WS01" in agent.messages[-1]["content"] and "to look (never owed)" in \
        agent.messages[-1]["content"]
    assert agent._wo_owed_shown == [] and not [e for e in events if e.get("event") == "work_order_neglected"]
    # A where alone, or another period, does not end the look.
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0)
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/ws01_logons.csv", "where": ["User=jane.doe"]}))
    assert next(x for x in W.open_points(log, str(root)) if x["id"] == pid)["look"]
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0)
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/ws01_logons.csv", "time_start": "2031-03-05",
                                                 "time_end": "2031-03-06"}))
    assert next(x for x in W.open_points(log, str(root)) if x["id"] == pid)["look"]     # another period
    # The look ends once the window is queried whole: the reads count from the raise, never from the newest
    # review that named the point, so a period that only meets the window leaves the rest of it offered.
    _query(log, "2031-03-04 10:00", "2031-03-04 11:00")
    assert _look(log, root, pid) == []
    monkeypatch.setenv("ATLAS_TABLE_TIME_ARGS", "0")
    assert W.point_rows(W.open_points(log, str(root))) == []


def test_a_covered_look_stays_ended_after_a_later_review_names_the_point(run):
    root, log, _agent, _events = run
    pid = _gap(root, log)
    _query(log, "2031-03-04 09:00", "2031-03-04 12:00")
    assert _look(log, root, pid) == []
    rc = log.record_reason_call("reason_synthesize", True, "BLOCKERS:\n- P1 | open | -", {})
    W.update_point(log, pid, ref={"seen_by": rc}, reopened=True)
    assert _look(log, root, pid) == []


def test_a_read_before_the_raise_is_still_offered(run):
    root, log, _agent, _events = run
    _query(log, "2031-03-04 10:00", "2031-03-04 11:00")
    pid = _gap(root, log)
    assert _look(log, root, pid) == ["analysis/ws01_logons.csv"]


def test_an_edge_query_keeps_the_look_and_two_halves_end_it(run):
    root, log, _agent, _events = run
    pid = _gap(root, log)
    _query(log, "2031-03-04 10:30", "2031-03-04 12:00")             # meets the window, does not cover it
    assert _look(log, root, pid) == ["analysis/ws01_logons.csv"]
    _query(log, "2031-03-04 09:00", "2031-03-04 10:30")
    assert _look(log, root, pid) == []


def test_a_failed_or_refused_covering_query_keeps_the_look(run):
    root, log, _agent, _events = run
    pid = _gap(root, log)
    _query(log, "2031-03-04 10:00", "2031-03-04 11:00", ok=False)
    p = next(x for x in W.open_points(log, str(root)) if x["id"] == pid)
    assert p["look"] == ["analysis/ws01_logons.csv"] and p["reads"] == []


def test_a_re_raised_point_reads_from_the_first_raise(run):
    root, log, _agent, _events = run
    first = _gap(root, log)
    _query(log, "2031-03-04 10:00", "2031-03-04 11:00")
    W.update_point(log, first, status="resolved", outcome="settled")
    again = _gap(root, log, key="gap|corp-ws01|c1..c2#r1")
    assert again != first and _look(log, root, again) == []


def test_an_open_gaps_report_line_names_the_claims_inside_and_the_reads_with_their_calls(run):
    root, log, _agent, _events = run
    nodes = {f"C{n}": {"id": f"C{n}", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "CORP-WS01",
                       "statement": f"At 2031-03-04 10:{n}0:00 jane.doe opened a share from CORP-WS01."}
             for n in range(1, 5)}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    pid = _gap(root, log)
    early = _query(log, "2031-03-04 10:00", "2031-03-04 10:30", where=["User=jane.doe"])
    late = _query(log, "2031-03-04 10:30", "2031-03-04 11:00")
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    line = next(ln for ln in W.point_report_lines(log, str(root), [item]) if ln.startswith("- Not determined"))
    assert ("; moments inside it that claims state: C1 at 2031-03-04 10:10:00, C2 at 2031-03-04 10:20:00, C3 at "
            "2031-03-04 10:30:00 +1; read in the window since it was first raised: analysis/ws01_logons.csv "
            f"(calls {early} filtered, {late}); ") in line
    assert W._reads_text([(f"analysis/t{n}.csv", True, [(n, False, False)]) for n in range(5)]).endswith(
        "(call 2) +2 more")


def test_the_report_marks_a_partial_read_and_a_capped_call_and_counts_calls_past_three(run):
    # The read line is the report's only record of a read that showed nothing: it says what each read left out.
    root, log, _agent, _events = run
    pid = _gap(root, log)

    def reads() -> str:
        return W._reads_text(next(x for x in W.open_points(log, str(root)) if x["id"] == pid)["reads"])
    out = "analysis/ws01_logons.csv"
    part = _query(log, "2031-03-04 10:00", "2031-03-04 10:10")
    assert reads() == f"{out} (part of the window; call {part})"
    cut = _query(log, "2031-03-04 10:00", "2031-03-04 11:00")
    log.annotate_tool_call(cut, result_meta={"matched_rows": 4800, "returned_rows": 50})
    assert reads() == f"{out} (calls {part}, {cut} capped)"
    assert _look(log, root, pid) == []                               # a capped whole-window query still ends the look
    full = _query(log, "2031-03-04 10:00", "2031-03-04 11:00")
    log.annotate_tool_call(full, result_meta={"matched_rows": 12, "returned_rows": 12})
    assert reads() == f"{out} (calls {part}, {cut} capped, {full})"
    _query(log, "2031-03-04 10:20", "2031-03-04 10:30")
    _query(log, "2031-03-04 10:40", "2031-03-04 10:50")
    assert reads() == f"{out} (calls {part}, {cut} capped, {full} +2)"


def test_a_look_names_three_outputs_and_counts_the_rest():
    p = {"id": 7, "kind": "gap", "host": "CORP-WS01", "label": "", "finding": "", "text": "no step shown",
         "call_id": 3, "state": "", "reason": "", "step": W.GAP_STEP, "statement": "",
         "window": {"a": "C1", "b": "C2", "from": "2031-03-04 10:00", "to": "2031-03-04 11:00"},
         "look": [f"analysis/t{n}.csv" for n in range(5)]}
    line = W.point_line(p)
    assert line.count("table_query(path=") == 3 and line.endswith("+2 more")
    assert 'time_start="2031-03-04 10:00", time_end="2031-03-04 11:00"' in line

"""A gap with a window is settled by a read of the window that returned every
row, when no row of it names a value a finding or question names at a moment
no claim states; a row that does bears, read or not. The review closes a
settled gap by its reads. Invented fixtures only (CORP-WS01, CORP-DC01,
jane.doe, 203.0.113.7, 10.0.0.x, dates in 2031)."""
from __future__ import annotations

import json

import tools.reasoning as R
from core import review_rulings as RR
from core import work_order as W
from tests.agent.test_work_order_loop import run  # noqa: F401 - the fixture

OUT = "analysis/ws01_logons.csv"
HEAD = "TimeCreated,EventId,User,IpAddress,Payload"
ROUTINE = ["2031-03-04 09:40:00,4624,jane.doe,10.0.0.5,LogonType 2",
           "2031-03-04 10:00:00,4624,jane.doe,10.0.0.5,LogonType 2",      # the bound's own event
           "2031-03-04 10:20:00,4634,svc_backup,10.0.0.9,LogonType 5",
           "2031-03-04 10:40:00,4624,svc_backup,10.0.0.9,LogonType 5",
           "2031-03-04 11:00:00,4688,jane.doe,10.0.0.5,upd.exe"]          # the other bound's
CLAIMS = {"C1": "At 2031-03-04 10:00:00 jane.doe logged on to CORP-WS01 from 10.0.0.5.",
          "C2": "At 2031-03-04 11:00:00 jane.doe ran upd.exe on CORP-WS01.",
          "C3": "The intruder connected to CORP-WS01 from 203.0.113.7."}
IP = {"ip:203.0.113.7": "C3"}
WINDOW = {"a": "C1", "b": "C2", "from": "2031-03-04 10:00", "to": "2031-03-04 11:00"}


def _case(root, log, monkeypatch, rows=ROUTINE, values=None, question="Which account logged on?"):
    (root / OUT).write_text("\n".join([HEAD, *rows]) + "\n", encoding="utf-8")
    from core.coverage_ledger import save_ledger
    save_ledger(root, {"units": {}, "items": {"i1": {"id": "i1", "path": "evidence/ws01.raw", "kind": "image",
                                                    "host": "CORP-WS01", "state": "read"}},
                       "classes": {"c1": {"id": "c1", "item": "i1", "host": "CORP-WS01", "label": "event logs",
                                          "state": "read", "files": 1, "empty": 0, "outputs": [OUT]}}})
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {
        c: {"id": c, "kind": "claim", "status": "new", "confidence": "LIKELY", "statement": t, "host": "CORP-WS01"}
        for c, t in CLAIMS.items()}, "edges": []}), encoding="utf-8")
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": "open", "text": question}]}), encoding="utf-8")
    monkeypatch.setattr("core.ioc_pivots.indicators_from_beliefs", lambda _case: dict(values or {}))
    monkeypatch.setattr("core.forensic_citation.known_case_hosts", lambda _case: ["CORP-WS01", "CORP-DC01"])
    W._BEARING.clear()
    return _raise(log)


def _raise(log, key="gap|corp-ws01|c1..c2") -> int:
    rc = log.record_reason_call("reason_synthesize", True, "BLOCKERS:\n- GAP | CORP-WS01 | C1..C2 | no step", {})
    return log.add_work_item("blocker", [], "", None, "what happened between the two claims is not shown",
                             status="proposed", extra_key="point:" + key,
                             source_ref={"kind": "reason_call", "call_id": rc, "point": "gap", "host": "CORP-WS01",
                                         "window": dict(WINDOW), "key": key, "seen_by": rc, "basis": "-"})["call_id"]


def _query(log, matched, returned=None, *, lo="2031-03-04 10:00", hi="2031-03-04 11:00", offset=0, **more) -> int:
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0)
    log.annotate_tool_call(cid, args=json.dumps({"path": OUT, "time_start": lo, "time_end": hi, "limit": 150,
                                                 **({"offset": offset} if offset else {}), **more}),
                           result_meta={"matched_rows": matched, "returned_rows": matched if returned is None
                                        else returned, "matched_rows_all": 900, "untimed_rows": 0})
    return cid


def _row(log, root, pid) -> dict:
    return next(p for p in W.open_points(log, str(root)) if p["id"] == pid)


def _review(log):
    rc = log.record_reason_call("reason_synthesize", True, "BLOCKERS: None", {})
    R.blocker_work_items("BLOCKERS: None", rc, force=True)
    return rc


def test_routine_rows_read_whole_settle_the_gap_and_the_review_closes_it_by_its_reads(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, values=IP, question=r"What did CORP\jane.doe do?")
    assert _row(log, root, pid)["gap"]["state"] == "unread"
    cid = _query(log, 4)
    p = _row(log, root, pid)
    assert p["gap"]["state"] == "settled" and p["look"] == [] and not W.is_owed(p)
    assert p["step"] == W.GAP_STEP_SETTLED.format(by=f"a complete read of its window (calls {cid})")
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    line = next(ln for ln in W.point_report_lines(log, str(root), [item]) if "settled by a complete read" in ln)
    assert f"(calls {cid}), no review since; no row in it on CORP-WS01's timed outputs names a value" in line
    rc = _review(log)
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    assert item["status"] == "resolved" and item["basis_call_id"] == rc
    assert item["source_ref"]["closed_by"] == [] and item["source_ref"]["closed_reads"] == [cid]
    assert pid not in {i["call_id"] for i in W.open_point_items(log, str(root))}
    line, = W.point_report_lines(log, str(root), [item])
    assert line.startswith(f"- Review point (review, call {item['source_ref']['call_id']}) settled by a complete read "
                           f"of its window (calls {cid}), closed at review call {rc}; no row in it on CORP-WS01's")
    assert "(a value no finding names yet is not judged)" in line
    graph = json.loads((root / ".atlas" / "claim_graph.json").read_text(encoding="utf-8"))
    span = {"host": "CORP-WS01", **WINDOW, "secs": 3600}
    states = RR.span_states(log, str(root), graph, {"CORP-WS01": [span]}, [], lambda *_a: False)
    assert states[RR.span_key(span)]["verdict"] == "closed"


def test_a_value_in_any_cell_of_the_window_bears_whatever_the_read_printed(run, monkeypatch):
    root, log, _agent, _events = run
    long = "x" * 700 + " from 203.0.113.7"                               # past the 512-character cell cap
    rows = ROUTINE + ["2031-03-04 10:30:00,4624,svc_backup,10.0.0.9," + long]
    pid = _case(root, log, monkeypatch, rows=rows, values=IP)
    _query(log, 5, columns=["TimeCreated", "User"])                       # Payload never printed
    g = _row(log, root, pid)["gap"]
    assert g["state"] == "bearing" and g["bearing"] == [(OUT, "203.0.113.7", "C3", 1, "2031-03-04 10:30:00",
                                                         "2031-03-04 10:30:00", True, "203.0.113.7")]
    step = _row(log, root, pid)["step"]
    assert step.startswith("rows in the window name a value") and "203.0.113.7 (C3) 1 row 2031-03-04 10:30:00" in step
    _review(log)
    assert pid in {i["call_id"] for i in W.open_point_items(log, str(root))}          # bearing stays open


def test_a_bearing_row_is_found_in_an_output_nobody_read_and_its_search_is_offered(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, rows=ROUTINE + ["2031-03-04 10:31:00,4624,svc_backup,203.0.113.7,x"],
                values=IP)
    p = _row(log, root, pid)
    assert p["gap"]["state"] == "bearing" and "table.table_grep" in p["tools"]
    assert ("[not read in the window yet: search analysis/ws01_logons.csv with table.table_grep, pattern "
            "203.0.113.7, time_start 2031-03-04 10:00, time_end 2031-03-04 11:00]") in p["step"]


def test_the_offered_search_for_a_path_value_finds_its_rows_written_with_backslashes(run, monkeypatch):
    import re

    from tools.tabular import table_grep
    root, log, _agent, _events = run
    row = "2031-03-04 10:30:00,4688,jane.doe,10.0.0.5,C:\\Windows\\System32\\upd.exe -k"
    pid = _case(root, log, monkeypatch, rows=ROUTINE + [row], values={"path:c:/windows/system32/upd.exe": "C3"})
    p = _row(log, root, pid)
    assert p["gap"]["state"] == "bearing" and [b[1:4] for b in p["gap"]["bearing"]] == [
        ("c:/windows/system32/upd.exe", "C3", 1)]
    pattern = re.search(r"table\.table_grep, pattern (\S+), time_start", p["step"]).group(1)
    assert pattern == "upd.exe" and "\\" not in p["step"]
    got = table_grep(str(root / OUT), pattern, time_start=WINDOW["from"], time_end=WINDOW["to"])
    assert got.get("matched_rows") == 2 and "10:30:00" in json.dumps(got)        # the 11:00 bound's row too


def test_a_row_a_claim_states_does_not_bear_and_an_unstated_one_does(run, monkeypatch):
    root, log, _agent, _events = run
    q = r"What did CORP\jane.doe do?"
    pid = _case(root, log, monkeypatch, question=q)
    _query(log, 4)
    assert _row(log, root, pid)["gap"]["state"] == "settled"                     # 10:00 and 11:00 are C1's and C2's
    _case(root, log, monkeypatch, rows=ROUTINE + ["2031-03-04 10:30:00,4624,jane.doe,10.0.0.7,LogonType 3"],
          question=q)
    g = _row(log, root, pid)["gap"]
    assert g["state"] == "bearing" and [b[1:5] for b in g["bearing"]] == [("corp/jane.doe", "task-0001", 1,
                                                                            "2031-03-04 10:30:00")]


def test_a_case_hosts_own_machine_account_is_no_value(run, monkeypatch):
    root, log, _agent, _events = run
    rows = ROUTINE + ["2031-03-04 10:30:00,4624,corp-dc01$,10.0.0.2,LogonType 3"]
    pid = _case(root, log, monkeypatch, rows=rows, values={"account:corp/corp-dc01$": "C3", **IP})
    _query(log, 5)
    assert W.bearing_values(str(root)) == [("203.0.113.7", "C3", ["203.0.113.7"], "203.0.113.7")]
    assert _row(log, root, pid)["gap"]["state"] == "settled"


def test_a_capped_or_filtered_read_leaves_the_gap_unread_and_the_step_counts_the_calls(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, values=IP)
    _query(log, 4, where=["User=jane.doe"])
    _query(log, 400, 150)
    p = _row(log, root, pid)
    assert p["gap"]["state"] == "unread" and p["step"].startswith(W.GAP_STEP)
    assert p["step"].endswith(f"({OUT} holds 400 rows in it: 3 calls of limit=150 by offset)")


def test_three_offset_pages_of_one_window_read_it_whole(run, monkeypatch):
    root, log, _agent, _events = run
    rows = [f"2031-03-04 10:{n // 10:02d}:{n % 10:02d},4624,svc_backup,10.0.0.9,LogonType 5" for n in range(400)]
    pid = _case(root, log, monkeypatch, rows=rows, values=IP)
    calls = [_query(log, 400, 150), _query(log, 400, 150, offset=150)]
    assert _row(log, root, pid)["gap"]["state"] == "unread"
    calls.append(_query(log, 400, 100, offset=300))
    g = _row(log, root, pid)["gap"]
    assert g["state"] == "settled" and g["reads"] == calls


def test_an_untimed_row_neither_bears_nor_blocks_and_is_named_once(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, rows=ROUTINE + [",4624,svc_backup,203.0.113.7,x"], values=IP)
    _query(log, 4)
    p = _row(log, root, pid)
    assert p["gap"]["state"] == "settled" and p["gap"]["untimed"] == [(OUT, "203.0.113.7", 1)]
    assert W.point_line(p).count(f"1 row naming 203.0.113.7 in {OUT} carry no time") == 1


def test_a_whole_read_before_the_raise_settles_and_a_re_raised_generation_closes_at_the_same_review(run, monkeypatch):
    root, log, _agent, _events = run
    cid = _query(log, 4)
    first = _case(root, log, monkeypatch, values=IP)
    W.update_point(log, first, status="resolved", outcome="settled")
    again = _raise(log, key="gap|corp-ws01|c1..c2#r1")
    assert _row(log, root, again)["gap"]["reads"] == [cid]
    _review(log)
    item = next(i for i in log.work_items() if i["call_id"] == again)
    assert item["status"] == "resolved" and item["source_ref"]["closed_reads"] == [cid]


def test_a_value_naming_a_host_by_its_computer_name_is_no_value(run, monkeypatch):
    root, log, _agent, _events = run
    _case(root, log, monkeypatch, values={"account:corp/legacy-dc$": "C3", **IP})
    # The baseline read the computer name LEGACY-DC from CORP-DC01's image.
    monkeypatch.setattr("core.evidence_links.case_host_for",
                        lambda _case, name: "CORP-DC01" if str(name).casefold() == "legacy-dc" else "")
    W._BEARING.clear()
    assert [v for v, _o, _t, _p in W.bearing_values(str(root))] == ["203.0.113.7"]


def test_a_gap_settled_by_one_output_names_it_and_the_outputs_code_alone_checked(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, values=IP)
    mft = "analysis/ws01_mft.csv"
    (root / mft).write_text("Created0x10,FileName\n2031-03-04 10:10:00,report.docx\n", encoding="utf-8")
    from core.coverage_ledger import load_ledger, save_ledger
    ledger = load_ledger(root)
    ledger["classes"]["c1"]["outputs"] = [OUT, mft]
    save_ledger(root, ledger)
    cid = _query(log, 4)
    p = _row(log, root, pid)
    by = (f"a read of {OUT} whole in its window (calls {cid}); {mft} not read whole in it, checked by code for "
          "the values findings and questions name only")
    assert p["gap"]["state"] == "settled" and p["gap"]["rest"] == [mft]
    assert p["step"] == W.GAP_STEP_SETTLED.format(by=by) and "the window was read whole" not in p["step"]
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    line, = W.point_report_lines(log, str(root), [item])
    assert f"settled by {by}, no review since;" in line and "complete read" not in line
    rc = _review(log)
    item = next(i for i in log.work_items() if i["call_id"] == pid)
    line, = W.point_report_lines(log, str(root), [item])
    assert f"settled by {by}, closed at review call {rc};" in line


def test_a_read_whose_text_says_its_scan_stopped_is_not_whole(run, monkeypatch):
    root, log, _agent, _events = run
    pid = _case(root, log, monkeypatch, values=IP)
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt='{"scan_capped_at": 5000}')
    log.annotate_tool_call(cid, args=json.dumps({"path": OUT, "time_start": WINDOW["from"], "time_end": WINDOW["to"]}),
                           result_meta={"matched_rows": 4, "returned_rows": 4, "matched_rows_all": 900,
                                        "untimed_rows": 0})
    assert _row(log, root, pid)["gap"]["state"] == "unread"

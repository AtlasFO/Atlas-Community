"""The work order's store and closing rule: items as their own
trace entries, de-duplication by fingerprint, closing by path identity and
tool family, the two refusals that end an item, moot items of closed
questions. Invented fixtures only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import work_order as W
from core.execution_log import TRACE_ARGS_CHARS, ExecutionLog, args_record


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "evidence" / "corp-ws01.raw").write_bytes(b"\0")
    (root / "evidence" / "corp-ws01_timeline.csv").write_text("date,time,desc\n", encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return root, log


def _call(log, tool, args, *, ok=True, failure_class="", stderr=""):
    cid = log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1, stderr=stderr,
                               failure_class=failure_class, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool)     # the trace's writer: cut when long
    return log.index().by_call_id[cid]


def _tasks(root, statuses):
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": t, "status": s, "text": f"question {t}"} for t, s in statuses.items()]}),
        encoding="utf-8")


IMG = "evidence/corp-ws01.raw"
CSV = "evidence/corp-ws01_timeline.csv"


def test_items_are_their_own_entries_and_never_protocol_intents(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "the log")
    assert item["type"] == "work_item" and item["status"] == "due"
    assert log.open_deferred_intents() == [] and log.deferred_backlog_status()["open"] == 0
    from core.forensic_citation import own_words_entry
    assert own_words_entry(item)
    assert item not in log.recent_actions(20)


def test_one_fingerprint_one_item(case):
    root, log = case
    a = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    b = log.add_work_item("director", ["task-0002"], "ez_evtxecmd", {"path": CSV}, "y")
    assert b is a and a["task_ids"] == ["task-0001", "task-0002"]
    p = log.add_work_item("series", [], "", None, "3 of 40 logs read", status="proposed")
    assert log.add_work_item("series", [], "", None, "3 of 40 LOGS read", status="proposed") is p
    idx = log.add_work_item("index", [], "tsk_icat", {"path": IMG, "inner_path": "C/Users/jane.doe/NTUSER.DAT"},
                            "user hive", status="proposed")
    adopted = log.add_work_item("director", ["task-0003"], "tsk_icat",
                                {"path": IMG, "inner_path": "C/Users/jane.doe/NTUSER.DAT"}, "read it")
    assert adopted is idx and idx["status"] == "due" and idx["task_ids"] == ["task-0003"]


def test_a_parser_on_the_case_file_closes_and_a_listing_does_not(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    listing = _call(log, "fs_list_dir", {"path": CSV})
    log.close_items_for_call("fs_list_dir", {"path": CSV}, [listing])
    assert item["status"] == "due" and listing["call_id"] in item["attempts"]
    read = _call(log, "strings_read_text", {"file": CSV})
    assert log.close_items_for_call("strings_read_text", {"file": CSV}, [read]) == [item["call_id"]]
    assert item["status"] == "resolved" and item["basis_call_id"] == read["call_id"]


def test_a_timeline_grep_does_not_close_a_read_of_a_raw_source(case):
    root, log = case
    item = log.add_work_item("source", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    grep = _call(log, "table_table_grep", {"path": CSV, "pattern": "jane.doe"})
    log.close_items_for_call("table_table_grep", {"path": CSV, "pattern": "jane.doe"}, [grep])
    assert item["status"] == "due"


def test_a_search_item_needs_every_term(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "table_grep",
                             {"path": CSV, "pattern": r"jane\.doe|203\.0\.113\.9"}, "x")
    one = _call(log, "table_table_grep", {"path": CSV, "pattern": "jane.doe"})
    log.close_items_for_call("table_table_grep", {"path": CSV, "pattern": "jane.doe"}, [one])
    assert item["status"] == "due"
    both = {"path": CSV, "pattern": r"jane\.doe|203\.0\.113\.9|other"}
    log.close_items_for_call("table_table_grep", both, [_call(log, "table_table_grep", both)])
    assert item["status"] == "resolved"


def test_a_failed_read_closes_as_failed_and_a_gate_refusal_is_not_an_attempt(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "tsk_icat",
                             {"path": IMG, "inner_path": "C/Users/jane.doe/NTUSER.DAT"}, "x")
    args = {"image": IMG, "path": "/Users/jane.doe/NTUSER.DAT"}
    refused = _call(log, "tsk_icat", args, ok=False, failure_class="gate_refusal")
    log.close_items_for_call("tsk_icat", args, [refused])
    assert item["status"] == "due"
    failed = _call(log, "tsk_icat", args, ok=False, failure_class="tool_error", stderr="path not found")
    log.close_items_for_call("tsk_icat", args, [failed])
    assert item["status"] == "failed" and "path not found" in item["outcome"]


def test_an_item_for_a_read_made_before_it_closes_at_creation(case):
    root, log = case
    read = _call(log, "strings_read_text", {"file": CSV})
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    assert item["status"] == "resolved" and item["basis_call_id"] == read["call_id"]
    again = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": CSV}, "x")
    assert again is item and item["status"] == "resolved"


def test_a_triage_item_is_created_and_passed_without_resolving_a_calls_reach(case, monkeypatch):
    """No call closes a triage item or is recorded on it, so creating one
    walks no call of the trace and a later call resolves no reach for it;
    an item a call can close still runs the matcher at creation."""
    root, log = case
    _call(log, "strings_read_text", {"file": CSV})
    views: list = []
    view = W._call_view
    monkeypatch.setattr(W, "_call_view", lambda *a, **k: (views.append(1), view(*a, **k))[1])
    held = log.add_work_item("triage", [], "", {"path": CSV}, "triage: read it", source_ref={"kind": "evidence"},
                             extra_key="evidence:item:due:0")       # apart from any other read of the file
    assert held["status"] == "due" and held["attempts"] == [] and views == []
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    assert item["status"] == "resolved" and views
    reach: list = []
    real = W._reach
    monkeypatch.setattr(W, "_reach", lambda *a, **k: (reach.append(1), real(*a, **k))[1])
    again = _call(log, "strings_read_text", {"file": CSV})
    log.close_items_for_call("strings_read_text", {"file": CSV}, [again])
    assert held["status"] == "due" and held["attempts"] == [] and reach == []


def test_a_hint_only_source_item_closes_on_shared_trailing_segments_never_a_bare_name(case):
    root, log = case
    item = log.add_work_item("source", ["task-0001"], "strings_read_text",
                             {"source_hint": "OS:/C/Users/jane.doe/AppData/Local/Browser/History"}, "rows")
    bare = _call(log, "strings_read_text", {"file": "analysis/History"})
    log.close_items_for_call("strings_read_text", {"file": "analysis/History"}, [bare])
    assert item["status"] == "due"
    args = {"file": "analysis/extracted/Users/jane.doe/AppData/Local/Browser/History"}
    log.close_items_for_call("strings_read_text", args, [_call(log, "strings_read_text", args)])
    assert item["status"] == "resolved"


def test_the_two_refusals_of_the_items_own_call_close_it_as_failed(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "ez_evtxecmd", {"path": CSV}, "x")
    other = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": IMG + ".txt"}, "y")
    ab = log.record_call_abandoned("ez_evtxecmd", "wrong-input-kind gate: a CSV is not an event log")
    entry = log.index().by_call_id[ab]
    log.close_items_for_call("ez_evtxecmd", {"evtx_path": CSV}, [], [entry])
    assert item["status"] == "failed" and item["basis_call_id"] == ab
    assert item["outcome"].startswith("wrong-input-kind gate:")
    assert other["status"] == "due"
    ab2 = log.record_call_abandoned("strings_read_text", "discovery-first gate: list first")
    log.close_items_for_call("strings_read_text", {"file": IMG + ".txt"}, [], [log.index().by_call_id[ab2]])
    assert other["status"] == "due"


def test_a_container_item_needs_its_tool(case):
    root, log = case
    item = log.add_work_item("director", ["task-0001"], "vol_netscan", {"path": "evidence/corp-ws01.mem"}, "x")
    (root / "evidence" / "corp-ws01.mem").write_bytes(b"\0")
    ps = _call(log, "vol_pslist", {"image": "evidence/corp-ws01.mem"})
    log.close_items_for_call("vol_pslist", {"image": "evidence/corp-ws01.mem"}, [ps])
    assert item["status"] == "due"
    ns = _call(log, "vol_netscan", {"image": "evidence/corp-ws01.mem"})
    log.close_items_for_call("vol_netscan", {"image": "evidence/corp-ws01.mem"}, [ns])
    assert item["status"] == "resolved"


def test_dismiss_needs_a_basis_call_that_reached_the_target(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    unrelated = _call(log, "strings_read_text", {"file": "evidence/other.txt"})
    r = log.dispose_work_item(item["call_id"], "dismiss", unrelated["call_id"])
    assert r["ok"] is False and "refused" in r["error"] and item["status"] == "due"
    near = _call(log, "fs_list_dir", {"path": CSV})
    assert log.dispose_work_item(item["call_id"], "dismiss", near["call_id"])["ok"] is True
    assert item["status"] == "dismissed"


def test_a_keep_note_names_only_calls_that_reached_the_item(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    other = log.add_work_item("plan", ["task-0002"], "ez_evtxecmd", {"path": IMG + ".txt"}, "y")
    far = _call(log, "strings_read_text", {"file": "evidence/other.txt"})
    near = _call(log, "fs_list_dir", {"path": CSV})
    r = log.dispose_work_item(item["call_id"], "keep", note=f"covered by calls {near['call_id']}/{far['call_id']}")
    assert r["ok"] is False and f"keep of #{item['call_id']} refused: its note names call {far['call_id']}, which " \
        "neither read nor failed to read this item's target; name a call that did, or keep it with a note that " \
        "names no call" == r["error"]
    assert "keep_note" not in item and item["status"] == "due"
    r = log.dispose_work_item(item["call_id"], "keep", note=f"listed by call {near['call_id']}; read after the hive")
    assert r["ok"] is True and item["keep_note"] == f"listed by call {near['call_id']}; read after the hive"
    # An item's id (call_id in the ruling's words) is not a call.
    assert log.dispose_work_item(item["call_id"], "keep", note=f"same plan as call_id {other['call_id']}")["ok"] is True
    r = log.dispose_work_item(item["call_id"], "keep", note="call 99999 read it already")
    assert r["ok"] is False and "names call 99999, which neither read" in r["error"] and "dismiss" not in r["error"]
    # A refused keep leaves the earlier note as it was.
    assert item["keep_note"] == f"same plan as call_id {other['call_id']}" and item["status"] == "due"
    assert log.dispose_work_item(item["call_id"], "keep", note="later")["ok"] is True and item["keep_note"] == "later"


def test_a_keep_citing_an_own_words_call_or_a_non_tool_entry_is_refused(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    said = _call(log, "reason_note", {"path": CSV, "text": "the timeline is a derived table"})
    # The call's words name the target, so it reaches; own words are no basis.
    assert W._reaches(item, W._call_view(said, case_dir=str(root)), str(root)) is True
    r = log.dispose_work_item(item["call_id"], "keep", note=f"call {said['call_id']} weighed it")
    assert r["ok"] is False and f"names call {said['call_id']}, which" in r["error"] and "keep_note" not in item
    intent = log.record_deferred_intent("strings_read_text", {"file": CSV}, "blocked by a gate")
    r = log.dispose_work_item(item["call_id"], "keep", note=f"queued as call {intent['call_id']}")
    assert r["ok"] is False and f"names call {intent['call_id']}, which" in r["error"]
    review = log._next_id()
    log._entries.append({"type": "dair_call", "call_id": review, "directives": {}})
    r = log.dispose_work_item(item["call_id"], "keep", note=f"the review (call {review}) covered it")
    assert r["ok"] is False and f"names call {review}, which" in r["error"] and "keep_note" not in item


def test_a_keep_citing_a_call_on_an_item_with_no_target_is_refused_without_an_impossible_path(case):
    root, log = case
    (root / "evidence" / "logs").mkdir()
    for n in (1, 2):
        (root / "evidence" / "logs" / f"app-{n}.log").write_text("2031-01-04 00:00:00 start\n", encoding="utf-8")
    series = log.add_work_item("series", [], "", None, "1 of 2 app-#.log under evidence/logs read", status="proposed",
                               source_ref={"kind": "series", "directory": "evidence/logs", "pattern": "app-#.log"})
    blocker = log.add_work_item("blocker", ["task-0001"], "", None, "the timeline is listed and no call read it",
                                status="proposed", source_ref={"kind": "reason_call", "call_id": 7, "key": "k"})
    member = _call(log, "strings_read_text", {"file": "evidence/logs/app-1.log"})
    listing = _call(log, "fs_list_dir", {"path": "evidence"})
    for item, cited, note in ((series, member, f"call {member['call_id']} read app-1.log; the rest rotate it"),
                              (blocker, listing, f"call {listing['call_id']} listed the folder")):
        assert not W.has_target(item.get("target"))
        r = log.dispose_work_item(item["call_id"], "keep", note=note)
        assert r["ok"] is False and r["error"] == (
            f"keep of #{item['call_id']} refused: #{item['call_id']} has no target a call can reach, so its note "
            f"cannot cite call {cited['call_id']} as having read or listed it; keep it with a note that names no call")
        assert "name a call that did" not in r["error"] and len(f"ruling keep #{item['call_id']}: " + r["error"]) < 300
        assert "keep_note" not in item and item["status"] == "proposed"
        assert log.dispose_work_item(item["call_id"], "keep", note="the rest rotate the same log")["ok"] is True
        assert item["keep_note"] == "the rest rotate the same log"
    # Many cited ids: the refusal names the first five and counts the rest.
    r = log.dispose_work_item(series["call_id"], "keep", note="calls " + "/".join(str(n) for n in range(900, 920)))
    assert r["ok"] is False and "cite calls 900, 901, 902, 903, 904 and 15 more as" in r["error"]
    assert len(f"ruling keep #{series['call_id']}: " + r["error"]) < 300


def test_cited_calls_reads_the_shapes_a_note_names_a_call_in():
    assert W._cited_calls("call 12") == [12] and W._cited_calls("calls 12/15 and 15") == [12, 15]
    assert W._cited_calls("call ids 12, 15 and 16") == [12, 15, 16] and W._cited_calls("Call #12; call: 13") == [12, 13]
    assert W._cited_calls("call_id 12, call-id 13") == [12, 13]
    # The trace's own field names: the word may follow an underscore.
    for text in ("tool_call 41", "tool_call_id 41", "basis_call_id 41", "dair_call 41", "a tool_call_id=41 read it"):
        assert W._cited_calls(text) == [41], text
    # Not a call: a word ending in "call", an item id, a bare number, brackets.
    for text in ("recall 5", "#41", "41 files", "calls [41, 45]", "call (41)", "the call was late"):
        assert W._cited_calls(text) == [], text
    # The documented limits: a range reads its first, a count after a joiner reads as a call too.
    assert W._cited_calls("calls 5-7") == [5] and W._cited_calls("call 5, 12 files") == [5, 12]


def test_closing_a_question_moots_its_plan_items_and_keeps_its_source_items(case):
    root, log = case
    plan = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    src = log.add_work_item("source", ["task-0001"], "strings_read_text",
                            {"source_hint": "C/Windows/System32/winevt/Logs/Security.evtx"}, "rows")
    shared = log.add_work_item("plan", ["task-0001", "task-0002"], "tsk_icat",
                               {"path": IMG, "inner_path": "C/x/y.txt"}, "z")
    part = log.add_work_item("plan", ["task-0003"], "tsk_icat", {"path": IMG, "inner_path": "C/a/b.txt"}, "p")
    _tasks(root, {"task-0001": "answered", "task-0002": "open", "task-0003": "partial"})
    W.moot_items(log, str(root))
    assert plan["status"] == "moot" and src["status"] == "due"
    assert shared["status"] == "due" and part["status"] == "due"
    again = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    assert again is not plan and again["status"] == "due"


def test_items_persist_through_a_reload(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    read = _call(log, "strings_read_text", {"file": CSV})
    log.close_items_for_call("strings_read_text", {"file": CSV}, [read])
    again = ExecutionLog()
    again.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    got = [e for e in again._entries if e.get("type") == "work_item"]
    assert got and got[0]["status"] == "resolved" and got[0]["call_id"] == item["call_id"]


def test_the_block_shows_up_to_six_items_under_the_bound(case):
    root, log = case
    _tasks(root, {f"task-{k:04d}": "open" for k in range(1, 9)})
    for k in range(1, 9):
        log.add_work_item("plan", [f"task-{k:04d}"], "tsk_icat",
                          {"path": IMG, "inner_path": f"C/Users/jane.doe/f{k}.txt"}, "read the file " * 3)
    text, shown = W.work_order_block(log, str(root), lambda t: ["image", "inner_path"])
    assert 1 <= len(shown) <= 6 and len(text) <= W.BLOCK_CHARS + 200
    assert "more due" in text and 'tsk_icat(image="evidence/corp-ws01.raw", inner_path=' in text
    W.mark_presented(log, shown, set())
    assert all(e["presented"] == 1 and e["unattended"] == 1
               for e in log.work_items() if e["call_id"] in shown)


def test_open_questions_items_rank_before_post_close_source_items(case):
    root, log = case
    _tasks(root, {"task-0001": "answered", "task-0002": "open"})
    src = log.add_work_item("source", ["task-0001"], "strings_read_text",
                            {"source_hint": "C/Windows/System32/winevt/Logs/Security.evtx"}, "rows")
    plan = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": CSV}, "x")
    _text, shown = W.work_order_block(log, str(root), None)
    assert shown == [plan["call_id"], src["call_id"]]


def test_a_source_item_under_a_due_directory_item_is_folded(case):
    root, log = case
    _tasks(root, {"task-0001": "open"})
    d = log.add_work_item("director", ["task-0001"], "tsk_fls",
                          {"path": IMG, "host": "CORP-WS01", "inner_path": "C/Program Files/Mail/Logs"}, "logs")
    s = log.add_work_item("source", ["task-0001"], "strings_read_text",
                          {"host": "CORP-WS01", "source_hint": "C/Program Files/Mail/Logs/trk20310314.log"}, "rows")
    text, shown = W.work_order_block(log, str(root), None)
    assert shown == [d["call_id"]] and f"first read there (#{s['call_id']})" in text
    assert [i["call_id"] for i in W.counted_due(log, str(root))] == [d["call_id"]]


def test_a_refusal_in_an_earlier_session_closes_a_new_item_at_creation(case):
    root, log = case
    log.record_call_abandoned("ez_evtxecmd", "wrong-input-kind gate: a CSV is not an event log",
                              args={"evtx_path": CSV})
    item = log.add_work_item("plan", ["task-0001"], "ez_evtxecmd", {"path": CSV}, "x")
    assert item["status"] == "failed" and item["outcome"].startswith("wrong-input-kind gate:")
    other = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": IMG + ".txt"}, "y")
    assert other["status"] == "due"


def test_moot_items_report_their_ids(case):
    root, log = case
    plan = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    _tasks(root, {"task-0001": "answered"})
    assert W.moot_items(log, str(root)) == [plan["call_id"]]
    assert W.moot_items(log, str(root)) == []


def test_a_dict_priority_entry_is_read_with_its_tool_first(case):
    root, _log = case
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"links": [{"label": "CORP-WS01", "path": IMG}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    out = W.parse_director_entries({"priority_tools": [
        {"target": "CORP-WS01 C/Windows/Prefetch", "tool": "ez.pecmd"}]}, str(root))
    assert out and out[0]["tool"] == "ez_pecmd" and out[0]["status"] == "due" and out[0]["target"]["path"] == IMG


def test_the_header_lines_stand_when_no_read_is_due(case):
    root, log = case
    text, shown = W.work_order_block(log, str(root), None,
                                     header_lines=["[progress] 20 actions: 3 reads, 2 searches",
                                                   "[estate] jane.doe: 4 rows in 2 of 3 tables"])
    assert shown == [] and text == ("[progress] 20 actions: 3 reads, 2 searches\n"
                                    "[estate] jane.doe: 4 rows in 2 of 3 tables")
    assert W.work_order_block(log, str(root), None) == ("", [])


# ── the one list of open work ────────────────────────────────────────────

def _task_store(root, tasks):
    (root / ".atlas").mkdir(parents=True, exist_ok=True)
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": tasks}), encoding="utf-8")


def test_open_parts_list_standard_parts_for_their_umbrella_and_a_question_without_parts(tmp_path):
    from core.request_parts import ensure_parts, ensure_standard_parts
    bare = {"id": "task-0001", "status": "open", "text": "What happened? Was anything malicious?"}
    ensure_parts(bare)
    ensure_standard_parts(bare, ["CORP-WS01"])
    _task_store(tmp_path, [bare, {"id": "task-0002", "status": "open", "text": "Who is jane.doe?"},
                      {"id": "task-0003", "status": "blocked_missing_evidence", "text": "When?"}])
    got = {t["id"]: [p["id"] for p in ps] for t, ps in W.open_question_parts(str(tmp_path))}
    assert got == {"task-0001": ["s1", "s2", "s3", "s4", "s5", "s6"], "task-0002": [""]}
    work = W.open_work(None, str(tmp_path), derived=False)
    assert ("part", "task-0001", "s1") in W.open_work_keys(work) and len(W.open_work_keys(work)) == 7


def test_a_thirty_host_list_is_cut_with_its_counts_said():
    hosts = [f"CORP-WS{n:02d}" for n in range(1, 31)]
    parts = [{"id": f"s{i}", "text": f"affected on {h}", "type": "yes_no"} for i, h in enumerate(hosts * 6, 1)]
    work = {"parts": [({"id": "task-0001"}, parts)] + [({"id": f"task-{n:04d}"}, parts[:1]) for n in range(2, 11)],
            "derived": [], "due": []}
    lines = W.open_work_lines(work)
    assert lines[0].startswith("Question parts still open: read evidence for each, or limit one the evidence "
                               "cannot answer with its basis (misc.update_investigation_task)")
    assert lines[1].startswith("- task-0001: read evidence for s1 affected on CORP-WS01 (yes_no)") and lines[1].endswith(
        "; +174 more parts")
    assert lines[-1] == "- +2 more questions" and len(lines) == 10
    summary = W.open_work_summary(work)
    assert summary.startswith("Open work, which the report states as open: 189 question part(s) in 10 question(s)")
    assert "+174 more" in summary and "+2 more questions" in summary
    assert summary.endswith(f"For the parts: {W.PART_HOW}.")


# ── an item needs a target a call can reach ───────────────────────────────

def test_a_bare_tool_name_from_the_director_is_no_item_and_is_reported(case):
    root, _log = case
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"links": [{"label": "CORP-WS01", "path": IMG}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    refused: list[str] = []
    out = W.parse_director_entries({"priority_tools": ["ez.mftecmd", "tsk.mactime",
                                                       "ez.evtxecmd CORP-WS01 Windows/System32/winevt/Logs/Security.evtx"]},
                                   str(root), refused)
    assert [(o["status"], o["tool"]) for o in out] == [("due", "ez_evtxecmd")]
    assert out[0]["target"]["path"] == IMG and W.has_target(out[0]["target"])
    assert refused == [f"ez.mftecmd: {W.NOT_TRACKED}", f"tsk.mactime: {W.NOT_TRACKED}"]
    assert W.parse_director_entries({"priority_tools": ["ez.mftecmd"]}, str(root)) == []


def test_has_target_is_the_closing_rule():
    assert not W.has_target(None) and not W.has_target({}) and not W.has_target({"host": "CORP-WS01"})
    assert not W.has_target({"host": "CORP-WS01", "inner_path": "Windows/System32/config/SYSTEM"})
    assert not W.has_target({"path": "./"})
    assert W.has_target({"path": IMG}) and W.has_target({"source_hint": "NTUSER.DAT"})
    call = W._call_view({"type": "tool_call", "cmd": "<py>:ez_evtxecmd", "mcp_tool": "ez_evtxecmd",
                         "args": json.dumps({"image": IMG, "inner_path": "x"})})
    assert not W._reaches({"tool": "ez_evtxecmd", "target": {"host": "CORP-WS01", "inner_path": "x"}}, call, "")


def test_a_promote_that_leaves_no_target_is_refused_and_names_keep(case):
    root, log = case
    series = log.add_work_item("series", [], "", None, "3 of 40 logs read", status="proposed")
    r = log.dispose_work_item(series["call_id"], "promote")
    assert r["ok"] is False and "no target a call can reach" in r["error"] and r["error"].endswith("or keep")
    assert series["status"] == "proposed" and not series["target"].get("path")
    r = log.dispose_work_item(series["call_id"], "promote", target={"host": "CORP-WS01", "inner_path": "Logs/a.log"})
    assert r["ok"] is False and "a case host that has one image" in r["error"]
    assert log.dispose_work_item(series["call_id"], "keep", note="later")["ok"] is True
    r = log.dispose_work_item(series["call_id"], "promote", target={"path": IMG, "inner_path": "Logs/a.log"})
    assert r["ok"] is True and series["status"] == "due" and series["target"]["path"] == IMG
    index = log.add_work_item("index", [], "", {"host": "CORP-WS01", "source_hint": "NTUSER.DAT"},
                              "the case index lists NTUSER.DAT", status="proposed")
    assert log.dispose_work_item(index["call_id"], "promote")["ok"] is True and index["status"] == "due"


def test_untracked_entries_join_the_reviews_refused_reads(case):
    root, log = case
    cid = log.record_dair_call("Collect", "", False, "", "", "stay", "", directives={"priority_tools": ["ez.mftecmd"]})
    assert W.note_untracked_entries(log, cid, [f"ez.mftecmd: {W.NOT_TRACKED}"]) is True
    assert W.note_untracked_entries(log, cid, [f"ez.mftecmd: {W.NOT_TRACKED}"]) is True
    entry = next(e for e in log._entries if e.get("type") == "dair_call" and e.get("call_id") == cid)
    assert entry["directives"]["work_items_refused"] == [f"ez.mftecmd: {W.NOT_TRACKED}"]
    assert W.note_untracked_entries(log, 999, ["x"]) is False and W.note_untracked_entries(log, cid, []) is False


def test_a_case_file_named_without_a_host_stays_a_proposal_with_its_target(case):
    """A case file whose name carries no host label, named by the director
    without a host: on a case whose links name hosts a proposal (it has a
    target, so a hosted entry adopts it by fingerprint); on a case with no
    host known, due."""
    root, _log = case
    fw = "evidence/fw_timeline.csv"
    (root / fw).write_text("date,time,desc\n", encoding="utf-8")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"links": [{"label": "CORP-WS01", "path": IMG}]}), encoding="utf-8")
    out = W.parse_director_entries({"priority_tools": [f"strings.read_text {fw}"]}, str(root))
    assert [(o["status"], o["target"]["path"]) for o in out] == [("proposed", fw)]
    assert W.has_target(out[0]["target"])
    (root / ".atlas" / "evidence_links.json").unlink()
    out = W.parse_director_entries({"priority_tools": [f"strings.read_text {fw}"]}, str(root))
    assert [(o["status"], o["target"]["path"]) for o in out] == [("due", fw)]


def test_a_target_read_after_its_question_closed_is_reported_read(case):
    """One recount for the finish and the report: a moot item whose target
    a later call read says so, and a due item a later call read is no
    longer owed (the stored word decides no line)."""
    root, log = case
    _tasks(root, {"task-0001": "open", "task-0002": "open"})
    moot = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    early = log.add_work_item("plan", ["task-0003"], "strings_read_text", {"path": "evidence/notes.txt"}, "x")
    due = log.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": IMG}, "x")
    first = _call(log, "strings_read_text", {"file_path": "evidence/notes.txt"})
    _call(log, "misc_update_investigation_task", {"task_id": "task-0001"})
    _call(log, "misc_update_investigation_task", {"task_id": "task-0003"})
    _tasks(root, {"task-0001": "answered", "task-0002": "open", "task-0003": "answered"})
    W.moot_items(log, str(root))
    late = _call(log, "strings_read_text", {"file_path": CSV})
    lines = W.report_lines(log, str(root))
    assert any(f"#{moot['call_id']}" in ln and f"read by call {late['call_id']} after its question closed" in ln
               for ln in lines)
    # A read before the question's close is no read "after" it.
    assert any(f"#{early['call_id']}" in ln and ln.endswith(f"read by call {first['call_id']}") for ln in lines)
    assert [i["call_id"] for i in W.counted_due(log, str(root))] == [due["call_id"]]
    read = _call(log, "strings_read_text", {"file_path": IMG})
    assert W.counted_due(log, str(root)) == []
    assert any(f"#{due['call_id']}" in ln and f"read by call {read['call_id']}" in ln
               for ln in W.report_lines(log, str(root)))


def test_the_close_out_head_names_one_next_read_by_its_path_and_reader():
    """The first file the open-work list names, verbatim, with the first
    reader the reader table gives for its class; no named file, no next
    read."""
    from core.work_order import CLOSE_OUT_HEAD, close_out_head, next_read
    carve = {"path": "analysis/carve_disk02", "made": "carve", "classes": {"gif": [0, 2], "doc": [0, 1]},
             "sample": {"gif": "analysis/carve_disk02/gif/00004400.gif", "doc": "analysis/carve_disk02/doc/a.doc"},
             "readers": {"gif": [("reader_meta", True), ("reader_two", False)]}, "left": {}, "open": ["gif", "doc"]}
    work = {"parts": [], "derived": [carve], "due": [], "refused": [], "parsed": []}
    assert next_read(work) == ("analysis/carve_disk02/gif/00004400.gif", "reader_meta")
    head = close_out_head(work)
    assert head.startswith(CLOSE_OUT_HEAD)
    assert 'Next: read "analysis/carve_disk02/gif/00004400.gif" with reader_meta.' in head
    carve["open"] = ["doc"]
    assert 'Next: read "analysis/carve_disk02/doc/a.doc". Then' in close_out_head(work)
    carve["open"] = []
    assert next_read(work) is None and "Next:" not in close_out_head(work)


def test_the_close_out_head_names_the_refused_findings_before_any_read():
    """While a refused finding is open the head's next step is the refused
    findings, which every text under it lists first; it names no read,
    whatever file the list offers."""
    from core.work_order import CLOSE_OUT_HEAD, close_out_head
    carve = {"path": "analysis/carve_disk02", "made": "carve", "classes": {"gif": [0, 2]},
             "sample": {"gif": "analysis/carve_disk02/gif/00004400.gif"},
             "readers": {"gif": [("reader_meta", True)]}, "left": {}, "open": ["gif"]}
    work = {"parts": [], "derived": [carve], "due": [], "refused": [{"call_id": 12}], "parsed": []}
    head = close_out_head(work)
    assert head == (CLOSE_OUT_HEAD + " Next: handle the refused findings listed first below (record each again, "
                    "or withdraw it with the call its line gives). Then act on the rest of the list, or call "
                    "atlas_finish to end the run now; the report states what stays open.")
    assert "Next: read" not in head and "00004400.gif" not in head
    work["refused"] = []
    assert 'Next: read "analysis/carve_disk02/gif/00004400.gif" with reader_meta.' in close_out_head(work)


def test_the_report_gates_line_is_unchanged_by_the_clauses_it_shares():
    """open_work_summary is the report gate's line, byte for byte; its
    parts and refused clauses are helpers other texts reuse (the finish's
    count of the rest, the closing stage's standing line), which add their
    own words outside them."""
    work = {"parts": [({"id": "task-0001"}, [{"id": "p1", "text": "Which account?"}, {"id": "p2", "text": "When?"}]),
                      ({"id": "task-0002"}, [{"id": "", "text": "From where?"}])],
            "derived": [], "due": [{"call_id": 7}, {"call_id": 9}],
            "refused": [{"call_id": 12}, {"call_id": 14}],
            "classes": [{"hosts": [("CORP-WS01", 3, "c1", "cheap"), ("CORP-WS02", 1, "c2", "medium")]}]}
    refused = ('2 refused finding(s) not recorded again (calls 12, 14): record each again, or withdraw it with '
               'claim.supersede(old_id="<call>", reason=...)')
    parts = "3 question part(s) in 2 question(s) (task-0001 p1, p2; task-0002 the question)"
    assert W.refused_summary(work["refused"]) == refused and W.parts_summary(work) == parts
    assert W.open_work_summary(work) == (
        f"Open work, which the report states as open: {parts}; 2 planned read(s) due, each listed as not read; "
        f"{refused}; 2 content class(es) on 2 host(s) with neither a read nor a reason, 1 of them cheap: read one "
        "file of each, or leave its label with an observation from reads that reach every file of it on that host "
        "(coverage.set_evidence_disposition); the run cannot end while one stands. For the parts: read evidence "
        "for each, or limit one the evidence cannot answer with its basis (misc.update_investigation_task).")
    assert W.open_work_summary({"parts": [], "derived": [], "due": [], "refused": [{"call_id": 12}]}) == (
        "Open work, which the report states as open: 1 refused finding(s) not recorded again (calls 12): record "
        'each again, or withdraw it with claim.supersede(old_id="<call>", reason=...).')
    assert W.parts_summary(work, questions=1, per_question=1) == (
        "3 question part(s) in 2 question(s) (task-0001 p1, +1 more; +1 more questions)")


def test_the_rest_is_counted_by_kind_without_the_refused_findings():
    """Every kind of open work but the refused findings, each with its
    count and the open parts by id; nothing open, nothing said."""
    work = {"parts": [({"id": "task-0001"}, [{"id": "p1"}])], "due": [{"call_id": 7}],
            "derived": [{"path": "exports/carve", "open": ["jpg", "gif"]}], "refused": [{"call_id": 12}],
            "parsed": [{"output": "analysis/evtx_csv/CORP-WS01.csv", "classes": ["CORP-WS01: Windows event logs"]},
                       {"output": "", "no_rows": True, "classes": ["CORP-WS02: Windows event logs"]}],
            "points": [{"id": "P1", "state": "pending"}],
            "classes": [{"hosts": [("CORP-WS01", 3, "c1", "cheap"), ("CORP-WS01", 1, "c2", "medium")]}]}
    assert W.rest_counts(work) == (
        "1 question part(s) in 1 question(s) (task-0001 p1); 1 planned read(s) due; 2 unread file class(es) in 1 "
        "extracted output(s); 2 parsed class(es) no row of which was looked at; 1 review point(s) not established; "
        "2 content class(es) on 1 host(s) with neither a read nor a reason")
    assert W.rest_counts({"parts": [], "due": [], "derived": [], "refused": [{"call_id": 12}]}) == ""


def test_a_free_text_argument_too_long_for_a_path_does_not_skip_the_close(case):
    """The closing rule probes every string argument with a separator as a
    path; a parts object or an evidence quote passed as text, with a segment
    past the file-name limit, names nothing and the call's real path still
    closes its item."""
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": CSV}, "x")
    parts = json.dumps({"p1": {"claim_ids": ["C0020"]}, "p2": {"limitation": "x" * 600 + " see C:/Users/jane.doe"}})
    task = _call(log, "misc_update_investigation_task", {"task_id": "task-0001", "parts": parts})
    assert log.close_items_for_call("misc_update_investigation_task",
                                    {"task_id": "task-0001", "parts": parts}, [task]) == []
    args = {"file": CSV, "pattern": "y" * 300 + "/z"}
    read = _call(log, "strings_read_text", args)
    assert log.close_items_for_call("strings_read_text", args, [read]) == [item["call_id"]]


def _ran(tool, args):
    """The arguments the toolbox runs a call with and the trace records: the
    model's own, coerced by the tool's schema (agent.toolbox, the registered
    schema)."""
    from core.tool_arg_coerce import coerce_tool_arguments
    from tools.tool_capabilities import registered_tool_schemas
    schema = next((s for n, s, *_ in registered_tool_schemas() if W.listed(n) == W.listed(tool)), None)
    return coerce_tool_arguments(args, schema)[0]


def _one_answer(root, log, tool, make, suffix=".csv", item_tool=""):
    """Whether ``tool`` closes a read item of the file its arguments name
    (``make(path)``, the model's own), asked on every path through the
    closing rule as the run asks it: the live close is handed the model's
    arguments, the trace records the coerced ones the tool ran with (_ran),
    and the recount over the trace (the finish's due list and the report's
    lines) and the close at creation of an item planned after the call read
    that record. The paths give one answer; returned with the live item and
    its call."""
    n = len(log._entries)
    live, late = (f"evidence/corp-ws01_{n}{w}{suffix}" for w in "ab")
    for p in (live, late):
        (root / p).write_bytes(b"PK\x03\x04" if suffix == ".xlsx" else b"date,time,desc\n")

    def plan(p):
        if item_tool:
            return log.add_work_item("plan", ["task-0001"], item_tool, {"path": p}, "x")
        return log.add_work_item("join_hit", [], "", {"host": "CORP-WS01", "path": p},
                                 "attacker values reach CORP-WS01 and no event names them there")
    item, args = plan(live), make(live)
    call = _call(log, tool, _ran(tool, args))
    closed = log.close_items_for_call(tool, args, [call]) == [item["call_id"]]
    recount = item["call_id"] in W.reads_of(log, str(root), [dict(item, status="due")])
    owed = item["call_id"] in {i["call_id"] for i in W.counted_due(log, str(root))}
    _call(log, tool, _ran(tool, make(late)))
    born = plan(late)["status"] == "resolved"
    assert closed == recount == born == (not owed), (tool, str(args)[:120], closed, recount, born, owed)
    return closed, item, call


def test_a_schema_describes_a_table_and_a_query_with_no_filter_reads_it(case):
    """A schema names a table's columns and counts, no content of it: a read
    item records the attempt and stays due. A table query that shows the
    rows unselected reads the table, on a CSV and on a workbook (where no
    text reader is offered), so it closes a read item that names no tool
    (a join's host read) and one planned for a text reader; a page, a sort
    and a projection select no row. A query given a filter or a period, a
    pivot of the counts (also one with no grouping), a grep and a query
    text that names the file are searches: the item stays due. So is a
    search whose record the trace cut inside its pattern or filter, and an
    unfiltered query whose record the trace cut (a projection too long for
    it): a cut record proves no read on any path. What decides is what the
    tool ran with: an annotation key the toolbox drops and an empty filter
    sent as text, which it parses, leave the query unfiltered, and it
    closes the item on every path (_one_answer). An entry with no record
    (another writer's, landed in the call's window) proves no read by the
    arguments the close was handed."""
    root, log = case
    long = "|".join(rf"10\.0\.{i // 250}\.{i % 250}" for i in range(400))
    for suffix, item_tool in ((".csv", ""), (".csv", "strings_read_text"), (".xlsx", "")):
        def ask(tool, make):
            return _one_answer(root, log, tool, make, suffix, item_tool)
        closed, item, schema = ask("table_table_schema", lambda p: {"path": p})
        assert not closed and item["status"] == "due" and schema["call_id"] in item["attempts"]
        for tool, make, cut in (
                ("table_table_query", lambda p: {"path": p, "where": ["desc~jane.doe"]}, False),
                ("table_table_query", lambda p: {"path": p, "time_start": "2031-03-04"}, False),
                ("table_table_pivot", lambda p: {"path": p, "group_by": "desc"}, False),
                ("table_table_pivot", lambda p: {"path": p, "group_by": []}, False),
                ("table_table_grep", lambda p: {"path": p, "pattern": "jane.doe"}, False),
                ("velo_query", lambda p: {"vql": f"SELECT * FROM parse_csv(filename='{p}') WHERE user =~ 'j'"}, False),
                ("table_table_grep", lambda p: {"path": p, "pattern": long}, True),
                ("table_table_query", lambda p: {"path": p, "where": ["desc~" + long]}, True),
                ("table_table_query", lambda p: {"path": p, "where": '["desc~jane.doe"]'}, False),
                ("table_table_query", lambda p: {"path": p, "columns": [f"column_{i:04d}" for i in range(400)]},
                 True)):
            closed, item, call = ask(tool, make)
            assert not closed and item["status"] == "due" and call["call_id"] in item["attempts"], (tool, suffix)
            assert (len(call["args"]) == TRACE_ARGS_CHARS) == cut, tool
        for make in (lambda p: {"path": p, "sort_by": "date", "limit": 50},
                     lambda p: {"path": p, "columns": ["time"], "offset": 5, "where": [], "time_start": None},
                     lambda p: {"path": p, "_why": "first page of the export"},
                     lambda p: {"path": p, "where": "[]"}):
            closed, item, _ = ask("table_table_query", make)
            assert closed and item["status"] == "resolved" and item["closed_by_tool"] == "table_query", suffix
    item = log.add_work_item("join_hit", [], "", {"host": "CORP-WS01", "path": CSV}, "attacker values reach CORP-WS01")
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, mcp_tool="table_table_query")
    assert log.close_items_for_call("table_table_query", {"path": CSV}, [log.index().by_call_id[cid]]) == []
    assert item["status"] == "due" and cid in item["attempts"]


def test_the_block_names_the_attempt_that_left_a_read_item_due(case):
    """A due read item whose last attempt could not close it (a schema, a
    search that selected rows) is shown with that call and what closes it,
    so the next call is not the same kind again; a read closes the item and
    the line goes. A search item (closed by a search) and an attempt of the
    closing family show no such line."""
    root, log = case
    proxy = "evidence/corp-ws01_proxy.csv"
    (root / proxy).write_text("date,time,user,url\n2031-03-04,09:00:00,jane.doe,http://www.example.com/\n",
                              encoding="utf-8")
    item = log.add_work_item("join_hit", [], "", {"host": "CORP-WS01", "path": proxy},
                             "attacker values reach CORP-WS01 and no event names them there")

    def block():
        return W.work_order_block(log, str(root))[0]

    def attempt(tool, args):
        call = _call(log, tool, args)
        assert log.close_items_for_call(tool, args, [call]) == [] and item["status"] == "due"
        return call["call_id"]

    closes = "a read of its content with no filter or pattern closes it"
    assert "not closed by" not in block()
    cid = attempt("table_table_schema", {"path": proxy})
    assert f"   not closed by call {cid} (table_schema: it lists or describes, reads no content); {closes}" in block()
    cid = attempt("table_table_query", {"path": proxy, "where": ["user=jane.doe"], "limit": 20})
    assert f"   not closed by call {cid} (table_query: its where selects rows); {closes}" in block()
    # The line names what selected, never a switch or a ceiling of the search
    # that sorts before the pattern in the record; a count says so.
    attempt("table_table_query", {"path": proxy, "time_start": "2031-03-04", "where": ["user=jane.doe"]})
    assert f"(table_query: its where, time_start select rows); {closes}" in block()
    attempt("table_table_query", {"path": proxy, "ids": [3, 4]})
    assert f"(table_query: its ids selects rows); {closes}" in block()
    attempt("table_table_grep", {"path": proxy, "pattern": "example", "ignore_case": True, "max_hits": 50,
                                 "order": "asc"})
    assert f"(table_grep: its pattern selects rows); {closes}" in block()
    attempt("strings_strings_grep", {"file_path": proxy, "pattern": "example", "min_length": 4})
    assert f"(strings_grep: its pattern selects rows); {closes}" in block()
    attempt("table_table_pivot", {"path": proxy, "group_by": ["user"]})
    assert f"(table_pivot: it counts rows, shows none); {closes}" in block()
    read = _call(log, "strings_strings_read_text", {"file_path": proxy})
    assert log.close_items_for_call("strings_strings_read_text", {"file_path": proxy}, [read]) == [item["call_id"]]
    assert "not closed by" not in block()
    other = "evidence/corp-ws01_proxy_2.csv"
    (root / other).write_text("date,time,user,url\n", encoding="utf-8")
    search = log.add_work_item("plan", ["task-0001"], "table_query", {"path": other}, "the second proxy export")
    attempt_read = _call(log, "strings_strings_read_text", {"file_path": other})
    log.close_items_for_call("strings_strings_read_text", {"file_path": other}, [attempt_read])
    assert search["status"] == "due" and attempt_read["call_id"] in search["attempts"]
    assert "not closed by" not in block()


def test_a_stat_of_an_entry_or_a_filesystem_never_closes_a_read_of_the_image(case):
    """An image-wide read that names no tool (a join's host read of a disk
    image) closes on a call that reads a file in the image, never on a stat
    of one entry or of the filesystem: each is an attempt, the item stays
    due."""
    root, log = case
    item = log.add_work_item("join_hit", [], "", {"host": "CORP-WS01", "path": IMG}, "attacker values reach CORP-WS01")
    for tool, args in (("tsk_tsk_istat", {"image": IMG, "inode": 5}), ("tsk_tsk_fsstat", {"image": IMG})):
        call = _call(log, tool, args)
        assert log.close_items_for_call(tool, args, [call]) == [], tool
        assert item["status"] == "due" and call["call_id"] in item["attempts"], tool
    args = {"image": IMG, "inode": 5}
    read = _call(log, "tsk_tsk_icat", args)
    assert log.close_items_for_call("tsk_tsk_icat", args, [read]) == [item["call_id"]]
    assert item["status"] == "resolved" and item["closed_by_tool"] == "tsk_icat"


# ── a read in part (an event-log page) keeps its item open ─────────────────

LOG = "evidence/Security.evtx"


def _page(log, root, frm, to, *, end=False, ok=True, query=None, done=11, step=None, total=30):
    """A stamped record-loop entry as tools.misc writes one: the in-process
    command, the scan stamp written with the entry, the arguments after."""
    q = {"event_ids": "4624"} if query is None else query
    scan = {"file": str((root / LOG).resolve()), "tool": "misc.evtx_filter", "query": q,
            "args": {"evtx_path": LOG, **q, "max_results": 4}, "from": list(frm), "to": list(to),
            "end": end, "done": done, "total": total, "step": done if step is None else step,
            "whole": "ez.evtxecmd"}
    cid = log.record_tool_call(f"<py>:evtx_filter {LOG} event_ids=[4624]", ok, True, 0, 0 if ok else 1,
                               stdout_excerpt="out", scan=scan)
    log.annotate_tool_call(cid, args=json.dumps({"evtx_path": LOG, **q}, sort_keys=True))
    return log.index().by_call_id[cid]


def _whole(log):
    cid = log.record_tool_call(f"<py>:evtx_filter {LOG} event_ids=[4624]", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=json.dumps({"evtx_path": LOG, "event_ids": "4624"}, sort_keys=True))
    return log.index().by_call_id[cid]


@pytest.fixture
def evtx(case, monkeypatch):
    """The format's parser is not installed here: the page is the read."""
    root, log = case
    (root / LOG).write_bytes(b"ElfFile\x00")
    _tasks(root, {"task-0001": "open"})
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})
    return root, log


@pytest.fixture
def parser(evtx, monkeypatch):
    """The same case with the format's parser installed."""
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    return evtx


def _params(tool):
    return {"ez_evtxecmd": ["evtx_path", "output_dir"],
            "misc_evtx_filter": ["evtx_path", "event_ids", "max_results", "resume_from"]}.get(tool)


def test_a_page_is_an_attempt_and_the_chains_end_resolves_the_item(evtx):
    root, log = evtx
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    p1 = _page(log, root, (0, 0), (1, 1))
    paged: set = set()
    assert log.close_items_for_call("misc_evtx_filter", {"evtx_path": LOG}, [p1], paged=paged) == []
    assert item["status"] == "due" and item["attempts"] == [p1["call_id"]] and paged == {item["call_id"]}
    assert item["paged"]["call_id"] == p1["call_id"] and item["paged"]["to"] == [1, 1]
    assert W.reads_of(log, str(root), [item]) == {}
    text, shown = W.work_order_block(log, str(root))
    assert shown == [item["call_id"]]
    assert ('misc_evtx_filter(evtx_path="evidence/Security.evtx", event_ids="4624", max_results=4, '
            'resume_from="1:1")') in text
    assert (f"read in part by call {p1['call_id']} (misc.evtx_filter event_ids=4624): 11 of about 30 records; "
            'page on with resume_from="1:1" and the same arguments') in text
    assert "ez.evtxecmd" not in text and W.ready_tool(item) == "misc_evtx_filter"   # a parser not installed is not named
    director = W.work_order_for_director(log, str(root))
    assert "attempts 1); read in part by call" in director
    end = _whole(log)
    assert log.close_items_for_call("misc_evtx_filter", {"evtx_path": LOG}, [end]) == [item["call_id"]]
    assert item["status"] == "resolved" and item["basis_call_id"] == end["call_id"]


def test_the_same_page_again_is_no_movement_and_the_farthest_page_stands(evtx):
    root, log = evtx
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    p1, p2 = _page(log, root, (0, 0), (1, 1)), _page(log, root, (0, 0), (2, 3), done=23)
    log.close_items_for_call("misc_evtx_filter", {}, [p1])
    moved: set = set()
    log.close_items_for_call("misc_evtx_filter", {}, [p2], paged=moved)
    assert moved == {item["call_id"]} and item["paged"]["to"] == [2, 3]
    again: set = set()
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1))], paged=again)
    assert again == set() and item["paged"]["call_id"] == p2["call_id"] and item["status"] == "due"
    assert W.order_digest(log) == [f"{item['call_id']}:due:2:3"]


def test_a_chain_never_finished_is_reported_read_in_part(evtx):
    root, log = evtx
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    cut = _page(log, root, (0, 0), (0, 7), ok=False, done=7)
    log.close_items_for_call("misc_evtx_filter", {}, [cut])
    assert item["status"] == "due"                       # a cut page is no failed read
    line = next(x for x in W.report_lines(log, str(root)) if f"#{item['call_id']}" in x)
    assert "1 calls near it, read in part by call" in line and "7 of about 30 records" in line
    assert "never read" not in line


def test_another_tools_item_names_the_next_page_in_full(evtx):
    root, log = evtx
    log.add_work_item("plan", ["task-0001"], "ez_evtxecmd", {"path": LOG}, "parse the log")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1))])
    text, _shown = W.work_order_block(log, str(root), lambda _t: ["file_path"])
    assert 'ez_evtxecmd(file_path="evidence/Security.evtx")' in text
    assert ('; its next read: misc_evtx_filter(evtx_path="evidence/Security.evtx", event_ids="4624", '
            'max_results=4, resume_from="1:1")') in text


def test_an_index_proposal_shows_how_far_in_place_of_its_why_and_stays_one(evtx):
    root, log = evtx
    why = "the case index lists Security.evtx and no call read it"
    prop = log.add_work_item("index", [], "", {"host": "CORP-WS02", "path": LOG}, why, status="proposed")
    p1 = _page(log, root, (0, 0), (1, 1))
    log.close_items_for_call("misc_evtx_filter", {}, [p1])
    assert log.add_work_item("index", [], "", {"host": "CORP-WS02", "path": LOG}, why, status="proposed") is prop
    row = next(x for x in W.work_order_for_director(log, str(root)).splitlines() if f"#{prop['call_id']}" in x)
    assert "no call read it" not in row and f"read in part by call {p1['call_id']}" in row
    assert 'resume_from="1:1"' in row
    prop["status"] = "due"
    text, _shown = W.work_order_block(log, str(root))
    assert "no call read it" not in text and 'misc_evtx_filter(evtx_path="evidence/Security.evtx"' in text


def test_a_scan_begun_past_the_start_asks_for_the_start(evtx):
    root, log = evtx
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (1, 1), (2, 0), end=True, done=20)])
    assert item["status"] == "due"
    text, _shown = W.work_order_block(log, str(root))
    assert 'from resume_from="1:1" on, not from the start' in text
    assert 'misc_evtx_filter(evtx_path="evidence/Security.evtx", event_ids="4624", max_results=4)' in text
    assert "read it from the start (the same call without resume_from)" in text


def test_the_parser_is_the_ready_call_while_more_than_a_page_is_left(parser):
    root, log = parser
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    p1 = _page(log, root, (0, 0), (1, 1))                    # 19 records left, the page passed 11
    log.close_items_for_call("misc_evtx_filter", {}, [p1])
    text, _shown = W.work_order_block(log, str(root), _params)
    head = next(x for x in text.splitlines() if f"#{item['call_id']}" in x)
    assert head.endswith('(question plan): ez_evtxecmd(evtx_path="evidence/Security.evtx")')
    assert ('11 of about 30 records; parse it whole with ez.evtxecmd (one page passes about 11 records), or page '
            'on with resume_from="1:1" and the same arguments') in text
    assert W.ready_tool(item) == "ez_evtxecmd"
    assert W.shortest_ready(log, str(root), _params)[0] == 'ez_evtxecmd(evtx_path="evidence/Security.evtx")'
    assert "; parse it whole with ez.evtxecmd" in W.work_order_for_director(log, str(root))
    # Without the parser's schema: the tool and the target.
    assert W.ready_call(item).startswith("ez_evtxecmd on ")
    # About one page left (7 records, the last call passed 12): the next page ends the chain.
    p2 = _page(log, root, (0, 0), (2, 3), done=23, step=12)
    log.close_items_for_call("misc_evtx_filter", {}, [p2])
    text, _shown = W.work_order_block(log, str(root), _params)
    assert ('misc_evtx_filter(evtx_path="evidence/Security.evtx", event_ids="4624", max_results=4, '
            'resume_from="2:3")') in text
    assert 'page on with resume_from="2:3" and the same arguments, or parse it whole with ez.evtxecmd' in text
    assert W.ready_tool(item) == "misc_evtx_filter"
    # The parser's read closes the item like any whole read of the file.
    whole = _call(log, "ez_evtxecmd", {"evtx_path": LOG})
    assert log.close_items_for_call("ez_evtxecmd", {"evtx_path": LOG}, [whole]) == [item["call_id"]]
    assert item["status"] == "resolved" and item["closed_by_tool"] == "ez_evtxecmd"


def _parser_fails(log):
    bad = _call(log, "ez_evtxecmd", {"evtx_path": LOG}, ok=False, failure_class="timeout", stderr="timed out")
    moved: set = set()
    closed = log.close_items_for_call("ez_evtxecmd", {"evtx_path": LOG}, [bad], paged=moved)
    return bad, closed, moved


def test_a_failed_parser_leaves_the_item_read_in_part_due_on_its_page(parser):
    root, log = parser
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1))])
    assert W.ready_tool(item) == "ez_evtxecmd"
    bad, closed, moved = _parser_fails(log)
    # Another tool's failure on the file: an attempt, no end and no movement of the read in part.
    assert closed == [] and not moved and item["status"] == "due" and W.counted(item, {})
    assert bad["call_id"] in item["attempts"] and item["paged"]["failed"] == ["ez_evtxecmd"]
    assert W.ready_tool(item) == "misc_evtx_filter"
    assert W.ready_call(item, _params("misc_evtx_filter")).endswith('resume_from="1:1")')
    assert W.paged_note(item).endswith("(ez.evtxecmd failed on this file)")
    # A farther page keeps the mark (more than a page is left: the parser would be the call again).
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 9), done=15, step=4)])
    assert item["paged"]["to"] == [1, 9] and item["paged"]["failed"] == ["ez_evtxecmd"]
    assert W.ready_tool(item) == "misc_evtx_filter"
    # The chain's last page reads the file to its end: the item resolves.
    assert log.close_items_for_call("misc_evtx_filter", {}, [_whole(log)]) == [item["call_id"]]
    assert item["status"] == "resolved"


def test_the_stamped_tools_own_failure_closes_the_item_read_in_part(parser):
    root, log = parser
    item = log.add_work_item("plan", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1))])
    bad = _call(log, "misc_evtx_filter", {"evtx_path": LOG}, ok=False, failure_class="timeout", stderr="timed out")
    assert log.close_items_for_call("misc_evtx_filter", {"evtx_path": LOG}, [bad]) == [item["call_id"]]
    assert item["status"] == "failed" and item["outcome"] == "timed out" and "failed" not in item["paged"]


def test_an_items_own_tool_that_failed_gives_way_to_the_page_that_read_the_file(parser):
    root, log = parser
    item = log.add_work_item("plan", ["task-0001"], "ez_evtxecmd", {"path": LOG}, "the logons")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1))])
    assert item["status"] == "due" and W.ready_tool(item) == "ez_evtxecmd"      # its own call stays its ready call
    _bad, closed, _moved = _parser_fails(log)
    assert closed == [] and item["status"] == "due" and W.ready_tool(item) == "misc_evtx_filter"
    assert W.ready_call(item, _params("misc_evtx_filter")).endswith('resume_from="1:1")')
    # Never read in part: the failure of its own tool ends the item, as before.
    other = log.add_work_item("plan", ["task-0001"], "ez_evtxecmd", {"path": "evidence/System.evtx"}, "the services")
    bad = _call(log, "ez_evtxecmd", {"evtx_path": "evidence/System.evtx"}, ok=False, failure_class="timeout",
                stderr="timed out")
    assert log.close_items_for_call("ez_evtxecmd", {"evtx_path": "evidence/System.evtx"}, [bad]) == [other["call_id"]]
    assert other["status"] == "failed"


def test_unknown_counts_take_the_parser_and_a_missing_parser_the_page(parser, monkeypatch):
    root, log = parser
    item = log.add_work_item("index", [], "", {"host": "CORP-WS02", "path": LOG}, "listed and unread", status="due")
    log.close_items_for_call("misc_evtx_filter", {}, [_page(log, root, (0, 0), (1, 1), done=None, total=None)])
    assert W.ready_call(item, _params(W.ready_tool(item))) == 'ez_evtxecmd(evtx_path="evidence/Security.evtx")'
    assert "one page passes" not in W.paged_note(item)       # no count: no rate claimed
    # A scan begun past the start: the parser reads what the page did not.
    item["paged"] = {**item["paged"], "from": [1, 1], "end": True}
    assert W.ready_tool(item) == "ez_evtxecmd"
    assert W.paged_note(item).endswith("parse it whole with ez.evtxecmd, or read it from the start (the same call "
                                       "without resume_from)")
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})
    assert W.ready_tool(item) == "misc_evtx_filter"
    assert W.ready_call(item, _params("misc_evtx_filter")) == \
        'misc_evtx_filter(evtx_path="evidence/Security.evtx", event_ids="4624", max_results=4)'
    # A parser whose call failed on the file is never the next read.
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    item["paged"] = {**item["paged"], "from": [0, 0], "end": False, "failed": ["ez_evtxecmd"]}
    assert W.ready_tool(item) == "misc_evtx_filter"
    assert W.paged_note(item).endswith('and the same arguments (ez.evtxecmd failed on this file)')


def test_a_dismiss_with_the_page_as_basis_is_accepted(evtx):
    root, log = evtx
    item = log.add_work_item("director", ["task-0001"], "misc_evtx_filter", {"path": LOG}, "the logons")
    p1 = _page(log, root, (0, 0), (1, 1))
    log.close_items_for_call("misc_evtx_filter", {}, [p1])
    out = log.dispose_work_item(item["call_id"], "dismiss", basis_call_id=p1["call_id"], note="the page answers it")
    assert out["ok"] is True and item["status"] == "dismissed"


# ── the offer order the open parts give ──────────────────────────────────

def _derived(root, log, folder, names, image=IMG):
    """An extracted output registered through the producer path: its files
    on disk, the producing call in the trace, the provenance ledger."""
    from core import coverage_ledger as cl
    from core.provenance import reset_cache
    for n in names:
        f = root / folder / n
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    made = log.record_tool_call(f"foremost -o {root}/{folder} {image}", True, False, 0, 0)
    log.annotate_tool_call(made, mcp_tool="carve_foremost_carve")
    prov = root / ".atlas" / "output_provenance.json"
    files = json.loads(prov.read_text(encoding="utf-8"))["files"] if prov.exists() else {}
    files.update({f"{folder}/{n}": {"call": made, "class": "derived"} for n in names})
    prov.write_text(json.dumps({"files": files}), encoding="utf-8")
    reset_cache()
    assert cl.register_derived_outputs(root, tool_name="carve_foremost_carve",
                                       arguments={"image_path": image, "output_dir": folder},
                                       result_text='{"success": true}') == [folder]


def _parts(*texts):
    return [({"text": t}, [{"id": "", "text": t, "type": ""}]) for t in texts]


# Ten invented questions of a case: the account, structure words of a path
# (local, desktop, logs) and one format word.
TEN = ("When did the attacker first gain access to CORP-WS01?", "Which local account did the attacker create?",
       "Was data exfiltrated from the file server, and how?", "What malware was deployed and where is it stored?",
       "Which websites did jane.doe visit before the infection?", "Which PDF did jane.doe open from the USB stick?",
       "What persistence mechanism was installed?", "Which commands were run through PowerShell?",
       "Were any Windows security event logs cleared?", "What remote desktop sessions were opened to CORP-DC01?")
TREE = [f"Users/jane.doe/AppData/Local/Cache/f_{i:06x}" for i in range(60)] + [
    "Users/jane.doe/Desktop/notes.desktop", "etc/rc.local"]
CARVE = [f"html/f{i:07d}.html" for i in range(40)] + ["pdf/f0100001.pdf", "pdf/f0100002.pdf"]
PDF1 = "exports/carve/pdf/f0100001.pdf"


def _store_ten(root, answered=()):
    _task_store(root, [{"id": f"task-{i:04d}", "status": "answered" if t in answered else "open", "text": t}
                       for i, t in enumerate(TEN, 1)])


def test_offer_terms_are_the_parts_dotted_words_and_the_public_extensions_among_their_words(tmp_path):
    assert W.offer_terms(_parts("Which local account did the attacker create over the remote desktop?")) == \
        (frozenset(), frozenset())
    assert W.offer_terms(_parts("Which PDF did jane.doe open?")) == ({"pdf"}, {"jane.doe"})
    assert W.offer_terms(_parts("Welche PDF-Datei wurde geoeffnet?")) == ({"pdf"}, set())
    assert W.offer_terms(_parts("When was evil.exe first executed on CORP-WS01?")) == ({"exe"}, {"evil.exe"})
    assert W.offer_terms(_parts("Who connected from 10.0.0.5 to example.com?")) == \
        (frozenset(), {"10.0.0.5", "example.com"})
    assert W.offer_terms([]) == (frozenset(), frozenset())
    # A standard part gives its question's words, never the template's.
    std = [({"text": "Which PDF was opened?"},
            [{"id": "s1", "text": "Malware found on CORP-WS01", "kind": "standard", "type": "table"}])]
    assert W.offer_terms(std) == ({"pdf"}, set())
    # An answered part is no open part: its words give nothing.
    _task_store(tmp_path, [{"id": "task-0001", "status": "open", "text": "Which PDF did jane.doe open, and when?",
                            "parts": [{"id": "p1", "text": "Which PDF did jane.doe open", "status": "answered"},
                                      {"id": "p2", "text": "and when", "status": "open"}]}])
    assert W.offer_terms(W.open_question_parts(str(tmp_path))) == (frozenset(), frozenset())


def test_a_word_rich_tree_registered_first_gives_way_to_the_carved_pdf_an_open_part_names(case):
    root, log = case
    _derived(root, log, "exports/triage", TREE)
    _derived(root, log, "exports/carve", CARVE)
    _store_ten(root)
    work = W.open_work(log, str(root))
    assert W.next_read(work)[0] == PDF1 and f'Next: read "{PDF1}"' in W.close_out_head(work)
    assert [o["path"] for o in work["derived"]] == ["exports/carve", "exports/triage"]
    lines = W.open_work_lines(work)
    carve = next(i for i, l in enumerate(lines) if "exports/carve (" in l)
    tree = next(i for i, l in enumerate(lines) if "exports/triage (" in l)
    assert carve < tree and f'read "{PDF1}"' in lines[carve].split(";")[0]
    # The PDF part answered: nothing links, and the tree is first again as
    # the report counts it (its largest class, first file).
    _store_ten(root, answered={TEN[5]})
    work = W.open_work(log, str(root))
    assert W.next_read(work)[0] == "exports/triage/Users/jane.doe/AppData/Local/Cache/f_000000"
    assert [o["path"] for o in work["derived"]] == ["exports/triage", "exports/carve"]


def test_parts_of_plain_words_change_neither_the_order_nor_the_offered_files(case):
    root, log = case
    from core.coverage_ledger import extracted_outputs
    _derived(root, log, "exports/triage", TREE)
    _derived(root, log, "exports/carve", CARVE)
    _store_ten(root, answered={TEN[4], TEN[5]})
    work = W.open_work(log, str(root))
    assert work["derived"] == [o for o in extracted_outputs(root, readers=True) if o["open"]]
    assert W.next_read(work)[0] == "exports/triage/Users/jane.doe/AppData/Local/Cache/f_000000"


def test_a_chance_linked_class_costs_one_read_before_the_named_pdf_heads(case):
    """A format word that is also a plain word ("event log") links a .log
    class; a format tie goes to registration order, so the tree's log file
    heads once. A read of it closes the class and the carved pdf heads."""
    root, log = case
    _derived(root, log, "exports/triage", TREE + ["Windows/Logs/CBS0.log", "Windows/Logs/CBS1.log"])
    _derived(root, log, "exports/carve", CARVE)
    _task_store(root, [{"id": "task-0001", "status": "open", "text": "Was the Windows security event log cleared?"},
                       {"id": "task-0002", "status": "open", "text": TEN[5]}])
    work = W.open_work(log, str(root))
    assert W.next_read(work)[0] == "exports/triage/Windows/Logs/CBS0.log"
    _call(log, "strings_strings_read_text", {"file_path": "exports/triage/Windows/Logs/CBS0.log"})
    work = W.open_work(log, str(root))
    assert W.next_read(work)[0] == PDF1

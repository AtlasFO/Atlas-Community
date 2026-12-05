"""A filter's scan of a log from its start to its end (misc.evtx_filter
under event ids, its ``read_filter``) passed every record and showed only
what its filter kept: its call is done, its file is read in part in every
lane that credits reads (the high-value state and its gate text, the
contents index's read states, a class's credit and depth line, the ledger's
read mark), with what it kept said by its source and a next step that reads
every record. Invented fixtures only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

import core.execution_log as elog
from core import contents_index as ci
from core.coverage_ledger import (
    extent_key,
    extent_text,
    next_read,
    next_step,
    read_extent,
    read_part,
)
from core.evidence_depth import how_text, reaches
from core.evidence_disposition import credit_dispositions, only_clause, report_lines
from tests.core.test_contents_index import _two_hosts, case  # noqa: F401 - the fixture
from tests.core.test_read_in_part import (
    HANDLE,
    IMAGE,
    LOOSE,
    _classless,
    _ledger_rows,
    _observe,
    _page,
    _ws01_log,
)

DUMP = "misc.evtx_dump"


@pytest.fixture(autouse=True)
def _no_parser(monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})


def _filtered(path, flt="event ids 4624", scanned=30, matched=4):
    """A filter's scan to the end as tools.misc writes it: no scan stamp,
    its declared filter with the entry."""
    cid = elog.log.record_tool_call(f"<py>:evtx_filter {path} event_ids=[4624]", True, False, 0, 0,
                                    stdout_excerpt="rows",
                                    read_filter={"file": path, "tool": "misc.evtx_filter", "filter": flt,
                                                 "scanned": scanned, "matched": matched, "whole": "ez.evtxecmd",
                                                 "dump": DUMP})
    elog.log.annotate_tool_call(cid, args=json.dumps({"evtx_path": path, "event_ids": "4624"}))
    return cid


def _dump(path):
    """misc.evtx_dump to the end: every record, no stamp, no filter."""
    cid = elog.log.record_tool_call(f"<py>:evtx_dump {path}", True, False, 0, 0, stdout_excerpt="records")
    elog.log.annotate_tool_call(cid, args=json.dumps({"evtx_path": path, "output_path": "analysis/sec.xml"}))
    return cid


# ── the mark ──────────────────────────────────────────────────────────────

def _mark(**kw):
    return {"kind": "filter", "filters": ["event ids 4624"], "file": "/c/Security.evtx", "tool": "misc.evtx_filter",
            "from": [0, 0], "to": [0, 0], "end": True, "done": 4, "total": 30, "step": None,
            "whole": "ez.evtxecmd", "dump": DUMP, "call_id": 7, **kw}


def test_a_filter_mark_ranks_above_none_and_below_every_page():
    page_mid = {"from": [3, 0], "to": [4, 0], "end": False}
    page_start = {"from": [0, 0], "to": [0, 1], "end": False}
    assert extent_key(None) < extent_key(_mark()) < extent_key(page_mid) < extent_key(page_start)
    assert extent_key(page_start) < extent_key(_mark(chain=True))          # a chain's end: its pages are done


def test_its_step_leads_with_the_lanes_leave_and_names_the_dump_as_a_look_never_a_read(monkeypatch):
    """No reader shows every record of a large log (the parser prints a
    summary, the dump to a file shows none): the lane's leave leads, with
    what the filter covered; the dump to a file and a search of it is how
    the rest is looked at, never called a read of every record."""
    call = f'{DUMP}(evtx_path="/c/Security.evtx", output_path="<a file under analysis/>")'
    for gone in ({"ez.evtxecmd"}, set()):                     # the parser absent, then installed
        monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda gone=gone: gone)
        assert next_read(_mark()) == ("whole", DUMP)
        step = next_step(_mark(), leave="settle it with an UNRESOLVABLE line (below)")
        assert step.startswith("settle it with an UNRESOLVABLE line (below), its reason saying what the filter "
                               "covered and why the records it left out do not bear on the case; to look at the "
                               f"records it left out: {call} writes every record to that file (no event_ids")
        assert step.endswith("and strings.strings_grep searches it first")
        bare = next_step(_mark(), leave="")                   # a lane that takes no leave
        assert bare.startswith(f"the records the filter left out are unread; to look at the records it left out: {call}")
        # The parse leaves the log processed, its rows shown leave it in part: never offered.
        for text in (step, bare):
            assert "ez.evtxecmd" not in text and "read every record" not in text and "resume_from=\"0:0\"" not in text
            assert "set_evidence_disposition" not in text
    assert extent_text(_mark()) == "read in part by call 7 (misc.evtx_filter): event ids 4624 only, 4 of 30 records shown"
    assert extent_text(_mark(), short=True) == "read in part: event ids 4624 only, 4 of 30 records shown (call 7)"


def test_one_wording_of_what_a_filter_kept():
    assert only_clause(["event ids 4624"], "parsed with") == "parsed with event ids 4624 only"
    assert only_clause(["a", "b"], "") == "a; b only"
    assert only_clause(["a", "b", "c"], "1 of them") == "1 of them a; b and 1 more only"
    assert only_clause(["ShellBags keys only"], "parsed with") == "parsed with ShellBags keys only"   # no "only only"
    assert only_clause([], "parsed with") == ""


# ── every lane, and the exit ──────────────────────────────────────────────

def test_a_filters_scan_is_read_in_part_in_every_index_lane_until_every_record_is_read(case, monkeypatch):
    from core.artifact_value import gap_lines, high_value_state
    from tools.reasoning import _hv_blocker
    _two_hosts(case, monkeypatch)
    cid = _filtered(HANDLE)
    entry = next(e for e in elog.log._entries if e.get("call_id") == cid)
    assert read_extent(entry) is None and read_part(entry)["kind"] == "filter"   # done; its file in part
    from core.work_order import _outcome
    assert _outcome(entry) == "resolved"                                         # its work item closes
    state = high_value_state(case)
    item = _ws01_log(state)
    assert item["state"] == "open" and state["read"] == 0
    rip = item["read_in_part"]
    assert rip["call_id"] == cid and rip["kind"] == "filter" and rip["filters"] == ["event ids 4624"]
    text = _hv_blocker([item], [], [])
    assert (f"on CORP-WS01: read in part by call {cid} (misc.evtx_filter): event ids 4624 only, 4 of 30 records "
            "shown; settle it with an UNRESOLVABLE line (below), its reason saying what the filter covered") in text
    assert "ez.evtxecmd" not in text and " read whole" not in text.split("For each")[0]
    assert "set_evidence_disposition" not in text            # the ledger's leave does not settle this gate
    # Beside a log never read: one clause per list, the parse only for the never read.
    never = next(i for i in state["items"] if not i.get("read_in_part") and i["state"] == "open")
    both = _hv_blocker([never, item], [], [])
    assert ("For each never read: read it (parse it on a mounted volume, or extract it and parse the copy); "
            "for each read in part: read it or settle it as its step says; a read that fails") in both
    line = next(x for x in gap_lines(case) if "Not read whole" in x)
    assert f"read in part (call {cid}: event ids 4624 only: 4 of 30 records shown)" in line
    row = ci.find(case, name="Security.evtx", host="CORP-WS01")["rows"][0]
    assert row["state"] == "partial"
    label = str(row["class"]).removesuffix(" (appears empty)")
    counts = ci.read_state_by_class(case, [IMAGE])[IMAGE][label]
    assert (counts["read"], counts["partial"]) == (0, 1)
    assert counts["part_phrases"] == ["read with event ids 4624"] and counts["part_phrased"] == 1
    assert "event ids 4624 only, 4 of 30 records shown" in ci.host_view(case)
    # The step it names: every record read, the log is read.
    _dump(HANDLE)
    after = high_value_state(case)
    assert not any(i["name"] == "Security.evtx" and i.get("host") == "CORP-WS01" for i in after["items"])
    assert ci.find(case, name="Security.evtx", host="CORP-WS01")["rows"][0]["state"] == "read"
    assert ci.read_state_by_class(case, [IMAGE])[IMAGE][label]["read"] == 1


def test_a_lone_parse_leaves_the_log_in_part_so_no_step_offers_it(case, monkeypatch):
    """The format's parser prints a summary: its parse leaves the log
    processed (core.evidence_identity.call_reads), so the filter's mark
    stands after it, and the step never names a call that leaves it so."""
    from core.artifact_value import high_value_state
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    _two_hosts(case, monkeypatch)
    _filtered(HANDLE)
    cid = elog.log.record_tool_call(f"dotnet EvtxECmd.dll -f {HANDLE} --csv analysis/out", True, False, 0, 0)
    elog.log.annotate_tool_call(cid, mcp_tool="ez_evtxecmd", args=json.dumps({"evtx_path": HANDLE}),
                                processed={"output": "analysis/out/sec.csv", "filter": "", "console": "summary",
                                           "files": [{"path": HANDLE, "rows": 9}]})
    item = _ws01_log(high_value_state(case))
    assert item["state"] == "open" and item["read_in_part"]["kind"] == "filter"
    assert "ez.evtxecmd" not in next_step(item["read_in_part"])


def test_two_filters_are_one_mark_and_a_page_outranks_them(case, monkeypatch):
    from core.artifact_value import high_value_state
    _two_hosts(case, monkeypatch)
    first = _filtered(HANDLE)
    _filtered(HANDLE, flt="event ids 4688")
    rip = _ws01_log(high_value_state(case))["read_in_part"]
    assert rip["call_id"] == first and rip["filters"] == ["event ids 4624", "event ids 4688"] and rip["done"] is None
    assert "event ids 4624; event ids 4688 only, part of its records shown" in extent_text(rip)
    page = _page(HANDLE)
    rip = _ws01_log(high_value_state(case))["read_in_part"]
    assert rip["call_id"] == page and "kind" not in rip                      # the page's mark and cursor
    label = str(ci.find(case, name="Security.evtx", host="CORP-WS01")["rows"][0]["class"]).removesuffix(
        " (appears empty)")
    assert ci.read_state_by_class(case, [IMAGE])[IMAGE][label]["part_phrases"] == []


# ── a class's credit and its depth line ───────────────────────────────────

def test_a_class_read_with_a_filter_says_so_and_carries_no_depth(case):
    from tests.core.test_tree_class_credit import APP, SYS, _built, _state
    _led, _tree, cls = _built(case)
    _filtered(SYS)
    credit_dispositions(case)
    c = _state(case, cls["id"])
    assert c["state"] == "partial" and c["credited"] == "0 of 2 files read, 1 partly (read with event ids 4624 only)"
    assert how_text(c) == "0 of 2 files read, 1 partly (read with event ids 4624 only)" and not reaches(c)
    assert any("1 partly (read with event ids 4624 only)" in ln for ln in report_lines(case))
    _filtered(SYS, flt="event ids 4688")
    _filtered(SYS, flt="event ids 1102")
    credit_dispositions(case)
    assert _state(case, cls["id"])["credited"] == (
        "0 of 2 files read, 1 partly (read with event ids 4624; event ids 4688 and 1 more only)")
    _page(APP)                                     # the other file paged: only one of them was a filter's
    credit_dispositions(case)
    assert _state(case, cls["id"])["credited"].endswith("2 partly (1 of them read with event ids 4624; event ids "
                                                        "4688 and 1 more only)")
    _page(SYS)                                     # a page of the filtered file: its mark, no clause
    credit_dispositions(case)
    c = _state(case, cls["id"])
    assert c["credited"] == "0 of 2 files read, 2 partly" and "part_clause" not in c
    assert how_text(c) == "0 of 2 files read, 2 partly"


# ── the clause by its source: a filtered parse whose rows were shown ──────

def test_a_filtered_parse_whose_rows_were_shown_says_parsed_with(tmp_path, monkeypatch):
    from core.coverage_ledger import load_ledger
    from tests.core.test_parsed_state import CSV_HEAD, CSV_ROW
    from tests.core.test_parsed_state import case as _case_fn
    from tests.core.test_read_marks import SINGLE, _single
    root, _eid, _label = _case_fn.__wrapped__(tmp_path, monkeypatch)

    def shown():
        csv = root / "analysis/evtx_csv/CORP-WS01.csv"
        csv.write_text(CSV_HEAD + CSV_ROW, encoding="utf-8")
        ci.register_exports(root, [str(csv)])
        ci.observe_result(root, "table_table_query", {"path": str(csv), "rows": [{"_sheet": "-", "_row": 1}]},
                          None, 61)
        credit_dispositions(root)
        return load_ledger(root)["classes"]["c1"]
    _single(elog.log, console="summary", filt="event ids 4624")
    c = shown()
    assert c["state"] == "partial" and c["credited"].endswith("1 partly (parsed with event ids 4624 only)")
    _page(SINGLE)                                  # a page of the same log: the share it saw is no filter's
    credit_dispositions(root)
    assert load_ledger(root)["classes"]["c1"]["credited"].endswith("1 partly")


def test_an_unfiltered_parse_outranks_a_filtered_one_whatever_their_order(tmp_path, monkeypatch):
    from tests.core.test_parsed_state import case as _case_fn
    from tests.core.test_read_marks import SINGLE
    for order in (("", "event ids 4624"), ("event ids 4624", "")):
        root, eid, _label = _case_fn.__wrapped__(tmp_path / str(len(order[0])), monkeypatch)
        for n, f in enumerate(order):
            cid = elog.log.record_tool_call(f"dotnet EvtxECmd.dll -f {SINGLE}", True, False, 0, 0)
            elog.log.annotate_tool_call(cid, processed={"output": f"analysis/evtx_csv/p{n}.csv", "filter": f,
                                                        "files": [{"path": SINGLE, "rows": 5}], "console": "summary"})
        assert ci.processed_entries(root)[eid][1] == ""


# ── the ledger's read mark ────────────────────────────────────────────────

def test_a_loose_log_read_with_a_filter_is_partial_until_every_record_is_read(case, monkeypatch):
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "1")
    _classless(case)
    cid = _filtered(LOOSE)
    _observe(case, LOOSE, cid)
    item, unit = _ledger_rows(case, LOOSE)
    assert item["read_by"]["kind"] == "filter" and unit["read_by"]["scanned"] == [[0, 0], [0, 0]]
    credit_dispositions(case)
    item, _unit = _ledger_rows(case, LOOSE)
    assert item["state"] == "partial" and item["reason"] == "a call read it with event ids 4624 only, 4 of 30 records shown"
    from tools.coverage import ledger_status
    assert LOOSE in ledger_status()["read_in_part"]
    p = _page(LOOSE)                               # a page outranks the filter's mark
    _observe(case, LOOSE, p)
    assert _ledger_rows(case, LOOSE)[0]["read_by"]["call_id"] == str(p)
    whole = _dump(LOOSE)
    _observe(case, LOOSE, whole)
    item, unit = _ledger_rows(case, LOOSE)
    assert "scanned" not in item["read_by"] and "scanned" not in unit["read_by"]
    credit_dispositions(case)
    assert _ledger_rows(case, LOOSE)[0]["state"] == "read"
    assert LOOSE not in ledger_status().get("read_in_part", [])


# ── each lane's settle route, and the default mode's work order ───────────

def _unresolvable(text):
    """A reason.synthesize entry whose input carries the analyst's lines."""
    elog.log._entries.append({"call_id": elog.log._next_id(), "type": "reason_call", "tool": "reason_synthesize",
                              "success": True, "conclusion": "BLOCKERS: None",
                              "inputs": {"user_message": f"FINDINGS:\n{text}"}})


def test_the_gates_unresolvable_line_settles_a_log_a_filter_read_in_part(case, monkeypatch):
    """With the UNRESOLVABLE hatch (the gate holds a case file, not an
    index row) the gate's step leads with its own leave, and that line
    settles the log; the ledger's leave is not named there."""
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    from core.artifact_value import high_value_state
    from tools.reasoning import _hv_blocker
    _classless(case)
    _filtered(LOOSE)

    def log_item():
        return next(i for i in high_value_state(case)["items"] if i["name"] == "Security.evtx")
    item = log_item()
    assert item["state"] == "open" and item["read_in_part"]["kind"] == "filter"
    assert not str(item.get("source") or "").startswith("index:")
    text = _hv_blocker([item], [], [])
    assert "4 of 30 records shown; settle it with an UNRESOLVABLE line (below), its reason saying what" in text
    assert "For each: read it or settle it as its step says;" in text and "parse it" not in text
    assert "set_evidence_disposition" not in text
    _unresolvable("UNRESOLVABLE: Security.evtx — the scan of event ids 4624 showed every logon of jane.doe in "
                  "the window; the records it left out are service starts of the same boot")
    after = log_item()
    assert after["state"] == "waived" and "every logon of jane.doe" in after["reason"]


def test_in_the_default_mode_the_log_is_proposed_read_in_part_and_the_scan_closes_nothing(case, monkeypatch):
    """Blocker items and the work order on (the defaults): the gate only
    warns, and the log reaches the director as an index proposal. Its
    filter's scan is an attempt there (core.work_order._part_rule), so the
    proposal is open with the scan's mark, says what the filter kept, and
    names the dump to a file as its call; the dump closes it."""
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "1")
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    from core import work_order as W
    from core.question_plan import proposal_items
    _two_hosts(case, monkeypatch)
    cid = _filtered(HANDLE)

    def ws01():
        return next(e for e in W._log_items(elog.log) if e.get("origin") == "index"
                    and e["target"].get("host") == "CORP-WS01"
                    and str(e["target"].get("source_hint") or "").endswith("Logs/Security.evtx"))
    proposal_items(elog.log, str(case))
    item = ws01()
    assert item["status"] == "proposed" and item["paged"]["kind"] == "filter" and item["paged"]["call_id"] == cid
    assert cid in item["attempts"]
    assert W.reads_of(elog.log, str(case), [{**item, "status": "due"}]) == {}    # the scan is no read of it
    head, *rest = W._line(1, item, None, {}).splitlines()
    assert head.endswith('misc.evtx_dump(evtx_path="' + HANDLE + '", output_path="<a file under analysis/>")')
    assert rest == [f"   read in part by call {cid} (misc.evtx_filter): event ids 4624 only, 4 of 30 records "
                    "shown; the records the filter left out are unread; to look at the records it left out: "
                    + head.split(": ", 1)[1] + " writes every record to that file (no event_ids, no time window; "
                    "a call cut at its deadline goes on with resume_from), and strings.strings_grep searches it"]
    proposal_items(elog.log, str(case))                                          # the next pass: the same item
    assert ws01()["status"] == "proposed" and ws01()["call_id"] == item["call_id"]
    dump = _dump(HANDLE)
    elog.log.close_items_for_call("misc_evtx_dump", {"evtx_path": HANDLE, "output_path": "analysis/sec.xml"},
                                  [elog.log.index().by_call_id[dump]])
    assert ws01()["status"] == "resolved" and ws01()["basis_call_id"] == dump


def test_a_planned_read_closed_by_a_filter_says_what_it_kept(case, monkeypatch):
    """A plan item's read is the filter's scan (read_extent's rule); the
    recount that the report and the answer sheet print says so."""
    from core import work_order as W
    _two_hosts(case, monkeypatch)
    target = {"host": "CORP-WS01", "source_hint": "Windows/System32/winevt/Logs/Security.evtx", "handle": HANDLE}
    item = elog.log.add_work_item("plan", ["task-0001"], "", target, "the logons of 2031-03-04")
    item["status"] = "moot"
    cid = _filtered(HANDLE)
    hit = W.reads_of(elog.log, str(case), [item])[item["call_id"]]
    assert hit["call"] == cid and W.read_verb(hit) == "read with event ids 4624 only"
    assert W.read_verb({**hit, "filter": ""}) == "read"
    assert W.read_verb({**hit, "how": "parsed"}) == "parsed with event ids 4624"

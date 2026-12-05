"""Two read-credit rules that called a cut or a summary a read. A table
query that showed fewer rows than it matched, with no row filter, is a read
in part of kind "rows", derived from what the middleware stamps (its counts
and its args): a filtered query of the table closes the work on it, no page
does. A single file a parser whose console is a summary wrote to an output
is processed (parsed) until a row of the output is shown. Invented fixtures
only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from pathlib import Path

import core.execution_log as elog
from core import contents_index as ci
from core import evidence_identity as EI
from core import work_order as W
from core.coverage_ledger import extent_text, load_ledger, next_step, read_extent, rows_call
from core.evidence_disposition import credit_dispositions
from tests.core.test_parsed_state import CSV_HEAD, CSV_ROW, case  # noqa: F401 - the fixture

P = "/cases/CASE-A/analysis/evtx_csv/CORP-WS01.csv"


def _tq(args: dict, meta: dict) -> dict:
    return {"type": "tool_call", "call_id": 5, "cmd": "<py>:table_table_query", "success": True,
            "args": json.dumps(args, sort_keys=True), "result_meta": meta}


# ── the rows mark ─────────────────────────────────────────────────────────

def test_the_rows_mark_rests_on_what_was_shown():
    survey = read_extent(_tq({"path": P, "limit": 50}, {"matched_rows": 900, "returned_rows": 50}))
    assert survey["kind"] == "rows" and survey["survey"] is True and survey["to"] == [0, 50]
    assert survey["total"] == 900 and "a survey of 50 of 900 matching rows" in extent_text({**survey, "call_id": 5})
    # A last page: its start is unread, so it stays in part.
    last = read_extent(_tq({"path": P, "limit": 50, "offset": 850}, {"matched_rows": 900, "returned_rows": 50}))
    assert last["from"] == [0, 850] and last["survey"] is False
    assert "rows 851-900 of 900" in extent_text({**last, "call_id": 6})
    # A payload cut lowers the rows shown.
    assert read_extent(_tq({"path": P, "limit": 50}, {"matched_rows": 50, "returned_rows": 30}))["done"] == 30
    # output_csv copies the matches; the read is what was shown.
    spill = read_extent(_tq({"path": P, "limit": 5, "output_csv": "analysis/all.csv"},
                            {"matched_rows": 900, "returned_rows": 5}))
    assert spill["kind"] == "rows" and spill["survey"] is False
    # A filtered query a scan bound stopped is in part, by the rows scanned.
    capped = read_extent(_tq({"path": P, "where": ["EventId=4624"]},
                             {"matched_rows": 3, "returned_rows": 3, "scanned_rows": 1000, "scan_capped": True}))
    assert capped["to"] == [0, 1000] and capped["total"] is None
    assert "only the first 1000 rows scanned" in extent_text({**capped, "call_id": 7})
    # A filtered query, cut or not, and the whole table shown: no mark.
    assert read_extent(_tq({"path": P, "where": ["EventId=4624"]}, {"matched_rows": 3, "returned_rows": 3})) is None
    assert read_extent(_tq({"path": P, "where": ["EventId=4624"]}, {"matched_rows": 300, "returned_rows": 50})) is None
    assert read_extent(_tq({"path": P, "time_start": "2031-01-01"}, {"matched_rows": 900, "returned_rows": 50})) is None
    assert read_extent(_tq({"path": P}, {"matched_rows": 4, "returned_rows": 4})) is None
    # A filter every scanned row matched selected nothing: the survey again,
    # unless it showed every row. A filter that left rows out is a read.
    every = read_extent(_tq({"path": P, "where": ["Computer~."], "limit": 50},
                            {"matched_rows": 2_000_000, "returned_rows": 50, "scanned_rows": 2_000_000}))
    assert every["kind"] == "rows" and every["survey"] is True and every["every"] is True
    assert "(table_query, a filter every row matched): a survey of 50 of 2000000" in extent_text(
        {**every, "call_id": 8})
    assert read_extent(_tq({"path": P, "time_start": "2031-01-01"},
                           {"matched_rows": 900, "returned_rows": 50, "scanned_rows": 900}))["every"] is True
    assert read_extent(_tq({"path": P, "where": ["Computer~."]},
                           {"matched_rows": 2, "returned_rows": 2, "scanned_rows": 2})) is None
    assert read_extent(_tq({"path": P, "where": ["EventId=4624"]},
                           {"matched_rows": 300, "returned_rows": 50, "scanned_rows": 900})) is None
    other = {**_tq({"path": P}, {"matched_rows": 9, "returned_rows": 1}), "cmd": "<py>:misc_read_text_file"}
    assert read_extent(other) is None
    # No page is offered: the next step is a filtered query or a leave.
    step = next_step({**survey, "call_id": 5})
    assert step.startswith(f"query it with a filter on what it can answer: {rows_call(survey)}")
    assert "the same query without a filter does not" in step and "resume_from" not in step
    assert "a filter that selects rows closes it; a filter every row matches does not" in step


def test_a_cut_args_record_proves_no_mark():
    from core.execution_log import TRACE_ARGS_CHARS
    raw = json.dumps({"path": P, "columns": ["c" * TRACE_ARGS_CHARS]})[:TRACE_ARGS_CHARS]
    assert read_extent({**_tq({}, {"matched_rows": 900, "returned_rows": 50}), "args": raw}) is None


def test_the_mark_comes_from_the_middleware_entry_and_from_the_trace_read_back(tmp_path):
    from core.execution_log import ExecutionLog
    from tests.tools.test_decode_trace import _log, _run
    from tools.tabular import table_query
    log = _log(tmp_path)
    csv = tmp_path / "evidence" / "rows.csv"
    csv.write_text("Name,Value\n" + "".join(f"n{i},{i}\n" for i in range(120)), encoding="utf-8")
    _res, ents = _run(log, "table_table_query", table_query, {"path": str(csv), "limit": 5})
    mark = read_extent(ents[0])
    assert mark["kind"] == "rows" and (mark["done"], mark["total"]) == (5, 120) and mark["file"] == str(csv)
    again = ExecutionLog()
    again.configure("CASE-A", str(tmp_path / "analysis" / "trace.json"))
    assert read_extent(next(e for e in again._entries if e.get("call_id") == ents[0]["call_id"])) == mark
    _res, ents = _run(log, "table_table_query", table_query, {"path": str(csv), "where": ["Name=n7"]})
    assert read_extent(ents[0]) is None


def _call(log, args: dict, meta: dict) -> dict:
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0)
    log.annotate_tool_call(cid, args=json.dumps(args, sort_keys=True), result_meta=meta)
    return next(e for e in log._entries if e.get("call_id") == cid)


def test_two_million_rows_close_after_one_filtered_query_for_every_item_kind(tmp_path):
    """The head of a rows-marked item is the filtered form, never the call
    that made the mark; one filtered query closes a search, a read and a
    tool-less item; no page is owed."""
    root = tmp_path / "case"
    (root / "analysis" / "exports").mkdir(parents=True)
    log = elog.ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    # A read item and a tool-less item on one file are one item (a parser
    # choice does not split it): each kind gets its own table.
    files = {tool: root / "analysis" / "exports" / f"big{n}.csv" for n, tool in enumerate(("table_query",
                                                                                          "read_text_file", ""))}
    items = {}
    for tool, big in files.items():
        big.write_text(CSV_HEAD + CSV_ROW, encoding="utf-8")
        items[tool] = log.add_work_item("director", [], tool, {"path": f"analysis/exports/{big.name}"},
                                        f"read the table ({tool or 'any'})")
    for big in files.values():
        first = _call(log, {"path": str(big), "limit": 50}, {"matched_rows": 2_000_000, "returned_rows": 50})
        W.close_items_for_call(log, "table_query", None, [first], case_dir=str(root))
    by = {i["call_id"]: i for i in log.work_items()}
    for i in items.values():
        assert by[i["call_id"]]["status"] == "due" and by[i["call_id"]]["paged"]["kind"] == "rows"
    head = W._line(1, by[items[""]["call_id"]], None, {}).splitlines()[0]
    assert head == (f"1. #{items['']['call_id']} no question (director): table_query(path="
                    f"{json.dumps(str(files['']))}, where=[\"<column>=<value>\"]) or time_start/time_end")
    bare = "table_query(path=" + json.dumps(str(files["table_query"])) + ")"
    assert bare not in W._line(1, by[items["table_query"]["call_id"]], None, {})
    again = _call(log, {"path": str(files[""]), "limit": 50}, {"matched_rows": 2_000_000, "returned_rows": 50})
    assert W.close_items_for_call(log, "table_query", None, [again], case_dir=str(root)) == []
    # A filter every row matches is that survey again: it closes nothing.
    every = _call(log, {"path": str(files[""]), "where": ["Computer~."], "limit": 50},
                  {"matched_rows": 2_000_000, "returned_rows": 50, "scanned_rows": 2_000_000})
    assert W.close_items_for_call(log, "table_query", None, [every], case_dir=str(root)) == []
    assert {i["status"] for i in log.work_items()} == {"due"}
    closed = []
    for big in files.values():
        query = _call(log, {"path": str(big), "where": ["EventId=4624"], "limit": 50},
                      {"matched_rows": 12, "returned_rows": 12})
        closed += W.close_items_for_call(log, "table_query", None, [query], case_dir=str(root))
    assert sorted(closed) == sorted(i["call_id"] for i in items.values())
    assert W.counted_due(log, str(root)) == []


def test_a_loose_table_read_by_the_default_survey_is_read_in_part(case):
    """A collected CSV (case evidence, no parse) shown by a survey of fewer
    rows than match is partly read, not read."""
    root, _eid, _label = case
    rel = "evidence/corp-ws01-collection/logs/firewall.csv"
    (root / rel).parent.mkdir(parents=True)
    (root / rel).write_text(CSV_HEAD + CSV_ROW, encoding="utf-8")
    _call(elog.log, {"path": str(root / rel), "limit": 50}, {"matched_rows": 84000, "returned_rows": 50})
    state = ci.read_state_by_class(root, [], files={"t1": {"firewall logs": [rel]}})["t1"]["firewall logs"]
    assert state["partial"] == 1 and state["read"] == 0
    _call(elog.log, {"path": str(root / rel), "where": ["Computer=CORP-WS01"]}, {"matched_rows": 2, "returned_rows": 2})
    state = ci.read_state_by_class(root, [], files={"t1": {"firewall logs": [rel]}})["t1"]["firewall logs"]
    assert state["read"] == 1


# ── one file a parser wrote with a summary console ────────────────────────

SINGLE = "analysis/extracted/evtx/CORP-WS01/Security.evtx"


def _single(log, *, console: str = "", rows=5, filt: str = "") -> int:
    cid = log.record_tool_call(f"dotnet EvtxECmd.dll -f {SINGLE} --csv analysis/evtx_csv --csvf CORP-WS01.csv",
                               True, False, 0, 0)
    log.annotate_tool_call(cid, processed={"output": "analysis/evtx_csv/CORP-WS01.csv", "filter": filt,
                                           "files": [{"path": SINGLE, "rows": rows}],
                                           **({"console": console} if console else {})})
    return cid


def test_a_summary_console_makes_one_file_parsed_a_records_console_read(case):
    root, _eid, label = case
    _single(elog.log, console="summary")
    credit_dispositions(root)
    c = load_ledger(root)["classes"]["c1"]
    assert c["state"] == "parsed" and "analysis/evtx_csv/CORP-WS01.csv" in c["reason"]
    assert W.parsed_outputs(str(root))[0]["output"] == "analysis/evtx_csv/CORP-WS01.csv"
    # A row of the output shown: partly read.
    csv = root / "analysis/evtx_csv/CORP-WS01.csv"
    csv.write_text(CSV_HEAD + CSV_ROW, encoding="utf-8")
    ci.register_exports(root, [str(csv)])
    ci.observe_result(root, "table_table_query", {"path": str(csv), "rows": [{"_sheet": "-", "_row": 1}]}, None, 61)
    credit_dispositions(root)
    assert load_ledger(root)["classes"]["c1"]["state"] == "partial"


def test_a_records_console_keeps_one_file_read(case):
    root, _eid, _label = case
    _single(elog.log)
    credit_dispositions(root)
    assert load_ledger(root)["classes"]["c1"]["state"] == "read"


def test_an_empty_file_under_no_filter_stays_read_a_filtered_empty_parse_is_parsed(case):
    root, _eid, _label = case
    _single(elog.log, console="summary", rows=0)
    credit_dispositions(root)
    assert load_ledger(root)["classes"]["c1"]["state"] == "read"


def test_a_filtered_parse_that_kept_no_row_stays_parsed_no_rows(case):
    root, _eid, _label = case
    _single(elog.log, console="summary", rows=0, filt="event ids 4624")
    credit_dispositions(root)
    c = load_ledger(root)["classes"]["c1"]
    assert c["state"] == "parsed" and c["no_rows"] is True


class _Res:
    """A resolver with fixed names: what each token and stamp path names."""
    def __init__(self, root: Path, names: dict):
        self.root, self.con, self.names = root, None, names

    def name(self, tok, tool=""):
        return self.names.get(tok, EI.Named(frozenset({("file", tok)})))


def test_the_whole_resolution_of_the_token_leaves_content(tmp_path):
    """A mount-path token (its entry, its in-image path, the mount path) and
    an image-entry token: what the stamp names drops the token's whole
    resolution from content into processed."""
    mount = "mnt/ws01/Windows/System32/winevt/Logs/Security.evtx"
    inner = frozenset({("inner", "evidence/disk/corp-ws01.raw", "/Windows/System32/winevt/Logs/Security.evtx")})
    via_mount = EI.Named(frozenset({("entry", 7)}), inner=inner, paths=frozenset({("file", mount)}))
    handle = "evidence/disk/corp-ws01.raw::Windows/System32/winevt/Logs/Security.evtx"
    via_image = EI.Named(frozenset({("entry", 7)}), image="evidence/disk/corp-ws01.raw", inner=inner)
    copy = EI.Named(frozenset({("entry", 7)}))
    stamp = {"output": "analysis/evtx_csv/x.csv", "filter": "", "files": [{"path": SINGLE, "rows": 5}],
             "console": "summary"}
    for tok, named in ((mount, via_mount), (handle, via_image)):
        entry = {"type": "tool_call", "call_id": 9, "cmd": f"dotnet EvtxECmd.dll -f {tok} --csv analysis/evtx_csv",
                 "success": True, "processed": stamp}
        reads = EI._call_reads(_Res(tmp_path, {tok: named, SINGLE: copy}), entry, None)
        assert not (reads["content"] & (named.ids | named.inner | named.paths)), tok
        assert named.ids | named.inner <= reads["processed"]
        records = EI._call_reads(_Res(tmp_path, {tok: named, SINGLE: copy}),
                                 {**entry, "processed": {k: v for k, v in stamp.items() if k != "console"}}, None)
        assert named.ids <= records["content"]


def test_a_leave_proof_citing_a_single_file_parse_still_reaches_the_file(case):
    root, eid, _label = case
    from core.evidence_leave import _members_read
    members = {"ids": frozenset({("entry", eid)}), "names": frozenset(), "paths": frozenset(), "rows": ()}
    item = {"path": "evidence/disk/corp-ws01.raw"}
    for console in ("summary", ""):
        cid = _single(elog.log, console=console)
        entry = next(e for e in elog.log._entries if e.get("call_id") == cid)
        assert _members_read(root, entry, item, members) == members["ids"], console


def test_an_export_of_a_single_file_parse_keeps_its_source_volume(case, monkeypatch):
    root, eid, _label = case
    cid = _single(elog.log, console="summary")
    from core import provenance
    monkeypatch.setattr(provenance, "load_ledger", lambda _root: {"analysis/evtx_csv/CORP-WS01.csv": {"call": cid}})
    with EI.Resolver(root) as res:
        assert ci._export_volume(root, "analysis/evtx_csv/CORP-WS01.csv", res) == ("evidence/disk/corp-ws01.raw", 0)


# ── the stamp writer declares the console ─────────────────────────────────

def test_the_stamp_carries_console_only_for_a_summary(monkeypatch, tmp_path):
    from tools import eztools as ez
    seen: list[dict] = []
    monkeypatch.setattr(elog.log, "case_dir", lambda: str(tmp_path))
    monkeypatch.setattr(elog.log, "annotate_tool_call", lambda cid, **kw: seen.append(kw["processed"]))
    ok = {"success": True, "_atlas_call_id": 3, "output_paths": [str(tmp_path / "out.csv")]}
    ez._stamp_files(ok, [(str(tmp_path / "a.evtx"), 2)], "out.csv")
    ez._stamp_files(ok, [(str(tmp_path / "a.evtx"), 2)], "out.csv", console="summary")
    assert "console" not in seen[0] and seen[1]["console"] == "summary"
    monkeypatch.setattr(ez, "evtx_processed", lambda _t: [{"path": str(tmp_path / "a.evtx"), "rows": 4}])
    ez._stamp_evtx_processed(ok, str(tmp_path), "out.csv", None, None)
    assert seen[2]["console"] == "summary" and seen[2]["files"][0]["rows"] == 4


def test_the_single_file_mftecmd_modes_stamp_their_file_with_a_summary_console(monkeypatch, tmp_path):
    from tools import eztools as ez
    stamps: list[tuple] = []
    monkeypatch.setattr(ez, "_ez", lambda *a, **k: {"success": True, "_atlas_call_id": 4})
    monkeypatch.setattr(ez, "_guard_output", lambda result, *a, **k: {**result, "output_paths": ["x.csv"]})
    monkeypatch.setattr(ez, "_stamp_files", lambda result, files, named="", filter="", console="records":
                        stamps.append((files, named, console)))
    mft, j = tmp_path / "$MFT", tmp_path / "$J"
    ez.ez_mftecmd(str(mft), str(tmp_path))
    ez.ez_mftecmd_usn(str(j), str(mft), str(tmp_path))
    assert stamps == [([(str(mft), None)], "mft.csv", "summary"), ([(str(j), None)], "usn.csv", "summary")]


def test_an_extracted_table_shown_in_part_says_a_filtered_query_reads_it(tmp_path):
    from unittest.mock import patch

    from core.coverage_ledger import extracted_lines, extracted_outputs, save_ledger
    root = tmp_path / "case"
    folder = root / "analysis" / "exports" / "tables"
    folder.mkdir(parents=True)
    (folder / "logons.csv").write_text(CSV_HEAD + CSV_ROW, encoding="utf-8")
    save_ledger(root, {"units": {"u1": {"id": "u1", "kind": "derived", "path": "analysis/exports/tables",
                                        "reason": "produced by call 1"}}})
    log = elog.ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    with patch("core.execution_log.log", log):
        cid = _call(log, {"path": str(folder / "logons.csv"), "limit": 50},
                    {"matched_rows": 9000, "returned_rows": 50})["call_id"]
        line = extracted_lines(extracted_outputs(root), only_open=True)[0]
        assert f"read in part: a survey of 50 of 9000 matching rows (call {cid}): a query of it with a where or " \
               "a time filter that selects rows reads it, the same query without one does not" in line
        _call(log, {"path": str(folder / "logons.csv"), "where": ["Computer~."]},
              {"matched_rows": 9000, "returned_rows": 50, "scanned_rows": 9000})
        assert extracted_outputs(root)[0]["open"] != []           # a filter every row matched read nothing
        _call(log, {"path": str(folder / "logons.csv"), "where": ["EventId=4624"]},
              {"matched_rows": 1, "returned_rows": 1})
        assert extracted_outputs(root)[0]["open"] == []


def test_the_real_query_marks_a_filter_every_row_matches(tmp_path):
    """Through the tool and the middleware: a filter every row matches,
    cut by the limit, carries the mark; one that leaves rows out does not."""
    from tests.tools.test_decode_trace import _log, _run
    from tools.tabular import table_query
    log = _log(tmp_path)
    csv = tmp_path / "evidence" / "rows.csv"
    csv.write_text("Name,Value\n" + "".join(f"n{i},{i % 2}\n" for i in range(120)), encoding="utf-8")
    _res, ents = _run(log, "table_table_query", table_query, {"path": str(csv), "where": ["Name~n"], "limit": 5})
    mark = read_extent(ents[0])
    assert mark["every"] is True and (mark["done"], mark["total"]) == (5, 120)
    _res, ents = _run(log, "table_table_query", table_query, {"path": str(csv), "where": ["Value=1"], "limit": 5})
    assert read_extent(ents[0]) is None

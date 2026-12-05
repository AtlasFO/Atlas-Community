"""citation_support.record_ids: what a call's table records showed, one id
per cell keyed by the record's place in its file, and the row ids
record_finding stores for the rows a finding's own calls bind. Real tabular
tools over invented CSV files. Invented fixtures only."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.claim_graph import load_graph
from core.execution_log import ExecutionLog
from tools import tabular
from tools._gates import citation_support as cs

HEAD = "TimeCreated,Computer,EventId,Channel,UserName,Payload\n"
ROWS = ["2031-03-04 10:00:01,CORP-WS01,7045,System,jane.doe,Service installed svc_a\n",
        "2031-03-04 10:05:00,CORP-WS01,7036,System,SYSTEM,Service entered running state\n"]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(cs, "_ROW_CACHE", {})
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setenv("ATLAS_FINDING_AUTO_DOWNGRADE", "0")


def _csv(tmp_path, name="system.csv", last="Service installed svc_b"):
    p = tmp_path / name
    p.write_text(HEAD + "".join(ROWS) + f"2031-03-04 10:07:00,CORP-WS01,7045,System,jane.doe,{last}\n")
    return str(p)


def _entry(cid, tool, result, args, **extra):
    return {"type": "tool_call", "call_id": cid, "cmd": f"<py>:table_{tool}", "success": True,
            "stdout_excerpt": json.dumps(result), "args": json.dumps(args), **extra}


def _at(entry, row):
    """The printed-row index of the record at ``_row``: a table result's
    records print one row each, in their order."""
    data = json.loads(entry["stdout_excerpt"])
    places = [r["_row"] for r in data.get("rows") or data.get("hits")]
    assert len(places) == len(cs.call_view(entry)[0])
    return places.index(row)


def _ids(entry, row):
    return cs.record_ids(entry, [_at(entry, row)])


@pytest.mark.parametrize("survey", ["0", "1"])
@pytest.mark.parametrize("multi", [False, True])
def test_a_record_with_equal_cells_has_the_same_ids_through_query_grep_and_count_paths(
        tmp_path, monkeypatch, survey, multi):
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", survey)
    p = _csv(tmp_path, last='"Service installed\nsvc_b"' if multi else "Service installed svc_b")
    q = tabular.table_query(p, where=["EventId=7045"])
    g = tabular.table_grep(p, "7045")
    if survey == "1":
        # the count path of both tools; grep reads lines when every record is one line, else the rows
        assert q["count_path"] and g["count_path"] == ("rows" if multi else "grep-parsed")
    eq = _entry(11, "table_query", q, {"path": p, "where": ["EventId=7045"]})
    eg = _entry(12, "table_grep", g, {"path": p, "pattern": "7045"})
    for row in (1, 3):
        assert _ids(eq, row) and _ids(eq, row) == _ids(eg, row)
    assert len(_ids(eg, 3)) == 6                     # one per cell, the quoted line break kept in its cell


def test_two_records_never_share_an_id_and_a_span_is_inclusive(tmp_path):
    p = _csv(tmp_path)
    e = _entry(13, "table_grep", tabular.table_grep(p, "CORP-WS01"), {"path": p, "pattern": "CORP-WS01"})
    first, second = cs.record_ids(e, [0]), cs.record_ids(e, [1])
    assert first and second and not first & second     # equal cells (Computer, Channel) in two rows
    span = [0, 1]                                    # a stored record's span: first and last row, inclusive
    assert cs.record_ids(e, range(span[0], span[1] + 1)) == first | second


def test_no_ids_without_the_echo_free_reader_a_source_or_aligned_rows(tmp_path, monkeypatch):
    p = _csv(tmp_path)
    g = tabular.table_grep(p, "7045")
    e = _entry(14, "table_grep", g, {"path": p, "pattern": "7045"})
    assert cs.record_ids(e, [0])
    nameless = _entry(15, "table_grep", {k: v for k, v in g.items() if k != "path"}, {"pattern": "7045"})
    assert cs.record_ids(nameless, [0]) == frozenset()
    with monkeypatch.context() as m:
        m.setattr(cs, "_view", lambda _e: SimpleNamespace(rows=["one row"]))
        assert cs.record_ids(e, [0]) == frozenset()
    monkeypatch.setenv("ATLAS_IOC_ECHO_FREE", "0")
    assert cs.record_ids(e, [0]) == frozenset()


def test_a_plugin_output_split_flat_gives_no_ids(tmp_path):
    from core.indicators import flat_rows_of
    image = tmp_path / "corp-ws01.mem"
    image.write_bytes(b"\0" * 16)
    procs = [{"PID": 4, "ImageFileName": "System",
              "__children": [{"PID": 4120, "ImageFileName": "svc_kit.exe"}]}]
    e = {"type": "tool_call", "call_id": 16, "cmd": "<py>:vol_windows_pstree", "success": True,
         "rows_split": "flat", "stdout_excerpt": json.dumps(procs), "args": json.dumps({"image": str(image)})}
    assert [r["_row"] for r in flat_rows_of(e)] == [1, 2]   # a place in this output, no sheet
    assert cs.record_ids(e, [0, 1]) == frozenset()


def test_the_read_side_counts_the_shown_rows_all_or_nothing(tmp_path):
    p = _csv(tmp_path)
    g = tabular.table_grep(p, "7045")
    args = {"path": p, "pattern": "7045"}
    both = cs.record_ids(_entry(17, "table_grep", g, args), [0, 1])
    assert cs.record_ids(_entry(17, "table_grep", g, args, view_row_ids=[1, 3], view_rows_shown=2)) == both
    one = _entry(17, "table_grep", g, args, view_row_ids=[3], view_rows_shown=1)
    assert cs.record_ids(one) == _ids(one, 3)
    # the view showed a row the records do not name by its place: no ids at all
    assert cs.record_ids(_entry(17, "table_grep", g, args, view_row_ids=[1, 3], view_rows_shown=3)) == frozenset()
    assert cs.record_ids(_entry(17, "table_grep", g, args)) == frozenset()     # no view selection
    sheetless = {**g, "hits": [{k: v for k, v in g["hits"][0].items() if k != "_sheet"}, g["hits"][1]]}
    assert cs.record_ids(_entry(18, "table_grep", sheetless, args, view_row_ids=[1, 3],
                                view_rows_shown=2)) == frozenset()


def test_a_wider_reread_of_a_bound_row_is_not_inside_it_and_a_narrower_one_is(tmp_path):
    p = _csv(tmp_path)
    narrow = _entry(19, "table_query", tabular.table_query(p, columns=["TimeCreated", "EventId"],
                                                           where=["EventId=7045"]), {"path": p})
    full = _entry(20, "table_grep", tabular.table_grep(p, "7045"), {"path": p, "pattern": "7045"},
                  view_row_ids=[1, 3], view_rows_shown=2)
    assert not cs.record_ids(full) <= cs.record_ids(narrow, [0, 1])
    shown_narrow = {**narrow, "view_row_ids": [1, 3], "view_rows_shown": 2}
    assert cs.record_ids(shown_narrow) <= cs.record_ids(full, [0, 1])


def test_a_long_cell_cut_two_ways_is_not_inside_the_other(tmp_path):
    p = _csv(tmp_path, last="a" * 1200 + " svc_kit " + "b" * 800)
    g = tabular.table_grep(p, "svc_kit")
    q = tabular.table_query(p, where=["Payload~svc_kit"])
    assert g["hits"][0]["Payload"] != q["rows"][0]["Payload"]        # cut around the match, cut at the head
    eg = _entry(21, "table_grep", g, {"path": p, "pattern": "svc_kit"}, view_row_ids=[3], view_rows_shown=1)
    eq = _entry(22, "table_query", q, {"path": p}, view_row_ids=[3], view_rows_shown=1)
    assert cs.record_ids(eg) and not cs.record_ids(eg) <= cs.record_ids(eq, [0])
    assert not cs.record_ids(eq) <= cs.record_ids(eg, [0])


# -- record_finding stores the row ids of the rows its own calls bind -------

STATEMENT = "dropper.exe was started on CORP-WS01 at 2031-03-04 09:12 (event id 4688)"
LINE = "2031-03-04 09:12:49 CORP-WS01 4688 A new process has been created: C:\\Users\\Public\\dropper.exe"


@pytest.fixture
def case(tmp_path):
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "analysis").mkdir()
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/ws01", "kind": "folder"}], "hosts": ["CORP-WS01"]}))
    return case


@pytest.fixture
def log(case):
    from core import provenance
    trace = ExecutionLog()
    trace.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
    trace.record_dair_call("Analyze", "", False, "", "", "stay", "")
    provenance.reset_cache()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        yield trace


def _security_grep(log, case):
    p = case / "analysis" / "security.csv"
    p.write_text("TimeCreated,Computer,EventId,Message\n"
                 "2031-03-04 09:12:49,CORP-WS01,4688,A new process has been created: C:\\Users\\Public\\dropper.exe\n"
                 "2031-03-04 09:20:00,CORP-WS01,4624,An account was successfully logged on: jane.doe\n")
    result = tabular.table_grep(str(p), "dropper")
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt=json.dumps(result),
                               evidence_ref=str(p))
    log.annotate_tool_call(cid, args=json.dumps({"path": str(p), "pattern": "dropper"}))
    return cid


def _record(log, cid):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log):
        r = record_finding(STATEMENT, "SUSPECTED", "evtx", host="CORP-WS01",
                           linked_call_id=cid, input_call_ids=[cid])
    assert r["success"] is True, r
    return r, [e for e in log._entries if e.get("type") == "finding"][-1]


def test_a_finding_binding_a_table_row_stores_its_cells_on_the_trace_entry_only(case, log):
    cid = _security_grep(log, case)
    r, f = _record(log, cid)
    call = log.index().by_call_id[cid]
    assert f["citation_status"] == "cited"
    assert f["row_ids"] == sorted(cs.record_ids(call, [0])) and len(f["row_ids"]) == 4
    node = next(n for n in load_graph(case)["nodes"].values() if n.get("kind") == "claim")
    assert "row_ids" not in node and f["row_ids"][0] not in json.dumps(r)


def test_a_line_output_or_wiring_off_stores_no_row_ids(case, log, monkeypatch):
    cid = log.record_tool_call("<py>:strings_strings_grep", True, False, 0, 0, stdout_excerpt=LINE,
                               evidence_ref="evidence/ws01/security.txt")
    log.annotate_tool_call(cid, args=json.dumps({"path": "evidence/ws01/security.txt"}))
    _r, f = _record(log, cid)
    assert f["citation_status"] == "cited" and "row_ids" not in f
    monkeypatch.setenv("ATLAS_LINEAGE_WIRING", "0")
    _r, f = _record(log, _security_grep(log, case))
    assert "row_ids" not in f

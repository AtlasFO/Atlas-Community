"""What a count a claim states counts (core/count_scope.py): the selection
of the cited read whose count it equals, from that read's output and
arguments, and the COUNT SCOPES block that sets two claims' counts on one
table side by side for the review. Invented fixtures only (CORP-DC01,
codes K-17 and K-22, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import count_scope as CS
from core import provenance as P

PATH = "analysis/dc/codes.csv"


@pytest.fixture
def log(tmp_path, monkeypatch):
    from core.execution_log import ExecutionLog
    root = tmp_path / "case"
    for sub in ("analysis/dc", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / PATH).write_text("Time,Code\n2031-03-04 10:16:00,K-17\n")
    lg = ExecutionLog()
    lg.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"))
    monkeypatch.setattr("core.execution_log.log", lg)
    P.reset_cache()
    CS._CALLS.clear()
    return lg


def _call(lg, tool: str, args: dict, out: dict) -> int:
    cid = lg.record_tool_call(f"<py>:{tool}", True, False, 0, 0, stdout_excerpt=json.dumps(out))
    lg.annotate_tool_call(cid, args=json.dumps(args))
    return cid


def _query(lg, where=(), matched=40, scanned=212, path=PATH, **extra) -> int:
    out = {"success": True, "path": path, "matched_rows": matched, "returned_rows": 0, "rows": [],
           "rows_scanned": scanned, "scan_capped": False, **extra}
    return _call(lg, "table_table_query", {"path": path, "where": list(where),
                                           **{k: extra[k] for k in ("time_start", "time_end") if k in extra}}, out)


def _pivot(lg, groups, where=(), scanned=212, **extra) -> int:
    out = {"success": True, "path": PATH, "group_by": ["Code"], "distinct_groups": len(groups),
           "rows_scanned": scanned, "scan_capped": False, "groups": groups, **extra}
    return _call(lg, "table_table_pivot", {"path": PATH, "group_by": ["Code"], "where": list(where)}, out)


def _node(cid: str, statement: str, *calls: int) -> dict:
    return {"id": cid, "kind": "claim", "statement": statement, "host": "CORP-DC01", "analyst_call_ids": list(calls)}


def _bound(lg, statement, *calls) -> list[tuple[int, str]]:
    return [(b["n"], b["label"]) for b in CS.bindings(lg, _node("C0001", statement, *calls))]


def test_the_headline_counts_bind_with_the_reads_scope(log):
    q = _query(log, ["Code=K-17"])
    got = CS.bindings(log, _node("C0001", "The table holds 40 K-17 rows of 212.", q))
    assert [(b["n"], b["label"]) for b in got] == [(40, "rows matched"), (212, "rows scanned")]
    assert got[0]["scope"] == "(where Code=K-17: 40 of 212 rows scanned matched)" and got[0]["path"] == PATH
    w = _query(log, [], matched=58, scanned=212, matched_rows_all=212, untimed_rows=0,
               time_start="2031-03-04 10:00", time_end="2031-03-04 11:00")
    assert _bound(log, "58 rows fall in the hour; 212 in all.", w) == [
        (58, "rows matched inside the window"), (212, "rows matched with no window, rows scanned")]
    assert _bound(log, "Code K-17 appears 7 times.", q) == []


def test_a_group_count_binds_only_when_the_statement_names_its_value(log):
    p = _pivot(log, [{"Code": "K-17", "count": 40}, {"Code": "K-22", "count": 12}])
    got = CS.bindings(log, _node("C0001", "K-17 occurs in 40 rows.", p))
    assert [(b["n"], b["label"], b["scope"]) for b in got] == [(40, "group Code=K-17",
                                                                "(grouped by Code, 212 rows scanned)")]
    assert _bound(log, "12 rows of the table are of another code.", p) == []
    assert _bound(log, "There are 12 k-22 rows.", p) == [(12, "group Code=K-22")]
    assert _bound(log, "There are 12 K-221 rows.", p) == []


def test_a_stack_a_capped_scan_and_a_pattern_search_bind_nothing(log):
    stack = _pivot(log, [{"Code": "K-17", "count": 40}], sources=[{"source": PATH, "rows": 212}], across=2)
    capped = _query(log, ["Code=K-17"], scan_capped=True)
    grep = _query(log, [], pattern="K-17")
    for cid in (stack, capped, grep):
        assert _bound(log, "40 K-17 rows of 212.", cid) == [], cid
    # A query over a table with source columns counts by source in a dict:
    # one table's read, it binds.
    evtx = _query(log, ["EventId=9711"], sources={"System/9711": 40})
    assert _bound(log, "40 rows.", evtx) == [(40, "rows matched")]
    # A scope _scan_scope cannot state (a window with no all-count) binds nothing.
    blind = _query(log, ["Code=K-17"], time_start="2031-03-04 10:00")
    assert _bound(log, "40 rows.", blind) == []


def test_times_addresses_dates_and_filtered_values_never_bind(log):
    q = _query(log, ["Level=812"], matched=40, scanned=812)
    text = "At 2031-03-04 10:40 from 10.0.0.40, version 1.40 and level 812 show v40 and 40."
    assert _bound(log, text, q) == [(40, "rows matched")]
    assert CS.numbers("1,240 rows; 12,5 is no count; 40.") == {1240, 40}


def _block_nodes(log):
    a = _query(log, [], matched=58, scanned=212, matched_rows_all=212, untimed_rows=0,
               time_start="2031-03-04 10:00", time_end="2031-03-04 12:00")
    b = _query(log, ["Code=K-17"], matched=37, scanned=212)
    return a, b, [_node("C0001", "58 rows fall inside the window.", a),
                  _node("C0002", "The table holds 37 K-17 rows.", b),
                  _node("C0003", "Another claim with no count.", b)]


def test_the_block_sets_two_claims_counts_on_one_table_side_by_side(log):
    a, b, nodes = _block_nodes(log)
    text, ids = CS.block(log, nodes, 6000)
    assert text == "\n".join([
        CS.HEAD,
        f"CORP-DC01 {PATH}:",
        f"- C0001 states 58: call {a}, rows matched inside the window (58 of 212 rows scanned matched inside the "
        "time window from 2031-03-04 10:00 to 2031-03-04 12:00; 212 matched with no window)",
        f"- C0002 states 37: call {b}, rows matched (where Code=K-17: 37 of 212 rows scanned matched)"])
    assert ids == ["C0001", "C0002"]
    # A claim CLAIMS leaves out keeps its line, named by the finding id FINDINGS carries.
    nodes[0]["source_finding_call_id"] = 77
    text, ids = CS.block(log, nodes, 6000, listed={"C0002", "C0003"})
    assert f"- C0001 (finding 77) states 58: call {a}, rows matched inside the window (" in text
    assert f"- C0002 states 37: call {b}," in text and ids == ["C0001", "C0002"]
    assert CS.block(log, nodes[:1], 6000) == ("", [])
    assert CS.block(log, [], 6000) == ("", [])


def test_one_line_per_selection_and_no_table_whose_claims_state_one_number(log):
    q = _query(log, ["Code=K-17"], matched=37)
    r = _query(log, ["Code=K-22"], matched=12)
    nodes = [_node("C0001", "The table holds 37 K-17 rows.", q), _node("C0002", "37 rows are of code K-17.", q),
             _node("C0003", "The table holds 12 K-22 rows.", r)]
    text, ids = CS.block(log, nodes, 6000)
    assert f"- C0001, C0002 state 37: call {q}, rows matched (where Code=K-17: 37 of 212 rows scanned " \
           "matched)" in text
    assert text.count(" 37: ") == 1 and ids == ["C0001", "C0002", "C0003"]
    # Two reads of one count on one table: one number, nothing to set side by side.
    s = _query(log, ["Code=K-17"], matched=37)
    assert CS.block(log, [nodes[0], _node("C0004", "37 K-17 rows.", s)], 6000) == ("", [])


def test_two_counts_of_one_named_value_come_first_under_a_tight_bound(log):
    """A window count whose claim names the code another read filtered on,
    beside that read's count: the shape a reader takes for a conflict,
    first; the table is cut at a line, not dropped."""
    a = _query(log, [], matched=58, scanned=212, matched_rows_all=212, untimed_rows=0,
               time_start="2031-03-04 10:00", time_end="2031-03-04 12:00")
    b = _query(log, ["Code=K-22"], matched=12)
    c = _query(log, ["Code=K-17"], matched=37)
    nodes = [_node("C0001", "The table holds 12 K-22 rows.", b),
             _node("C0002", "58 K-17 rows fall inside the window.", a),
             _node("C0003", "The table holds 37 K-17 rows.", c)]
    full = CS.block(log, nodes, 100_000)[0].split("\n")
    assert [ln.split(":")[0] for ln in full[2:]] == ["- C0002 states 58", "- C0003 states 37", "- C0001 states 12"]
    text, ids = CS.block(log, nodes, len("\n".join(full[:4])) + 60)
    assert text.split("\n")[:4] == full[:4] and text.endswith("[+1 count lines not shown: the input bound]")
    assert ids == ["C0002", "C0003"]


def test_a_call_or_finding_id_in_a_statement_binds_nothing(log):
    assert CS.numbers("Call 7 and calls 8, 9 and 10 show 40 rows; finding 12 says 41 (P13).") == {40, 41}
    q = _query(log, ["Code=K-17"], matched=40)
    r = _query(log, ["Code=K-22"], matched=q)       # a count equal to the first read's call id
    assert _bound(log, f"Calls {q} and {r} were read.", r) == []
    assert _bound(log, f"Call {r} counts {q} K-22 rows.", r) == [(q, "rows matched")]


def test_the_block_stays_in_its_bound_and_counts_what_it_leaves(log):
    nodes = [_node(f"C{i:04d}", f"The table holds {40 + i} K-17 rows.", _query(log, ["Code=K-17"], matched=40 + i))
             for i in range(30)]
    full, _ = CS.block(log, nodes, 100_000)
    text, ids = CS.block(log, nodes, 1200)
    assert len(text) <= 1200 < len(full) and "count lines not shown: the input bound]" in text
    assert 2 <= len(ids) < 30 and all(f"- {i} states" in text for i in ids)
    assert CS.block(log, nodes, 300) == ("", [])


def test_a_re_written_table_says_which_read_came_before_the_rewrite(log):
    a, b, nodes = _block_nodes(log)
    root = log.case_dir()
    w = log.record_tool_call("python3 fix.py analysis/dc/codes.csv", True, False, 0, 0)
    c = _query(log, ["Code=K-17"], matched=97)
    (P.Path(root) / ".atlas" / "output_provenance.json").write_text(json.dumps(
        {"files": {PATH: {"call": 1, "class": "own", "rewritten_by": w}}}))
    text, _ = CS.block(log, [*nodes, _node("C0004", "The table now holds 97 K-17 rows.", c)], 6000)
    assert f"CORP-DC01 {PATH} (re-written by call {w}):" in text
    assert f"- C0002 states 37: call {b}, rows matched (where Code=K-17: 37 of 212 rows scanned matched); read " \
           f"before call {w} re-wrote the file" in text
    assert f"- C0004 states 97: call {c}, rows matched (where Code=K-17: 97 of 212 rows scanned matched); read " \
           f"after call {w} re-wrote the file" in text


# ── in the review's message ───────────────────────────────────────────────

from tests.core.test_parsed_state import case  # noqa: E402,F401 - the fixture
from tests.core.test_review_points import _review, three  # noqa: E402,F401 - the fixture

GROUPED = ["203.0.113.40 is the C2 server: the implant on CORP-WS01 beacons to it every 300 seconds.",
           "203.0.113.40 resolves to update.example.com, the site's own update mirror, serving signed packages.",
           "198.51.100.7 is the attacker's staging host that CORP-WS01 pulled the tool from.",
           "198.51.100.7 is the site's backup appliance, contacted nightly by CORP-WS01."]


def test_the_review_message_carries_both_count_lines_beside_two_same_object_groups(three):
    import core.execution_log as elog
    from core import claim_graph as cg
    root, _label = three
    for text in GROUPED:
        cg.add_claim(root, text, confidence="LIKELY", host="CORP-WS01")
    a = _query(elog.log, [], matched=58, scanned=212, matched_rows_all=212, untimed_rows=0,
               time_start="2031-03-04 10:00", time_end="2031-03-04 12:00")
    b = _query(elog.log, ["Code=K-17"], matched=37, scanned=212)
    ids = []
    for text, call in (("58 rows of the table fall inside the window.", a), ("The table holds 37 K-17 rows.", b)):
        nid = cg.add_claim(root, text, confidence="LIKELY", host="CORP-DC01")["node_id"]
        g = cg.load_graph(root)
        g["nodes"][nid]["analyst_call_ids"] = [call]
        cg.save_graph(root, g)
        ids.append(nid)
    _r, seen = _review("BLOCKERS: None")
    user = seen["user"]
    from core.same_object import SYNTH_HEAD
    block = user[user.index(SYNTH_HEAD):user.index(CS.HEAD)]
    assert "ip:203.0.113.40: " in block and "ip:198.51.100.7: " in block      # both groups, then the scopes
    assert user.index(CS.HEAD) < user.index("FINDINGS:\n")
    assert f"- {ids[0]} states 58: call {a}, rows matched inside the window (" in user
    assert f"- {ids[1]} states 37: call {b}, rows matched (where Code=K-17: 37 of 212 rows scanned matched)" in user
    claims = next(blk for blk in user.split("\n\n") if blk.startswith("CLAIMS ("))
    assert all(f"{i} (" in claims for i in ids)
    # A failed same-object block leaves the count scopes standing.
    from unittest.mock import patch

    import tools.reasoning as R
    with patch.object(R, "_same_object_text", side_effect=RuntimeError("no groups")):
        _r, seen = _review("BLOCKERS: None")
    assert SYNTH_HEAD not in seen["user"] and f"- {ids[1]} states 37: call {b}" in seen["user"]


def test_a_count_claim_claims_leaves_out_keeps_its_line_by_its_finding(three):
    """The review reads a claim CLAIMS has no room for in FINDINGS by its
    finding id: its count line names that id beside the claim's."""
    from unittest.mock import patch

    import core.execution_log as elog
    import tools.reasoning as R
    from core import claim_graph as cg
    from core import review_rulings as RR
    root, _label = three
    a = _query(elog.log, [], matched=58, scanned=212, matched_rows_all=212, untimed_rows=0,
               time_start="2031-03-04 10:00", time_end="2031-03-04 12:00")
    b = _query(elog.log, ["Code=K-17"], matched=37, scanned=212)
    ids, fids = [], []
    for text, call in (("58 K-17 rows of the table fall inside the window.", a), ("The table holds 37 K-17 rows.", b)):
        fids.append(elog.log.record_finding(text, "LIKELY", source="test", linked_call_id=call,
                                            input_call_ids=[call], host="CORP-DC01"))
        ids.append(cg.add_claim(root, text, confidence="LIKELY", host="CORP-DC01")["node_id"])
        g = cg.load_graph(root)
        g["nodes"][ids[-1]].update(analyst_call_ids=[call], source_finding_call_id=fids[-1])
        cg.save_graph(root, g)
    rows = RR.claim_rows(cg.load_graph(root))
    bound = next(n for n in range(50, 3000, 10) if len(RR.claims_block(rows, n, set(), [])[1]) == 1)
    real = R._synth_bound
    with patch.object(R, "_synth_bound", lambda k: bound if k == "claims" else real(k)):
        _r, seen = _review("BLOCKERS: None")
    user = seen["user"]
    claims = next(blk for blk in user.split("\n\n") if blk.startswith("CLAIMS ("))
    out = [i for i in ids if f"{i} (" not in claims]
    assert len(out) == 1, claims
    k = ids.index(out[0])
    assert f"- {out[0]} (finding {fids[k]}) states {(58, 37)[k]}: call {(a, b)[k]}, " in user
    kept = ids[1 - k]
    assert f"- {kept} states {(58, 37)[1 - k]}: " in user

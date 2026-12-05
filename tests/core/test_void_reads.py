"""What the report and the answer sheet say of a table call that filtered
or grouped on a column no row holds a value in, all read from the trace by
one function (core.evidence_items.void_reads): the scope row's clause, the
one code-made limitation, and the answer sheet's READS lines (the line of a
work item whose target is or holds the table, and a line of its own for a
call a shown belief cites). Invented fixtures only (CORP-FW01, jane.doe,
10.0.0.x, 203.0.113.x, dates in 2031); no model is called."""
from __future__ import annotations

import pytest

from core import answer_synthesis as A
from core import coverage_ledger as cl
from core import evidence_items as ei
from core import middleware
from tests.core.test_answer_compose import LEX, _graph, _node
from tools.tabular import table_pivot, table_query

NAMES = ["num", "date", "time", "src", "action", "dst", "service", "proto", "rule", "user", "bytes", "info"]
QUESTION = "Which hosts connected to 203.0.113.9 through CORP-FW01?"


def _fn(tool):
    return getattr(tool, "fn", tool)


@pytest.fixture
def case(tmp_path, monkeypatch):
    """A case with a one-line firewall export (five fields under twelve
    names), a folder holding a table with an empty column, and a live trace."""
    import core.execution_log as elog
    d = tmp_path / "case"
    for sub in (".atlas", "analysis", "evidence/logs"):
        (d / sub).mkdir(parents=True)
    body = []
    for n in range(60):
        body += [str(n + 1), "4Feb2031", f"10:{n:02d}:01", f"10.0.0.{n % 5 + 1}", "accept"]
    (d / "evidence" / "fw.log").write_text(";".join(NAMES + body) + "\n", encoding="utf-8")
    (d / "evidence" / "logs" / "proxy.csv").write_text(
        "time,src,dst,user\n" + "".join(f"2031-02-04 10:{i:02d}:00,10.0.0.{i % 5 + 1},,-\n" for i in range(30)),
        encoding="utf-8")
    (d / "evidence" / "logs" / "other.csv").write_text("time,src\n2031-02-04 10:00:00,10.0.0.1\n", encoding="utf-8")
    cl.build_coverage_ledger(d)
    elog.log.configure("CASE-A", str(d / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr(elog.log, "case_dir", lambda: str(d))
    return d


def _call(case, tool, rel, **kw):
    """The tool run for real and stamped as the middleware stamps a call."""
    import core.execution_log as elog
    before = len(elog.log._entries)
    result = _fn(tool)(str(case / rel), **kw)
    assert result["success"], result
    name = "table_table_query" if tool is table_query else "table_table_pivot"
    middleware._trace_success_baseline(name, 0.1, before, result=result, args={"path": rel, **kw})
    entry = elog.log._entries[-1]
    cl.observe_tool_paths(case, tool_name=name, cmd_or_args=entry.get("args") or "", success=True,
                          result_text='{"success": true, "_atlas_call_id": %d}' % entry["call_id"])
    return entry["call_id"], result


def test_the_trace_names_the_table_its_columns_and_the_calls(case):
    first, zero = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    assert zero["matched_rows"] == 0 and zero["valid_zero"] is False
    second, _ = _call(case, table_pivot, "evidence/fw.log", group_by=["src"], where=["dst=203.0.113.9", "user=x"])
    third, _ = _call(case, table_query, "evidence/logs/proxy.csv", where=["user=jane.doe"])
    _call(case, table_query, "evidence/fw.log", where=["action=drop"])            # a filled column: no fact
    tables, cut = ei.void_reads(case)
    assert tables == {"evidence/fw.log": {"dst": [first, second], "user": [second]},
                      "evidence/logs/proxy.csv": {"user": [third]}} and cut == {}
    assert ei.void_under(tables, "evidence/logs", case) == ["evidence/logs/proxy.csv"]
    assert ei.void_under(tables, "evidence/FW.log", case) == ["evidence/fw.log"]
    assert ei.void_under(tables, "", case) == []
    # A target is named as the stamp is: inside the case relative, outside it (a mount path) as written.
    assert ei.void_under(tables, str(case / "evidence" / "logs"), case) == ["evidence/logs/proxy.csv"]
    mounted = {"/mnt/CORP-WS01/Users/jane.doe/a.csv": {"dst": [first]}}
    assert ei.void_under(mounted, "/mnt/CORP-WS01/Users/", case) == ["/mnt/CORP-WS01/Users/jane.doe/a.csv"]


def test_a_stack_stamp_and_a_cut_one_are_read_as_they_stand(case):
    entries = [
        {"type": "tool_call", "call_id": 5, "success": True,
         "result_meta": {"void_sources": {"evidence/logs/proxy.csv": ["dst"], str(case / "evidence" / "fw.log"): ["dst"]},
                         "void_sources_cut": 3}},
        {"type": "tool_call", "call_id": 6, "success": False, "result_meta": {"void_sources": {"x.csv": ["a"]}}},
        {"type": "tool_call", "call_id": 7, "success": True, "result_meta": {"matched_rows": 0}},
    ]
    tables, cut = ei.void_reads(case, entries)
    assert tables == {"evidence/logs/proxy.csv": {"dst": [5]}, "evidence/fw.log": {"dst": [5]}} and cut == {5: 3}
    assert ei.void_reads(None) == ({}, {})


def test_the_scope_row_and_the_limitation_say_it_once_each(case):
    from core.investigation_exit import open_limit_lines
    assert ei.void_limit_line(case) == ""
    before = ei.report_lines(case, [], "en")
    first, _ = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    second, _ = _call(case, table_query, "evidence/logs/proxy.csv", where=["user=jane.doe"])
    en = ei.report_lines(case, [], "en")
    assert len(en) == len(before)
    row = next(x for x in en if "`evidence/fw.log`" in x)
    assert f"; no row holds a value in column dst (call {first}) |" in row
    folder = next(x for x in en if "`evidence/logs`" in x)
    assert f"; no row of evidence/logs/proxy.csv holds a value in column user (call {second}) |" in folder
    de = next(x for x in ei.report_lines(case, [], "de") if "`evidence/fw.log`" in x)
    assert f"; keine Zeile enthält einen Wert in Spalte dst (Aufruf {first}) |" in de
    limits = [ln for ln in open_limit_lines(case) if ln.startswith("Columns no row holds a value in")]
    assert limits == [
        "Columns no row holds a value in, so a search or a count on them is no evidence, for or against "
        f'(2 table(s)): "evidence/fw.log": "dst" (call {first}); "evidence/logs/proxy.csv": "user" (call {second})']


def test_a_header_holding_a_pipe_or_a_line_break_stays_one_cell_of_one_row(case):
    entries = [{"type": "tool_call", "call_id": 9, "success": True,
                "result_meta": {"void_sources": {"evidence/fw.log": ["a|b", "c\nd"]}}}]
    tables, _cut = ei.void_reads(case, entries)
    clause = ei._void_clause("evidence/fw.log", ["evidence/fw.log"], tables, ei._tx("en"))
    assert clause == "; no row holds a value in column a\\|b, c\\nd (call 9)" and "\n" not in clause
    assert ei.void_phrase("evidence/fw.log", tables["evidence/fw.log"]) == \
        'no row of "evidence/fw.log" holds a value in column "a|b", "c\\nd" (call 9)'


# ── the answer sheet ──────────────────────────────────────────────────────

def _task(**over):
    return {"id": "task-0001", "text": QUESTION, "status": "answered", "related_claim_ids": ["C0001"],
            "parts": [], **over}


def _belief(*calls):
    return _node("C0001", "The CORP-FW01 export shows no connection to 203.0.113.9.", host="CORP-FW01",
                 evidence=[{"artifact": "trace_call", "locator": f"call_id={c}", "call_id": c} for c in calls])


def _work_item(case, path, status="resolved"):
    import core.execution_log as elog
    from core.work_order import add_work_item
    item = add_work_item(elog.log, "plan", ["task-0001"], "table.table_query", {"host": "CORP-FW01", "path": path},
                         "read the firewall export", case_dir=str(case))
    item["status"] = status
    return item


def test_the_line_of_an_item_that_targets_the_table_ends_with_the_fact(case, monkeypatch):
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    cid, _ = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    failed = _work_item(case, "evidence/logs/other.csv", status="failed")
    plain = _work_item(case, "evidence/logs/other2.csv")
    item = _work_item(case, "evidence/fw.log")
    sheet = A.answer_sheet(_task(), _graph(_belief(cid)), [], case_dir=case)
    reads = sheet["reads"]
    assert [r["id"] for r in reads] == [f"w{failed['call_id']}", f"w{item['call_id']}", f"w{plain['call_id']}"]
    assert reads[1]["text"].endswith(f'; no row of "evidence/fw.log" holds a value in column "dst" (call {cid})')
    assert "holds a value" not in reads[0]["text"] + reads[2]["text"]            # the naming item only
    assert f"- w{item['call_id']} " in sheet["text"] and A.COMPOSE_PARTLESS_READS_RULE.split("\n")[1].strip() \
        in A.compose_prompt(sheet)
    # A question whose items do not name the table and whose beliefs cite no such call: nothing.
    other = A.answer_sheet(_task(id="task-0002", related_claim_ids=[]), _graph(_node("C0002", "x")), [],
                           case_dir=case)
    assert not [r for r in other["reads"] if "holds a value" in r["text"]]


@pytest.mark.parametrize("work_order", ["1", "0"])
def test_a_belief_that_cites_the_call_brings_the_fact_onto_a_sheet_with_no_such_item(case, monkeypatch, work_order):
    """The work items of the question name no table (or it has none), so no
    item line can carry the fact: the call the belief cites gets a line of
    its own, and a sentence that states the limitation citing it passes."""
    monkeypatch.setenv("ATLAS_WORK_ORDER", work_order)
    cid, _ = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    clean, _ = _call(case, table_query, "evidence/fw.log", where=["action=drop"])
    graph = _graph(_belief(cid, clean))
    sheet = A.answer_sheet(_task(), graph, [], case_dir=case)
    line = {"id": f"w{cid}", "text": f'no row of "evidence/fw.log" holds a value in column "dst" (call {cid})'}
    assert sheet["reads"] == [line] and f"- w{cid} {line['text']}" in sheet["text"]
    assert "or that a column holds no value" in A.compose_prompt(sheet)
    lex = LEX | {"corp-fw01"}
    said = A.parse_composed(f"No row of evidence/fw.log holds a value in column dst, so the search of that export "
                            f"is no evidence about connections to 203.0.113.9 [w{cid}].")
    results, _unaddressed = A.check_composed(said, sheet, graph, lex)
    assert results[0]["ok"], results[0]["reasons"]
    # The belief no longer cites the call: the line goes, and the fingerprint moves with it.
    without = A.answer_sheet(_task(), _graph(_belief(clean)), [], case_dir=case)
    assert without["reads"] == []
    assert A.sheet_fingerprint(sheet, graph) != A.sheet_fingerprint(without, _graph(_belief(clean)))


def test_the_reads_rule_names_the_fact_in_both_variants():
    for rule in (A.COMPOSE_READS_RULE, A.COMPOSE_PARTLESS_READS_RULE):
        assert rule.startswith("10. READS lines are the work order's reads for this question.")
        assert "or was never read, or that a column holds no value, cite the line" in rule
    assert "like a part" in A.COMPOSE_READS_RULE and "part" not in A.COMPOSE_PARTLESS_READS_RULE
    assert A.COMPOSE_PROMPT_VERSION == "c2-7"


# ── the belief that rests on such a read ─────────────────────────────────

def _header(sheet, cid="C0001"):
    return next(ln for ln in sheet["text"].splitlines() if ln.startswith(f"[{cid}]"))


@pytest.mark.parametrize("item", [False, True])
def test_a_belief_citing_the_call_is_flagged_with_the_line_that_says_it(case, monkeypatch, item):
    """The header of a belief citing a void call names the READS line that
    carries the fact: the call's own line, or the line of the item whose
    target is the table. The READS rule then ends with the tail; a sheet
    with no flag keeps its rules as they were."""
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    cid, _ = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    clean, _ = _call(case, table_query, "evidence/fw.log", where=["action=drop"])
    line = f"w{_work_item(case, 'evidence/fw.log')['call_id']}" if item else f"w{cid}"
    graph = _graph(_belief(cid, clean))
    sheet = A.answer_sheet(_task(), graph, [], case_dir=case)
    assert [r["id"] for r in sheet["reads"]] == [line]
    assert sheet["void_flags"] == {"C0001": f"cites a read of a column with no value [{line}]"}
    assert _header(sheet).endswith(f"linked; cites a read of a column with no value [{line}]")
    prompt = A.compose_prompt(sheet)
    assert (A.COMPOSE_PARTLESS_READS_RULE + A.COMPOSE_VOID_TAIL).split(" ", 1)[1] in prompt    # numbered on
    full = dict(sheet, shown_parts=[{"id": "p1", "text": "x"}, {"id": "p2", "text": "y"}])
    assert A.COMPOSE_READS_RULE + A.COMPOSE_VOID_TAIL in A.compose_prompt(full)
    # The lead the tail asks for: the line alone, printed as not established.
    lead = A.parse_composed(f"The reads cannot show whether a host connected to 203.0.113.9 through CORP-FW01: "
                            f"no row of evidence/fw.log holds a value in column dst [{line}].")
    results, _open = A.check_composed(lead, sheet, graph, LEX | {"corp-fw01"})
    assert results[0]["ok"], results[0]["reasons"]
    assert A.composed_verdict(lead, sheet) == "Not established"
    # The belief cites only the clean call: no flag, no tail.
    plain = A.answer_sheet(_task(), _graph(_belief(clean)), [], case_dir=case)
    assert plain["void_flags"] == {} and "cites a read" not in plain["text"]
    assert A.COMPOSE_VOID_TAIL not in A.compose_prompt(plain)
    if item:
        # The item line carries the table either way, so the reads are the
        # same; the flag alone moves the fingerprint.
        assert plain["reads"] == sheet["reads"]
        assert A.sheet_fingerprint(sheet, graph) != A.sheet_fingerprint(plain, _graph(_belief(clean)))


def test_a_flag_names_only_lines_the_sheet_shows(case, monkeypatch):
    """A void item cut by the bound on the READS lines gives no flag that
    points at it."""
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    monkeypatch.setattr(A, "_READS_SHOWN", 1)
    cid, _ = _call(case, table_query, "evidence/fw.log", where=["dst=203.0.113.9"])
    _work_item(case, "evidence/logs/other.csv", status="failed")
    _work_item(case, "evidence/fw.log")
    sheet = A.answer_sheet(_task(), _graph(_belief(cid)), [], case_dir=case)
    assert len([r for r in sheet["reads"] if r["id"]]) == 1 and sheet["void_flags"] == {}

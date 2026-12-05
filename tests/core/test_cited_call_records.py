"""A cited call is read from its saved result, as records (the reader the
citation check uses), never from the search index's character windows:
what the report quotes, what it labels, and what its timeline cells hold.

Fixtures written here from scratch: CORP-WS01 / CORP-FS01, jane.doe,
203.0.113.x, dates in 2031."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from core.evidence_resolver import (
    format_evidence_markdown,
    resolve_claim_evidence,
    resolve_nodes_evidence,
)
from tests._edition import DEVTOOLS_SHIPPED, NO_DEVTOOLS

MINUTE = "2031-05-17 13:42"


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "case"
    for sub in ("analysis/tool-output", "analysis/ws01", "reports", ".atlas", "evidence/ws01"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID**: CASE-A\n", encoding="utf-8")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/ws01", "kind": "folder"}], "hosts": ["CORP-WS01", "CORP-FS01"]}))
    (root / "evidence" / "ws01" / "sec.log").write_text("x")
    from core import provenance
    from core.evidence_resolver import _CALL_ROWS, _TRACE_CALLS
    provenance.reset_cache()
    _CALL_ROWS.clear()
    _TRACE_CALLS.clear()
    return root


def _call(case: Path, cid: int, payload, *, tool="table_table_query", path="analysis/ws01/sec.csv", spill="",
          text=None, cmd=None, **more):
    """One trace entry: a table tool's JSON result (kept whole in a spill
    when ``spill`` names one, the excerpt its head), or ``text`` lines."""
    body = text if text is not None else json.dumps({"success": True, "path": path, **payload})
    entry = {"call_id": cid, "type": "tool_call", "cmd": cmd or f"<py>:{tool}", "success": True,
             "args": json.dumps({"path": path}), "evidence_ref": path, "stdout_excerpt": body[:4000], **more}
    if cmd is None:
        entry["mcp_tool"] = tool
    if spill:
        entry["stdout_file"] = spill
        where = case / "analysis" / "tool-output" / Path(spill).name
        where.write_text(body, encoding="utf-8")
        entry["truncated"] = True
    if not (case / path).exists():
        (case / path).parent.mkdir(parents=True, exist_ok=True)
        (case / path).write_text("x")
    return entry


def _trace(case: Path, *entries):
    (case / "analysis" / "CASE-A_trace.json").write_text(json.dumps({"entries": list(entries)}), encoding="utf-8")


def _node(statement, calls, host="CORP-WS01", nid="C0001"):
    return {"id": nid, "finding_id": "F-" + nid[-3:], "kind": "claim", "statement": statement, "host": host,
            "confidence": "LIKELY", "input_call_ids": list(calls)}


def _rows(n, *, at=None, value="203.0.113.9", pad=200):
    rows = [{"_sheet": "-", "_row": i + 1, "TimeCreated": f"2031-05-17 0{i % 9}:{i % 60:02d}:00", "EventId": 5156,
             "Computer": "CORP-WS01", "Message": f"flow {i} " + "p" * pad} for i in range(n)]
    for i in ([at] if isinstance(at, int) else at or []):
        rows[i].update(TimeCreated=f"{MINUTE}:07", Message="p" * pad + f" outbound to {value}")
    return rows


CLAIM = f"CORP-WS01 connected to 203.0.113.9 at {MINUTE}"


def test_a_long_one_line_result_gives_whole_records_with_their_columns(case):
    """A result of 700 KB on one line: the report quotes the record that
    shows the claim, with its column names, its row, its time column and
    the table the call read; never the envelope's head, the spill's name
    or a record cut in the middle. Its end past the read bound is said."""
    spill = str(case / "analysis" / "tool-output" / "q1.stdout")
    entry = _call(case, 7, {"rows": _rows(2600, at=6)}, spill=spill)
    assert len((case / "analysis" / "tool-output" / "q1.stdout").read_text()) > 700_000
    _trace(case, entry)
    pack = resolve_claim_evidence(case, _node(CLAIM, [7]))
    assert [(e.record, e.provenance, e.source, e.timestamp, e.time_label, e.host) for e in pack.events] == [
        ("row 7", "direct", "analysis/ws01/sec.csv", f"{MINUTE}:07", "TimeCreated", "CORP-WS01")]
    text = pack.events[0].text
    assert text.startswith("Message=") and "outbound to 203.0.113.9" in text and "EventId=5156" in text
    assert '{"success"' not in text and "q1.stdout" not in format_evidence_markdown(pack)
    assert len(pack.call_notes) == 1 and pack.call_notes[0].startswith("call 7: records after its first ")
    shown = format_evidence_markdown(pack, known_hosts=["CORP-WS01"], case_dir=case)
    assert f"row 7 · TimeCreated {MINUTE}:07" in shown and "outbound to 203.0.113.9" in shown
    assert "- call 7: records after its first " in shown


def test_a_value_at_the_end_of_a_long_cell_is_in_the_quote(case):
    _trace(case, _call(case, 7, {"rows": _rows(3, at=1, pad=900)}))
    pack = resolve_claim_evidence(case, _node(CLAIM, [7]))
    shown = format_evidence_markdown(pack, known_hosts=["CORP-WS01"], case_dir=case)
    assert "outbound to 203.0.113.9" in shown and " … " in pack.events[0].text and len(pack.events[0].text) < 700


def test_the_time_label_names_the_column_the_moment_was_read_from(case):
    row = {"_sheet": "-", "_row": 41, "EntryNumber": 88, "FileName": "tool.exe", "ParentPath": ".\\Users\\jane.doe",
           "Created0x10": "2031-05-17 13:42:07.1234567", "LastModified0x10": "2031-04-01 08:00:00.0000000"}
    _trace(case, _call(case, 7, {"rows": [row]}, path="analysis/ws01/mft.csv"))
    pack = resolve_claim_evidence(case, _node(f"tool.exe was created on CORP-WS01 at {MINUTE}", [7]))
    assert [(e.time_label, e.timestamp, e.record) for e in pack.events] == [("Created0x10", f"{MINUTE}:07", "row 41")]
    assert f"row 41 · Created0x10 {MINUTE}:07" in format_evidence_markdown(pack, known_hosts=["CORP-WS01"], case_dir=case)


def test_records_past_the_per_call_bound_are_counted_not_listed(case):
    """Thirty records hold the claim's address and none shows the claim
    (its minute is in no row): twenty-four are listed as correlated, in
    the result's order, and the rest counted. Holding a value binds nothing."""
    _trace(case, _call(case, 7, {"rows": _rows(30, at=range(30))},
                       spill=str(case / "analysis" / "tool-output" / "q4.stdout")))
    pack = resolve_claim_evidence(case, _node("CORP-WS01 connected to 203.0.113.9 at 2031-05-18 10:00", [7]))
    assert [e.record for e in pack.events] == [f"row {i}" for i in range(1, 25)]
    assert {e.provenance for e in pack.events} == {"correlated"} and pack.selection_mode == "correlated"
    assert pack.call_notes == ["6 more records of call 7 hold the values"]
    assert "- 6 more records of call 7 hold the values" in format_evidence_markdown(pack)


def test_a_call_that_printed_no_record_of_the_claim_gives_a_note_and_no_row(case):
    _trace(case, _call(case, 7, {"rows": _rows(5)}))
    pack = resolve_claim_evidence(case, _node(CLAIM, [7]))
    assert pack.events == [] and pack.cited_calls == [7]
    assert pack.call_notes == [
        f"call 7: Atlas's row check finds no value it looked for (203.0.113.9, {MINUTE}) in its 5 records"]
    _trace(case, _call(case, 8, {"rows": []}))
    assert resolve_claim_evidence(case, _node(CLAIM, [8])).call_notes == ["call 8 printed no record"]


NOTES = "\n".join(["weekly tasks", "sync-tool --push weekly", "call the vendor",
                   "Export-Inventory -Depth 3 -Out D:\\Stage\\inv.csv", "archive old mail"])
HELD_NOTE = ("The records below hold a value, a name or quoted text of this claim but do not show the claim as "
             "Atlas's row check reads it; they are labelled *correlated* and are not direct supporting evidence.")
NOT_READ = "(in part, inside a longer value or in another field)"


def _read(case, text=NOTES, name="todo.txt"):
    return _call(case, 7, None, text=text, cmd=f"cat evidence/ws01/{name}", path=f"evidence/ws01/{name}")


def test_a_call_cited_for_a_files_content_lists_the_lines_the_claim_quotes(case):
    """The claim's typed values (an account, a path elsewhere) stand in no
    line of the file the call printed; its quotation and an identifier
    name do. The lines holding them are listed, the quoted one first,
    labelled correlated, and no line says the call printed nothing of the
    claim."""
    _trace(case, _read(case))
    claim = ('The notes of CORP\\jane.doe under C:\\Users\\jane.doe\\Documents\\plan.txt on CORP-WS01 hold '
             '"Export-Inventory -Depth 3" and a sync-tool line')
    pack = resolve_claim_evidence(case, _node(claim, [7]))
    assert [(e.text, e.provenance) for e in pack.events] == [
        ("Export-Inventory -Depth 3 -Out D:\\Stage\\inv.csv", "correlated"), ("sync-tool --push weekly", "correlated")]
    assert pack.call_notes == [] and pack.unresolved_note == HELD_NOTE
    shown = format_evidence_markdown(pack, compact=True)
    assert "(correlated)" in shown and "no record" not in shown and "same window" not in shown


NAMED = "sync-tool on CORP-WS01 connected to 203.0.113.9 at 2031-05-18 10:00"


def _worded(n, every, word="sync-tool tick"):
    rows = _rows(n)
    for i in every:
        rows[i]["Message"] = word
    return rows


def test_the_lines_that_hold_only_a_name_are_counted_past_the_bound_as_what_they_are(case):
    """A name a minority of the call's records print singles them out:
    they are listed up to the bound and the rest counted as what they hold."""
    _trace(case, _call(case, 7, {"rows": _worded(60, range(28))},
                       spill=str(case / "analysis" / "tool-output" / "q5.stdout")))
    pack = resolve_claim_evidence(case, _node(NAMED, [7]))
    assert len(pack.events) == 24 and {e.provenance for e in pack.events} == {"correlated"}
    assert pack.call_notes == ["4 more records of call 7 hold a name or quoted text of this claim"]


def test_a_name_most_records_of_a_call_print_lists_no_record(case):
    """A word of the claim that most of the call's records print is the
    output's own vocabulary: the records sharing only that word are counted
    in the call's line, which still names the values the row check found in
    none, and never says the word is absent. A record that holds the
    claim's quotation beside it stays listed."""
    _trace(case, _call(case, 7, {"rows": _worded(30, range(30))},
                       spill=str(case / "analysis" / "tool-output" / "q6.stdout")))
    pack = resolve_claim_evidence(case, _node(NAMED, [7]))
    assert pack.events == [] and pack.call_notes == [
        "call 7: Atlas's row check finds no value it looked for (203.0.113.9, 2031-05-18 10:00) in its 30 records; "
        "30 of its 30 records print sync-tool, a word of this claim that most records of this call print, and are "
        "not listed"]
    rows = _worded(30, range(30))
    rows[11]["Message"] = "sync-tool tick: push the weekly set"
    _trace(case, _call(case, 8, {"rows": rows}, spill=str(case / "analysis" / "tool-output" / "q7.stdout")))
    pack = resolve_claim_evidence(case, _node(NAMED + ', "push the weekly set"', [8]))
    assert [(e.record, e.provenance) for e in pack.events] == [("row 12", "correlated")]
    assert pack.call_notes == ["29 records of call 8 share only sync-tool with this claim, a word most of its "
                               "records print: not listed"]
    # A result whose end was not read gets no line about what none of its records holds; the count stays.
    _trace(case, _call(case, 9, {"rows": _worded(30, range(30), word="sync-tool tick " + "p" * 150)}))
    notes = resolve_claim_evidence(case, _node(NAMED, [9])).call_notes
    assert len(notes) == 2 and notes[0].startswith("call 9: records after its first ") and re.fullmatch(
        r"\d+ records of call 9 share only sync-tool with this claim, a word most of its records print: not listed",
        notes[1])


def test_a_few_records_that_all_print_a_name_are_listed(case):
    """A share says nothing of a short output: the lines of a small file
    can all name the tool the claim is about."""
    _trace(case, _read(case, text="sync-tool --push weekly\nsync-tool --verify\nsync-tool --clean"))
    pack = resolve_claim_evidence(case, _node(NAMED, [7]))
    assert [e.text for e in pack.events] == ["sync-tool --push weekly", "sync-tool --verify", "sync-tool --clean"]
    assert pack.call_notes == []


def test_a_call_the_citation_check_reads_no_record_from_gives_no_row(case):
    """An outside lookup echoes the value it was asked about, the run's own
    words restate the claim and a failed call's error text repeats the path
    it was given: none of it is a record of evidence, whatever it holds of
    the claim. Each kind gets one line that says what the call is."""
    look = _call(case, 7, {"results": [{"value": "203.0.113.9", "verdict": "malicious", "seen": f"{MINUTE}:07"}]},
                 tool="enrich_ip")
    own = _call(case, 8, {"rows": [{"note": CLAIM}]}, tool="correlate_timeline")
    failed = [_call(case, cid, None, text=f"Error: no flow to 203.0.113.9 at {MINUTE} in evidence/ws01/sec.log",
                    cmd="grep 203.0.113.9 evidence/ws01/sec.log", path="evidence/ws01/sec.log", success=False)
              for cid in (9, 10)]
    _trace(case, look, own, *failed)
    pack = resolve_claim_evidence(case, _node(CLAIM, [7, 8, 9, 10]))
    assert pack.events == [] and pack.cited_calls == [7, 8, 9, 10] and pack.call_notes == [
        "call 7: a lookup at an outside source, which says what that source knows about a value, not that the "
        "evidence holds it; its output is not listed",
        "call 8: Atlas's own words (its notes, records and bookkeeping), not evidence; its output is not listed",
        "calls 9 and 10 failed; their output is not read as records"]
    # The citation check reads the same calls and no other: nothing of them shows the claim.
    from tools._gates.citation_support import citation_result
    assert citation_result(CLAIM, [look, own, *failed], [], "CORP-WS01", [look, own, *failed],
                           hosts=["CORP-WS01"], case_dir=str(case))["records"] == []
    # An evidence call beside them is read as before.
    _trace(case, look, own, *failed, _call(case, 11, {"rows": _rows(3, at=1)}))
    pack = resolve_claim_evidence(case, _node(CLAIM, [7, 8, 9, 10, 11]))
    assert [(e.call_id, e.record, e.provenance) for e in pack.events] == [(11, "row 2", "direct")]
    assert len(pack.call_notes) == 3


def test_an_account_printed_in_two_fields_is_not_said_to_be_absent(case):
    """The row test reads an account as one written value; a logon record
    prints the user and the domain in two fields. The line says the record
    prints the account where the row check does not read it."""
    row = {"_sheet": "-", "_row": 1, "TimeCreated": "2031-05-18 09:00:00", "EventId": 4624,
           "TargetUserName": "jane.doe", "TargetDomainName": "CORP", "Computer": "CORP-WS01"}
    _trace(case, _call(case, 7, {"rows": [row]}))
    pack = resolve_claim_evidence(case, _node("CORP\\jane.doe logged on to CORP-WS01 at 2031-05-18 10:00", [7]))
    assert pack.events == [] and pack.call_notes == [
        f"call 7: its one record prints corp\\jane.doe only where Atlas's row check does not read it {NOT_READ}; "
        "Atlas's row check finds no other value it looked for (2031-05-18 10:00)"]


def test_a_record_holding_a_typed_value_keeps_the_names_out(case):
    """A call with a record that holds the claim's address lists that one;
    its records that share only an identifier name with the claim are not
    listed beside it."""
    rows = _rows(4, at=2)
    rows[1]["Message"] = "sync-tool started"
    _trace(case, _call(case, 7, {"rows": rows}))
    pack = resolve_claim_evidence(case, _node("sync-tool on CORP-WS01 connected to 203.0.113.9 at 2031-05-18 10:00", [7]))
    assert [(e.record, e.provenance) for e in pack.events] == [("row 3", "correlated")] and pack.call_notes == []


def test_a_value_is_looked_for_by_its_types_rule_not_as_a_substring(case):
    """An account is one account in any written form (the claim's entity is
    kept with a forward slash, the row prints a backslash), and a longer
    address that starts with the claim's is another address."""
    rows = _rows(4)
    rows[1]["Message"] = "note for jane.doe"
    rows[2]["Message"] = "logon of CORP\\jane.doe"
    _trace(case, _call(case, 7, {"rows": rows}))
    pack = resolve_claim_evidence(case, _node("CORP\\jane.doe logged on to CORP-WS01 at 2031-05-18 10:00", [7]))
    assert [(e.record, e.provenance) for e in pack.events] == [("row 3", "correlated")] and pack.call_notes == []
    _trace(case, _call(case, 8, {"rows": _rows(4, at=2, value="203.0.113.90")}))
    pack = resolve_claim_evidence(case, _node("CORP-WS01 connected to 203.0.113.9 at 2031-05-18 10:00", [8]))
    assert pack.events == [] and pack.call_notes == [
        f"call 8: 1 of its 4 records prints 203.0.113.9 only where Atlas's row check does not read it {NOT_READ}; "
        "Atlas's row check finds no other value it looked for (2031-05-18 10:00)"]


def test_a_text_the_output_prints_is_never_said_to_be_absent(case):
    """The type's rule holds a domain in no row that prints only a host
    name under it, and an event id in no row that prints the number
    elsewhere. The note says where the text stands; "holds no value" is
    kept for a call whose records print none of the texts looked for."""
    lines = ["GET http://www.example.com/a/setup.bin", "GET http://files.example.com/b", "idle"]
    _trace(case, _call(case, 7, None, text="\n".join(lines), cmd="cat evidence/ws01/web.log",
                       path="evidence/ws01/web.log"))
    pack = resolve_claim_evidence(case, _node("CORP-WS01 fetched setup.exe from example.com", [7]))
    assert pack.events == [] and pack.call_notes == [
        f"call 7: 2 of its 3 records print example.com only where Atlas's row check does not read it {NOT_READ}; "
        "Atlas's row check finds no other value it looked for (setup.exe)"]
    _trace(case, _call(case, 8, None, text="pid 4625 exited", cmd="cat evidence/ws01/web.log",
                       path="evidence/ws01/web.log"))
    pack = resolve_claim_evidence(case, _node("Event 4625 on CORP-WS01 shows a failed logon", [8]))
    assert pack.call_notes == [
        f"call 8: its one record prints 4625 only where Atlas's row check does not read it {NOT_READ}"]


def test_calls_asked_for_the_same_values_share_one_note(case):
    """A claim that cites many calls gets one line per test, not the list
    of values once per call: the calls that hold none of the same values,
    the calls that printed nothing, and the call whose output is a tool
    banner each read as what they are."""
    _trace(case, _call(case, 7, {"rows": _rows(5)}), _call(case, 8, {"rows": []}), _call(case, 9, {"rows": _rows(2)}),
           _call(case, 10, None, text="Hayabusa version 9.9.9", cmd="hayabusa evidence/ws01/sec.log",
                 path="evidence/ws01/sec.log"),
           _call(case, 11, {"rows": []}))
    pack = resolve_claim_evidence(case, _node(CLAIM, [7, 8, 9, 10, 11]))
    assert pack.events == [] and pack.call_notes == [
        f"calls 7 and 9: Atlas's row check finds no value it looked for (203.0.113.9, {MINUTE}) in their 7 records",
        "calls 8 and 11 printed no record",
        "call 10: its output holds no record of evidence"]


def test_the_note_names_the_file_the_call_read_apart_from_what_was_looked_for(case):
    """The file a call was asked to read is its source, held by no record
    of it: the note says so and lists the other values, or says that there
    was nothing else to look for."""
    _trace(case, _read(case))
    pack = resolve_claim_evidence(case, _node("todo.txt of CORP\\jane.doe on CORP-WS01 lists a wire transfer", [7]))
    assert pack.events == [] and pack.call_notes == [
        "call 7: Atlas's row check finds no value it looked for (corp\\jane.doe) in its 5 records; todo.txt, which "
        "the claim names, is the file this call read"]
    pack = resolve_claim_evidence(case, _node("todo.txt on CORP-WS01 lists a wire transfer", [7]))
    assert pack.call_notes == ["call 7: todo.txt, which the claim names, is the file this call read; the claim "
                               "names no other value to look for in its records"]


def test_the_note_lists_at_most_six_values_and_counts_the_rest(case):
    from core.evidence_resolver import _none_held

    def key(looked, read=(), inside=(), common=(), state="rows"):
        return (state, tuple(looked), tuple(read), tuple(inside), tuple(common))

    assert _none_held(key("a"), [(7, 1, 0, 0)]) == (
        "call 7: Atlas's row check finds no value it looked for (a) in its one record")
    assert _none_held(key("abcdefgh"), [(7, 9, 0, 0)]).endswith("(a, b, c, d, e, f and 2 more) in its 9 records")
    # The count is of records that print any of the values, and says so.
    assert _none_held(key("ab", inside="ab"), [(7, 2, 1, 0), (8, 3, 2, 0), (9, 1, 0, 0)]) == (
        "calls 7, 8 and 9: 3 of their 6 records print one or more of a, b only where Atlas's row check does not "
        f"read them {NOT_READ}")
    assert _none_held(key("", read=["x.txt"]), [(7, 2, 0, 0), (8, 1, 0, 0)]) == (
        "calls 7 and 8: x.txt, which the claim names, is the file these calls read; the claim names no other value "
        "to look for in their records")


def test_without_a_row_test_the_note_lists_the_identifiers_looked_for(case, monkeypatch):
    monkeypatch.setenv("ATLAS_CITATION_ROWS", "0")
    _trace(case, _call(case, 7, {"rows": _rows(3)}))
    pack = resolve_claim_evidence(case, _node("CORP-WS01 connected to 203.0.113.9 on 2031-06-01", [7]))
    assert pack.events == [] and len(pack.call_notes) == 1
    assert pack.call_notes[0].startswith("call 7: Atlas's text search finds no value it looked for (")
    assert "203.0.113.9" in pack.call_notes[0] and "2031-06-01" in pack.call_notes[0]
    assert pack.call_notes[0].endswith(" in its 3 records")


def test_a_name_that_spells_a_typed_value_is_not_a_second_value():
    from tools._gates.citation_support import claim_terms, claim_values
    claim = 'CORP\\jane.doe kept C:\\Users\\jane.doe\\Documents\\plan.txt and ran sync-tool, "push the weekly set"'
    typed, said = claim_values(claim, claim_terms(claim, ["CORP-WS01"], host="CORP-WS01"))
    assert "account:corp/jane.doe" in typed and "file:plan.txt" in typed
    assert said == ["name:sync-tool", "quote:push the weekly set"]


def test_a_copied_case_quotes_from_the_spill_beside_its_trace(case):
    entry = _call(case, 7, {"rows": _rows(60, at=44)}, spill="/gone/CASE-A/analysis/tool-output/q2.stdout")
    assert '"_row": 45' not in entry["stdout_excerpt"]            # the record is only in the spill
    _trace(case, entry)
    pack = resolve_claim_evidence(case, _node(CLAIM, [7]))
    assert [e.record for e in pack.events if e.provenance == "direct"] == ["row 45"]


def test_a_text_line_takes_the_one_host_the_call_read(case):
    """A line of text names no column: its host is the one behind what the
    call read, before any host its words mention."""
    line = f"{MINUTE}:07 ALLOW TCP 10.0.0.5 203.0.113.9 seen by CORP-FS01 relay"
    _trace(case, _call(case, 7, None, text=line + "\nother line\n", cmd="grep 203.0.113.9 evidence/ws01/sec.log",
                       path="evidence/ws01/sec.log"))
    node = {**_node(CLAIM, [7]), "call_hosts": {"7": ["CORP-WS01"]}}
    pack = resolve_claim_evidence(case, node)
    assert [(e.text, e.host, e.record, e.line) for e in pack.events] == [(line, "CORP-WS01", "", 1)]


def test_the_citation_check_still_sees_a_value_in_the_cut_end_and_no_reader_shows_it_as_a_record(case):
    """A result cut inside the record that shows the claim: the row test
    finds the values in the cut end as before (one row of text), and the
    report quotes it marked as cut, with no field read out of it."""
    from tools._gates.citation_support import citation_supports
    rows = _rows(3) + [{"_sheet": "-", "_row": 4, "TimeCreated": f"{MINUTE}:07", "Computer": "CORP-WS01",
                        "Message": "outbound to 203.0.113.9 " + "q" * 5000}]
    entry = _call(case, 7, {"rows": rows})
    assert entry["stdout_excerpt"].endswith("q") and len(entry["stdout_excerpt"]) == 4000
    _trace(case, entry)
    assert citation_supports(CLAIM, [entry], tool_calls=[entry], hosts=["CORP-WS01"]) is True
    pack = resolve_claim_evidence(case, _node(CLAIM, [7]))
    assert len(pack.events) == 1 and pack.events[0].record == "" and pack.events[0].time_label == ""
    assert pack.events[0].text.startswith("[cut at the read bound, not a whole record] ")
    assert pack.call_notes == [f"call 7: records after its first 3 records not read (result of {len(entry['stdout_excerpt']):,} characters)"]


def test_a_text_that_only_opens_like_json_is_its_lines():
    from core.indicators import CutRow, _rows_of
    rows, _ = _rows_of({"cmd": "cat x"}, "[1149 / 0x047d] Remote Desktop Services\nsecond line")
    assert rows == ["[1149 / 0x047d] Remote Desktop Services", "second line"]
    assert not any(isinstance(r, CutRow) for r in rows)
    cut, _ = _rows_of({"cmd": "x"}, '{"success": true, "rows": [{"a": 1}, {"a": 2}, {"a": 3, "b": "cut he')
    assert cut[:2] == [{"a": 1}, {"a": 2}] and isinstance(cut[2], CutRow) and "cut he" in cut[2]
    whole, _ = _rows_of({"cmd": "x"}, '{"success": true, "rows": [{"a": 1}, {"a": 2}]}')
    assert whole == [{"a": 1}, {"a": 2}]


def test_the_decoded_rows_of_a_result_are_read_once_per_version(case, monkeypatch):
    from core import evidence_resolver as er
    from core import indicators
    spill = str(case / "analysis" / "tool-output" / "q3.stdout")
    _trace(case, _call(case, 7, {"rows": _rows(40, at=6)}, spill=spill))
    reads = []
    real = indicators._output_text
    monkeypatch.setattr(indicators, "_output_text", lambda entry, limit, root=None: reads.append(root) or real(entry, limit, root))
    entry = er._trace_calls(case)[7]
    first = er._call_rows(case, entry)
    assert er._call_rows(case, entry) is first and reads == [case]
    Path(spill).write_text(Path(spill).read_text() + " ")
    assert er._call_rows(case, entry) is not first


# -- the report's timeline cells -------------------------------------------

def _typed(**kw):
    base = {"text": "Message=outbound to 203.0.113.9 | EventId=5156", "source": "analysis/ws01/sec.csv", "line": 7,
            "call_id": 7, "provenance": "direct", "timestamp": f"{MINUTE}:07", "host": "CORP-WS01", "relevance": 3,
            "record": "row 7", "time_label": "TimeCreated", "user": "jane.doe",
            "event": "Message=outbound to 203.0.113.9 | EventId=5156"}
    return {**base, **kw}


def test_no_timeline_cell_is_filled_by_position():
    from core.report_assemble import _build_attack_timeline_rows
    line = {"text": f"{MINUTE}:07\tCORP-FS01\t2031-05-17 13:43:00\tlogon of jane.doe", "provenance": "direct",
            "source": "trace call_id=7", "line": 1, "call_id": 7, "relevance": 3, "host": ""}
    finding = {"id": "C1", "finding_id": "F-001", "statement": "x", "host": "CORP-WS01", "confidence": "LIKELY"}
    rows = _build_attack_timeline_rows([finding], {"C1": {"selection_mode": "exact", "events": [line]}},
                                       known_hosts=["CORP-WS01", "CORP-FS01"])
    assert [(r["timestamp"], r["host"], r["user"]) for r in rows] == [
        (f"{MINUTE}:07", "CORP-WS01 (finding)", "—")]
    assert rows[0]["event"].startswith(f"{MINUTE}:07 CORP-FS01")
    de = _build_attack_timeline_rows([finding], {"C1": {"selection_mode": "exact", "events": [line]}},
                                     known_hosts=["CORP-WS01", "CORP-FS01"], language="de")
    assert de[0]["host"] == "CORP-WS01 (Befund)"


def test_a_record_cited_by_two_findings_is_one_row_and_its_value_field_leads():
    from core.report_assemble import _build_attack_timeline_rows
    findings = [{"id": f"C{i}", "finding_id": f"F-00{i}", "statement": "x", "host": "CORP-FS01",
                 "confidence": "LIKELY"} for i in (1, 2)]
    packs = {f"C{i}": {"selection_mode": "exact", "events": [_typed()]} for i in (1, 2)}
    rows = _build_attack_timeline_rows(findings, packs, known_hosts=["CORP-WS01", "CORP-FS01"])
    assert [(r["finding"], r["host"], r["user"], r["timestamp"]) for r in rows] == [
        ("F-001, F-002", "CORP-WS01", "jane.doe", f"{MINUTE}:07")]
    assert rows[0]["event"].startswith("Message=outbound to 203.0.113.9") and "_record" not in rows[0]
    # A record whose time column is empty states no time: its text's first date is not its time.
    late = _typed(timestamp="", text="Note=seen 2031-01-01 00:00:00 | EventId=1")
    assert _build_attack_timeline_rows(findings[:1], {"C1": {"selection_mode": "exact", "events": [late]}}) == []


def test_readiness_counts_a_cited_call_and_not_the_analysts_own_text(case, monkeypatch):
    """A finding whose cited call holds no record of it (a status result)
    is still cited; one whose calls record_finding inferred (lineage, the
    analyst cited none) is not, and neither is one that rests only on the
    analyst's sentence, with no call and no record locator behind it."""
    from core import report_assemble as ra
    finding = {**_node(CLAIM, [7]), "analyst_call_ids": [7]}
    monkeypatch.setattr("core.finding_index.nodes_for_report", lambda *a, **k: [finding])
    monkeypatch.setattr("core.finding_index.ensure_finding_ids", lambda *a, **k: None)
    monkeypatch.setattr("core.report_projection.bind_claims_to_sections", lambda *a, **k: None)
    _trace(case, _call(case, 7, {"written": "analysis/ws01/out.bin", "bytes": 12}, tool="carve_extract"))
    ready = ra.attack_timeline_readiness(case)
    assert ready["ok"] is True and ready["timeline_row_count"] == 0 and ready["error"] == ""
    finding.pop("analyst_call_ids")
    ready = ra.attack_timeline_readiness(case)
    assert ready["ok"] is False and ready["timeline_row_count"] == 0
    assert ready["error"].startswith("Attack Timeline is empty")
    finding.update(input_call_ids=[], evidence=[{
        "artifact": "supporting_evidence",
        "locator": f"The firewall shows CORP-WS01 reaching 203.0.113.9 at {MINUTE}:07 on that day"}])
    ready = ra.attack_timeline_readiness(case)
    assert ready["ok"] is False and ready["timeline_row_count"] == 1
    assert ready["error"].startswith("No Attack Timeline row rests on a cited call")
    from core.investigation_exit import degraded_report_decision
    assert degraded_report_decision(ready)["action"] == "degraded_write"


def test_assembling_a_report_seeds_the_timeline_store_first(case, monkeypatch):
    """Every report-time resolution says a report is being assembled, and
    the timeline addon seeds its store then; switched off, nothing runs."""
    import csv
    with open(case / "analysis" / "sec_evtx.csv", "w", newline="") as fh:
        csv.writer(fh).writerows([["TimeCreated", "EventId", "Computer"], [f"{MINUTE}:07", "4624", "CORP-WS01"]])
    store = case / "reports" / ".timeline_build" / "events.jsonl"
    monkeypatch.setenv("ATLAS_PLUGINS_DISABLED", "timeline_builder")
    resolve_nodes_evidence(case, [])
    assert not store.exists()
    monkeypatch.delenv("ATLAS_PLUGINS_DISABLED")
    node = {**_node("A logon was recorded", []), "evidence": [
        {"artifact": "timeline", "locator": "x", "record_ref": f"{case}/analysis/sec_evtx.csv:1:4624"}]}
    packs = resolve_nodes_evidence(case, [node])
    assert store.is_file() and len(store.read_text().splitlines()) == 1
    assert [e["host"] for e in packs["C0001"]["events"]] == ["CORP-WS01"]


def test_a_mounted_table_is_named_as_the_store_names_it_by_any_spelling(case, tmp_path, monkeypatch):
    """A table read through a filesystem the access plan mounted is
    ``<image>::<path inside>`` in the store: a record reference written
    with the mount path finds its event, and a call over it names it so."""
    from core import provenance
    from core.evidence_resolver import _call_source, _find_timeline_by_record_ref
    mount = tmp_path / "mnt" / "vol1"
    (mount / "Logs").mkdir(parents=True)
    (mount / "Logs" / "sec.csv").write_text("x")
    monkeypatch.setattr(provenance, "plan_mounts", lambda root: [(str(mount.resolve()), "evidence/ws01.E01", 2048)])
    stored = [{"record_ref": "evidence/ws01.E01::Logs/sec.csv:4:4624", "facts": {}}]
    assert _find_timeline_by_record_ref(stored, f"{mount}/Logs/sec.csv:4:4624", case) is stored[0]
    assert _find_timeline_by_record_ref(stored, f"{mount}/Logs/sec.csv:5:4624", case) is None
    entry = {"call_id": 3, "type": "tool_call", "cmd": "<py>:table_table_query", "success": True,
             "args": json.dumps({"path": f"{mount}/Logs/sec.csv"})}
    assert _call_source(case, entry, "")[0] == "evidence/ws01.E01::Logs/sec.csv"
    assert _call_source(case, {**entry, "args": "{}"}, f"{mount}/Logs/sec.csv")[0] == "evidence/ws01.E01::Logs/sec.csv"


@pytest.mark.skipif(not DEVTOOLS_SHIPPED, reason=NO_DEVTOOLS)
def test_the_live_probe_grades_the_finding_block_as_printed_and_the_evaluators_request(monkeypatch, tmp_path):
    """devtools/validation/live_cited_record_probe.py, dry: the record reaches
    the report through the Evidence block code prints under the narrative
    (the section writer is asked for the narrative alone), and the request
    the finding evaluator sends shows record #7 of a result over the read
    bound, never the result's envelope."""
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("ATLAS_FINDING_AUTO_DOWNGRADE", "0")
    from devtools.validation import live_cited_record_probe as P
    block = P.projection(True)
    assert block["outcome"] == "pass", block
    # The heading and the narrative hold the address: the record line under
    # the Evidence heading has to, or the block fails.
    at = block["block"].find(P.EVIDENCE_HEADING)
    assert at > 0 and P.grade_block(block["block"][:at] + block["block"][at:].replace(P.ADDRESS, "x"))["outcome"] == "fail"
    # The request holds the claim, so the address is in it in any case: the
    # record's own line has to hold the address, the time and the port.
    sent = P.evaluate(True)["_read"]
    line = re.search(r"^[ \t]*#7 .*$", sent, re.M)
    assert line and all(v in line.group(0) for v in (P.ADDRESS, "13:42:07", "443")) and '{"success"' not in sent

"""An absence stated over a table whose asked column holds no value
(tools._gates.negative_completeness.void_absences and the record gate
around it). The tools run for real and are stamped as the middleware stamps
a call; the record gates run for real. Invented fixtures only (CORP-FW01/02,
CORP-WS01/02/03, jane.doe, 203.0.113.9, 10.0.0.x, dates in 2031); no model
is called."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core import middleware
from core.stack import stack
from tools._gates import GateContext
from tools._gates import negative_completeness as nc
from tools._gates import universal_from_truncated as uni
from tools.tabular import table_grep, table_pivot, table_query

NAMES = ["num", "date", "time", "src", "action", "dst", "service", "proto", "rule", "user", "bytes", "info"]
X = "203.0.113.9"
FW01 = "evidence/CORP-FW01/2031-02-04.log"
FW02 = "evidence/CORP-FW02/2031-02-04.csv"
HOSTS = ("CORP-FW01", "CORP-FW02", "CORP-WS01", "CORP-WS02", "CORP-WS03")


def _fn(tool):
    return getattr(tool, "fn", tool)


def _write(case, rel, text):
    path = case / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return rel


@pytest.fixture
def case(tmp_path, monkeypatch):
    """Two firewall exports: CORP-FW01 writes five fields under twelve
    names (dst holds no value), CORP-FW02 holds dst and no row for X."""
    import core.execution_log as elog
    d = tmp_path / "case"
    for sub in (".atlas", "analysis", "evidence"):
        (d / sub).mkdir(parents=True)
    (d / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (d / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": h, "path": f"evidence/{h}"} for h in HOSTS]}), encoding="utf-8")
    body = []
    for n in range(200):
        body += [str(n + 1), "4Feb2031", f"10:{n % 60:02d}:01", f"10.0.0.{n % 50 + 1}", "accept"]
    _write(d, FW01, ";".join(NAMES + body) + "\n")
    _write(d, FW02, "time,src,dst,action\n" + "".join(
        f"2031-02-04 10:{n % 60:02d}:01,10.0.1.{n % 50 + 1},198.51.100.{n % 9 + 1},accept\n" for n in range(120)))
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    elog.log.configure("CASE-A", str(d / "analysis" / "CASE-A_trace.json"), save_session=False)
    elog.log._entries.clear()
    monkeypatch.setattr(elog.log, "case_dir", lambda: str(d))
    elog.log.record_dair_call("Analyze", "", False, "", "", "stay", "")
    return d


def _call(name, run, args):
    """The tool run for real and stamped as the middleware stamps a call."""
    import core.execution_log as elog
    before = len(elog.log._entries)
    result = run()
    middleware._trace_success_baseline(name, 0.1, before, result=result, args=args)
    return elog.log._entries[-1]["call_id"], result


def _pivot(case, paths=(FW01, FW02), where=(f"dst={X}",), group_by=("src",)):
    args = {"path": list(paths), "group_by": list(group_by), "where": list(where)}
    return _call("table_table_pivot", lambda: stack(str(case), args["path"], args["group_by"], args["where"],
                                                    "common", None, 25, 0), args)


def _query(case, rel, where):
    return _call("table_table_query", lambda: _fn(table_query)(str(case / rel), where=list(where)),
                 {"path": rel, "where": list(where)})


def _entries():
    import core.execution_log as elog
    return [e for e in elog.log._entries if e.get("type") == "tool_call"]


def _entry(cid):
    return next(e for e in _entries() if e.get("call_id") == cid)


def _hits(case, text, cited):
    return nc.void_absences(text, cited, _entries(), str(case))


def _record(case, description, cited, tier="SUSPECTED", **kw):
    from tools.misc import record_finding
    args = {"description": description, "confidence": tier, "source": "table", "input_call_ids": list(cited),
            "linked_call_id": cited[0] if cited else 0,
            "supporting_evidence": f"call {cited[0]}" if cited else "", **kw}
    with patch("core.claim_graph.resolve_case_dir", return_value=str(case)):
        return _fn(record_finding)(**args)


def _gate(description, cited, analyst=None, tier="SUSPECTED", **kw):
    import core.execution_log as elog
    log = elog.log
    return nc.check(GateContext(
        description=description, confidence=tier, tier=tier, source="table", linked_call_id=0,
        tested_hypothesis_id="", log=log, idx=log.index(), window=log.last_n_window(30),
        input_call_ids=list(cited), analyst_call_ids=list(cited if analyst is None else analyst), **kw))


# ── the defect and the refusal ───────────────────────────────────────────

@pytest.mark.parametrize("text", [
    f"No internal host connected to {X} in the CORP-FW01 or CORP-FW02 exports.",
    f"No internal host connected to {X} on 2031-02-04.",
])
def test_an_absence_over_both_sources_or_over_none_named_is_refused(case, text):
    cid, result = _pivot(case)
    assert result["void_sources"] == {FW01: ["dst"]}
    r = _record(case, text, [cid])
    assert r["success"] is False and r["gate"] == "completeness"
    assert r["detail_gate"] == "absence_on_void_read" and r["void_call_ids"] == [cid]
    assert r["objected_sentences"] == [text]
    # The first way out is the clause that states the fact, given whole and filled in.
    assert r["error"].startswith("This record states an absence over a table whose asked column is empty; a search "
                                 "of all cells cannot show it either.")
    clause = f'Column "dst" of "{FW01}" is empty (call {cid}), so it cannot show whether {X} was there'
    assert clause in r["error"] and r["void_clause"] == clause
    assert f'name them: "{FW02}"' in r["error"] and "name that column in the statement" in r["error"]
    # The full form answers the wider search by the column and the value, and points at the ways out.
    assert (f'Why a search of every cell does not change this: "dst" holds no value in the rows read, so {X} cannot '
            f'stand in "dst" in any row, and a table_grep or strings_grep that finds no {X} shows only that the '
            "columns holding values do not hold it; say (1) or (2) instead.") in r["error"]
    # Listed after another gate's refusal, the text is cut to its head: the head holds the clause.
    assert clause in r["error"][:400]


def test_the_cut_form_of_the_refusal_holds_the_clause_for_a_long_path(case):
    """A refusal listed after another gate's keeps its first 400 characters
    (tools.misc): the clause to copy stands inside them for a table path of
    over a hundred characters, at the tier where another gate leads."""
    deep = "analysis/exports/" + "/".join(f"stage-{n:02d}-firewall-export" for n in range(4)) + "/CORP-FW09-2031-02-04.csv"
    assert len(deep) > 120
    _write(case, deep, "time,src,dst\n" + "".join(f"2031-02-04 10:{n:02d}:01,10.0.3.{n + 1},\n" for n in range(40)))
    cid, result = _query(case, deep, [f"dst={X}"])
    assert result["void_columns"] == ["dst"]
    text = f"No internal host connected to {X} in CORP-FW09-2031-02-04.csv."
    r = _gate(text, [cid])
    assert r["void_clause"] in r["error"][:400] and f'"{deep}"' in r["void_clause"]
    listed = _record(case, text, [cid], tier="LIKELY")
    also = [o for o in listed.get("also_refused_by") or [] if o.get("detail_gate") == "absence_on_void_read"]
    assert listed["success"] is False and also, listed.get("detail_gate")
    assert f"[absence_on_void_read] {r['error'][:400]}" in listed["error"] and r["void_clause"] in listed["error"]


def test_a_refused_void_absence_is_open_work_until_the_clause_is_recorded(case):
    """The refusal is named by its own gate on the trace entry; the open
    work keeps the finding until a record covers it."""
    import core.execution_log as elog
    from core.work_order import refused_findings
    cid, _ = _pivot(case)
    text = f"No internal host connected to {X} in the supplied exports."
    r = _record(case, text, [cid])
    elog.log._entries.append({"type": "tool_call", "call_id": 9001, "cmd": "misc_record_finding", "success": False})
    middleware._keep_refused_finding(elog.log, 9001, r, {"description": text})
    assert elog.log._entries[-1]["refused_gates"] == ["absence_on_void_read"]
    still, _gone = refused_findings(elog.log, str(case))
    assert [s["call_id"] for s in still] == [9001] and still[0]["objected"] == [text]
    assert _record(case, r["void_clause"] + ".", [cid])["success"] is True
    assert refused_findings(elog.log, str(case))[0] == []


def test_the_offered_clause_is_accepted_cut_or_not_and_in_the_capped_wording(case, monkeypatch):
    cid, _ = _pivot(case)
    refusal = _record(case, f"No internal host connected to {X} in the supplied exports.", [cid])
    clause = refusal["void_clause"] + "."
    for tier in ("UNCONFIRMED", "SUSPECTED"):
        assert _record(case, clause, [cid], tier)["success"] is True
    assert _record(case, f"{clause} In CORP-FW02 no internal host connected to {X}.", [cid])["success"] is True
    _entry(cid)["truncated"] = True
    assert _record(case, clause, [cid])["success"] is True
    # A pass the scan bound ended: the stamp carries the rows it read, the clause says them.
    from tools import tabular
    rel = _write(case, "evidence/CORP-FW03/2031-02-05.csv", "time,src,dst\n" + "".join(
        f"2031-02-05 10:{n % 60:02d}:01,10.0.2.{n % 50 + 1},\n" for n in range(300)))
    monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 50)
    capped, result = _query(case, rel, [f"dst={X}"])
    meta = _entry(capped)["result_meta"]
    assert result["void_rows_read"] == 50 and meta["void_source_rows"] == dict.fromkeys(meta["void_sources"], 50)
    r = _gate(f"No host connected to {X} in CORP-FW03.", [capped])
    said = f'Column "dst" is empty in the first 50 rows read of "{rel}" (call {capped}), so it cannot show whether'
    assert r["detail_gate"] == "absence_on_void_read" and said in r["void_clause"]
    assert f'Column "dst" is empty in the first 50 rows read of "{rel}"' in r["error"]
    assert _record(case, r["void_clause"] + ".", [capped])["success"] is True


def test_a_cut_void_call_is_offered_no_other_source(case):
    """Whether the other sources were seen whole is the universal gate's
    own reading of the call: way out (1) is offered only then."""
    cid, _ = _pivot(case)
    text = f"Neither export shows a connection to {X}."
    assert f'"{FW02}"' in _gate(text, [cid])["error"]
    _entry(cid)["truncated"] = True
    assert uni.incomplete_reason(_entry(cid))
    err = _gate(text, [cid])["error"]
    assert FW02 not in err and "(1) Say the limit in these words" in err and "(2) Cite a read of" in err


# ── what reads as an absence ─────────────────────────────────────────────

REFUSED = [
    f"Nothing matched {X} in either export.",
    f"Neither export shows a connection to {X}.",
    f"Zero rows in either export hold {X}.",
    f"The searches of both exports did not find {X}.",
    f"{X} does not appear in either export.",
    f"{X} is absent from both exports.",
    f"CORP-WS01 did not connect to {X}.",
    f"Internal hosts did not communicate with {X} in either export.",
    f"Both exports lack any connection to {X}.",
    f"There is no evidence of a connection to {X} in CORP-FW01.",
    f"No connection to {X} in CORP-FW01 or CORP-FW02.",
    f"CORP-FW02 shows no connection to {X}, and neither does CORP-FW01.",
    f"No host connected to {X} through either firewall, and none can be shown to have.",
    f"No host connected to {X} through either firewall; the dst column of CORP-FW01 is empty.",
    # The cell condition is a span: the rest of the clause is still read.
    f"{X} was checked on 2031-02-04. The dst field is blank in both exports and no host reached it.",
    f"{X} was checked. The dst column of CORP-FW01 is empty and no internal host connected to the address.",
    # A clause with no term of its own that points back or reports a bare result.
    f"In CORP-FW02 no host connected to {X}. CORP-FW01 shows no connection to it either.",
    f"Searched for {X} in both exports. No matches were found.",
    f"The CORP-FW01 log is no evidence for or against a connection and no host connected to {X}.",
    # A parenthesis that carries its clause on, and a search that names no unit of its own.
    f"No internal host connected to {X} in CORP-FW02 (or in CORP-FW01).",
    f"No host in CORP-FW02 contacted {X} (nor did any host in CORP-FW01).",
    f"A grep of both exports found no connection to {X}.",
    f"A grep of CORP-FW01 for {X} found nothing, so no internal host connected to it through CORP-FW01.",
    # Flat absences in plain words.
    f"No outbound traffic to {X} was observed.",
    f"{X} was never contacted.",
    f"There were no connections to {X}.",
    f"Connections to {X}: none.",
    f"The firewall logs show no sign of {X}.",
    f"{X} is not among the destinations in the firewall exports.",
    f"No evidence of exfiltration to {X} was found.",
    f"The attacker did not use {X} for C2.",
    f"No internal host reached {X} (checked CORP-FW01 and CORP-FW02).",
    f"No connection to {X} was seen at the perimeter.",
    f"Hosts never talked to {X}; CORP-FW01 and CORP-FW02 were both searched.",
    f"No host connected to {X}, so it is not a C2 address here.",
    f"No connections to {X} were logged by either firewall.",
    f"No host connected to {X}; this is not evidence of an absence in CORP-FW02 but the logs are clean.",
    # A verb of showing or an event verb under a plain negation reports the read.
    f"The exports do not show a connection to {X}.",
    f"CORP-WS01 did not establish a connection to {X}.",
    f"We do not know of any connection to {X}.",
    f"The exports show no answer for {X}.",
    f"{X} did not resolve in either export.",
    f"Both exports show nothing about {X}.",
    f"The firewall exports show nothing of {X}.",
    # A modal that belongs to a clause inside the "no ..." phrase leaves the absence standing.
    f"No host connected to {X} as can be verified in both exports.",
    f"No host connected to {X} which could be confirmed from both exports.",
    f"No host connected to {X} that can be identified in the exports.",
    f"No row that names {X} can be found.",
    # A clause that points back reaches a value named inside a hedge.
    f"The pivot could not confirm any connection to {X}; the address does not appear in either export.",
    f"The CORP-FW01 export is not evidence of any connection to {X}, and none occurred.",
    f"CORP-FW01 and CORP-FW02 were queried for {X}; neither holds it.",
    # What follows a colon speaks of what stands before it.
    f"CORP-FW01: no connection to {X}.",
    f"Result: no host connected to {X}.",
    f"The pivot does not tell a different story: no host connected to {X}.",
    # "cannot" is the negation in one word, "the absence of" the negation as a noun, and some words need no "no".
    f"{X} cannot be found in either export.",
    f"{X} cannot be seen in either export.",
    f"The exports confirm the absence of any connection to {X}.",
    f"Outbound traffic to {X} is non-existent in the exports.",
    # A dash parts clauses: a modal or a hedge on the other side of it is that clause's own.
    f"No connection to {X} was observed \u2014 this can be verified in both exports.",
    f"No connection to {X} was observed \u2013 it can be confirmed in both exports.",
    f"No connection to {X} \u2014 this can be confirmed in both exports.",
    f"CORP-FW01 cannot show whether {X} was contacted \u2014 no host connected to it in either export.",
    f"CORP-FW01 cannot show whether {X} was contacted - no host connected to it in either export.",
    # A pair of dashes around an aside, read twice and counted once; a dash that opens a list item.
    f"No host \u2014 as both exports show \u2014 connected to {X}.",
    f"No connection to {X} was observed \u2014 as noted \u2014 in either export.",
    f"- No host connected to {X} in either export.",
    # After a colon or a dash: the value named before it, and the sources named together after it.
    f"{X}: not observed in CORP-FW01 or CORP-FW02.",
    f"{X} \u2014 not seen in either export.",
    f"{X}: no connections in either export.",
    f"{X}: not ruled out for CORP-FW01, but not seen in either export.",
    f"CORP-FW02: no host connected to {X} in either export.",
    # What a search gave is no word of worth, and a result as the subject hedges nothing by itself.
    f"The search for {X} in both exports was not successful.",
    f"A match for {X} was not found in either export.",
    f"The search for {X} over both exports returned nothing.",
    f"The lack of hits for {X} shows that no host connected to it.",
    f"No rows for {X} whether in CORP-FW01 or CORP-FW02.",
    f"There is not a reliable trace of {X} in either export.",
    f"The count for {X} is not above zero in either export.",
    # A result as the subject of words that draw the conclusion, or of a plain "should not".
    f"No hits for {X} in either export leaves no basis for the C2 claim.",
    f"Zero rows for {X} leave no way to argue contact.",
    f"No rows for {X} in either export should not surprise anyone.",
    # A cause given after a hedge is a clause of its own.
    f"{X} cannot be confirmed as a C2 address because no host connected to it in either export.",
    # An event's absence as the subject of a hedge that takes an object: the object may be another conclusion.
    f"The absence of any connection to {X} in either export does not mean the address is harmless.",
    f"Zero connections to {X} across both exports do not rule out a second channel.",
    f"The absence of contact with {X} in the firewall exports cannot be used as proof that the host is clean.",
    f"The lack of any session to {X} in either export should not be taken lightly.",
    # A verb of perception without what it is taken for reports the read; a bare amount measures the event.
    f"No connection to {X} could be read from either export.",
    f"{X} could not be viewed in either export.",
    f"Traffic to {X} was not significant in either export.",
    f"There was not enough traffic to {X} in either export to suggest beaconing.",
    f"{X} appears nowhere in either export.",
    # A range of numbers between the negation and the value parts nothing.
    f"No host in 10.0.0.1 - 10.0.0.50 connected to {X}.",
    f"No traffic between 09:00 \u2013 17:00 went to {X} in either export.",
    # A headless predicate after a hedge that names no source is said of the value the hedge names.
    f"We cannot confirm contact with {X}: never seen in the exports.",
    f"Whether {X} was contacted is open: not seen in the exports.",
    # A count of zero written as the numeral is read as the word is: before what it counts, as the whole clause
    # after a colon, and as the predicate that ends the clause.
    f"0 connections to {X} in either export.",
    f"{X}: 0 connections in either export.",
    f"Both exports show 0 connections to {X}.",
    f"{X} \u2013 0 connections in both exports.",
    f"{X} - zero connections in both exports.",
    f"There were 0 sessions to {X} across both exports.",
    f"{X} was contacted 0 times in either export.",
    f"Connections to {X} in either export: 0.",
    f"Connections to {X} in either export: zero.",
    f"The number of connections to {X} in either export was 0.",
    f"The count of connections to {X} in both exports is zero.",
    f"Rows with dst {X} in both exports = 0.",
    f"Connections to {X} in both exports were zero and stayed so.",
    f"Connections to {X} in either export were 0 because the firewall dropped them.",
    # A zero count is the column's condition only as a count of its own cells. A count said of the value, one
    # that names no column and one of another unit stay the value's absence, also as the cause of a verdict.
    f"{X} in both exports: 0 dst values.",
    f"Because the dst column has 0 entries for {X} in both exports, the host is clean.",
    f"{X} is cleared because the dst column holds no entries for it in either export.",
    f"Both exports were filtered on dst for {X}; the field has 0 entries for it.",
    f"Both exports were filtered on dst for {X}; the field has no entries for it.",
    f"{X} is ruled out because 0 of 320 rows hold the value {X} in dst.",
    f"{X} is ruled out because 0 of the rows in either export have a dst value matching it.",
    f"The address {X} is ruled out as the dst count in both exports was 0.",
    f"Since the dst hits for {X} were 0 in both exports, the host is clean.",
    f"{X} is clean because CORP-FW01 and CORP-FW02 have 0 matching entries.",
    f"{X} is ruled out as the count of dst values equal to it is 0 in both exports.",
    f"No host contacted {X} because 0 of 320 rows hold a value in dst.",
]
PASSING = [
    f"The pivot can neither show nor exclude a connection to {X} in CORP-FW01.",
    f"CORP-FW01 cannot show whether {X} was contacted.",
    f"CORP-FW01 can't confirm or exclude connections to {X}.",
    f"No internal host can be shown to have connected to {X} on 2031-02-04.",
    f"Whether a host connected to {X} cannot be determined from the CORP-FW01 export.",
    f"The CORP-FW01 export gives no information about connections to {X}.",
    f"The zero over CORP-FW01 is not a valid negative for {X}.",
    # The tools' own words for the fact.
    f"The CORP-FW01 pivot is no evidence for or against a connection to {X}.",
    f"The CORP-FW01 result is no evidence about {X}, for or against.",
    # The column condition, and what the source lacks.
    "The CORP-FW01 export has no destination values.",
    "The destination column of CORP-FW01 is empty.",
    "The dst field is blank in CORP-FW01.",
    (f"The CORP-FW02 export shows no connection to {X}; the CORP-FW01 export holds no value in dst, so it says "
     f"nothing about connections to {X}."),
    f"CORP-FW01 records no destinations, so it cannot show whether {X} was contacted.",
    f"In CORP-FW02 no internal host connected to {X}. CORP-FW01 does not record destinations.",
    f"In CORP-FW02 no matches for {X}. The CORP-FW01 pivot returned no rows because its dst column is empty.",
    # Narrowed to the source that holds the column.
    f"In CORP-FW02 no internal host connected to {X} on 2031-02-04.",
    f"No connection to {X} in the CORP-FW02 firewall log.",
    f"No row of the CORP-FW02 export (fw02) shows a connection to {X}: no matches found there.",
    f"No host in CORP-FW02 contacted {X} (the CORP-FW01 dst column is empty, so it cannot show contact).",
    # What a search of the table's text returned: it read the bytes, not the column.
    f"The string {X} does not appear anywhere in the raw CORP-FW01 file (strings grep, 0 matches).",
    f"CORP-FW01: a raw-text search for {X} found nothing; no dst value appears anywhere in the file.",
    f"CORP-FW01: the dst column is empty in every row; a grep for {X} returned 0 hits.",
    ("The dst column is empty in every row, so it records no destination. CORP-FW01 is therefore not evidence "
     f"for or against contact with {X}."),
    # A negated verb of knowing or concluding, in any voice.
    f"CORP-FW01's dst column is empty, so the absence of {X} there means nothing.",
    f"The firewall pivot returned no rows for {X}, but this is not meaningful because the dst column of CORP-FW01 is empty.",
    f"It is not known whether {X} was contacted.",
    f"There is no way to tell whether {X} was contacted from CORP-FW01.",
    f"We do not know if {X} was contacted.",
    f"No conclusion about {X} can be drawn from CORP-FW01.",
    f"The CORP-FW01 pivot does not rule out a connection to {X}.",
    f"CORP-FW01 doesn't rule {X} out.",
    f"Nothing can be concluded about {X} from CORP-FW01.",
    f"CORP-FW01 does not exclude contact with {X}.",
    f"Contact with {X} through CORP-FW01 is neither confirmed nor excluded.",
    f"Whether {X} was contacted is not answered by CORP-FW01.",
    f"CORP-FW01 is not able to tell us whether {X} was contacted.",
    f"The absence of {X} in CORP-FW01 is not evidence that it was not contacted.",
    f"CORP-FW01 cannot be used to say that {X} was not contacted.",
    f"A zero count for {X} in CORP-FW01 does not mean no host connected.",
    f"CORP-FW01 holds no destination, so a connection to {X} is not ruled out.",
    f"The CORP-FW01 zero does not imply that {X} was not contacted.",
    f"The zero for {X} in CORP-FW01 proves nothing.",
    f"No verdict on {X} is possible from CORP-FW01.",
    f"It is impossible to say from CORP-FW01 whether {X} was contacted.",
    f"CORP-FW02 holds no row for {X}. The CORP-FW01 rows hold no destination at all, so nothing follows from them.",
    # The value in one half, a negation about the source in the other.
    f"Contact with {X} remains open: CORP-FW01 does not record destinations.",
    f"For CORP-FW01 the question of {X} stays open because dst holds no value.",
    f"The CORP-FW01 pivot returned no rows, so it cannot show whether {X} was contacted.",
    # A limitation, then the narrowed absence or an echo of the limitation.
    f"CORP-FW01 cannot show whether {X} was contacted. In CORP-FW02 no host connected to it.",
    f"CORP-FW01 cannot show whether {X} was contacted, and neither can a count over it.",
    f"In CORP-FW02 no host connected to {X}; for CORP-FW01 that is not known.",
    # What follows a colon is scoped by what stands before it.
    f"CORP-FW02: no connection to {X}. CORP-FW01: not assessable, the dst column is empty.",
    f"Checked CORP-FW02 (120 rows): no host connected to {X}.",
    # A dash scopes as a colon does; a pair of dashes around an aside.
    f"CORP-FW02 \u2014 no connection to {X}.",
    f"CORP-FW02 \u2014 which records destinations \u2014 shows no connection to {X}.",
    f"CORP-FW01 \u2014 whose dst column is empty \u2014 cannot show whether {X} was contacted.",
    f"{X}: not assessable for CORP-FW01.",
    f"{X}: not excluded for CORP-FW01.",
    f"{X} \u2014 not ruled out, CORP-FW01 holds no destinations.",
    f"{X} stays open for CORP-FW01: no destinations recorded.",
    f"CORP-FW02 has no row for {X}; CORP-FW01: not parsed on dst.",
    # A negated word of worth rates the read.
    f"The search for {X} in CORP-FW01 is not conclusive.",
    f"The CORP-FW01 result for {X} is not reliable because its dst column is empty.",
    f"The CORP-FW01 zero for {X} is not meaningful.",
    f"The query for {X} on CORP-FW01 is not informative, because dst holds no values.",
    f"The CORP-FW01 pivot for {X} is not a valid test because dst is empty.",
    # A result named by its own negation, as the subject of a hedge.
    f"The lack of hits for {X} in CORP-FW01 says nothing.",
    f"The lack of matches for {X} in CORP-FW01 does not rule out contact.",
    f"Zero rows for {X} in CORP-FW01 do not mean that no host connected.",
    f"The absence of a connection to {X} in CORP-FW01 proves nothing.",
    f"No hits for {X} in CORP-FW01 should not be read as a negative.",
    f"Zero rows for {X} in CORP-FW01 cannot be interpreted as an absence.",
    f"For {X}, the CORP-FW01 zero has no probative value.",
    # A read that could not be run, the nouns of knowing and of worth, no denial.
    f"CORP-FW01 cannot be searched for {X}.",
    f"CORP-FW01 could not be queried for {X} on dst because the column holds no values.",
    f"CORP-FW01 offers no insight into {X}.",
    f"CORP-FW01 has no bearing on {X}.",
    f"Nothing about {X} can be learned from CORP-FW01.",
    f"Nothing in CORP-FW01 rules out contact with {X}.",
    f"This result does not allow a conclusion about {X} for CORP-FW01.",
    f"CORP-FW01 does not let us conclude anything about {X}.",
    # The column's condition said as a noun.
    f"The lack of dst values in CORP-FW01 means the pivot cannot show whether {X} was contacted.",
    # An event's absence as the subject of a hedge that rates it, also through a verb of use or of holding.
    f"The absence of any connection to {X} in CORP-FW01 is not conclusive.",
    f"The absence of {X} in CORP-FW01 should not be read as a negative.",
    f"The lack of traffic to {X} in CORP-FW01 cannot be taken as an absence.",
    f"Zero rows for {X} in CORP-FW01 should not be considered conclusive.",
    f"No hits for {X} in CORP-FW01 cannot be considered evidence of absence.",
    # A verb of perception before what it is taken for; an amount before what it is not enough for.
    f"No rows for {X} in CORP-FW01 should not be read to mean that no host connected.",
    f"The CORP-FW01 result should not be viewed as evidence about {X}.",
    f"CORP-FW01 is not sufficient to judge whether {X} was contacted.",
    f"The CORP-FW01 pivot is not a sufficient basis for a statement about {X}.",
    # A headless predicate after a hedge that names the source is the reason of the limit.
    f"CORP-FW01 cannot show whether {X} was contacted: not parsed, its dst column is empty.",
    f"Whether {X} was contacted stays open for CORP-FW01: not recorded in dst.",
    f"CORP-FW01 cannot show whether {X} was contacted \u2014 not a single row holds a destination.",
    # The numeral names a result as the word does, and a count given with the column's condition as its cause
    # is the limitation; a numeral before "to/and/or" and a number is a range.
    f"A count of 0 for {X} on CORP-FW01 cannot show whether it was contacted.",
    f"0 for {X} in CORP-FW01 does not mean it was never contacted.",
    f"0 connections to {X} in CORP-FW01 is not a negative: the dst column is empty.",
    f"The CORP-FW01 result for {X} is not a true 0.",
    f"The count for {X} on CORP-FW01 was 0 because its dst column holds no values.",
    f"Because dst is empty in CORP-FW01, the count for {X} was 0.",
    f"Rows 0 to 40 of CORP-FW01 cannot show whether {X} was contacted.",
    # The column's own condition written as a count of its cells is the cause of the limit as the word is: its
    # values or entries, their count, the rows that hold a value.
    f"CORP-FW01 cannot show whether {X} was contacted because its dst column has 0 values.",
    f"CORP-FW01 cannot show whether {X} was contacted because its dst field holds 0 entries.",
    f"CORP-FW01 cannot show whether {X} was contacted, as the count of dst values is 0.",
    f"CORP-FW01 cannot show whether {X} was contacted because its dst column has zero values.",
    f"CORP-FW01 cannot show whether {X} was contacted because it has 0 dst values.",
    f"CORP-FW01 cannot show whether {X} was contacted because the number of values in dst was 0.",
    f"CORP-FW01 cannot show whether {X} was contacted because 0 of its 320 rows hold a value in dst.",
    f"CORP-FW01 cannot show whether {X} was contacted, since 0 of the first 500 rows read hold a value in dst.",
    f"CORP-FW01 cannot show whether {X} was contacted because dst holds no values for that export.",
]


@pytest.mark.parametrize("text", REFUSED)
def test_a_reworded_absence_over_the_void_table_is_found(case, text):
    cid, _ = _pivot(case)
    hits = _hits(case, text, [cid])
    assert [(h["table"], h["columns"], h["call"], h["value"]) for h in hits] == [(FW01, ["dst"], cid, X)], hits


@pytest.mark.parametrize("text", PASSING)
def test_a_limitation_a_hedge_and_a_narrowed_absence_are_not(case, text):
    cid, _ = _pivot(case)
    assert _hits(case, text, [cid]) == []


def test_the_tools_own_phrase_passes_both_gates_and_a_plain_no_evidence_stays_an_absence(case):
    cid, result = _pivot(case)
    assert "no evidence about such a column in that source, for or against" in result["void_note"]
    phrase = f"The CORP-FW01 pivot is no evidence for or against a connection to {X}."
    assert not uni.states_beyond_view(phrase) and _hits(case, phrase, [cid]) == []
    plain = f"There is no evidence of a connection to {X} in CORP-FW01."
    assert uni.states_beyond_view(plain) and _hits(case, plain, [cid])
    assert _record(case, phrase, [cid])["success"] is True
    # The count a one-table read's note opens with, copied as the cause of the limit, is the limitation.
    one, result = _query(case, FW01, [f"dst={X}"])
    count = result["void_note"].split(":")[0]
    assert count.startswith("0 of ") and count.endswith("hold a value in dst")
    for cause in (f"because {count}", f"as {count}"):
        copied = f"CORP-FW01 cannot show whether {X} was contacted {cause}."
        assert not uni.states_beyond_view(copied) and _hits(case, copied, [cid]) == [] == _hits(case, copied, [one])
    assert _record(case, f"CORP-FW01 cannot show whether {X} was contacted because {count}.", [one])["success"] is True


# ── which table a clause covers ──────────────────────────────────────────

def test_a_table_is_named_by_what_tells_it_apart(case):
    """Per-host exports share a base name: the host folder names the table,
    the shared name names every table that holds it."""
    for host, remote in (("CORP-WS01", ""), ("CORP-WS02", "198.51.100.4")):
        _write(case, f"evidence/{host}/EvtxECmd_Output.csv", "TimeCreated,EventId,RemoteHost\n" + "".join(
            f"2031-02-04 09:{n:02d}:00,4624,{remote}\n" for n in range(40)))
    paths = [f"evidence/{h}/EvtxECmd_Output.csv" for h in ("CORP-WS01", "CORP-WS02")]
    cid, result = _pivot(case, paths, [f"RemoteHost={X}"], ["EventId"])
    assert result["void_sources"] == {paths[0]: ["RemoteHost"]}
    assert _hits(case, f"No logon from {X} in CORP-WS02's EvtxECmd_Output.csv.", [cid]) == []
    for text in (f"No logon from {X} appears in every host's EvtxECmd output.",
                 f"No logon from {X} in the EvtxECmd_Output.csv exports.",
                 f"No logon from {X} in CORP-WS01's EvtxECmd_Output.csv."):
        assert [h["table"] for h in _hits(case, text, [cid])] == [paths[0]], text
    # The same base name under a host no cited call read is that host's file.
    solo, _ = _query(case, paths[0], [f"RemoteHost={X}"])
    assert _hits(case, f"No logon from {X} in CORP-WS03's EvtxECmd_Output.csv.", [solo]) == []


def test_a_word_or_a_date_a_path_shares_names_no_table(case):
    """A void table no cited call read is covered by its host folder or its
    base name only; a date stem is the day a clause speaks of."""
    _write(case, "evidence/hosts/CORP-WS01/fw.csv", "time,src,dst\n2031-02-04 10:00:00,10.0.0.5,\n")
    _write(case, "analysis/CORP-WS01/Security.csv", "time,EventId,user\n2031-02-04 10:00:00,4624,\n")
    _query(case, "evidence/hosts/CORP-WS01/fw.csv", [f"dst={X}"])
    _query(case, "analysis/CORP-WS01/Security.csv", ["user=jane.doe"])
    other, _ = _query(case, FW02, [f"dst={X}"])
    assert _hits(case, f"No hosts connected to {X} in CORP-FW02 (call {other}).", [other]) == []
    assert _hits(case, f"No Security event in CORP-FW02 shows a logon by jane.doe or a connection to {X}.",
                 [other]) == []
    # Named by none of its words, the clause is said of all the evidence: the void table among it.
    assert [h["table"] for h in _hits(case, f"No hosts connected to {X} (call {other}).", [other])] == [
        "evidence/hosts/CORP-WS01/fw.csv"]
    assert _hits(case, f"No host connected to {X} in fw.csv.", [other])
    # A per-day table beside a void one, both ways.
    cid, _ = _pivot(case)
    assert _hits(case, f"No host connected to {X} on 2031-02-04.", [cid])            # the date frees nothing
    assert _hits(case, f"No host connected to {X} on 2031-02-04 in CORP-FW02.", [cid]) == []
    assert _hits(case, f"No host connected to {X} in 2031-02-04.log.", [cid])


def test_a_value_or_an_actor_names_no_source_and_another_host_frees_only_as_a_source(case):
    rel = _write(case, "evidence/CORP-WS01/procs.csv", "time,pid,image\n" + "".join(
        f"2031-02-04 09:{n:02d}:00,{400 + n},\n" for n in range(30)))
    procs, _ = _query(case, rel, ["image=update.exe"])
    assert _hits(case, "No host ran update.exe.", [procs])
    cid, _ = _pivot(case)
    assert _hits(case, f"CORP-WS02 did not connect to {X}.", [cid])                   # a case host as the actor
    assert _hits(case, f"No connection to {X} on CORP-WS03.", [cid]) == []           # a case host as the source
    proxy = _write(case, "evidence/CORP-WS03/proxy.log", "time,src,url\n2031-02-04 10:00:00,10.0.0.7,example.com\n")
    read, _ = _query(case, proxy, [f"url~{X}"])
    assert _hits(case, f"In CORP-WS03's proxy log no request to {X} appears.", [cid, read]) == []


def test_a_cited_read_of_a_void_table_covers_it_whatever_tool_read_it(case):
    void, _ = _pivot(case)
    grep, _ = _call("table_table_grep", lambda: _fn(table_grep)(str(case / FW01), pattern=X.replace(".", r"\.")),
                    {"path": FW01, "pattern": X.replace(".", r"\.")})
    hits = _hits(case, f"No host connected to {X} in the supplied exports.", [grep])
    assert [(h["table"], h["call"], h["others"]) for h in hits] == [(FW01, void, [])]
    # Sources named together, and a clause naming none, cover the void table no cited call read.
    assert [h["table"] for h in _hits(case, f"No host connected to {X} in the supplied exports.", [])] == [FW01]
    assert [h["table"] for h in _hits(case, f"No host connected to {X}.", [])] == [FW01]


# ── the asked value ──────────────────────────────────────────────────────

def test_the_value_is_the_one_the_void_call_asked_as_the_tool_parses_it(case):
    quoted, _ = _pivot(case, where=[f"dst='{X}'"])
    assert _hits(case, f"No host connected to {X}.", [quoted])
    regex, _ = _query(case, FW01, [r"dst~203\.0\.113\."])
    hits = _hits(case, f"No host connected to {X}.", [regex])
    assert hits and hits[0]["value"] == X                                           # the matched term, never the pattern
    assert r"203\.0" not in _gate(f"No host connected to {X}.", [regex])["error"]
    assert _hits(case, "No host connected to 198.51.100.77.", [regex]) == []


def test_a_cited_read_on_a_column_that_holds_values_releases_the_clause(case):
    void, _ = _query(case, FW01, [f"dst={X}"])
    text = f"No row of CORP-FW01 holds {X} in src."
    r = _gate(text, [void])
    assert r["detail_gate"] == "absence_on_void_read" and f'Cite a read of "{FW01}" that asks {X}' in r["error"]
    filled, result = _query(case, FW01, [f"src={X}"])
    assert result["valid_zero"] is True
    assert _gate(text, [void]) is not None                                          # the read is there, not cited
    assert _gate(text, [void, filled]) is None
    assert _record(case, f"No row of CORP-FW01 has the source {X} (call {filled}).", [filled])["success"] is True


def test_a_zero_on_another_field_does_not_carry_the_absence_beside_the_void_read(case):
    """The record cites the void read and a read of another field that
    holds values: it is released only when it says which field carries its
    absence. Resting on the valid read alone it needs no such word."""
    void, _ = _pivot(case)
    filled, result = _query(case, FW01, [f"src={X}"])
    assert "void_columns" not in result
    for text in (f"No internal host connected to {X} in either export.", f"No host connected from {X} in CORP-FW01."):
        assert [h["table"] for h in _hits(case, text, [void, filled])] == [FW01], text
    assert _hits(case, f"No host connected from {X} in CORP-FW01.", [filled]) == []
    # Over sources named together the void read in the trace is beside it, cited or not.
    assert [h["table"] for h in _hits(case, f"No internal host connected to {X} in either export.", [filled])] == [FW01]
    assert _hits(case, f"No internal host has {X} in src in either export.", [filled]) == []
    assert "name that column in the statement" in _gate(f"No host connected from {X} in CORP-FW01.",
                                                         [void, filled])["error"]
    assert _hits(case, f"No row of CORP-FW01 holds {X} in src; in CORP-FW02 no host connected to {X}.",
                 [void, filled]) == []
    # The column as the table's header writes it names it too.
    renamed, _ = _query(case, FW01, [f"SRC={X}"])
    assert _hits(case, f"No row of CORP-FW01 holds {X} in src.", [void, renamed]) == []


def test_a_source_that_failed_holds_nothing(case):
    _write(case, "evidence/CORP-FW03/2031-02-04.csv", "time,src,action\n2031-02-04 10:00:00,10.0.2.1,accept\n")
    cid, result = _pivot(case, [FW01, FW02, "evidence/CORP-FW03/2031-02-04.csv"])
    assert any("CORP-FW03" in e for e in result["errors"])
    err = _gate(f"No host connected to {X} in any export.", [cid])["error"]
    assert f'"{FW02}"' in err and "CORP-FW03" not in err                             # an errored source holds nothing


def test_a_stamp_past_its_bound_takes_the_other_sources_from_the_calls_own_result(case, monkeypatch):
    """The stamp names its first sources only; which of the others hold no
    value in the column is read from the call's result, so a source that
    holds the column is never called empty, and one that does not is
    refused with its own fact and its own bounded rows."""
    from tools import tabular
    fw03 = _write(case, "evidence/CORP-FW03/2031-02-04.csv", "time,src,dst\n" + "".join(
        f"2031-02-04 10:{n % 60:02d}:01,10.0.2.{n % 50 + 1},\n" for n in range(300)))
    monkeypatch.setattr(middleware, "_VOID_SOURCES", 1)
    monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 250)
    cid, result = _pivot(case, [FW01, FW02, fw03])
    assert result["void_sources"] == {FW01: ["dst"], fw03: ["dst"]} and result["void_rows_read"] == 250
    assert [s.get("void_rows_read") for s in result["sources"]] == [None, None, 250]
    meta = _entry(cid)["result_meta"]
    assert meta["void_sources"] == {FW01: ["dst"]} and meta["void_sources_cut"] == 1
    assert "void_source_rows" not in meta and "void_rows_read" not in meta
    assert _hits(case, f"No host connected to {X} in CORP-FW02.", [cid]) == []
    r = _gate(f"No host connected to {X} in CORP-FW03.", [cid])
    assert f'Column "dst" is empty in the first 250 rows read of "{fw03}" (call {cid})' in r["void_clause"]
    # The source read whole is said empty without another source's count, and FW02 is offered.
    whole = _gate(f"No host connected to {X} in any export.", [cid])
    assert whole["void_clause"].startswith(f'Column "dst" of "{FW01}" is empty (call {cid})')
    assert f'name them: "{FW02}"' in whole["error"] and "CORP-FW03" in whole["error"]
    # A result the trace no longer holds names no source past the bound.
    entry = _entry(cid)
    entry["stdout_excerpt"], entry["stdout_file"] = "", ""
    assert _hits(case, f"No host connected to {X} in CORP-FW03.", [cid]) == []
    assert "name them" not in _gate(f"No host connected to {X} in CORP-FW01.", [cid])["error"]


def test_the_rows_of_a_bounded_pass_stand_with_their_source(case, monkeypatch):
    from tools import tabular
    fw03 = _write(case, "evidence/CORP-FW03/2031-02-04.csv", "time,src,dst\n" + "".join(
        f"2031-02-04 10:{n % 60:02d}:01,10.0.2.{n % 50 + 1},\n" for n in range(300)))
    monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 250)
    cid, _ = _pivot(case, [FW01, FW02, fw03])
    assert _entry(cid)["result_meta"]["void_source_rows"] == {fw03: 250}
    assert _gate(f"No host connected to {X} in CORP-FW01.", [cid])["void_clause"].startswith(
        f'Column "dst" of "{FW01}" is empty (call {cid})')
    assert "in the first 250 rows read" in _gate(f"No host connected to {X} in CORP-FW03.", [cid])["void_clause"]


# ── sources named together, a zero with what discounts it, hedged values ──

def test_sources_named_together_cover_the_void_table_no_cited_call_read(case):
    """An absence over "either export" that cites a read of the other
    source alone rests on the void read as well: the clause ranges over
    every table the trace read. Way (2) names the other source the record
    already cites."""
    _pivot(case)
    fw2, _ = _pivot(case, paths=(FW02,), where=(), group_by=("dst",))
    text = f"No internal host reached {X} on 2031-02-04. {X} is absent from both firewall exports."
    hits = _hits(case, text, [fw2])
    assert [(h["table"], h["clause"]) for h in hits] == [(FW01, f"No internal host reached {X} on 2031-02-04."),
                                                         (FW01, f"{X} is absent from both firewall exports.")]
    assert hits[0]["others"] == hits[1]["others"] == [FW02]
    r = _gate(text, [fw2])
    assert r["detail_gate"] == "absence_on_void_read" and f'and name them: "{FW02}"' in r["error"]
    for text in (f"{X} shows up in neither log.", f"No row of the supplied exports names {X}.",
                 f"According to these logs no host connected to {X}."):
        assert [h["table"] for h in _hits(case, text, [fw2])] == [FW01], text
    assert [h["table"] for h in _hits(case, f"{X} does not appear in either firewall's export.", [fw2])] == [FW01]
    # The narrowed statement, the other exports beside the void one, and a source outside the read tables
    # range over nothing; the other exports beside a source that holds the column, or beside none, are the
    # void one.
    for text in (f"In CORP-FW02 no host connected to {X}.",
                 f"CORP-FW01 cannot show whether {X} was contacted. No host connected to {X} in the other exports.",
                 f"No request to {X} appears in any of the CORP-WS03 logs."):
        assert _hits(case, text, [fw2]) == [], text
    for text in (f"CORP-FW02 holds destinations. No host connected to {X} in the other exports.",
                 f"No host connected to {X} in the other exports."):
        assert [h["table"] for h in _hits(case, text, [fw2])] == [FW01], text


def test_a_zero_with_what_discounts_it_is_no_absence(case):
    """A read's own zero said with a hedge that rates it (in its sentence,
    before or after it) is the limitation; a hedge that uses the zero for
    another conclusion, one said of another source, or none, leaves it an
    absence."""
    cid, _ = _pivot(case)
    for text in (f"A search for {X} gave 0 hits, but that zero is not evidence of absence.",
                 f"The filter for {X} returned no rows; this does not rule out a connection.",
                 f"The query for {X} matched 0 rows, which reflects the parse rather than an absence of traffic.",
                 f"A full-text pass for {X} found nothing, though it cannot show whether {X} was contacted.",
                 f"CORP-FW01 cannot show whether {X} was contacted; a search for {X} returned 0 matches.",
                 f"CORP-FW01 cannot answer the question: its rows hold five fields, and 0 matches for {X}."):
        assert _hits(case, text, [cid]) == [], text
    for text in (f"A search for {X} returned 0 matches, and the dst column is empty.",
                 f"No hits for {X} leave no basis for a contact claim.",
                 f"CORP-FW02 cannot show the port, and a search of CORP-FW01 for {X} returned 0 matches.",
                 (f"CORP-FW01 cannot show whether {X} was there by column; however, a sweep of all cells for {X} "
                  "returned 0 hits, covering every field."),
                 f"CORP-FW01 cannot show whether {X} was contacted, but a search for {X} returned 0 matches.",
                 f"A search for {X} returned 0 matches and no host connected to {X}, which is not conclusive."):
        assert _hits(case, text, [cid]), text


def test_a_zero_taken_back_after_its_sentence_or_by_the_sources_lack_is_no_absence(case):
    """A read's own zero taken back by a contrast that states what its
    source lacks, by a rating in a later sentence that names the source or
    points back at the result, or with the reason of its rating; a
    semicolon inside a parenthesis keeps the source. An event's absence, a
    lack of another source, a count of rows, a clause beside the zero
    without a contrast, and a reason that points back stay read."""
    cid, _ = _pivot(case)
    fw2, _ = _pivot(case, paths=(FW02,), where=(), group_by=("dst",))
    for text in (f"CORP-FW01 shows no row with {X}, but its export holds no destination data.",
                 f"CORP-FW01 holds no {X} string, yet the log records no destination at all.",
                 f"A scan of CORP-FW01 for {X} found no matches. That is not evidence the address was never reached.",
                 (f"CORP-FW01 has no row with {X}. Its rows carry five fields. The CORP-FW01 result cannot show "
                  f"whether {X} was reached."),
                 f"CORP-FW01 has no row with {X}. However, its export holds no destination data.",
                 (f"A text search for {X} matched 0 rows, which is not evidence of absence because the field is "
                  "not logged."),
                 (f"A scan of all cells for {X} returned 0 matched rows, so CORP-FW01 cannot show whether {X} was "
                  "contacted.")):
        assert _hits(case, text, [cid]) == [], text
    assert _hits(case, f"CORP-FW02 (columns time, dst; 120 rows) has no row with dst {X}.", [cid, fw2]) == []
    # The refusal's own words, a source unfit for the question, and "nothing either way" rate the read;
    # "there" and a pronoun speak of the source the clauses before them took from a name.
    for text in ((f"A grep of CORP-FW01 for {X} found 0 hits, though this only confirms {X} is not in the columns "
                  "that hold values."),
                 f"A grep of CORP-FW01 for {X} shows only that the columns holding values do not hold it.",
                 (f"No host is shown connecting to {X} in CORP-FW02. CORP-FW01 cannot contribute to this answer: "
                  "its dst column is empty in all rows."),
                 (f"No host is shown connecting to {X} in CORP-FW02. CORP-FW01 cannot answer the question: dst is "
                  "empty, so FW01 shows nothing either way."),
                 (f"CORP-FW01 cannot confirm or deny this because dst is empty; a full-file scan of that log for {X} "
                  "found 0 matches.")):
        assert _hits(case, text, [cid, fw2]) == [], text
    assert _hits(case, f"CORP-FW02: a grep returned 0 matches; its dst values are only 198.51.100.x, so no "
                       f"connection to {X} is shown there.", [cid, fw2]) == []
    for text in (f"No host connected to {X} in CORP-FW01, but its export holds no destination data.",
                 f"CORP-FW01 has no row with {X}, but CORP-FW02 holds no destination data.",
                 f"CORP-FW01 has no row with {X}, but no alert fired.",
                 f"CORP-FW01 has no row with {X}. CORP-FW01 has no rows before 10:00.",
                 f"CORP-FW01 has no row with {X}, and its export holds no destination data.",
                 f"A text search for {X} matched 0 rows, which is not conclusive because no host connected to it."):
        assert [h["table"] for h in _hits(case, text, [cid])][:1] == [FW01], text
    # A value quoted as its escaped search pattern is named.
    assert _hits(case, "An all-cell sweep for 203\\.0\\.113\\.9 over CORP-FW01 returned 0 hits.", [cid])


def test_a_value_named_only_inside_a_hedge_binds_no_other_negation(case):
    """The negation left beside a hedge that holds the asked value is said
    of something else (the field, the export), unless it points back."""
    cid, _ = _pivot(case)
    for text in (f"In CORP-FW01 the dst field was not parsed and no contact with {X} can be ruled in or out.",
                 f"In CORP-FW01 the destination, including whether {X} appears, is not recorded.",
                 f"CORP-FW01 has no destination field, so {X} cannot appear there."):
        assert _hits(case, text, [cid]) == [], text
    # A search that could not find it states the absence.
    assert _hits(case, f"{X} could not be found in CORP-FW01.", [cid])
    assert _hits(case, f"Whether {X} was contacted cannot be shown and no CORP-FW01 host connected to it.", [cid])


def test_the_scope_of_a_colon_goes_on_over_a_coordinator(case):
    cid, _ = _pivot(case)
    assert _hits(case, f"CORP-FW02: the dst column holds values, and {X} appears in no row.", [cid]) == []
    assert _hits(case, f"CORP-FW01: the filter ran over 200 rows, and {X} appears in no row.", [cid])
    # A semicolon ends it.
    assert _hits(case, f"CORP-FW02: the dst column holds values; {X} appears in no row.", [cid])


def test_a_text_search_named_by_its_tool_reports_its_own_result(case):
    cid, _ = _pivot(case)
    for text in (f"CORP-FW01 cannot show it; a strings_grep of the whole file for {X} also returned 0 matches.",
                 f"A table_grep for {X} over CORP-FW01 returned no matches."):
        assert _hits(case, text, [cid]) == [], text


def test_a_disposition_is_read_as_a_finding_and_a_plain_note_is_not(case):
    """A disposition rules on the values it names and its clause stands in
    the report's Limitations, so its absence over a void read is refused
    and nothing is written; the same words as a plain note carry no claim
    out and pass; a disposition that narrows the absence passes."""
    import core.execution_log as elog
    from tools.misc import record_agent_message
    void, _ = _pivot(case)
    g1, _ = _call("table_table_grep", lambda: _fn(table_grep)(str(case / FW01), pattern=X.replace(".", r"\.")),
                  {"path": FW01, "pattern": X.replace(".", r"\.")})
    g2, _ = _call("table_table_grep", lambda: _fn(table_grep)(str(case / FW02), pattern=X.replace(".", r"\.")),
                  {"path": FW02, "pattern": X.replace(".", r"\.")})
    note = _fn(record_agent_message)
    before = len(elog.log._entries)
    wrong = f"Searched both firewall exports for {X}: no host connected to it in either export."
    r = note(wrong, [g1, g2], disposition=True)
    assert r["success"] is False and r["detail_gate"] == "absence_on_void_read" and "(1) Say the limit" in r["error"]
    assert len(elog.log._entries) == before
    assert note(wrong, [g1, g2])["success"] is True
    right = (f"Searched both exports for {X}. In CORP-FW02 no host connected to it (call {g2}). "
             f"Column \"dst\" of \"{FW01}\" is empty (call {void}), so it cannot show whether {X} was there.")
    r = note(right, [void, g1, g2], disposition=True)
    assert r["success"] is True and elog.log._entries[-1].get("kind") == "disposition"


# ── limits, each stated in void_absences ─────────────────────────────────

def test_the_limits_of_the_check(case):
    # A void read that only grouped on the empty column asked no value.
    keyed, result = _call("table_table_pivot", lambda: _fn(table_pivot)(str(case / FW01), group_by=["dst"]),
                          {"path": FW01, "group_by": ["dst"]})
    assert result["void_columns"] == ["dst"]
    assert _hits(case, f"No host connected to {X} in CORP-FW01.", [keyed]) == []
    cid, _ = _pivot(case)
    # A clause whose own terms are other values is bound by nothing.
    assert _hits(case, f"{X} was checked. No logon by jane.doe in either export.", [cid]) == []
    # A clause without a term that neither points back nor reports a result.
    assert _hits(case, f"{X} was checked. No user logon on CORP-FW01.", [cid]) == []
    # Not a limit: a clause that names no source covers the void table no cited call read.
    other, _ = _query(case, FW02, [f"dst={X}"])
    assert [h["table"] for h in _hits(case, f"No host connected to {X}.", [other])] == [FW01]
    # A record that names no asked value anywhere.
    assert _hits(case, "Result: no destination match in either export.", [cid]) == []
    # A case host as the actor names its own table once a cited call read that table.
    rel = _write(case, "evidence/CORP-WS02/conns.csv", "time,dst\n2031-02-04 10:00:00,198.51.100.3\n")
    own, _ = _query(case, rel, [f"dst={X}"])
    assert _hits(case, f"CORP-WS02 did not connect to {X}.", [cid, own]) == []
    assert _hits(case, f"CORP-WS02 did not connect to {X}.", [cid])
    # Not a limit: a pronoun as the subject of the absence is the value, unless its verb is one of holding,
    # showing, a read or the cells' condition (test_a_pronoun_carries_the_source_only_where_a_source_stands).
    assert _hits(case, f"Searched both exports for {X}. It does not appear.", [cid])
    assert _hits(case, f"Checked both exports for {X}. It is not there.", [cid])
    # The shared grammar's readings stand here too: a call's own output, the analyst's "not confirmed".
    assert _hits(case, f"CORP-FW01 and CORP-FW02 were queried for {X}; neither returned a row.", [cid]) == []
    assert _hits(case, f"A connection to {X} was not confirmed in either export.", [cid]) == []
    # The value named only in the sentence that tells what was searched: a read's zero with the read as subject
    # is the call's own output (and a text search beside it takes the clause with it), and an absence with its
    # object unsaid binds nothing. A passive zero of a result unit binds what the text names.
    for text in (f"I searched both exports for {X}. A pivot and a grep both returned no matches.",
                 f"Searched CORP-FW01 and CORP-FW02 for {X}. The pivot returned no rows.",
                 f"I ran a pivot on dst={X} over both exports. It returned no rows.",
                 f"I searched both exports for {X}. No connection was found."):
        assert _hits(case, text, [cid]) == [], text
    assert _hits(case, f"I searched both exports for {X}. No matches were found.", [cid])
    # A bare result that names the value, with its hedge in a clause of its own, before or after it,
    # is discounted by it (test_a_zero_with_what_discounts_it_is_no_absence).
    assert _hits(case, f"Zero rows for {X} in CORP-FW01 \u2014 not conclusive, dst is empty.", [cid]) == []
    assert _hits(case, f"CORP-FW01 is not conclusive; zero rows for {X} in CORP-FW01.", [cid]) == []
    # A pronoun for the source speaks of the source the clause before it names; with none named before
    # it, the clause covers the cited void table.
    assert _hits(case, f"CORP-FW02 records destinations, and it shows no connection to {X}.", [cid]) == []
    assert _hits(case, f"Both were read, and it shows no connection to {X}.", [cid])
    # "absent" is read before "from" only: beside a column word it is the column's condition.
    assert _hits(case, f"{X} is absent in both exports.", [cid]) == []
    # The words between a result's own negation and a hedge are taken as the hedge's subject.
    assert _hits(case, f"No rows for {X} exist in the exports the analyst could not verify.", [cid]) == []
    # An event's absence before a hedge that takes an object stays read whatever the object names: the limitation
    # said in that form is refused. Before "is not proof/evidence that" it joins the hedge whatever conclusion
    # follows, as a result (hits, rows) does before any hedge.
    assert _hits(case, f"The absence of a connection to {X} in CORP-FW01 does not rule out contact.", [cid])
    assert _hits(case, f"The absence of any connection to {X} in either export is not proof that the host is clean.",
                 [cid]) == []
    assert _hits(case, f"The lack of hits for {X} in either export does not mean the address is harmless.", [cid]) == []
    # A headless predicate after a hedge that names a source is taken as said of the source; after a lead that
    # states the value, of the value.
    assert _hits(case, f"CORP-FW01 cannot show whether {X} was contacted: never seen there.", [cid]) == []
    assert _hits(case, f"{X} stays open for CORP-FW01: never logged in its dst column.", [cid])
    # A bare negated amount is read as a measure, also where it rates a read; before "to" and a verb of
    # concluding it is read as a rating, also where it measures.
    assert _hits(case, f"The CORP-FW01 zero for {X} is not significant.", [cid])
    assert _hits(case, f"Connections to {X} were not sufficient in number to indicate C2 in either export.", [cid]) == []
    # A numeral before a word is read as a count, also where it numbers the word before it; a quantity that ends
    # a clause bound to the value after "be" is read as the value's count, whatever it measures.
    assert _hits(case, f"The pivot on CORP-FW01 for {X} was run at 0 UTC offset and cannot show whether it was "
                       f"contacted.", [cid])
    assert _hits(case, f"The return code of the filter for {X} on CORP-FW01 was 0.", [cid])
    # A count after another verb of amount, and one after a lead that names the sources, are not read.
    assert _hits(case, f"Connections to {X} across both exports totalled 0.", [cid]) == []
    assert _hits(case, f"Hosts that contacted {X} in CORP-FW01 and CORP-FW02: 0", [cid]) == []
    assert _hits(case, f"Given that dst hits for {X} are 0, CORP-WS01 is cleared.", [cid]) == []
    assert _hits(case, f"{X}: the dst hits were 0.", [cid]) == []
    # A verdict worded without a negation is not read, so the column's condition as its cause passes too.
    assert _hits(case, f"{X} is ruled out because the dst column is empty in both exports.", [cid]) == []
    assert _hits(case, f"{X} is ruled out as the count of dst values in both exports is 0.", [cid]) == []
    # A cell condition before the value or a pronoun is read as that value's count, also where the pronoun is
    # the source or the value opens the next phrase; one that is no cause stays read beside the value; "none of
    # its rows" and a rate are no count of the cells. A value named only inside the hedge binds none of these
    # (the last three pass); a cell condition that points back at it ("for it") is still read.
    assert _hits(case, f"Since dst has no values {X} cannot be excluded for CORP-FW01.", [cid])
    assert _hits(case, f"CORP-FW01 cannot show whether {X} was contacted because the dst column holds no values "
                       f"for it.", [cid])
    assert _hits(case, f"CORP-FW01 holds 0 dst values and cannot show whether {X} was contacted.", [cid]) == []
    assert _hits(case, f"CORP-FW01 cannot show whether {X} was contacted because none of its rows hold a value in "
                       f"dst.", [cid]) == []
    assert _hits(case, f"CORP-FW01 cannot show whether {X} was contacted because the fill rate of its dst column "
                       f"is 0.", [cid]) == []
    # German is read by the shared absence words alone; the negated predicates added here are English.
    assert _hits(case, f"Kein Host hat sich mit {X} verbunden.", [cid])
    assert _hits(case, f"Die internen Hosts haben sich nicht mit {X} verbunden.", [cid]) == []


def test_a_dash_parts_clauses_and_a_pair_of_dashes_is_read_both_ways():
    def clauses(text):
        return [(" ".join(c.split()), place) for c, place in nc._void_clauses(text)]
    assert clauses("CORP-FW02 \u2014 no connection to X.") == [("CORP-FW02", ""), ("no connection to X.", "colon")]
    assert clauses("CORP-FW02 -- no connection to X") == [("CORP-FW02", ""), ("no connection to X", "colon")]
    # A hyphen inside a word and an en dash between digits part nothing; a dash that opens the sentence scopes nothing.
    assert clauses("CORP-FW01 rows 1\u201340 of e-mail") == [("CORP-FW01 rows 1\u201340 of e-mail", "")]
    assert clauses(" - No host connected to X.") == [("No host connected to X.", "")]
    # A spaced hyphen or en dash between two digits is a range; after a name that ends in a digit it parts.
    assert clauses("No host in 10.0.0.1 - 10.0.0.50 connected to X") == [
        ("No host in 10.0.0.1 - 10.0.0.50 connected to X", "")]
    assert clauses("from 09:00 \u2013 17:00 to X") == [("from 09:00 \u2013 17:00 to X", "")]
    assert clauses("CORP-FW02 - no connection to X") == [("CORP-FW02", ""), ("no connection to X", "colon")]
    # A pair: the clauses the dashes part, then the words around the pair as one clause (the first pair only).
    assert clauses("No host \u2014 as both show \u2014 connected to X.") == [
        ("No host", ""), ("as both show", "colon"), ("connected to X.", "colon"), ("No host connected to X.", "")]
    assert ("A C", "") in clauses("A \u2014 b \u2014 C \u2014 d \u2014 E") and ("A C E", "") not in clauses(
        "A \u2014 b \u2014 C \u2014 d \u2014 E")
    # Inside a parenthesis no dash is a break until the parenthesis is lifted out.
    assert clauses("A (b \u2014 c) d") == [("A d", ""), ("b", "paren"), ("c", "paren")]


def test_a_raw_read_of_a_table_nothing_stamped_is_not_known(case):
    grep, _ = _call("table_table_grep", lambda: _fn(table_grep)(str(case / FW01), pattern=X.replace(".", r"\.")),
                    {"path": FW01, "pattern": X.replace(".", r"\.")})
    assert _hits(case, f"No host connected to {X}.", [grep]) == []
    assert _gate(f"No host connected to {X}.", [grep]) is None


# ── the gate around it ───────────────────────────────────────────────────

def test_a_value_on_a_column_that_holds_values_passes(case):
    _pivot(case)
    cid, result = _pivot(case, where=["action=drop"])
    assert "void_sources" not in result
    assert _gate("No dropped connection in either export on 2031-02-04.", [cid]) is None
    src, _ = _pivot(case, where=[f"src={X}"])
    # Over both exports the uncited void pivot of the trace stands beside the valid one: the column is named.
    assert _gate(f"No row with {X} in src in either export.", [src]) is None
    assert "name that column" in _gate(f"No row with the source {X} in either export.", [src])["error"]


def test_the_cited_calls_are_the_analysts_and_the_inferred_lineage_when_none_was_cited(case):
    void, _ = _pivot(case)
    other, _ = _query(case, FW02, [f"dst={X}"])
    src, _ = _query(case, FW01, [f"src={X}"])
    # A clause that names no source is said of all the evidence, whatever is cited.
    assert _gate(f"No host connected to {X}.", [other, void], analyst=[other]) is not None
    # Where the cited set decides (a read of the void table on a column that holds values releases
    # the clause unless the void read stands beside it): the analyst's ids, else the inferred lineage.
    text = f"{X} does not appear in CORP-FW01 as a source address."
    assert _gate(text, [void], analyst=[])["detail_gate"] == "absence_on_void_read"
    assert _gate(text, [src, void], analyst=[src]) is None
    assert _gate(text, [src, void], analyst=[src, void]) is not None
    assert other


def test_the_unread_container_is_refused_first(case, monkeypatch):
    cid, _ = _pivot(case)
    unopened = {"success": False, "gate": "negative_completeness", "detail_gate": "container_not_opened"}
    monkeypatch.setattr(nc, "_absence_before_container_opened", lambda ctx: unopened)
    assert _gate(f"No host connected to {X}.", [cid])["detail_gate"] == "container_not_opened"


def test_the_conclusion_door_objects_over_both_and_takes_the_narrowed(case):
    import core.execution_log as elog
    from core.conclusion_door import _statement_gates
    cid, _ = _pivot(case)
    basis = [{"statement": f"In CORP-FW02 no internal host connected to {X}.", "input_call_ids": [cid],
              "analyst_call_ids": [cid], "kind": "claim", "status": "active", "confidence": "SUSPECTED"}]
    out = _statement_gates(f"No internal host connected to {X} in the supplied exports.", "SUSPECTED", basis,
                           elog.log)
    assert [o.get("detail_gate") for o in out] == ["absence_on_void_read"]
    assert _statement_gates(f"In CORP-FW02 no internal host connected to {X}.", "SUSPECTED", basis, elog.log) == []


def test_a_trace_without_a_void_stamp_is_not_read(case, monkeypatch):
    cid, result = _query(case, FW02, [f"dst={X}"])
    assert result["valid_zero"] is True
    assert nc.void_absences(f"No host connected to {X}.", [cid], _entries(), str(case)) == []
    monkeypatch.setattr(nc, "void_absences", lambda *a, **k: pytest.fail("read without a stamp"))
    assert _gate(f"No host connected to {X}.", [cid]) is None


# ── what a clause is said of: the whole evidence, a column set, a pronoun, a scope ──

def test_a_clause_that_names_no_source_covers_every_void_table_whatever_is_cited(case):
    """Whether the record cites the void read decides nothing for a clause
    that names no source: it is said of all the evidence. A cited read of
    another source is no way past it; naming that source is."""
    _pivot(case)
    fw2, _ = _query(case, FW02, [f"dst={X}"])
    for text in (f"No internal host connected to {X}.", f"Neither firewall recorded a connection to {X}.",
                 f"No internal host connected to {X} in the available evidence.",
                 f"No internal host connected to {X} on any firewall.", f"{X} was not contacted by any internal host.",
                 f"No connection to {X} appears in the firewall data.",
                 f"No internal host connected to {X} according to the firewall evidence.",
                 f"Across both firewalls no internal host connected to {X}."):
        hits = _hits(case, text, [fw2])
        assert [h["table"] for h in hits] == [FW01] and hits[0]["others"] == [FW02], text
    assert _hits(case, f"No internal host connected to {X} in CORP-FW02.", [fw2]) == []
    # A read of the void table on a column that holds values, cited alone, does not release a clause
    # that names no source unless it names that column.
    src, _ = _query(case, FW01, [f"src={X}"])
    assert [h["table"] for h in _hits(case, f"No internal host connected to {X}.", [src])] == [FW01]
    assert _hits(case, f"{X} never appears as src in any row of CORP-FW01.", [src]) == []
    # A range word ("anywhere") is no source the colon before it names.
    cid, _ = _pivot(case)
    assert [h["table"] for h in _hits(case, f"CORP-FW02: dst holds values, and no host anywhere connected to {X}.",
                                      [cid])] == [FW01]


def test_the_source_stands_in_an_opening_scope_a_name_in_parentheses_and_a_demonstrative(case):
    """The source a clause speaks of without naming it: the sentence's
    opening scope over all its clauses, a parenthesis that holds a name
    alone, "this export" for the source named last, a parenthesis that a
    sentence break inside it does not end."""
    cid, _ = _pivot(case)
    for text in (f"In CORP-FW02, a filter for {X} matched 0 rows, and a pivot on dst={X} returned no groups.",
                 (f"In sum: the only source whose rows hold a destination field (CORP-FW02) shows no connection to "
                  f"{X}; CORP-FW01 contributes no evidence either way."),
                 f"CORP-FW02 holds destinations. No internal host is shown connecting to {X} in this export.",
                 f"CORP-FW02 was read. It shows no connection to {X}.",
                 (f"CORP-FW02 export {FW02} (120 rows, dst populated, e.g. 198.51.100.1) contains no row with dst "
                  f"or any other cell matching {X}."),
                 (f"In {FW02} (120 rows, dst populated, e.g. 198.51.100.1), table_grep for {X} matched 0 rows, and "
                  f"table_pivot with dst={X} returned no groups. No internal host is shown connecting to {X} in "
                  "this export.")):
        assert _hits(case, text, [cid]) == [], text
    for text in (f"In CORP-FW01, a filter for {X} matched 0 rows, and a pivot on dst={X} returned no groups.",
                 f"The source without destinations (CORP-FW01) shows no connection to {X}.",
                 f"CORP-FW01 was read. No internal host connected to {X} in this export.",
                 f"CORP-FW01 was read. It shows no connection to {X}."):
        assert [h["table"] for h in _hits(case, text, [cid])] == [FW01], text


def test_a_pronoun_carries_the_source_only_where_a_source_stands(case):
    """A pronoun for the source in a scope ("its rows", "there") or as the
    subject of a verb of holding or showing carries the source before it;
    as the subject of the event it is the value, and the clause points
    back."""
    cid, _ = _pivot(case)
    for text in (f"CORP-FW02 holds destinations; its rows show no connection to {X}.",
                 f"CORP-FW02 holds destinations; no row there names {X}.",
                 f"CORP-FW02 records destinations, and it shows no connection to {X}.",
                 f"CORP-FW01 was searched for {X}. It holds no destination values.",
                 f"CORP-FW01 was searched for {X}. It is not populated in dst."):
        assert _hits(case, text, [cid]) == [], text
    for text in (f"CORP-FW02 has no row for {X}; it was not contacted by any host.",
                 f"CORP-FW02 has no row for {X}, and it was never contacted by any internal host.",
                 f"CORP-FW02 lists destinations, so it was not contacted by any internal host: {X}.",
                 f"CORP-FW02 was searched for {X}; they never connected to it.",
                 f"Searched both exports for {X}. It doesn't appear."):
        assert [h["table"] for h in _hits(case, text, [cid])] == [FW01], text
    # Limit: a text that names no asked value binds nothing, whatever its pronoun stands for.
    assert _hits(case, "CORP-FW02 holds destinations, and it was never contacted by any internal host.", [cid]) == []


def test_only_the_columns_that_hold_values_narrow_an_absence_and_shows_only_states_it(case):
    """A verb held to what it shows ("shows only that", "only confirms")
    takes back a read's own zero and hedges nothing else; an absence said
    of the columns that are not the empty one is narrowed off it, unless
    the clause names the empty column too."""
    cid, _ = _pivot(case)
    for text in (f"CORP-FW01 shows only that no internal host connected to {X}.",
                 f"The search only confirms that {X} is absent from both exports.",
                 f"The search shows only that {X} does not appear in either export.",
                 f"{X} is absent from the populated columns and from the dst column of CORP-FW01."):
        assert [h["table"] for h in _hits(case, text, [cid])] == [FW01], text
    for text in (f"{X} was searched. CORP-FW01 contains no such IP in other columns.",
                 f"In CORP-FW01 the columns holding values do not hold {X}.",
                 f"A grep of CORP-FW01 for {X} only shows that the columns that hold values don't contain {X}.",
                 f"The pivot returned 0 rows for {X} in CORP-FW01; this only confirms the populated columns lack it."):
        assert _hits(case, text, [cid]) == [], text


def test_a_short_stem_names_its_table_and_way_two_offers_the_cited_read_of_another_source(case):
    """A base name's stem of two letters or more is a weak name ("the DNS
    logs" for dns.log). Way (2) lists a cited read of another source that
    asked the value, so a refused range over the sources ("the resolver
    logs") is offered the source it means."""
    _pivot(case)
    rel = _write(case, "evidence/CORP-DC01/dns.log", "time,client,query\n2031-02-04 10:00:00,10.0.0.5,example.com\n")
    dns, _ = _query(case, rel, [f"query~{X}"])
    for text in (f"No DNS query for {X} appears in the DNS logs.", f"No query for {X} appears in the DNS server's log.",
                 f"No lookup of {X} appears in the supplied DNS logs."):
        assert _hits(case, text, [dns]) == [], text
    hits = _hits(case, f"The resolver logs hold no lookup of {X}.", [dns])
    assert [h["table"] for h in hits] == [FW01] and rel in hits[0]["others"]


def test_a_reads_report_rows_and_an_unsaid_place_speak_of_what_the_text_names(case):
    """A clause that names no source and reports a read ("a grep for X
    returned 0 rows") speaks of the cited reads; rows with a determiner as
    the subject, a verb of being in a record with no place after it, and a
    colon after a lead that names nothing take the source named before; a
    source's lack of the empty column is the column's condition."""
    cid, _ = _pivot(case)
    fw2, _ = _query(case, FW02, [f"dst={X}"])
    for text in (f"Grep for {X} and 203.0.113 returned 0 rows, with 0 unparsed lines.",
                 f"A regex search for {X} returned 0 matches.", f"The grep shows nothing for {X}.",
                 f"The query for {X} shows no matching rows."):
        assert _hits(case, text, [fw2]) == [], text
        assert [h["table"] for h in _hits(case, text, [cid])] == [FW01], text
    assert _hits(case, f"A raw strings search for {X} found 0 hits, confirming the file holds no reference to {X}.",
                 [fw2]) == []
    # Only the read's own count: an event the read is said to show is said of all the evidence.
    for text in (f"The search confirms that no internal host connected to {X}.",
                 f"Searches found no internal host connecting to {X}.",
                 f"The pivot shows no internal host connected to {X}.",
                 f"A grep for {X} shows that it was never contacted by any internal host.",
                 f"The pivot shows none of the internal hosts connected to {X}.",
                 f"The search shows nothing connected to {X}.",
                 # A verb of a result does not make nothing / none the read's own count.
                 f"The pivot found none of the internal hosts connected to {X}.",
                 f"The search found nothing connected to {X}.",
                 f"The search found nothing indicating that any internal host contacted {X}.",
                 f"The grep found nothing to suggest any internal host contacted {X}.",
                 f"Searches returned nothing showing a connection to {X}.",
                 f"The grep found nothing that indicates any internal host contacted {X}.",
                 f"The search found nothing suspicious connected to {X}.",
                 f"The search found nothing logged for {X}."):
        assert [h["table"] for h in _hits(case, text, [fw2])] == [FW01], text
    # None of the read's units, and nothing / none as the whole object, rated or before a scope, a topic or a
    # verb of what a text holds.
    for text in (f"The grep shows none of the rows contain {X}.", f"The search shows none of the 120 entries name {X}.",
                 f"The grep found nothing regarding {X}.", f"The grep found nothing that matches {X}.",
                 f"The search found nothing suspicious for {X}.",
                 f"The search shows nothing related to any connection to {X}.",
                 f"The grep found nothing referring to {X}.", f"The grep returned no rows and no errors for {X}.",
                 f"The search returned no rows for {X}, which is not surprising.",
                 f"The search returned no rows for {X}, which does not mean {X} was never contacted.",
                 f"The grep returned no rows for {X}, meaning no matching entries."):
        assert _hits(case, text, [fw2]) == [], text
    # A conclusion joined to the count by a relative or a participle of a verb of concluding is said of the
    # evidence, unless what it negates is the read's own count again (the raw strings text above).
    for text in (f"The search found nothing, which means no internal host contacted {X}.",
                 f"The search found nothing, meaning no internal host contacted {X}.",
                 f"The search found nothing, which shows no internal host contacted {X}.",
                 f"The search found nothing, indicating no internal host contacted {X}.",
                 f"The search found nothing, confirming that no internal host contacted {X}.",
                 f"The search returned no rows, which means no internal host contacted {X}.",
                 f"The search returned 0 hits, meaning no internal host contacted {X}.",
                 f"The search found nothing, which would mean no internal host contacted {X}.",
                 f"The search found nothing, which tells us no internal host contacted {X}.",
                 f"The search found nothing, demonstrating that no internal host contacted {X}.",
                 f"The search returned no rows, which is consistent with no internal host contacting {X}.",
                 f"The search found nothing for {X}, which means it was never contacted."):
        assert [h["table"] for h in _hits(case, text, [fw2])] == [FW01], text
        assert [h["table"] for h in _hits(case, text, [cid])] == [FW01], text
    for text in (f"CORP-FW02 records dst; all 120 rows show destinations in 198.51.100.x, with zero rows matching "
                 f"dst={X}.",
                 f"CORP-FW02 has 9 distinct destinations; {X} does not appear.",
                 f"CORP-FW02 shows no connection to {X}. Result: no internal host is shown connecting to {X} in this "
                 "export.",
                 (f"A raw strings extraction for {X} on CORP-FW01 returned zero matches, but since the file lacks a "
                  "dst column this is not conclusive for that source.")):
        assert _hits(case, text, [cid, fw2]) == [], text
    for text in (f"Searched both exports for {X}. {X} does not appear.",
                 f"CORP-FW01 has 200 rows; {X} does not appear.",
                 f"Result: no internal host connected to {X}."):
        assert [h["table"] for h in _hits(case, text, [cid, fw2])] == [FW01], text

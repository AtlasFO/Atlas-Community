"""The citation result (tools/_gates/citation_support.citation_result): one
record unit (a printed row or a block of field lines), the time forms a row
states and the ones the claim's side completes, the cells a table filter
fixed, and the split of a finding no record binds into ``not_shown`` (a
value stands in no eligible output) and ``shown_apart`` (each value is
shown, no one record holds them), stored with its detail and records and
rendered once for the model, the report and the evidence block.
Invented fixtures only: CORP-WS01/02, jane.doe, 203.0.113.x, dates in 2031."""
from __future__ import annotations

import calendar
import inspect
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from core.execution_log import ExecutionLog
from tools._gates import citation_support as cs

HOSTS = ["CORP-WS01"]
TWO = ["CORP-WS01", "CORP-WS02"]
MINUTE = "2031-05-17 13:42"
COUNT = calendar.timegm((2031, 5, 17, 13, 42, 7))


def _call(cid, lines, path="evidence/ws01/out.txt"):
    return {"type": "tool_call", "call_id": cid, "cmd": f"cat {path}", "success": True,
            "stdout_excerpt": "\n".join(lines)}


def _status(statement, cited, calls=None, hosts=HOSTS, **kw):
    return cs.citation_result(statement, cited, [], "", calls or cited, hosts=hosts, **kw)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(cs, "_ROW_CACHE", {})
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setenv("ATLAS_FINDING_AUTO_DOWNGRADE", "0")


@pytest.fixture
def case(tmp_path):
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "analysis").mkdir()
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/ws01", "kind": "folder"},
        {"label": "CORP-WS02", "path": "evidence/ws02", "kind": "folder"}], "hosts": TWO}))
    return case


@pytest.fixture
def log(case):
    from core import provenance
    l = ExecutionLog()
    l.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
    l.record_dair_call("Analyze", "", False, "", "", "stay", "")
    provenance.reset_cache()
    return l


def _text(log, lines, path="evidence/ws01/out.txt"):
    cid = log.record_tool_call("<py>:strings_strings_grep", True, False, 0, 0, stdout_excerpt="\n".join(lines),
                               evidence_ref=path)
    log.annotate_tool_call(cid, args=json.dumps({"path": path}))
    return cid


# -- the rows and where the output set them apart ---------------------------

def test_printed_rows_are_unchanged_and_the_breaks_name_the_rows_after_a_gap():
    from core.indicators import printed_rows, printed_rows_and_breaks
    entry = _call(1, ["Name : a", "Size : 1", "", "", "Name : b", "plain line"])
    rows, breaks = printed_rows_and_breaks(entry)
    assert rows == printed_rows(entry) == ["name : a", "size : 1", "name : b", "plain line"]
    assert breaks == frozenset({2})
    listed = {"type": "tool_call", "call_id": 2, "cmd": "<py>:strings_strings_grep", "success": True,
              "stdout_excerpt": json.dumps({"success": True, "lines": ["Name : a", "", "Name : b"]})}
    assert printed_rows_and_breaks(listed) == (["name : a", "name : b"], frozenset({1}))


# -- blocks: a record over several lines ------------------------------------

EVENT = ["TimeCreated : 5/17/2031 1:42:07 PM",
         "CommandLine : C:\\Tools\\fetch.exe --quiet --from 203.0.113.9",
         "              --out C:\\ProgramData\\upd.exe",
         "User        : CORP\\jane.doe"]


def test_a_block_binds_a_value_on_one_line_to_the_time_on_another():
    call = _call(1, EVENT)
    res = _status(f"CORP\\jane.doe fetched from 203.0.113.9 at {MINUTE}", [call])
    assert res["status"] == "cited"
    assert res["records"] == [{"call": 1, "span": [0, 3], "digest": res["records"][0]["digest"], "role": "bind"}]
    assert cs.record_rows(call, res["records"][0]) == cs.call_view(call)[0]


def test_a_wrapped_value_stays_in_its_block_and_an_unindented_message_line_ends_it():
    # The file name stands only on the indented continuation of CommandLine.
    assert _status(f"upd.exe was written at {MINUTE}", [_call(1, EVENT)])["status"] == "cited"
    cut = _call(2, [EVENT[0], EVENT[1], "the command completed", "File : C:\\ProgramData\\upd.exe", "Size : 4096"])
    view = cs._view(cut)
    assert view.spans == [(0, 2), (3, 5)]
    assert _status(f"upd.exe was written at {MINUTE}", [cut])["status"] == "shown_apart"


def test_a_blank_line_ends_a_block():
    call = _call(1, ["Entry    : evil.exe", "Run count: 3", "Last run : 2031-05-17 08:05:00", "",
                     "Folder   : invoice.pdf", "Opened   : 2031-05-17 13:42:07"])
    assert _status(f"evil.exe was run at {MINUTE}", [call])["status"] == "shown_apart"
    assert _status("evil.exe was run at 2031-05-17 08:05", [call])["status"] == "cited"


def test_a_key_with_the_shape_of_an_entity_is_a_message_line_not_a_field():
    call = _call(1, ["peer 203.0.113.9: closed at 2031-05-17 08:05:00",
                     "peer 203.0.113.7: opened at 2031-05-17 13:42:07"])
    assert cs._view(call).spans == []
    assert _status(f"203.0.113.9 connected at {MINUTE}", [call])["status"] == "shown_apart"


def test_a_repeated_key_ends_the_block():
    """At the indent it stood at: a key under a later heading of less
    indent is a field of that section
    (test_a_key_repeated_under_a_new_heading_stays_in_its_record...)."""
    assert _status(f"CORP\\svc_backup logged on at {MINUTE}", [_call(1, [
        "TimeCreated : 2031-05-17 13:42:07", "Subject : CORP\\svc_backup", "Target : x",
        "Subject : CORP\\jane.doe", "Target : y"])])["status"] == "cited"
    two = _call(2, ["TimeCreated : 2031-05-17 13:42:07", "Subject : CORP\\svc_backup",
                    "Subject : CORP\\jane.doe", "Target : y"])
    assert _status(f"CORP\\jane.doe logged on at {MINUTE}", [two])["status"] == "shown_apart"


def test_a_key_holding_a_claim_name_or_a_case_host_is_a_message_at_bind_time():
    call = _call(1, ["Started : 2031-05-17 13:42:07", "upd_svc2 : stopped", "corp-ws02 : reachable", "State : ok"])
    view = cs._view(call)
    assert view.spans == [(0, 4)]            # read without the case's hosts
    assert [list(b) for b in view.blocks(cs.claim_terms("x", HOSTS))] == [[0, 1, 2, 3]]
    assert [list(b) for b in view.blocks(cs.claim_terms("the service upd_svc2 changed", HOSTS))] == [[2, 3]]
    assert [list(b) for b in view.blocks(cs.claim_terms("x", TWO))] == [[0, 1]]


def test_each_line_is_read_on_its_own_never_a_joined_text():
    call = _call(1, ["Started : 2031-05-17 13:42:07", "Peer    : 203.0.113.", "Rest    : 9 seen"])
    res = _status(f"203.0.113.9 connected at {MINUTE}", [call])
    assert res["status"] == "not_shown" and "203.0.113.9" in res["detail"]


def test_the_presence_check_and_a_quotation_read_the_same_block():
    header = _call(1, ["From: jane.doe@example.com", "Date: May 17, 2031 13:42:07", "Subject: Quarterly figures"])
    stmt = f'jane.doe@example.com sent the mail "Quarterly figures" at {MINUTE}'
    assert cs.shown_values(stmt, [header], hosts=HOSTS)["unshown"] == []
    quoted = _status(f'A mail with the subject "Quarterly figures" was sent at {MINUTE}', [header])
    assert quoted["status"] == "cited" and quoted["records"][0]["span"] == [0, 2]


def test_the_ceilings_that_stay_per_line_are_pinned():
    digest = "d41d8cd98f00b204e9800998ecf8427e"
    block = _call(1, ["Name : upd.exe", f"MD5  : {digest}"])
    assert cs.unshown_pairs(f"upd.exe has MD5 {digest}", [block]) != []       # a file and its hash: one row
    assert cs.quote_rows(["quarterly figures"], ["subject : quarterly", "figures : attached"]) == {}


# -- the forms of a time ----------------------------------------------------

def test_the_written_forms_a_row_states():
    assert cs._row_times("timecreated : 5/17/2031 1:42:07 pm") == {MINUTE}
    assert cs._row_times("2031-05-17t15:42:07+02:00 logon") == {"2031-05-17 15:42", MINUTE}
    assert cs._row_times("date: may 17, 2031 13:42:07") == {MINUTE}
    assert cs._row_times("2031/05/17 13:42:07 link up") == {MINUTE}


def test_a_12_hour_clock_is_its_24_hour_minute_and_never_the_hour_it_writes():
    for row in ("05/17/2031 01:42:07 pm", "05/17/2031 01:42 PM", "5/17/2031 1:42 pm", "may 17, 2031 1:42 pm",
                "17 may 2031 1:42 pm", "5/17/2031 1:42 p.m.", "sent: may 17, 2031 at 1:42 p.m.",
                "2031-05-17 01:42:07 pm logon", "2031/05/17 01:42 p.m.", "5/17/2031  1:42  pm"):
        assert cs._row_times(row) == {MINUTE}, row
    # A marker this reader does not read (a letter glued to the clock):
    # no minute, never the bare hour.
    assert cs._row_times("5/17/2031 1:42p logon") == set()
    assert cs.claim_terms("203.0.113.9 connected at 5/17/2031 1:42p", HOSTS)["times"] == set()
    assert cs.claim_terms("203.0.113.9 connected at 5/17/2031 1:42 p.m.", HOSTS)["times"] == {MINUTE}
    # A word that only begins like a marker is a word: the 24-hour clock stands.
    assert cs._row_times("05/17/2031 13:42:07 amcache entry") == {MINUTE}


def test_a_date_cell_takes_the_24_hour_clocks_of_its_row_and_no_part_of_a_longer_run():
    assert cs._row_times("05/17/2031,13:42:07,utc,macb") == {MINUTE}          # date and clock cells apart
    assert cs._row_times("05/17/2031 1:42:07") == {"2031-05-17 01:42"}        # never "42:07"
    assert cs._row_times("05/17/2031,01:42:07 pm,utc") == set()               # not the hour it writes
    assert cs._row_times("05/17/2031,01:42:07  pm,utc") == set()
    assert cs._row_times("05/17/2031,mac 00:13:42:07:aa:bb") == set()
    # A name that begins like a marker is a name: the clock reads as written.
    assert cs._row_times("05/17/2031,14:05:00,am_setup.exe") == {"2031-05-17 14:05"}
    assert cs._row_times("05/17/2031,09:42:07 pm-powersave.log") == {"2031-05-17 09:42"}


def test_a_claims_time_is_read_in_every_form_a_row_writes():
    for written in ("5/17/2031 1:42:07 PM", "5/17/2031 1:42 PM", "May 17, 2031 1:42 PM", "17 May 2031 13:42",
                    "May 17, 2031 at 1:42 PM", "2031-05-17 at 13:42", "5/17/2031 at 1:42 PM", "2031-05-17t13:42:07z",
                    "September 17, 2031 13:42", "2031-05-17 01:42 PM", "17.05.2031 13:42", "17-May-2031 13:42:07"):
        want = {MINUTE.replace("-05-", "-09-")} if written.startswith("Sep") else {MINUTE}
        assert cs.claim_terms(f"203.0.113.9 connected at {written}", HOSTS)["times"] == want, written
    # An offset converts the claim to UTC; a span's end is no offset.
    assert cs.claim_terms("sent 17 May 2031 13:42 -0400", HOSTS)["times"] == {"2031-05-17 17:42"}
    assert cs.claim_terms("active 17 May 2031 13:42-13:50", HOSTS)["times"] == {MINUTE}
    assert cs.claim_terms("GET at [17/May/2031:09:42:07 -0400]", HOSTS)["times"] == {MINUTE}
    for none in ("Mayday 17, 2031 1:42 PM", "at 1:42 PM on 5/17/2031", "issued 04 Mar 2031, no clock"):
        assert cs.claim_terms(f"203.0.113.9 seen {none}", HOSTS)["times"] == set(), none


def test_a_claims_iso_time_reads_as_the_entity_extractor_reads_it():
    from core.entities import checkable_entities
    for written in ("2031-05-17T13:42:07Z", "2031-05-17T15:42:07+02:00", "2031-05-17T15:42:07+0200",
                    "2031-05-17 08:42:07-05:00", "2031-05-17 13:42-05:00", "2031-05-17 13:42:07.123456",
                    "2031-05-17 13:42:07.5Z", "2031-05-17 10:16:00-10:48:00", "2031-05-17 13:42-13:50",
                    "2031-05-17 13:42", "2031-05-17T13:42Z", "2031-05-17 15:42+02:00", "2031-05-17 15:42+0200"):
        text = f"203.0.113.9 connected at {written} from CORP-WS01"
        stamps = {e[3:].replace("T", " ") for e in checkable_entities(text, HOSTS) if e.startswith("ts:")}
        assert stamps and cs.claim_terms(text, HOSTS)["times"] == stamps, written
    assert cs.claim_terms("at 2031-05-17 13:42-05:00", HOSTS)["times"] == {MINUTE}     # a span, as written
    assert cs.claim_terms("at 2031-05-17 10:16:00-10:48:00", HOSTS)["times"] == {"2031-05-17 10:16"}


def test_a_claim_and_a_row_meet_in_any_dated_form():
    calls = [_call(1, ["2031-05-17 13:42:07 connect 203.0.113.9:443"]),
             _call(2, ["5/17/2031 1:42 PM connect 203.0.113.9:443"]),
             _call(3, ["May 17, 2031 1:42 PM connect 203.0.113.9:443"])]
    for written in ("5/17/2031 1:42:07 PM", "5/17/2031 1:42 PM", "May 17, 2031 1:42 PM", "17 May 2031 13:42", MINUTE):
        terms = cs.claim_terms(f"203.0.113.9 connected at {written}", HOSTS)
        assert [cs.call_shows(terms, c)["times"] for c in calls] == [{MINUTE}] * 3, written
    # Twelve hours off is another minute: no "1:42 PM" row shows 01:42.
    night = cs.claim_terms("203.0.113.9 connected at 2031-05-17 01:42", HOSTS)
    assert [cs.call_shows(night, c) for c in calls] == [None, None, None]
    # A claim in a row's form is held to its minute like an ISO one.
    apart = _call(4, ["peer 203.0.113.9: closed at 2031-05-17 08:05:00", "peer 203.0.113.7: opened at 5/17/2031 1:42:07 PM"])
    assert (_status("203.0.113.9 connected at 5/17/2031 1:42:07 PM", [apart])["status"]
            == _status(f"203.0.113.9 connected at {MINUTE}", [apart])["status"] == "shown_apart")
    assert MINUTE in cs.citation_line(_status("203.0.113.9 connected at 5/17/2031 1:42:07 PM", [apart]))


def test_the_year_of_a_month_name_time_picks_no_row_of_the_evaluators_block(case, log):
    rows = [f"May 17, 2031 8:0{i} AM heartbeat {i}" for i in range(8)]
    rows += ["May 17, 2030 8:09 AM heartbeat", "May 17, 2031 1:42 PM connect 203.0.113.9:443"]
    with patch("core.execution_log.log", log):
        head = cs.cited_output("203.0.113.9 connected at May 17, 2031 1:42 PM", "", [_text(log, rows)]).splitlines()[0]
    assert "10 rows" in head and "1 match the finding's values" in head


def test_a_date_with_no_clock_leaves_no_year_to_pick_rows_by(case, log):
    rows = [f"May 17, 2031 8:0{i} AM heartbeat {i}" for i in range(8)]
    rows += ["May 17, 2030 8:09 AM heartbeat", "May 17, 2031 1:42 PM connect 203.0.113.9:443"]
    for day in ("on May 17, 2031", "on 17 May 2031", "on 17.05.2031", "on 17/May/2031"):
        with patch("core.execution_log.log", log):
            head = cs.cited_output(f"203.0.113.9 connected {day}", "", [_text(log, rows)]).splitlines()[0]
        assert "10 rows" in head and "1 match the finding's values" in head, day


def test_a_word_that_begins_like_a_month_takes_no_number_out():
    for text, kept in (("Marked 3 4624 events", "4624"), ("decrypted 2 4096-bit keys", "4096")):
        assert kept in cs._DATE_PART_RE.sub(" ", text), text
    for day in ("on May 17, 2031", "17-May-2031", "Sept. 17 2031", "17.05.2031"):
        assert "2031" not in cs._DATE_PART_RE.sub(" ", day), day


def test_the_syslog_form_reads_on_one_line_as_the_index_reads_it():
    minute = {"2031-05-17 13:42"}
    assert cs._claim_side(minute, "may 17 13:42:01 host sshd")[0] == minute
    # A count that begins the next line is no year: both sides read the stamp.
    assert cs._claim_side(minute, "may 17 13:42:01\n2031 rows")[0] == minute
    for row in ("may\n17 13:42:01 host", "mayday 17 13:42:01 host", "may 17 13:42:01 2031 host"):
        assert cs._claim_side(minute, row)[0] == set(), row
    assert cs._claim_side({"2031-03-17 13:42"}, "marked 17 13:42:01 rows")[0] == set()


def test_a_row_that_states_a_time_does_not_borrow_the_next_rows():
    terms = cs.claim_terms(f"203.0.113.9 connected at {MINUTE}", HOSTS)
    nxt = "2031-05-17 13:42:07 session opened"
    assert cs.call_shows(terms, _call(1, ["connect 203.0.113.9:443", nxt]))["rows"] == [0, 1]
    assert cs.call_shows(terms, _call(2, ["2031-05-17 08:05:00 connect 203.0.113.9:443", nxt])) is None
    # A one-digit US date is a stated time now: its row no longer borrows.
    assert cs.call_shows(terms, _call(3, ["5/17/2031 8:05:00 AM connect 203.0.113.9:443", nxt])) is None


def test_a_name_line_with_its_time_on_the_next_line_is_still_bound():
    sid = "S-1-5-21-1111111111-2222222222-3333333333-1105"
    call = _call(1, [f"Username : jane.doe [{sid}]", "LastWrite : 2031-05-17 13:42:07Z"])
    assert cs.citation_result(f"The profile of {sid} was last written at {MINUTE}", [call], [], "CORP-WS01",
                              [call], hosts=HOSTS)["status"] == "cited"


# -- a Unix time count, read from the claim's side --------------------------

@pytest.mark.parametrize("line", [
    f"{COUNT}|/tmp/upd.sh|203.0.113.9", f"{COUNT}.250 connect 203.0.113.9:443",
    json.dumps({"line": f"0|{COUNT}|203.0.113.9"}), f"{COUNT * 1000} tcp 203.0.113.9",
    f"type=SYSCALL msg=audit({COUNT}.250:812): addr=203.0.113.9"])
def test_a_count_in_the_stated_minute_beside_a_value_binds(line):
    assert _status(f"203.0.113.9 connected at {MINUTE}", [_call(1, [line])])["status"] == "cited"


@pytest.mark.parametrize("line", [
    f"{COUNT + 3600}|203.0.113.9", f"S-1-5-21-{COUNT}-1 203.0.113.9", f"seq {COUNT}:{COUNT + 1} 203.0.113.9",
    "auid=4294967295 addr=203.0.113.9", f"v{COUNT} 203.0.113.9", f"{COUNT}.1.2 203.0.113.9"])
def test_a_count_outside_the_minute_or_inside_a_longer_token_does_not(line):
    assert cs._claim_side({MINUTE}, line.lower())[1] == set()
    assert _status(f"203.0.113.9 connected at {MINUTE}", [_call(1, [line])])["status"] != "cited"


def test_auid_reads_by_shape_and_fails_by_moment():
    assert cs._COUNT_TOKEN_RE.search("auid=4294967295 ses=3").group(0) == "4294967295"
    assert cs._claim_side({MINUTE}, "auid=4294967295 ses=3") == (set(), set())
    assert cs._claim_side({"2106-02-07 06:28"}, "auid=4294967295 ses=3")[1] == {"2106-02-07 06:28"}


def test_a_count_alone_is_no_sighting_of_the_minute():
    """A byte offset of a strings listing can fall in any minute."""
    calls = [_call(1, [f"{COUNT} MZ this program cannot be run"]), _call(2, ["connect 203.0.113.9:443"])]
    res = _status(f"203.0.113.9 connected at {MINUTE}", [calls[1]], calls)
    assert res["status"] == "not_shown" and res["detail"] == f"no tool output in the trace shows {MINUTE}"
    terms = cs.claim_terms(f"203.0.113.9 connected at {MINUTE}", HOSTS)
    assert cs._sightings(terms, [f"ts:{MINUTE}"], calls)[f"ts:{MINUTE}"]["state"] == "nowhere"


# -- syslog's yearless date -------------------------------------------------

def test_a_yearless_date_binds_in_its_record_and_is_a_sighting_on_its_own():
    stmt = f"203.0.113.9 logged in at {MINUTE}"
    line = "May 17 13:42:01 corp-ws01 sshd[411]: Accepted password for root from 203.0.113.9"
    assert _status(stmt, [_call(1, [line])])["status"] == "cited"
    assert _status(stmt, [_call(1, [line.replace("May 17", "May 18")])])["status"] == "not_shown"
    apart = [_call(1, ["May 17 13:42:01 corp-ws01 cron[9]: job started"]), _call(2, ["peer 203.0.113.9 seen"])]
    res = _status(stmt, [apart[1]], apart)
    assert res["status"] == "shown_apart" and "nowhere" not in {v["state"] for v in res["values"]}
    # A line that goes on with a year is another form, read with its own year.
    assert cs._claim_side({MINUTE}, "sat may 17 13:42:01 2030 x")[0] == set()


# -- the cells a table call's filter fixed ----------------------------------

def _query(cid, where, rows, tool="table_table_query"):
    return {"type": "tool_call", "call_id": cid, "cmd": f"<py>:{tool}", "mcp_tool": tool, "success": True,
            "stdout_excerpt": json.dumps({"success": True, "rows": rows, "row_count": len(rows)}),
            "args": json.dumps({"path": "analysis/ws01/system.csv", "where": where,
                                "columns": ["TimeCreated", "ServiceName", "ImagePath"]})}


SERVICE = [{"TimeCreated": "2031-05-17 13:42:07", "ServiceName": "upd_svc2", "ImagePath": "C:\\ProgramData\\u.bin"}]
INSTALLED = f"A service was installed (event id 7045) at {MINUTE}"


@pytest.mark.parametrize("tool", ["table_table_query", "table_table_pivot"])
def test_an_equality_filter_holds_its_cell_in_every_returned_row(tool):
    assert _status(INSTALLED, [_query(1, ["EventId=7045"], SERVICE, tool)])["status"] == "cited"
    both = _query(2, ["EventId=7045", "Provider = Service Control Manager"], SERVICE, tool)
    assert _status(INSTALLED, [both])["status"] == "cited"
    assert cs._view(both).where_text == "EventId = 7045, Provider = Service Control Manager"
    assert cs.shown_values(INSTALLED, [both], hosts=HOSTS)["unshown"] == []


@pytest.mark.parametrize("where, rows", [(["EventId~7045"], SERVICE), (["EventId!=7045"], SERVICE),
                                         (["EventId=7045"], []), (["EventId>7044"], SERVICE)])
def test_another_operator_or_no_row_fixes_no_cell(where, rows):
    res = _status(INSTALLED, [_query(1, where, rows)])
    assert res["status"] == "not_shown" and "7045" in res["detail"]


def test_a_filter_of_another_tool_fixes_nothing():
    assert _status(INSTALLED, [_query(1, ["EventId=7045"], SERVICE, "table_table_stack")])["status"] == "not_shown"


def _filtered(log, where, rows):
    q = log.record_tool_call("<py>:table_table_query", True, False, 0, 0,
                             stdout_excerpt=json.dumps({"success": True, "rows": rows, "row_count": len(rows)}),
                             evidence_ref="analysis/ws01/system.csv")
    log.annotate_tool_call(q, args=json.dumps({"path": "analysis/ws01/system.csv", "where": where}))
    return q


def test_the_evaluators_matcher_names_a_fixed_cell_as_every_rows_and_counts_the_other_values(case, log):
    def head(where, rows=SERVICE * 2):
        with patch("core.execution_log.log", log):
            return cs.cited_output(INSTALLED, "", [_filtered(log, where, rows)]).splitlines()[0]
    # Each row states the minute beside the fixed cell: a record of both, as the row test binds it.
    assert "every row holds event id 7045 (the filter); 2 match the finding's other values" in head(["EventId=7045"])
    assert "Atlas's matcher matched none of the finding's values" in head(["EventId~7045"])
    early = [{**SERVICE[0], "TimeCreated": "2031-05-17 10:00:00"}]
    assert ("every row holds event id 7045 (the filter); Atlas's matcher matched none of the finding's other values"
            in head(["EventId=7045"], early))


def test_a_fixed_cell_takes_no_room_from_the_calls_after_it(case, log):
    rows = [{"ServiceName": f"svc{i}", "ImagePath": f"C:\\p\\{i}.exe", "TimeCreated": "2031-05-17 10:00:00"}
            for i in range(40)] + SERVICE
    finding = f"Service upd_svc2 was installed (event id 7045) at {MINUTE} from C:\\ProgramData\\u.bin by jane.doe"
    later = [f"2031-05-17 13:4{i % 10}:00 note {i} jane.doe ok" for i in range(30)]
    for where in (["EventId=7045"], ["EventId~7045"]):
        q = _filtered(log, where, rows)
        b = _text(log, later + ["2031-05-17 13:42:07 upd_svc2 started from C:\\ProgramData\\u.bin by jane.doe"])
        with patch("core.execution_log.log", log):
            heads = [line for line in cs.cited_output(finding, "", [q, b], room=1600).splitlines()
                     if line.startswith("[call")]
        assert "41 rows; " in heads[0] and "1 match the finding's" in heads[0] and "shown 1 " in heads[0]
        assert "31 rows, all shown" in heads[1]


# -- the split: shown apart, or not shown -----------------------------------

def test_values_in_one_call_and_in_different_calls_are_worded_as_what_the_check_found():
    one = _call(1, ["connect 203.0.113.9:443", "padding", "2031-05-17 13:42:07 logon jane.doe"])
    res = _status(f"203.0.113.9 connected at {MINUTE}", [one])
    assert res["status"] == "shown_apart"
    assert res["detail"] == (f"call 1 prints 203.0.113.9, {MINUTE} in separate parts of its output; Atlas's row "
                             "check finds no one row or block holding them together")
    two = [_call(1, ["connect 203.0.113.9:443"]), _call(2, ["2031-05-17 13:42:07 logon jane.doe"])]
    res2 = _status(f"203.0.113.9 connected at {MINUTE}", [two[0]], two)
    assert res2["detail"].startswith(f"tool output shows 203.0.113.9 (call 1), {MINUTE} (call 2), in different calls;")
    assert [r["role"] for r in res2["records"]] == ["value", "value"]
    for text in (res["detail"], res2["detail"], cs.citation_line(res), cs.citation_line(res2)):
        assert "separate records" not in text and "leave" not in text
    assert cs.citation_line(res).endswith("A call that prints them in one row (a parsed table) binds them: "
                                          "cite it if one does.")


def test_a_name_no_output_holds_is_not_shown_though_its_minute_is(case):
    calls = [_call(1, ["2031-05-17 13:42:07 scheduler tick"])]
    res = cs.citation_result(f"Scheduled task upd_svc2 ran on CORP-WS01 at {MINUTE}", calls, [], "CORP-WS01",
                             calls, hosts=TWO)
    assert res["status"] == "not_shown" and res["detail"] == "no tool output in the trace shows upd_svc2"
    assert cs.citation_line(res).startswith("no call in the trace shows upd_svc2; the report states that.")


def test_a_row_binding_all_but_the_host_label_is_not_shown_and_names_the_host():
    calls = [_call(1, ["2031-05-17 13:42:07 scheduler started upd_svc2"])]
    stmt = f"Scheduled task upd_svc2 ran on CORP-WS01 at {MINUTE}"
    assert cs.citation_result(stmt, calls, [], "CORP-WS01", calls, hosts=HOSTS)["status"] == "cited"
    res = cs.citation_result(stmt, calls, [], "CORP-WS01", calls, hosts=TWO)
    assert res["status"] == "not_shown"
    assert res["detail"] == f"call 1 prints upd_svc2 with {MINUTE} in a row that does not name CORP-WS01"
    assert "or correct the host" in cs.citation_line(res)


def test_a_value_only_another_hosts_call_holds_is_not_shown(case, log):
    other = _text(log, ["2031-05-17 13:42:07 connect 203.0.113.9:443"], path="evidence/ws02/fw.log")
    own = _text(log, ["2031-05-17 13:42:09 logon jane.doe"], path="evidence/ws01/sec.log")
    by = log.index().by_call_id
    calls = [e for e in log._entries if e.get("type") == "tool_call"]
    with patch("core.execution_log.log", log):
        res = cs.citation_result(f"CORP-WS01 reached 203.0.113.9 at {MINUTE}", [by[own]], [], "CORP-WS01",
                                 calls, hosts=TWO, case_dir=str(case))
    assert res["status"] == "not_shown"
    assert f"203.0.113.9 stands only in output read from corp-ws02 (call {other}), not from CORP-WS01" in res["detail"]
    assert "Cite a call that read the host the finding names, or correct the host." in cs.citation_line(res)


def test_a_value_only_asked_for_is_said_so():
    grep = {"type": "tool_call", "call_id": 1, "cmd": "<py>:table_table_grep", "success": True,
            "stdout_excerpt": json.dumps({"success": True, "path": "analysis/ws01/fw.csv", "pattern": "203.0.113.77",
                                          "hits": [{"ts": "2031-05-17 13:42:07", "dst": "203.0.113.9"}],
                                          "hit_count": 1}),
            "args": json.dumps({"path": "analysis/ws01/fw.csv", "pattern": "203.0.113.77|203.0.113.9"})}
    res = _status(f"203.0.113.77 connected at {MINUTE}", [grep])
    assert res["status"] == "not_shown"
    assert res["detail"] == "203.0.113.77 was asked for (call 1) and no row printed it"
    assert "Read what was asked for first, or leave that detail out." in cs.citation_line(res)


def test_the_line_of_a_value_shown_nowhere_is_unchanged():
    calls = [_call(1, ["connect 203.0.113.9:443"])]
    res = _status("Beacon to 203.0.113.77 at 2031-05-17 08:05", calls)
    assert cs.citation_line(res) == ("no call in the trace shows 203.0.113.77, 2031-05-17 08:05; the report "
                                     "states that. Cite the call whose row carries it, or leave that detail out.")
    assert cs.citation_status("Beacon to 203.0.113.77 at 2031-05-17 08:05", calls, [], "", calls, hosts=HOSTS) == (
        "not_shown", [], "no tool output in the trace shows what it names (203.0.113.77, 2031-05-17 08:05)")


# -- the attribution gates read the same record -----------------------------

def test_the_identity_gate_binds_within_a_block_and_not_across_blocks():
    from tools._gates._identity_rows import binding_rows

    def ctx(calls):
        return SimpleNamespace(description=f"CORP\\jane.doe ran upd.exe at {MINUTE}", host="", linked_call_id=0,
                               input_call_ids=[c["call_id"] for c in calls], log=MagicMock(),
                               idx=SimpleNamespace(by_call_id={c["call_id"]: c for c in calls},
                                                   by_type={"tool_call": calls}))
    block = _call(1, ["Image : C:\\ProgramData\\upd.exe", "User  : CORP\\jane.doe"])
    apart = _call(2, ["Image : C:\\ProgramData\\upd.exe", "Size  : 4096", "", "User  : CORP\\jane.doe",
                      "Logon : interactive"])
    assert binding_rows(ctx([block]), ["jane.doe"])[0] is True
    assert binding_rows(ctx([apart]), ["jane.doe"])[0] is False


def test_the_identity_gate_binds_on_a_minute_the_claim_writes_in_a_rows_form():
    from tools._gates._identity_rows import binding_rows

    def ctx(calls):
        return SimpleNamespace(description="jane.doe was logged on at 5/17/2031 1:42 PM", host="", linked_call_id=0,
                               input_call_ids=[c["call_id"] for c in calls], log=MagicMock(),
                               idx=SimpleNamespace(by_call_id={c["call_id"]: c for c in calls},
                                                   by_type={"tool_call": calls}))
    assert cs.claim_terms("jane.doe was logged on at 5/17/2031 1:42 PM", HOSTS)["times"] == {MINUTE}
    for row in ("2031-05-17 13:42:07 session of jane.doe", "5/17/2031 1:42:09 PM session of jane.doe"):
        assert binding_rows(ctx([_call(1, [row])]), ["jane.doe"])[0] is True, row
    for row in ("2031-05-17 01:42:07 session of jane.doe", "5/17/2031 1:42:09 AM session of jane.doe"):
        assert binding_rows(ctx([_call(2, [row])]), ["jane.doe"])[0] is False, row


# -- what the evaluator reads -----------------------------------------------

def test_cited_output_names_the_filter_the_bound_block_and_the_counts_moment(case, log):
    q = log.record_tool_call("<py>:table_table_query", True, False, 0, 0,
                             stdout_excerpt=json.dumps({"success": True, "rows": SERVICE, "row_count": 1}),
                             evidence_ref="analysis/ws01/system.csv")
    log.annotate_tool_call(q, args=json.dumps({"path": "analysis/ws01/system.csv", "where": ["EventId=7045"]}))
    filler = [f"Note{i} : nothing of interest here, entry {i}" for i in range(30)]
    blk = _text(log, [*EVENT, "", *filler])
    cnt = _text(log, [f"{COUNT}|/tmp/upd.sh|203.0.113.9"])
    with patch("core.execution_log.log", log):
        head = cs.cited_output(INSTALLED, "", [q]).splitlines()[0]
        assert "(every row matched EventId = 7045, the call's filter)" in head
        # The count names the fixed cell as every row's and counts the rest:
        # it never denies what the head states.
        assert "every row holds event id 7045 (the filter); 1 match the finding's other values" in head
        finding = f"CORP\\jane.doe fetched from 203.0.113.9 at {MINUTE}"
        whole = cs.cited_output(finding, "", [blk])
        # The record's minute row counts with its value rows; a minute row of
        # no bound record would not (a time alone picks no row).
        assert "3 match the finding's values; rows #1-#4 print one record" in whole.splitlines()[0]
        room = sum(len(line) + 6 for line in EVENT) + 40
        tight = cs.cited_output(finding, "", [blk], room=room)
        shown = [line for line in tight.splitlines() if line.startswith("  #")]
        assert [line.split()[0] for line in shown][:4] == ["#1", "#2", "#3", "#4"]
        assert sum(len(line) for line in shown) <= room and "rows #1-#4 print one record" in tight
        assert f"{COUNT} (2031-05-17 13:42:07 UTC)|/tmp/upd.sh" in cs.cited_output(
            f"203.0.113.9 connected at {MINUTE}", "", [cnt])
        # A tab-separated line (a sensor's connection log): the tab ends the
        # count for the row test, so the moment is read before the escape.
        tsv = _text(log, [f"{COUNT}.204913\tCa1\t10.0.0.5\t203.0.113.9\t443"])
        assert f"{COUNT}.204913 (2031-05-17 13:42:07 UTC)\\tCa1" in cs.cited_output(
            f"203.0.113.9 connected at {MINUTE}", "", [tsv])


# -- stored once, read by every consumer ------------------------------------

def _record(log, statement, cited, tier="LIKELY"):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log), \
            patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        return record_finding(statement, tier, "log", host="CORP-WS01", linked_call_id=cited[0],
                              input_call_ids=list(cited))


def _claim(case):
    from core.claim_graph import load_graph
    return next(n for n in load_graph(case)["nodes"].values() if n.get("kind") == "claim")


def _stored(case, log, statement, cited):
    """A claim node as the record door writes it: the status with its detail and records."""
    from core.claim_graph import upsert_claim_from_finding
    by = log.index().by_call_id
    calls = [e for e in log._entries if e.get("type") == "tool_call"]
    with patch("core.execution_log.log", log):
        res = cs.citation_result(statement, [by[c] for c in cited], [], "CORP-WS01", calls, hosts=TWO,
                                 case_dir=str(case))
    fid = log.record_finding(statement, "LIKELY", "log", cited[0], "", input_call_ids=cited, host="CORP-WS01")
    upsert_claim_from_finding(case, statement=statement, confidence="LIKELY", source="log", host="CORP-WS01",
                              finding_call_id=fid, linked_call_id=cited[0], input_call_ids=cited,
                              analyst_call_ids=cited, citation_status=res["status"], citation=res)
    return _claim(case)


def test_a_shown_apart_finding_is_stored_told_and_reported_as_shown(case, log):
    a = _text(log, ["connect 203.0.113.9:443 established"], path="evidence/ws01/fw.log")
    b = _text(log, ["2031-05-17 13:42:07 logon jane.doe"], path="evidence/ws01/sec.log")
    stmt = f"CORP-WS01 reached 203.0.113.9 at {MINUTE}"
    r = _record(log, stmt, [a, b])
    assert r["success"] is True, r
    assert r["citation"].startswith(f"tool output shows 203.0.113.9 (call {a}), {MINUTE} (call {b}), in different")
    assert "leave" not in r["citation"] and "separate records" not in r["citation"]
    node = _claim(case)
    assert node["citation_status"] == "shown_apart" and node["citation_detail"] in r["citation"]
    assert [(x["call"], x["role"]) for x in node["citation_records"]] == [(a, "value"), (b, "value")]

    from tools.reasoning import _pre_report_check
    with patch("core.execution_log.log", log):
        out = _pre_report_check(apply_remedies=True)
    apart = next(w for w in out["warnings"] if w.startswith("Findings whose values tool output shows"))
    assert "Not blocking" in apart and not any(w.startswith("Findings no tool output shows") for w in out["warnings"])
    node = _claim(case)
    assert node["citation_status"] == "shown_apart" and len(node["citation_records"]) == 2

    from core.report_projection import _CITATION_FIELDS, _citation_gap_line
    line = _citation_gap_line(node, "F-001", stmt)
    assert line == f"F-001: {node['citation_detail']}." and "no tool output" not in line
    assert "citation_records" not in _CITATION_FIELDS
    from dashboard.read_models import _node_brief
    assert _node_brief(node)["citation_status"] == "shown_apart"

    from core.evidence_resolver import APART_NOTE, resolve_claim_evidence
    with patch("core.execution_log.log", log):
        pack = resolve_claim_evidence(case, node)
    assert pack.selection_mode == "correlated" and pack.unresolved_note == APART_NOTE
    assert {e.provenance for e in pack.events} == {"shown apart"} and {e.call_id for e in pack.events} == {a, b}
    assert "separate records" not in APART_NOTE + apart


def test_a_confirmed_finding_shown_apart_is_recorded_as_likely(case, log):
    a = _text(log, ["connect 203.0.113.9:443 established", "padding", "2031-05-17 13:42:07 logon jane.doe"])
    r = _record(log, f"CORP-WS01 reached 203.0.113.9 at {MINUTE}", [a], tier="CONFIRMED")
    assert r["confidence"] == "LIKELY" and r["tier_auto_downgrade_reason"] == "citation_values_not_shown"
    assert "in separate parts of its output" in r["citation"] and "binds them" in r["citation"]


def test_a_not_shown_gap_line_names_only_what_no_output_holds():
    from core.report_projection import _citation_gap_line
    node = {"citation_status": "not_shown", "citation_detail": "no tool output in the trace shows 203.0.113.77"}
    stmt = f"203.0.113.77 reached 203.0.113.9 at {MINUTE}"
    assert _citation_gap_line(node, "F-002", stmt) == "F-002: no tool output in the trace shows 203.0.113.77."
    legacy = _citation_gap_line({"citation_status": "not_shown"}, "F-002", stmt)
    assert legacy == f"F-002: no tool output in the trace shows what it names (203.0.113.77, 203.0.113.9, {MINUTE})."
    assert _citation_gap_line({"citation_status": "shown_apart"}, "F-003", stmt).startswith(
        "F-003: tool output shows the values it names;")


def test_a_conclusion_that_keeps_a_claims_words_carries_status_detail_and_records():
    from core.conclusion_door import _CITATION_KEYS
    assert _CITATION_KEYS == ("citation_status", "citation_detail", "citation_records")


# -- the evidence block reads the stored records ----------------------------

def _index(case, windows):
    import sqlite3
    conn = sqlite3.connect(str(case / "analysis" / "evidence_index.db"))
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS sources (
        source_id INTEGER PRIMARY KEY, call_id INTEGER, tool TEXT,
        source_path TEXT, source_hash TEXT, line_count INTEGER,
        byte_count INTEGER, truncated INTEGER, ingested_at TEXT);
    CREATE TABLE IF NOT EXISTS windows (
        window_id INTEGER PRIMARY KEY, source_id INTEGER,
        line_start INTEGER, line_end INTEGER, event_time TEXT, raw_text TEXT);
    """)
    for i, (cid, tool, raw) in enumerate(windows, 1):
        conn.execute("INSERT INTO sources VALUES (?, ?, ?, '', 'h', 1, 100, 0, 't')", (i, cid, tool))
        conn.execute("INSERT INTO windows VALUES (?, ?, 1, 1, '', ?)", (i, i, raw))
    conn.commit()
    conn.close()


def test_the_resolver_runs_no_row_test_of_its_own():
    import core.evidence_resolver as er
    assert "row_shows" not in inspect.getsource(er)


def test_a_window_row_equal_to_a_stored_record_row_is_direct_once_never_a_bystander(case, log):
    """Rows of a row list keep a field under an argument key (path), which
    the flat reading of one window line drops, and a long row is cut for
    display: both sides compare in the stored row's form."""
    rows = [{"path": "C:\\ProgramData\\upd.exe", "ts": "2031-05-17 13:42:07", "note": "x" * 2400},
            {"path": "C:\\Windows\\notepad.exe", "ts": "2031-05-17 08:05:00", "note": "y"}]
    env = json.dumps({"success": True, "path": "analysis/ws01/mft.csv", "pattern": "x", "hits": rows,
                      "hit_count": 2})
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt=env,
                               evidence_ref="analysis/ws01/mft.csv")
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/ws01/mft.csv", "pattern": "x"}))
    node = _stored(case, log, f"upd.exe was written on CORP-WS01 at {MINUTE}", [cid])
    assert node["citation_status"] == "cited" and node["citation_records"][0]["span"] == [0, 0]
    _index(case, [(cid, "table_table_grep", env)])
    from core.evidence_resolver import resolve_claim_evidence
    with patch("core.execution_log.log", log):
        pack = resolve_claim_evidence(case, node)
        direct = [e for e in pack.events if e.call_id == cid]
        assert len(direct) == 1 and direct[0].provenance == "direct" and "upd.exe" in direct[0].text
        assert direct[0].source != f"trace call_id={cid}"          # the window's own event, not a second copy
        # A record whose rows changed since it was stored is computed again, by the same check.
        stale = {**node, "citation_records": [{**node["citation_records"][0], "digest": "0" * 12}]}
        again = [e for e in resolve_claim_evidence(case, stale).events if e.call_id == cid]
        assert len(again) == 1 and again[0].provenance == "direct" and "upd.exe" in again[0].text


def test_a_record_row_no_window_holds_is_listed_from_the_call(case, log):
    cid = _text(log, EVENT)
    node = _stored(case, log, f"CORP\\jane.doe fetched from 203.0.113.9 on CORP-WS01 at {MINUTE}", [cid])
    assert node["citation_status"] == "cited" and node["citation_records"][0]["span"] == [0, 3]
    from core.evidence_resolver import resolve_claim_evidence
    with patch("core.execution_log.log", log):
        pack = resolve_claim_evidence(case, node)
    mine = [e for e in pack.events if e.call_id == cid and e.provenance == "direct"]
    assert sorted(e.line for e in mine) == [1, 2, 3, 4]
    assert next(e.text for e in mine if e.line == 1).startswith("TimeCreated")


# -- the record a borrowed minute, a block and a nested section form --------

BROKEN = ["TimeCreated : 2031-05-17 08:05:00", "Id : 4624", "User : CORP\\jane.doe", "",
          "TimeCreated : 2031-05-17 13:42:07", "Id : 4624", "User : CORP\\john.roe"]


def test_a_borrow_never_crosses_a_break_nor_leaves_its_block():
    call = _call(1, BROKEN)
    stmt = f"CORP\\jane.doe logged on at {MINUTE}"
    assert cs.call_shows(cs.claim_terms(stmt, HOSTS), call) is None
    assert _status(stmt, [call])["status"] == "shown_apart"
    assert cs.shown_values(stmt, [call], hosts=HOSTS)["unshown"] == [f"ts:{MINUTE}"]


def test_a_name_line_borrows_the_time_line_that_starts_a_block_and_the_header_says_so(case, log):
    lines = ["HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run C:\\ProgramData\\upd.exe",
             "LastWrite : 2031-05-17 13:42:07", "Type : REG_SZ"]
    stmt = f"C:\\ProgramData\\upd.exe was set to run at {MINUTE}"
    assert cs.call_shows(cs.claim_terms(stmt, HOSTS), _call(1, lines))["rows"] == [0, 1]
    cid = _text(log, lines)
    with patch("core.execution_log.log", log):
        head = cs.cited_output(stmt, "", [cid]).splitlines()[0]
    assert "row #1 states no time, and Atlas's row check read row #2's for it" in head
    assert "print one record" not in head
    # The lent minute's row is what Atlas assumed, no match: another
    # account's logon row lends its minute and counts for nothing.
    cid = _text(log, ["connect 203.0.113.9:443 by jane.doe", "2031-05-17 13:42:07 logon CORP\\john.roe"])
    with patch("core.execution_log.log", log):
        head = cs.cited_output(f"203.0.113.9 connected at {MINUTE}", "", [cid]).splitlines()[0]
    assert "1 match the finding's values; row #1 states no time, and Atlas's row check read row #2's" in head


def test_a_key_repeated_under_a_new_heading_stays_in_its_record_and_a_list_of_records_splits():
    lines = ["TimeCreated : 2031-05-17 13:42:07", "Id : 4624", "Message : An account was successfully logged on.",
             "  Subject:", "    Account Name: CORP-WS01$", "  New Logon:", "    Account Name: jane.doe",
             "    Source Network Address: 203.0.113.9"]
    call = _call(1, lines)
    assert cs._view(call).spans == [(0, 8)]
    assert _status(f"203.0.113.9 logged on as jane.doe at {MINUTE}", [call])["status"] == "cited"
    listed = _call(2, ["Accounts :", "  Name : jane.doe", "  Logon : 2031-05-17 08:05:00",
                       "  Name : john.roe", "  Logon : 2031-05-17 13:42:07"])
    assert cs._view(listed).spans == [(0, 3), (3, 5)]
    assert _status(f"jane.doe logged on at {MINUTE}", [listed])["status"] == "shown_apart"


def _logons(first, second, pad=""):
    return [f"{pad}{first}:", f"{pad}  Account: jane.doe", f"{pad}  Source: 203.0.113.9",
            f"{pad}  Time: 2031-05-17 08:05:00",
            f"{pad}{second}:", f"{pad}  Account: john.roe", f"{pad}  Source: 203.0.113.5",
            f"{pad}  Time: 2031-05-17 13:42:07"]


@pytest.mark.parametrize("lines,spans", [
    (_logons("Logon 1", "Logon 2"), [(0, 4), (4, 8)]),                     # enumerated, top level
    (_logons("Primary", "Secondary"), [(0, 5), (5, 8)]),                   # named, top level
    (["Logons:", *_logons("Logon 1", "Logon 2", "  ")], [(0, 5), (5, 9)]),  # enumerated, nested
])
def test_sibling_headings_with_the_same_keys_are_records_of_their_own(lines, spans):
    call = _call(1, lines)
    assert cs._view(call).spans == spans
    assert _status(f"jane.doe logged on from 203.0.113.9 at {MINUTE}", [call])["status"] == "shown_apart"
    assert _status("jane.doe logged on from 203.0.113.9 at 2031-05-17 08:05", [call])["status"] == "cited"


def test_every_binding_record_of_a_call_is_stored_and_resolved_direct(case, log):
    rows = [{"user": "jane.doe", "src": "203.0.113.9", "ts": "2031-05-17 13:42:07"},
            {"user": "jane.doe", "src": "203.0.113.9", "ts": "2031-05-17 13:42:51"},
            {"user": "john.roe", "src": "203.0.113.5", "ts": "2031-05-17 08:05:00"}]
    env = json.dumps({"success": True, "path": "analysis/ws01/logon.csv", "pattern": "x", "hits": rows,
                      "hit_count": 3})
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt=env,
                               evidence_ref="analysis/ws01/logon.csv")
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/ws01/logon.csv", "pattern": "x"}))
    node = _stored(case, log, f"jane.doe logged on to CORP-WS01 from 203.0.113.9 at {MINUTE}", [cid])
    assert node["citation_status"] == "cited"
    assert [r["span"] for r in node["citation_records"]] == [[0, 0], [1, 1]]
    _index(case, [(cid, "table_table_grep", env)])
    from core.evidence_resolver import resolve_claim_evidence
    with patch("core.execution_log.log", log):
        pack = resolve_claim_evidence(case, node)
    direct = [e.text for e in pack.events if e.call_id == cid and e.provenance == "direct"]
    assert len(direct) == 2 and all("jane.doe" in t for t in direct)


def test_the_bound_blocks_value_lines_come_before_other_rows_that_cover_its_values(case, log):
    other = [f"note{i} : CORP\\jane.doe fetched from 203.0.113.9 entry {i}" for i in range(6)]
    blk = _text(log, [*EVENT, "", *other])
    room = sum(len(line) + 6 for line in EVENT) + 40
    with patch("core.execution_log.log", log):
        out = cs.cited_output(f"CORP\\jane.doe fetched from 203.0.113.9 at {MINUTE}", "", [blk], room=room)
    shown = [line.split()[0] for line in out.splitlines() if line.startswith("  #")]
    assert {"#1", "#2", "#4"} <= set(shown) and "rows #1-#4 print one record" in out


def test_a_call_that_read_the_named_host_gives_a_name_its_host_label(case, log):
    stmt = f"Scheduled task upd_svc2 ran on CORP-WS01 at {MINUTE}"
    line = ["2031-05-17 13:42:07 scheduler started upd_svc2"]
    own = _text(log, line, path="evidence/ws01/tasks.log")
    away = _text(log, line, path="evidence/ws02/tasks.log")
    by = log.index().by_call_id
    calls = [e for e in log._entries if e.get("type") == "tool_call"]
    with patch("core.execution_log.log", log):
        res = cs.citation_result(stmt, [by[own]], [], "CORP-WS01", calls, hosts=TWO, case_dir=str(case))
        assert res["status"] == "cited"
        terms = cs.claim_terms(stmt, TWO, host="CORP-WS01")
        assert cs.call_shows(terms, by[away], case_dir=str(case)) is None


# -- the report's resolve path reads what the check stored ------------------

def test_the_detailed_findings_section_resolves_the_stored_records_without_a_recompute(case, log):
    from core.report_projection import bind_claims_to_sections, section_context
    cid = _text(log, EVENT)
    node = _stored(case, log, f"CORP\\jane.doe fetched from 203.0.113.9 on CORP-WS01 at {MINUTE}", [cid])
    bind_claims_to_sections(case)
    real, runs = cs.citation_result, []
    with patch("core.execution_log.log", log), patch.object(
            cs, "citation_result", side_effect=lambda *a, **k: runs.append(1) or real(*a, **k)):
        ctx = section_context(case, "detailed_findings")
    pack = ctx["resolved_evidence"][node["id"]]
    assert runs == [] and any(e["call_id"] == cid and e["provenance"] == "direct" for e in pack["events"])


def test_a_node_never_stamped_is_judged_over_its_own_calls_only(case, log):
    from core.evidence_resolver import _claim_records
    mine = _text(log, ["2031-05-17 13:42:07 scheduler tick"])
    _text(log, EVENT)
    node = {"id": "c-1", "statement": f"CORP\\jane.doe fetched from 203.0.113.9 on CORP-WS01 at {MINUTE}",
            "host": "CORP-WS01", "analyst_call_ids": [mine]}
    real, pools = cs.citation_result, []

    def spy(statement, cited, located, host, tool_calls, **kw):
        pools.append(sorted(int(e["call_id"]) for e in tool_calls))
        return real(statement, cited, located, host, tool_calls, **kw)

    with patch("core.execution_log.log", log), patch.object(cs, "citation_result", side_effect=spy):
        got = _claim_records(case, node, [mine], set())
    assert pools == [[mine]] and got == {"bind": {}, "value": {}}

"""A read whose one cut is its window shows every row of a period inside
it: a sentence that states that period, at the start or the end of its own
clause, rests on the read; any other universal over it is refused with the
window and the test that failed. Invented fixtures only (CORP-DC01,
jane.doe, 203.0.113.7, 10.0.0.x, dates in 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core.incident_window import moment_spans, stated_periods, stated_times
from tools._gates import GateContext
from tools._gates import universal_from_truncated as g
from tools._gates.citation_support import absence_searches

LO, HI = "2031-03-04 11:00:00", "2031-03-04 11:45:13"


@pytest.fixture
def evtx(tmp_path):
    p = tmp_path / "analysis" / "dc_security.csv"
    p.parent.mkdir()
    rows = ["TimeCreated,EventId,TargetUserName,IpAddress,Payload"]
    for n, (t, ip) in enumerate([("10:20:00", "10.0.0.5"), ("11:05:00", "10.0.0.5"), ("11:30:00", "10.0.0.6"),
                                 ("12:10:00", "203.0.113.7")]):
        # An embedded time in some Payload cells only: no column of times.
        payload = f"SubjectLogonTime 2031-03-04 {t}" if n % 2 else "LogonType 3"
        rows.append(f"2031-03-04 {t},4624,jane.doe,{ip},{payload}")
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return p


def _entry(path, lo=LO, hi=HI, *, inside=2, every=4, untimed=0, returned=None, offset=0):
    returned = inside if returned is None else returned
    meta = {"matched_rows": inside, "returned_rows": returned, "matched_rows_all": every,
            "untimed_rows": untimed, "time_start": lo, "time_end": hi}
    return {"type": "tool_call", "cmd": "<py>:table_table_query", "success": True, "call_id": 7,
            "args": json.dumps({"path": str(path), "where": ["TargetUserName=jane.doe"], "time_start": lo,
                                "time_end": hi, "offset": offset}),
            "result_meta": meta, "view_complete": returned == inside and not untimed,
            "stdout_excerpt": "2031-03-04 11:05:00 4624 jane.doe 10.0.0.5"}


def _ctx(description, entries, cited):
    return GateContext(
        description=description, confidence="LIKELY", tier="LIKELY", source="test", linked_call_id=0,
        tested_hypothesis_id="", log=None, idx=SimpleNamespace(by_call_id=entries), window=[],
        input_call_ids=cited, supporting_evidence="")


def test_moments_stand_for_their_precision_and_carry_their_date():
    (lo, hi, _s, _e), = moment_spans("at 2031-03-04 11:45")
    assert (lo, hi) == ("2031-03-04 11:45:00", "2031-03-04 11:45:59.999999")
    assert [s[:2] for s in moment_spans("2031-03-04 11:40:07 and 11:42")] == [
        ("2031-03-04 11:40:07", "2031-03-04 11:40:07.999999"), ("2031-03-04 11:42:00", "2031-03-04 11:42:59.999999")]
    assert moment_spans("at 11:40") == [] and moment_spans("at 11:40", day="2031-03-04")[0][0] == "2031-03-04 11:40:00"
    assert moment_spans("2031-03-04 11:40 CEST") == [] and moment_spans("2031-03-04 11:40 (local time)") == []
    assert moment_spans("2031-03-04 11:40 UTC")[0][0] == "2031-03-04 11:40:00"
    # stated_times keeps its reading.
    assert stated_times("on 2031-03-04 at 11:40 and 11:42") == ["2031-03-04 11:40:00"]


@pytest.mark.parametrize("text", [
    "between 2031-03-04 11:00 and 11:30", "from 2031-03-04 11:00 to 11:30", "2031-03-04 11:00 to 11:30",
    "2031-03-04 11:00-11:30", "2031-03-04 11:00 bis 11:30", "zwischen 2031-03-04 11:00 und 11:30",
    "von 2031-03-04 11:00 bis 11:30", "from 2031-03-04 11:00 until 2031-03-04 11:30"])
def test_every_range_form_is_one_period(text):
    (lo, hi, _s, _e), = stated_periods(text)
    assert (lo, hi) == ("2031-03-04 11:00:00", "2031-03-04 11:30:59.999999")


def test_a_period_that_ends_before_it_starts_is_none():
    assert stated_periods("between 2031-03-04 23:00 and 01:00") == []
    assert stated_periods("at 2031-03-04 11:00 and 11:30") == []          # "and" with no "between"


def test_a_period_inside_the_window_rests_on_the_read_fronted_or_trailing(evtx):
    e = _entry(evtx)
    for s in (("Between 2031-03-04 11:00:00 and 2031-03-04 11:45:00, jane.doe logged on from no address "
               "other than 10.0.0.5 and 10.0.0.6."),
              "In the window between 11:00 and 11:45:13 no logon came from 203.0.113.7.",
              # A period inside its clause, before the universal or in a no statement.
              "No logon between 2031-03-04 11:00 and 11:30 came from 203.0.113.7.",
              "The CORP-WS01 export, 2031-03-04 11:00 to 11:40, holds two logons, all of jane.doe.",
              ("CORP-WS01 Security export, window 2031-03-04 11:00:00 to 11:40:00 UTC (all 2 matching rows "
               "returned): every row is a 4624 logon."),
              # The ", and" that ends a series after a colon joins a list item.
              ("Between 2031-03-04 11:00 and 11:40 the export shows three rows: jane.doe from 10.0.0.5 at 11:05, "
               "svc.backup from 10.0.0.9 at 11:20, and jane.doe from 10.0.0.6 at 11:30, all LogonType 3."),
              # "else" reaches past in identity, not in time; a scope word before
              # the period is bounded by it; "any other" before an identity, and
              # a scope word whose object is the read's window, stay inside it.
              "No one else logged on to CORP-WS01 between 2031-03-04 11:00 and 11:40.",
              "No logon anywhere in the export between 2031-03-04 11:00 and 11:40 came from 203.0.113.7.",
              "Between 2031-03-04 11:00 and 11:40 no logon came from 203.0.113.7 or any other public address.",
              "Between 2031-03-04 11:00 and 11:40 no logon came from 203.0.113.7 or from any other host.",
              "Between 2031-03-04 11:00 and 11:40 no failed logon was recorded throughout the window.",
              "Between 2031-03-04 11:00 and 11:40 no logon came from 203.0.113.7 at any point in the window.",
              "Between 2031-03-04 11:00 and 11:40 no logon came from 203.0.113.7 anywhere in the window.",
              ("Between 2031-03-04 11:00 and 11:40 no logon came from 203.0.113.7 at any point in the window "
               "or from any other host."),
              "No logon came from 203.0.113.7 between 2031-03-04 11:00 and 11:40, nor elsewhere in that window.",
              "No logon came from 203.0.113.7 between 2031-03-04 11:00 and 11:20, nor at any other time in the window.",
              "No logon came from 203.0.113.7 between 2031-03-04 11:00 and 11:20, nor in the whole window.",
              "Zwischen 2031-03-04 11:00 und 11:40 kam keine Anmeldung von 203.0.113.7 irgendwo im Fenster.",
              ("Zwischen 2031-03-04 11:00 und 11:20 kam keine Anmeldung von 203.0.113.7, auch zu keinem anderen "
               "Zeitpunkt im Fenster."),
              "Zwischen 2031-03-04 11:00 und 11:40 kam keine Anmeldung von 203.0.113.7 oder einem anderen Host.",
              "Between 2031-03-04 11:00 and 11:40 no account logged on with full administrative rights.",
              # "at all" stresses the negation; a negated modifier in a fronted clause.
              "No logon came from 203.0.113.7 at all between 2031-03-04 11:00 and 11:40.",
              ("Between 2031-03-04 11:00 and 11:40, every logon of jane.doe that was not interactive came from "
               "10.0.0.5."),
              # Words that only look like complement words; a complement after a fronted period.
              "No file was saved to CORP-WS01 between 2031-03-04 11:00 and 11:40.",
              "No exceptions were logged by the service between 2031-03-04 11:00 and 11:40.",
              "Keine Anmeldung kam von 203.0.113.7 zwischen 2031-03-04 11:00 und 11:40.",
              ("Between 2031-03-04 11:00 and 11:40, no logon of jane.doe was recorded with the exception of the "
               "two from 10.0.0.5."),
              # Not universal: no clause is tested.
              "jane.doe did not log on to CORP-WS01 between 2031-03-04 11:00 and 11:40."):
        assert g.window_backs(e, s) == "", s
        assert g.check(_ctx(s, {7: e}, [7])) is None
        assert g.backs_all(e, s) or not g._universal_sentences(s)


# A period at the end of a clause about every row, or with a complement
# word anywhere before it, says where all the rows lie: two of the read's
# four matching rows lie outside its window, so these are false by its
# counts (the identity complement "other than 10.0.0.5" is refused too:
# the fronted form above carries it).
_R = "2031-03-04 11:00 and 11:40"
_CAN = "before the period can make it where every row lies"
_EVERY = "makes it a statement about every row, and a period at the end of its clause bounds only a no or never statement"


@pytest.mark.parametrize("sentence, failed", [
    (f"All logons of jane.doe fall between {_R}.",
     "a period at the end of its clause bounds only a no or never statement"),
    (f"Every logon of jane.doe on CORP-WS01 took place between {_R}.",
     "a period at the end of its clause bounds only a no or never statement"),
    (f"jane.doe logged on only between {_R}.", f"the word 'only' {_CAN}"),
    (f"203.0.113.7 was used exclusively between {_R}.", f"the word 'exclusively' {_CAN}"),
    (f"jane.doe never logged on to CORP-WS01 except between {_R}.", f"the word 'except' {_CAN}"),
    (f"No logon of jane.doe occurred apart from between {_R}.", f"the word 'apart from' {_CAN}"),
    ("jane.doe never logged on except on 2031-03-04 between 11:00 and 11:40.", f"the word 'except' {_CAN}"),
    # A complement word with other words between it and the period.
    (f"No logons of jane.doe were recorded except those between {_R}.", f"the word 'except' {_CAN}"),
    (f"jane.doe never logged on except in the time between {_R}.", f"the word 'except' {_CAN}"),
    (f"jane.doe never logged on except for the period between {_R}.", f"the word 'except for' {_CAN}"),
    (f"jane.doe never logged on except during the attack window between {_R}.", f"the word 'except' {_CAN}"),
    (f"No logon of jane.doe occurred except within the hour between {_R}.", f"the word 'except' {_CAN}"),
    (f"No logon of jane.doe occurred other than the two between {_R}.", f"the word 'other than' {_CAN}"),
    ("jane.doe logged on from no address other than 10.0.0.5 and 10.0.0.6 between 2031-03-04 11:00 and 11:44.",
     f"the word 'other than' {_CAN}"),
    # Other complement shapes, English and German.
    (f"No logon of jane.doe was recorded with the exception of the two between {_R}.",
     f"the word 'exception of' {_CAN}"),
    (f"No logon of jane.doe was recorded excluding those between {_R}.", f"the word 'excluding' {_CAN}"),
    (f"No logon of jane.doe was recorded save for those between {_R}.", f"the word 'save for' {_CAN}"),
    (f"No logon of jane.doe was recorded barring the two between {_R}.", f"the word 'barring' {_CAN}"),
    (f"No logon of jane.doe was recorded beyond the two between {_R}.", f"the word 'beyond' {_CAN}"),
    (f"No logon of jane.doe was recorded, not counting the two between {_R}.",
     f"the word 'not counting' {_CAN}"),
    (f"jane.doe never logged on excepting the two sessions between {_R}.", f"the word 'excepting' {_CAN}"),
    (f"Keine Anmeldung von jane.doe mit Ausnahme der zwei zwischen {_R.replace('and', 'und')}.",
     f"the word 'mit Ausnahme' {_CAN}"),
    (f"Keine Anmeldung von jane.doe, ausgenommen die zwei zwischen {_R.replace('and', 'und')}.",
     f"the word 'ausgenommen' {_CAN}"),
    (f"Keine Anmeldung von jane.doe bis auf die zwei zwischen {_R.replace('and', 'und')}.",
     f"the word 'bis auf' {_CAN}"),
    (f"Keine Anmeldung von jane.doe ausser den zwei zwischen {_R.replace('and', 'und')}.",
     f"the word 'ausser' {_CAN}"),
    (f"Keine Anmeldung von jane.doe, lediglich die zwei zwischen {_R.replace('and', 'und')}.",
     f"the word 'lediglich' {_CAN}"),
    # A statement about every row whose negation sits in a modifier.
    (f"Every logon of jane.doe that was not interactive fell between {_R}.", f"the word 'Every' {_EVERY}"),
    (f"All logons by jane.doe from hosts with no EDR agent fell between {_R}.", f"the word 'All' {_EVERY}"),
    (f"All of jane.doe's logons, none of which used RDP, occurred between {_R}.", f"the word 'All' {_EVERY}"),
    (f"All logons of jane.doe, which were not flagged, took place between {_R}.", f"the word 'All' {_EVERY}"),
    (f"Alle Anmeldungen von jane.doe, die nie gemeldet wurden, lagen zwischen {_R.replace('and', 'und')}.",
     f"the word 'Alle' {_EVERY}"),
])
def test_a_trailing_period_that_says_where_every_row_lies_is_refused(evtx, sentence, failed):
    e = _entry(evtx)
    assert g.window_backs(e, sentence) == failed
    assert f": {failed}" in g.check(_ctx(sentence, {7: e}, [7]))["error"]
    assert not g.backs_all(e, sentence)


@pytest.mark.parametrize("sentence, failed", [
    ("At 2031-03-04 11:05 and 11:30 were the only logons of jane.doe.", "two moments not joined as a range"),
    ("Between 2031-03-04 11:00 and 11:40 jane.doe logged on twice, and in no other row of the log.",
     "no period in the clause"),
    ("Between 2031-03-04 11:00 and 11:40 jane.doe logged on twice and never again.",
     "the word 'again' reaches past the period"),
    ("between 2031-03-04 11:40 and 11:45 no logon came from 203.0.113.7.",
     "the period 2031-03-04 11:40:00 to 2031-03-04 11:45:59 lies past the window"),
    ("Between 2031-03-04 12:40 CEST and 13:40 CEST no logon came from 203.0.113.7.", "no period in the clause"),
    # Inside the clause: a complement right after the period, a word about
    # every row before it (refused also where it is only a modifier).
    ("jane.doe logged on to CORP-WS01 between 2031-03-04 11:00 and 11:40 only.",
     "the word 'only' after the period can make it where every row lies"),
    ("All logons between 2031-03-04 11:00 and 11:40 came from 10.0.0.5.",
     "the word 'All' before the period can make it where every row lies"),
    # "that period" with no period stated before it in the record.
    ("In that period no logon came from 203.0.113.7.", "no period in the clause"),
    # A series with no colon before it: ", and" splits.
    ("Between 2031-03-04 11:00 and 11:40 jane.doe logged on from 10.0.0.5, 10.0.0.6, and no logon came from "
     "203.0.113.7.", "no period in the clause"),
    ("No logon came from 203.0.113.7.", "no period in the clause"),
    # A scope word after the period widens the clause past it, in every
    # position of the period and through "that period"; the row outside the
    # window (203.0.113.7 at 12:10) makes each false.
    (f"No logon between {_R} came from 203.0.113.7, or at any other point in the log.",
     "the word 'any other point' reaches past the period"),
    (f"No logon between {_R} came from 203.0.113.7, nor on any other day.",
     "the word 'any other day' reaches past the period"),
    (f"No logon between {_R} came from 203.0.113.7 and none in the full log.",
     "the word 'the full' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R} or throughout the log.",
     "the word 'throughout' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R} or elsewhere in the export.",
     "the word 'elsewhere' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor in the rest of the log.",
     "the word 'rest of' reaches past the period"),
    (f"No logon between {_R} came from 203.0.113.7 or anywhere in the log.",
     "the word 'anywhere' reaches past the period"),
    (f"The export, between {_R}, holds two logons, all 4624, as does the rest of the log.",
     "the word 'rest of' reaches past the period"),
    (f"Between {_R} no logon came from 203.0.113.7, or at any other point in the log.",
     "the word 'any other point' reaches past the period"),
    (f"Between {_R} no logon came from 203.0.113.7 for the remainder of the day.",
     "the word 'remainder' reaches past the period"),
    (f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch nicht im restlichen Log.",
     "the word 'restlichen' reaches past the period"),
    (f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch nicht im ganzen Log.",
     "the word 'ganzen' reaches past the period"),
    # "other" with or without a determiner, a bare "any" before a noun of
    # time or place, German "andere-" after any determiner.
    (f"No logon came from 203.0.113.7 between {_R}, or at any time in the log.",
     "the word 'any time' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor at any point in the log.",
     "the word 'any point' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor on other days.",
     "the word 'other days' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor in other parts of the log.",
     "the word 'other parts' reaches past the period"),
    (f"Between {_R} no logon came from 203.0.113.7 or in all other rows.",
     "the word 'all other rows' reaches past the period"),
    (f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch an keinem anderen Tag.",
     "the word 'keinem anderen Tag' reaches past the period"),
    (f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch nicht an anderen Tagen.",
     "the word 'anderen Tagen' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor on any other date.",
     "the word 'any other date' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R} or beyond.",
     "the word 'beyond' reaches past the period"),
    (f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch an keinem anderen Datum.",
     "the word 'keinem anderen Datum' reaches past the period"),
    # A window noun followed by more than the clause end or a conjunction
    # names more than the window: the scope word counts.
    (f"No logon came from 203.0.113.7 between {_R}, or indeed throughout the period covered by the export.",
     "the word 'throughout' reaches past the period"),
    (f"No logon came from 203.0.113.7 between {_R}, nor in the entire period of the capture.",
     "the word 'entire' reaches past the period"),
    ((f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch nicht im gesamten "
      "Zeitraum der Aufzeichnung."), "the word 'gesamten' reaches past the period"),
    ((f"Zwischen {_R.replace('and', 'und')} kam keine Anmeldung von 203.0.113.7, auch zu keinem anderen "
      "Zeitpunkt im Log."), "the word 'keinem anderen Zeitpunkt' reaches past the period"),
    # Limit: an emphasis with no object is refused, its word named.
    (f"Between {_R} no logon came from 203.0.113.7 at any point.",
     "the word 'any point' reaches past the period"),
    # A series item with an absence of its own is a clause, with no period.
    (f"Between {_R} the export shows rows: a at 11:05, b at 11:30, and no 4625 occurs in the file.",
     "no period in the clause"),
])
def test_a_universal_the_window_does_not_show_is_refused_with_its_test(evtx, sentence, failed):
    e = _entry(evtx)
    assert g.window_backs(e, sentence) == failed
    r = g.check(_ctx(sentence, {7: e}, [7]))
    assert r is not None and r["incomplete_call_id"] == 7
    assert "returned every matching row of 2031-03-04 11:00:00 to 2031-03-04 11:45:13" in r["error"]
    assert f": {failed}" in r["error"]


def test_the_remedys_own_form_copied_verbatim_is_accepted(evtx):
    e = _entry(evtx)
    r = g.check(_ctx("No logon came from 203.0.113.7.", {7: e}, [7]))
    form = "'Between 2031-03-04 11:00:00 and 2031-03-04 11:45:13, no ...'"
    assert form in r["error"]
    assert g.check(_ctx(f"Between {LO} and {HI}, no logon came from 203.0.113.7.", {7: e}, [7])) is None


def test_bare_clocks_take_the_window_date_only_within_one_utc_day(evtx):
    s = "Between 11:00 and 11:30 no logon came from 203.0.113.7."
    assert g.window_backs(_entry(evtx), s) == ""
    over_midnight = _entry(evtx, "2031-03-03 22:00:00", "2031-03-04 11:45:13")
    assert g.window_backs(over_midnight, s) == "no period in the clause"


def test_reads_that_do_not_show_the_whole_period(evtx, tmp_path):
    s = f"Between {LO} and 2031-03-04 11:40:00, no logon came from 203.0.113.7."
    assert g.window_backs(_entry(evtx, untimed=1), s) == "1 rows carry no time"
    assert g.window_backs(_entry(evtx, inside=200, returned=150), s) == "the read was cut by more than its window"
    mft = tmp_path / "analysis" / "mft.csv"
    mft.write_text("EntryNumber,FileName,Created0x10,LastModified0x10,LastAccess0x10\n"
                   "41,a.zip,2031-03-04 11:05:00,2031-03-04 11:06:00,2031-03-05 08:00:00\n", encoding="utf-8")
    assert g.window_backs(_entry(mft), s) == "other time columns (LastModified0x10, LastAccess0x10)"
    memo = evtx.parent / ".evtx_parse_registry.json"
    memo.write_text(json.dumps({"/evidence/Security.evtx": [{"event_ids": "4624", "window": None,
                                                             "csv": str(evtx)}]}), encoding="utf-8")
    assert g.window_backs(_entry(evtx), s) == ("the CSV was parsed with an event-id filter (the window of a parse "
                                               "of the log without event_ids can back it)")
    memo.write_text(json.dumps({"/evidence/Security.evtx": [{
        "event_ids": None, "window": ["2031-03-04 11:00:00.0000000", "2031-03-04 11:30:00.0000000"],
        "csv": str(evtx)}]}), encoding="utf-8")
    assert g.window_backs(_entry(evtx), s) == (
        "the period 2031-03-04 11:00:00 to 2031-03-04 11:40:00 lies past the window")
    r = g.check(_ctx(s, {7: _entry(evtx)}, [7]))
    assert ("returned every matching row of 2031-03-04 11:00:00 to 2031-03-04 11:29:59; its CSV holds only "
            "2031-03-04 11:00:00 to 2031-03-04 11:30:00") in r["error"]


def test_a_period_in_one_sentence_does_not_back_the_absence_in_another(evtx):
    e = {**_entry(evtx), "stdout_excerpt": "TimeCreated,EventId,TargetUserName\n2031-03-04 11:05:00,4624,jane.doe"}
    backed = f"Between {LO} and 2031-03-04 11:40:00 no logon came from 203.0.113.7."
    assert absence_searches(backed, [e], tool_calls=[e]) == [e]
    split = (f"Between {LO} and 2031-03-04 11:40:00 jane.doe logged on twice. Both came from 10.0.0.5. "
             "No logon came from 203.0.113.7.")
    assert absence_searches(split, [e], tool_calls=[e]) == []
    r = g.check(_ctx(split, {7: e}, [7]))
    assert r is not None and "Not backed: 'No logon came from 203.0.113.7.': no period in the clause." in r["error"]


def test_the_grep_remedy_names_the_window_too(evtx):
    e = {**_entry(evtx), "cmd": "<py>:table_table_grep"}
    r = g.check(_ctx("No logon came from 203.0.113.7.", {7: e}, [7]))
    assert "returned every matching row of 2031-03-04 11:00:00" in r["error"]
    other = {**e, "result_meta": {**e["result_meta"], "matched_rows": 200, "returned_rows": 150},
             "view_complete": False}
    r = g.check(_ctx("No logon came from 203.0.113.7.", {7: other}, [7]))
    assert "returned every matching row" not in r["error"] and "One period: time_start=/time_end=." in r["error"]


def test_an_unconfirmed_absence_over_a_whole_saved_window_read_is_held_to_the_same_test(evtx):
    from tools._gates import negative_from_truncated as n
    e = {**_entry(evtx), "truncated": True, "stdout_file": "/case/analysis/tool-output/q.stdout",
         "rows_split": "flat"}

    def ctx(desc):
        return GateContext(description=desc, confidence="UNCONFIRMED", tier="UNCONFIRMED", source="test",
                           linked_call_id=7, tested_hypothesis_id="", log=None,
                           idx=SimpleNamespace(by_call_id={7: e}), window=[], input_call_ids=[7],
                           supporting_evidence="")
    assert n.check(ctx(f"Between {LO} and 2031-03-04 11:40:00 no logon came from 203.0.113.7.")) is None
    assert n.check(ctx("No logon came from 203.0.113.7."))["gate"] == "negative_from_truncated"


def test_the_v2_refusal_carries_the_window_remedy_whole(evtx, monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "1")
    r = g.check(_ctx("No logon came from 203.0.113.7.", {7: _entry(evtx)}, [7]))
    assert "Count first" not in r["error"] and r["step"].startswith(
        f"Call 7 returned every matching row of {LO} to {HI}.")
    assert r["scoped_form"] is True
    # The way out without the backed form keeps the record's own words.
    assert "Else drop the universal and keep the rest of the record as written, or leave call 7 out." in r["error"]
    assert "what the rows show" not in r["error"]


# ── what a stacked citation objection waits for ─────────────────────────

def _recorded(tmp_path, monkeypatch, description, memo=None):
    """record_finding over one window read of three rows of seven (a scratch
    trace), the absent value 203.0.113.7 in rows outside the window only."""
    from unittest.mock import patch

    from core.execution_log import ExecutionLog
    from tools.misc import record_finding
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "1")
    out = "analysis/evtx_csv/CORP-DC01_sec.csv"
    (tmp_path / ".atlas").mkdir()
    (tmp_path / out).parent.mkdir(parents=True)
    (tmp_path / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    rows = ["TimeCreated,EventId,TargetUserName,IpAddress", "2031-03-04 10:20:00,4624,jane.doe,10.0.0.5",
            "2031-03-04 11:05:00,4624,jane.doe,10.0.0.5", "2031-03-04 11:21:00,4624,CORP-DC01$,10.0.0.2",
            "2031-03-04 11:30:00,4624,jane.doe,10.0.0.6", "2031-03-04 12:10:00,4624,jane.doe,203.0.113.7",
            "2031-03-04 12:20:00,4624,jane.doe,203.0.113.7", "2031-03-04 12:40:00,4634,jane.doe,203.0.113.7"]
    (tmp_path / out).write_text("\n".join(rows) + "\n", encoding="utf-8")
    if memo:
        (tmp_path / out).parent.joinpath(".evtx_parse_registry.json").write_text(json.dumps(
            {"/evidence/Security.evtx": [{"event_ids": memo, "window": None, "csv": str(tmp_path / out)}]}))
    log = ExecutionLog()
    log.configure("CASE-A", str(tmp_path / "trace.json"), save_session=False)
    log._entries.clear()
    log.case_dir = lambda: str(tmp_path)
    log.record_dair_call("Analysis", "", False, "", "", "stay", "")
    lo, hi = "2031-03-04 11:00:00", "2031-03-04 11:45:00"
    cid = log.record_tool_call("<py>:table_table_query", True, False, 0, 0,
                               stdout_excerpt="\n".join(rows[:1] + rows[2:5]))
    log.annotate_tool_call(cid, args=json.dumps({"path": out, "time_start": lo, "time_end": hi}),
                           result_meta={"matched_rows": 3, "returned_rows": 3, "matched_rows_all": 7,
                                        "untimed_rows": 0, "time_start": lo, "time_end": hi}, view_complete=True)
    with patch("core.execution_log.log", log):
        return record_finding(description=description, confidence="LIKELY", source="table.table_query",
                              linked_call_id=cid, input_call_ids=[cid], host="CORP-DC01")


def _citation_stacked(r: dict) -> bool:
    return any("confidence_and_citation" in (o.get("gate"), o.get("detail_gate"))
               for o in r.get("also_refused_by") or [])


def test_an_absent_value_only_the_refused_sentence_names_waits_for_the_re_record(tmp_path, monkeypatch):
    shown = "The export shows logons of jane.doe from 10.0.0.5 and 10.0.0.6."
    r = _recorded(tmp_path, monkeypatch, f"{shown} No logon came from 203.0.113.7.")
    assert r["gate"] == "universal_from_truncated" and r["scoped_form"] is True
    assert not _citation_stacked(r) and "remove the claim" not in r["error"]
    assert all(s["gate"] != "confidence_and_citation" for s in r["gate_steps"])


def test_a_value_another_sentence_names_keeps_its_citation_objection(tmp_path, monkeypatch):
    r = _recorded(tmp_path, monkeypatch, "jane.doe logged on from 10.0.0.5, not from 203.0.113.7. "
                                         "No logon came from 203.0.113.7.")
    assert r["gate"] == "universal_from_truncated" and _citation_stacked(r)


def test_a_positive_value_no_row_shows_keeps_its_citation_objection(tmp_path, monkeypatch):
    # Scoped to the window, "all came from 203.0.113.7" still names a value no
    # row prints: the first refusal carries that objection.
    r = _recorded(tmp_path, monkeypatch, "The export shows logons of jane.doe. "
                                         "All logons in the window came from 203.0.113.7.")
    assert r["gate"] == "universal_from_truncated" and r["scoped_form"] is True and _citation_stacked(r)


def test_a_read_no_wording_rests_on_keeps_its_citation_objection(tmp_path, monkeypatch):
    r = _recorded(tmp_path, monkeypatch, "The export shows logons of jane.doe from 10.0.0.5 and 10.0.0.6. "
                                         "No logon came from 203.0.113.7.", memo="4624,4634")
    assert r["gate"] == "universal_from_truncated" and "scoped_form" not in r and _citation_stacked(r)
    assert "Drop the universal and keep the rest of the record as written, or leave call" in r["error"]


def test_owed_by_rewrite_reads_only_a_scoped_window_refusal_and_a_citation_objection():
    head = {"gate": "universal_from_truncated", "scoped_form": True,
            "description": "jane.doe logged on twice. No logon came from 203.0.113.7.",
            "objected_sentences": ["No logon came from 203.0.113.7."]}
    cite = {"gate": "evidence_strength", "detail_gate": "confidence_and_citation", "uncited_claims": ["203.0.113.7"]}
    assert g.owed_by_rewrite(head, cite)
    assert not g.owed_by_rewrite({**head, "scoped_form": False}, cite)
    assert not g.owed_by_rewrite(head, {**cite, "detail_gate": "lineage_required"})
    assert not g.owed_by_rewrite(head, {**cite, "uncited_claims": []})
    # Only a value under absence grammar in every clause that holds it.
    for positive in ("All logons came from 203.0.113.7.", "No logon came from 10.0.0.9; all came from 203.0.113.7."):
        assert not g.owed_by_rewrite({**head, "objected_sentences": [positive],
                                      "description": f"jane.doe logged on twice. {positive}"}, cite)
    for denied in ("203.0.113.7 did not log on.", "Keine Anmeldung kam von 203.0.113.7."):
        assert g.owed_by_rewrite({**head, "objected_sentences": [denied],
                                  "description": f"jane.doe logged on twice. {denied}"}, cite)


def test_that_period_takes_the_period_the_record_stated_before_it(evtx):
    e = _entry(evtx)
    then = "In that period no logon came from 203.0.113.7."
    record = f"Between {LO} and 2031-03-04 11:40:00 jane.doe logged on twice. {then}"
    assert g.window_backs(e, then, g.said_before(record, then)) == ""
    assert g.check(_ctx(record, {7: e}, [7])) is None and g.backs_all(e, record)
    # The period it takes is held to the window like a stated one.
    late = f"Between 2031-03-04 11:40 and 11:50 jane.doe logged on twice. {then}"
    assert g.window_backs(e, then, g.said_before(late, then)) == (
        "the period 2031-03-04 11:40:00 to 2031-03-04 11:50:59 lies past the window")
    # A sentence of its own with no period before it in the record takes none.
    alone = f"{then} Between {LO} and 2031-03-04 11:40:00 jane.doe logged on twice."
    assert g.window_backs(e, then, g.said_before(alone, then)) == "no period in the clause"
    # A scope word after "that period" reaches past it as after a stated one.
    wide = "In that period, no logon came from 203.0.113.7, nor in the rest of the log."
    assert g.window_backs(e, wide, g.said_before(record, then)) == "the word 'rest of' reaches past the period"

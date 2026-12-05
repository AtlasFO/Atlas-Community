"""Per-case FTS5 evidence index (core/evidence_index.py).

The index makes accumulated tool output searchable: full text in, windows
with call_id lineage out. Concurrency contract: writes only from the server
process — these tests also pin the jobs_runner import-freedom that contract
depends on.
"""
import os
import sqlite3
from unittest.mock import patch

import pytest

from core import evidence_index as ei


@pytest.fixture
def case_index(tmp_path, monkeypatch):
    """Point the index at a temp analysis dir via a configured log."""
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    monkeypatch.setattr(
        "core.evidence_index.db_path",
        lambda: str(analysis / "evidence_index.db"))
    return analysis


SAMPLE = (
    "2031-08-09 21:30:01 jroe connected to WAP\n"
    "interception traffic on 10.0.0.254 port 80\n"
    + "filler line about nothing in particular\n" * 60
)


class TestIngestAndSearch:
    def test_roundtrip_returns_the_right_call_id(self, case_index):
        ei.index_output(call_id=41, tool="tcpdump", text=SAMPLE)
        ei.index_output(call_id=42, tool="strings",
                        text="unrelated output " * 40)
        hits = ei.search("interception")
        assert hits["success"] is True
        assert hits["result_count"] >= 1
        assert all(r["call_id"] == 41 for r in hits["results"])
        assert "interception" in hits["results"][0]["snippet"]

    def test_event_time_extracted_and_filterable(self, case_index):
        ei.index_output(call_id=1, tool="tcpdump", text=SAMPLE)
        assert ei.search("jroe",
                         time_start="2031-08-09T00:00:00")["result_count"] >= 1
        assert ei.search("jroe",
                         time_start="2032-01-01T00:00:00")["result_count"] == 0

    def test_a_search_that_fills_its_limit_says_so(self, case_index):
        for cid in range(1, 4):
            ei.index_output(call_id=cid, tool="tcpdump", text=SAMPLE)
        full = ei.search("interception", max_results=2)
        assert full["result_count"] == 2 and full["hit_cap_reached"] is True
        assert ei.search("interception", max_results=50)["hit_cap_reached"] is False

    def test_tool_filter(self, case_index):
        ei.index_output(call_id=1, tool="tcpdump", text=SAMPLE)
        assert ei.search("interception", tool="strings")["result_count"] == 0
        assert ei.search("interception", tool="tcpdump")["result_count"] >= 1

    def test_tiny_output_skipped(self, case_index):
        out = ei.index_output(call_id=1, tool="echo", text="short")
        assert out["status"] == "skipped_small"
        assert ei.stats()["sources"] == 0

    def test_no_case_configured_is_a_noop(self, monkeypatch):
        monkeypatch.setattr("core.evidence_index.db_path", lambda: None)
        assert ei.index_output(1, "t", SAMPLE)["status"] == "no_case"
        assert ei.search("anything")["success"] is False

    def test_per_source_cap(self, case_index, monkeypatch):
        monkeypatch.setattr(ei, "MAX_INDEXED_BYTES", 5000)
        out = ei.index_output(call_id=1, tool="bulk_extractor",
                              text="A" * 20000 + " needle")
        assert out["truncated"] is True
        # The needle beyond the cap must NOT be findable…
        assert ei.search("needle")["result_count"] == 0
        # …and the DB row records the truncation.
        conn = sqlite3.connect(ei.db_path())
        assert conn.execute(
            "SELECT truncated, byte_count FROM sources").fetchone() == (1, 5000)
        conn.close()

    def test_stats(self, case_index):
        ei.index_output(call_id=1, tool="tcpdump", text=SAMPLE)
        s = ei.stats()
        assert s["sources"] == 1 and s["windows"] >= 1
        assert s["tools"] == {"tcpdump": 1}


class TestQuerySanitizer:
    def test_pipe_becomes_or(self):
        assert ei._sanitize_fts5_query("cmd|powershell") == "cmd OR powershell"

    def test_special_chars_quoted(self):
        assert ei._sanitize_fts5_query("spinlock.exe") == '"spinlock.exe"'

    def test_operators_preserved(self):
        assert ei._sanitize_fts5_query("4624 AND logon") == "4624 AND logon"

    def test_hostile_query_does_not_error(self, case_index):
        ei.index_output(call_id=1, tool="t", text=SAMPLE)
        out = ei.search('"unclosed AND (foo* -bar')
        assert isinstance(out, dict)  # sanitized or reported, never raised


class TestTimestampParser:
    def test_iso(self):
        assert ei._parse_timestamp("x 2031-08-09T21:30:01 y") == \
            "2031-08-09T21:30:01"

    def test_plaso(self):
        assert ei._parse_timestamp("08/09/2031 21:30:01") == \
            "2031-08-09T21:30:01"

    def test_syslog_uses_reference_year(self):
        assert ei._parse_timestamp("Aug  9 21:30:01 host sshd",
                                   reference_year=2031) == \
            "2031-08-09T21:30:01"

    def test_none_when_absent(self):
        assert ei._parse_timestamp("no time here") is None

    def test_a_moment_utc_cannot_hold_is_skipped_not_raised(self):
        for text in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-05:00"):
            assert ei._parse_timestamp(text) is None


class TestQueryScanner:
    """What a scanner sees that a per-token test cannot. Each of these is a
    shape a model produces and FTS5 rejects outright."""

    def test_a_quote_that_never_closes_still_searches(self):
        assert ei._sanitize_fts5_query('"powershell -enc') == '"powershell -enc"'

    def test_a_trailing_operator_is_dropped_not_sent(self):
        """FTS5 rejects the whole query for a dangling AND; the terms before
        it are plainly what was meant."""
        assert ei._sanitize_fts5_query("mimikatz AND") == "mimikatz"
        assert ei._sanitize_fts5_query("OR lsass") == "lsass"

    def test_a_near_span_is_a_term_not_an_operator(self):
        """FTS5 spells proximity NEAR(a b, 3); a bare NEAR/3 sent through
        as an operator is a syntax error on the whole query."""
        assert ei._sanitize_fts5_query("lsass NEAR/3 dump") == 'lsass "NEAR/3" dump'

    def test_a_phrase_keeps_its_spaces(self):
        assert ei._sanitize_fts5_query('"failed logon"') == '"failed logon"'

    def test_a_quote_inside_a_term_is_escaped_not_passed_through(self):
        assert ei._sanitize_fts5_query('say"hi') == '"say""hi"'

    def test_an_empty_query_stays_empty(self):
        assert ei._sanitize_fts5_query("") == ""
        assert ei._sanitize_fts5_query("   ") == ""

    def test_a_term_that_is_no_fts5_bareword_is_quoted_and_matches(self, case_index):
        """FTS5's bareword is letters, digits, "_" and non-ASCII; any other
        character is syntax or an error. Such a term is searched as a phrase,
        and a trailing star keeps a bare prefix query."""
        for q in ("lab#7", "a@b", "50%", "x=y", "[1]", "c:\\\\temp", "jane.doe!"):
            assert ei._sanitize_fts5_query(q).startswith('"'), q
        assert ei._sanitize_fts5_query("spinl*") == "spinl*"
        assert ei._sanitize_fts5_query("caf\u00e9") == "caf\u00e9"
        ei.index_output(call_id=3, tool="t", text=SAMPLE + "2031-03-04T08:00:00Z the share lab#7 was listed by jane.doe\n")
        for q in ("lab#7 OR \"lab#7\" fls", "lab#7", "list*"):
            out = ei.search(q)
            assert out.get("success") is not False and out.get("results"), q

    def test_an_empty_phrase_is_passed_through(self):
        # FTS5 accepts "" and matches nothing; search() reports that as no
        # results, not as a malformed query.
        assert ei._sanitize_fts5_query('""') == '""'


class TestTimestampPrecedence:
    """One table, one loop, and the first form found is the window's time.
    The order of trust is ISO-8601, then syslog, then a US-ordered date."""

    def test_iso_wins_over_a_later_syslog_line(self):
        assert ei._parse_timestamp("Mar 6 07:08:09 x 2021-01-02T03:04:05",
                                   reference_year=2021) == "2021-01-02T03:04:05"

    def test_syslog_wins_over_a_us_ordered_date(self):
        assert ei._parse_timestamp("01/02/2021 03:04:05 Mar 6 07:08:09",
                                   reference_year=2021) == "2021-03-06T07:08:09"

    def test_an_impossible_date_is_skipped_not_raised(self):
        assert ei._parse_timestamp("13/45/2015 99:99:99") is None
        assert ei._parse_timestamp("2021-13-04T05:06:07") is None

    def test_a_fractional_or_zoned_iso_moment_keeps_its_seconds(self):
        assert ei._parse_timestamp("2021-03-04T05:06:07.123456Z") == "2021-03-04T05:06:07"

    def test_a_us_ordered_date_needs_a_clock_after_whitespace(self):
        assert ei._parse_timestamp("03/04/2021 05:06:07") == "2021-03-04T05:06:07"
        assert ei._parse_timestamp("03/04/2021 no clock") is None

    def test_an_iso_moment_to_the_minute_reads_with_or_without_t_and_zone(self):
        assert ei._parse_timestamp("at 2031-03-10 14:02 on CORP-WS01") == "2031-03-10T14:02:00"
        assert ei._parse_timestamp("2031-03-10T14:02") == "2031-03-10T14:02:00"
        assert ei._parse_timestamp("2031-03-10T14:02Z") == "2031-03-10T14:02:00"
        assert ei._parse_timestamp("2031-03-10 14:02+02:00") == "2031-03-10T12:02:00"
        assert ei._parse_timestamp("2031-03-10T14:02+0530") == "2031-03-10T08:32:00"

    def test_a_slashed_year_first_moment_reads_with_or_without_seconds(self):
        assert ei._parse_timestamp("2031/02/04 10:41:00") == "2031-02-04T10:41:00"
        assert ei._parse_timestamp("fw 2031/02/04 10:41:07.250 deny") == "2031-02-04T10:41:07"
        assert ei._parse_timestamp("2031/02/04T10:41:07-05:00") == "2031-02-04T15:41:07"
        assert ei._parse_timestamp("2031/02/04 10:41") == "2031-02-04T10:41:00"
        assert ei._parse_timestamp("2031/02/04 09:00-10:30") == "2031-02-04T09:00:00"
        assert ei._parse_timestamp("2031/02/04 10:41 then 2031-02-05 08:00:00") == "2031-02-05T08:00:00"
        assert ei._parse_timestamp("2031/13/04 10:41:00") is None

    def test_a_minute_span_is_not_read_as_an_offset(self):
        assert ei._parse_timestamp("between 2031-03-10 09:00-10:30 the host") == "2031-03-10T09:00:00"
        assert ei._parse_timestamp("2031-03-10T09:00-09:45") == "2031-03-10T09:00:00"
        assert ei._parse_timestamp("2031-03-10 09:00-0945") == "2031-03-10T09:00:00"
        assert ei._parse_timestamp("2031-03-10 10:00:00-05:00") == "2031-03-10T15:00:00"

    def test_a_moment_to_the_second_reads_as_before_beside_one_to_the_minute(self):
        assert ei._parse_timestamp("2031-03-09 08:00 then 2031-03-10 14:02:05") == "2031-03-10T14:02:05"
        assert ei._parse_timestamp("Mar 6 07:08:09 x 2031-03-10 14:02",
                                   reference_year=2031) == "2031-03-06T07:08:09"
        assert ei._parse_timestamp("2031-03-10 14:02:05-10:48:00") == "2031-03-10T14:02:05"
        assert ei._parse_timestamp("2031-03-10 14:0") is None


class TestTheOneReaderOfWrittenTimes:
    """written_minutes: every moment of every dated form of the table, as
    (UTC minute, minute as written), for both sides of the row check;
    _parse_timestamp reads the same forms, the later ones last."""

    M = "2031-05-17 13:42"

    def test_each_dated_form_states_its_minute(self):
        same = {(self.M, self.M)}
        for text in ("2031-05-17T13:42:07Z", "2031-05-17 13:42", "2031/05/17 13:42:07", "5/17/2031 1:42:07 PM",
                     "5/17/2031 1:42 PM", "05/17/2031 01:42 PM", "May 17, 2031 1:42 PM", "17 May 2031 1:42 PM",
                     "may 17 2031 13:42:30", "May 17th, 2031 13:42:07",
                     "May 17 13:42:01 2031 GMT", "5/17/2031 1:42:07.250 PM"):
            assert ei.written_minutes(text) == same, text
        assert ei.written_minutes("2031-05-17T15:42:07+02:00") == {(self.M, "2031-05-17 15:42")}
        assert ei.written_minutes("Tue, 04 Mar 2031 09:12:44 -0400") == {("2031-03-04 13:12", "2031-03-04 09:12")}
        assert ei.written_minutes("Tue Mar  4 09:12:44 2031") == {("2031-03-04 09:12", "2031-03-04 09:12")}
        assert ei.written_minutes("first 2031-05-17 13:42:07 then 5/18/2031 9:01 AM") == same | {
            ("2031-05-18 09:01", "2031-05-18 09:01")}

    def test_what_states_no_dated_moment(self):
        for text in ("May 17 13:42:01", "issued 04 Mar 2031, no clock", "13/45/2031 1:42 PM", "17/05/2031 13:42",
                     "5/17/2031 13:42 PM", "drwxr-xr-x 2 root root 4096 Mar  4 09:12 2031", "2031-05-17\n13:42:07",
                     "1:42 PM on 5/17/2031", "10.0.0.17 May 2031 13:42", "no time here", ""):
            assert ei.written_minutes(text) == set(), text

    def test_a_12_hour_marker_plain_or_dotted_and_no_bare_hour_for_one_it_cannot_read(self):
        same = {(self.M, self.M)}
        for text in ("5/17/2031 1:42 p.m.", "5/17/2031 1:42:07 P.M.", "May 17, 2031 1:42pm", "17 May 2031 1:42 p. m."):
            assert ei.written_minutes(text) == same, text
        assert ei.written_minutes("5/17/2031 12:42 a.m.") == {("2031-05-17 00:42", "2031-05-17 00:42")}
        for text in ("5/17/2031 1:42p", "5/17/2031 1:42:07a", "May 17, 2031 1:42P"):
            assert ei.written_minutes(text) == set(), text
        # A word that only begins like a marker is a word.
        assert ei.written_minutes("5/17/2031 13:42:07 Amcache.hve") == same
        assert ei.written_minutes("On May 17, 2031 at 13:42 a logon followed") == same

    def test_a_name_that_begins_like_a_marker_past_a_joiner_is_a_name(self):
        # The clock reads as written: no 12-hour shift, no lost minute.
        assert ei.written_minutes("2031-05-17 09:42:07.000000000 +0200 pm-powersave.log") == {
            ("2031-05-17 07:42", "2031-05-17 09:42")}
        for text, minute in (("2031-05-17 09:42:07 pm-agent.exe", "09:42"), ("2031-05-17 12:05:00 AM_Setup.exe", "12:05"),
                             ("2031-05-17 14:05:00\tAM_Setup.exe", "14:05"), ("05/17/2031 14:05:00 AM_Setup.exe", "14:05"),
                             ("May 17, 2031 09:42 pm/run", "09:42"), ("17 May 2031 09:42 PM\\Users", "09:42")):
            assert ei.written_minutes(text) == {("2031-05-17 " + minute,) * 2}, text
        # A marker before punctuation, a blank or a zone still reads.
        for text in ("5/17/2031 1:42 PM.", "5/17/2031 1:42 P.M. UTC", "5/17/2031 1:42 PM:", "5/17/2031 1:42 PM,",
                     "5/17/2031 1:42 PM-0400", "5/17/2031 13:42:07 Amcache.hve"):
            assert ei.written_minutes(text) == {(self.M, self.M)}, text

    def test_a_comma_or_at_joins_a_date_and_its_clock(self):
        same = {(self.M, self.M)}
        for text in ("May 17, 2031 at 1:42 PM", "2031-05-17 at 13:42", "5/17/2031 at 1:42 PM", "2031-05-17, 13:42:07",
                     "May 17, 2031, 1:42 PM", "17 May 2031 at 13:42"):
            assert ei.written_minutes(text) == same, text

    def test_a_month_is_its_english_name_never_a_word_that_begins_with_one(self):
        september = {("2031-09-17 13:42", "2031-09-17 13:42")}
        for text in ("September 17, 2031 13:42", "Sept. 17, 2031 13:42", "17 SEP 2031 13:42", "sep 17 13:42:01 2031"):
            assert ei.written_minutes(text) == september, text
        for text in ("Mayday 17, 2031 1:42 PM", "17 Marchand 2031 13:42", "Decoy 17 13:42:01 2031",
                     "dismay 17, 2031 13:42"):
            assert ei.written_minutes(text) == set(), text
        # The syslog form stays on one line, as every other form does.
        assert ei._parse_timestamp("May\n17 13:42:01 host", 2030) is None

    def test_an_offset_after_a_month_form_converts_and_a_spans_end_does_not(self):
        assert ei.written_minutes("17 May 2031 13:42 -0400") == {("2031-05-17 17:42", self.M)}
        assert ei.written_minutes("17 May 2031 13:42-13:50") == {(self.M, self.M)}
        assert ei.written_minutes("May 17, 2031 3:42 PM +02:00") == {(self.M, "2031-05-17 15:42")}

    def test_an_asctime_moment_takes_its_written_year_with_or_without_the_callers(self):
        for year in (None, 2030):
            assert ei._parse_timestamp("Tue Mar  4 09:12:44 2031", year) == "2031-03-04T09:12:44"
            assert ei._parse_timestamp("notAfter=May 17 13:42:01 2031 GMT", year) == "2031-05-17T13:42:01"
        # A yearless line beside it still takes the caller's year, and comes first.
        assert ei._parse_timestamp("Wed Jun 02 08:00:00 2032 start\nApr 21 15:32:08 host ftpd", 2030) == (
            "2030-04-21T15:32:08")
        assert ei._parse_timestamp("Apr 21 15:32:08 host ftpd") is None

    def test_parse_timestamp_reads_the_later_forms_and_keeps_its_pick(self):
        assert ei._parse_timestamp("5/17/2031 1:42 PM") == "2031-05-17T13:42:00"
        assert ei._parse_timestamp("May 17, 2031 1:42 PM") == "2031-05-17T13:42:00"
        assert ei._parse_timestamp("Date: Tue, 04 Mar 2031 09:12:44 -0400") == "2031-03-04T13:12:44"
        assert ei._parse_timestamp("5/17/2031 1:42:07 p.m.") == "2031-05-17T13:42:07"
        assert ei._parse_timestamp("5/17/2031 1:42:07p") is None
        for text in ("May 17, 2031 1:42 PM then 2031-05-18 08:00", "5/17/2031 1:42 PM then 2031/05/18 08:00",
                     "17 May 2031 13:42:07 then 2031-05-18 08:00:00"):
            assert ei._parse_timestamp(text).startswith("2031-05-18T08:00"), text

    def test_an_iso_date_reads_a_12_hour_marker_and_a_one_digit_hour(self):
        same = {(self.M, self.M)}
        for text in ("2031-05-17 01:42:07 PM", "2031/05/17 01:42 p.m.", "2031-05-17 1:42:07 PM", "2031-05-17 01:42 pm",
                     "2031/05/17 1:42:07.5 P.M.", "2031-05-17 13:42:07 Amcache.hve"):
            assert ei.written_minutes(text) == same, text
        for text in ("2031-05-17 13:42:07 PM", "2031-05-17 13:42 PM", "2031-05-17 01:42:07p"):
            assert ei.written_minutes(text) == set(), text
        assert ei.written_minutes("2031-05-17 1:42") == {("2031-05-17 01:42", "2031-05-17 01:42")}
        assert ei._parse_timestamp("2031-05-17 01:42:07 PM") == "2031-05-17T13:42:07"

    def test_a_marker_after_padding_counts_and_no_form_crosses_a_line(self):
        same = {(self.M, self.M)}
        for text in ("5/17/2031  1:42  PM", "05/17/2031 01:42:07\tPM", "2031-05-17 01:42:07   pm"):
            assert ei.written_minutes(text) == same, text
        for text in ("5/17/2031\n13:42", "17 May 2031\n13:42", "May 17, 2031\n1:42 PM", "May 17\n2031 13:42",
                     "Created: 05/17/2031\n13:42:07", "17.05.2031\n13:42", "17-May-2031\n13:42"):
            assert ei.written_minutes(text) == set(), text
        # A count that begins the next line is no year of a syslog line.
        assert ei._parse_timestamp("May 17 13:42:01\n2031 rows", 2030) == "2030-05-17T13:42:01"

    def test_a_numeric_offset_after_a_blank_converts_an_iso_moment_to_the_second(self):
        assert ei.written_minutes("Modify: 2031-05-17 15:42:07.123456789 +0200") == {(self.M, "2031-05-17 15:42")}
        assert ei.written_minutes("2031-05-17 08:42:07 -05:00 commit") == {(self.M, "2031-05-17 08:42")}
        assert ei._parse_timestamp("2031-05-17 15:42:07 +0200") == "2031-05-17T13:42:07"
        assert ei.written_minutes("2031-05-17 13:42:07 -14:00:00") == {(self.M, self.M)}   # a span's end

    def test_a_web_log_stamp_a_dashed_month_name_and_a_dotted_day_first_date(self):
        assert ei.written_minutes('10.0.0.5 - - [04/Mar/2031:09:12:44 -0400] "GET / HTTP/1.1" 200') == {
            ("2031-03-04 13:12", "2031-03-04 09:12")}
        assert ei._parse_timestamp("[04/Mar/2031:09:12:44 -0400]") == "2031-03-04T13:12:44"
        same = {(self.M, self.M)}
        for text in ("17-May-2031 13:42:07", "17/may/2031:13:42:07", "17.05.2031 13:42:07", "17.5.2031, 1:42 PM"):
            assert ei.written_minutes(text) == same, text
        for text in ("05.17.2031 13:42", "6.1.7601 13:42:07", "10.0.0.17.05.2031 13:42", "17-May/2031 13:42",
                     "17/05/2031 13:42"):
            assert ei.written_minutes(text) == set(), text
        assert ei._parse_timestamp("17.05.2031 13:42:07 then 2031-05-18 08:00:00").startswith("2031-05-18T08:00")

    def test_strip_written_takes_the_moments_out_and_leaves_the_rest(self):
        left = ei.strip_written("seen May 17, 2031 at 1:42 PM and 2031-05-17T13:42:07Z on port 4444")
        assert left.split() == ["seen", "and", "on", "port", "4444"]


class TestExecutorHook:
    def test_indexing_failure_never_fails_the_tool_call(self, tmp_path):
        from core import executor
        result = {"cmd": ["strings", "x"], "success": True, "truncated": False,
                  "retries": 0, "exit_code": 0, "stderr": "",
                  "stdout": SAMPLE}
        with patch("core.evidence_index.index_output",
                   side_effect=RuntimeError("disk on fire")):
            # Must not raise.
            executor._index_output_best_effort(result, 7)

    def test_spill_file_preferred_over_capped_buffer(self, tmp_path,
                                                     monkeypatch):
        from core import executor
        spill = tmp_path / "big.stdout"
        spill.write_text("full spilled text " * 50)
        captured = {}

        def fake_index(call_id, tool, text, source_path="", reference_year=None):
            captured.update(call_id=call_id, tool=tool, text=text, reference_year=reference_year)
            return {"status": "indexed"}

        monkeypatch.setattr("core.evidence_index.index_output", fake_index)
        executor._index_output_best_effort(
            {"cmd": "tcpdump -r x", "stdout": "capped prefix",
             "stdout_file": str(spill)}, 9)
        assert captured["call_id"] == 9
        assert captured["tool"] == "tcpdump"
        assert captured["text"].startswith("full spilled text")


def test_jobs_runner_never_imports_the_index():
    """The single-writer-process contract: tools/jobs_runner.py runs as a
    separate process and must stay free of core imports (it says so in its
    own docstring — this pins the evidence_index part of that promise)."""
    src = open(os.path.join(os.path.dirname(__file__), "..", "..",
                            "tools", "jobs_runner.py")).read()
    assert "evidence_index" not in src
    assert "execution_log" not in src.replace(
        "It does NOT import core.execution_log", "")


class TestAYearlessFormTakesTheEvidencesYear:
    """A month-day-clock form names no year. It takes the evidence file's
    modification date first (a log never carries a time after its last
    write: a month-day past the mtime's belongs to the year before), else
    the one year the same text states in its full-dated forms, else it is
    no moment at all; never the year the run happens in."""

    def test_without_a_year_it_is_no_moment(self):
        assert ei._parse_timestamp("Apr 21 15:32:08 host ftpd") is None
        assert ei.year_hint("Apr 21 15:32:08 host ftpd") is None

    def test_the_text_states_one_year_elsewhere_or_none(self):
        text = ("-rw-r--r-- 1 jane.doe staff 129875 Apr 21  2031 archive.zip\n"
                "-rw-r--r-- 1 jane.doe staff 41200 Apr 21 16:10 pic1.jpg\n")
        assert ei.year_hint(text) == 2031
        assert ei.year_hint("seen 2031-03-10 and later Mar 6 07:08:09") == 2031
        assert ei.year_hint("fw 2031/02/04 10:41 deny") == 2031 and ei.year_hint("03/04/2031 05:06:07") == 2031
        # Two years stated: none is the records' year (a certificate's
        # validity beside a listing).
        assert ei.year_hint("Not After: 2031-01-01\nlisted Apr 21  2030 archive.zip") is None
        # A tool banner's ctime form names no year for the records.
        assert ei.year_hint("Carver started at Wed Jun 04 09:00:00 2031\nApr 21 15:32:08 host ftpd") is None

    def test_the_evidence_date_comes_first_with_the_year_before_rule(self):
        from datetime import date
        assert ei._parse_timestamp("Apr 21 15:32:08 host ftpd", date(2031, 4, 30)) == "2031-04-21T15:32:08"
        # A month-day after the file's last write belongs to the year before.
        assert ei._parse_timestamp("Apr 21 15:32:08 host ftpd", date(2031, 3, 1)) == "2030-04-21T15:32:08"
        assert ei._parse_timestamp("Dec 31 23:59:59 host cron", date(2031, 1, 2)) == "2030-12-31T23:59:59"
        assert ei._parse_timestamp("Apr 21 15:32:08 host ftpd", 2029) == "2029-04-21T15:32:08"

    def test_index_output_dates_a_yearless_window_by_the_evidence_then_the_text_then_not_at_all(self, case_index):
        from datetime import date
        yearless = "Apr 21 15:32:08 host ftpd USER jane.doe\n" + "filler line about nothing\n" * 20
        banner = "Carver started at Wed Jun 02 08:00:00 2032\n"
        cert = "Not After: 2031-01-01\n"
        ei.index_output(call_id=1, tool="strings", text=yearless)
        ei.index_output(call_id=2, tool="strings", text=yearless + "listed Apr 21  2031 archive.zip\n")
        ei.index_output(call_id=3, tool="strings", text=yearless, reference_year=date(2030, 5, 1))
        # The banner trap: a run-year banner beside yearless lines names no
        # year for them: alone it dates the window with its own moment (as a
        # banner in any dated form does), with the evidence date the lines
        # take the evidence's year and come first.
        ei.index_output(call_id=4, tool="strings", text=yearless + banner)
        ei.index_output(call_id=5, tool="strings", text=yearless + banner, reference_year=date(2030, 5, 1))
        # The certificate trap: the evidence date outranks a year the text
        # states; two stated years name none.
        ei.index_output(call_id=6, tool="strings", text=yearless + cert, reference_year=date(2030, 5, 1))
        ei.index_output(call_id=7, tool="strings", text=yearless + cert + "listed Apr 21  2029 archive.zip\n")
        con = sqlite3.connect(str(case_index / "evidence_index.db"))
        times = dict(con.execute(
            "SELECT s.call_id, w.event_time FROM sources s JOIN windows w ON w.source_id = s.source_id").fetchall())
        con.close()
        assert times == {1: None, 2: "2031-04-21T15:32:08", 3: "2030-04-21T15:32:08", 4: "2032-06-02T08:00:00",
                         5: "2030-04-21T15:32:08", 6: "2030-04-21T15:32:08", 7: None}

    def test_evidence_date_reads_the_evidence_files_mtime_and_never_an_export(self, case_index):
        import os
        import time
        from datetime import date
        root = case_index.parent
        (root / "evidence").mkdir()
        (root / "exports").mkdir()
        log = root / "evidence" / "auth.log"
        log.write_text("Apr 21 15:32:08 corp-ws01 sshd: session opened\n", encoding="utf-8")
        stamp = time.mktime((2031, 4, 26, 12, 0, 0, 0, 0, -1))
        os.utime(log, (stamp, stamp))
        out = root / "exports" / "auth.txt"
        out.write_text("x", encoding="utf-8")
        assert ei.evidence_date(["evidence/auth.log"]) == date(2031, 4, 26)
        assert ei.evidence_date([str(log)]) == date(2031, 4, 26)
        assert ei.evidence_date(["exports/auth.txt"]) is None
        assert ei.evidence_date(["evidence/missing.log"]) is None

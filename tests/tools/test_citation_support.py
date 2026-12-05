"""One judgement of whether a finding's citation supports it, shared by the
record-time advisory, the report gate and the duplicate guard. A positive
claim needs a cited output showing one of its identifiers; an absence claim
needs a cited complete search of what it says is missing; an absence claim
with no search behind it is unsupported."""
from __future__ import annotations

import pytest

from tools._gates import citation_support as cs


def _call(cid, cmd, excerpt="", **extra):
    e = {"type": "tool_call", "call_id": cid, "cmd": cmd, "success": True,
         "truncated": False, "stdout_excerpt": excerpt}
    e.update(extra)
    return e


# A complete query over the exported Security logon rows of the window: the
# analyst saw every matching row, and the one logon shown came from the
# attacker's address.
SECURITY_QUERY = _call(
    206, "<py>:table_table_query",
    '{"success": true, "path": "analysis/dc_security_4624_4625.csv", '
    '"matched_rows": 11, "returned_rows": 11, "rows": [{"TimeCreated": '
    '"2031-03-01 03:21:48", "EventId": "4624", "LogonType": "10", '
    '"RemoteHost": "203.0.113.9", "SubjectUserName": "Administrator"}]}')
TRUNCATED_GREP = _call(
    214, "sudo ngrep -q -I evidence/network/capture.pcap -i POST tcp",
    "T 10.20.30.115:49694 -> 203.0.113.9:443 [AP] POST /upload", truncated=True)
MEMORY_INFO = _call(77, "vol -f evidence/host.mem windows.info",
                    '[{"Variable": "Kernel Base", "Value": "0xf80162a14000"}]')
OWN_WORDS = {"type": "finding", "call_id": 64, "description": "an earlier finding",
             "stdout_excerpt": ""}

ABSENCE = ("No second principal or backdoor account was identified: the Security "
           "4720 account-creation events in the attack window show no new account")
POSITIVE = "The attacker at 203.0.113.9 posted data over port 443"


class TestAbsenceClaims:
    def test_a_complete_search_of_the_claims_sources_supports_it(self):
        assert cs.citation_supports(ABSENCE, [SECURITY_QUERY],
                                    tool_calls=[SECURITY_QUERY]) is True

    def test_the_absent_identifier_is_not_demanded_in_the_output(self):
        stmt = "No logon by account backdoor_adm was recorded in the Security log"
        assert cs.citation_supports(stmt, [SECURITY_QUERY],
                                    tool_calls=[SECURITY_QUERY]) is True

    def test_a_truncated_search_does_not_ground_an_absence(self):
        stmt = "No POST requests to any external address were observed in the capture"
        assert cs.citation_supports(stmt, [TRUNCATED_GREP],
                                    tool_calls=[TRUNCATED_GREP]) is False

    def test_an_absence_resting_on_the_runs_own_words_is_unsupported(self):
        assert cs.citation_supports(ABSENCE, [OWN_WORDS], tool_calls=[SECURITY_QUERY]) is False

    def test_an_uncited_finding_is_not_judged_here(self):
        """Nothing cited is lineage_required's refusal at record time; the
        report gate has nothing to read and does not flag it."""
        assert cs.citation_supports(ABSENCE, [], tool_calls=[SECURITY_QUERY]) is None

    def test_an_absence_citing_a_search_with_no_recorded_output_cannot_be_judged(self):
        """The contract every reader keeps: a cited search that left nothing
        behind to read is neither support nor its absence."""
        silent = _call(9, "tcpdump -r evidence/capture.pcap -nn tcp port 80")
        assert cs.citation_supports(ABSENCE, [silent], tool_calls=[silent]) is None

    def test_a_categorised_absence_needs_the_search_of_its_category(self):
        """A "no logon" claim is grounded by a Security-log search, not by
        any complete call that happens to be cited."""
        stmt = "No logon events for the created accounts were found in the incident window"
        assert cs.citation_supports(stmt, [MEMORY_INFO], tool_calls=[MEMORY_INFO]) is False
        assert cs.citation_supports(stmt, [SECURITY_QUERY, MEMORY_INFO],
                                    tool_calls=[SECURITY_QUERY, MEMORY_INFO]) is True

    def test_a_cut_view_the_tool_returned_whole_is_still_not_a_complete_search(self):
        cut = {**SECURITY_QUERY, "view_truncated": True, "view_omitted_chars": 900}
        stmt = "No account was created during the window per the Security log"
        assert cs.citation_supports(stmt, [cut], tool_calls=[cut]) is False


class TestAnAbsenceReadsTheArgumentRecordToItsHead:
    """A call grounds an absence by what it was asked to search, and every
    word of its arguments counts, a search's pattern included. Past the head
    of the record (core.execution_log.searched_head) a pattern names no
    source of the claim's category, no event-log layout and no artifact."""

    @pytest.mark.parametrize("claim, pattern, cites_the_search", [
        ("No persistence mechanism was found on CORP-WS01: services, scheduled tasks, Startup and WMI show "
         "nothing.", "scheduled task|services|startup|wmi", True),
        # The session table counts as a logon source only on media of the
        # layout the pattern names.
        ("No remote session by jane.doe was recorded on CORP-WS01 in the window", "Security.evtx", False),
        ("The file plan_2031.docx was not found anywhere in the collection.", "plan_2031.docx", True),
    ], ids=["the_categorys_sources", "a_log_of_the_layout", "the_artifact"])
    def test_a_pattern_past_the_head_grounds_no_absence(self, claim, pattern, cites_the_search):
        from core.execution_log import SEARCHED_ARGS_CHARS, args_record
        rec = args_record({"path": "evidence/CORP-WS01/" + "b" * 380 + "/notes.txt", "pattern": pattern})
        assert rec.find('"pattern"') > SEARCHED_ARGS_CHARS
        search = _call(8, "<py>:search_grep", "0 matches", args=rec)
        rows = _call(9, "<py>:table_table_query",
                     '{"success": true, "matched_rows": 0, "returned_rows": 0, "rows": []}',
                     args='{"path": "analysis/localsessionmanager_rows.csv"}')
        calls = [search] if cites_the_search else [search, rows]
        assert cs.citation_supports(claim, calls[-1:], tool_calls=calls) is False
        assert cs.calls_showing(claim, calls, complete_only=True) == []


class TestPositiveClaimsAreJudgedAsBefore:
    def test_shown_identifier_supports(self):
        assert cs.citation_supports(POSITIVE, [TRUNCATED_GREP], tool_calls=[TRUNCATED_GREP]) is True

    def test_missing_identifier_does_not(self):
        assert cs.citation_supports(POSITIVE, [MEMORY_INFO], tool_calls=[MEMORY_INFO]) is False

    def test_no_output_cannot_be_judged(self):
        silent = _call(5, "strings -a evidence/x.bin")
        assert cs.citation_supports(POSITIVE, [silent], tool_calls=[silent]) is None

    def test_a_claim_naming_nothing_checkable_is_not_judged(self):
        # Not checkable: never True, never False (the row test has nothing to ask for).
        assert cs.citation_supports("the archive could not be opened", [MEMORY_INFO],
                                    tool_calls=[MEMORY_INFO]) is None

    def test_a_plain_word_after_a_cue_cannot_refuse_a_citation(self):
        assert cs.citation_supports("the process migration was observed", [MEMORY_INFO],
                                    tool_calls=[MEMORY_INFO]) is None


class TestSuggestions:
    def test_an_absence_claim_is_pointed_at_complete_searches_before_anything_showing_its_address(self):
        """The truncated packet grep prints the address and is newest; it is
        left out, since citing it walks the analyst into the truncation
        refusal, and the complete Security search comes first."""
        calls = [MEMORY_INFO, SECURITY_QUERY, TRUNCATED_GREP]
        stmt = ("No second principal was identified: no logon by any created account "
                "in the window, and all activity traces to the attacker at 203.0.113.9")
        out = cs.calls_showing(stmt, calls, complete_only=True)
        assert [o["call_id"] for o in out] == [206]
        assert "searched" in out[0]["why"]

    def test_a_positive_claim_is_pointed_at_the_call_showing_its_identifier(self):
        out = cs.calls_showing(POSITIVE, [MEMORY_INFO, SECURITY_QUERY, TRUNCATED_GREP])
        assert [o["call_id"] for o in out] == [214, 206]   # newest first
        assert all("203.0.113.9" in o["why"] for o in out)


class TestOutsideLookups:
    """A lookup echoes the value it was asked about: it grounds what a
    provider says (the external-knowledge gate's question) and never shows
    that the value was present in the case."""

    LOOKUP = _call(301, "<py>:enrich_vt_lookup_ip",
                   '{"ip": "203.0.113.9", "malicious": 12, "as_owner": "Example Net"}')

    def test_a_presence_claim_citing_only_a_lookup_is_unsupported(self):
        assert cs.citation_supports(POSITIVE, [self.LOOKUP], tool_calls=[self.LOOKUP]) is False
        stmt = "The hash, rated malicious by the provider, deleted the shadow copies on 203.0.113.9"
        assert cs.citation_supports(stmt, [self.LOOKUP], tool_calls=[self.LOOKUP]) is False

    def test_the_evidence_call_supports_it_with_or_without_the_lookup(self):
        calls = [SECURITY_QUERY, self.LOOKUP]
        assert cs.citation_supports(POSITIVE, calls, tool_calls=calls) is True
        assert cs.citation_supports(POSITIVE, [SECURITY_QUERY], tool_calls=calls) is True

    def test_repair_suggestions_never_offer_a_lookup(self):
        shown = cs.calls_showing(POSITIVE, [SECURITY_QUERY, self.LOOKUP])
        assert [c["call_id"] for c in shown] == [206]


class TestTheRepairLeadReadsTheClaimAsTheVerdictDoes:
    """calls_showing stands beside a verdict of citation_supports: it names
    a call only when that judge accepts the call cited alone, and with the
    row test on it finds a positive statement's calls by their rows, over
    the whole trace."""

    RUN = "svc_update.exe was run on CORP-WS01 at 2031-03-04 10:12"
    SHOWN = "name,last_run\nsvc_update.exe,2031-03-04 10:12\n"
    OTHER = _call(1, "<py>:table_table_grep", "name,last_run\ncalc.exe,2031-03-04 09:00\n",
                  args='{"path": "evidence/disk/prefetch.csv", "pattern": "calc"}')

    @staticmethod
    def _grep(cid, out, **extra):
        return _call(cid, "<py>:table_table_grep", out,
                     args='{"path": "evidence/disk/prefetch.csv", "pattern": "svc_update"}', **extra)

    def test_identifiers_in_different_rows_of_one_output_are_no_lead(self):
        apart = self._grep(4, "name,last_run\nsvc_update.exe,2031-03-01 08:00\ncalc.exe,2031-03-04 10:12\n")
        calls = [self.OTHER, apart]
        assert cs.citation_supports(self.RUN, [apart], tool_calls=calls) is False
        assert cs.calls_showing(self.RUN, calls, exclude=[1]) == []
        together = self._grep(5, self.SHOWN)
        assert [c["call_id"] for c in cs.calls_showing(self.RUN, [*calls, together], exclude=[1])] == [5]

    def test_a_refused_candidate_never_takes_the_place_of_an_accepted_one(self, monkeypatch):
        """The verdict limits the lead, not the search: the calls located
        first may each be refused, and the ones behind them are still named."""
        calls = [self.OTHER, *[self._grep(i, self.SHOWN) for i in range(2, 8)]]
        assert [c["call_id"] for c in cs.calls_showing(self.RUN, calls, exclude=[1])] == [7, 6, 5]
        real = cs.citation_supports
        monkeypatch.setattr(cs, "citation_supports", lambda statement, cited, **kw: (
            False if cited[0]["call_id"] in (7, 6, 5, 4) else real(statement, cited, **kw)))
        assert [c["call_id"] for c in cs.calls_showing(self.RUN, calls, exclude=[1])] == [3, 2]

    def test_a_claim_whose_only_entity_is_a_file_name_is_located_behind_any_number_of_later_calls(self):
        stmt = "svc_update.exe was run from the Temp folder of CORP-WS01"
        shows = self._grep(5, "name,run_count\nsvc_update.exe,3\n")
        later = [self._grep(100 + i, f"name,run_count\nfiller{i}.exe,1\n") for i in range(305)]
        assert cs.calls_showing(stmt, [self.OTHER, shows, *later], exclude=[1]) == [
            {"call_id": 5, "why": "shows svc_update.exe"}]

    @pytest.mark.parametrize("failed_first", [True, False])
    def test_a_failed_twin_of_the_only_showing_call_is_never_the_lead(self, failed_first):
        """Same tool, same arguments, one run failed: the lead names the run
        that shows the claim, whichever came first."""
        good, bad = (3, 2) if failed_first else (2, 3)
        calls = sorted([self.OTHER, self._grep(good, self.SHOWN), self._grep(bad, self.SHOWN, success=False)],
                       key=lambda e: e["call_id"])
        assert cs.calls_showing(self.RUN, calls, exclude=[1]) == [
            {"call_id": good, "why": "shows svc_update.exe, 2031-03-04 10:12"}]

    def test_with_the_row_test_off_the_candidates_are_the_anchor_readers(self, monkeypatch):
        monkeypatch.setenv("ATLAS_CITATION_ROWS", "0")
        out = cs.calls_showing(POSITIVE, [MEMORY_INFO, SECURITY_QUERY, TRUNCATED_GREP])
        assert [o["call_id"] for o in out] == [214, 206]

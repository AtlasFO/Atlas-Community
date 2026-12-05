"""A statement about all rows rests on the calls that read the artifact it
is about; an incomplete view of some other artifact does not refuse it, and
the refusal says exactly what the analyst was not shown."""
from __future__ import annotations

from types import SimpleNamespace

from tools._gates import GateContext
from tools._gates import universal_from_truncated as g


def _ctx(description, entries, cited, supporting=""):
    return GateContext(
        description=description, confidence="LIKELY", tier="LIKELY",
        source="test", linked_call_id=0, tested_hypothesis_id="", log=None,
        idx=SimpleNamespace(by_call_id=entries), window=[],
        input_call_ids=cited, supporting_evidence=supporting)


CUT_MFT = {"type": "tool_call", "cmd": "<py>:table_table_query",
           "args": '{"path": "analysis/mft.csv"}', "view_truncated": True,
           "view_omitted_chars": 4200, "stdout_file": "/case/analysis/tool-output/q.stdout"}
FULL_SYNC = {"type": "tool_call", "cmd": "<py>:strings_read_text",
             "evidence_ref": "fs/Users/u/sync_log.log",
             "stdout_excerpt": "RawEvent(CREATE, holiday.jpg)"}


def test_a_cut_view_of_another_artifact_does_not_refuse():
    r = g.check(_ctx("sync_log.log records only two files, holiday.jpg and song.mp3",
                     {1: FULL_SYNC, 2: CUT_MFT}, [1, 2]))
    assert r is None


def test_a_cut_view_of_the_artifact_the_claim_is_about_refuses():
    r = g.check(_ctx("mft.csv lists only desktop.ini in the sync folder",
                     {1: FULL_SYNC, 2: CUT_MFT}, [1, 2]))
    assert r is not None and r["incomplete_call_id"] == 2


def test_without_artifact_names_every_cited_cut_view_counts():
    """Nothing to compare: the conservative reading stands."""
    r = g.check(_ctx("no network logons were observed", {2: CUT_MFT}, [2]))
    assert r is not None and r["incomplete_call_id"] == 2


def test_the_refusal_names_what_was_not_shown():
    r = g.check(_ctx("mft.csv lists only desktop.ini", {2: CUT_MFT}, [2]))
    err = r["error"]
    assert "4200 characters" in err
    assert "the tool itself returned everything" in err
    # A table tool's result is narrowed, never searched through its spilled
    # JSON (the wrong input kind for a text grep).
    assert "q.stdout" not in err and "where=" in err and "pattern=<term>" not in err and "wrong input kind" in err
    assert "cut short" not in err


def test_tool_side_truncation_is_still_its_own_reason():
    entry = {**CUT_MFT, "view_truncated": False, "truncated": True}
    assert g.incomplete_reason(entry) == "its output was truncated"


CUT_SNAPSHOT = {"type": "tool_call", "cmd": "<py>:claim_snapshot",
                "view_truncated": True, "view_omitted_chars": 40350,
                "stdout_file": "/case/analysis/tool-output/snap.stdout"}


def test_a_cut_view_of_the_runs_own_state_is_not_a_refusal_ground():
    """A claim snapshot holds the analyst's own beliefs, not evidence rows;
    however much of it the conversation left out, no unseen row can
    contradict a statement of absence."""
    r = g.check(_ctx("no second principal or alternate controller was identified",
                     {3: CUT_SNAPSHOT}, [3]))
    assert r is None
    r = g.check(_ctx("no second principal or alternate controller was identified",
                     {2: CUT_MFT, 3: CUT_SNAPSHOT}, [3, 2]))
    assert r is not None and r["incomplete_call_id"] == 2


def test_negative_from_truncated_ignores_the_runs_own_state():
    from tools._gates import negative_from_truncated as n
    ctx = GateContext(
        description="no other actor was identified", confidence="UNCONFIRMED",
        tier="UNCONFIRMED", source="test", linked_call_id=3, tested_hypothesis_id="",
        log=None, idx=SimpleNamespace(by_call_id={3: {**CUT_SNAPSHOT, "truncated": True}}),
        window=[], input_call_ids=[3], supporting_evidence="")
    assert n.check(ctx) is None


CUT_LNK = {"type": "tool_call", "cmd": "dotnet LECmd.dll -d mnt/host/fs/Users",
           "args": '{"directory": "mnt/host/fs/Users"}', "view_truncated": True,
           "view_omitted_chars": 9000, "stdout_excerpt": "Target: Plan.docx"}
FULL_EVTX = {"type": "tool_call", "cmd": "<py>:evtx_query",
             "args": '{"path": "mnt/host/fs/Windows/System32/winevt/Logs/Security.evtx", '
                     '"event_id": 1102}',
             "stdout_excerpt": "matched_rows: 0"}
CUT_EVTX = {**FULL_EVTX, "view_truncated": True, "view_omitted_chars": 5000}


def _ctx_analyst(description, entries, lineage, analyst):
    ctx = _ctx(description, entries, lineage)
    ctx.analyst_call_ids = analyst
    return ctx


NEGATIVE_WITHOUT_ARTIFACT = ("LNK files still point to Plan.docx on the share. "
                             "No log-clear events were recorded.")


def test_a_call_atlas_added_to_the_lineage_is_no_basis_for_a_negative():
    """The auto-fill or the lineage repair cites a call that holds what the
    finding names; the analyst did not rest the absence on it and cannot
    remove it."""
    r = g.check(_ctx_analyst(NEGATIVE_WITHOUT_ARTIFACT, {1: FULL_EVTX, 2: CUT_LNK}, [1, 2], [1]))
    assert r is None


def test_without_citations_of_its_own_the_inferred_lineage_is_judged():
    r = g.check(_ctx_analyst(NEGATIVE_WITHOUT_ARTIFACT, {1: FULL_EVTX, 2: CUT_LNK}, [1, 2], []))
    assert r is not None and r["incomplete_call_id"] == 2


def test_the_same_call_cited_by_the_analyst_still_refuses():
    r = g.check(_ctx(NEGATIVE_WITHOUT_ARTIFACT, {1: FULL_EVTX, 2: CUT_LNK}, [1, 2]))
    assert r is not None and r["incomplete_call_id"] == 2


def test_a_negative_sentence_is_judged_on_the_artifacts_it_names():
    desc = "LNK files still point to Plan.docx on the share. Security.evtx holds no 1102 events."
    assert g.check(_ctx(desc, {1: FULL_EVTX, 2: CUT_LNK}, [1, 2])) is None
    r = g.check(_ctx(desc, {1: CUT_EVTX, 2: CUT_LNK}, [1, 2]))
    assert r is not None and r["incomplete_call_id"] == 1


def test_a_negative_with_no_narrower_wording_names_its_words_instead(monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "0")  # the plain path, kept behind the switch
    desc = "Extraction of the stream from capture.pcap was not successful."
    cut_pcap = {**CUT_MFT, "args": '{"path": "analysis/capture.pcap"}'}
    r = g.check(_ctx(desc, {2: cut_pcap}, [2]))
    assert r is not None and "suggested_rewrite" not in r
    assert "'was not'" in r["error"] and desc[:40] in r["error"]


def test_a_rewrite_that_differs_only_in_punctuation_is_no_rewrite(monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "0")  # the plain path, kept behind the switch
    desc = "Extraction of the stream from capture.pcap was not successful,  "
    cut_pcap = {**CUT_MFT, "args": '{"path": "analysis/capture.pcap"}'}
    r = g.check(_ctx(desc, {2: cut_pcap}, [2]))
    assert r is not None and "suggested_rewrite" not in r


def test_a_universal_that_can_be_narrowed_keeps_its_suggestion(monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "0")  # the plain path, kept behind the switch
    r = g.check(_ctx("mft.csv lists all files in the sync folder", {2: CUT_MFT}, [2]))
    assert r["suggested_rewrite"] == "mft.csv lists the observed files in the sync folder"


CUT_SYNC = {**FULL_SYNC, "view_truncated": True, "view_omitted_chars": 3000}
FULL_LNK = {**CUT_LNK, "view_truncated": False, "view_omitted_chars": 0}


def test_known_gap_an_inferred_truncated_basis_of_another_clause_is_not_judged():
    """Tracked trade-off: the analyst cites the call for one clause; a cut
    view that reached the lineage only through Atlas's inference is the other
    clause's real basis, and it is not judged. Judging inferred ids left the
    analyst no way to record a true finding at all."""
    desc = "LNK files name Plan.docx. sync_log.log lists no uploads."
    r = g.check(_ctx_analyst(desc, {1: FULL_LNK, 2: CUT_SYNC}, [1, 2], [1]))
    assert r is None


def test_an_abbreviation_only_widens_the_scope():
    """A sentence split at "e.g." falls back to the whole finding, the old
    and wider scope, never a narrower one."""
    desc = "No events were recorded in the logs, e.g. Security.evtx and the rest."
    r = g.check(_ctx(desc, {1: CUT_EVTX}, [1]))
    assert r is not None and r["incomplete_call_id"] == 1


def test_a_bounded_table_scan_is_not_a_complete_view():
    """A scan stopped at a row bound saw only the head of the file, whether
    the result says so in its flags or only by the row count it stopped at."""
    from core.middleware import _result_meta
    from tools._gates.universal_from_truncated import incomplete_reason
    meta = _result_meta({"success": True, "hit_count": 0, "scan_capped": True,
                         "scanned_rows": 5, "scan_capped_at": 5})
    assert meta == {"hit_count": 0, "scan_capped": True, "scanned_rows": 5}
    assert incomplete_reason({"result_meta": meta}) == \
        "it scanned only the first 5 rows of the file"
    count_only = {"stdout_excerpt": '{"hit_count": 0, "scan_capped_at": 200000}'}
    assert "first 200000 rows" in incomplete_reason(count_only)
    assert incomplete_reason({"result_meta": {"scan_capped": False, "scanned_rows": 9}}) == ""
    assert incomplete_reason({"result_meta": {"hit_count": 50, "max_hits": 50}}) == \
        "it stopped at the 50-hit cap"


def test_a_view_entry_says_how_many_rows_were_shown_and_a_complete_view_withholds_nothing():
    from tools._gates.universal_from_truncated import incomplete_reason, rest_of_result_hint
    shown = {"cmd": "<py>:table_table_grep", "view_rows_returned": 50, "view_rows_shown": 12,
             "view_truncated": True, "view_omitted_rows": 38, "result_meta": {"hit_count": 50, "max_hits": 50}}
    assert incomplete_reason(shown) == "the analyst was shown 12 of the 50 rows the tool returned"
    complete = {"cmd": "<py>:table_table_grep", "view_rows_returned": 29, "view_rows_shown": 29,
                "view_complete": True, "result_meta": {"hit_count": 29, "max_hits": 50}}
    assert incomplete_reason(complete) == ""
    old = {"cmd": "<py>:table_table_grep", "view_truncated": True, "view_omitted_chars": 900}
    assert "900 characters" in incomplete_reason(old)
    # The hint for a table result narrows the call; it never sends a text
    # grep over the spilled JSON.
    hint = rest_of_result_hint(shown, "analysis/tool-output/table_table_grep-7.json", 7)
    assert "pattern=<term>" in hint and "table.table_grep" not in hint.split("wrong input kind")[0].replace(
        "table.table_pivot", "")
    executor = rest_of_result_hint({"cmd": "strings -a evidence/mem.raw"}, "analysis/tool-output/strings-8.txt", 8)
    assert "strings-8.txt" in executor and "strings.strings_grep" in executor
    # Only parameters and result fields the tool has: table_grep has no
    # matched_rows or where=, and time_start= only with the time arguments; the strings
    # and search views their own. Paging and a file of every row are never
    # the way to the rest.
    assert "matched_rows" not in hint and "where=" not in hint
    assert "time_start=" in hint and "offset=" not in hint and "output_csv" not in hint
    import os
    os.environ["ATLAS_TABLE_TIME_ARGS"] = "0"
    try:
        off = rest_of_result_hint(shown, "", 7)
        assert "pattern=<term>" in off and "time_start=" not in off
    finally:
        del os.environ["ATLAS_TABLE_TIME_ARGS"]
    query = rest_of_result_hint({"cmd": "<py>:table_table_query"}, "", 9)
    assert "matched_rows" in query and "where=" in query and "table.table_pivot" in query
    assert "time_start=" in query and "offset=" not in query and "output_csv" not in query
    strings_view = rest_of_result_hint({"cmd": "<py>:strings_strings_grep", "view_rows_shown": 5}, "", 10)
    assert "pattern=<p>" in strings_view and "where=" not in strings_view and "offset=" not in strings_view
    search_view = rest_of_result_hint({"cmd": "<py>:search_search_evidence", "view_rows_shown": 5}, "", 11)
    assert "query=<term>" in search_view and "tool=<name>" in search_view and "where=" not in search_view


# ── ATLAS_UNIVERSAL_GATE_V2: no rewrite, the sentence named, the count first ──

import pytest  # noqa: E402


def test_v2_names_the_sentence_and_asks_for_the_count_without_a_rewrite():
    desc = "mft.csv lists all files in the sync folder. The folder holds desktop.ini."
    r = g.check(_ctx(desc, {2: CUT_MFT}, [2]))
    assert r is not None and "suggested_rewrite" not in r
    err = r["error"]
    assert "The sentence 'mft.csv lists all files in the sync folder.' states something about every row" in err
    assert "call 2 (<py>:table_table_query) is not a complete view" in err
    assert "Count first: narrow the call so every matching row is returned" in err
    assert "Then record what the count shows" in err and "leave call 2 out" in err
    assert "the observed" not in err


def test_v2_names_every_universal_sentence_and_the_absence():
    desc = "mft.csv lists only desktop.ini. No other files were found in mft.csv."
    r = g.check(_ctx(desc, {2: CUT_MFT}, [2]))
    err = r["error"]
    assert err.startswith("The sentences 'mft.csv lists only desktop.ini.' states something about every row; "
                          "'No other files were found in mft.csv.' states an absence")


def test_v2_routes_a_prescription_to_the_recommendations():
    desc = "Reset every account in mft.csv."
    r = g.check(_ctx(desc, {2: CUT_MFT}, [2]))
    err = r["error"]
    assert "is a recommendation, not a statement about the evidence" in err
    assert "claim.add_recommendation(action=..., basis_ids=" in err
    assert "Count first" not in err


def test_v2_a_mixed_finding_gets_both_remedies():
    desc = "mft.csv lists all files in the sync folder. Every file in mft.csv should be quarantined."
    err = g.check(_ctx(desc, {2: CUT_MFT}, [2]))["error"]
    assert "Count first" in err and "claim.add_recommendation" in err


def test_v2_a_complete_view_refuses_nothing():
    full = {**CUT_MFT, "view_truncated": False, "view_omitted_chars": 0, "view_complete": True}
    assert g.check(_ctx("Reset every account in mft.csv.", {2: full}, [2])) is None


@pytest.mark.parametrize("sentence", [
    "Reset every account.",
    "Every domain password should be rotated.",
    "CORP must reset every domain password, not only affected accounts.",
    "Block every address in the indicator list at the perimeter.",
    "The team should isolate all three workstations.",
    "Alle Konten sollten zurückgesetzt werden.",
])
def test_is_prescription_accepts_recommendations(sentence):
    assert g.is_prescription(sentence)


@pytest.mark.parametrize("sentence", [
    "All accounts were compromised and must be reset.",
    # a modal frame launders no fact
    "It should be noted that every workstation beaconed to 203.0.113.9.",
    "Responders must assume all hosts were accessed by the operator.",
    "We recommend treating CORP-WS01 as the only host the attacker reached.",
    "No account shows a logon.",
    "All logons were interactive; no network logons were detected.",
    # (e): a comma and a complementiser end the prescription's clause
    "Reset every account, as every host was compromised.",
    # (e): a modal followed by a state or epistemic verb states, it does not prescribe
    "The logs should show every logon.",
    "Every host should be considered the origin.",
    "Not all hosts were reached.",
])
def test_is_prescription_refuses_statements(sentence):
    assert not g.is_prescription(sentence)


# The analyst's own claim (analysts_words): a reported condition and the
# run's own progress are no statement about rows; an absence about the
# evidence stays judged, also with a reading verb. Invented wording.
CUT_LISTING = {"type": "tool_call", "cmd": "<py>:tsk_tsk_index_find",
               "args": '{"pattern": "README"}', "view_truncated": True, "view_omitted_chars": 5000,
               "stdout_excerpt": "Users/jane.doe/Desktop/README_RESTORE.txt"}
FULL_TEXT = {"type": "tool_call", "cmd": "<py>:strings_read_text",
             "args": '{"file_path": "analysis/extracted/README_RESTORE.txt"}',
             "stdout_excerpt": "your files are copied and locked"}


def test_a_note_finding_with_a_condition_and_a_progress_sentence_is_not_refused():
    desc = ("The memo README_RESTORE.txt on CORP-WS01 says the share was archived and will be purged if no "
            "owner replies, and names a ticket. The archive claim is the memo's own statement; no copy "
            "record has been examined so far.")
    assert g.check(_ctx(desc, {1: CUT_LISTING, 2: FULL_TEXT}, [1, 2])) is None


@pytest.mark.parametrize("sentence", [
    "The mail README_RESTORE.txt was not read by the user.",
    "No README_RESTORE.txt was opened.",
    "No README_RESTORE.txt was recovered.",
    "No README_RESTORE.txt file is on the Desktop.",
])
def test_an_absence_about_the_evidence_with_a_reading_verb_stays_judged(sentence):
    assert g.check(_ctx(sentence, {1: CUT_LISTING}, [1])) is not None


@pytest.mark.parametrize("sentence", [
    # a leading condition with no comma keeps its main clause and the absence in it
    "If the share had been copied out the proxy log would show it and it shows no such upload.",
    # a reading verb as an adjective or a postposed participle, with an evidence predicate
    "No upload was found yet in the examined proxy logs.",
    "No outbound transfer appears in the proxy logs reviewed so far.",
    # an evidence predicate beside a reading verb with its auxiliary: still a claim about the logs
    "No upload was seen in the proxy logs that were reviewed so far.",
])
def test_an_absence_over_examined_evidence_is_no_progress_statement(sentence):
    assert g.is_universal_or_negative(sentence)


def test_an_active_clause_with_a_marker_is_the_evidence_not_the_runs_progress():
    """A marker rescues a passive predicate only ("has not been read yet"); an
    active clause names its own subject, and "yet" makes it no progress
    statement of the analyst."""
    kept = g.analysts_words("The user has not opened the attachment yet.")
    assert "opened" in kept and "user" in kept
    assert "examined" not in g.analysts_words("No copy record has been examined so far.")


def test_a_search_whose_pattern_the_old_record_cut_lost_is_a_selective_search():
    """Keys-sorted, pattern follows path: a long path pushed the pattern past
    the old 400-character record, the text no longer parsed, and the search
    read as a whole-artifact read. The record is written by
    core.execution_log.args_record and parses whole."""
    from core.execution_log import args_record
    args = {"path": "evidence/CORP-WS01/" + "a" * 420 + "/Security.evtx", "pattern": "4624|4672"}
    entry = {"type": "tool_call", "cmd": "<py>:search_grep", "args": args_record(args)}
    assert args_record(args).index("pattern") > 400
    assert g._selective_search(entry) is True
    old_cut = dict(entry, args=args_record(args)[:400])
    assert g._selective_search(old_cut) is False


def test_a_sentence_about_the_shown_rows_rests_on_no_unseen_row():
    """What a sentence says of the view itself no unseen row can refute;
    the rows a cut call returned were not all shown."""
    assert g.check(_ctx("None of the shown rows of mft.csv names desktop.ini.", {2: CUT_MFT}, [2])) is None
    assert g.check(_ctx("mft.csv has no row that names desktop.ini.", {2: CUT_MFT}, [2])) is not None
    assert g.check(_ctx("None of the returned rows of mft.csv names desktop.ini.", {2: CUT_MFT}, [2])) is not None


@pytest.mark.parametrize("drawn_past_the_view", [
    "None of the shown rows of mft.csv names desktop.ini, which means desktop.ini was not present on the volume.",
    "None of the shown rows of mft.csv names desktop.ini, indicating that no such file existed.",
    "None of the shown rows of mft.csv names desktop.ini: no such file existed.",
    "None of the shown rows of mft.csv names desktop.ini and it was not on the volume.",
    "mft.csv does not show desktop.ini, which means no such file existed.",
    "mft.csv does not show any row for desktop.ini, indicating that desktop.ini was never created.",
    "mft.csv does not show that desktop.ini existed, which means no such file was on the volume.",
    "The mft.csv entries were not seen to include desktop.ini.",
    "None of the shown rows of mft.csv names desktop.ini, and every row of mft.csv is a system file.",
])
def test_a_consequence_drawn_from_the_shown_rows_is_judged(drawn_past_the_view):
    """A clause of the view states one thing of it. An absence over the
    artifact that a relative, a participle, a colon or a bare "and" joins
    to it, that follows a complement, or that makes the rows its subject,
    is past the view on any cut call; so is a totality over the rows."""
    assert g.check(_ctx(drawn_past_the_view, {2: CUT_MFT}, [2])) is not None


def test_beyond_view_keeps_what_an_unseen_row_could_refute():
    assert not g.states_beyond_view("The entries that were not shown may name it.")
    assert not g.states_beyond_view("The shown rows do not establish that no later entry exists.")
    assert g.states_beyond_view("The slack does not show a later entry, which means no later entry exists.")
    assert g.states_beyond_view("All slack entries date from 2023.", whole_output=True)
    assert g.states_beyond_view("Each of the rows names a system file.", whole_output=True)
    assert not g.states_beyond_view("report_q2.docx carries all four timestamps 2023-11-03 08:20:01.",
                                    whole_output=True)
    assert not g.states_beyond_view("All file timestamps of report_q2.docx are equal.", whole_output=True)
    assert not g.states_beyond_view("In the shown part, no entry is named payload.exe.")
    assert g.states_beyond_view("No entry is named payload.exe.")
    lists = "Call 7 lists no entry named payload.exe."
    assert g.states_beyond_view(lists) and not g.states_beyond_view(lists, whole_output=True)
    assert g.states_beyond_view("No entry was ever shown in the listed entries.", whole_output=True)
    assert not g.states_beyond_view("Kein gezeigter Eintrag ist payload.exe.")
    assert g.states_beyond_view("Kein Eintrag ist payload.exe.")
    assert not g.states_beyond_view("The shown rows are cut; this is not a statement about the whole index.")
    assert g.states_beyond_view("This is not recorded in the log.")
    assert not g.states_beyond_view("The output was cut, so the complete listing was not seen.")
    assert g.states_beyond_view("The payload.exe entry was not seen in the directory.")


class TestASlackSearchWhoseWindowClosedInThePast:
    """tsk.indxparse under the pinned release lists a slack entry only when
    its timestamps fall before a fixed date: a universal or an absence over
    the directory's slack does not rest on it, and the remedy names no spill
    to grep and no narrowing, since no call's output holds the later
    entries."""

    # The slack entry the sentences quote is stamped inside the window the
    # call is annotated with (it ends 2024-01-01, the stock window of
    # tools.sleuthkit): a later stamp would name an entry the call cannot list.
    INDX = {"type": "tool_call", "cmd": "INDXParse.py -d analysis/CORP-WS01-users-I30.bin",
            "args": '{"index_path": "analysis/CORP-WS01-users-I30.bin"}',
            "stdout_file": "/case/analysis/tool-output/0007_indxparse.stdout",
            "result_meta": {"slack_window_fixed": True, "slack_window_end": "2024-01-01"}}

    def test_the_reason_names_the_window(self):
        assert g.incomplete_reason(self.INDX) == (
            "it listed only slack entries whose timestamps fall up to 2024-01-01; "
            "an entry timestamped later is not listed")
        # The runner's window ends after the call: nothing is withheld.
        moved = {**self.INDX, "result_meta": {"slack_window_fixed": False, "slack_window_end": "2032-01-01"}}
        assert g.incomplete_reason(moved) == ""
        bare = {**self.INDX, "result_meta": {}, "view_complete": True}
        assert g.incomplete_reason(bare) == ""

    def test_the_trace_stamps_both_fields(self):
        from core.middleware import _result_meta
        meta = _result_meta({"success": True, "slack_window_fixed": True, "slack_window_end": "2024-01-01",
                             "slack_window": {"from": "1990-01-01", "to": "2024-01-01"}})
        assert meta == {"slack_window_fixed": True, "slack_window_end": "2024-01-01"}

    def test_the_refusal_names_the_window_and_no_spill(self):
        r = g.check(_ctx("No entry named payload.exe was ever listed in CORP-WS01-users-I30.bin.",
                         {7: self.INDX}, [7]))
        assert r is not None and r["incomplete_call_id"] == 7
        err = r["error"]
        assert "whose timestamps fall up to 2024-01-01" in err
        assert "No call's output holds slack entries timestamped after 2024-01-01" in err
        assert self.EXIT in err
        assert "0007_indxparse.stdout" not in err and "strings_grep" not in err
        assert "Count first" not in err and "narrow" not in err.lower()

    # The remedy's exit: the listed entries, a missing name said of the
    # shown entries only, and the word that a window-bounded absence is no
    # way out.
    EXIT = ("state the entries call 7 lists. A name that is not among them is written of the shown "
            "entries only ('none of the shown entries is named ...'), never as missing from the "
            "directory or the index, also not when limited to the entries up to 2024-01-01 (refused "
            "as well), or leave call 7 out.")
    # On a cut view the listed entries were not all shown: the instruction
    # names the shown ones, the form the gate lets through there.
    EXIT_CUT = EXIT.replace("state the entries call 7 lists.", "state the shown entries of call 7.")
    LISTS = "CORP-WS01-users-I30.bin lists the slack entry report_q2.docx. "

    @pytest.mark.parametrize("of_the_view", [
        "None of the shown entries is named payload.exe.",
        "Among the entries call 7 lists, none is named payload.exe.",
        "payload.exe is not among the listed entries.",
        "The output shows no entry named payload.exe.",
        "No entry of jane.doe appears among the entries listed by call 7.",
        "None of the shown entries is named payload.exe, and this record makes no claim about later entries.",
        "Of the entries the parser output lists (report_q2.docx, notes.txt, and desktop.ini), none is named "
        "payload.exe.",
        "None of the shown entries is named payload.exe, so this output gives no sign that payload.exe was "
        "in the directory.",
        "None of the shown entries is named payload.exe; this does not establish that payload.exe was never "
        "in the directory.",
        "None of the shown entries is named payload.exe, so this says nothing about entries that were not "
        "shown.",
    ])
    def test_a_missing_name_said_of_the_listing_passes(self, of_the_view):
        """The windowed call's output was shown whole: a sentence that
        limits itself to the entries it lists can be made false by no entry
        the window withheld, whatever the sentence names. The first is the
        remedy's own form."""
        assert g.check(_ctx(self.LISTS + of_the_view, {7: self.INDX}, [7])) is None

    @pytest.mark.parametrize("of_the_directory", [
        "payload.exe was never in the Users directory.",
        "No entry named payload.exe exists in the directory.",
        "None of the shown entries is named payload.exe, so the directory never held it.",
        "The listed entries never included payload.exe.",
        "Only report_q2.docx was deleted from the directory.",
        "This finding states that no other file was deleted.",
        "Call 7 shows that no file named payload.exe exists in the directory.",
        "This does not show a deletion, and no other file was in the directory.",
        "None of the shown entries is named payload.exe, which means payload.exe was not present in the Users "
        "directory of CORP-WS01.",
        "None of the shown entries is named payload.exe, meaning no such file was in the directory.",
        "None of the shown entries is named payload.exe, confirming that it was not in the directory.",
        "None of the shown entries is named payload.exe: the file is not in the directory.",
        "None of the shown entries is named payload.exe - it was not in the Users directory.",
        "This output does not show that payload.exe existed, which means no such file was in the directory.",
        "payload.exe is not in the directory listing of CORP-WS01-users-I30.bin.",
    ])
    def test_a_missing_name_said_of_the_directory_is_refused_whatever_it_names(self, of_the_directory):
        """The file such a sentence calls missing is in no call, so its
        name must not take the sentence off the call (the first two name
        nothing else); a clause past the view, a word of the whole history,
        a record that states the absence, a consequence drawn from the
        remedy's own opening and "the directory listing" stay judged."""
        r = g.check(_ctx(self.LISTS + of_the_directory, {7: self.INDX}, [7]))
        assert r is not None and r["incomplete_call_id"] == 7 and self.EXIT in r["error"]
        assert r["objected_sentences"] == [of_the_directory]

    @pytest.mark.parametrize("only_the_missing_file", [
        "payload.exe was never in the Users directory.",
        "No file named payload.exe exists in the Users directory.",
    ])
    def test_a_finding_that_names_only_the_missing_file_rests_on_the_call(self, only_the_missing_file):
        """No cited call read the one file the finding names, so nothing
        scopes the sentence away from the windowed call."""
        r = g.check(_ctx(only_the_missing_file, {7: self.INDX}, [7]))
        assert r is not None and r["incomplete_call_id"] == 7 and self.EXIT in r["error"]

    def test_a_conclusion_cannot_add_the_absence_to_a_basis_about_the_shown_entries(self):
        """The basis speaks of the shown entries and was accepted as such;
        the conclusion that states the absence instead names only the
        missing file, and is judged on the basis's call all the same."""
        view = "Of the entries shown by call 7 for CORP-WS01-users-I30.bin, none is named payload.exe."
        absent = "payload.exe was never in the Users directory of CORP-WS01."
        basis = {"id": "C0001", "kind": "claim", "source_finding_call_id": 100007, "statement": view,
                 "input_call_ids": [7]}
        ctx = _ctx(absent, {7: self.INDX}, [7])
        ctx.basis_nodes = [basis]
        r = g.check(ctx)
        assert r is not None and r["incomplete_call_id"] == 7 and r["objected_sentences"] == [absent]
        ctx.description = view
        assert g.check(ctx) is None

    def test_an_absence_about_a_file_another_cited_call_read_is_not_the_windows(self):
        desc = self.LISTS + "sync_log.log holds no entry for payload.exe."
        assert g.check(_ctx(desc, {7: self.INDX, 8: FULL_SYNC}, [7, 8])) is None

    def test_a_totality_over_printed_rows_is_not_the_windows(self):
        """The window withheld entries the tool never printed: what it
        printed was shown whole, and "all four timestamps" is read off it."""
        assert g.check(_ctx("CORP-WS01-users-I30.bin lists the slack entry report_q2.docx, all four "
                            "timestamps 2023-11-03 08:20:01.", {7: self.INDX}, [7])) is None
        assert g.check(_ctx("report_q2.docx (size 65536, all timestamps 2023-11-03 08:20:01) is a slack entry "
                            "of CORP-WS01-users-I30.bin.", {7: self.INDX}, [7])) is None

    @pytest.mark.parametrize("over_the_entries", [
        "All slack entries of CORP-WS01-users-I30.bin date from 2023.",
        "Every deleted file in the directory was removed before 2024.",
    ])
    def test_a_totality_over_the_entries_is_the_windows(self, over_the_entries):
        """The window filters on the entries' timestamps: a statement about
        all of them repeats the filter, and one withheld entry makes it
        false. Said of the shown entries it passes."""
        for entry, exit_ in ((self.INDX, self.EXIT), ({**self.INDX, "truncated": True}, self.EXIT_CUT)):
            r = g.check(_ctx(over_the_entries, {7: entry}, [7]))
            assert r is not None and r["incomplete_call_id"] == 7 and exit_ in r["error"]
            assert "states something about every row" in r["error"]
            assert g.check(_ctx(self.LISTS + "All shown entries date from 2023.", {7: entry}, [7])) is None

    def test_of_a_cut_listing_only_the_shown_part_was_seen(self):
        cut = {**self.INDX, "truncated": True,
               "stdout_excerpt": "SLACK ENTRY: report_q2.docx,65536,61902,2023-11-03 08:20:01"}

        def said(sentence):
            return g.check(_ctx(self.LISTS + sentence, {7: cut}, [7]))
        assert said("None of the shown entries is named payload.exe.") is None
        assert said("The shown part lists report_q2.docx with all four timestamps 2023-11-03 08:20:01.") is None
        r = said("None of the listed entries is named payload.exe.")
        # The refusal asks for the shown entries, never for the listed ones it has just refused.
        assert r is not None and self.EXIT_CUT in r["error"] and "call 7 lists" not in r["error"]
        assert said("Of the shown entries of call 7, none is named payload.exe.") is None
        # A totality is the cut's alone: its reason and the way to the rest.
        err = said("All four timestamps of report_q2.docx are 2023-11-03 08:20:01.")["error"]
        assert "is not a complete view: its output was truncated." in err
        assert "0007_indxparse.stdout" in err and "Count first" in err and "No call's output holds" not in err

    @pytest.mark.parametrize("cut", [False, True])
    @pytest.mark.parametrize("view_and_absence", [
        "Of the shown entries only, none is named payload.exe.",
        "Call 7 shows only report_q2.docx and none of the shown entries is named payload.exe.",
        "Only report_q2.docx is among the shown entries, none of which is named payload.exe.",
        "None of the shown entries (only report_q2.docx) is named payload.exe.",
        "None of the shown entries is named payload.exe - the shown entries hold only report_q2.docx.",
        "This does not establish that payload.exe was never there, only that it is not among the shown entries.",
        # Ceiling of of_view: one restriction past the view in the
        # clause of one absence of it passes; pinned so a change is seen.
        "None of the shown entries is named payload.exe: only report_q2.docx was in the directory.",
    ])
    def test_the_shown_entries_and_the_missing_name_in_one_clause_pass(self, view_and_absence, cut):
        """The remedy asks for the shown entries and the name missing from
        them: a restriction and an absence, one of each, said of the view."""
        entry = {**self.INDX, "truncated": True,
                 "stdout_excerpt": "SLACK ENTRY: report_q2.docx,65536,61902,2023-11-03 08:20:01"} if cut else self.INDX
        assert g.check(_ctx(self.LISTS + view_and_absence, {7: entry}, [7])) is None

    @pytest.mark.parametrize("cut", [False, True])
    def test_a_second_restriction_in_a_clause_of_the_view_is_judged(self, cut):
        entry = {**self.INDX, "truncated": True,
                 "stdout_excerpt": "SLACK ENTRY: report_q2.docx,65536,61902,2023-11-03 08:20:01"} if cut else self.INDX
        r = g.check(_ctx(self.LISTS + "The shown entries name only report_q2.docx: only report_q2.docx was "
                         "deleted from the directory.", {7: entry}, [7]))
        assert r is not None and r["incomplete_call_id"] == 7

    @pytest.mark.parametrize("scoped", [
        "No slack entry timestamped up to 2024-01-01 in CORP-WS01-users-I30.bin is named payload.exe.",
        "Among the slack entries of CORP-WS01-users-I30.bin timestamped up to 2024-01-01, none is named "
        "payload.exe.",
        "Up to 2024-01-01, CORP-WS01-users-I30.bin lists no slack entry named payload.exe.",
    ])
    def test_an_absence_bounded_by_the_window_is_refused_and_told_so(self, scoped):
        """The bounded wording is the obvious next record after a refusal
        that names the window: it is an absence over the same call, and the
        refusal it meets has to say that it is no exit."""
        r = g.check(_ctx(scoped, {7: self.INDX}, [7]))
        assert r is not None and r["incomplete_call_id"] == 7
        assert self.EXIT in r["error"]

    def test_the_listed_entries_without_an_absence_pass(self):
        assert g.check(_ctx("CORP-WS01-users-I30.bin lists the slack entry report_q2.docx, modified "
                            "2023-11-03 08:20:01.", {7: self.INDX}, [7])) is None

    def test_a_truncated_listing_names_both_cuts_and_the_refusal_leads_with_the_window(self):
        """An index whose listing is longer than the output limit is cut
        and spilled as well. The reason names both; the record gate's
        remedy stays the window's, since a grep of the spill fills the
        window no more than the call did."""
        cut = {**self.INDX, "truncated": True}
        why = g.incomplete_reason(cut)
        assert why == ("it listed only slack entries whose timestamps fall up to 2024-01-01 (an entry "
                       "timestamped later is not listed), and its output was truncated")
        assert g.view_cut_reason(cut) == "its output was truncated" and g.view_cut_reason(self.INDX) == ""
        r = g.check(_ctx("No entry named payload.exe was ever listed in CORP-WS01-users-I30.bin.", {7: cut}, [7]))
        err = r["error"]
        assert f"is not a complete view: {why}." in err
        assert "No call's output holds slack entries timestamped after 2024-01-01" in err and self.EXIT_CUT in err
        assert "0007_indxparse.stdout" not in err and "Count first" not in err

    def test_the_hint_alone_names_no_rest(self):
        hint = g.rest_of_result_hint(self.INDX, "/case/analysis/tool-output/0007_indxparse.stdout", 7)
        assert hint.startswith("No call's output holds slack entries timestamped after 2024-01-01")
        assert "stdout" not in hint


# ── a table call's void fact, said over a cut call ───────────────────────
# The record gate for an absence over a void read
# (negative_completeness.void_absences) offers a clause for the fact; it and
# the tools' own phrase have to pass here whether the call's view was cut or
# not, and an absence joined to them must not.

_VOID_TABLE = "evidence/CORP-FW01/2031-02-04.log"
VOID_PIVOT = {"type": "tool_call", "cmd": "<py>:table_table_pivot", "truncated": True,
              "args": ('{"group_by": ["src"], "path": ["evidence/CORP-FW01/2031-02-04.log", '
                       '"evidence/CORP-FW02/2031-02-04.csv"], "where": ["dst=203.0.113.9"]}'),
              "result_meta": {"void_sources": {_VOID_TABLE: ["dst"]}}}


def test_the_offered_void_clause_is_no_absence_over_a_cut_call():
    from tools._gates.negative_completeness import void_clause
    hit = {"columns": ["dst"], "table": _VOID_TABLE, "call": 5, "value": "203.0.113.9", "rows_read": 0}
    plain, capped = void_clause(hit), void_clause({**hit, "rows_read": 200})
    assert plain == (f'Column "dst" of "{_VOID_TABLE}" is empty (call 5), so it cannot show whether 203.0.113.9 '
                     "was there")
    assert capped.startswith(f'Column "dst" is empty in the first 200 rows read of "{_VOID_TABLE}" (call 5), so')
    for clause in (plain, capped):
        assert g.check(_ctx(clause + ".", {5: VOID_PIVOT}, [5])) is None
        assert not g.states_beyond_view(clause + ".")


def test_the_read_models_own_void_words_are_an_absence_over_a_cut_call():
    """The answer sheet and the report say the fact as "no row of ... holds
    a value in column ..." (core.evidence_items.void_phrase) and a stack's
    note opens "No row of ...": copied into a record over a cut call, both
    are refused here, which is why the record gate offers other words."""
    from core.evidence_items import void_phrase
    phrase = void_phrase(_VOID_TABLE, {"dst": [5]})
    assert phrase == f'no row of "{_VOID_TABLE}" holds a value in column "dst" (call 5)'
    r = g.check(_ctx(phrase[0].upper() + phrase[1:] + ", so it cannot show whether 203.0.113.9 was there.",
                     {5: VOID_PIVOT}, [5]))
    assert r is not None and r["incomplete_call_id"] == 5
    note = ("No row of 1 of the 2 source(s) holds a value in the columns void_sources names for it: this result "
            "is no evidence about such a column in that source, for or against.")
    assert g.check(_ctx(note, {5: VOID_PIVOT}, [5], supporting="203.0.113.9")) is not None
    # A one-table call's note states a count and the two-sided phrase: no absence.
    assert not g.states_beyond_view("0 of 200 rows hold a value in dst: this result is no evidence about it, "
                                    "for or against.")


def test_a_read_called_no_evidence_is_no_absence_and_one_joined_to_it_is():
    two_sided = "The CORP-FW01 pivot is no evidence for or against a connection to 203.0.113.9."
    assert not g.states_beyond_view(two_sided) and g.check(_ctx(two_sided, {5: VOID_PIVOT}, [5])) is None
    assert not g.states_beyond_view("The zero over CORP-FW01 is not evidence of absence.")
    for absence in ("There is no evidence of a connection to 203.0.113.9 in CORP-FW01.",
                    "The FW01 log is no evidence for or against a connection and no host connected to 203.0.113.9.",
                    "The zero is not evidence of absence, and no host connected to 203.0.113.9."):
        assert g.states_beyond_view(absence), absence
        r = g.check(_ctx(absence, {5: VOID_PIVOT}, [5]))
        assert r is not None and r["incomplete_call_id"] == 5, absence


def test_the_one_sided_no_evidence_form_is_read_only_of_a_reads_result():
    """"The log is not evidence of a logon" says the log holds none: over
    a cut view it is an absence. Said of a result (the zero, the pivot,
    this, it) it says what the read cannot carry."""
    for absence in ("The Security log is not evidence of a logon by jane.doe.",
                    "The proxy export is not evidence of exfiltration to 203.0.113.9.",
                    "The Security log is no evidence about jane.doe.",
                    "The firewall log was not evidence for any beaconing."):
        assert g.states_beyond_view(absence), absence
    for limit in ("The zero over CORP-FW01 is not evidence of absence.",
                  "The CORP-FW01 result is no evidence about 203.0.113.9.",
                  "The pivot of both exports is not evidence that no host connected.",
                  "The count is 0, but this is not evidence of absence.",
                  "The query for 203.0.113.9 was not evidence against a connection."):
        assert not g.states_beyond_view(limit), limit

"""Unit tests for tool-failure investigate classification."""
from agent.tool_investigate import (
    IDENTICAL_FAIL_LIMIT,
    classify_tool_result,
    finish_blocking_issues,
    format_finish_refusal,
    format_investigate_message,
    merge_investigate_debt,
    prune_exhausted_debt,
    settle_investigate_debt,
)


class TestSettleInvestigateDebt:
    """A clean run of the failed tool is the corrected retry the latch asked
    for, so it releases that tool's issue and nothing else."""

    def test_a_clean_run_of_the_failed_tool_releases_its_issue(self):
        debt = merge_investigate_debt([], [
            {"tool": "ns_tool_a", "kind": "tool_error", "summary": "TOOL ERROR:"},
            {"tool": "ns_tool_b", "kind": "tool_error", "summary": "TOOL ERROR:"},
        ])
        left = settle_investigate_debt(debt, {"ns_tool_a"})
        assert [i["tool"] for i in left] == ["ns_tool_b"]

    def test_other_tools_running_clean_release_nothing(self):
        debt = merge_investigate_debt([], [
            {"tool": "ns_tool_a", "kind": "tool_error", "summary": "TOOL ERROR:"},
        ])
        assert settle_investigate_debt(debt, {"ns_tool_c", ""}) == debt
        assert settle_investigate_debt(debt, set()) == debt


class TestClassifyToolResult:
    def test_tool_error_prefix(self):
        issue = classify_tool_result(
            "misc_batch_run", "TOOL ERROR: boom\nmore")
        assert issue is not None
        assert issue["kind"] == "tool_error"

    def test_tool_info_ignored(self):
        assert classify_tool_result(
            "strings_strings_grep",
            "TOOL INFO: deferred intent recorded",
        ) is None

    def test_scan_timeout(self):
        issue = classify_tool_result(
            "misc_evtx_filter",
            '{"success": false, "incomplete": true, "gate": "scan_timeout",'
            ' "error": "wall clock exceeded"}',
        )
        assert issue is not None
        assert issue["kind"] == "incomplete_scan"

    def test_bad_regex(self):
        issue = classify_tool_result(
            "strings_strings_grep",
            '{"success": false, "error": "re.error: nothing to repeat"}',
        )
        assert issue is not None
        assert issue["kind"] == "bad_pattern"

    def test_bad_event_ids_args(self):
        issue = classify_tool_result(
            "misc_evtx_filter",
            '{"success": false, "gate": "bad_args",'
            ' "error": "no valid event_ids parsed from \'(4624, 4625)\'. '
            'Pass digits and commas only — e.g. \'4624,4625\'.",'
            ' "hint": "Use event_ids=\'4624,4625\' (digits and commas only)."}',
        )
        assert issue is not None
        assert issue["kind"] == "bad_args"
        assert "4624,4625" in (issue.get("hint") or "")

    def test_workflow_gate_ignored(self):
        assert classify_tool_result(
            "misc_record_finding",
            '{"success": false, "gate": "evidence_strength",'
            ' "error": "need evaluate"}',
        ) is None

    def test_pre_report_gate_ignored(self):
        assert classify_tool_result(
            "misc_write_projected_final_report",
            '{"success": false, "gate": "pre_report_check_required",'
            ' "error": "READY_TO_REPORT: false"}',
        ) is None

    def test_success_ok(self):
        assert classify_tool_result(
            "misc_evtx_filter",
            '{"success": true, "matches": 12}',
        ) is None


class TestAnAbsentPathIsAnAnswer:
    def test_path_not_found_is_not_investigate_debt(self):
        import json
        from agent.tool_investigate import classify_tool_result
        result = json.dumps({"success": False, "gate": "path_not_found",
                             "missing": "sru", "resolved": "Windows/System32",
                             "error": "'sru' not found under Windows/System32"})
        assert classify_tool_result("tsk_resolve_path", result) is None


class TestMergeDebt:
    def _bad_args(self):
        return classify_tool_result(
            "misc_evtx_filter",
            '{"success": false, "gate": "bad_args",'
            ' "error": "no valid event_ids parsed from \'(4624, 4625)\'",'
            ' "hint": "Use event_ids=\'4624,4625\'."}',
        )

    def test_identical_bad_args_exhaust_after_limit(self):
        debt = []
        issue = self._bad_args()
        for _ in range(IDENTICAL_FAIL_LIMIT):
            debt = merge_investigate_debt(debt, [issue])
        assert debt[0]["repeat_count"] == IDENTICAL_FAIL_LIMIT
        assert debt[0]["exhausted"] is True
        assert debt[0]["blocking_finish"] is False
        assert finish_blocking_issues(debt) == []
        assert prune_exhausted_debt(debt) == []

    def test_identical_tool_error_exhausts(self):
        """Same disk FS tool_error argv must not retry forever."""
        issue = classify_tool_result(
            "tsk_sigfind",
            "TOOL ERROR: sigfind: invalid block size\n",
        )
        assert issue is not None and issue["kind"] == "tool_error"
        debt = []
        for _ in range(IDENTICAL_FAIL_LIMIT):
            debt = merge_investigate_debt(debt, [issue])
        assert debt[0]["exhausted"] is True
        assert debt[0]["blocking_finish"] is False
        assert finish_blocking_issues(debt) == []

    def test_json_disk_tool_error_classified(self):
        issue = classify_tool_result(
            "tsk_icat",
            '{"success": false, "failure_class": "tool_error",'
            ' "error": "Cannot open inode 0"}',
        )
        assert issue is not None
        assert issue["kind"] == "tool_error"

    def test_incomplete_scan_stays_blocking(self):
        issue = classify_tool_result(
            "misc_evtx_filter",
            '{"success": false, "incomplete": true, "gate": "scan_timeout",'
            ' "error": "timed out"}',
        )
        debt = []
        for _ in range(IDENTICAL_FAIL_LIMIT + 2):
            debt = merge_investigate_debt(debt, [issue])
        assert debt[0]["blocking_finish"] is True
        assert finish_blocking_issues(debt)


class TestMessages:
    def test_investigate_message_lists_issues(self):
        msg = format_investigate_message([{
            "tool": "strings_strings_grep",
            "kind": "bad_pattern",
            "summary": "re.error",
        }])
        assert "[tool-failure investigate]" in msg
        assert "bad_pattern" in msg
        assert "dair_assess" in msg

    def test_investigate_message_includes_hint(self):
        msg = format_investigate_message([{
            "tool": "misc_evtx_filter",
            "kind": "bad_args",
            "summary": "no valid event_ids",
            "hint": "Use event_ids='4624,4625'.",
            "repeat_count": 2,
        }])
        assert "FIX:" in msg
        assert "4624,4625" in msg
        assert "REPEAT" in msg

    def test_finish_refusal(self):
        msg = format_finish_refusal(
            [{"tool": "x", "kind": "tool_error", "summary": "e",
              "blocking_finish": True}],
            [{"call_id": 1}],
        )
        assert "atlas_finish refused" in msg
        assert "truncated critical" in msg

    def test_finish_refusal_with_only_exhausted_has_no_investigate_count(self):
        msg = format_finish_refusal(
            [{"tool": "misc_evtx_filter", "kind": "bad_args",
              "summary": "bad", "blocking_finish": False, "exhausted": True}],
            [],
        )
        assert "atlas_finish refused" in msg
        assert "open tool-failure investigate item" not in msg


def test_a_time_cut_is_the_finish_debt_and_a_display_cut_is_not(monkeypatch):
    """ATLAS_INCOMPLETE_READ_DEBT: an executor time cut is an
    incomplete read whichever tool ran it; a display cut of a named tool's
    output is not finish debt."""
    import json
    from agent.tool_investigate import classify_tool_result
    cut = classify_tool_result("strings_strings_grep", json.dumps(
        {"success": False, "timed_out": True, "error": "timed out after 300s"}))
    assert cut and cut["kind"] == "incomplete_scan" and cut["blocking_finish"] is True
    shown = classify_tool_result("strings_strings_grep", json.dumps({"success": True, "truncated": True}))
    assert shown is None
    monkeypatch.setenv("ATLAS_INCOMPLETE_READ_DEBT", "0")
    assert classify_tool_result("strings_strings_grep", json.dumps(
        {"success": True, "truncated": True}))["kind"] == "truncated_critical"


def test_the_topic_debt_no_longer_blocks_the_report(monkeypatch):
    from tools._gates import critical_scan_timeout as cst
    monkeypatch.setattr(cst, "unresolved_critical_scan_timeouts", lambda _e: [{"cmd": "x"}])
    from agent.loop import Agent
    assert Agent._critical_scan_debt() == []
    monkeypatch.setenv("ATLAS_INCOMPLETE_READ_DEBT", "0")
    assert Agent._critical_scan_debt() == [{"cmd": "x"}]


class TestHelperUnavailable:
    """A helper role that timed out or answered empty is said once and never
    holds the finish; an evidence tool's time cut stays blocking."""

    _TIMEOUT = ('{"success": false, "error": "Tool exceeded 330s budget — abandoned",'
                ' "timed_out": true, "tool": "reason_reason_synthesize"}')

    def test_helper_timeout_is_non_blocking(self):
        for name in ("reason_synthesize", "reason_reason_plan", "dair_assess"):
            issue = classify_tool_result(name, self._TIMEOUT)
            assert issue["kind"] == "helper_unavailable", name
            assert issue["blocking_finish"] is False
        assert finish_blocking_issues(merge_investigate_debt([], [issue])) == []

    def test_helper_empty_reply_is_non_blocking(self):
        issue = classify_tool_result(
            "reason_hypothesize",
            '{"success": false, "gate": "empty_reason_response", "error": "Model returned empty response"}')
        assert issue["kind"] == "helper_unavailable" and issue["blocking_finish"] is False

    def test_a_cut_reply_and_an_unavailable_answer_are_helper_failures(self):
        for gate in ("reply_length_cut", "helper_unavailable"):
            issue = classify_tool_result(
                "reason_synthesize", '{"success": false, "gate": "%s", "error": "no usable answer"}' % gate)
            assert issue["kind"] == "helper_unavailable" and issue["blocking_finish"] is False, gate

    def test_evidence_tool_timeout_stays_blocking(self):
        issue = classify_tool_result("misc_evtx_filter", self._TIMEOUT.replace("reason_reason_synthesize", "x"))
        assert issue["kind"] == "incomplete_scan" and issue["blocking_finish"] is True
        # The deterministic report gate is not a model role.
        issue = classify_tool_result("reason_pre_report_check", self._TIMEOUT)
        assert issue["kind"] == "incomplete_scan"

    def test_message_asks_for_a_plain_retry_not_a_narrower_one(self):
        msg = format_investigate_message([classify_tool_result("reason_synthesize", self._TIMEOUT)])
        assert "narrower call does not help" in msg and "corrected/narrower" not in msg
        assert f"after {IDENTICAL_FAIL_LIMIT}" in msg


class TestAbsenceAndTargetRule:
    """A handle the image does not hold is the lookup's answer, not a failed
    call; a failed call is settled once its inputs are read by any content
    reader after it."""

    def test_the_absence_refusal_is_no_debt_and_other_errors_stay(self):
        from core.contents_index import absence_refusal
        absent = "ERROR: " + absence_refusal("C/Windows/x.evtx", "evidence/disk/corp-ws01.raw") + ". Near: y.evtx"
        assert classify_tool_result("ez_evtxecmd", absent) is None
        quoted = ("ERROR: extracting corp-ws01.raw::C/x.evtx failed (call 7): 'C/x.evtx' "
                  "is not in the contents of evidence/disk/corp-ws01.raw")
        issue = classify_tool_result("ez_evtxecmd", quoted)
        assert issue["kind"] == "tool_error" and issue["blocking_finish"] is True
        assert classify_tool_result("ez_evtxecmd", "ERROR: x\n'a' is not in the contents of b ")["kind"] == "tool_error"

    @staticmethod
    def _failed(*inputs, reads_from=None):
        issue = {"tool": "ez_evtxecmd", "kind": "tool_error", "summary": "ERROR: parse failed",
                 "inputs": list(inputs)}
        if reads_from is not None:
            issue["reads_from"] = reads_from
        return merge_investigate_debt([], [issue])

    def test_a_content_reader_of_the_same_input_settles_and_a_listing_does_not(self, monkeypatch):
        from agent.tool_investigate import settle_read_inputs
        monkeypatch.setenv("ATLAS_INPROCESS_DEADLINE", "0")         # the rule needs no flag
        x, y = "evidence/logs/Security.evtx", "evidence/logs/System.evtx"
        assert settle_read_inputs(self._failed(x), [("evtx_parse", [x])]) == []
        assert len(settle_read_inputs(self._failed(x), [("misc_list_files", [x]), ("hash_file", [x])])) == 1
        assert len(settle_read_inputs(self._failed(x), [("evtx_parse", [y])])) == 1

    def test_two_inputs_need_both_across_batches(self):
        from agent.tool_investigate import settle_read_inputs
        x, y = "evidence/logs/a.evtx", "evidence/logs/b.evtx"
        debt = settle_read_inputs(self._failed(x, y), [("evtx_parse", [x])])
        assert len(debt) == 1 and debt[0]["inputs_read"] == [x]
        assert settle_read_inputs(debt, [("ez_evtxecmd", [y])]) == []

    def test_a_read_before_the_failure_in_its_batch_settles_nothing(self):
        from agent.tool_investigate import settle_read_inputs
        x = "evidence/logs/a.evtx"
        assert len(settle_read_inputs(self._failed(x, reads_from=1), [("evtx_parse", [x])])) == 1
        assert settle_read_inputs(self._failed(x, reads_from=0), [("evtx_parse", [x])]) == []

    def test_issues_without_inputs_and_cut_scans_are_left_alone(self):
        from agent.tool_investigate import settle_read_inputs
        x = "evidence/logs/a.evtx"
        bare = merge_investigate_debt([], [{"tool": "t", "kind": "tool_error", "summary": "s"}])
        assert settle_read_inputs(bare, [("evtx_parse", [x])]) == bare
        for kind in ("incomplete_scan", "truncated_critical"):
            cut = merge_investigate_debt([], [{"tool": "t", "kind": kind, "summary": "s", "inputs": [x]}])
            assert settle_read_inputs(cut, [("evtx_parse", [x])]) == cut

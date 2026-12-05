"""Tests for dashboard/read_models.py's process-liveness-based activity
signal (agent_busy, run_process_alive, activity_projection).

Bug this fixes: agent_busy() used to check only "did agent_transcript_*.jsonl
grow in the last 90s". A long tool call (img_vmdk_export_raw's qemu-img
convert, which can run for hours) writes nothing to the transcript while it
runs, so the dashboard's "Current activity" card said "No active run" while
the agent process — and the tool — were both still very much alive. Fixed
by checking the pid agent/loop.py's _persist_live_status() now records in
run_status.json, with transcript growth kept only as a fallback."""
from __future__ import annotations

import json
import os

import pytest
import time
from datetime import datetime, timezone

from dashboard import read_models

_DEAD_PID = 2**31 - 1  # not a real PID on any Linux system this runs on


def _write_run_status(case_dir, **fields):
    atlas = case_dir / ".atlas"
    atlas.mkdir(parents=True, exist_ok=True)
    (atlas / "run_status.json").write_text(json.dumps(fields), encoding="utf-8")


class TestPidAlive:
    def test_own_pid_is_alive(self):
        assert read_models._pid_alive(os.getpid()) is True

    def test_improbable_pid_is_not_alive(self):
        assert read_models._pid_alive(_DEAD_PID) is False

    def test_none_or_zero_is_not_alive(self):
        assert read_models._pid_alive(None) is False
        assert read_models._pid_alive(0) is False


class TestRunProcessAlive:
    def test_no_run_status_file(self, tmp_path):
        assert read_models.run_process_alive(str(tmp_path)) is False

    def test_running_with_live_pid(self, tmp_path):
        _write_run_status(tmp_path, stopped_reason="running", pid=os.getpid())
        assert read_models.run_process_alive(str(tmp_path)) is True

    def test_running_with_dead_pid(self, tmp_path):
        _write_run_status(tmp_path, stopped_reason="running", pid=_DEAD_PID)
        assert read_models.run_process_alive(str(tmp_path)) is False

    def test_finished_with_live_pid_is_not_alive(self, tmp_path):
        # A finished run's stopped_reason changes away from "running" even
        # if its pid happens to still resolve to some (unrelated) process —
        # the status field, not just the pid, gates aliveness.
        _write_run_status(tmp_path, stopped_reason="finished", pid=os.getpid())
        assert read_models.run_process_alive(str(tmp_path)) is False


class TestAgentBusy:
    def test_busy_via_process_liveness_with_no_transcript_at_all(self, tmp_path):
        # A long tool call, nothing written to analysis/ in ages (or ever,
        # in this test), but the process is alive.
        _write_run_status(tmp_path, stopped_reason="running", pid=os.getpid())
        assert read_models.agent_busy(str(tmp_path)) is True

    def test_not_busy_when_nothing_present(self, tmp_path):
        assert read_models.agent_busy(str(tmp_path)) is False

    def test_busy_via_transcript_fallback(self, tmp_path):
        analysis = tmp_path / "analysis"
        analysis.mkdir()
        (analysis / "agent_transcript_1.jsonl").write_text("{}\n", encoding="utf-8")
        assert read_models.agent_busy(str(tmp_path)) is True

    def test_chat_transcript_is_not_a_run_signal(self, tmp_path):
        # A chat about the case writes its own transcript; only a run's
        # transcript may light the "Atlas working" indicator.
        analysis = tmp_path / "analysis"
        analysis.mkdir()
        (analysis / "chat_transcript_1.jsonl").write_text("{}\n", encoding="utf-8")
        assert read_models.agent_busy(str(tmp_path)) is False


class TestActivityProjection:
    def test_stale_logs_surfaces_current_tool_and_elapsed(self, tmp_path):
        started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _write_run_status(
            tmp_path, stopped_reason="running", pid=os.getpid(),
            activity="\u23f5 img_vmdk_export_raw", tool_started_at=started_at)
        result = read_models.activity_projection(str(tmp_path))
        assert result["busy"] is True
        assert result["current_tool"] == "img_vmdk_export_raw"
        assert result["logs_stale"] is True
        assert result["tool_running_seconds"] is not None
        assert result["tool_running_seconds"] < 5  # just wrote it

    def test_not_busy_reports_no_current_tool(self, tmp_path):
        result = read_models.activity_projection(str(tmp_path))
        assert result["busy"] is False
        assert result["current_tool"] == ""
        assert result["logs_stale"] is False

    def test_last_stop_surfaces_llm_error_after_process_exits(self, tmp_path):
        # A run that hits a token/context limit (LLMError in agent/cli.py)
        # exits, and the dashboard must still say why: stopped_reason/error
        # persist after the process is gone (pid is _DEAD_PID: no longer
        # alive).
        _write_run_status(
            tmp_path, stopped_reason="llm_error", pid=_DEAD_PID,
            finish_status="error", error="context length exceeded",
            updated_at="2031-02-04T12:00:00Z")
        result = read_models.activity_projection(str(tmp_path))
        assert result["busy"] is False
        assert result["last_stop"] == {
            "reason": "llm_error", "finish_status": "error",
            "error": "context length exceeded",
            "updated_at": "2031-02-04T12:00:00Z",
        }

    def test_a_requested_stop_reaches_the_panel_with_its_reason(self, tmp_path):
        # The CLI records a dashboard Stop (SIGTERM) as stop_requested; the
        # panel labels it from this record, also after a dashboard restart.
        _write_run_status(tmp_path, stopped_reason="stop_requested", pid=_DEAD_PID,
                          finish_status="interrupted", updated_at="2031-02-04T12:00:00Z")
        result = read_models.activity_projection(str(tmp_path))
        assert result["last_stop"]["reason"] == "stop_requested"
        assert result["last_stop"]["finish_status"] == "interrupted"

    @pytest.mark.parametrize("reason", ["finished", "closed_out"])
    def test_last_stop_absent_for_a_clean_finish(self, tmp_path, reason):
        # "closed_out" is the loop writing the reports itself once the
        # gate passed: as clean an end as the model calling atlas_finish,
        # so it must not draw the abnormal-stop banner either.
        _write_run_status(tmp_path, stopped_reason=reason,
                          pid=_DEAD_PID, finish_status="complete")
        result = read_models.activity_projection(str(tmp_path))
        assert result["last_stop"] is None

    def test_a_clean_end_whose_label_is_its_own_word_draws_no_stop(self, tmp_path):
        # A finish_status outside the completion labels is not by itself an
        # undecided end: only the undecided label is.
        _write_run_status(tmp_path, stopped_reason="closed_out", pid=_DEAD_PID, finish_status="closed_out")
        assert read_models.activity_projection(str(tmp_path))["last_stop"] is None

    @pytest.mark.parametrize("reason", ["gate_deadlock", "llm_deadline", "llm_transport", "turn_cap",
                                        "wall_clock", "model_refusal"])
    def test_a_cut_off_keeps_its_word_and_states_no_class_count_it_has_not(self, tmp_path, reason):
        # A cut-off's finish_status is its own reason. With no count in the
        # record there is no class sentence; a reason entry that is no
        # count (the bare flag of a check that gave no detail) is skipped.
        _write_run_status(tmp_path, stopped_reason=reason, finish_status=reason, pid=_DEAD_PID,
                          finish_reasons={"run_stopped": reason, "evidence_disposition": True},
                          updated_at="2031-02-04T12:00:00Z")
        assert read_models.activity_projection(str(tmp_path))["last_stop"] == {
            "reason": reason, "finish_status": reason, "error": "", "updated_at": "2031-02-04T12:00:00Z"}
        # The same cut-off over a disclosure that counts classes says them,
        # under its own word.
        _write_run_status(tmp_path, stopped_reason=reason, finish_status=reason, pid=_DEAD_PID,
                          finish_reasons={"run_stopped": reason, "evidence_disposition": True},
                          coverage_disclosure={"evidence_disposition": {
                              "undecided_classes": 3, "undecided_by_host": {"CORP-WS01": 2, "": 1}}})
        stop = read_models.activity_projection(str(tmp_path))["last_stop"]
        assert stop["reason"] == reason
        assert stop["error"].startswith(
            "3 content class(es) with neither a read nor a reason: CORP-WS01 2, no host 1.")

    # The step as the dialog has it (the start mode sits under the mode
    # "Start over"), and the page's own Continue ruled out only as far as
    # it is true: a rerun has work for an item no call has read, never for
    # a class of an item a call has read.
    _RESUME_TAIL = ("The Coverage tab lists them; a resume continues on them "
                    "(Options, mode Start over with start mode resume, or atlas run --resume). "
                    "Continue does not start the investigator for classes of an item a call "
                    "has already read.")

    @pytest.mark.parametrize("ending", ["finished", "report_stall"])
    def test_the_undecided_stop_offers_the_list_and_a_resume_never_a_decision(self, tmp_path, ending):
        # No surface records a person's decision on a class: the sentence
        # names what exists, the Coverage tab's list and a resume. The
        # undecided label makes the reason, whatever loop ending wrote it.
        _write_run_status(tmp_path, stopped_reason=ending, finish_status="stopped_undecided", pid=_DEAD_PID,
                          coverage_disclosure={"evidence_disposition": {
                              "undecided_classes": 3, "undecided_by_host": {"CORP-WS01": 2, "": 1}}})
        stop = read_models.activity_projection(str(tmp_path))["last_stop"]
        assert stop["reason"] == "undecided_evidence"
        assert stop["error"] == ("3 content class(es) with neither a read nor a reason: "
                                 "CORP-WS01 2, no host 1. " + self._RESUME_TAIL)
        assert "decide" not in stop["error"].lower()

    def test_a_cut_off_over_undecided_classes_keeps_its_word_and_the_resume_tail(self, tmp_path):
        # Per-host counts alone give the count; the cut-off's word stays
        # the reason and the sentence still ends on the resume.
        _write_run_status(tmp_path, stopped_reason="turn_cap", finish_status="turn_cap", pid=_DEAD_PID,
                          finish_reasons={"run_stopped": "turn_cap", "evidence_disposition": {
                              "undecided_by_host": {"CORP-WS01": 2}}})
        stop = read_models.activity_projection(str(tmp_path))["last_stop"]
        assert stop["reason"] == "turn_cap"
        assert stop["error"] == ("2 content class(es) with neither a read nor a reason: CORP-WS01 2. "
                                 + self._RESUME_TAIL)

    def test_hosts_past_the_eighth_are_counted_never_dropped(self, tmp_path):
        # Eight hosts are named; the sentence counts the others and their
        # classes, so the named counts and the rest add up to the total.
        by_host = {f"CORP-WS{n:02d}": 1 for n in range(1, 9)} | {"CORP-WS09": 3, "": 2}
        _write_run_status(tmp_path, stopped_reason="finished", finish_status="stopped_undecided", pid=_DEAD_PID,
                          coverage_disclosure={"evidence_disposition": {
                              "undecided_classes": 13, "undecided_by_host": by_host}})
        error = read_models.activity_projection(str(tmp_path))["last_stop"]["error"]
        assert error == ("13 content class(es) with neither a read nor a reason: "
                         + ", ".join(f"CORP-WS{n:02d} 1" for n in range(1, 9))
                         + ", 5 more on 2 other host(s). " + self._RESUME_TAIL)
        # Exactly eight: nothing is left over and nothing is said.
        del by_host["CORP-WS09"], by_host[""]
        _write_run_status(tmp_path, stopped_reason="finished", finish_status="stopped_undecided", pid=_DEAD_PID,
                          coverage_disclosure={"evidence_disposition": {
                              "undecided_classes": 8, "undecided_by_host": by_host}})
        error = read_models.activity_projection(str(tmp_path))["last_stop"]["error"]
        assert "more on" not in error and error.endswith("CORP-WS08 1. " + self._RESUME_TAIL)

    def test_a_refused_loop_mode_reaches_the_panel_with_the_refusal(self, tmp_path):
        _write_run_status(tmp_path, stopped_reason="loop_mode_refused", finish_status="loop_mode_refused",
                          pid=None, error="ATLAS_LOOP=frontier needs the incident map's change feed")
        stop = read_models.activity_projection(str(tmp_path))["last_stop"]
        assert stop["reason"] == "loop_mode_refused"
        assert stop["error"] == "ATLAS_LOOP=frontier needs the incident map's change feed"

    def test_last_stop_absent_while_still_running(self, tmp_path):
        _write_run_status(tmp_path, stopped_reason="running", pid=os.getpid())
        result = read_models.activity_projection(str(tmp_path))
        assert result["busy"] is True
        assert result["last_stop"] is None

    def test_a_pid_held_by_another_process_is_a_run_that_died(self, tmp_path):
        # The record names its process by pid and kernel start time: a
        # "running" record whose pid a later process was given is a run
        # that ended without recording an exit, not a run in progress.
        import subprocess
        from core.run_state import proc_state
        other = subprocess.Popen(["sleep", "60"])
        try:
            start = proc_state(other.pid)[0]
            _write_run_status(tmp_path, stopped_reason="running", pid=other.pid,
                              pid_start=str(int(start) + 1), turns=4)
            result = read_models.activity_projection(str(tmp_path))
            assert result["busy"] is False
            assert result["last_stop"]["reason"] == "died"
            _write_run_status(tmp_path, stopped_reason="running", pid=other.pid,
                              pid_start=start, turns=4)
            result = read_models.activity_projection(str(tmp_path))
            assert result["busy"] is True and result["last_stop"] is None
        finally:
            other.kill()
            other.wait()


class TestFindingStats:
    """The Overview's confidence bar and findings timeline: a histogram plus
    one mark per finding, positioned 0..1 across the run's own timespan so
    the page can draw it without knowing when the run happened."""

    def test_counts_every_tier_and_defaults_unconfirmed(self):
        stats = read_models._finding_stats([
            {"confidence": "CONFIRMED", "ts": "2026-01-01T00:00:00Z"},
            {"confidence": "likely", "ts": "2026-01-01T00:30:00Z"},
            {"confidence": None, "ts": "2026-01-01T01:00:00Z"},
        ])
        assert stats["by_confidence"] == {
            "CONFIRMED": 1, "LIKELY": 1, "UNCONFIRMED": 1}

    def test_marks_are_positioned_across_the_run(self):
        timeline = read_models._finding_stats([
            {"confidence": "LIKELY", "ts": "2026-01-01T00:00:00Z"},
            {"confidence": "LIKELY", "ts": "2026-01-01T00:30:00Z"},
            {"confidence": "LIKELY", "ts": "2026-01-01T01:00:00+00:00"},
        ])["timeline"]
        assert [m["at"] for m in timeline["marks"]] == [0.0, 0.5, 1.0]
        assert timeline["span_seconds"] == 3600
        assert timeline["first_ts"] == "2026-01-01T00:00:00Z"
        assert timeline["last_ts"] == "2026-01-01T01:00:00+00:00"

    def test_marks_are_ordered_however_the_trace_lists_them(self):
        marks = read_models._finding_stats([
            {"confidence": "LIKELY", "ts": "2026-01-01T02:00:00Z"},
            {"confidence": "LIKELY", "ts": "2026-01-01T00:00:00Z"},
        ])["timeline"]["marks"]
        assert [m["at"] for m in marks] == [0.0, 1.0]

    def test_findings_at_one_instant_sit_in_the_middle(self):
        # A single finding, or several written at once, has no span to
        # spread over — pinning them to an edge would read as a trend.
        marks = read_models._finding_stats(
            [{"confidence": "SUSPECTED", "ts": "2026-01-01T00:00:00Z"}]
        )["timeline"]["marks"]
        assert [m["at"] for m in marks] == [0.5]

    def test_unreadable_timestamps_still_count_by_tier(self):
        stats = read_models._finding_stats(
            [{"confidence": "SUSPECTED", "ts": "not a timestamp"}])
        assert stats["by_confidence"] == {"SUSPECTED": 1}
        assert stats["timeline"]["marks"] == []

    def test_no_findings_is_an_empty_timeline(self):
        stats = read_models._finding_stats([])
        assert stats["by_confidence"] == {}
        assert stats["timeline"] == {"marks": [], "first_ts": None,
                                     "last_ts": None, "span_seconds": 0}


class TestIocSummary:
    def test_no_claim_graph_yields_zeroes(self, tmp_path):
        assert read_models.ioc_summary(str(tmp_path))["total"] == 0

    def test_summarises_and_caches_on_the_graph_mtime(self, tmp_path, monkeypatch):
        atlas = tmp_path / ".atlas"
        atlas.mkdir()
        (atlas / "claim_graph.json").write_text(json.dumps({"nodes": {}}))
        calls = []

        def fake_catalog(case_dir):
            calls.append(case_dir)
            return {"total": 2, "beliefs_considered": 5,
                    "iocs": [{"value": "evil.example", "category": "domain",
                              "role": "attacker_infra", "confidence": "LIKELY",
                              "explanation": "contacted during the intrusion"}]}

        monkeypatch.setattr("core.ioc_catalog.build_catalog", fake_catalog)
        first = read_models.ioc_summary(str(tmp_path))
        assert first["total"] == 2
        assert first["groups"] == [{"title": "Domains", "count": 1}]
        assert first["top"][0]["value"] == "evil.example"
        # Second read of an unchanged graph must not rebuild the catalog:
        # the Overview asks for this every few seconds.
        read_models.ioc_summary(str(tmp_path))
        assert len(calls) == 1


class TestLastNarrationIsProse:
    """The Overview's activity line shows what the run last said to people:
    the model's notes and dispositions. A machine record the report
    composer keeps as a narration with its own kind ("report_answer", a
    JSON measurement per question) is never shown there."""

    def _trace(self, tmp_path, entries):
        import json
        case = tmp_path / "CASE-A"
        (case / "analysis").mkdir(parents=True)
        (case / "analysis" / "CASE-A_trace.json").write_text(
            json.dumps({"entries": entries}), encoding="utf-8")
        return str(case)

    def _note(self, content, kind=None, ts="2031-03-01T10:00:00Z"):
        e = {"type": "investigation_narration", "ts": ts, "content": content}
        if kind is not None:
            e["kind"] = kind
        return e

    def test_a_report_record_after_a_note_leaves_the_note(self, tmp_path):
        from dashboard.read_models import activity_projection
        record = '{"event": "report_answer", "task_id": "task-0001", "rounds": 1}'
        case = self._trace(tmp_path, [self._note("Reading the registry hives of CORP-WS01."),
                                      self._note(record, kind="report_answer")])
        assert activity_projection(case)["last_narration"] == "Reading the registry hives of CORP-WS01."

    def test_only_records_means_no_line(self, tmp_path):
        from dashboard.read_models import activity_projection
        case = self._trace(tmp_path, [self._note('{"event": "report_answer"}', kind="report_answer")])
        assert activity_projection(case)["last_narration"] is None

    def test_a_disposition_is_shown(self, tmp_path):
        from dashboard.read_models import activity_projection
        case = self._trace(tmp_path, [self._note("Searched the proxy log for 203.0.113.7: no hit.",
                                                 kind="disposition")])
        assert activity_projection(case)["last_narration"].startswith("Searched the proxy log")

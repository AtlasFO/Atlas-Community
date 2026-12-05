"""A rerun starts the investigator when the pre-run pass found work, says
so when it found none, never starts one under --no-agent, and settles a
session's ending the way a run does."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


def _args(**over):
    base = {
        "case": None, "diff": None, "list_runs": False, "question": None,
        "withdraw_context": None, "correct_context": None, "dry_run": False,
        "json": False, "full_hash": False, "regenerate_sections": False,
        "assemble_report": False, "report_format": "markdown",
        "no_agent": False, "model": None, "language": None,
    }
    base.update(over)
    return SimpleNamespace(**base)


def _case(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "CASE.md").write_text(
        "**Case ID** RR\n\n## Investigation Requests\n\n- What happened?\n",
        encoding="utf-8")
    return case


def _plane(pending: bool) -> dict:
    return {
        "success": True, "case_id": "RR",
        "work": {"pending": pending,
                 "reasons": ["1 open question (1 new)"] if pending else []},
        "context_reconcile": {"added": [], "reactivated": [], "withdrawn": []},
        "rerun_brief_text": "# Rerun Brief",
    }


def _run_cmd_rerun(case: Path, args, plane: dict, plane_b: MagicMock):
    from agent import cli as cli_mod
    args.case = str(case)
    with patch("core.run_lock.acquire", return_value=None), \
         patch("core.incremental.plane_a_scan", return_value=plane), \
         patch.object(cli_mod, "_open_trace_before_plane_a"), \
         patch.object(cli_mod, "_require_sudo_preflight"), \
         patch.object(cli_mod, "_run_plane_b", plane_b), \
         patch.object(cli_mod, "_finalize_report_snapshots") as snap, \
         patch("core.report_projection.regenerate_sections",
               return_value={"regenerated": []}), \
         patch("core.report_projection.assemble_report",
               return_value={"format": "markdown", "output_path": "x"}):
        cli_mod.cmd_rerun(args)
    return snap


def test_work_starts_the_investigator(tmp_path):
    case = _case(tmp_path)
    plane_b = MagicMock(return_value={"regenerated": []})
    snap = _run_cmd_rerun(case, _args(), _plane(True), plane_b)
    assert plane_b.call_count == 1
    assert snap.call_args.kwargs["trigger"] == "investigate"


def test_no_work_says_so_and_skips_the_investigator(tmp_path, capsys):
    case = _case(tmp_path)
    plane_b = MagicMock()
    _run_cmd_rerun(case, _args(), _plane(False), plane_b)
    plane_b.assert_not_called()
    assert "Nothing new since the previous run" in capsys.readouterr().out


def test_no_agent_never_starts_the_investigator(tmp_path):
    case = _case(tmp_path)
    plane_b = MagicMock()
    snap = _run_cmd_rerun(case, _args(no_agent=True), _plane(True), plane_b)
    plane_b.assert_not_called()
    assert snap.call_args.kwargs["trigger"] == "no-agent"


def test_a_stopped_session_records_its_status_like_a_run(tmp_path):
    from agent import cli as cli_mod
    case = _case(tmp_path)
    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=KeyboardInterrupt),
    )
    with patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch("agent.prompts.build_system_prompt", return_value="sys"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         pytest.raises(KeyboardInterrupt):
        cli_mod._run_plane_b(_args(), case, _plane(True), "markdown")
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["stopped_reason"] == "keyboard_interrupt"
    assert status["finish_status"] == "interrupted"


def test_a_rerun_with_a_stable_list_gets_the_stable_namespace_note(tmp_path):
    """The rerun's system prompt carries the stable wording when the agent's
    toolbox lists every tool for the whole run."""
    from agent import cli as cli_mod
    from agent.prompts import _NAMESPACE_NOTE, _STABLE_NAMESPACE_NOTE
    case = _case(tmp_path)
    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns", stable=lambda: True),
        run=MagicMock(side_effect=KeyboardInterrupt),
    )
    with patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         pytest.raises(KeyboardInterrupt):
        cli_mod._run_plane_b(_args(), case, _plane(True), "markdown")
    sent = " ".join(str(a) for a in list(agent.run.call_args.args) + list(agent.run.call_args.kwargs.values()))
    assert _STABLE_NAMESPACE_NOTE in sent and _NAMESPACE_NOTE not in sent


def test_rerun_objective_prefers_the_open_questions(tmp_path):
    from agent.prompts import rerun_objective
    from core.investigation_tasks import reconcile_case_md
    case = _case(tmp_path)
    reconcile_case_md(case)
    assert rerun_objective(case, {"evidence": {"added": 1}}) == "What happened?"


def test_rerun_objective_comes_from_the_work_when_nothing_is_open():
    from agent.prompts import rerun_objective
    text = rerun_objective(None, {
        "evidence": {"added": 2, "changed": 0, "removed": 0},
        "claims_to_review": ["C1"],
    })
    assert "Examine the evidence added or changed" in text
    assert "Re-validate the findings marked needs_review" in text
    assert "still hold" in rerun_objective(None, {})


def test_rerun_objective_names_the_delivered_evidence_no_call_has_read():
    from agent.prompts import rerun_objective
    unread = [f"evidence/images/CORP-WS{i:02d}.dd" for i in range(1, 8)]
    text = rerun_objective(None, {"unexamined_items": unread})
    assert "no call has read yet" in text
    assert "evidence/images/CORP-WS01.dd" in text and "and 2 more" in text
    assert "evidence/images/CORP-WS07.dd" not in text


def test_rerun_message_names_the_change_and_the_objective():
    from agent.prompts import initial_rerun_message
    msg = initial_rerun_message(
        brief_text="# Rerun Brief", namespace_summary="ns", case_id="RR",
        question="Was data taken?",
        changes=["1 evidence file added", "1 open question (1 new)"],
        context_added=["IP 10.0.0.5 is the print server."],
        context_withdrawn=[],
    )
    assert "WHY THIS RERUN" in msg and "- 1 evidence file added" in msg
    assert "CASE_QUESTION: Was data taken?" in msg
    assert "- IP 10.0.0.5 is the print server." in msg
    assert "USE THIS CASE ID: RR" in msg and "# Rerun Brief" in msg
    assert "misc_inventory_evidence" in msg and "atlas_finish" in msg


PRIOR = '{"stopped_reason": "finished", "finish_status": "complete", "turns": 41}\n'


def _status(case: Path) -> dict:
    return json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))


def test_a_rerun_that_starts_no_session_puts_the_previous_record_back(tmp_path):
    """The intake record (pid, activity) stands while the evidence is
    fingerprinted; a rerun that then starts no investigator must not leave a
    'running' record behind, which the dashboard would show as a dead run."""
    import os
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")
    for args, plane in ((_args(), _plane(False)), (_args(no_agent=True), _plane(True)),
                        (_args(regenerate_sections=True), _plane(True))):
        _run_cmd_rerun(case, args, plane, MagicMock())
        assert (case / ".atlas" / "run_status.json").read_text(encoding="utf-8") == PRIOR
    _run_cmd_rerun(case, _args(), _plane(True), MagicMock(return_value={"regenerated": []}))
    st = _status(case)
    assert st["stopped_reason"] == "running" and st["pid"] == os.getpid()
    assert st["activity"].startswith("Intake") and st["finish_status"] == ""


def test_a_failed_rerun_scan_records_why(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")
    with pytest.raises(SystemExit):
        _run_cmd_rerun(case, _args(), {"success": False, "error": "case directory not found"},
                       MagicMock())
    st = _status(case)
    assert st["stopped_reason"] == "crashed" and st["finish_status"] == "error"
    assert "case directory not found" in st["error"]


def test_a_report_that_cannot_be_printed_ends_the_running_record(tmp_path):
    """From the scan to its printed report the record is the intake's. A
    stdout with no reader after a scan that found work ends it as crashed
    with the error, never as 'running' for a process that is gone; where no
    session follows, the previous record is back before the print and
    stays."""
    case = _case(tmp_path)
    for args, plane, left in ((_args(), _plane(True), None), (_args(), _plane(False), PRIOR),
                              (_args(no_agent=True), _plane(True), PRIOR)):
        (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")
        plane_b = MagicMock()
        with patch("core.incremental.format_plane_a_report",
                   side_effect=BrokenPipeError(32, "Broken pipe")), \
             pytest.raises(BrokenPipeError):
            _run_cmd_rerun(case, args, plane, plane_b)
        plane_b.assert_not_called()
        if left is not None:
            assert (case / ".atlas" / "run_status.json").read_text(encoding="utf-8") == left
            continue
        st = _status(case)
        assert st["stopped_reason"] == "crashed" and st["finish_status"] == "error"
        assert "BrokenPipeError" in st["error"] and "Broken pipe" in st["error"]


def test_a_dry_run_writes_no_record(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")
    _run_cmd_rerun(case, _args(dry_run=True), _plane(True), MagicMock())
    assert (case / ".atlas" / "run_status.json").read_text(encoding="utf-8") == PRIOR


def test_the_intake_record_reports_progress_and_yields_to_a_session(tmp_path, capsys):
    from agent.cli import _IntakeStatus
    case = _case(tmp_path)
    intake = _IntakeStatus(case)
    intake.progress(2, 4, 1_500_000_000, 6_000_000_000)
    assert _status(case)["activity"] == "Intake: fingerprinting evidence 2/4 (1.5 of 6.0 GB)"
    assert "Intake: fingerprinting evidence 2/4" in capsys.readouterr().err
    intake.settle(KeyboardInterrupt())
    assert _status(case)["stopped_reason"] == "keyboard_interrupt"
    # A session's own record is never replaced.
    intake = _IntakeStatus(case)
    (case / ".atlas" / "run_status.json").write_text('{"stopped_reason": "running", "turns": 3}\n',
                                                     encoding="utf-8")
    intake.settle()
    assert _status(case)["turns"] == 3


def test_a_stop_during_the_evidence_stage_is_recorded_as_a_stop(tmp_path, monkeypatch):
    """The dashboard's Stop sends SIGTERM. During the evidence stage no
    session exists yet; routed through an interrupt, the stop still ends in
    a record that says it was stopped on request, not in a 'running' record
    of a dead process, and not as a Ctrl+C."""
    import os
    import signal
    import time
    from agent import cli as cli_mod
    monkeypatch.setattr(cli_mod, "_STOP_REQUESTED", False)
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")

    def stopped_mid_scan(*_a, **_k):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)                                  # the handler interrupts this
        raise AssertionError("SIGTERM was not routed")
    def unrouted(*_a):
        raise RuntimeError("SIGTERM reached no interrupt route")
    before = signal.signal(signal.SIGTERM, unrouted)   # fails cleanly without the route
    try:
        with patch("core.run_lock.acquire", return_value=None), \
             patch("core.incremental.plane_a_scan", side_effect=stopped_mid_scan), \
             patch.object(cli_mod, "_open_trace_before_plane_a"), \
             pytest.raises(KeyboardInterrupt):
            cli_mod.cmd_rerun(_args(case=str(case)))
    finally:
        signal.signal(signal.SIGTERM, before)
    st = _status(case)
    assert st["stopped_reason"] == "stop_requested" and st["finish_status"] == "interrupted"


# ── a stopped rerun ends like a stopped run: one line and exit code 2 ────────

@pytest.fixture
def _stop_state_restored(monkeypatch):
    """A stopped command leaves process-wide state: the stop mark its
    SIGTERM handler sets, the report reference of its first routing, that
    handler, and SIGTERM and SIGINT as the ending arms them. All of it is
    put back after the test."""
    import signal

    from agent import cli as cli_mod
    monkeypatch.setattr(cli_mod, "_STOP_REQUESTED", False)
    monkeypatch.setattr(cli_mod, "_STOP_REFERENCE", None)
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
    yield
    for sig, handler in previous.items():
        signal.signal(sig, handler)


def _sigterm(*_a, **_k):
    import os
    import signal
    os.kill(os.getpid(), signal.SIGTERM)
    raise AssertionError("SIGTERM was not routed through an interrupt")


def _continued_case(tmp_path: Path) -> tuple[Path, Path]:
    """A case that was run and continued before: a finished record, the
    first run's snapshot folder, and at the root of reports/ the report an
    earlier run left, an hour old. Returns the case and that report."""
    import os
    import time

    from core.report_exit import exit_report_path
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(PRIOR, encoding="utf-8")
    (case / "reports" / "initial_report").mkdir(parents=True)
    report = exit_report_path(case)
    report.write_text("# Report of the earlier run\n", encoding="utf-8")
    then = time.time() - 3600
    os.utime(report, (then, then))
    return case, report


def _rerun_through_main(case: Path, *, scan, agent=None, regenerate=None, leaves=SystemExit):
    """`atlas rerun --case <case>` through the real parser and the real
    main, which gives a requested stop its ending. Stubbed: the scan, the
    agent, the composer's model calls at a stop, and the steps that follow a
    session (returned, so a test can say none of them ran). The .env is not
    read: it would put the developer's provider keys into os.environ for
    the rest of the test process. Returns what left main and those steps."""
    from agent import cli as cli_mod
    with patch.object(cli_mod, "_bootstrap_env", lambda *a, **k: None), \
         patch("core.run_lock.acquire", return_value=None), \
         patch("core.incremental.plane_a_scan", scan), \
         patch.object(cli_mod, "_open_trace_before_plane_a"), \
         patch.object(cli_mod, "_require_sudo_preflight"), \
         patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch.object(cli_mod, "_compose_at_stop"), \
         patch("agent.prompts.build_system_prompt", return_value="sys"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         patch.object(cli_mod, "_finalize_report_snapshots") as snapshot, \
         patch("core.report_projection.regenerate_sections",
               regenerate or MagicMock(return_value={"regenerated": []})) as regenerated, \
         patch("core.report_projection.assemble_report",
               return_value={"format": "markdown", "output_path": "x"}) as assembled, \
         pytest.raises(leaves) as left:
        cli_mod.main(["rerun", "--case", str(case)])
    return left.value, SimpleNamespace(regenerate=regenerated, assemble=assembled, snapshot=snapshot)


def _last_line(capsys) -> str:
    err = capsys.readouterr().err
    assert "Traceback" not in err
    return err.strip().splitlines()[-1]


def test_a_rerun_stopped_in_its_evidence_stage_ends_in_one_line(tmp_path, _stop_state_restored, capsys):
    """The dashboard's Stop during a Continue's evidence stage: the record
    says stop_requested and the process leaves with one line and exit code
    2. The report in reports/ is an earlier run's, so the line claims none."""
    case, report = _continued_case(tmp_path)
    before = report.stat().st_mtime_ns
    left, _steps = _rerun_through_main(case, scan=MagicMock(side_effect=_sigterm))
    assert left.code == 2
    assert _last_line(capsys) == "Run stopped on request"
    st = _status(case)
    assert st["stopped_reason"] == "stop_requested" and st["finish_status"] == "interrupted"
    assert report.stat().st_mtime_ns == before


def test_a_rerun_stopped_in_its_session_ends_in_one_line_and_names_its_report(tmp_path, _stop_state_restored,
                                                                              capsys):
    """A stop inside the rerun's session: the session records it and writes
    the report its findings support over the earlier run's, the line says
    so, and none of the steps that follow a finished session runs."""
    from tests.core.test_audit_fixes import _graph_with_claims
    case, report = _continued_case(tmp_path)
    _graph_with_claims(case, 2)
    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False, _report_written=lambda: False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=_sigterm),
    )
    left, steps = _rerun_through_main(case, scan=MagicMock(return_value=_plane(True)), agent=agent)
    assert left.code == 2
    assert _last_line(capsys) == "Run stopped on request; report written"
    st = _status(case)
    assert st["stopped_reason"] == "stop_requested" and st["finish_status"] == "interrupted"
    assert "Report of the earlier run" not in report.read_text(encoding="utf-8")
    for step in (steps.regenerate, steps.assemble, steps.snapshot):
        step.assert_not_called()


def test_a_rerun_stopped_while_it_regenerates_sections_ends_in_one_line(tmp_path, _stop_state_restored, capsys):
    """A rerun that found nothing for the investigator regenerates the
    report's sections with the stop still routed. Stopped there, it ends the
    same way; no session ran, so the previous run's record stands."""
    case, _report = _continued_case(tmp_path)
    left, steps = _rerun_through_main(case, scan=MagicMock(return_value=_plane(False)),
                                      regenerate=MagicMock(side_effect=_sigterm))
    assert left.code == 2
    assert _last_line(capsys) == "Run stopped on request"
    assert (case / ".atlas" / "run_status.json").read_text(encoding="utf-8") == PRIOR
    steps.assemble.assert_not_called()
    steps.snapshot.assert_not_called()


def test_a_ctrl_c_in_a_rerun_keeps_its_interrupt(tmp_path, _stop_state_restored, capsys):
    """A Ctrl+C at the terminal is not a requested stop: the interrupt
    leaves main, and the record says keyboard_interrupt."""
    case, _report = _continued_case(tmp_path)
    _rerun_through_main(case, scan=MagicMock(side_effect=KeyboardInterrupt), leaves=KeyboardInterrupt)
    assert "Run stopped on request" not in capsys.readouterr().err
    assert _status(case)["stopped_reason"] == "keyboard_interrupt"


def test_rerun_objective_adds_the_answers_to_confirm_to_the_questions_and_to_the_work(tmp_path):
    """An answered request whose answer rests below the answer floor
    follows the objective, whatever the objective is; it replaces none of
    it."""
    from agent.prompts import rerun_objective
    from core.investigation_tasks import WEAK_HEADER, weak_answer_block
    from tests import _weak_case as wc
    case = wc.make_case(tmp_path)
    work = {"evidence": {"added": 2}, "claims_to_review": ["C0009"], "unexamined_items": ["evidence/a.evtx"]}
    w = wc.close(case, 0, wc.WEAK, "SUSPECTED")
    block = weak_answer_block(case)
    assert block.startswith("\n" + WEAK_HEADER) and block.endswith(f"- task-0001: {wc.Q_IP} [p1 203.0.113.5 by {w} (SUSPECTED)]")
    assert rerun_objective(case, work) == wc.Q_ACC + block                       # the open request leads
    wc.close(case, 1, wc.ACCOUNT, "CONFIRMED")
    assert rerun_objective(case, work) == rerun_objective(None, work) + block    # every work sentence
    assert rerun_objective(case, {}) == rerun_objective(None, {}) + block


def test_rerun_objective_is_unchanged_when_no_answer_is_weak(tmp_path):
    from agent.prompts import rerun_objective
    from tests import _weak_case as wc
    case = wc.make_case(tmp_path)
    work = {"evidence": {"added": 2}, "claims_to_review": ["C0009"]}
    wc.close(case, 0, "The beacon on CORP-WS01 connected to 203.0.113.5.", "LIKELY")
    assert rerun_objective(case, work) == wc.Q_ACC
    wc.close(case, 1, wc.ACCOUNT, "CONFIRMED")
    assert rerun_objective(case, work) == rerun_objective(None, work)

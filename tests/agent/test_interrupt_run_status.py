""": KeyboardInterrupt persists run_status=interrupted."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def _state_the_analysts_effort(monkeypatch):
    """A run states its analyst's reasoning effort before it starts, so these
    drive `_run_investigation` the way the CLI does. "default" is the
    endpoint's own — these tests are about how a run ends, not how it thinks."""
    monkeypatch.setenv("ATLAS_EFFORT_AGENT", "default")


def test_keyboard_interrupt_persists_run_status(tmp_path: Path):
    from agent import cli as cli_mod

    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate host\n",
        encoding="utf-8",
    )

    agent = SimpleNamespace(
        ui=MagicMock(),
        stats=None,
        interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=KeyboardInterrupt),
    )
    args = SimpleNamespace(
        json=False, quiet=False, remote=None, output_dir=None,
        question=None, case_id="",
    )

    with patch.object(cli_mod, "plane_a_scan", create=True), \
         patch("core.incremental.plane_a_scan",
               return_value={"success": True, "case_id": "case"}), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         patch.object(cli_mod, "_configure_remote", return_value=None), \
         patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch.object(cli_mod, "_resolve_case_question",
                      return_value="Investigate host"), \
         patch("agent.prompts.build_system_prompt", return_value="sys"), \
         patch("agent.prompts.initial_user_message", return_value="user"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.brain.answer_key.has_ground_truth", return_value=False):
        with pytest.raises(KeyboardInterrupt):
            cli_mod._run_investigation(args, case, command="run")

    status_path = case / ".atlas" / "run_status.json"
    assert status_path.is_file()
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["finish_status"] == "interrupted"
    assert status["stopped_reason"] == "keyboard_interrupt"


def _base_case(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate host\n", encoding="utf-8")
    return case


def _run_with_agent(case: Path, agent, *, expect_sys_exit: bool = False):
    from agent import cli as cli_mod
    args = SimpleNamespace(
        json=False, quiet=False, remote=None, output_dir=None,
        question=None, case_id="",
    )
    with patch.object(cli_mod, "plane_a_scan", create=True), \
         patch("core.incremental.plane_a_scan",
               return_value={"success": True, "case_id": "case"}), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         patch.object(cli_mod, "_configure_remote", return_value=None), \
         patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch.object(cli_mod, "_resolve_case_question",
                      return_value="Investigate host"), \
         patch("agent.prompts.build_system_prompt", return_value="sys"), \
         patch("agent.prompts.initial_user_message", return_value="user"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.brain.answer_key.has_ground_truth", return_value=False):
        if expect_sys_exit:
            with pytest.raises(SystemExit):
                cli_mod._run_investigation(args, case, command="run")
        else:
            with pytest.raises(RuntimeError):
                cli_mod._run_investigation(args, case, command="run")


def test_llm_error_persists_run_status(tmp_path: Path):
    """Regression: a token/context-limit rejection from the LLM API raises
    LLMError, which used to go straight to sys.exit(1) without ever writing
    run_status.json — a dashboard operator with no SSH access saw the run
    just silently stop updating, with no indication anything went wrong."""
    from agent.llm import LLMError
    case = _base_case(tmp_path)
    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=LLMError("context length exceeded")),
    )
    _run_with_agent(case, agent, expect_sys_exit=True)

    status = json.loads(
        (case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["finish_status"] == "error"
    assert status["stopped_reason"] == "llm_error"
    assert "context length exceeded" in status["error"]


def test_unexpected_crash_persists_run_status(tmp_path: Path):
    """Any other exception (a real bug, not LLMError/KeyboardInterrupt) must
    also leave a record — the dashboard should never see a run just stop
    updating with zero explanation, however it died."""
    case = _base_case(tmp_path)
    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=RuntimeError("boom")),
    )
    _run_with_agent(case, agent, expect_sys_exit=False)

    status = json.loads(
        (case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["finish_status"] == "error"
    assert status["stopped_reason"] == "crashed"
    assert "boom" in status["error"]


@pytest.mark.parametrize("error,reason,exits", [
    ("llm", "llm_error", True),
    (RuntimeError("boom"), "crashed", False),
])
def test_every_abnormal_ending_still_leaves_a_report(tmp_path: Path,
                                                     monkeypatch, error,
                                                     reason, exits):
    """A run that died on its provider or on a bug owes the same report as
    one that was stopped: both branches used to exit without writing any.
    No model call on this path — the provider may be what ended the run."""
    from agent.llm import LLMError
    from core.report_exit import exit_report_path
    from core.report_projection import load_manifest
    from tests.core.test_audit_fixes import _graph_with_claims
    import core.investigation_state as inv

    case = _base_case(tmp_path)
    _graph_with_claims(case, 2)
    monkeypatch.setattr(inv, "project_report_from_state", MagicMock(
        side_effect=AssertionError("the exit path made a model call")))

    agent = SimpleNamespace(
        ui=MagicMock(), stats=None, interactive=False,
        toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
        run=MagicMock(side_effect=LLMError("context length exceeded")
                      if error == "llm" else error),
    )
    _run_with_agent(case, agent, expect_sys_exit=exits)

    out = exit_report_path(case)
    assert out.is_file()
    text = out.read_text(encoding="utf-8")
    assert f"Written at run end ({reason})" in text
    assert load_manifest(case)["report_stage"] == "deterministic"


# ── a SIGTERM (the dashboard's Stop) is a requested stop, not a Ctrl+C ───────

@pytest.fixture
def _sigterm_restored(monkeypatch):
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


def _run_through_main(case: Path) -> None:
    """A run entered the way the CLI enters it: the real main, which gives a
    requested stop its ending, and the real _run_investigation as the
    command. The parser is replaced (cmd_run's preflight, lock and wipe are
    not what ends a stopped run) and the .env is not read: it would put the
    developer's provider keys into os.environ for the rest of the test
    process."""
    from agent import cli as cli_mod
    args = SimpleNamespace(json=False, quiet=False, remote=None, output_dir=None,
                           question=None, case_id="",
                           func=lambda a: cli_mod._run_investigation(a, case, command="run"))
    with patch.object(cli_mod, "build_parser",
                      return_value=SimpleNamespace(parse_args=lambda _argv: args)), \
         patch.object(cli_mod, "_bootstrap_env", lambda *a, **k: None):
        cli_mod.main([])


def test_a_sigterm_during_the_session_is_recorded_as_a_requested_stop(tmp_path, _sigterm_restored, capsys):
    """A requested stop is an ending: the record says stop_requested, the
    process leaves with one line on stderr and exit code 2 (stopped before
    it finished), no traceback."""
    case = _base_case(tmp_path)
    agent = SimpleNamespace(ui=MagicMock(), stats=None, interactive=False,
                            toolbox=SimpleNamespace(namespace_summary=lambda: "ns"),
                            run=MagicMock(side_effect=_sigterm))
    from agent import cli as cli_mod
    with patch("core.incremental.plane_a_scan",
               return_value={"success": True, "case_id": "case"}), \
         patch("core.evidence_inventory_gate.clear_inventory_stamp"), \
         patch.object(cli_mod, "_configure_remote", return_value=None), \
         patch.object(cli_mod, "_make_agent", return_value=agent), \
         patch.object(cli_mod, "_teardown_local_mounts"), \
         patch.object(cli_mod, "_resolve_case_question", return_value="Investigate host"), \
         patch("agent.prompts.build_system_prompt", return_value="sys"), \
         patch("agent.prompts.initial_user_message", return_value="user"), \
         patch("core.paths.register_answer_keys"), \
         patch("core.brain.answer_key.has_ground_truth", return_value=False), \
         pytest.raises(SystemExit) as left:
        _run_through_main(case)
    assert left.value.code == 2
    err = capsys.readouterr().err
    assert err.strip().splitlines()[-1].startswith("Run stopped on request") and "Traceback" not in err
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["stopped_reason"] == "stop_requested"
    assert status["finish_status"] == "interrupted"


def test_a_sigterm_during_the_intake_is_recorded_as_a_requested_stop(tmp_path, _sigterm_restored, capsys):
    case = _base_case(tmp_path)
    with patch("core.incremental.plane_a_scan", side_effect=_sigterm), \
         pytest.raises(SystemExit) as left:
        _run_through_main(case)
    assert left.value.code == 2
    assert capsys.readouterr().err.strip().splitlines()[-1] == "Run stopped on request"   # no report yet
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["stopped_reason"] == "stop_requested"
    assert status["finish_status"] == "interrupted"


@pytest.mark.parametrize("earlier, written, last", [
    (False, False, "Run stopped on request"),                   # the trace copy alone
    (True, False, "Run stopped on request"),                    # an earlier run's report, untouched
    (False, True, "Run stopped on request; report written"),    # a new report
    (True, True, "Run stopped on request; report written"),     # the earlier report, rewritten
])
def test_report_written_is_said_for_a_report_this_process_wrote(tmp_path, _sigterm_restored, capsys,
                                                                earlier, written, last):
    """The stop's last line says "report written" for a report deliverable
    that is new or was rewritten after the stop was routed: not for the
    trace copy an ending leaves in reports/, and not for the report an
    earlier run left there."""
    import os
    import time
    case = _base_case(tmp_path)
    (case / "reports").mkdir(exist_ok=True)
    (case / "reports" / "T_trace.md").write_text("# Execution Trace\n", encoding="utf-8")
    (case / "reports" / "T_trace.json").write_text("{}", encoding="utf-8")
    report = case / "reports" / "T_investigation_report.md"
    if earlier:
        report.write_text("# Report of the earlier run\n", encoding="utf-8")
        then = time.time() - 3600
        os.utime(report, (then, then))

    def stopped_mid_scan(*_a, **_k):
        if written:
            report.write_text("# Report\n", encoding="utf-8")
        _sigterm()
    with patch("core.incremental.plane_a_scan", side_effect=stopped_mid_scan), \
         pytest.raises(SystemExit):
        _run_through_main(case)
    assert capsys.readouterr().err.strip().splitlines()[-1] == last


def test_the_report_reference_is_taken_at_the_first_routing_only(tmp_path, _sigterm_restored, capsys):
    """The command routes the stop before its evidence stage and the session
    routes it again: a report written between the two is this process's."""
    from agent import cli as cli_mod
    (tmp_path / "reports").mkdir()
    cli_mod._route_sigterm(tmp_path)
    (tmp_path / "reports" / "T_investigation_report.md").write_text("# Report\n", encoding="utf-8")
    cli_mod._route_sigterm(tmp_path)
    with pytest.raises(SystemExit) as left:
        cli_mod._end_requested_stop()
    assert left.value.code == 2
    assert capsys.readouterr().err == "Run stopped on request; report written\n"


@pytest.mark.parametrize("reference", ["none", "unreadable at the routing", "unreadable at the ending"])
def test_the_ending_of_a_requested_stop_never_raises(tmp_path, _sigterm_restored, monkeypatch, capsys,
                                                     reference):
    """With no routed case, or a reports/ folder that could not be read when
    the stop was routed or cannot be read at the ending, the line comes bare
    and the exit code is still 2: no report is claimed and nothing raises."""
    from agent import cli as cli_mod
    (tmp_path / "reports").mkdir()
    denied = MagicMock(side_effect=PermissionError("denied"))
    if reference == "unreadable at the routing":
        with patch.object(cli_mod, "_report_stamps", denied):
            cli_mod._route_sigterm(tmp_path)
        assert cli_mod._STOP_REFERENCE == (tmp_path / "reports", None)
    elif reference == "unreadable at the ending":
        cli_mod._route_sigterm(tmp_path)
        monkeypatch.setattr(cli_mod, "_report_stamps", denied)
    (tmp_path / "reports" / "T_investigation_report.md").write_text("# Report\n", encoding="utf-8")
    with pytest.raises(SystemExit) as left:
        cli_mod._end_requested_stop()
    assert left.value.code == 2
    assert capsys.readouterr().err == "Run stopped on request\n"


def test_a_ctrl_c_keeps_its_interrupt(tmp_path, _sigterm_restored, capsys):
    """A Ctrl+C at the terminal is not a requested stop: the interrupt
    leaves main as before (its record says keyboard_interrupt)."""
    case = _base_case(tmp_path)
    with patch("core.incremental.plane_a_scan", side_effect=KeyboardInterrupt), \
         pytest.raises(KeyboardInterrupt):
        _run_through_main(case)
    assert "Run stopped on request" not in capsys.readouterr().err
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["stopped_reason"] == "keyboard_interrupt"


def test_a_requested_stop_is_an_ending(tmp_path):
    from core.run_state import prior_run_is_terminal
    case = _base_case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(
        json.dumps({"stopped_reason": "stop_requested", "finish_status": ""}), encoding="utf-8")
    assert prior_run_is_terminal(case) is True


# ── a teardown that fails does not take the ending with it ───────────────────

class _NoReader:
    """A stderr whose pipe has no reader."""

    def write(self, _text):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        raise BrokenPipeError(32, "Broken pipe")


def _session_with_teardown(case: Path, *, run, teardown):
    """One session over a live record, its reports and notification
    replaced by counters: (what the session returned or raised, the record
    it left, the counters)."""
    from agent import cli as cli_mod
    cli_mod._IntakeStatus(case)                        # the live record a session takes over
    agent = SimpleNamespace(
        ui=MagicMock(), interactive=False, run=run,
        stats={"finish_status": "complete", "stopped_reason": "finished",
               "turns": 2, "duration_seconds": 1.0})
    with patch.object(cli_mod, "_reports_at_exit") as exit_report, \
         patch.object(cli_mod, "_ensure_report_on_exit") as final_report, \
         patch.object(cli_mod, "_settle_finish_status"), \
         patch.object(cli_mod, "_notify_run_finished") as notified:
        try:
            ended = cli_mod._run_agent_session(SimpleNamespace(json=False), case, agent,
                                               "sys", "user", cleanup=teardown)
        except BaseException as exc:  # noqa: BLE001 - the ending under test
            ended = exc
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    return ended, agent, status, {"exit_report": exit_report.call_count,
                                  "final_report": final_report.call_count,
                                  "notified": notified.call_count}


def _failing_teardown():
    raise OSError("a teardown step raised")


@pytest.mark.parametrize("stderr_gone", [False, True])
@pytest.mark.parametrize("ending", ["clean", "interrupt"])
def test_a_failing_teardown_leaves_the_sessions_own_ending(tmp_path, _sigterm_restored, monkeypatch,
                                                           capsys, ending, stderr_gone):
    """The teardown (lock, mounts, remote sync) runs first in the ending. When
    it raises, the record still carries the session's own ending, the
    report of that ending is still asked for and the notification sent;
    the failure is one line on stderr, and that line meeting a stderr with
    no reader does not stop the ending. The exit reports are replaced by
    counters here: what their own stderr lines do on such a stream is not
    under test."""
    import sys
    case = _base_case(tmp_path)
    if stderr_gone:
        monkeypatch.setattr(sys, "stderr", _NoReader())
    ended, agent, status, calls = _session_with_teardown(
        case, run=MagicMock(side_effect=KeyboardInterrupt if ending == "interrupt" else None),
        teardown=_failing_teardown)
    if ending == "interrupt":
        assert isinstance(ended, KeyboardInterrupt)
        assert (status["stopped_reason"], status["finish_status"]) == ("keyboard_interrupt", "interrupted")
        assert calls == {"exit_report": 1, "final_report": 0, "notified": 1}
    else:
        assert ended is agent
        assert (status["stopped_reason"], status["finish_status"]) == ("finished", "complete")
        assert calls == {"exit_report": 0, "final_report": 1, "notified": 1}
    if not stderr_gone:
        said = [line for line in capsys.readouterr().err.splitlines() if "teardown failed" in line]
        assert len(said) == 1 and "a teardown step raised" in said[0]


@pytest.mark.parametrize("raised", [KeyboardInterrupt, SystemExit])
def test_an_interrupt_or_an_exit_raised_in_the_teardown_is_not_swallowed(tmp_path, _sigterm_restored, raised):
    def teardown():
        raise raised()
    ended, *_ = _session_with_teardown(_base_case(tmp_path), run=MagicMock(return_value=None),
                                       teardown=teardown)
    assert isinstance(ended, raised)

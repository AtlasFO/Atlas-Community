"""A stopped run composes its answers before its report
and the report says it was stopped. Invented fixtures only (CASE-A,
CORP-WS01, dates in 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.investigation_exit import open_limit_lines, record_stop
from tests.core.test_incident_map import _case, _trace

STOPPED = "The run was stopped"


def _tasks(case):
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "text": "When did the attacker reach CORP-WS01?", "status": "open"},
        {"id": "task-0002", "text": "Which account was used?", "status": "open"}]}), encoding="utf-8")


def test_a_stop_composes_every_question_and_the_report_says_so(tmp_path, monkeypatch):
    from core import report_assemble as R
    case = _case(tmp_path)
    log = _trace(case, monkeypatch)
    _tasks(case)
    asked = []
    monkeypatch.setattr("core.answer_synthesis.compose_on", lambda: True)
    monkeypatch.setattr("core.answer_synthesis.compose_answer", lambda root, task, *a, **k: asked.append(
        (task["id"], k.get("allow_calls"))) or {"outcome": "composed" if task["id"] == "task-0001" else "none"})
    monkeypatch.setattr("core.answer_synthesis.trace_composed", lambda *a, **k: None)
    log.add_work_item("host_pass", [], "", {"host": "CORP-WS01"}, "pass CORP-WS01", extra_key="hp")
    res = R.compose_at_stop(case)
    assert sorted(asked) == [("task-0001", True), ("task-0002", True)] and res["reached"]
    record_stop(case, "keyboard_interrupt", res)
    lines = open_limit_lines(case)
    assert lines[0] == "The run was stopped (keyboard_interrupt) with 1 item(s) still due: host_pass 1"
    assert not any("projections" in x for x in lines)


def test_an_unreachable_composer_leaves_projections_and_says_so(tmp_path, monkeypatch):
    from agent import cli
    case = _case(tmp_path)
    _trace(case, monkeypatch)
    _tasks(case)
    monkeypatch.setattr("core.report_assemble.compose_at_stop", lambda c: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(cli, "_persist_run_status", lambda *a, **k: None)
    cli._compose_at_stop(case, {"stopped_reason": "keyboard_interrupt"})
    assert "Its answers are projections from the findings: the composer could not be reached at the stop" \
        in open_limit_lines(case)


def test_a_stop_writes_the_report_before_composing_and_rewrites_it(tmp_path, monkeypatch, capsys):
    from agent import cli
    from core.report_exit import exit_report_path
    case = _case(tmp_path)
    _trace(case, monkeypatch)
    _tasks(case)
    monkeypatch.setattr(cli, "_persist_run_status", lambda *a, **k: None)
    seen = []

    def compose(c):
        # A kill here must find a report on disk that says the answers are
        # projections not yet composed.
        seen.append(exit_report_path(case).read_text(encoding="utf-8"))
        return {"questions": 2, "outcomes": {"composed": 2}, "reached": True, "hurried": False}

    monkeypatch.setattr("core.report_assemble.compose_at_stop", compose)

    class Stopped:
        stats = {"stopped_reason": "keyboard_interrupt"}

        def _report_written(self):
            return False

    cli._reports_at_exit(case, Stopped(), Stopped.stats, True)
    assert len(seen) == 1 and "the composer had not answered" in seen[0]
    final = exit_report_path(case).read_text(encoding="utf-8")
    assert "the composer had not answered" not in final and "projections" not in final
    # The second write says what changed; the first write's lines are printed once.
    err = capsys.readouterr().err
    assert err.count("no final report was written") == 1
    assert err.count("rewrote ") == 1 and "with the answers composed at the stop" in err


def test_a_second_stop_request_ends_the_composition(tmp_path, monkeypatch):
    from core import report_assemble as R
    from core.report_projection import HURRY
    case = _case(tmp_path)
    _trace(case, monkeypatch)
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": f"task-000{i}", "text": f"Question {i}?", "status": "open"} for i in (1, 2, 3)]}), encoding="utf-8")
    calls = []

    def compose_answer(root, task, *a, breaker=None, **k):
        if breaker.tripped():
            return {"outcome": "fallback", "reason": f"breaker: {breaker.reason}"}
        calls.append(task["id"])
        HURRY.set()  # the second TERM lands during the first call
        return {"outcome": "composed"}

    monkeypatch.setattr("core.answer_synthesis.compose_on", lambda: True)
    monkeypatch.setattr("core.answer_synthesis.COMPOSE_WORKERS", 1)
    monkeypatch.setattr("core.answer_synthesis.compose_answer", compose_answer)
    monkeypatch.setattr("core.answer_synthesis.trace_composed", lambda *a, **k: None)
    try:
        res = R.compose_at_stop(case)
    finally:
        HURRY.clear()
    assert calls == ["task-0001"] and res["outcomes"] == {"composed": 1, "fallback": 2}
    assert res["hurried"] and not res["reached"]
    record_stop(case, "keyboard_interrupt", res)
    assert "2 answer(s) are projections from the findings: a second stop request ended the composition" \
        in open_limit_lines(case)


def test_questions_without_a_belief_are_not_projections(tmp_path, monkeypatch):
    case = _case(tmp_path)
    _trace(case, monkeypatch)
    record_stop(case, "keyboard_interrupt", {"outcomes": {"none": 2}, "reached": True})
    assert not any("projections" in x for x in open_limit_lines(case))
    record_stop(case, "keyboard_interrupt", {"outcomes": {"composed": 1, "fallback": 1}, "reached": False})
    assert "1 answer(s) are projections from the findings: the composer did not answer them at the stop" \
        in open_limit_lines(case)


def _hermetic_session(cli, monkeypatch):
    """The session wrapper without signals, status writes or mail; every
    ending's report is written without a model call."""
    for name in ("_route_sigterm", "_arm_exit_signals", "_stop_tool_children",
                 "_persist_run_status", "_notify_run_finished"):
        monkeypatch.setattr(cli, name, lambda *a, **k: None)
    report = cli._ensure_report_on_exit
    monkeypatch.setattr(cli, "_ensure_report_on_exit",
                        lambda case, agent, **k: report(case, agent, **dict(k, allow_llm=False)))
    monkeypatch.setattr("core.report_assemble.compose_at_stop",
                        lambda c: {"questions": 0, "outcomes": {}, "reached": True, "hurried": False})


def _session(cli, case, run):
    agent = SimpleNamespace(run=run, ui=MagicMock(), interactive=False,
                            stats={"stopped_reason": "finished", "finish_status": "complete"})
    return cli._run_agent_session(SimpleNamespace(json=False), case, agent, "sys", "user")


def _raise(exc):
    def run(system, user):
        raise exc
    return run


def _stopped(lines):
    return [x for x in lines if x.lstrip("- ").startswith(STOPPED)]


def _exit_report_lines(case, *, written=False):
    """The exit report's lines: the one on disk, or one written now with no
    session in between (write-report)."""
    from core.report_exit import exit_report_path, write_exit_report
    if not written:
        write_exit_report(case, "finished", allow_llm=False, force=True)
    return exit_report_path(case).read_text(encoding="utf-8").splitlines()


def _stopped_session(cli, monkeypatch, case, log, *, requested):
    monkeypatch.setattr(cli, "_STOP_REQUESTED", requested)
    with pytest.raises(KeyboardInterrupt):
        _session(cli, case, _raise(KeyboardInterrupt()))


@pytest.mark.parametrize("ending", ["clean", "llm_error", "crash"])
def test_a_later_session_retires_the_stop_record_of_the_session_before_it(tmp_path, monkeypatch, ending):
    from agent import cli
    from agent.llm import LLMError
    case = _case(tmp_path)
    log = _trace(case, monkeypatch)
    _hermetic_session(cli, monkeypatch)
    log.add_work_item("host_pass", [], "", {"host": "CORP-WS01"}, "pass CORP-WS01", extra_key="hp")
    _stopped_session(cli, monkeypatch, case, log, requested=True)
    assert open_limit_lines(case)[0] == f"{STOPPED} (stop_requested) with 1 item(s) still due: host_pass 1"
    assert _stopped(_exit_report_lines(case, written=True)) and _stopped(_exit_report_lines(case))
    run, raised = {"clean": (lambda s, u: None, None),
                   "llm_error": (_raise(LLMError("provider down")), SystemExit),
                   "crash": (_raise(RuntimeError("boom")), RuntimeError)}[ending]
    if raised is None:
        _session(cli, case, run)
    else:
        with pytest.raises(raised):
            _session(cli, case, run)
    assert not _stopped(open_limit_lines(case))
    assert not _stopped(_exit_report_lines(case, written=True))
    assert not _stopped(_exit_report_lines(case))


def test_a_later_session_that_is_stopped_writes_its_own_record(tmp_path, monkeypatch):
    from agent import cli
    case = _case(tmp_path)
    log = _trace(case, monkeypatch)
    _hermetic_session(cli, monkeypatch)
    log.add_work_item("host_pass", [], "", {"host": "CORP-WS01"}, "pass CORP-WS01", extra_key="hp")
    _stopped_session(cli, monkeypatch, case, log, requested=True)
    assert open_limit_lines(case)[0] == f"{STOPPED} (stop_requested) with 1 item(s) still due: host_pass 1"
    log.add_work_item("host_pass", [], "", {"host": "CORP-WS02"}, "pass CORP-WS02", extra_key="hp2")
    _stopped_session(cli, monkeypatch, case, log, requested=False)
    line = f"{STOPPED} (keyboard_interrupt) with 2 item(s) still due: host_pass 2"
    assert open_limit_lines(case)[0] == line
    assert _stopped(_exit_report_lines(case, written=True)) == [f"- {line}"]

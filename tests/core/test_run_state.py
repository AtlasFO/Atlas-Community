"""A case knows it had a run by the ending the run recorded or by the
trace it left behind; the post-clear marker is neither."""
from __future__ import annotations

import json
import os
import subprocess
import time

import pytest

from core import run_state


def _case(tmp_path):
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    return case


def test_no_state_means_no_prior_run(tmp_path):
    case = _case(tmp_path)
    assert run_state.prior_run_is_terminal(case) is False
    assert run_state.prior_process_artifacts_present(case) is False
    assert run_state.prior_run_exists(case) is False


def test_a_recorded_ending_is_a_prior_run(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(json.dumps(
        {"stopped_reason": "finished", "finish_status": "complete"}))
    assert run_state.prior_run_is_terminal(case) is True
    assert run_state.prior_run_exists(case) is True


def test_a_crash_with_an_error_status_is_a_prior_run(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(json.dumps(
        {"stopped_reason": "crashed", "finish_status": "error"}))
    assert run_state.prior_run_is_terminal(case) is True


def test_the_post_clear_marker_is_not_a_prior_run(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(json.dumps(
        {"stopped_reason": "starting", "finish_status": ""}))
    assert run_state.prior_run_is_terminal(case) is False
    assert run_state.prior_run_exists(case) is False


def test_a_live_run_without_an_ending_is_not_terminal(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text(json.dumps(
        {"stopped_reason": "running", "finish_status": ""}))
    assert run_state.prior_run_is_terminal(case) is False


def test_a_leftover_trace_is_a_prior_run(tmp_path):
    case = _case(tmp_path)
    (case / "analysis").mkdir()
    (case / "analysis" / "X_trace.json").write_text("{}")
    assert run_state.prior_process_artifacts_present(case) is True
    assert run_state.prior_run_exists(case) is True


def test_unreadable_status_is_ignored(tmp_path):
    case = _case(tmp_path)
    (case / ".atlas" / "run_status.json").write_text("{not json")
    assert run_state.prior_run_is_terminal(case) is False


# ── a recorded pid names one process: its pid and its kernel start time ─────

@pytest.fixture
def other_process():
    """A live process that is not the run: an unrelated child."""
    child = subprocess.Popen(["sleep", "60"])
    yield child
    child.kill()
    child.wait()


def _dead_pid() -> int:
    child = subprocess.Popen(["true"])
    child.wait()
    return child.pid


def _running(case, pid, start=None):
    record = {"stopped_reason": "running", "pid": pid}
    if start is not None:
        record["pid_start"] = start
    (case / ".atlas" / "run_status.json").write_text(json.dumps(record))


def _another_start(pid) -> str:
    return str(int(run_state.proc_state(pid)[0]) + 1)


def test_a_pid_given_to_another_process_is_not_the_run(tmp_path, other_process):
    case, pid = _case(tmp_path), other_process.pid
    _running(case, pid, _another_start(pid))
    assert run_state.run_process_alive(case) is False
    assert run_state.active_runs(str(tmp_path)) == []
    _running(case, pid, run_state.proc_state(pid)[0])       # the recorded process itself
    assert run_state.run_process_alive(case) is True
    assert [r["case_dir"] for r in run_state.active_runs(str(tmp_path))] == ["case"]
    _running(case, pid)                                      # a record with no start: the probe's answer
    assert run_state.run_process_alive(case) is True


def test_a_process_that_exited_and_was_not_reaped_is_dead(tmp_path):
    child = subprocess.Popen(["true"])
    try:
        deadline = time.monotonic() + 10
        while (run_state.proc_state(child.pid) or ("", ""))[1] != "Z" and time.monotonic() < deadline:
            time.sleep(0.05)
        assert run_state.proc_state(child.pid)[1] == "Z"
        assert run_state.pid_alive(child.pid) is False        # with no start recorded too
        case = _case(tmp_path)
        _running(case, child.pid, run_state.proc_state(child.pid)[0])
        assert run_state.run_process_alive(case) is False
    finally:
        child.wait()


@pytest.mark.parametrize("silent", [None, ("", "")])
def test_a_proc_that_does_not_answer_keeps_the_probes_answer(monkeypatch, silent):
    dead = _dead_pid()
    monkeypatch.setattr(run_state, "proc_state", lambda pid: silent)
    assert run_state.pid_alive(os.getpid(), "1") is True      # never dead on a doubt
    assert run_state.pid_alive(dead, "1") is False


@pytest.mark.parametrize("pid", [None, 0, -1, "", "no pid", 2 ** 70])
def test_no_pid_is_no_process(pid):
    assert run_state.pid_alive(pid) is False


def test_own_process_is_read_at_every_call(monkeypatch):
    """Never kept: a forked child that stamped a kept value would name its
    parent."""
    mine = run_state.proc_state(os.getpid())[0]
    assert mine and run_state.own_process() == {"pid": os.getpid(), "pid_start": mine}
    assert run_state.pid_alive(**{"pid": os.getpid(), "start": mine}) is True
    starts = iter(["77", "78"])
    monkeypatch.setattr(run_state, "proc_state", lambda pid: (next(starts), "R"))
    assert [run_state.own_process()["pid_start"] for _ in range(2)] == ["77", "78"]

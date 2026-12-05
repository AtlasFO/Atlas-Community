"""A run's stop state does not travel from one test to the next.

A stopped session sets the tool stop flag and routes the stop signals to
handlers of its own for the rest of its process, which is right for a CLI
process that runs one case. The suite ends many sessions in one process, and
tests/conftest.py puts that state back after every test. The two tests run in
file order: the first leaves what a stopped session leaves, the second finds
none of it.
"""
import signal

import pytest

from agent import cli
from core import executor
from core import report_projection as projection

_SIGNALS = (signal.SIGTERM, signal.SIGINT)
# The handlers the first test found, kept for the second. Empty: the first
# test did not run in this process.
_FOUND: dict = {}


def test_a_stopped_session_leaves_its_stop_state_in_the_process(monkeypatch, tmp_path):
    # The stop runs over an empty set: no child another test left tracked is
    # signalled.
    monkeypatch.setattr(executor, "_ACTIVE_CHILDREN", set())
    found = {sig: signal.getsignal(sig) for sig in _SIGNALS}
    assert not executor._stop_requested() and not projection.HURRY.is_set()
    assert cli._STOP_REQUESTED is False and projection._PROVIDER_DOWN_UNTIL[0] == 0.0

    cli._route_sigterm(tmp_path)
    assert cli._STOP_REFERENCE == (tmp_path / "reports", {})
    on_sigterm = signal.getsignal(signal.SIGTERM)
    assert on_sigterm is not found[signal.SIGTERM]
    with pytest.raises(KeyboardInterrupt):
        on_sigterm(signal.SIGTERM, None)        # the stop arrives
    assert cli._STOP_REQUESTED is True and executor._stop_requested()

    cli._arm_exit_signals()                     # the session's finally
    for sig in _SIGNALS:
        hurry = signal.getsignal(sig)
        assert hurry is not found[sig] and hurry is not on_sigterm
        hurry(sig, None)                        # a second stop
    assert projection.HURRY.is_set()

    projection._PROVIDER_DOWN_UNTIL[0] = float("inf")   # a failed section call
    _FOUND.update(found)


def test_the_next_test_finds_no_stop_state():
    if not _FOUND:
        pytest.skip("checks what the test above left; it did not run in this process")
    assert not executor._stop_requested()
    assert not projection.HURRY.is_set()
    assert projection._PROVIDER_DOWN_UNTIL[0] == 0.0
    assert cli._STOP_REQUESTED is False and cli._STOP_REFERENCE is None
    assert {sig: signal.getsignal(sig) for sig in _SIGNALS} == _FOUND

"""Shared fixtures for Atlas test suite."""
import contextlib
import os

import pytest
from unittest.mock import MagicMock, patch

# The suite never reads the operator's configuration. server.py and the CLI
# load the repo's .env at import, and on a configured host that hands the
# tests a live provider and its key: a composer, reason or director call in
# a test would then reach a real model (and a test asserting the
# deterministic path would see a composed one). The .env loader is a no-op
# for the test process, and the provider selection and credentials found in
# the environment are removed before any test module is imported; a test
# that needs a provider sets its own.
import dotenv as _dotenv
import re as _re

_dotenv.load_dotenv = lambda *a, **k: False
_OPERATOR_ENV_RE = _re.compile(r"(?:_API_KEY|_AUTH_TOKEN)$|^ATLAS_\w*_PROVIDER$|^(?:LLMHUB|OPENROUTER|REASON|DAIR)_")


def _drop_operator_env() -> None:
    for name in [n for n in os.environ if _OPERATOR_ENV_RE.search(n)]:
        os.environ.pop(name, None)


_drop_operator_env()


# The MITRE refresh state (dashboard.config_mitre, ATLAS_MITRE_REFRESH_STATE)
# is one file under the user's cache directory. Its path is read when
# dashboard.config_mitre is imported, and status() and the refresh watcher
# thread write it. The session's own file is named here, before any test
# module imports it, so a watcher that outlives its test's patched path
# never writes the developer's file. The imports are local, so the block
# depends on nothing else in this file.
def _mitre_refresh_state_path() -> str:
    import atexit
    import shutil
    import tempfile
    directory = tempfile.mkdtemp(prefix="atlas-mitre-refresh-")
    atexit.register(shutil.rmtree, directory, True)
    return os.path.join(directory, "mitre_refresh.json")


os.environ["ATLAS_MITRE_REFRESH_STATE"] = _mitre_refresh_state_path()

# The hash cache (tools.hashing, ATLAS_HASH_CACHE) is one file every Atlas
# process on the host shares, and its path is read when tools.hashing is
# imported: the session's own file is named here, before any test module
# imports it, so a test that hashes or scans evidence never writes the
# developer's cache.
import atexit as _atexit  # noqa: E402
import shutil as _shutil  # noqa: E402
import sys as _sys  # noqa: E402
import tempfile as _tempfile  # noqa: E402

_HASH_CACHE_DIR = _tempfile.mkdtemp(prefix="atlas-hash-cache-")
_atexit.register(_shutil.rmtree, _HASH_CACHE_DIR, True)
os.environ["ATLAS_HASH_CACHE"] = os.path.join(_HASH_CACHE_DIR, "hash_cache.json")

# The suite starts no host program to ask whether it is installed.
# Availability asks each resolving Python program to start once
# (core.paths.program_fault), and the manifests built at import
# (tools/dair.py, tools/reasoning.py, reached through server.py) ask during
# collection, before any fixture runs; with the real probe every session
# would spawn the host's own programs and the marks would differ per host.
# Replaced here, before any test module is imported; the probe's own tests
# put core.paths._program_fault back.
import core.paths as _paths  # noqa: E402

_paths.program_fault = lambda path: ""


@pytest.fixture(autouse=True, scope="session")
def _operator_env_stays_out():
    """Once more after collection: an import during collection (the GNOME
    keyring fill in server.py) may have put a credential back."""
    _drop_operator_env()
    yield


@pytest.fixture(autouse=True)
def _environment_is_restored_after_every_test():
    """Code under test may set os.environ for its own process (the CLI's
    brain switch, a chat worker's beacon switch); in a test process that
    would reach every later test. The environment each test found is put
    back after it. Defined first, so it is set up first and torn down last,
    after every monkeypatch-based fixture has undone its own changes."""
    saved = dict(os.environ)
    yield
    if dict(os.environ) != saved:
        os.environ.clear()
        os.environ.update(saved)


@pytest.fixture(autouse=True)
def _hash_cache_memory_is_reloaded_per_test():
    """A test that pointed tools.hashing at a file of its own leaves the
    loaded cache behind; every test reloads from the file. Never imports
    tools.hashing (it pulls the tool server into every test)."""
    hashing = _sys.modules.get("tools.hashing")
    if hashing is not None:
        hashing._HASH_CACHE = None
    yield


# The stop signals' handlers as the test process had them when this file was
# loaded, before any test ran.
import signal as _signal

_BASE_STOP_HANDLERS = {sig: _signal.getsignal(sig) for sig in (_signal.SIGTERM, _signal.SIGINT)}


@pytest.fixture(autouse=True)
def _run_stop_state_is_reset_after_every_test():
    """A run's stop state is one-way for the life of its process, which
    runs one case: the tool stop flag (core.executor._STOP_EVENT), the
    hurried-report flag and the provider cooldown (core.report_projection
    HURRY and _PROVIDER_DOWN_UNTIL), the requested-stop mark and the
    report reference of the first stop routing (agent.cli._STOP_REQUESTED
    and _STOP_REFERENCE) and the SIGTERM and SIGINT handlers a
    session ending or a runner's main installs. A test that ends a session
    or calls such a main in the test process would leave it to every later
    test: a parse lane that reads the stop flag parses nothing, a narrative
    section takes its stub, and a left handler turns the suite's time bound
    into a failure of whatever test is running, or swallows it. After every
    test the flags are cleared and the handlers put back to the ones the
    process had before any test. Warn-once flags and cache counters are not
    run state and stay. Holds in any fixture order: no fixture of this file
    sets the state, a test module's fixtures are torn down before this one,
    and a monkeypatch undone after it puts back the object its test found,
    which was clear. Never imports the modules (agent.cli pulls the agent
    into every test). A thread a test left polling the stop flag runs on
    once the flag is cleared: a test that starts one joins it."""
    yield
    for sig, handler in _BASE_STOP_HANDLERS.items():
        if _signal.getsignal(sig) is not handler:
            # ValueError outside the main thread; TypeError for a handler
            # that was not installed from Python (getsignal gave None).
            with contextlib.suppress(ValueError, TypeError):
                _signal.signal(sig, handler)
    executor = _sys.modules.get("core.executor")
    if executor is not None:
        executor._STOP_EVENT.clear()
    projection = _sys.modules.get("core.report_projection")
    if projection is not None:
        projection.HURRY.clear()
        projection._PROVIDER_DOWN_UNTIL[0] = 0.0
    cli = _sys.modules.get("agent.cli")
    if cli is not None:
        cli._STOP_REQUESTED = False
        cli._STOP_REFERENCE = None


@pytest.fixture(autouse=True)
def _learned_profiles_stay_out_of_the_users_file(monkeypatch, tmp_path):
    """The API-compat cache is one file shared by every Atlas process on
    the host. A test that resolves or stores a profile without pointing the
    cache elsewhere would write the test process's memory over what real
    runs learned; every test gets its own file and an empty memory."""
    import agent.llm as llm
    monkeypatch.setenv("ATLAS_LLM_COMPAT_CACHE", str(tmp_path / "llm_api_compat.json"))
    monkeypatch.setenv("ATLAS_MODEL_CONTEXT_CACHE", str(tmp_path / "model_context_cache.json"))
    llm._compat_mem.clear()
    llm._compat_dirty.clear()
    llm._compat_loaded = False
    # Each test is a run of its own: the run-scoped rung memory starts empty.
    llm._RUN_LEVEL.clear()
    llm._RUN_NO_RUNG.clear()
    yield
    llm._compat_mem.clear()
    llm._compat_dirty.clear()
    llm._compat_loaded = False
    llm._RUN_LEVEL.clear()
    llm._RUN_NO_RUNG.clear()


@pytest.fixture(autouse=True)
def _provider_profiles_are_the_shipped_ones(monkeypatch, tmp_path):
    """The operator's own provider profiles (provider_profiles.local/) never
    reach a test: every test reads the shipped folder and an empty user
    folder, and the catalogue is read afresh."""
    from core import provider_profiles
    monkeypatch.setenv(provider_profiles.DIR_ENV, str(tmp_path / "provider_profiles.local"))
    monkeypatch.delenv(provider_profiles.HASH_ENV, raising=False)
    provider_profiles._catalog = None
    yield
    provider_profiles._catalog = None


@pytest.fixture(autouse=True)
def _usage_ledger_stays_out_of_the_users_file(monkeypatch, tmp_path):
    """The usage ledger is one file per host and its context is exported to
    the environment; every test writes to its own file and starts without a
    context, so an in-process CLI run leaks nothing into the next test."""
    from core import usage_ledger
    monkeypatch.setenv("ATLAS_USAGE_DB", str(tmp_path / "usage.db"))
    monkeypatch.delenv("ATLAS_USAGE_CONTEXT", raising=False)
    usage_ledger.reset()
    yield
    usage_ledger.reset()


@pytest.fixture(autouse=True)
def _no_keep_warm_pings(monkeypatch):
    """An opted Messages request arms a timer thread that posts a ping
    minutes later; the keep-warm tests turn it on and fire it by hand."""
    monkeypatch.setenv("ATLAS_LLM_KEEP_WARM", "0")


@pytest.fixture(autouse=True)
def _stream_requests_answer_like_posts(monkeypatch):
    """The transport tests fake ``httpx.post``; the client streams a chat
    completion through ``httpx.stream``. Route a stream request to whatever
    ``httpx.post`` is when it is made, as a plain reply, so those fakes keep
    answering. Streaming tests patch ``httpx.stream`` themselves."""
    import httpx

    @contextlib.contextmanager
    def _stream(method, url, **kwargs):
        yield httpx.post(url, **kwargs)

    monkeypatch.setattr(httpx, "stream", _stream)


def make_proc(returncode=0, stdout=b"output", stderr=b""):
    m = MagicMock()
    m.returncode = returncode
    m.stdout = stdout
    m.stderr = stderr
    return m


@pytest.fixture
def ok_proc():
    return make_proc(0, b"tool output", b"")


@pytest.fixture
def fail_proc():
    return make_proc(1, b"", b"error detail")


@pytest.fixture
def run_ok():
    return {
        "success": True,
        "stdout": "tool output",
        "stderr": "",
        "exit_code": 0,
        "truncated": False,
        "cmd": "tool arg",
    }


@pytest.fixture
def run_fail():
    return {
        "success": False,
        "stdout": "",
        "stderr": "error detail",
        "exit_code": 1,
        "truncated": False,
        "cmd": "tool arg",
    }


@pytest.fixture(autouse=True)
def isolate_session_file(tmp_path):
    """Redirect _SESSION_FILE so tests never overwrite the real Atlas session.
    Also configure a per-test trace log so tests that hit core.executor.run()
    don't trip the new `_require_configured` raise (the global error-surfacing
    refactor turned silent drops into RuntimeErrors).

    The session + trace files live under a hidden subdir so they don't bleed
    into filesystem-walking tests that use tmp_path directly (e.g. hash_directory).
    """
    try:
        from core.llm_check import reset_session
        reset_session()
    except Exception:
        pass
    import core.execution_log as elog
    internal = tmp_path / ".pytest-atlas"
    internal.mkdir(exist_ok=True)
    fake_session = str(internal / "session.json")
    fake_trace = str(internal / "trace.json")
    fake_counter = str(internal / "call_id.counter")
    fake_marker_dir = str(internal / "clear_markers")
    fake_beacon_dir = str(internal / "beacons")
    # Isolate the shared call_id counter too — otherwise tests that assert
    # call_id == 1 race against the real ~/.cache/atlas/call_id.counter (shared
    # with any live Atlas session AND any concurrently-running pytest process).
    # The clear-marker and beacon dirs are isolated for the same reason: keep
    # the resurrection-guard state per-test so configure()/reset_for_clear()
    # never touch the real ~/.cache/atlas and tests can't cross-contaminate.
    with patch.object(elog, "_SESSION_FILE", fake_session), \
         patch.object(elog, "_CALL_ID_COUNTER_FILE", fake_counter), \
         patch.object(elog, "_CLEAR_MARKER_DIR", fake_marker_dir), \
         patch.object(elog, "_BEACON_DIR", fake_beacon_dir):
        # save_session=False is belt-and-suspenders alongside the
        # _SESSION_FILE patch: ensures even if the patch is bypassed (or
        # a test re-imports the module), the global session file stays
        # untouched. A configure() outside any fixture that overwrites
        # ~/.cache/atlas/session.json silently reroutes the active
        # investigation's writes.
        # A probe pins the process-wide log to its scratch case by an
        # instance attribute over the method (log.case_dir = lambda: ...),
        # which outlives its test and a later configure(): dropped here, so
        # each test's log reads its case from its own trace again.
        vars(elog.log).pop("case_dir", None)
        # A test that enters a case binds the process to it: unbound again
        # for the next test.
        from core.paths import unbind_case
        unbind_case()
        elog.log.configure("PYTEST", fake_trace, save_session=False)
        yield
        unbind_case()


@pytest.fixture
def tmp_evidence(tmp_path):
    """A fake evidence file (not in a protected path)."""
    f = tmp_path / "image.raw"
    f.write_bytes(b"\x00" * 1024)
    return str(f)


@pytest.fixture
def tmp_output(tmp_path):
    """A writable output directory (not in evidence paths)."""
    d = tmp_path / "exports"
    d.mkdir()
    return str(d)


# ── Helpers for the middleware gate chain ────────────────────────────────────
# core/middleware.py runs several gates before a tool body is reached, and two
# of them are newer than most of the tests below them:
#
#   1. the input-path gate — refuses a tool whose path arguments do not exist
#   2. the evidence-compat gate — refuses a tool whose required evidence class
#      is absent from the case's evidence profile
#
# Both run BEFORE the DAIR gate, the solution-material gate and the case-path
# rewrite. A unit test that targets one of those later layers must therefore
# hand it a case that satisfies the earlier ones, or it never gets there and
# fails with an unrelated refusal. These helpers exist so that setup is stated
# once instead of copied per test.

# One extension per class, from core/evidence_profile.py::_EXT_CLASS.
_EVIDENCE_CLASS_FILE = {
    "disk": "disk.E01",
    "memory": "memory.vmem",
    "tabular": "export.csv",
    "pcap": "capture.pcap",
}


def seed_evidence(case_dir, *classes, size: int = 64) -> dict[str, str]:
    """Create one real file per evidence class under ``<case_dir>/evidence/``.

    Satisfies the evidence-compat gate for tools that require those classes.
    Returns {class: absolute path} so a test can also point a path argument at
    a file that genuinely exists, which the input-path gate requires.
    """
    import pathlib

    ev = pathlib.Path(case_dir) / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    made = {}
    for cls in classes:
        name = _EVIDENCE_CLASS_FILE[cls]
        path = ev / name
        path.write_bytes(b"\x00" * size)
        made[cls] = str(path)
    return made


def shape_log_mock(mock_log):
    """Make a MagicMock a faithful stand-in for ``core.execution_log.log``.

    An unshaped MagicMock answers every attribute with a truthy MagicMock.
    ``core/middleware.py::_gate_decision`` reads
    ``log.deferred_backlog_status()`` and treats ``st.get("latched")`` as a
    boolean, so an unshaped mock latches the DAIR backlog and *every* tool call
    is refused before the middleware under test runs. Same for ``log._entries``,
    which the gate iterates.

    This shapes only what the gates read. Assertions on recording calls
    (record_agent_message and friends) keep working.
    """
    from core.deferred_intents import (
        DEFERRED_BACKLOG_CAP,
        DEFERRED_BACKLOG_HYSTERESIS,
    )

    mock_log._entries = []
    mock_log.deferred_backlog_status.return_value = {
        "open": 0,
        "prescribed": 0,
        "cap": DEFERRED_BACKLOG_CAP,
        "hysteresis": DEFERRED_BACKLOG_HYSTERESIS,
        "latched": False,
    }
    # No active case: the case-path gate only rewrites relative paths, and
    # these tests pass absolute ones or none at all.
    mock_log.case_dir.return_value = None
    # The work order: no items, nothing ready.
    mock_log.work_items.return_value = []
    mock_log.shortest_ready_call.return_value = ""
    mock_log.close_items_for_call.return_value = []
    return mock_log


# Raw-input magic that the input-kind gates check before any parser runs
# (core/input_kind.py::_evtx_magic_ok / _hive_magic_ok). Those gates refuse an
# invented path with failure_class="missing_input" and a non-raw file with
# "wrong_input_kind" — both BEFORE the tool is reached. A unit test for the tool
# itself therefore has to hand it a file that satisfies the gate, or it asserts
# on a call that never happened. Kept here so the magic bytes live in one place.
_EVTX_MAGIC = b"ElfFile\x00"
_HIVE_MAGIC = b"regf"


def make_evtx(path, size: int = 128) -> str:
    """Create a file the EVTX input-kind gate accepts. Returns its path."""
    import pathlib
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(_EVTX_MAGIC + b"\x00" * max(0, size - len(_EVTX_MAGIC)))
    return str(p)


def make_hive(path, size: int = 128) -> str:
    """Create a file the registry-hive input-kind gate accepts."""
    import pathlib
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(_HIVE_MAGIC + b"\x00" * max(0, size - len(_HIVE_MAGIC)))
    return str(p)


@pytest.fixture(autouse=True)
def no_privileged_kill(monkeypatch):
    """No test runs sudo kill for real: on a host with the Atlas grant (the
    test VM) it would SIGKILL, as root, whatever process group holds a
    number a test made up. The stub reports a refused sudo; a test that
    wants the call made reads the recorded commands or replaces the stub."""
    import subprocess as _sp
    import core.privileged_kill as _pk
    calls: list = []

    def _refused(cmd, **kw):
        calls.append(list(cmd))
        return _sp.CompletedProcess(cmd, 1)

    monkeypatch.setattr(_pk, "_run", _refused)
    return calls


@pytest.fixture(autouse=True)
def no_raw_views(monkeypatch):
    """No test starts a qemu-storage-daemon by accident: on a host with qemu
    and FUSE (the test VM) a plan built over a test's .vmdk would probe and
    export it. A test of the views switches them on and fakes the host."""
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "0")


@pytest.fixture
def todays_dair(monkeypatch):
    """The DAIR window and its deferral, with ATLAS_DAIR_NO_DEFER off."""
    monkeypatch.setenv("ATLAS_DAIR_NO_DEFER", "0")


@pytest.fixture
def todays_coverage(monkeypatch):
    """The coverage floor and its blockers, with ATLAS_COVERAGE_HONESTY off."""
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "0")


@pytest.fixture
def todays_pivots(monkeypatch):
    """The pivot ledger's owed searches, with ATLAS_ESTATE_COUNT off."""
    monkeypatch.setenv("ATLAS_ESTATE_COUNT", "0")


@pytest.fixture
def todays_report_check(monkeypatch):
    """The report check with the work-order switches off: the scenario-shaped checks,
    the reviewer's blockers and the UNRESOLVABLE hatch, the coverage floor."""
    monkeypatch.setenv("ATLAS_REPORT_CHECK_NO_SCENARIO", "0")
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "0")

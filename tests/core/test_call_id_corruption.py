"""Call ids never collide: `_next_shared_call_id` returns the maximum of
the trace's counter file, the trace's highest id plus one and the calling
log's in-memory sequence plus one, so a counter that is stale, reset or
hand-edited can never hand out an id the trace already holds. Each trace
has a counter file of its own; the counter of another trace never moves it.
"""
import json
import os
import threading
import pytest
from unittest.mock import patch


@pytest.fixture
def isolated_cache(tmp_path, monkeypatch):
    """Point all cache paths at a tmp dir so tests don't trample the real cache."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    counter = str(cache_dir / "call_id.counter")
    lock = str(cache_dir / "hook.lock")
    monkeypatch.setattr("core.execution_log._CALL_ID_COUNTER_FILE", counter)
    monkeypatch.setattr("core.execution_log._TRACE_LOCK_FILE", lock)
    return {"dir": cache_dir, "counter": counter, "lock": lock}


def test_stale_counter_does_not_produce_duplicates(isolated_cache, tmp_path):
    """Counter file says {"next": 5} but trace already has entries up to cid=100.
    Five calls to _next_shared_call_id must return 101..105 (not 5..9)."""
    from core.execution_log import _next_shared_call_id

    # Trace with cids up to 100
    trace = tmp_path / "trace.json"
    entries = [{"call_id": i, "type": "tool_call"} for i in range(1, 101)]
    trace.write_text(json.dumps({"case_id": "STALE", "entries": entries}))

    # Stale counter file
    from core.execution_log import _counter_file
    counter = _counter_file(str(trace))
    os.makedirs(os.path.dirname(counter), exist_ok=True)
    with open(counter, "w") as f:
        json.dump({"next": 5}, f)

    returned = [_next_shared_call_id(str(trace)) for _ in range(5)]
    assert returned == [101, 102, 103, 104, 105], (
        f"expected 101..105 (trace had max=100), got {returned}"
    )

    # Counter file ends pointing past the last allocation
    with open(counter) as f:
        assert int(json.load(f)["next"]) == 106


def test_in_memory_seq_protects_against_external_reset(isolated_cache, tmp_path):
    """An ExecutionLog has self._seq=50 (50 entries in memory). External
    process resets counter to {"next": 1}. Next allocation must return 51,
    not 1 — using the in_memory_seq fallback."""
    from core.execution_log import ExecutionLog
    from core import execution_log as elog_mod

    trace_path = str(tmp_path / "trace.json")
    log = ExecutionLog()
    log.configure("RESET-TEST", trace_path)
    # Hand-build 50 entries to push _seq up
    for i in range(50):
        log.record_tool_call(f"cmd-{i}", True, False, 0, 0)
    assert log._seq == 50

    # Simulate external reset of the counter — should not produce duplicates
    counter = elog_mod._counter_file(log._path)
    with open(counter, "w") as f:
        json.dump({"next": 1}, f)

    # In-memory seq protects against this
    cid = elog_mod._next_shared_call_id(log._path, in_memory_seq=log._seq)
    assert cid == 51, f"expected 51 (in_memory_seq=50), got {cid}"

    # Counter file now reflects the corrected allocation
    with open(counter) as f:
        assert int(json.load(f)["next"]) == 52


def test_concurrent_writers_no_duplicates(isolated_cache, tmp_path):
    """20 threads each call _next_shared_call_id simultaneously with the same
    trace_path (file has max cid = 100). All returned cids must be unique
    AND all ≥ 101."""
    from core.execution_log import _next_shared_call_id

    trace = tmp_path / "trace.json"
    entries = [{"call_id": i, "type": "tool_call"} for i in range(1, 101)]
    trace.write_text(json.dumps({"case_id": "CONCURRENT", "entries": entries}))

    # Stale counter
    from core.execution_log import _counter_file
    counter = _counter_file(str(trace))
    os.makedirs(os.path.dirname(counter), exist_ok=True)
    with open(counter, "w") as f:
        json.dump({"next": 5}, f)

    N = 20
    results: list[int] = []
    results_lock = threading.Lock()
    barrier = threading.Barrier(N)

    def worker():
        barrier.wait()
        cid = _next_shared_call_id(str(trace))
        with results_lock:
            results.append(cid)

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads: t.start()
    for t in threads: t.join()

    assert len(set(results)) == N, f"duplicates in concurrent allocation: {results}"
    assert all(c >= 101 for c in results), f"got cids below trace max+1: {[c for c in results if c < 101]}"


def test_atlas_reset_atomic(tmp_path, isolated_cache):
    """atlas_reset CLI clears all cache files and backs up the trace."""
    from tools.atlas_reset import reset

    # Set up a fake case dir
    case = tmp_path / "fake-case"
    (case / "analysis").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID**: FAKE-001")
    trace_path = case / "analysis" / "FAKE-001_trace.json"
    trace_path.write_text(json.dumps({"case_id": "FAKE-001", "entries": [
        {"call_id": 1, "type": "tool_call"}, {"call_id": 2, "type": "finding"},
    ]}))
    (case / "analysis" / "dashboard.url").write_text("http://localhost:8765/x")

    # Seed cache state
    with open(isolated_cache["counter"], "w") as f:
        json.dump({"next": 999}, f)
    # Patch the cache paths the reset CLI uses
    with patch("tools.atlas_reset._COUNTER_FILE", isolated_cache["counter"]), \
         patch("tools.atlas_reset._HOOK_STATE_FILE", str(isolated_cache["dir"] / "hook_state.json")), \
         patch("tools.atlas_reset._LOCK_FILE", isolated_cache["lock"]), \
         patch("tools.atlas_reset._CACHE_DIR", str(isolated_cache["dir"])):
        result = reset(str(case))

    assert result["success"] is True
    assert result["case_id"] == "FAKE-001"
    # Counter reset to 1
    with open(isolated_cache["counter"]) as f:
        assert int(json.load(f)["next"]) == 1
    # Trace gone from analysis/
    assert not trace_path.exists()
    # Dashboard URL gone
    assert not (case / "analysis" / "dashboard.url").exists()
    # Backup created
    assert result.get("backup_dir"), "expected a backup dir in result"
    assert os.path.exists(os.path.join(result["backup_dir"], "FAKE-001_trace.json"))


def test_atlas_reset_leaves_other_cases_counters_and_beacon(tmp_path, isolated_cache):
    """Resetting a case removes only its own trace's counter, and keeps a
    beacon that points at another case's live run."""
    import core.execution_log as elog
    from core.execution_log import _counter_file
    from tools.atlas_reset import reset

    cases = {}
    for name, cid in (("case-a", "CASE-A"), ("case-b", "CASE-B")):
        case = tmp_path / name
        (case / "analysis").mkdir(parents=True)
        (case / "CASE.md").write_text(f"**Case ID**: {cid}")
        trace = case / "analysis" / f"{cid}_trace.json"
        trace.write_text(json.dumps({"case_id": cid, "entries": []}))
        counter = _counter_file(str(trace))
        os.makedirs(os.path.dirname(counter), exist_ok=True)
        with open(counter, "w") as f:
            json.dump({"next": 40}, f)
        cases[name] = (case, trace, counter)
    with open(elog._SESSION_FILE, "w") as f:
        json.dump({"case_id": "CASE-B", "path": str(cases["case-b"][1])}, f)

    with patch("tools.atlas_reset._COUNTER_FILE", isolated_cache["counter"]), \
         patch("tools.atlas_reset._HOOK_STATE_FILE", str(isolated_cache["dir"] / "hook_state.json")), \
         patch("tools.atlas_reset._LOCK_FILE", isolated_cache["lock"]), \
         patch("tools.atlas_reset._CACHE_DIR", str(isolated_cache["dir"])):
        result = reset(str(cases["case-a"][0]))

    assert result["success"] is True
    assert not os.path.exists(cases["case-a"][2])
    assert os.path.exists(cases["case-b"][2])
    assert os.path.exists(elog._SESSION_FILE)

    # A beacon into the case being reset goes.
    with open(elog._SESSION_FILE, "w") as f:
        json.dump({"case_id": "CASE-B", "path": str(cases["case-b"][1])}, f)
    with patch("tools.atlas_reset._COUNTER_FILE", isolated_cache["counter"]), \
         patch("tools.atlas_reset._LOCK_FILE", isolated_cache["lock"]), \
         patch("tools.atlas_reset._CACHE_DIR", str(isolated_cache["dir"])):
        reset(str(cases["case-b"][0]))
    assert not os.path.exists(elog._SESSION_FILE)


def test_a_beacon_without_a_path_counts_as_unreadable(tmp_path):
    import core.execution_log as elog
    with open(elog._SESSION_FILE, "w") as f:
        json.dump({"case_id": "X"}, f)
    assert elog.drop_beacon_if_under(str(tmp_path / "some-case")) == (True, "")
    assert not os.path.exists(elog._SESSION_FILE)


def test_atlas_reset_refuses_when_mount_under_case(tmp_path):
    """reset() must not move/rmtree a case tree with a live mount under it —
    same hazard clear_case_run guards against."""
    from tools.atlas_reset import reset

    case = tmp_path / "fake-case"
    (case / "analysis").mkdir(parents=True)
    trace = case / "analysis" / "FAKE-001_trace.json"
    trace.write_text(json.dumps({"case_id": "FAKE-001", "entries": []}))
    base = os.path.realpath(str(case))

    proc = tmp_path / "proc_mounts"
    proc.write_text(f"/dev/loop0 {base}/mnt/dc01 ntfs ro 0 0\n", encoding="utf-8")

    # umount keeps failing → mount stays → reset must refuse and touch nothing
    with patch("core.mounts._PROC_MOUNTS", str(proc)), \
         patch("core.executor.run",
               return_value={"success": False, "stderr": "target is busy"}):
        result = reset(str(case))

    assert result["success"] is False
    assert f"{base}/mnt/dc01" in result["mounts_remaining"]
    assert trace.exists()          # tree untouched — nothing moved or deleted


# Reset and the case's run lock.


@pytest.fixture
def reset_cache(isolated_cache, monkeypatch):
    """The reset tool's own cache paths, in the same tmp dir."""
    monkeypatch.setattr("tools.atlas_reset._CACHE_DIR", str(isolated_cache["dir"]))
    monkeypatch.setattr("tools.atlas_reset._LOCK_FILE", isolated_cache["lock"])
    monkeypatch.setattr("tools.atlas_reset._COUNTER_FILE", isolated_cache["counter"])
    monkeypatch.setattr("tools.atlas_reset._HOOK_STATE_FILE",
                        str(isolated_cache["dir"] / "hook_state.json"))
    return isolated_cache


_NO_MOUNTS = {"remaining": [], "unmounted": []}


def _reset_case(root, name="CASE-A"):
    """A synthetic case root with a trace and one exported file."""
    case = root / name
    (case / "analysis").mkdir(parents=True)
    (case / "exports").mkdir()
    (case / "CASE.md").write_text(f"**Case ID**: {name}")
    trace = case / "analysis" / f"{name}_trace.json"
    trace.write_text(json.dumps({"case_id": name, "entries": []}))
    (case / "exports" / "listing.csv").write_text("name\nexample.txt\n")
    return case, trace


def _foreign_lock(case):
    """The case's run lock through a descriptor run_lock does not know: to
    run_lock it is another process's."""
    import fcntl
    (case / ".atlas").mkdir(exist_ok=True)
    fd = os.open(str(case / ".atlas" / "run.lock"), os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def _lock_is_taken(case) -> bool:
    """Whether a fresh descriptor on the case's lock file is refused the lock."""
    import fcntl
    path = case / ".atlas" / "run.lock"
    if not path.exists():
        return False
    fd = os.open(str(path), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    finally:
        os.close(fd)
    return False


def test_reset_is_refused_while_another_process_holds_the_run_lock(tmp_path, reset_cache, capsys):
    """A live run holds the case's run lock: a reset then unmounts nothing,
    moves nothing and deletes nothing, and says how to get past it."""
    from tools.atlas_reset import main, reset
    case, trace = _reset_case(tmp_path)
    other = _foreign_lock(case)
    try:
        with patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS) as unmount:
            result = reset(str(case), purge_outputs=True, no_backup=True)
            code = main(["--case-dir", str(case), "--purge-outputs", "--no-backup"])
    finally:
        os.close(other)
    assert result["success"] is False and result.get("gate") == "run_lock"
    assert str(case / ".atlas" / "run.lock") in result["error"]
    assert "stop that run or wait for it to end" in result["error"]
    assert code == 1 and "run.lock" in capsys.readouterr().err
    unmount.assert_not_called()
    assert trace.exists() and (case / "exports" / "listing.csv").exists()
    assert not (case / ".trace-backups").exists()


def test_reset_holds_the_run_lock_until_its_last_write(tmp_path, reset_cache):
    """The reset holds the case's run lock while it works, so a run started
    meanwhile ends at its own acquire, and it gives the lock back on every
    way out: the normal end, the mount refusal and a failed counter write."""
    from core import mounts, run_lock
    from tools.atlas_reset import reset
    case, _trace = _reset_case(tmp_path)
    seen = {}
    real_unmount = mounts.unmount_all_under

    def unmount(path, *args, **kwargs):
        seen["held"] = run_lock.held_here(case)
        seen["taken"] = _lock_is_taken(case)
        return real_unmount(path, *args, **kwargs)

    with patch("core.mounts.unmount_all_under", side_effect=unmount):
        assert reset(str(case))["success"] is True
    assert seen == {"held": True, "taken": True}
    assert not run_lock.held_here(case) and not run_lock.is_locked(case)

    with patch("core.mounts.unmount_all_under",
               return_value={"remaining": [str(case / "mnt" / "dc01")], "unmounted": []}):
        refused = reset(str(case))
    assert refused["success"] is False and refused["mounts_remaining"]
    assert not run_lock.held_here(case) and not run_lock.is_locked(case)

    real_replace = os.replace

    def replace(src, dst, *args, **kwargs):
        if str(dst) == reset_cache["counter"]:
            raise OSError("no space left on device")
        return real_replace(src, dst, *args, **kwargs)

    with patch("tools.atlas_reset.os.replace", side_effect=replace):
        failed = reset(str(case))
    assert failed["success"] is False and "counter reset failed" in failed["error"]
    assert not run_lock.held_here(case) and not run_lock.is_locked(case)


def test_reset_from_the_lock_holder_keeps_that_lock(tmp_path, reset_cache):
    """Guard of the held_here branch, not a check of the refusal (it passes
    on a reset that never looks at the lock): a reset called by the process
    that holds the case's run lock runs, and that lock is still held after."""
    from core import run_lock
    from tools.atlas_reset import reset
    case, trace = _reset_case(tmp_path)
    fd = run_lock.acquire(case)
    try:
        assert reset(str(case))["success"] is True
        assert not trace.exists()
        assert run_lock.held_here(case) and _lock_is_taken(case)
    finally:
        run_lock.release(fd)


def test_reset_refuses_a_folder_that_is_no_case_root(tmp_path, reset_cache):
    """A folder with no .atlas/, evidence/ or analysis/ is no case, a parent
    of several cases that holds none of the three included. The refusal
    leaves no .atlas/ behind, which alone would make the folder a case root
    the next time; a parent that does carry one passes this check and is
    covered by the lock check of the folders below it."""
    from tools.atlas_reset import main, reset
    cases = tmp_path / "cases"
    case, trace = _reset_case(cases)
    plain = tmp_path / "plain"
    (plain / "reports").mkdir(parents=True)
    report = plain / "reports" / "report.md"
    report.write_text("# Report\n")
    with patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS) as unmount:
        for folder in (plain, cases):
            result = reset(str(folder), purge_outputs=True, no_backup=True)
            assert result["success"] is False and result.get("gate") == "case_root"
            assert str(folder) in result["error"] and "analysis/" in result["error"]
            assert not (folder / ".atlas").exists()
        assert main(["--case-dir", str(plain)]) == 1
    unmount.assert_not_called()
    assert report.exists()
    assert trace.exists() and (case / "exports" / "listing.csv").exists()


def test_reset_keeps_quarantined_exports_while_a_handling_stop_stands(tmp_path, reset_cache):
    """While a handling stop stands, exports/ is the human examiner's:
    --purge-outputs would move it out of the quarantined folder or delete it
    and is refused; a reset that leaves exports/ alone still runs."""
    from core import handling_stop, run_lock
    from tools.atlas_reset import reset
    case, trace = _reset_case(tmp_path)
    handling_stop.assert_stop(case, "csam", "C0001", frame="subject")
    for no_backup in (False, True):
        result = reset(str(case), purge_outputs=True, no_backup=no_backup)
        assert result["success"] is False and result.get("gate") == "handling_stop"
        assert str(case / handling_stop.STOP_FILE) in result["error"]
        assert "without --purge-outputs" in result["error"]
    assert trace.exists() and (case / "exports" / "listing.csv").exists()
    assert not (case / ".trace-backups").exists()
    assert not run_lock.is_locked(case)

    assert reset(str(case))["success"] is True
    assert not trace.exists() and (case / "exports" / "listing.csv").exists()
    assert handling_stop.state(case)


def test_reset_refuses_when_the_run_lock_cannot_be_opened(tmp_path, reset_cache):
    """A lock file that cannot be opened leaves a live run undecided: the
    reset touches nothing and names the file and the error."""
    from tools.atlas_reset import reset
    case, trace = _reset_case(tmp_path)
    with patch("core.run_lock.acquire", side_effect=PermissionError(13, "Permission denied")), \
         patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS) as unmount:
        result = reset(str(case), purge_outputs=True, no_backup=True)
    assert result["success"] is False and result.get("gate") == "run_lock"
    assert str(case / ".atlas" / "run.lock") in result["error"]
    assert "Permission denied" in result["error"]
    unmount.assert_not_called()
    assert trace.exists() and (case / "exports" / "listing.csv").exists()


def _mirror(root, real, name="CASE-A-OUT"):
    """An --output-dir mirror of ``real``: a full case folder whose marker
    names the real case."""
    from core import handling_stop
    mirror, trace = _reset_case(root, name)
    (mirror / ".atlas").mkdir()
    (mirror / ".atlas" / handling_stop.MIRROR_MARKER).write_text(
        json.dumps({"real_case": str(real)}), encoding="utf-8")
    return mirror, trace


def test_reset_of_a_mirror_takes_its_own_and_the_real_cases_run_lock(tmp_path, reset_cache):
    """A mirror is a full case folder: a run started on it holds its own run
    lock, a run of the real case with --output-dir holds the real case's. A
    reset of the mirror is refused while another process holds either, names
    the lock that was held, and holds both while it works and neither after."""
    from core import run_lock
    from tools.atlas_reset import reset
    real, _real_trace = _reset_case(tmp_path, "CASE-A")
    mirror, trace = _mirror(tmp_path, real)
    for held in (real, mirror):
        other = _foreign_lock(held)
        try:
            with patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS) as unmount:
                result = reset(str(mirror))
        finally:
            os.close(other)
        assert result["success"] is False and result.get("gate") == "run_lock"
        assert str(held / ".atlas" / "run.lock") in result["error"]
        unmount.assert_not_called()
        assert trace.exists()
        for folder in (real, mirror):
            assert not run_lock.held_here(folder) and not run_lock.is_locked(folder)

    seen = {}

    def unmount_seen(path, *args, **kwargs):
        seen["taken"] = (_lock_is_taken(real), _lock_is_taken(mirror))
        return _NO_MOUNTS

    with patch("core.mounts.unmount_all_under", side_effect=unmount_seen):
        assert reset(str(mirror))["success"] is True
    assert seen["taken"] == (True, True)
    assert not trace.exists()
    for folder in (real, mirror):
        assert not run_lock.held_here(folder) and not run_lock.is_locked(folder)

    # Guard of the real lock's own held_here skip (it passes on a reset that
    # never takes the mirror's lock): the holder of the real case's lock, an
    # --output-dir run, resets its mirror and still holds that lock after.
    fd = run_lock.acquire(real)
    try:
        assert reset(str(mirror))["success"] is True
        assert run_lock.held_here(real) and _lock_is_taken(real)
        assert not run_lock.held_here(mirror) and not _lock_is_taken(mirror)
    finally:
        run_lock.release(fd)


def test_reset_of_a_mirror_reads_the_real_cases_handling_stop(tmp_path, reset_cache):
    """A stop is copied from a mirror to its real case, never back, so one
    asserted in the real case later is not in the mirror, whose exports came
    from the same evidence. The purge of the mirror is refused on it and
    names the folder that holds the stop file; a reset that leaves exports/
    alone still runs."""
    from core import handling_stop, run_lock
    from tools.atlas_reset import reset
    real, _real_trace = _reset_case(tmp_path, "CASE-A")
    mirror, trace = _mirror(tmp_path, real)
    handling_stop.assert_stop(real, "csam", "C0001", frame="subject")
    assert not handling_stop.state(mirror)
    for no_backup in (False, True):
        result = reset(str(mirror), purge_outputs=True, no_backup=no_backup)
        assert result["success"] is False and result.get("gate") == "handling_stop"
        assert str(real / handling_stop.STOP_FILE) in result["error"]
        assert "without --purge-outputs" in result["error"]
    assert trace.exists() and (mirror / "exports" / "listing.csv").exists()
    assert not (mirror / ".trace-backups").exists()
    assert not run_lock.is_locked(real) and not run_lock.is_locked(mirror)

    assert reset(str(mirror))["success"] is True
    assert not trace.exists() and (mirror / "exports" / "listing.csv").exists()
    assert handling_stop.state(real)


def test_reset_is_refused_while_a_case_folder_below_has_a_live_run(tmp_path, reset_cache):
    """A folder that holds cases and carries .atlas/ passes as a case root,
    and the reset's unmount reaches every case under it: the reset is refused
    while another process holds the run lock of a folder directly below, and
    names that lock."""
    from core import run_lock
    from tools.atlas_reset import reset
    cases = tmp_path / "cases"
    case, trace = _reset_case(cases)
    (cases / ".atlas").mkdir()
    other = _foreign_lock(case)
    try:
        with patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS) as unmount:
            result = reset(str(cases), purge_outputs=True, no_backup=True)
    finally:
        os.close(other)
    assert result["success"] is False and result.get("gate") == "run_lock"
    assert str(case / ".atlas" / "run.lock") in result["error"]
    unmount.assert_not_called()
    assert trace.exists() and not run_lock.is_locked(cases)

    # Control: with no run below, the folder is reset as the case root it
    # passes for.
    with patch("core.mounts.unmount_all_under", return_value=_NO_MOUNTS):
        assert reset(str(cases))["success"] is True
    assert trace.exists()

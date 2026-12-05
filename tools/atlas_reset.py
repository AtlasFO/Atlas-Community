"""Atomic reset of Atlas cache + case trace state.

This is the only sanctioned way to "start over" a Atlas investigation. Manual
editing of ~/.cache/atlas/call_id.counter or session.json can leave the counter
out of sync with the trace, which (after the F1 fix in core/execution_log.py)
is now self-healing but logs a noisy WARN — better to reset cleanly.

Usage:
    python -m tools.atlas_reset --case-dir ~/cases/example-case
    python -m tools.atlas_reset --case-dir ~/cases/example-case --keep-trace
    python -m tools.atlas_reset --case-dir ~/cases/example-case --purge-outputs

What it does (under the shared fcntl lock so no in-flight write races):
    1. Backs up the active trace JSON + dashboard.url to
       <case_dir>/.trace-backups/<timestamp>/  (unless --no-backup).
       With --purge-outputs, the full contents of analysis/, exports/, and
       reports/ are moved into the backup instead.
    2. Removes <case_dir>/analysis/<CASE>_trace.json (unless --keep-trace)
    3. Removes <case_dir>/analysis/dashboard.url
    4. Clears ~/.cache/atlas/session.json when it points into this case
       (another case's live run keeps its beacon)
    5. Clears ~/.cache/atlas/hook_state.json
    6. Removes this trace's call-id counter under ~/.cache/atlas/counters/
       (every other trace keeps its own) and resets the legacy
       ~/.cache/atlas/call_id.counter, used only without a trace path, to
       {"next": 1}
    7. Preserves ~/.cache/atlas/hash_cache.json (evidence-hash memoisation,
       no investigative state)

Refused with nothing changed: a folder that is no case root, a case whose
run lock another process holds (a live run or another reset; for an
--output-dir mirror its own lock and that of the case it stands for; a
folder directly below with a live run), and --purge-outputs while a handling
stop stands in the case or, for a mirror, in the case it stands for. The
reset holds the case's run lock, for a mirror both, while it works.

Exit code is 0 on success, 1 on any error (so it's safe to chain in scripts).
"""
from __future__ import annotations
import argparse
import datetime
import fcntl
import json
import os
import shutil
import sys
from pathlib import Path

_CACHE_DIR = os.path.expanduser("~/.cache/atlas")
_LOCK_FILE = os.path.join(_CACHE_DIR, "hook.lock")
_COUNTER_FILE = os.path.join(_CACHE_DIR, "call_id.counter")
_HOOK_STATE_FILE = os.path.join(_CACHE_DIR, "hook_state.json")
_OUTPUT_DIRS = ("analysis", "exports", "reports")


def _detect_case_id(case_dir: str) -> str | None:
    """Best-effort case_id detection from the case brief.

    Case briefs are dual-read: CASE.md (current) or CLAUDE.md (legacy)."""
    from core.paths import parse_case_id_from_text
    md = next((p for p in (os.path.join(case_dir, "CASE.md"),
                           os.path.join(case_dir, "CLAUDE.md"))
               if os.path.exists(p)), None)
    if md is None:
        return None
    try:
        with open(md) as f:
            text = f.read(8192)
    except OSError:
        return None
    return parse_case_id_from_text(text)


def _find_trace_path(case_dir: str, case_id: str | None) -> str | None:
    analysis = os.path.join(case_dir, "analysis")
    if not os.path.isdir(analysis):
        return None
    if case_id:
        candidate = os.path.join(analysis, f"{case_id}_trace.json")
        if os.path.exists(candidate):
            return candidate
    # Fallback: any *_trace.json file directly under analysis/
    for name in sorted(os.listdir(analysis)):
        if name.endswith("_trace.json"):
            return os.path.join(analysis, name)
    return None


def _backup(case_dir: str, trace_path: str | None) -> str | None:
    """Move trace + dashboard.url into a timestamped backup directory.
    Returns the backup dir path, or None if there was nothing to back up."""
    if not trace_path or not os.path.exists(trace_path):
        # Still back up dashboard.url if it exists alone
        dash = os.path.join(case_dir, "analysis", "dashboard.url")
        if not os.path.exists(dash):
            return None
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = os.path.join(case_dir, ".trace-backups", ts)
    os.makedirs(backup_dir, exist_ok=True)
    moved = []
    if trace_path and os.path.exists(trace_path):
        dst = os.path.join(backup_dir, os.path.basename(trace_path))
        shutil.move(trace_path, dst)
        moved.append(os.path.basename(trace_path))
    dash = os.path.join(case_dir, "analysis", "dashboard.url")
    if os.path.exists(dash):
        shutil.move(dash, os.path.join(backup_dir, "dashboard.url"))
        moved.append("dashboard.url")
    if not moved:
        # Nothing was actually moved — clean up the empty dir
        try:
            os.rmdir(backup_dir)
        except OSError:
            pass
        return None
    return backup_dir


def _purge_outputs(case_dir: str, no_backup: bool) -> tuple[str | None, list[str]]:
    """Move (or delete) the contents of analysis/, exports/, reports/.

    Returns (backup_dir_path_or_None, actions). The case-level .trace-backups/
    directory lives outside these and is never touched."""
    actions: list[str] = []
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = os.path.join(case_dir, ".trace-backups", ts) if not no_backup else None
    any_moved = False

    for sub in _OUTPUT_DIRS:
        src_dir = os.path.join(case_dir, sub)
        if not os.path.isdir(src_dir):
            continue
        entries = os.listdir(src_dir)
        if not entries:
            continue
        if backup_dir:
            dest_sub = os.path.join(backup_dir, sub)
            os.makedirs(dest_sub, exist_ok=True)
            for name in entries:
                shutil.move(os.path.join(src_dir, name), os.path.join(dest_sub, name))
            any_moved = True
            actions.append(f"backed up + cleared {sub}/ ({len(entries)} entries)")
        else:
            for name in entries:
                p = os.path.join(src_dir, name)
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p)
                else:
                    os.remove(p)
            actions.append(f"deleted {len(entries)} entries from {sub}/")

    if backup_dir and not any_moved:
        try:
            os.rmdir(backup_dir)
        except OSError:
            pass
        backup_dir = None

    return backup_dir, actions


def reset(case_dir: str, keep_trace: bool = False, no_backup: bool = False,
          purge_outputs: bool = False) -> dict:
    """Perform the reset. Returns a result dict with what was done.

    A refusal carries ``gate`` and has changed nothing: ``case_root`` (the
    folder is no case), ``run_lock`` (a run or another reset of the case, of
    the case a mirror stands for or of a folder directly below is live, or a
    lock file cannot be opened) and ``handling_stop`` (--purge-outputs while
    exports/ is quarantined). The case's run lock, for a mirror also the real
    case's, is held from the check to the last write, so a run started
    meanwhile ends at its own acquire instead of running over a half-cleared
    case. A caller that holds a lock itself keeps it."""
    case_dir = os.path.abspath(os.path.expanduser(case_dir))
    if not os.path.isdir(case_dir):
        return {"success": False, "error": f"case_dir not a directory: {case_dir}"}

    from core import handling_stop, run_lock
    from core.claim_graph import _looks_like_case_root

    def refused(gate: str, error: str) -> dict:
        return {"success": False, "case_dir": case_dir, "gate": gate, "error": error}

    # Checked before a lock is taken: taking it creates .atlas/, which alone
    # makes a folder a case root. A parent of several cases that holds none
    # of the three ends here. One that carries .atlas/, which any lock taken
    # on it leaves behind, passes, and the check of the folders below covers
    # it.
    if not _looks_like_case_root(case_dir):
        return refused("case_root",
                       f"Refusing to reset: {case_dir} does not look like a case root (a case root "
                       "holds .atlas/, evidence/ or analysis/). Pass the case folder itself.")

    # The folder's own lock and, for an --output-dir mirror, the real case's
    # (handling_stop.clear_targets): a run started on the mirror holds the
    # first, a run of the real case with --output-dir the second. Each is
    # taken unless this process holds it already.
    targets = handling_stop.clear_targets(case_dir)
    fds: list[int] = []
    try:
        for target in targets:
            if run_lock.held_here(target):
                continue
            run_lock_file = run_lock.lock_file(target)
            whose = str(target) if target is targets[0] else f"{target} (the case this output folder mirrors)"
            try:
                fds.append(run_lock.acquire(target))
            except run_lock.RunLockedError:
                return refused("run_lock",
                               f"Refusing to reset: another process holds the run lock {run_lock_file}, so a "
                               f"run or another reset of {whose} is in progress: stop that run or wait for it "
                               "to end, then reset again.")
            except OSError as e:
                return refused("run_lock",
                               f"Refusing to reset: the run lock {run_lock_file} cannot be opened ({e}), so a "
                               f"live run of {whose} cannot be ruled out. Make that file writable for this "
                               "user, then reset again.")
        # The unmount reaches every folder under this one, whose runs hold
        # locks of their own. Limit: a probe of the folders directly below,
        # not a held lock, so a run that starts there after this line, and a
        # case nested deeper, are not seen.
        below = run_lock.held_below(case_dir)
        if below is not None:
            return refused("run_lock",
                           f"Refusing to reset: another process holds the run lock {run_lock.lock_file(below)}, "
                           f"so a run of {below}, a case folder under {case_dir}, is in progress, and the reset "
                           f"unmounts everything under {case_dir}: stop that run or wait for it to end, then "
                           "reset again.")
        # Read under the locks: a run asserts a stop while it holds its lock,
        # so none can appear between this check and the purge. A stop of the
        # real case counts for its mirror: it is never copied into the mirror.
        found = handling_stop.standing_stop(case_dir) if purge_outputs else None
        if found:
            folder, stop = found
            stop_file = folder / handling_stop.STOP_FILE
            where = (f"{stop_file}" if folder == targets[0] else
                     f"{stop_file}, in the case this output folder mirrors, whose evidence these exports came from")
            return refused("handling_stop",
                           f"Refusing to purge outputs: a handling stop for {stop.get('class')} material "
                           f"stands since {stop.get('asserted_at')} ({where}), and exports/ is quarantined for "
                           "the human examiner. A reset without --purge-outputs still runs; the purge runs "
                           f"once the examiner has lifted the stop by removing {stop_file}.")
        return _reset_locked(case_dir, keep_trace, no_backup, purge_outputs)
    finally:
        for fd in fds:
            run_lock.release(fd)


def _reset_locked(case_dir: str, keep_trace: bool, no_backup: bool, purge_outputs: bool) -> dict:
    """The reset itself, from the unmount to the counters. The caller holds
    the case's run lock."""
    # Never move/rmtree a case tree with a live forensic mount under it (same
    # hazard as clear_case_run): unmount innermost-first, refuse if any survive.
    from core import mounts
    _m = mounts.unmount_all_under(case_dir)
    if _m["remaining"]:
        return {
            "success": False,
            "case_dir": case_dir,
            "error": "Refusing to reset: filesystem(s) still mounted under the "
                     "case dir — unmount them first: "
                     + ", ".join(_m["remaining"]),
            "mounts_remaining": _m["remaining"],
            "unmounted": _m["unmounted"],
        }

    case_id = _detect_case_id(case_dir)
    trace_path = _find_trace_path(case_dir, case_id)
    actions: list[str] = []
    result: dict[str, object] = {
        "success": True,
        "case_dir": case_dir,
        "case_id": case_id,
        "actions": actions,
    }

    os.makedirs(_CACHE_DIR, exist_ok=True)
    lock_fp = open(_LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX)

        # 1. Backup + remove case outputs
        backup_dir = None
        if purge_outputs:
            if keep_trace:
                actions.append(
                    "WARN: --keep-trace ignored because --purge-outputs sweeps analysis/")
            backup_dir, purge_actions = _purge_outputs(case_dir, no_backup=no_backup)
            actions.extend(purge_actions)
            if backup_dir:
                result["backup_dir"] = backup_dir
        else:
            if not no_backup and not keep_trace:
                backup_dir = _backup(case_dir, trace_path)
                if backup_dir:
                    actions.append(f"backed up to {backup_dir}")
                    result["backup_dir"] = backup_dir

            # 2-3. Remove trace + dashboard.url (already moved by _backup if it ran)
            if not keep_trace:
                for p in (trace_path, os.path.join(case_dir, "analysis", "dashboard.url")):
                    if p and os.path.exists(p):
                        try:
                            os.remove(p)
                            actions.append(f"removed {os.path.basename(p)}")
                        except OSError as e:
                            actions.append(f"WARN: failed to remove {p}: {e}")

        # 4-5. Cache files cleared
        from core.execution_log import _counter_file, drop_beacon_if_under
        dropped, err = drop_beacon_if_under(case_dir)
        if dropped:
            actions.append("cleared session.json")
        elif err:
            actions.append(f"WARN: failed to clear session.json: {err}")
        if os.path.exists(_HOOK_STATE_FILE):
            try:
                os.remove(_HOOK_STATE_FILE)
                actions.append("cleared hook_state.json")
            except OSError as e:
                actions.append(f"WARN: failed to clear hook_state.json: {e}")

        # 6. Counter reset: this trace's counter goes; every other trace keeps
        # its own. The legacy single file restarts at 1 (atomic via temp file
        # + rename).
        own = trace_path or (os.path.join(case_dir, "analysis", f"{case_id}_trace.json")
                             if case_id else None)
        if own and os.path.exists(_counter_file(own)):
            try:
                os.remove(_counter_file(own))
                actions.append("removed this trace's call-id counter")
            except OSError as e:
                actions.append(f"WARN: failed to remove the call-id counter: {e}")
        tmp = _COUNTER_FILE + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump({"next": 1}, f)
            os.replace(tmp, _COUNTER_FILE)
            actions.append("reset call_id.counter to {\"next\": 1}")
        except OSError as e:
            try:
                os.remove(tmp)
            except OSError:
                pass
            result["success"] = False
            result["error"] = f"counter reset failed: {e}"
            return result

        # 7. hash_cache.json preserved (intentional — it's just memoisation)
        actions.append("preserved hash_cache.json (evidence-hash memoisation only)")

    finally:
        try:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_fp.close()

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Atomic reset of Atlas cache + case trace.",
    )
    parser.add_argument("--case-dir", required=True,
                        help="Path to the case directory (e.g. ~/cases/example-case)")
    parser.add_argument("--keep-trace", action="store_true",
                        help="Don't delete the trace JSON. Cache files still get cleared.")
    parser.add_argument("--no-backup", action="store_true",
                        help="Don't back up the trace before deleting it.")
    parser.add_argument("--purge-outputs", action="store_true",
                        help="Also clear analysis/, exports/, and reports/. "
                             "Backed up into the same .trace-backups/<ts>/ tree "
                             "unless --no-backup is set.")
    args = parser.parse_args(argv)

    result = reset(args.case_dir, keep_trace=args.keep_trace,
                   no_backup=args.no_backup, purge_outputs=args.purge_outputs)
    if not result["success"]:
        print(f"ERROR: {result.get('error')}", file=sys.stderr)
        return 1
    print(f"Reset complete for {result['case_dir']} (case_id={result.get('case_id')})")
    for action in result["actions"]:
        print(f"  · {action}")
    if result.get("backup_dir"):
        print(f"\nBackup available at: {result['backup_dir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

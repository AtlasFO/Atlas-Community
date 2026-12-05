"""The report a stopped run still owes, written from the case directory alone.

Building the whole report before writing a single byte is fragile: a
projection with one live model call per narrative section, each under a long
timeout, comes before the first write. A run that dies anywhere inside that
window leaves ``reports/`` empty although every finding a deterministic report
needs is already on disk.

So the deterministic report is written FIRST, with no network at all, and the
narrative projection is only ever an upgrade over a file that already exists.
Nothing here needs a live agent, which is what lets the same function run as
``atlas write-report`` once the run's own process is gone.

The exit report is deliberately *not* an official deliverable: its filename
and its recorded source stay disjoint from the ones ``Agent._report_written``
accepts, so a run that stopped early can never read as a finished one.
"""

from __future__ import annotations

import json
import os
import re
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# The analyst's own deliverable: the report tools write these filenames and
# record these sources.
# The loop's own close-out after the report gate passed writes the same
# projection the tools write; it is the case's deliverable, not an exit
# fallback.
CLOSE_OUT_SOURCE = "close_out"
OFFICIAL_SOURCES = frozenset({
    "write_final_report",
    "write_projected_final_report",
    "misc_write_final_report",
    "misc_write_projected_final_report",
    CLOSE_OUT_SOURCE,
})
OFFICIAL_NAMES = ("estate_report.md", "final_report.md", "report.md")
OFFICIAL_NAME_PREFIXES = ("estate_report", "final_report")
_OFFICIAL_SUFFIXES = (".md", ".html", ".pdf", ".txt")

# What the exit path records instead. Disjoint from the sets above by
# construction — an exit report that passed as an official one would turn
# every killed run into an apparently-complete one.
EXIT_SOURCE_ASSEMBLED = "auto_assembled_on_exit"
EXIT_SOURCE_PROJECTED = "projected_on_exit"
EXIT_SOURCE_PROJECTED_FALLBACKS = "projected_on_exit_with_fallbacks"
EXIT_SOURCES = frozenset({EXIT_SOURCE_ASSEMBLED, EXIT_SOURCE_PROJECTED,
                          EXIT_SOURCE_PROJECTED_FALLBACKS})

# Manifest stages, in the order a report passes through them.
STAGE_DETERMINISTIC = "deterministic"
STAGE_UPGRADING = "upgrading"
STAGE_COMPLETE = "complete"
STAGE_UPGRADE_FAILED = "upgrade_failed"
# The report is older than findings recorded after it and was not projected
# again (written by hand, or the ending allowed no model call).
STAGE_STALE = "stale"
# The deliverables that are a projection of the recorded findings, so a
# projection again over the same path loses nothing the analyst wrote.
PROJECTED_SOURCES = frozenset({"write_projected_final_report", "misc_write_projected_final_report",
                               CLOSE_OUT_SOURCE})


def exit_report_path(case_dir: str | os.PathLike) -> Path:
    """Where the exit report goes — a case-id filename, never an official one."""
    from core.paths import detect_case_id
    root = Path(case_dir)
    case_id = detect_case_id(root) or "CASE"
    return root / "reports" / f"{case_id}_investigation_report.md"


def case_report_path(case_dir: str | os.PathLike, asked_scope: str = "") -> Path:
    """The case report's one name: reports/estate_report.md when the case
    has more than one host (core.evidence_links.case_host_labels: the
    operator's table, or the hosts its evidence folders give), else
    reports/<case>_investigation_report.md. A case whose hosts are not
    known (no table, no evidence folder or disk image to give one) follows
    the scope asked for (``asked_scope`` "estate" or not). The report tool
    and the close-out write the case's report here whatever name was asked
    for; the exit report keeps its own name (exit_report_path)."""
    root = Path(case_dir)
    try:
        from core.evidence_links import case_host_labels
        labels = case_host_labels(root)
    except Exception:  # noqa: BLE001
        labels = []
    several = len(labels) > 1 if labels else asked_scope == "estate"
    return root / "reports" / "estate_report.md" if several else exit_report_path(root)


def is_host_deliverable(path: str | os.PathLike, case_dir: str | os.PathLike | None) -> bool:
    """Whether a report path names one host's report rather than the case's."""
    try:
        from core.claim_graph import infer_report_scope
        return infer_report_scope(str(path), case_dir).get("scope") == "host"
    except Exception:  # noqa: BLE001
        return False

def _in_snapshot(path: str | os.PathLike, case_dir: str | os.PathLike) -> bool:
    """Whether a recorded deliverable sits in a frozen report pack
    (core.report_snapshots.is_snapshot_path)."""
    from core.report_snapshots import is_snapshot_path
    return is_snapshot_path(path, case_dir)


def official_report_exists(case_dir: str | os.PathLike) -> bool:
    """Whether an official analyst deliverable is on disk for this case.

    The case-directory half of ``Agent._report_written`` (the other half is
    the run's own tool statistics, which only a live agent has): a projection
    deliverable recorded under an official source, or an official report
    filename with more than a stub in it.
    """
    root = Path(case_dir)
    try:
        from core.report_projection import load_manifest
        man = load_manifest(root) or {}
        path = str(man.get("last_assembled_path") or "")
        if str(man.get("last_deliverable_source") or "") in OFFICIAL_SOURCES and path:
            p = Path(path)
            # A per-host report is one deliverable of several, never the
            # case's report: a run that had written one host's report and
            # still owed the estate's was read as complete, and nothing
            # asked it for the report it still owed.
            # Nor is a frozen snapshot's copy the working report: the
            # recorded path follows its file into initial_report/ or
            # rerun_NNNN/, and a run after that owes its own report, as the
            # scan of reports/ below already reads it.
            if (p.is_file() and p.stat().st_size > 64
                    and not is_host_deliverable(path, root)
                    and not _in_snapshot(path, root)):
                return True
    except Exception:  # noqa: BLE001
        pass
    try:
        reports = root / "reports"
        if not reports.is_dir():
            return False
        for p in reports.iterdir():
            if not p.is_file() or p.suffix.lower() not in _OFFICIAL_SUFFIXES:
                continue
            name = p.name.lower()
            if name in OFFICIAL_NAMES or name.startswith(OFFICIAL_NAME_PREFIXES):
                if p.stat().st_size > 64:
                    return True
    except Exception:  # noqa: BLE001
        pass
    return False


def write_exit_report(case_dir: str | os.PathLike, reason: str, *,
                      allow_llm: bool, agent=None,
                      force: bool = False) -> dict[str, Any]:
    """Write the deterministic report now; upgrade it to the narrative one
    only when ``allow_llm``, and only over a file that is already on disk.

    ``agent`` is optional — when a live agent is available its own tool
    statistics also count as "a report exists", but nothing here needs one.

    Every ending passes here, so this is also where the trace copy in
    reports/ is taken again (export_case_trace): after the last report
    write and the addons, whatever the report's outcome was.
    """
    try:
        return _exit_report(case_dir, reason, allow_llm=allow_llm, agent=agent, force=force)
    finally:
        export_case_trace(case_dir)


def export_case_trace(case_dir: str | os.PathLike) -> None:
    """The copy of the case's trace beside the reports,
    reports/<case id>_trace.json and .md, written again from the trace as
    it stands (execution_log.case_trace_copy). The model takes that copy
    once, in its close-out; every stage after it adds entries (the finish
    call, a report projected again, the answers composed at a stop), and a
    run that ends without the close-out never takes it. So the ending
    takes it: whether or not a report was written or is stale, and whether
    or not the model exported. A case with no trace entry gets no file.

    Each file goes through _atomic_write, so a write that fails or is
    interrupted leaves the previous copy whole, and its temp file is
    dot-prefixed. Best effort, never raises: a second stop arriving during
    the copy is caught too, since the ending still has its status to
    write. Known limit: a kill that cannot be caught (SIGKILL after the
    stop's grace period) leaves the previous copy, whole, without the
    entries recorded since."""
    try:
        from core.execution_log import _render_entries, case_trace_copy
        data = case_trace_copy(case_dir)
        if not data:
            return
        reports = Path(case_dir) / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        name = f"{data['case_id']}_trace"
        _atomic_write(reports / f"{name}.json", json.dumps(data, indent=2))
        _atomic_write(reports / f"{name}.md", _render_entries(data["case_id"], data["entries"]))
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001 - the ending goes on
        print(f"atlas: the trace copy in reports/ was not written again ({e!r})", file=sys.stderr)


def _exit_report(case_dir: str | os.PathLike, reason: str, *,
                 allow_llm: bool, agent=None, force: bool = False) -> dict[str, Any]:
    """write_exit_report's report: the floor, then the upgrade. First, on
    every branch, the projected host reports that fell behind the state are
    projected again (_refresh_host_reports): whether or not the case has its
    report yet, and whichever deliverable was written last."""
    root = Path(case_dir)
    reason = str(reason or "ended")
    _refresh_host_reports(root, reason, allow_llm=allow_llm)
    if not force and _report_already_written(root, agent):
        # Every ending passes here: a report findings came after is
        # projected again in place (refresh_stale_report).
        return (refresh_stale_report(root, reason, allow_llm=allow_llm)
                or {"written": False, "skipped": "official_report_exists"})

    # What the floor owes without a model: the next steps that rest on what
    # is still open, and the indicator files its Indicators section points
    # at, both written before it is assembled, as the close-out does.
    from core.report_projection import report_inputs_at_render
    if not report_inputs_at_render():   # else the render prepares them
        _derive_next_steps(root)
        _write_indicator_files(root)
    out = exit_report_path(root)
    out.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(out, _with_gate_issues(_with_banner(_deterministic_report(root), reason,
                                                      narrative=False), root))
    record_report_stage(root, STAGE_DETERMINISTIC, reason, path=out,
                        source=EXIT_SOURCE_ASSEMBLED)
    result: dict[str, Any] = {
        "written": True, "path": str(out), "source": EXIT_SOURCE_ASSEMBLED,
        "stage": STAGE_DETERMINISTIC, "findings": _finding_count(root),
        "upgraded": False,
    }

    if allow_llm:
        record_report_stage(root, STAGE_UPGRADING, reason)
        try:
            from core.investigation_state import project_report_from_state
            proj = project_report_from_state(
                root, regenerate_stale=True, force_regenerate_all=False,
                output_path=str(out))
            md = (proj.get("markdown") or "") if proj.get("success") else ""
            if not md.strip():
                raise RuntimeError(str(proj.get("error")
                                       or "the projection produced no text"))
            source = (EXIT_SOURCE_PROJECTED_FALLBACKS
                      if ((proj.get("regenerate") or {}).get("fallbacks") or [])
                      else EXIT_SOURCE_PROJECTED)
            _atomic_write(out, _with_gate_issues(_with_banner(md, reason, narrative=True), root))
            record_report_stage(root, STAGE_COMPLETE, reason, path=out,
                                source=source)
            result.update(source=source, stage=STAGE_COMPLETE, upgraded=True)
        except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001
            # The floor is already on disk; a failed upgrade changes nothing
            # about the file, only what the manifest says about it.
            record_report_stage(root, STAGE_UPGRADE_FAILED, reason)
            result["stage"] = STAGE_UPGRADE_FAILED
            result["upgrade_error"] = str(e)
            print(f"atlas: exit-time projection failed ({e}); keeping the "
                  "report assembled from the findings", file=sys.stderr)

    _run_report_addons(root, out)
    return result


# What a projected report shows beside the findings: the claims and the
# questions' answers and limitations, which a task update records.
# By command prefix, so a claim tool that only reads (a listing)
# counts too; that refresh re-renders and regenerates only stale sections.
_REPORTED_CALLS = ("<py>:claim_", "<py>:misc_update_investigation_task",
                   "<py>:misc_supersede_investigation_task")


def class_state_digest(case_dir) -> str:
    """A digest of the ledger's class states (id, state, kind): what the
    report's evidence section was rendered from, kept in the manifest at
    assembly, so a read or a leave after the report makes it stale."""
    import hashlib
    try:
        from core.coverage_ledger import load_ledger
        classes = load_ledger(case_dir).get("classes") or {}
    except Exception:  # noqa: BLE001
        return ""
    blob = "|".join(f"{cid}:{c.get('state')}:{c.get('reason_kind')}" for cid, c in sorted(classes.items())
                    if isinstance(c, dict))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16] if blob else ""


def state_digest(case_dir) -> str:
    """A digest of what a report is projected from beside the class states:
    every node of the claim graph (the beliefs and the plan's rows) and the
    task store. Read after the report's inputs are prepared, it also moves
    for a plan row code derived at an ending, which no trace entry names."""
    import hashlib
    try:
        from core.claim_graph import load_graph
        from core.investigation_tasks import load_tasks
        blob = json.dumps([load_graph(case_dir).get("nodes") or {}, load_tasks(case_dir).get("tasks") or []],
                          sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        return ""
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def stamp_deliverable(case_dir: str | os.PathLike, path: str | os.PathLike, source: str,
                      content: str = "", *, stale: str = "", not_projected: str = "") -> None:
    """Record one deliverable under its own file name in the manifest
    (``deliverables``): when it was written and by which source, the sha256
    of its text, and the digests of the state it was projected from
    (class_state_digest, state_digest). The manifest's last_assembled_*
    fields name one report, the case's; what a host report was written from
    is kept here, so an ending can tell that it fell behind
    (_stale_host_reports) without the case report's stage saying anything
    about it. ``stale`` names why the file is not the state's projection
    although it was just stamped (written without the model, a section the
    model did not write, a projection again that failed): a stamp that says
    so is projected again at the next ending. With ``stale`` and no
    ``content`` only that word is set on the existing stamp, and beside it
    ``not_projected``: the ending that tried to project the file again and
    what held it off, so the cause in ``stale`` is not lost to the attempt."""
    import hashlib
    try:
        from core.report_projection import load_manifest, save_manifest
        man = load_manifest(case_dir) or {}
        stamps = man.setdefault("deliverables", {})
        name = Path(path).name
        if stale and not content:
            if name not in stamps:
                return
            stamps[name].update(stale=stale[:300], not_projected=not_projected[:300])
        else:
            stamps[name] = {
                "path": str(path), "source": source,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "content_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest() if content else "",
                "class_state_digest": class_state_digest(case_dir), "state_digest": state_digest(case_dir),
                **({"stale": stale[:300]} if stale else {})}
        save_manifest(case_dir, man)
    except Exception as e:  # noqa: BLE001 - the report itself is written
        print(f"atlas: could not stamp the deliverable {path}: {e}", file=sys.stderr)


# A stamp's mark that an addon wrote into the report after the write
# (restamp_content): a projection again runs the addons for that file too.
STAMP_ADDON_TEXT = "addon_text"
_NOT_CURRENT = re.compile(r"^> \*\*Not (?:current|written in full)\.\*\* .*\n\n?", re.M)
# The cause a stamp names when the state moved after the report.
_STATE_MOVED = "the recorded state changed after it was written"


def _sha256(text: str | bytes) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8") if isinstance(text, str) else text).hexdigest()


def restamp_content(case_dir: str | os.PathLike, path: str | os.PathLike, before: str | bytes,
                    after: str | bytes, *, mark: str = "") -> bool:
    """Keep a deliverable's stamp in step with a change Atlas's own code
    made to the file after it was stamped (an addon's section put into the
    written report, the not-current note): when the stamp holds the hash of
    ``before`` it takes ``after``'s, and ``mark`` is set on it. The source,
    the time and the state's digests stay: the projection is the same one.
    Without this the file no longer holds the stamped text, reads as
    changed by a person and is never projected again. A file that did not
    hold the stamped text before the change keeps its stamp. True when the
    stamp moved."""
    try:
        from core.report_projection import load_manifest, save_manifest
        man = load_manifest(case_dir) or {}
        st = (man.get("deliverables") or {}).get(Path(path).name)
        if not isinstance(st, dict) or st.get("content_sha256") != _sha256(before):
            return False
        st["content_sha256"] = _sha256(after)
        if mark:
            st[mark] = True
        save_manifest(case_dir, man)
        return True
    except Exception as e:  # noqa: BLE001 - the file is written; an ending then names it as changed
        print(f"atlas: could not stamp the change of {path}: {e}", file=sys.stderr)
        return False


@contextmanager
def addon_writes_followed(case_dir: str | os.PathLike | None):
    """Run addon code as the body and keep the stamps in step with what it
    writes into the reports: each stamped deliverable that holds its
    stamped text before the body and another text after it takes that
    text's hash and the mark STAMP_ADDON_TEXT (restamp_content). Every
    addon hook runs inside this (core.plugins.dispatch_event, the
    after-tool-call middleware of core.addons.sdk), so an addon that puts a
    section into a report has nothing to tell core, and one that would
    never tell cannot make the report read as changed by a person. A file
    that did not hold its stamped text before the body is not followed.
    Limit: the writer is told by the time of the write, so a change someone
    else makes to such a file while the hooks run is taken for the addon's.
    Raises nothing of its own."""
    own: dict[Path, bytes] = {}
    try:
        if case_dir:
            from core.report_projection import load_manifest
            for st in ((load_manifest(case_dir) or {}).get("deliverables") or {}).values():
                path = Path(str((st or {}).get("path") or ""))
                if (isinstance(st, dict) and st.get("content_sha256") and path.is_file()
                        and not _in_snapshot(str(path), case_dir)):
                    data = path.read_bytes()
                    if _sha256(data) == st["content_sha256"]:
                        own[path] = data
    except Exception:  # noqa: BLE001 - nothing is followed; an ending then names the file as changed
        own = {}
    try:
        yield
    finally:
        for path, before in own.items():
            try:
                after = path.read_bytes()
            except OSError:
                continue
            if after != before:
                restamp_content(case_dir, path, before, after, mark=STAMP_ADDON_TEXT)


def _stale_host_reports(root: Path, *, prepared: bool = False) -> list[tuple[Path, dict, str, bool]]:
    """The stamped host reports that are not the state's projection, each
    with its stamp, with what keeps a projection from replacing it ("" for
    a file that still holds the very text a projected source stamped, else
    the reason) and with whether the state moved after it: its digests are
    no longer the state's. A report whose digests still are the state's is
    listed for its stamp's stale word alone (a section the model did not
    write): nothing was recorded after it. One the analyst wrote
    (write_final_report) and one whose text is no longer the stamped one
    are never written over, a projection would lose what a person wrote;
    they are listed so the ending says they are behind. A host file with
    no stamp is not known and never listed. The digests are compared after
    the report's inputs are prepared (``prepared``: the caller did), read
    once for all stamps. A manifest file that cannot be read raises:
    load_manifest hands back an empty one for it, which would read as
    nothing behind."""
    from core.report_projection import load_manifest, manifest_path
    if manifest_path(root).is_file():
        json.loads(manifest_path(root).read_text(encoding="utf-8"))
    known: list[tuple[Path, dict, str]] = []
    for st in ((load_manifest(root) or {}).get("deliverables") or {}).values():
        path = Path(str((st or {}).get("path") or ""))
        if not (isinstance(st, dict) and path.is_file() and is_host_deliverable(path, root)
                and not _in_snapshot(str(path), root)):
            continue
        held = ""
        if st.get("source") not in PROJECTED_SOURCES:
            held = "written by the analyst"
        else:
            try:
                if _sha256(path.read_bytes()) != st.get("content_sha256"):
                    held = "its text was changed after it was written"
            except OSError as e:
                held = f"it could not be read ({e})"
        known.append((path, st, held))
    if not known:
        return []
    if not prepared:
        _prepare_inputs(root)
    now = (class_state_digest(root), state_digest(root))
    rows = [(path, st, held, (st.get("class_state_digest"), st.get("state_digest")) != now)
            for path, st, held in known]
    return [row for row in rows if row[1].get("stale") or row[3]]


def _refresh_host_reports(root: Path, reason: str, *, allow_llm: bool,
                          prepared: bool = False) -> dict[str, Any]:
    """Project again, in place, each projected host report that is not the
    state's projection (_stale_host_reports): {"written": the paths
    written, "behind": {path: what is said of each one that stays as it
    is}}. A report is replaced only by a projection the model wrote in
    full. With no model call at this ending, a section left to the recorded
    text, a projection that failed, or a file a projection must not write
    over, the file on disk stands and is marked (_mark_behind), so the next
    ending tries again and no report stays behind unsaid. An interrupt ends
    the pass: the reports not yet written are marked without a further
    model call and the interrupt is raised again, so the caller stops too
    and the run's record says it was stopped. A report counts as written
    once its projection is on disk: an interrupt in its stamp or in the
    addons does not mark it. A close-out's note is kept, and the addons run
    for a report whose stamp says they wrote into it (STAMP_ADDON_TEXT), so
    it stays the deliverable its first write was. The case report's stage
    and its last_assembled_* fields are the case report's and are not
    touched."""
    written: list[str] = []
    behind: dict[str, str] = {}
    try:
        stale = _stale_host_reports(root, prepared=prepared)
    except Exception as e:  # noqa: BLE001 - the reports on disk stand
        why = f"the host reports were not checked against the recorded state ({e!r})"
        print(f"atlas: {why}", file=sys.stderr)
        return {"written": written, "behind": {str(root / "reports"): why}}
    stopped = ""
    for path, st, held, moved in stale:
        source = str(st.get("source") or "")
        why = held or stopped or ("" if allow_llm else "no model call at this ending")
        md = ""
        if not why:
            try:
                md, fallbacks = _projection(root, path)
                if fallbacks:
                    raise RuntimeError(f"{len(fallbacks)} section(s) not written by the model")
                note = re.search(r"^> \*\*Closed out by Atlas \(.*$", path.read_text(encoding="utf-8"), re.M)
                md = _with_note(md, note.group(0) + "\n\n") if note else md
                _atomic_write(path, md)
            except KeyboardInterrupt:
                why = stopped = "interrupted"
            except Exception as e:  # noqa: BLE001 - the report on disk stands
                why = str(e) or type(e).__name__
        if why:
            behind[str(path)] = _mark_behind(root, path, st, reason, why, moved=moved, own=not held)
            print(f"atlas: the host report {path.name} is {behind[str(path)]}", file=sys.stderr)
            continue
        written.append(str(path))
        marked = bool(st.get(STAMP_ADDON_TEXT))
        try:
            _trace_report_write(path)
            _stamp_projected(root, path, source, md, marked)
        except KeyboardInterrupt:  # the file is the projection: it is not left without its stamp
            stopped = "interrupted"
            _stamp_projected(root, path, source, md, marked)
        if marked and not stopped:
            try:
                _run_report_addons(root, path)
            except KeyboardInterrupt:  # written and stamped; what an addon wrote so far is followed
                stopped = "interrupted"
    if written:
        print(f"atlas: projected {len(written)} host report(s) again: the recorded state moved after them, "
              "or the model had not written them in full", file=sys.stderr)
    if stopped:
        raise KeyboardInterrupt
    return {"written": written, "behind": behind}


def _stamp_projected(root: Path, path: Path, source: str, md: str, marked: bool) -> None:
    """The stamp of a host report just projected again. The addons' mark
    is kept across it (``marked``): an addon run that fails or is cut
    leaves the report without its section, and the next projection runs
    the addons for it again."""
    stamp_deliverable(root, path, source, md)
    if marked:
        restamp_content(root, path, md, md, mark=STAMP_ADDON_TEXT)


def _mark_behind(root: Path, path: Path, st: dict, reason: str, why: str, *, moved: bool, own: bool) -> str:
    """Record that a host report is not the state's projection and was not
    projected again, and return what is said of it. Its stamp keeps the
    cause in ``stale``: the one it already names, and that the state moved
    after the report (``moved``); this ending and what held the projection
    off go beside it (``not_projected``). The next ending and
    host_reports_behind read both. When the file still holds the text
    Atlas wrote (``own``) a note under its title says the same and is
    replaced by the next projection: that the state changed after the
    report, or, when nothing was recorded after it, that the model did not
    write all of it. A file someone else wrote into keeps its bytes."""
    first = str(st.get("stale") or "")
    moved = moved or _STATE_MOVED in first
    cause = first if _STATE_MOVED in first else "; ".join(c for c in (first, _STATE_MOVED if moved else "") if c)
    stamp_deliverable(root, path, str(st.get("source") or ""), stale=cause, not_projected=f"{reason}: {why}")
    why = " ".join(why.split())[:160]
    if own:
        try:
            text = path.read_text(encoding="utf-8")
            new = _with_note(_NOT_CURRENT.sub("", text, count=1), (
                "> **Not current.** The recorded findings, steps or answers changed after this host report "
                f"was written, and it was not written again ({why}).\n\n" if moved else
                "> **Not written in full.** The model did not write every section of this host report "
                f"({first}). Nothing was recorded after it, and it was not written again ({why}).\n\n"))
            if new != text:
                _atomic_write(path, new)
                restamp_content(root, path, text, new)
        except OSError as e:
            print(f"atlas: could not note in {path.name} that it is not current ({e})", file=sys.stderr)
    return (f"behind the recorded state, not projected again ({why})" if moved else
            f"not written in full ({first}), not projected again ({why})")


def host_reports_behind(case_dir: str | os.PathLike) -> dict[str, str]:
    """{file name: why} for each host report on disk whose stamp says
    stale: the cause (the recorded state moved after it, or the model did
    not write all of it) and, when an ending tried to project it again,
    that ending and what held it off. What a run's status record says of
    them; {} when the manifest cannot be read."""
    try:
        from core.report_projection import load_manifest
        stamps = (load_manifest(case_dir) or {}).get("deliverables") or {}
        return {name: str(st["stale"]) + (f"; not projected again ({st['not_projected']})"
                                          if st.get("not_projected") else "")
                for name, st in stamps.items()
                if isinstance(st, dict) and st.get("stale") and Path(str(st.get("path") or "")).is_file()
                and is_host_deliverable(str(st.get("path")), case_dir)
                and not _in_snapshot(str(st.get("path")), case_dir)}
    except Exception:  # noqa: BLE001
        return {}


def _records_after(root: Path, at: str) -> int:
    """How many findings, claim calls and task updates the case's trace
    recorded after ``at``."""
    try:
        when = datetime.fromisoformat(str(at))
        from core.execution_log import trace_entries
        n = 0
        for e in trace_entries(root) or []:
            if e.get("ts") and (e.get("type") == "finding" or (
                    e.get("type") == "tool_call" and e.get("success") is True
                    and str(e.get("cmd") or "").startswith(_REPORTED_CALLS))):
                try:
                    n += datetime.fromisoformat(str(e["ts"])) > when
                except ValueError:
                    continue
        return n
    except Exception:  # noqa: BLE001 - no time to compare: nothing is stale
        return 0


def refresh_stale_report(case_dir: str | os.PathLike, reason: str, *,
                         allow_llm: bool = True) -> dict[str, Any]:
    """The case's official report projected again in place when findings,
    claims or task updates were recorded after it was written: the
    close-out's next steps, indicator files and projection (stale sections
    only) onto the deliverable's own path, so one case report stays, a
    close-out's note kept. {} when the report is current. A report the
    analyst wrote (write_final_report) is never overwritten, nor is a
    narrative report replaced when the ending allows no model call, nor is
    Markdown written over a deliverable of another format (an .html or
    .pdf the record was moved to): then the staleness is recorded in the
    report stage and said on the console. A recorded deliverable inside a
    snapshot folder is history, not the working report: {} and its bytes
    stay.

    Besides the trace and the class states, the report is behind when the
    state it was stamped with (stamp_deliverable, the deliverable's own
    stamp under the source it was recorded with) is no longer the state
    after the report's inputs are prepared: a step's state set from the
    dashboard or a row an ending derived, which no trace entry names. The
    rule the host reports go stale by (_stale_host_reports); those are
    projected again by the ending (_exit_report) before this runs."""
    root = Path(case_dir)
    try:
        from core.report_projection import load_manifest
        man = load_manifest(root) or {}
    except Exception:  # noqa: BLE001
        return {}
    path, at = str(man.get("last_assembled_path") or ""), str(man.get("last_assembled_at") or "")
    source = str(man.get("last_deliverable_source") or "")
    if (not path or not at or source not in OFFICIAL_SOURCES or not Path(path).is_file()
            or is_host_deliverable(path, root) or _in_snapshot(path, root)):
        return {}
    newer = _records_after(root, at)
    moved = class_state_digest(root) != str(man.get("class_state_digest") or "")
    stamp = ((man.get("deliverables") or {}).get(Path(path).name) or {})
    prepared = shifted = False
    if stamp.get("state_digest") and stamp.get("source") == source:
        _prepare_inputs(root)
        prepared = True
        shifted = state_digest(root) != stamp["state_digest"]
    if not newer and not moved and not shifted:
        return {}
    what = " and ".join(part for part in (
        f"{newer} finding(s), claim(s) or task update(s)" if newer else "",
        "the evidence classes' states (a read or a leave)" if moved else "",
        "the recorded steps or tasks" if shifted and not newer else "") if part)
    if Path(path).suffix.lower() != ".md":
        record_report_stage(root, STAGE_STALE, f"{reason}: {what} recorded after the report")
        print(f"atlas: {what} were recorded after {path} was written; it is left as it is "
              "(the projection is Markdown and this file is not)", file=sys.stderr)
        return {}
    if source not in PROJECTED_SOURCES or not allow_llm:
        record_report_stage(root, STAGE_STALE, f"{reason}: {what} recorded after the report")
        print(f"atlas: {what} were recorded after {path} was written; it is left as it is "
              f"({'written by the analyst' if source not in PROJECTED_SOURCES else 'no model call at this ending'})",
              file=sys.stderr)
        return {"written": False, "stale": newer or True, "path": path}
    try:
        if not prepared:
            _prepare_inputs(root)
        md = _projected_report(root, Path(path), allow_llm=True)
        if source == CLOSE_OUT_SOURCE:
            note = re.search(r"^> \*\*Closed out by Atlas \(.*$", Path(path).read_text(encoding="utf-8"), re.M)
            md = _with_note(md, note.group(0) + "\n\n") if note else md
        _atomic_write(Path(path), md)
        _trace_report_write(Path(path))
        stamp_deliverable(root, Path(path), source, md)
        record_report_stage(root, STAGE_COMPLETE, f"{reason}: projected again, {what} after it",
                            path=Path(path), source=source)
        _run_report_addons(root, Path(path))
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001 - the report on disk stands
        record_report_stage(root, STAGE_STALE, f"{reason}: {what} after it; projection failed: {e}"[:300])
        print(f"atlas: the report {path} is older than {what} and could not be projected again ({e})",
              file=sys.stderr)
        return {"written": False, "stale": newer or True, "path": path}
    print(f"atlas: projected {path} again: {what} were recorded after it", file=sys.stderr)
    # "written" stays for the report an ending had to write itself: the
    # callers say "no final report was written" on it.
    return {"written": False, "refreshed": newer or True, "path": path, "source": source, "stage": STAGE_COMPLETE}


def hosts_owed_a_report(case_dir: str | os.PathLike) -> list[str]:
    """Hosts that carry claims and have no host report yet, in the order
    the claim graph names them. Both report name forms count as written."""
    root = Path(case_dir)
    try:
        from core.claim_graph import load_graph
        nodes = list((load_graph(root).get("nodes") or {}).values())
    except Exception:  # noqa: BLE001
        return []
    hosts: list[str] = []
    for n in nodes:
        if not isinstance(n, dict) or (n.get("kind") or n.get("type")) != "claim":
            continue
        h = str(n.get("host") or "").strip()
        if h and h not in hosts:
            hosts.append(h)
    reports = root / "reports"
    if not reports.is_dir():
        return hosts

    def _written(h: str) -> bool:
        if (reports / f"host_{h}_report.md").is_file():
            return True
        return any(p.name.endswith(f"_{h}_report.md") for p in reports.glob("*_report.md"))

    return [h for h in hosts if not _written(h)]


def close_out_reports(case_dir: str | os.PathLike, *, reason: str,
                      verdict: str = "", allow_llm: bool = True) -> dict[str, Any]:
    """Write the case's reports once the report gate has passed: one for
    each host that carries claims and has none yet, each projected host
    report the state moved after (_refresh_host_reports), then the case's
    report (case_report_path: estate_report.md for several hosts), each the
    projection of the recorded findings, with the narrative sections when
    ``allow_llm``. Every file written is stamped (stamp_deliverable); one
    written without the model, or with a section the model did not write,
    is stamped stale. The case's report is written last so the manifest's last
    deliverable is the case's own. Registered
    under CLOSE_OUT_SOURCE, an official source: the projection is the
    report whether the model or the loop asks for it.
    """
    root = Path(case_dir)
    reports = root / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    indicator_files = _prepare_inputs(root)
    targets = [(reports / f"host_{h}_report.md", h) for h in hosts_owed_a_report(root)]
    targets.append((case_report_path(root, "estate"), ""))
    refreshed = _refresh_host_reports(root, reason, allow_llm=allow_llm, prepared=True)
    written: list[str] = refreshed["written"]
    # A host report left behind is said with the reports that failed.
    errors: dict[str, str] = dict(refreshed["behind"])
    for path, _host in targets:
        try:
            md, fallbacks = (_projection(root, path) if allow_llm else (_deterministic_report(root, path), []))
            md = _with_closeout_note(md, reason, verdict)
            _atomic_write(path, md)
            _trace_report_write(path)
            stamp_deliverable(root, path, CLOSE_OUT_SOURCE, md, stale=(
                "" if allow_llm and not fallbacks else
                "written without a model call" if not allow_llm else
                f"{len(fallbacks)} section(s) not written by the model"))
            written.append(str(path))
        except Exception as e:  # noqa: BLE001 - the next report is still written
            errors[str(path)] = str(e)
            print(f"atlas: close-out could not write {path.name} ({e})",
                  file=sys.stderr)
    # The stage, the last deliverable and the addons are the case report's:
    # a close-out that wrote host reports alone leaves them as they were.
    case_path = targets[-1][0]
    if str(case_path) in written:
        record_report_stage(root, STAGE_COMPLETE, reason, path=case_path,
                            source=CLOSE_OUT_SOURCE)
        _run_report_addons(root, case_path)
    return {"written": written, "errors": errors,
            "hosts": [h for _p, h in targets if h], "source": CLOSE_OUT_SOURCE,
            "indicator_files": indicator_files}


def _prepare_inputs(root: Path) -> dict[str, Any]:
    """What a projection reads beside the findings, before it runs: the next
    steps that rest on what is still open, then the indicator list, a
    deliverable of its own the reports point at. Local, no model call."""
    _derive_next_steps(root)
    return _write_indicator_files(root)


def _derive_next_steps(root: Path) -> None:
    """Record the next investigative steps that rest on what is still open,
    before a report reads the plan. Local: no model call."""
    try:
        from core.case_config import get_report_language
        from core.recommendations import derive_next_steps
        derive_next_steps(root, get_report_language(root))
    except Exception as e:  # noqa: BLE001 - the report is written whatever the plan does
        print(f"atlas: could not derive the next steps ({e})", file=sys.stderr)


def _write_indicator_files(root: Path) -> dict[str, Any]:
    """Write reports/<CASE_ID>_iocs.md and .csv from the recorded beliefs.
    Local: no model call."""
    try:
        from core.ioc_catalog import write_indicator_files
        return write_indicator_files(root) or {}
    except Exception as e:  # noqa: BLE001 - the report is written without them
        print(f"atlas: could not write the indicator files ({e})", file=sys.stderr)
        return {}


def _projected_report(root: Path, path: Path, *, allow_llm: bool) -> str:
    """The report for ``path`` (host or estate scope from its name): the
    projection with narrative sections, or the findings-only assembly."""
    if not allow_llm:
        return _deterministic_report(root, path)
    return _projection(root, path)[0]


def _projection(root: Path, path: Path) -> tuple[str, list]:
    """The projection for ``path`` with its narrative sections, and the
    sections the model did not write in full (regenerate_sections'
    ``fallbacks``)."""
    from core.investigation_state import project_report_from_state
    proj = project_report_from_state(
        root, regenerate_stale=True, force_regenerate_all=False,
        output_path=str(path))
    md = (proj.get("markdown") or "") if proj.get("success") else ""
    if not md.strip():
        raise RuntimeError(str(proj.get("error") or "the projection produced no text"))
    return md, list((proj.get("regenerate") or {}).get("fallbacks") or [])


def _with_closeout_note(markdown: str, reason: str, verdict: str) -> str:
    limited = bool(re.search(r"budget wrap-up|DOCUMENTED_LIMITATIONS \([1-9]",
                             verdict or ""))
    note = (
        f"> **Closed out by Atlas ({reason}).** reason.pre_report_check "
        "returned READY_TO_REPORT: true and the reports were written from "
        "the recorded findings."
        + (" Blocking issues that could not be resolved are documented as "
           "limitations." if limited else "")
        + "\n\n"
    )
    return _with_note(markdown, note)


def _with_note(markdown: str, note: str) -> str:
    """``note`` after the report's first paragraph, its title."""
    head, sep, tail = (markdown or "").partition("\n\n")
    return f"{head}{sep}{note}{tail}" if sep else note + (markdown or "")


def _trace_report_write(path: Path) -> None:
    """A tool_call entry for the write, so the trace shows the report the
    way it shows one the tools wrote."""
    try:
        from core.execution_log import log
        log.record_tool_call(cmd=f"<py>:close_out_report {path}", success=True,
                             truncated=False, retries=0, exit_code=0)
    except Exception:  # noqa: BLE001 - an unconfigured log loses only the entry
        pass

def record_report_stage(case_dir: str | os.PathLike, stage: str, reason: str,
                        *, path: Path | None = None, source: str = "") -> None:
    """Record how far report generation got, where it survives the process.

    ``upgrading`` is written *before* the narrative attempt on purpose: a
    process killed during generation leaves that value behind, and a stale
    ``upgrading`` on a case with no live run is how a died-mid-generation
    report is told apart from a finished one.

    A stage is a fact about one file, named in ``report_stage_path``: the
    file written now (``path``), else the deliverable the manifest names
    at this moment, so the stage never stays on an earlier file. A reader
    showing another file shows no stage (dashboard report_stage).
    """
    try:
        from core.report_projection import load_manifest, save_manifest
        man = load_manifest(case_dir) or {}
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        man["report_stage"] = stage
        man["report_stage_at"] = now
        man["report_stage_reason"] = reason
        if path is not None:
            man["last_assembled_at"] = now
            man["last_assembled_path"] = str(path)
            man["last_assembled_format"] = "markdown"
        man["report_stage_path"] = str(man.get("last_assembled_path") or "")
        if source:
            man["last_deliverable_source"] = source
        save_manifest(case_dir, man)
    except Exception as e:  # noqa: BLE001 - the report itself is written
        print(f"atlas: could not record the report stage: {e}", file=sys.stderr)


# ── internals ───────────────────────────────────────────────────────────────

def _report_already_written(case_dir: Path, agent) -> bool:
    if agent is not None:
        try:
            return bool(agent._report_written())
        except Exception:  # noqa: BLE001 - a half-dead agent still gets a report
            pass
    return official_report_exists(case_dir)


def _deterministic_report(case_dir: Path, path: Path | None = None) -> str:
    """The findings-only report, built without a single network call.

    Runs through the same Layer-4 degraded-exit policy the report tool uses,
    so the Timeline-unavailable notice and the limitation bullets are in the
    document a reader opens, not only in the manifest. A ``path`` that names
    a host report (infer_report_scope) gets that host's report, its lead
    and its slice; any other, and none, the case's.
    """
    from core.investigation_exit import (
        degraded_report_decision, inject_degraded_sections,
    )
    from core.report_assemble import (
        assemble_client_report, attack_timeline_readiness,
    )
    scope: dict[str, str] = {}              # the case's: the assembler's defaults
    if path is not None:
        from core.claim_graph import infer_report_scope
        inferred = infer_report_scope(str(path), case_dir)
        if inferred.get("scope") == "host" and inferred.get("host"):
            scope = {"report_scope": "host", "report_host": inferred["host"]}
    try:
        md = assemble_client_report(case_dir, compose=False, **scope)
    except Exception as e:  # noqa: BLE001
        print(f"atlas: assembling the findings failed ({e})", file=sys.stderr)
        md = ""
    try:
        ready = attack_timeline_readiness(case_dir, **scope)
    except Exception as e:  # noqa: BLE001
        ready = {"ok": False, "finding_count": 1 if md.strip() else 0,
                 "error": f"Attack Timeline readiness could not be evaluated: {e}"}
    decision = degraded_report_decision(ready)
    if decision.get("action") != "degraded_write":
        return md
    # With no findings at all the assembled skeleton reads more finished than
    # the case is; the decision's partial stub says plainly what happened,
    # and keeps the answers composed for the questions (a stop composes them
    # before this write), which are the case's answers whatever was promoted.
    if decision.get("minimal_body"):
        return inject_degraded_sections(decision["minimal_body"] + _composed_answers(case_dir, md), decision)
    return inject_degraded_sections(md, decision)


def _composed_answers(case_dir: Path, md: str) -> str:
    """The assembled report's answers section, when that assembly used a
    composed answer (core.report_assemble's answers stats: composed or
    cached); "" otherwise, so a stub never carries scaffold answers."""
    try:
        import json as _json
        from core.case_config import get_report_language
        from core.report_i18n import t
        from core.report_projection import projection_dir
        stats = _json.loads((projection_dir(case_dir) / "answers.json").read_text(encoding="utf-8"))
        if not int(stats.get("composed") or 0) + int(stats.get("cached") or 0):
            return ""
        title = t("answers", get_report_language(case_dir))
    except Exception:  # noqa: BLE001 - no stats, no section: the stub stands
        return ""
    m = re.search(r"^## " + re.escape(title) + r"[ \t]*\n(.*?)(?=^## |\Z)", md or "", re.MULTILINE | re.DOTALL)
    return f"## {title}\n{m.group(1).rstrip()}\n\n" if m and m.group(1).strip() else ""


def _with_gate_issues(markdown: str, root: Path) -> str:
    """The limitations code states (investigation_exit.open_limit_lines)
    not already in the report, as bullets under its Limitations section,
    or a new one."""
    from core.investigation_exit import open_limit_lines
    missing = [line for line in open_limit_lines(root) if line not in (markdown or "")]
    if not missing:
        return markdown
    bullets = "".join(f"- {line}\n" for line in missing)
    m = re.search(r"^##\s+Limitations\b[^\n]*\n+", markdown or "", re.MULTILINE | re.IGNORECASE)
    if m:
        return markdown[:m.end()] + bullets + "\n" + markdown[m.end():]
    return (markdown or "").rstrip() + "\n\n## Limitations\n\n" + bullets


def _with_banner(markdown: str, reason: str, *, narrative: bool) -> str:
    banner = (
        f"> **Written at run end ({reason}).** The investigation stopped "
        "before the analyst closed the case; this report is the projection "
        "of the findings recorded up to that point"
        + ("" if narrative else " without the narrative sections")
        + ".\n\n"
    )
    head, sep, tail = (markdown or "").partition("\n\n")
    return f"{head}{sep}{banner}{tail}" if sep else banner + (markdown or "")


def _atomic_write(path: Path, text: str) -> None:
    """Same-directory temp file + os.replace: a reader never sees half a
    report, and a process killed mid-write leaves the previous one intact.
    The dot prefix keeps a leftover temp out of the deliverable listings."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _finding_count(case_dir: Path) -> int:
    try:
        from core.claim_graph import load_graph
        nodes = (load_graph(case_dir).get("nodes") or {}).values()
        return sum(1 for x in nodes
                   if isinstance(x, dict) and x.get("kind") == "claim"
                   and x.get("status") not in ("superseded", "withdrawn"))
    except Exception:  # noqa: BLE001
        return 0


def _run_report_addons(case_dir: Path, out: Path) -> None:
    """A report written here is still a report: the addons that produce
    something alongside a report run for it too, or this path quietly
    delivers less than the tool path does."""
    try:
        from core.plugins import dispatch_event
        outcomes = dispatch_event("report_finalized", case_dir=str(case_dir),
                                  report_path=str(out))
    except Exception as exc:  # noqa: BLE001 - the report itself is written
        print(f"atlas: report addons did not run: {exc!r}", file=sys.stderr)
        return
    for o in outcomes:
        if o.get("status") == "ok":
            r = o.get("result") or {}
            print(f"atlas: addon {o['addon']} wrote "
                  f"{r.get('path') or 'its artifact'}", file=sys.stderr)
        elif o.get("status") == "disabled":
            print(f"atlas: addon {o['addon']} is disabled — no "
                  f"{o['event']} artifact", file=sys.stderr)
        else:
            print(f"atlas: addon {o.get('addon')} failed on "
                  f"{o.get('event')}: {o.get('error')}", file=sys.stderr)

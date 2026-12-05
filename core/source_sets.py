"""Evidence arrives in sets — answering from part of one is unsound.

Log rotations, chunked exports and per-host copies of the same artifact are
*series*: ``2024-05-01.log`` through ``2024-05-08.log`` is one week of
firewall traffic, not eight unrelated files. An analyst who reads two of
them and concludes "no external destinations appear in the firewall logs"
has not examined the firewall logs; they have examined a quarter of them.

The claim such a partial read produces (that the logs held only management
traffic and showed no exfiltration) is recorded UNCONFIRMED and then marks
the data-exfiltration question *answered*.

Partial coverage of a series is more dangerous than no coverage: no
coverage is visibly a gap, while partial coverage looks like the work was
done. This module makes that asymmetry explicit.

Series are discovered structurally, not from a list of known log names: a
set is files sharing a directory whose names match once their varying run
of digits is masked out. That generalises to rotations, numbered chunks,
dated exports and per-host duplicates without naming any of them.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

# A series needs enough members that "some of them" is a real claim about
# coverage. Two files that differ by a digit are usually a pair, not a set.
MIN_SERIES_MEMBERS = 3

# Directories whose contents are Atlas's own output, not source evidence.
_SKIP_DIRS = frozenset({"tool-output", ".atlas", "reports", "exports"})

_DIGITS_RE = re.compile(r"\d+")

# Segments of one split image (.E01/.E02…, .Ex01, .L01, .S01) are consumed
# together by whatever opens the first segment: one evidence unit, not a
# set of files to be read one by one.
_SEGMENT_EXT_RE = re.compile(r"\.(e|ex|l|lx|s)\d{2,}$", re.I)


def series_key(rel_path: str) -> Optional[tuple[str, str]]:
    """``(directory, masked name)`` identifying the series a file belongs to.

    The mask replaces every run of digits with ``#``, so ``2024-05-01.log``
    and ``2024-05-08.log`` share the key ``#-#-#.log`` while
    ``firewall.log`` and ``dns.log`` do not collide.
    """
    norm = str(rel_path or "").replace("\\", "/").strip("/")
    if not norm:
        return None
    parts = norm.split("/")
    if any(p in _SKIP_DIRS for p in parts):
        return None
    directory = "/".join(parts[:-1])
    name = parts[-1]
    if _SEGMENT_EXT_RE.search(name):
        return None  # a split image's segments are one unit, not a series
    if not _DIGITS_RE.search(name):
        return None  # nothing varies — not a member of a numbered series
    return directory, _DIGITS_RE.sub("#", name)


def group_series(
    rel_paths: Iterable[str],
    *,
    min_members: int = MIN_SERIES_MEMBERS,
) -> dict[tuple[str, str], list[str]]:
    """Group paths into series, dropping anything too small to be one."""
    groups: dict[tuple[str, str], list[str]] = {}
    for rel in rel_paths:
        key = series_key(rel)
        if key is None:
            continue
        groups.setdefault(key, []).append(str(rel))
    return {k: sorted(v) for k, v in groups.items() if len(v) >= min_members}


class SeriesScan(NamedTuple):
    """One scan of the case's series. ``series``: {(directory, pattern):
    {"directory", "pattern", "total", "examined", "unexamined", "read",
    "unread", "members"}} for every series the walk found, the whole and the
    untouched ones too; ``examined`` is the check's word (series_states),
    ``read`` the read a read item closes by.
    ``walked``: the directories the walk yielded a file of; a directory not
    among them was not seen (a link that does not resolve, a mount that is
    off-line), so the absence of its series says nothing. ``cut``: the walk
    left directories out at its file bound, and then no absence says
    anything."""
    series: dict[tuple[str, str], dict[str, Any]]
    walked: frozenset
    cut: bool


# A scan per case and trace version, for a caller that asks several times
# while the trace stands (the work order's settle: every finish reader and
# each report of a build). A small dict cleared when full.
_SCAN_MEMO: dict[tuple, Optional[SeriesScan]] = {}


def _scan_key(root: Path, calls: list[dict], min_members: int) -> tuple:
    """What a scan depends on besides the files: the trace's entries (id,
    revision, outcome, time), the state of each background job a call
    handed its read to (a job ends with no new entry, and a call's read is
    the job's outcome: core.coverage_ledger.resolved_entry), and the mount
    plan and catalog a call's read set is resolved with."""
    import hashlib
    from core.coverage_ledger import _JOB_RECORD_RE, _job_record

    def _job(e: dict) -> str:
        m = _JOB_RECORD_RE.match(str(e.get("cmd") or ""))
        job_id = m.group(1) if m else str(e.get("deferred_to_job") or "")
        record = _job_record(root, job_id) if job_id else None
        return record[0] if record else ""
    sig = hashlib.sha1("\x1f".join(
        f"{e.get('call_id')}|{e.get('_rev')}|{e.get('success')}|{e.get('ts')}|{_job(e)}"
        for e in calls).encode("utf-8", "replace")).hexdigest()
    stamps: tuple = ()
    from core.evidence_catalog import catalog_path
    from core.mount_plan import mount_plan_path
    for path in (mount_plan_path(root), catalog_path(root)):
        try:
            stamps += (os.stat(path).st_mtime_ns,)
        except OSError:
            stamps += (0,)
    return (os.path.realpath(root), min_members, sig, stamps)


# A count's tables resolved, per call (id, time, revision) and index
# generation: a glob count names up to 1024 tables, every scan (each trace
# version, and each obligation check) credits every count again, and
# Resolver.name keeps no case file. Keyed by the call, not the dict, so a
# trace read from disk hits too. Limit: a counted copy written again after
# the first scan stays its entry (the count read it before then); the index
# moving drops it. Cleared when full.
_COUNTED: dict[tuple, tuple[frozenset, frozenset]] = {}


def _counted(r, e: dict, case: str, named, void) -> tuple[frozenset, frozenset]:
    """The ids of the tables a count named (no folder), and of those whose
    grouped columns held a value (``void`` names the others)."""
    key = (e.get("call_id"), e.get("ts"), e.get("_rev"), case, r.generation)
    hit = _COUNTED.get(key)
    if hit is None:
        counted: set = set()
        shown: set = set()
        for s in named:
            n = r.name(s)
            if not n.folder:
                counted |= n.ids | n.paths
                if s not in void:
                    shown |= n.ids | n.paths
        if len(_COUNTED) > 4096:
            _COUNTED.clear()
        hit = _COUNTED[key] = (frozenset(counted), frozenset(shown))
    return hit


def _credit_reads(root: Path, calls: list[dict], found: dict[tuple[str, str], tuple[list[str], set, set]]) -> None:
    """Add to each series' members those a call read (series_states), by
    identity: the case file a call's read set holds, and a registered copy
    by the entry it was taken from (a folder of copies names its entries,
    no file). The examined set takes what any content call read; the read
    set only what a call of the family a read item closes by read
    (core.work_order._closes): a search for a term in a file or a listing
    holds the file and read no row of it whole. A count (table_pivot) is
    credited by the tables its result reports it counted (``sources`` in the
    entry's result_meta, core.middleware._result_meta), as a parse is by
    its stamp: examined; read, as its one table's content is, only when it
    counted every row of each (core.work_order.counts_whole)."""
    from core import work_order as W
    from core.coverage_ledger import resolved_entry
    from core.evidence_identity import Resolver
    from core.forensic_citation import own_words_entry
    case = str(root)
    jobs: dict = {}
    credit: set = set()
    strict: set = set()
    with Resolver(root) as r:
        for e in calls:
            # The analyst's own words read nothing, nor does Atlas's intake
            # read; a background job's start stands for the job's outcome.
            if own_words_entry(e) or e.get("intake"):
                continue
            done = resolved_entry(root, e, jobs)
            if done is None or W._outcome(done) != "resolved":
                continue
            call = W._cached_view(e, case, r)
            reads = call["reads"]
            whole = W._closes({"tool": ""}, call)
            processed = reads.get("processed", frozenset())
            content = reads.get("content", frozenset())
            meta = e.get("result_meta") or {}
            named, void = W.counted_sources(meta)
            counted, shown = _counted(r, e, case, named, void) if named else (frozenset(), frozenset())
            full = W.counts_whole(call)
            credit |= content | processed | counted
            # A count that names its tables read those alone (one it left
            # out is in its arguments, not counted); one that names none
            # counted the one table it was given, its content. A table whose
            # grouped columns held no value is examined only: the count is
            # no evidence of its rows (``void`` / ``group_void``).
            strict |= processed | (content if whole or (full and not named and not meta.get("group_void"))
                                   else frozenset()) | (shown if full else frozenset())
            # A folder's files only by a call that would close a read item
            # on the folder, with the whole expansion: a listing, a query
            # that selects rows, a search for a term and a cut expansion
            # read no member.
            if reads.get("folder") and not reads.get("cut") and whole:
                credit |= reads["folder"]
                strict |= reads["folder"]
        if not credit:
            return
        rest: list[str] = []
        for members, examined, read in found.values():
            examined.update(m for m in members if ("file", m) in credit)
            read.update(m for m in members if ("file", m) in strict)
            rest += [m for m in members if m not in examined or m not in read]
        if rest and any(k[0] == "entry" for k in credit):
            entries = r.copy_entries(rest)
            by_copy = {m for m, eid in entries.items() if ("entry", eid) in credit}
            by_read = {m for m, eid in entries.items() if ("entry", eid) in strict}
            for members, examined, read in found.values():
                examined.update(m for m in members if m in by_copy)
                read.update(m for m in members if m in by_read)


def series_states(
    case_dir: str | os.PathLike,
    *,
    min_members: int = MIN_SERIES_MEMBERS,
    memo: bool = False,
) -> Optional[SeriesScan]:
    """Every series of the case with how many of its members were examined
    and read; None when the check cannot say (the walk raised, the trace
    holds no call).

    A member is named by a call's words when its path is in the command or
    the argument head, or its file name is and no other file of the case
    has that name (a name two folders share stands for neither). Words
    count from a call that did not fail (a refused or failed call read
    nothing; a background job's start counts as the job's outcome,
    core.coverage_ledger.resolved_entry) and that is no intake read; of
    the analyst's own words only a leave counts (_leave: a disposition, a
    coverage leave), never a plan, a ruling or a finding.

    A member is examined when words name it, or when a call read it by
    identity (core.evidence_identity.call_reads of a call that ended
    resolved and whole, core.work_order._outcome): a file a content call
    read by name or its parser reported processing, and every file of a
    folder it was pointed at when the call would close a read item on that
    folder (core.work_order._closes) and the folder's expansion was not cut
    at its bound. So a series a folder-wide parse read is whole, and one a
    listing, a filtered query or a search for a term over the folder went
    over is not. The obligation, the nudge and the leave refusal read this.

    A member is read when a leave names it or a call of the family a read
    item closes by read it by identity (_credit_reads): a search for a term
    in the file reads none. A due series item counts this (the work order
    closes an adopted item by a read, never by words).

    ``memo``: answer from the scan kept for this trace version (_scan_key);
    a file added or removed with no call is then seen at the next call.
    """
    root = Path(case_dir)
    try:
        from core.execution_log import is_disposition, trace_entries
        calls = [e for e in trace_entries(root) or () if e.get("type") == "tool_call" or is_disposition(e)]
    except Exception:  # noqa: BLE001
        calls = []
    key = None
    if memo:
        try:
            key = _scan_key(root, calls, min_members)
        except Exception:  # noqa: BLE001
            key = None
        hit = _SCAN_MEMO.get(key, _MISS) if key is not None else _MISS
        if hit is not _MISS:
            return hit
    scan = _scan(root, calls, min_members)
    if key is not None:
        if len(_SCAN_MEMO) > 8:
            _SCAN_MEMO.clear()
        _SCAN_MEMO[key] = scan
    return scan


def _leave(e: dict) -> bool:
    """A call in the analyst's own words that leaves what it names: a
    disposition message, an evidence item left with a reason, a unit marked
    blocked (the tools the nudge and the leave rules name)."""
    cmd = str(e.get("cmd") or "")
    if cmd not in _LEAVE_CMDS:
        return False
    from core.indicators import _parsed_args
    args = _parsed_args(e)[0]
    args = args if isinstance(args, dict) else {}
    if cmd == "<py>:misc_record_agent_message":
        return args.get("disposition") in (True, "true", "True")
    if cmd == "<py>:coverage_set_evidence_disposition":
        return str(args.get("state") or "") == "left"
    return True


# Tool wiring, not analysis: the tools whose call records a leave.
_LEAVE_CMDS = frozenset(("<py>:misc_record_agent_message", "<py>:coverage_set_evidence_disposition",
                         "<py>:coverage_mark_blocked"))
_MISS = object()


def _words(root: Path, calls: list[dict]) -> tuple[str, str]:
    """(what the calls that count named, what the leaves named), lower
    case: series_states' word rule."""
    from core.coverage_ledger import resolved_entry
    from core.execution_log import is_disposition, live_dispositions, searched_head
    from core.forensic_citation import own_words_entry
    said: list[str] = []
    left: list[str] = []
    jobs: dict = {}
    # A disposition a later claim.supersede withdrew leaves nothing.
    live = {id(e) for e in live_dispositions(calls)}
    for e in calls:
        if is_disposition(e):
            if id(e) in live:
                left.append(str(e.get("content") or ""))
            continue
        if e.get("intake"):
            continue
        done = resolved_entry(root, e, jobs)
        if done is None or done.get("success") is False:
            continue
        h = searched_head(e)
        text = " ".join(str(h.get(k) or "") for k in ("cmd", "mcp_tool", "tool", "args"))
        if not own_words_entry(e):
            said.append(text)
        elif _leave(e):
            left.append(text)
    return " ".join(said).lower(), " ".join(left).lower()


def _scan(root: Path, calls: list[dict], min_members: int) -> Optional[SeriesScan]:
    rels: list[str] = []
    walked: set[str] = set()
    names: dict[str, int] = {}
    cut: list = []
    # Shared case-wide scanner, not rglob — rglob does not descend into a
    # symlinked directory, which is how real evidence is attached to a case
    #
    try:
        from core.evidence_catalog import iter_case_files
        for rel, abs_p in iter_case_files(root, ("evidence", "analysis"), cut=cut):
            walked.add(rel.rpartition("/")[0] or ".")
            name = rel.lower().rsplit("/", 1)[-1]
            names[name] = names.get(name, 0) + 1
            try:
                if abs_p.stat().st_size > 0:
                    rels.append(rel)
            except OSError:
                continue
    except Exception:  # noqa: BLE001
        return None
    groups = group_series(rels, min_members=min_members)
    if not groups:
        return SeriesScan({}, frozenset(walked), bool(cut))

    if not calls:
        return None
    try:
        said, left = _words(root, calls)
    except Exception:  # noqa: BLE001
        said, left = "", ""
    asked: dict[tuple[str, str], bool] = {}

    def _named(rel: str, text: str, which: str) -> bool:
        # A path ends with its file name: words that hold the path hold the
        # name, so a name only one file of the case has is asked for alone,
        # once per name; a shared name only with its path.
        low = rel.lower()
        token = low.rsplit("/", 1)[-1]
        if names.get(token, 0) > 1:
            token = low
        hit = asked.get((which, token))
        if hit is None:
            hit = asked[(which, token)] = token in text
        return hit

    found = {}
    for (directory, mask), members in sorted(groups.items()):
        read = {m for m in members if _named(m, left, "left")}
        found[(directory or ".", mask)] = (members, read | {m for m in members if _named(m, said, "said")}, read)
    if any(len(read) < len(members) for members, _examined, read in found.values()):
        try:
            _credit_reads(root, calls, found)
        except Exception:  # noqa: BLE001 - the calls' words still count
            pass
    return SeriesScan({
        key: {"directory": key[0], "pattern": key[1], "total": len(members), "examined": len(examined),
              "unexamined": [m for m in members if m not in examined], "read": len(read),
              "unread": [m for m in members if m not in read], "members": members}
        for key, (members, examined, read) in found.items()}, frozenset(walked), bool(cut))


def partial_series(scan: Optional[SeriesScan], limit: int = 8) -> list[dict[str, Any]]:
    """The series of a scan with some members examined and others not, the
    most unexamined members first, at most ``limit``."""
    if scan is None:
        return []
    out = [s for s in scan.series.values() if 0 < s["examined"] < s["total"]]
    out.sort(key=lambda s: (-len(s["unexamined"]), s["directory"]))
    return out[:limit]


def partially_examined_series(
    case_dir: str | os.PathLike,
    *,
    min_members: int = MIN_SERIES_MEMBERS,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Series where some members were read and others never were
    (series_states).

    Only *partial* coverage is reported. A series nobody touched is an
    ordinary unexamined-evidence gap that the coverage and artifact-value
    obligations already carry; a series that was half read is the case that
    silently masquerades as finished work.
    """
    return [{k: v for k, v in s.items() if k not in ("members", "read", "unread")}
            for s in partial_series(series_states(case_dir, min_members=min_members), limit)]


def format_series_nudge(series: Iterable[dict[str, Any]]) -> str:
    """Tell the model which sets it has only partly read."""
    items = list(series)
    if not items:
        return ""
    lines = [
        "[partial evidence set] You have drawn on some members of these "
        "evidence series and never opened the others. A conclusion from "
        "part of a set is a conclusion about that part only — read the "
        "remaining members, or state why they cannot change the answer in "
        "a disposition (misc.record_agent_message with disposition=True), "
        "not in a finding:",
    ]
    for s in items[:6]:
        lines.append(
            f"- {s['directory']}/{s['pattern']}: {s['examined']} of "
            f"{s['total']} examined")
        for miss in s["unexamined"][:6]:
            lines.append(f"    unexamined: {miss}")
    return "\n".join(lines)

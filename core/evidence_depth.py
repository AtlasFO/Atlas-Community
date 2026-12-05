"""Depth of analysis per host: the tiers of the evidence classes and how
far each class of a host was taken.

A tier is a cost band from evidence properties, never a list of artefacts:
the calls it takes to read the class (one for a reader that takes a folder
or a list of files, one per file for a per-file reader: the reader's own
schema, capability wiring) times the median seconds that reader took in
this run (a default per call where it has not run yet); hard when no
installed reader takes it or every installed reader of it failed on its
item in this run; medium when no channel of the reader table declares its
format at all (nothing can be said to lack). The band edges are this
module's own constants: a cheap class is done in about one call, a medium
one in a few, a hard one needs a long parse, an extraction or a reader
Atlas does not have. The band is fixed when the class is first tiered
(stored on the class unit, never lowered later), so the list shown to a
small model does not reorder as timings arrive; a failure of every
installed reader on the class's item moves it to hard. Yield is apart: the class's artefact-value
score (core.artifact_value, Atlas's public format knowledge) and whether
an open question's scope touches the host; it orders the classes shown,
it never gates anything. A WMI repository or a few ETL files are cheap by
cost; their place in the order comes from their yield, which is where
lesser evidence differs from the quick wins.

How far a class was taken has six values, read off the unit (how): read
(the evidence shows every file of it read), partly (some of its files, a
memory walk without its scan, a sweep), parsed (a parser wrote its rows
and none was looked at), judged (left on the model's reading of what the
class would add: core.evidence_leave.JUDGED_KINDS), fact (left on a fact
of the evidence its kind's check verified: the end of its data, the
scope, a duplicate, failed readers, content no reader parses, no reader
of its format, emptiness) and open (no read, no reason). A class carries depth when it is read or left on a fact
(reaches): the one rule the hold, every depth line and the Coverage tab
read. A judged leave decides a class for the finish and carries no depth,
so the depth is no copy of the finish rule.

The depth is stated wherever the run is judged (the block header, the
director's note, the pre-report warning, the report, the Coverage tab, a
host-wide question's answer) and gates no phase. One thing waits on it: a
host-wide question stays partial until the cheap and medium classes of
the hosts in its scope carry depth (the hard tier stays outside).
"""
from __future__ import annotations

import os
import statistics
from typing import Any

TIERS = ("cheap", "medium", "hard")
# Band edges in estimated seconds of reading the whole class (files times
# the reader's median seconds per call): about one call's worth is cheap,
# a few calls medium, beyond that hard. Written here once, with the
# reasoning above; nothing else carries them.
CHEAP_SECONDS = 90.0
MEDIUM_SECONDS = 900.0
# A reader that has not run in this run yet: its cost per call is unknown
# and taken as this many seconds (an extraction plus a parse).
DEFAULT_SECONDS_PER_CALL = 8.0
# How far a unit was taken: the six words every depth statement counts by.
HOW = ("read", "partly", "parsed", "judged", "fact", "open")
# The tiers a host-wide question waits on.
HOLD_TIERS = ("cheap", "medium")
# The count words of the lines a model reads (the block line, the
# pre-report note, the refusal of a held close): short, and the label says
# once what "left" and "fact" stand for.
WORDS = {"read": "read {n}", "partly": "partly {n}", "parsed": "parsed {n}", "judged": "left {n}",
         "fact": "fact {n}", "open": "open {n}", "hard": "hard tier", "more_hosts": "+{n} hosts",
         "more_host": "+{n} host", "no_host": "no host"}
DEPTH_LABEL = "Depth per host (left = on your judgement, fact = on a checked fact)"


def how(unit: dict[str, Any]) -> str:
    """How far a class, or an item the ledger holds no class for, was
    taken: one of HOW, from its state and, for a left one, its kind (a
    class left with its item carries the item's kind)."""
    state = str(unit.get("state") or "")
    if state == "read":
        return "read"
    if state in ("partial", "walked", "swept"):
        return "partly"
    if state == "parsed":
        return "parsed"
    if state == "left":
        from core.evidence_leave import JUDGED_KINDS
        return "judged" if unit.get("reason_kind") in JUDGED_KINDS else "fact"
    return "open"


def reaches(unit: dict[str, Any]) -> bool:
    """The one rule of depth: a unit carries it when it was read whole or
    left on a checked fact. A partly read one does not, whatever share of
    its files was read; where a share is to count, the numbers are on the
    unit (``file_counts``: read, partial, total, written by the credit
    pass), never in its text."""
    return how(unit) in ("read", "fact")


def how_text(unit: dict[str, Any]) -> str:
    """What stands between a unit and depth, as a model is told it."""
    kind = how(unit)
    if kind == "partly":
        n = unit.get("file_counts")
        if isinstance(n, dict) and n.get("total"):
            return f"{n.get('read', 0)} of {n['total']} files read" + (
                f", {n['partial']} partly" if n.get("partial") else "") + (
                f" ({unit['part_clause']})" if n.get("partial") and unit.get("part_clause") else "")
        return {"walked": "walked only, its scan did not run",
                "swept": "swept for known values only"}.get(str(unit.get("state")), "partly read")
    return {"parsed": "parsed, no row looked at", "judged": "left on your judgement", "open": "no read"}.get(kind, kind)


def report_words(language: str = "en") -> dict[str, str]:
    """The count words of the report's depth statements, in its language."""
    from core.report_i18n import t
    return {k: t(f"ed_how_{k}", language) for k in WORDS}


def reader_seconds(entries: list[dict] | None) -> dict[str, float]:
    """{listed reader name: median elapsed seconds} over the run's successful
    calls (core.execution_log entries)."""
    from core.coverage_ledger import _entry_tool, listed_tool_name
    from core.execution_log import is_result_record
    by: dict[str, list[float]] = {}
    for e in entries or []:
        if not isinstance(e, dict) or e.get("type") != "tool_call" or e.get("success") is not True \
                or is_result_record(e):                 # the call's second entry: one sample a call
            continue
        secs = e.get("elapsed_seconds")
        if not secs:
            continue
        name = _entry_tool(e)
        if name:
            by.setdefault(listed_tool_name(name), []).append(float(secs))
    return {k: statistics.median(v) for k, v in by.items() if v}


def reader_takes_many(reader: str, tools: list | None = None) -> bool:
    """Whether a reader reads many files of its format in one call: one
    call on a folder reads them (tools.tool_capabilities.reads_folder: the
    declared or folder-named input shape, never a tool that rewrites its
    input for another reader), or its input parameter is a list."""
    from core.coverage_ledger import listed_tool_name
    from tools.tool_capabilities import input_param, reads_folder, registered_tool_schemas
    tools = tools if tools is not None else registered_tool_schemas()
    want = listed_tool_name(reader)
    for entry in tools:
        if listed_tool_name(entry[0]) != want:
            continue
        prop = ((entry[1] or {}).get("properties") or {}).get(input_param(entry[1])) or {}
        return reads_folder(entry) or str(prop.get("type") or "") == "array"
    return False


def class_tier(files: int, readers: list[str], installed: bool, seconds: dict[str, float] | None = None,
               *, many: bool = False, failed: bool = False, known: bool = True) -> str:
    """The tier of a class from the calls its readers take and their cost:
    ``many`` when a reader takes the class in one call, ``failed`` when
    every installed reader of it failed on it in this run. ``known`` False:
    no channel of the reader table declares the class's format, so no
    reader can be said to lack: medium, never hard for want of one."""
    if failed:
        return "hard"
    if not readers:
        return "hard" if known else "medium"
    if not installed:
        return "hard"
    from core.coverage_ledger import listed_tool_name
    per_call = min((seconds or {}).get(listed_tool_name(r), DEFAULT_SECONDS_PER_CALL) for r in readers)
    calls = 1 if many else max(1, int(files or 0))
    cost = calls * per_call
    if cost <= CHEAP_SECONDS:
        return "cheap"
    if cost <= MEDIUM_SECONDS:
        return "medium"
    return "hard"


def _cannot_run_attempt(entry: dict) -> bool:
    """A call whose reader said the host cannot run it
    (tools.tool_capabilities.CANNOT_RUN): no failed read of the file, but
    every class it reads has one reader fewer here."""
    return isinstance(entry, dict) and entry.get("type") == "tool_call" \
        and entry.get("success") is False and entry.get("failure_class") == "reader_cannot_run"


def failed_reads(case_dir, entries: list[dict] | None, items: dict[str, Any]) -> dict[str, set[str]]:
    """{item id: listed names of the readers that failed on it in this run}:
    a failed read attempt (core.coverage_ledger.failed_read_attempt) counts
    for the item whose path its command or arguments name, or whose host
    its paths belong to (core.evidence_links.host_of_path); never for
    another host's item, so one failed parse on one host moves no other
    host's class."""
    import json
    from core.coverage_ledger import _blob_paths, _entry_tool, failed_read_attempt, listed_tool_name
    from core.evidence_links import host_of_path
    out: dict[str, set[str]] = {}
    for e in entries or []:
        if not isinstance(e, dict) or e.get("type") != "tool_call" or not failed_read_attempt(e):
            continue
        name = _entry_tool(e)
        if not name:
            continue
        args = e.get("args")
        blob = str(e.get("cmd") or "") + " " + (args if isinstance(args, str) else
                                                 json.dumps(args, ensure_ascii=False, default=str) if args else "")
        low = blob.casefold()
        hosts = {str(host_of_path(case_dir, p) or "").casefold() for p in _blob_paths(blob)} - {""}
        for iid, it in (items or {}).items():
            if not isinstance(it, dict):
                continue
            base = str(it.get("path") or "").rsplit("/", 1)[-1].casefold()
            host = str(it.get("host") or "").casefold()
            if (base and base in low) or (host and host in hosts):
                out.setdefault(str(iid), set()).add(listed_tool_name(name))
    return out


# {case dir: (key, tiers)}: the last answer per case, keyed by the ledger's
# version, its stored bands and the trace's length, so the callers on the
# hot path (every load_tasks, the Coverage tab, the count line) pay once
# per change.
_TIER_CACHE: dict[str, tuple[tuple, dict[str, str]]] = {}


def class_tiers(case_dir, ledger: dict[str, Any] | None = None, *, store: bool = False) -> dict[str, str]:
    """{class id: tier} for every class of the ledger. The band stored on
    the class unit when it was first tiered is read first; readers are
    resolved (by member names, core.evidence_leave.unit_readers; the
    reader timings and the failed reads from the run's trace) only for a
    class without one, or one whose item gained a failed read, or for
    every class once the run learned a reader the host cannot run (a fact
    of the install host, not of the item, so the class of each host is
    re-tiered, once per label). With
    ``store`` the computed bands are written onto the units (the credit
    pass does this under the store lock) and a class every installed reader
    of which failed on its item moves to hard; a band is never lowered. A
    ``store`` call never reads the cache."""
    from core.coverage_ledger import listed_tool_name, load_ledger
    ledger = ledger if ledger is not None else load_ledger(case_dir)
    classes = {str(cid): c for cid, c in (ledger.get("classes") or {}).items() if isinstance(c, dict)}
    items = ledger.get("items") or {}
    try:
        from core.execution_log import log
        with log._lock:
            entries = list(log._entries)
    except Exception:  # noqa: BLE001
        entries = []
    key = (str(ledger.get("updated_at") or ""), len(entries),
           tuple((cid, str(c.get("tier") or "")) for cid, c in classes.items()))
    cached = _TIER_CACHE.get(str(case_dir))
    if not store and cached and cached[0] == key:
        return dict(cached[1])
    failed = failed_reads(case_dir, entries, items)
    # A reader the host cannot run failed no read
    # (core.coverage_ledger._HOST_FAULTS), yet every class it reads has one
    # reader fewer here, on every host: the mark is a fact of the install
    # host, not of the item it was called on. Once the trace holds such a
    # call every class is re-tiered (resolve runs once per label), and a
    # class no installed reader of which is left is hard (class_tier's rule
    # for an absent reader), never the quick win its first band promised.
    # The move is the run's, as the mark is: a store pass keeps the band,
    # so a later run on a host that runs the reader starts from it.
    marked = any(_cannot_run_attempt(e) for e in entries)
    seconds: dict[str, float] | None = None
    env: dict[str, Any] = {}
    by_label: dict[str, tuple[list[str], list[str], bool, bool]] = {}

    def resolve(label: str, c: dict[str, Any]) -> tuple[list[str], list[str], bool, bool]:
        """(readers, installed readers, those of them that take many in one
        call, known) of a label, once."""
        if label in by_label:
            return by_label[label]
        if not env:
            try:
                from tools.tool_capabilities import _not_installed, is_installed, registered_tool_schemas
                env.update(gone=_not_installed(), tools=registered_tool_schemas(), is_installed=is_installed)
            except Exception:  # noqa: BLE001
                env.update(gone=set(), tools=[], is_installed=lambda r, g=None: True)
        from core.evidence_leave import unit_readers
        try:
            readers, known = unit_readers(case_dir, "class", c, items.get(c.get("item")) or {})
        except Exception:  # noqa: BLE001
            readers, known = [], False
        inst = [r for r in readers if env["is_installed"](r, env["gone"])]
        many = [r for r in inst if reader_takes_many(r, env["tools"])]
        by_label[label] = (readers, inst, many, known)
        return by_label[label]

    out: dict[str, str] = {}
    for cid, c in classes.items():
        label = str(c.get("label") or "")
        stored = str(c.get("tier") or "")
        item_failed = failed.get(str(c.get("item")), set())
        kept = stored in TIERS and not item_failed      # a band only a learned mark can move
        if kept and not marked:
            tier = stored
        else:
            readers, inst, many, known = resolve(label, c)
            broke = (bool(inst) and all(listed_tool_name(r) in item_failed for r in inst)) \
                or (bool(readers) and not inst)
            if stored in TIERS:
                tier = "hard" if broke else stored
            elif (items.get(c.get("item")) or {}).get("kind") == "memory":
                tier = "cheap"
            else:
                if seconds is None:
                    seconds = reader_seconds(entries)
                # A one-call class costs one call of a reader that takes it whole,
                # never the per-call time of a per-file reader beside it.
                tier = class_tier(int(c.get("files") or 0), many or inst or readers, bool(inst), seconds,
                                  many=bool(many), failed=broke, known=known)
        if store and tier != stored and not kept:
            c["tier"] = tier                            # a mark is the run's (cannot_run_tools): never stored
        out[cid] = tier
    if not store:
        _TIER_CACHE[str(case_dir)] = (key, dict(out))
    return out


def unit_host(unit: dict[str, Any], items: dict[str, Any] | None) -> str:
    """The name a class or item stands under wherever the depth is said:
    its host, else the item's own file name (an image or a file the
    Evidence Links tie to no host is named by itself, never "no host")."""
    host = str(unit.get("host") or "")
    if host:
        return host
    item = (items or {}).get(str(unit.get("item") or "")) if unit.get("level") == "class" else unit
    path = str((item or {}).get("path") or "")
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def item_labels(items: dict[str, Any] | None) -> dict[str, str]:
    """{item id: the name its units count under}: unit_host's name (the
    host, else the file name), except that two hostless items sharing a
    file name in different folders count under their relative paths."""
    items = items or {}
    names = {str(iid): unit_host(it, items) for iid, it in items.items() if isinstance(it, dict)}
    shared = {n for n in names.values() if n and list(names.values()).count(n) > 1}
    return {iid: (str(items[iid].get("path") or n) if n in shared and not items[iid].get("host") else n)
            for iid, n in names.items()}


def _units(ledger: dict[str, Any], tiers: dict[str, str]):
    """(host or item name, tier, unit) of every class of the ledger
    (item_labels names them), then of every item the index yields no class
    for (an image of files the class rules do not shape, a loose file): it
    stands by itself as one cheap class, by its own state."""
    items = ledger.get("items") or {}
    labels = item_labels(items)
    with_classes: set[str] = set()
    for cid, c in (ledger.get("classes") or {}).items():
        if not isinstance(c, dict):
            continue
        with_classes.add(str(c.get("item") or ""))
        yield labels.get(str(c.get("item") or ""), unit_host(c, items)), tiers.get(cid, "hard"), c
    for iid, it in items.items():
        if isinstance(it, dict) and str(iid) not in with_classes:
            yield labels.get(str(iid), unit_host(it, items)), "cheap", it


def depth_by_host(case_dir, ledger: dict[str, Any] | None = None,
                  tiers: dict[str, str] | None = None) -> dict[str, dict[str, dict[str, int]]]:
    """{host or item name: {tier: {how: n, "held": n}}} over the ledger's
    units (_units): per tier the six counts of ``how`` (their sum is the
    tier's total) and ``held``, the units that carry no depth (reaches)."""
    from core.coverage_ledger import load_ledger
    ledger = ledger if ledger is not None else load_ledger(case_dir)
    tiers = tiers if tiers is not None else class_tiers(case_dir, ledger)
    out: dict[str, dict[str, dict[str, int]]] = {}
    for name, tier, unit in _units(ledger, tiers):
        slot = out.setdefault(name, {t: dict.fromkeys((*HOW, "held"), 0) for t in TIERS})[tier]
        slot[how(unit)] += 1
        slot["held"] += not reaches(unit)
    return out


def counts_text(d: dict[str, dict[str, int]], tiers: tuple[str, ...] = TIERS, words: dict[str, str] | None = None) -> str:
    """"read 9, partly 4, left 11" over ``tiers`` of one host's counts: the
    counts that are not zero, in HOW's order, in ``words`` (WORDS when None)."""
    words = words or WORDS
    return ", ".join(words[k].format(n=n) for k in HOW if (n := sum(d[t][k] for t in tiers)))


def holds(d: dict[str, dict[str, int]]) -> bool:
    """Whether one host's counts hold a host-wide question: a cheap or
    medium unit of it carries no depth."""
    return any(d[t]["held"] for t in HOLD_TIERS)


def depth_line(depth: dict[str, dict[str, dict[str, int]]], hosts: list[str] | None = None, limit: int = 8, *,
               hard_apart: bool = False, words: dict[str, str] | None = None) -> str:
    """"host: read 9, partly 4, left 11, fact 2, open 1; ..." for the hosts
    given (all when None), "" when the ledger has no classes: per host the
    counts that are not zero over every tier, the hosts that hold a
    host-wide question first. ``hard_apart``: the counts of the hold's
    tiers, then the hard tier's in brackets and named ("(hard tier: open
    5)"), as a host-wide question's answer and the refusal of its close
    print them. ``words``: the count words and the two of the host list
    (the hosts over the limit, one or several; a unit with no name), WORDS
    when None."""
    words = words or WORDS
    names = sorted((h for h in (hosts if hosts is not None else list(depth)) if h in depth),
                   key=lambda h: not holds(depth[h]))
    bits = []
    for h in names[:limit]:
        d = depth[h]
        if hard_apart:
            text, hard = counts_text(d, HOLD_TIERS, words), counts_text(d, ("hard",), words)
            if hard:
                text = f"{text} ({words['hard']}: {hard})" if text else f"{words['hard']}: {hard}"
        else:
            text = counts_text(d, TIERS, words)
        bits.append(f"{h or words['no_host']}: {text}")
    if (more := len(names) - limit) > 0:
        bits.append(words["more_host" if more == 1 else "more_hosts"].format(n=more))
    return "; ".join(bits)


def depth_reached(depth: dict[str, dict[str, dict[str, int]]], hosts: list[str], upto: str = "medium") -> bool:
    """Whether every host of ``hosts`` has its tiers up to ``upto`` at
    depth: no unit of them held (a host with no classes in the ledger
    counts as reached)."""
    want = TIERS[:TIERS.index(upto) + 1]
    return not any(depth[h][t]["held"] for h in hosts if depth.get(h) for t in want)


def not_read(case_dir, hosts: list[str] | None = None, ledger: dict[str, Any] | None = None,
             named: int = 3) -> dict[str, list[str]]:
    """{host or item name: its cheap and medium units that carry no depth},
    each as '"<label>" (<tier>, <n> files, <what stands>; to read: "<file>",
    +<n> more)', the cheapest tier first, then the higher artefact score,
    fewer files, the label (the class block's order within a host).
    ``hosts``: these names only, in their order. The files are the class's
    files not read whole, as a reader takes them (an image entry's handle,
    a case path), by the count the credit reads (class_read_states), the
    first ``named`` of them, those with no read before those read in part:
    a label alone names no file a reader can take. Each is quoted whole,
    so a separator in a path ("Program Files (x86)") ends no row. A class
    with no files there (a memory structure) has none. Deliberately few:
    a class of many files is named by its first ones, and no tool lists a
    class's files (tsk_index_find filters by name, folder and read state,
    not by class), so the rest is found from a named file's folder or
    name; the list moves on as files are read. Built where it is said (a
    refused close, the ledger status), never on the load path."""
    from core.coverage_ledger import load_ledger, shown_name
    from core.evidence_leave import label_handle
    ledger = ledger if ledger is not None else load_ledger(case_dir)
    items = ledger.get("items") or {}
    found: dict[str, list[tuple]] = {}
    states = None
    for name, tier, unit in _units(ledger, class_tiers(case_dir, ledger)):
        if tier not in HOLD_TIERS or reaches(unit):
            continue
        to_read = ""
        if unit.get("label"):
            label = label_handle(str(unit["label"]))
            if states is None:
                from core.evidence_disposition import class_read_states
                states = class_read_states(case_dir, ledger)
            n = (states.get(str((items.get(str(unit.get("item") or "")) or {}).get("path") or "")) or {}).get(
                str(unit["label"])) or {}
            refs = [*(n.get("not_read") or []), *(n.get("partly_read") or [])][:max(0, named)]
            more = int(n.get("total") or 0) - int(n.get("read") or 0) - len(refs)
            if refs:
                # Never cut: a cut path names no file (4096 is PATH_MAX).
                to_read = "; to read: " + ", ".join(shown_name(r, limit=4096) for r in refs) \
                    + (f", +{more} more" if more > 0 else "")
        else:                                   # an item with no class: its file name
            label = str(unit.get("path") or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        counted = how(unit) == "partly" and isinstance(unit.get("file_counts"), dict)
        files = int(unit.get("files") or 0)
        found.setdefault(name, []).append((
            TIERS.index(tier), -int(unit.get("score") or 0), files, label,
            f"{shown_name(label)} ({tier}, "
            + (f"{files} file{'' if files == 1 else 's'}, " if files and not counted else "")
            + f"{how_text(unit)}{to_read})"))
    order = [h for h in hosts if h in found] if hosts is not None else list(found)
    return {h: [row[4] for row in sorted(found[h])] for h in order}


def text_room() -> int:
    """Characters of a tool result's text the model is shown whole this
    session: the toolbox shows up to agent.toolbox.tool_output_limit (its
    default when that cannot be read) and of a longer result its first
    three quarters and its last quarter, so a text within the first three
    quarters, less room for the lines the reply and the toolbox put before
    it, is shown whole."""
    try:
        from agent.toolbox import tool_output_limit
        limit = int(tool_output_limit())
    except Exception:  # noqa: BLE001 - the tools also run without the agent
        limit = 12000
    return limit * 3 // 4 - max(400, limit // 8)


def _shown_len(text: str) -> int:
    """Characters of ``text`` inside a JSON string, as a tool result shows
    it: a quote or a backslash costs two there."""
    return len(text) + text.count('"') + text.count("\\")


# A row's quotes, separator and indent in a line or in a JSON list (a host
# costs two: its key and the list's close); room kept for the counts that
# end a cut listing.
_ROW, _REST = 10, 50


def fit_rows(rows: dict[str, list[str]], room: int,
             per_host: int | None = None) -> tuple[dict[str, list[str]], int, int]:
    """not_read's rows within ``room`` characters as a tool result shows
    them: in their order, at most ``per_host`` of a host, {host: its rows
    shown, then "+<n> more" when some are left}, and the hosts that no
    longer fit with their rows, counted (hosts, rows). A bound of the
    display alone: the rows left are still what holds the question, and as
    the shown ones are read the next ones come up."""
    shown: dict[str, list[str]] = {}
    used = 0
    hosts = list(rows.items())
    for n, (host, found) in enumerate(hosts):
        cost, take = _shown_len(host) + 2 * _ROW, []
        for row in found[:per_host]:
            c = _shown_len(row) + _ROW
            if used + cost + c > room - _REST:
                break
            take.append(row)
            cost += c
        if not take:
            rest = hosts[n:]
            return shown, len(rest), sum(len(f) for _h, f in rest)
        left = len(found) - len(take)
        shown[host] = take + ([f"+{left} more"] if left else [])
        used += cost + (_ROW + 12 if left else 0)
    return shown, 0, 0


def not_read_line(rows: dict[str, list[str]], room: int, per_host: int = 6) -> str:
    """"host: <class>, <class>, +2 more; host: ...; +3 hosts (14 classes)"
    of not_read's rows, ``room`` characters at most as a tool result shows
    them (fit_rows; at most ``per_host`` of a host, so the hosts after the
    first are named too)."""
    shown, hosts, classes = fit_rows(rows, room, per_host)
    bits = [f"{h or 'no host'}: " + ", ".join(found) for h, found in shown.items()]
    if hosts:
        bits.append(f"+{hosts} host{'' if hosts == 1 else 's'} ({classes} class{'' if classes == 1 else 'es'})")
    return "; ".join(bits)


def scope_hosts(case_dir, task: dict[str, Any]) -> list[str]:
    """The hosts a question's scope resolves to: the hosts its standard
    parts name, then every evidence host the ledger knows; minus the hosts
    an item leave placed outside the case (other_scope). The parts add a
    host the ledger lacks and never narrow the scope: they name computers
    only (a row's kind), and a host whose evidence is tables, mail or
    other files (a server's exported logs) still holds the depth."""
    from core.coverage_ledger import load_ledger
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    named = [str(p.get("host")) for p in parts if p.get("host")]
    ledger = load_ledger(case_dir)
    items = [i for i in (ledger.get("items") or {}).values() if isinstance(i, dict)]
    outside = {str(i.get("host") or "") for i in items if i.get("state") == "left" and i.get("reason_kind") == "other_scope"}
    hosts = named + sorted({str(i.get("host") or "") for i in items if i.get("host")})
    return [h for h in dict.fromkeys(hosts) if h and h not in outside]


def host_wide(case_dir, task: dict[str, Any]) -> bool:
    """A host-wide question, by structure: its parts carry no single named
    artefact, value or host of their own (no value or relation part of a
    typed value kind; a narrative, list or yes-no part does not bound a
    question), and its scope resolves to several hosts. Never by the
    question's wording."""
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    if not parts:
        return False
    for p in parts:
        if p.get("kind") in ("value", "relation") and str(p.get("type") or "") not in ("narrative", "yes_no", "list"):
            return False
        if p.get("kind") == "value" and p.get("host"):
            return False
    return len(scope_hosts(case_dir, task)) >= 2


def task_depth(case_dir, task: dict[str, Any], words: dict[str, str] | None = None) -> tuple[bool, str]:
    """(reached, line) for a host-wide question: whether the cheap and
    medium tiers of its scope's hosts carry depth, and the depth line to
    print beside its answer (those tiers' counts, the hard tier's named
    apart, the hosts that hold first; ``words`` as depth_line takes them).
    (True, "") for a question that is not host-wide."""
    if not host_wide(case_dir, task):
        return True, ""
    hosts = scope_hosts(case_dir, task)
    depth = depth_by_host(case_dir)
    return depth_reached(depth, hosts), depth_line(depth, hosts, hard_apart=True, words=words)


def task_not_read(case_dir, task: dict[str, Any], used: int = 0) -> str:
    """The classes that hold a host-wide question, per host of its scope
    (not_read_line), "" when none does; each with the first of its files
    not read whole. ``used``: the characters of the text around the line,
    so the whole text stays within text_room."""
    return not_read_line(not_read(case_dir, scope_hosts(case_dir, task), named=1), text_room() - used)

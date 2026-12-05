"""The work order: reads the run owes, kept as ``work_item`` trace
entries beside the deferred-intent records.

An item names a read (a file, a path inside an image, a search of a table)
and why it is owed. It is shown to the analyst every turn as a ready call
until a call reads its target or fails to, or the question it serves is
closed. Items are filled by the per-question plan, the director, the source
behind a claim's timeline rows, absence contradictions and (proposed, for the
director) index artefacts, reviewer lines and partly read series. Code never
maps a question to an artefact: it validates names against what exists and
closes items by path identity. A review point (the last section) is the one
item that names no read: what a review found the claims leave open, carried
here so every reader of open work and the report sees it; only a later
review closes it.

Every function takes the log and edits under its lock; an edited entry is
marked with ``_touched`` so a second writer of the trace keeps the newer copy.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from typing import Any, Iterable

from core.tier_words import BELIEF_ID_RE

ORIGINS = ("plan", "director", "source", "absence", "index", "blocker", "reason", "series",
           "corroboration", "triage", "join_hit", "view_row_opened", "host_pass", "followup", "synthesis")
OPEN = frozenset({"proposed", "due"})
# source_ref["closed_by"] of an item no call closes, only its executor.
EXECUTOR = "executor"
# "parsed": a folder parse by the item's own tool reached its target and the
# parser reports no files it processed: the planned call ran, nothing says
# the file was read (the coverage ledger keeps it unread).
CLOSED = frozenset({"resolved", "failed", "dismissed", "parsed"})
PARSED_UNREPORTED = "parsed, no report of what it processed"
# Origins whose items ask for the artefact that dates, explains or
# contradicts what a claim rests on: they stay due after the question closes.
SURVIVES_CLOSE = frozenset({"source", "absence", "triage"})
# A review point's row ("review", point_rows) ranks with a director's read:
# a second reader's ask; a gap's look after the absence items (never owed).
_ORIGIN_RANK = {"plan": 0, "director": 1, "review": 1, "source": 2, "absence": 3, "look": 4}
# The two gate refusals that say an item's own ready call can never run on
# this case; the middleware's call_abandoned reason starts with the gate name.
CLOSING_REFUSALS = ("wrong-input-kind gate:", "evidence-compat gate:")
BLOCK_CHARS = 1700
BLOCK_ITEMS = 6
UNATTENDED_DEMOTE = 3

# Tools that search with a pattern rather than read a file: universal tool
# name shapes of the table, strings and evidence-search namespaces.
_SEARCH_TOOL_RE = re.compile(r"(?:^|_)(?:grep|query|search|pivot)(?:_|$)")
# Argument names that carry a search pattern.
_PATTERN_KEYS = ("pattern", "patterns", "query", "regex", "expression", "where", "term", "terms")
# A pivot counts rows by a column: it shows counts, no row, whatever its
# arguments (an empty grouping counts the table).
_AGGREGATE_TOOL_RE = re.compile(r"(?:^|_)pivot(?:_|$)")
# Argument names a tool takes its file, image and inner path by, in the
# order a ready call fills them (argument names of the tool schemas).
_FILE_PARAMS = ("image", "image_path", "file_path", "csv_path", "path", "file", "evidence_path",
                "input_path", "target", "source", "directory")
_INNER_PARAMS = ("inner_path", "path", "file_path", "target_path")
# The arguments of a search-family call that select no row: they name the
# file (_FILE_PARAMS) or shape the page shown (the tool schemas' sheet,
# column, order, page and output arguments). Any other argument given may
# select (a pattern, a filter, a period, a query text, an id list).
_VIEW_KEYS = frozenset(_FILE_PARAMS) | {"sheet", "columns", "sort_by", "descending", "limit", "offset", "output_csv"}


# ── tool families ─────────────────────────────────────────────────────────

def listed(tool: str) -> str:
    from core.coverage_ledger import listed_tool_name
    return listed_tool_name(tool or "")


def is_reading_tool(tool: str) -> bool:
    """A tool that reads content or searches, and is not one of the run's
    own-words tools (claims, reasoning, the director, record keeping)."""
    from core.coverage_ledger import reads_content
    from core.forensic_citation import own_words_entry
    name = listed(tool)
    if not name:
        return False
    ns = name.split("_", 1)[0]
    if own_words_entry({"type": "tool_call", "cmd": f"<py>:{ns}_{name}"}):
        return False
    # A tool that writes the run's own output (a report, the case document,
    # the indicator or ATT&CK export, the trace export) reads no evidence.
    # A format converter whose input is an evidence file (an ESE, EVT or
    # PST export, a VMDK to raw, a plaso CSV) reads content and stays.
    if _OWN_OUTPUT_RE.search(name):
        return False
    # A look-up of a value reads no file of the case: no call of it reaches
    # an item's target, so an item by it would never close.
    if is_value_lookup(name):
        return False
    return reads_content(name) or tool_kind(name) == "search"


def is_value_lookup(tool: str) -> bool:
    """A tool whose input is a value it looks up at an outside source (a
    reputation, registration or resolution service, the threat-context
    sweep: core.forensic_citation.external_lookup_entry), never a file."""
    from core.forensic_citation import external_lookup_entry
    name = listed(tool)
    return bool(name) and external_lookup_entry({"type": "tool_call", "cmd": f"<py>:{name}"})


# The names of the tools that write the run's own outputs (their lexical
# shape: the export namespace, a write_ of a report or document, an export
# of a report or of the execution log).
_OWN_OUTPUT_RE = re.compile(r"^export_|(?:^|_)write_\w*(?:report|document)|_export_(?:report|execution_log)$")


def tool_kind(tool: str) -> str:
    """``search``, ``listing`` or ``read`` for a tool name."""
    from core.coverage_ledger import is_listing_tool
    name = listed(tool)
    if _SEARCH_TOOL_RE.search(name):
        return "search"
    if is_listing_tool(name):
        return "listing"
    return "read"


# ── normalisation ─────────────────────────────────────────────────────────

def _norm_path(p: str) -> str:
    from core.coverage_ledger import _norm_rel
    return _norm_rel(str(p or "")).casefold() if p else ""


def _norm_inner(p: str) -> str:
    """An inner path case-folded, one separator, no leading slash, source
    label or drive (core.evidence_identity.norm_inner)."""
    from core.evidence_identity import norm_inner
    return norm_inner(p)


def _shares_tail(a: str, b: str) -> bool:
    """Two paths that share their trailing segments at a segment boundary,
    with at least one separator on the shorter side; a bare file name never
    matches (_any_path_match's rule: a name on one host is not the same name
    on another)."""
    a, b = _norm_inner(a), _norm_inner(b)
    if not a or not b:
        return False
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    if "/" not in short:
        return False
    return long_ == short or long_.endswith("/" + short)


def _pattern_terms(pattern: str) -> list[str]:
    """The terms of a search pattern: its top-level alternatives with regex
    escapes removed, case-folded."""
    from core.table_rows import split_alternatives
    alts = split_alternatives(str(pattern or "")) if pattern else []
    terms = [re.sub(r"\\(.)", r"\1", src).casefold() for src, _rx in alts] or (
        [str(pattern).casefold()] if pattern else [])
    return sorted(t for t in dict.fromkeys(terms) if t)


def fingerprint(origin: str, tool: str, target: dict | None, why: str = "", extra_key: str = "") -> str:
    """The kind of work and its normalised target; for a search its terms;
    for a whole container (no inner path) also the tool; a proposal without
    a target by its origin and case-folded ``why``, or by ``extra_key`` when
    its source names one. A parser choice on a file does not split an
    item."""
    t = target or {}
    kind = tool_kind(tool) if tool else "read"
    path = _norm_path(t.get("path") or "")
    inner = _norm_inner(t.get("inner_path") or "")
    hint = _norm_inner(t.get("source_hint") or "")
    host = str(t.get("host") or "").casefold()
    if not (path or inner or hint):
        # A target-less item is its origin and why, unless its source gives
        # it an identity of its own (extra_key): then a reworded why (a
        # gate's text, a name list that grew) is still the same item.
        key = {"origin": origin} if extra_key else {"origin": origin, "why": " ".join(str(why or "").casefold().split())}
    else:
        key = {"kind": kind, "host": host if (hint and not path) else "", "path": path,
               "inner": inner, "hint": hint if not (path or inner) else ""}
        if kind == "search":
            key["terms"] = _pattern_terms(t.get("pattern") or "")
        if path and not inner and not hint and kind != "search" and _is_container(path):
            key["tool"] = listed(tool)
        win = target_window(t)
        if win:
            # A window splits an item; an item with none keeps its identity.
            key["window"] = list(win)
    if extra_key:
        # An item that must stand apart from the same read asked for by
        # another source (an evidence triage item, a reopen of one).
        key["key"] = extra_key
    blob = json.dumps(key, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def target_window(target: dict | None) -> tuple[str, str] | None:
    """An item's window ({"from", "to"} as the call takes the bounds,
    core.question_plan._read_window) as tools.tabular._window reads it, or
    None: no window, or a plan's free-text one."""
    w = (target or {}).get("window")
    if not isinstance(w, dict) or not (w.get("from") or w.get("to")):
        return None
    from tools.tabular import _window
    return _window(w.get("from"), w.get("to"))


_CONTAINER_EXT_RE = re.compile(
    r"\.(?:e0[1-9]|ex01|raw|dd|img|vmdk|vhdx?|iso|mem|vmem|dmp|lime|aff4?|qcow2?|001)$", re.IGNORECASE)


_MEMORY_EXT_RE = re.compile(r"\.(?:mem|vmem|dmp|lime)$", re.IGNORECASE)


def _is_container(path: str) -> bool:
    """A disk or memory image by its file shape (image extensions are
    format knowledge, not case knowledge)."""
    return bool(_CONTAINER_EXT_RE.search(str(path or "")))


# ── the store ─────────────────────────────────────────────────────────────

def _log_items(log) -> list[dict]:
    return [e for e in log._entries if e.get("type") == "work_item"]


def work_items(log, statuses: Iterable[str] | None = None, task_id: str | None = None) -> list[dict]:
    with log._lock:
        want = set(statuses) if statuses else None
        return [e for e in _log_items(log)
                if (want is None or e.get("status") in want)
                and (task_id is None or task_id in (e.get("task_ids") or []))]


def add_work_item(log, origin: str, task_ids: Iterable[str], tool: str, target: dict | None, why: str,
                  args: dict | None = None, status: str = "due", source_ref: dict | None = None,
                  case_dir: str | None = None, extra_key: str = "") -> dict:
    """Create an item, or return the open one with the same fingerprint
    (adding the task ids, and raising a proposal to due when this source
    makes it due). A resolved, failed or dismissed fingerprint is returned
    as it is and never re-opened; a moot one may be created again. A new
    item runs the matcher once over the existing trace and is created closed
    when a call already read its target or failed to (a failure a later
    resolved read outdid: resolved by that read); a triage item, which
    no call closes (_close_by), is created without that walk."""
    from core.execution_log import _touched, _utcnow
    from core.deferred_intents import mcp_tool_to_dotted
    task_ids = [str(t) for t in task_ids or [] if t]
    fp = fingerprint(origin, tool, target, why, extra_key)
    # A windowed item is also the item on the same read whose window covers
    # its own (a resolved one included): a reworded or narrower period asks
    # for rows that item reads. An item with no window covers none. Limits: a
    # bound pushed outward makes one new item; an item keyed by an extra_key
    # (which no item stores) is matched by its fingerprint alone.
    win = target_window(target)
    base = fingerprint(origin, tool, {**(target or {}), "window": None}, why) if win and not extra_key else ""

    def covers(e: dict) -> bool:
        w = target_window(e.get("target"))
        return bool(w) and w[0] <= win[0] and w[1] >= win[1] and fingerprint(
            str(e.get("origin") or ""), str(e.get("tool") or ""), {**(e.get("target") or {}), "window": None},
            str(e.get("why") or "")) == base
    with log._lock:
        for e in _log_items(log):
            if e.get("status") == "moot" or (e.get("fingerprint") != fp and not (base and covers(e))):
                continue
            if e.get("status") in OPEN:
                changed = False
                for t in task_ids:
                    if t not in e["task_ids"]:
                        e["task_ids"].append(t)
                        changed = True
                if status == "due" and e.get("status") == "proposed":
                    e["status"] = "due"
                    e["promoted_by"] = origin
                    changed = True
                if changed:
                    _touched(e)
                    log._index_version += 1
                    log._flush()
            return e
        t = dict(target or {})
        for k in ("host", "path", "inner_path", "source_hint", "pattern", "window"):
            t.setdefault(k, "" if k != "window" else None)
        entry: dict[str, Any] = {
            "call_id": log._next_id(), "type": "work_item", "ts": _utcnow(),
            "origin": origin, "status": status, "task_ids": task_ids,
            "tool": listed(tool) if tool else "",
            "priority_tool": mcp_tool_to_dotted(tool) if tool and "." not in tool else (tool or ""),
            "target": t, "args": args, "args_summary": _summary(tool, t),
            "fingerprint": fp, "why": str(why or "")[:400], "source_ref": source_ref,
            "presented": 0, "unattended": 0, "attempts": [],
            "folded_into": None, "folded": [],
            "basis_call_id": None, "closed_by_tool": "", "outcome": "",
        }
        # A triage item closes by its classes' credit, never by a call, and
        # records no attempt (_close_by): the walk over the trace would
        # resolve every call's reach and change nothing, once per item, and
        # there is one item per reopened or hit class.
        if origin != "triage" and (t.get("path") or t.get("inner_path") or t.get("source_hint")):
            case = case_dir or _case_dir(log)
            from contextlib import nullcontext
            from core.evidence_identity import Resolver
            from core.forensic_citation import own_words_entry
            # One index connection for the walk (close_items_for_call's rule).
            with Resolver(case) if case else nullcontext() as res:
                for e in log._entries:
                    if e.get("type") == "tool_call" and not own_words_entry(e):
                        _close_by(entry, _call_view(e, case_dir=case or None, resolver=res), case, resolver=res)
                    else:
                        # A resumed run: its own ready call was refused for good
                        # in an earlier session; it is not shown to be refused again.
                        _refused_ready_call(entry, e, case, res)
                    # A failure (a failed read, a refusal) is no end of the walk:
                    # a later resolved read of the target outdoes it (_close_by),
                    # as it does at the live door.
                    if entry["status"] not in OPEN and entry["status"] != "failed":
                        break
        log._append_entry(entry)
        return entry


def _refused_ready_call(item: dict, abandoned: dict, case_dir: str, resolver=None) -> bool:
    """Close ``item`` as failed when ``abandoned`` is a wrong-input-kind or
    evidence-compat refusal of its own ready call (same tool, reaching its
    target by name, never by a folder above it: a refusal of a sweep over
    that folder says nothing of the target); True when it closed. A series
    item is judged by its members (settle_series), never by one refusal."""
    from core.execution_log import _touched
    if (abandoned.get("type") != "call_abandoned" or item.get("status") not in OPEN
            or item.get("origin") == "series"
            or not str(abandoned.get("reason") or "").startswith(CLOSING_REFUSALS)
            or not item.get("tool") or listed(str(abandoned.get("tool") or "")) != item["tool"]):
        return False
    view = _call_view({"type": "tool_call", "call_id": abandoned.get("call_id"),
                       "mcp_tool": abandoned.get("tool"), "cmd": f"<py>:{abandoned.get('tool')}",
                       "args": abandoned.get("args") or "{}"}, case_dir=case_dir, resolver=resolver)
    if _reach(item, view, case_dir, resolver) in ("", "swept"):
        return False
    item["status"] = "failed"
    item["basis_call_id"] = abandoned.get("call_id")
    item["closed_by_tool"] = item["tool"]
    item["outcome"] = str(abandoned.get("reason") or "")[:300]
    _touched(item)
    return True


def _summary(tool: str, t: dict) -> str:
    bits = [str(t.get(k)) for k in ("host", "path", "inner_path", "source_hint") if t.get(k)]
    if t.get("pattern"):
        bits.append(f"pattern {t['pattern']}")
    return " ".join(bits)[:240]


def _case_dir(log) -> str:
    try:
        return str(log.case_dir() or "")
    except Exception:  # noqa: BLE001
        return ""


# ── a promote's target: resolved against the item and the case ───────────

PROMOTE_NO_TARGET = ("no target a call can reach: give inner_path (a path inside the host's image) and a case host "
                     "that has one image, or keep")
# What a promote whose inner path is the tail of several listed paths is
# asked (_complete_inner): the resend goes into the ruling's inner_path, so
# the ask names that field and its value form. It asks for the full path,
# not for one of the paths shown: the refusal shows at most three of the
# matching paths, and a listed path it does not show stands as typed. It
# holds no "; " (the paths after it and the refusals around it are joined
# by that), and is short enough that a ruling line cut at 300 characters
# keeps two profile-depth paths whole.
PROMOTE_SEVERAL_ASK = "give inner_path as the full path, or keep"


def _case_path(case_dir: str | None, p: str) -> str:
    """``p`` as a case-relative path when it names an existing file or
    folder of the case, "" otherwise. Resolved under the case root's real
    path: a parent step, an absolute path elsewhere and a link that leaves
    the case name no case path (_is_case_file's rule, for a folder too)."""
    if not case_dir or not p or "::" in p:
        return ""
    root = os.path.realpath(str(case_dir))
    q = os.path.realpath(p if os.path.isabs(p) else os.path.join(root, p))
    return os.path.relpath(q, root).replace(os.sep, "/") if q.startswith(root + os.sep) and os.path.exists(q) else ""


def _series_folder(case_dir: str | None, item: dict) -> str:
    """The folder a series item's own record names (source_ref.directory,
    written by the series check, never by a ruling) when it is a folder of
    the case, "" otherwise."""
    d = str((item.get("source_ref") or {}).get("directory") or "").replace("\\", "/").strip("/")
    if not case_dir or not d or item.get("origin") != "series" or ".." in d.split("/"):
        return ""
    return d if os.path.isdir(os.path.join(str(case_dir), d)) else ""


def _image_of(case_dir: str, path: str) -> str:
    """The image a target's path names, as the index lists it; the path
    itself when it is a container file the index does not list; "" for
    anything else (a case file, a folder)."""
    from core.evidence_identity import Resolver
    try:
        with Resolver(case_dir) as r:
            img = r.match_image(_norm_path(path))
    except Exception:  # noqa: BLE001
        img = None
    return img["rel"] if img else (_norm_path(path) if _is_container(path) else "")


_LISTING: dict[tuple, tuple[list[str] | None, bool | None]] = {}


def _listing_state(case_dir: str) -> tuple:
    """The contents index file's state (write time and size of the database
    and of its write-ahead log): what a memo of a listing lookup depends
    on, read without opening the index."""
    # Limit: any write to the index (a copy registered, an export
    # indexed) asks the listing again, not only a new listing; key by the
    # image listings alone (Resolver.listings) if that shows in a profile.
    from core.contents_index import db_path
    p = str(db_path(case_dir))
    out: list[int] = []
    for f in (p, p + "-wal"):
        try:
            st = os.stat(f)
            out += [st.st_mtime_ns, st.st_size]
        except OSError:
            out += [0, 0]
    return tuple(out)


def _lookup(case_dir: str, host: str, image: str, inner: str) -> tuple[list[str] | None, bool | None]:
    """(the listed paths that are ``inner`` whole or end in it,
    core.contents_index.listed_paths; whether a read can reach it,
    _in_listing). Asked of the image's own listing when an image is named
    (a read of that image reaches no path of the host's other image), else
    of the host's. Memoised by the index file's state: the backstop runs
    every turn and asks the index once per target and listing."""
    key = (str(case_dir), _listing_state(case_dir), str(host).casefold(), image, _norm_inner(inner))
    if key in _LISTING:
        return _LISTING[key]
    from core.contents_index import listed_paths
    from core.evidence_identity import listing_complete
    img = (_image_of(case_dir, image) or image) if image else ""
    found = listed_paths(case_dir, "" if img else host, inner, image=img)
    held = True if found else (False if found == [] and img and listing_complete(case_dir, img) else None)
    if len(_LISTING) > 20_000:
        _LISTING.clear()
    _LISTING[key] = (found, held)
    return found, held


def _in_listing(case_dir: str | None, host: str, image: str, inner: str) -> bool | None:
    """Whether a read can reach ``inner`` in an image, by the listing (_lookup:
    the image's, else the host's): True when the listing holds the path, in
    the form a read is matched by; False only when no read can (the listing
    lacks it and the image's listing is whole,
    core.evidence_identity.listing_complete: the rule a director's new entry
    passes, parse_director_entries); None when that cannot be said (no
    listing, a listing in part, no image named, a check that raised). The
    one predicate of the promote door and of the stored items' backstop
    (_settle_stored_targets)."""
    if not case_dir or not inner or not (host or image):
        return None
    try:
        return _lookup(case_dir, host, image, inner)[1]
    except Exception:  # noqa: BLE001 - unknown is never "absent"
        return None


def _complete_inner(case_dir: str | None, host: str, image: str, inner: str,
                    ask: str = "give the full path") -> tuple[str, str, bool | None]:
    """A typed inner path as a door stores it: (the path, a refusal, held).
    A read meets a target by its path, exact or below (_meets), so a tail
    the listing holds (``Security.evtx`` for a listed
    ``Windows/.../Security.evtx``) is reached by no read: the tail of one
    listed path becomes that path; the tail of several is refused, naming
    them. A path the listing holds whole, or that no listing can judge,
    stands as typed. ``held``: whether the listing holds it at all (_lookup:
    True, False, None when there is no listing). ``ask``: what the refusal
    asks of its reader, worded by the door (a door whose resend goes into a
    named field names it); the paths come last, after ": ", so a line cut
    at a bound keeps the ask."""
    if not case_dir or not inner or not (host or image):
        return inner, "", None
    try:
        found = _lookup(case_dir, host, image, inner)[0]
    except Exception:  # noqa: BLE001 - an index that cannot say: as typed
        return inner, "", None
    if not found or _norm_inner(found[0]) == _norm_inner(inner):
        return inner, "", None if found is None else bool(found)
    if len(found) == 1:
        return found[0], "", True
    n = str(len(found)) if len(found) <= 3 else "more than 3"
    return inner, (f"'{inner}' matches {n} files in the listing of {host or image}; {ask}: "
                   + "; ".join(found[:3])), True


def _resolve_promote(case_dir: str, item: dict, typed: dict | None) -> tuple[dict | None, str, str]:
    """A promote's target, resolved against the item's own record and the
    case, never taken from the ruling's text alone: (the target to store,
    None for the item's own as it stands; the refusal; a note for the
    ruling's result). In order:
    - a ``path`` a caller in code gives (a ruling's schema has none) stands
      as written;
    - an item that names its own path keeps it, and the ruling's inner path
      and host are ignored (the note says so): written over it they name a
      file no call carries. The exception is an image-wide target (an
      image, no file in it), which an inner path of that image narrows;
    - a series takes its own folder (source_ref.directory), by id;
    - a hint item (source_hint) with a host keeps it: a host typed over it
      is ignored, and an inner path typed without a host stays as written
      and reaches nothing by itself; a hint without a host takes the typed
      host as any item does;
    - an inner path that is an existing path of the case (_case_path) and
      that the listing does not hold is that case path, with the host the
      ruling or the record names (the one-host default below is for a path
      inside an image);
    - else the host's image and the inner path; the image alone (the host
      typed, no inner path) only for an item with a tool, which its own
      tool closes: a tool-less image-wide target is met by any read of the
      image, so for a tool-less item the host alone is no target.
    Refused: no target a call can reach (has_target), an inner path the
    image's whole listing lacks (_in_listing False), and a new target the
    item's tool reads nothing of (_promote_pair; a folder holding files it
    reads stands, the backstop splits it). Under no listing or
    one in part the target stands as written; the backstop
    (_settle_stored_targets) asks again once the listing is whole."""
    own = dict(item.get("target") or {})
    note = ""
    typed = {k: v for k, v in (typed or {}).items() if v}
    inner, host = str(typed.get("inner_path") or ""), str(typed.get("host") or "")
    said = " and ".join(k for k in ("inner_path", "host") if typed.get(k))
    if typed.get("path"):
        merged = {**own, **typed}
    elif _norm_path(own.get("path") or ""):
        try:
            image = _target(item, case_dir)["image"] if inner and case_dir else ""
        except Exception:  # noqa: BLE001 - an index that cannot say: the own target stands
            image = ""
        if not image or (_case_path(case_dir, inner)
                         and _in_listing(case_dir, str(own.get("host") or host), image, inner) is not True):
            return None, "", (f"kept its own target ({_summary('', own)}); {said} ignored: add a work_item to read "
                              "another file" if said else "")
        merged = {**own, "inner_path": inner}
    else:
        folder = _series_folder(case_dir, item)
        if folder:
            return {**own, "path": folder}, "", (f"adopted with its series' folder {folder} as the target; {said} "
                                                 "ignored" if said else "")
        hint = bool(own.get("source_hint"))
        if hint and host and own.get("host"):
            # A hint names a file of a kind on its host: a host typed over
            # it is noted, not stored (it would map to the host's image, a
            # target any read of the image meets, or move the hint). A hint
            # without a host takes the typed one as any item does.
            typed.pop("host")
            host = ""
            note = f"kept its own target ({_summary('', own)}); host ignored: add a work_item to read another file"
        elif inner and not host and not hint:
            # An inner path typed without a host is the item's own host's,
            # else, on a case with one host, that host's (an entry's rule,
            # parse_director_entries).
            host = str(own.get("host") or "") or _only_host(case_dir)
        image = _host_image(case_dir, host) if host else ""
        case_path = _case_path(case_dir, inner)
        if case_path and _in_listing(case_dir, host, image, inner) is not True:
            # A case file is the host's when the ruling or the record names
            # one: the one-host default is for a path inside an image.
            new = {**own, **({"host": typed["host"]} if typed.get("host") else {}), "inner_path": "",
                   "path": case_path}
            refusal, said = _promote_pair(case_dir, item, new)
            return (None, refusal, "") if refusal else (new, "", said)
        # The host's image alone is a target for an item with a tool (its
        # own tool closes it, _reach); for one without, any read of the
        # image would, so the image needs the inner path.
        wide = bool(image) and bool(inner or item.get("tool"))
        merged = {**own, **typed, **({"host": host} if host else {}), **({"path": image} if wide else {})}
    if not has_target(merged):
        # A due item no call can reach never closes: it would hold the run
        # and be shown every turn. The ruling that stands for such a
        # proposal is keep.
        return None, PROMOTE_NO_TARGET, ""
    if merged.get("path") and merged.get("inner_path") and case_dir and not merged.get("handle"):
        image, where = _image_of(case_dir, str(merged["path"])), str(merged.get("host") or "")
        if image and _in_listing(case_dir, where, image, str(merged["inner_path"])) is False:
            return None, (f"'{merged['inner_path']}' is not in the listing of {where or image}; adopt by id an item "
                          "that names its own target, give an inner_path the listing holds, or keep"), ""
        done, why, _held = _complete_inner(case_dir, where, image, str(merged["inner_path"]), PROMOTE_SEVERAL_ASK) \
            if image else (merged["inner_path"], "", None)
        if why:
            return None, why, ""
        if done != merged["inner_path"]:
            note = f"inner_path completed to {done}"
            merged["inner_path"] = done
    if merged != own:
        refusal, said = _promote_pair(case_dir, item, merged)
        if refusal:
            return None, refusal, ""
        note = "; ".join(x for x in (note, said) if x)
    return (merged if merged != own else None), "", note


def _promote_pair(case_dir: str | None, item: dict, target: dict) -> tuple[str, str]:
    """The promote door's pair check of a tool's item on the target it
    would store (question_plan.pair_refusal, the gate's verdict): (the
    refusal when the tool reads nothing there, a note when the target is a
    folder holding files it reads, which the backstop splits into them,
    _settle_stored_targets); ("", "") when the pair holds or is not known.
    An image-wide target (an image, no inner path) is no call on the image
    file: its own tool's read of any file in it closes it (_reach)."""
    if not (case_dir and item.get("tool") and target.get("path") and not target.get("handle")):
        return "", ""
    if not target.get("inner_path") and _image_of(case_dir, str(target["path"])):
        return "", ""
    from core.question_plan import pair_refusal
    try:
        why, files = pair_refusal(case_dir, {"tool": item.get("tool"), "target": target})
    except Exception:  # noqa: BLE001 - a pair it cannot judge stands, as at the gate
        return "", ""
    if not why:
        return "", ""
    if not files:
        return why, ""
    return "", (f"{target.get('inner_path') or target.get('path')} is a folder: read as the files "
                f"{item.get('tool')} reads in it ({', '.join(files[:4])})")


def _stored_target_fix(case_dir: str, item: dict) -> tuple | None:
    """What a due item's stored target needs when no read can reach it as
    stored, by the door's own rules (_resolve_promote), for an item ruled
    before them or under a listing that became whole since: (new target,
    why) or (None, why it is moot); None for an item to leave alone (its
    path is in the listing, the resolver reads its inner path as a handle,
    a readable or a mount form, or the listing cannot say).
    - a path that is a case file and no image holds no inner path: the
      inner path goes (the item's own target stands);
    - an inner path the listing does not hold that is an existing case
      path, or one the image's whole listing lacks: a series takes its own
      folder, an existing case path becomes the path, anything else is
      moot (no read can reach it);
    - a tool's item whose case path (a folder, or the case path it would
      become), or whose listed inner folder, its tool cannot read:
      _pair_fix (split into the files it reads, else moot)."""
    t = dict(item.get("target") or {})
    path, inner = str(t.get("path") or ""), str(t.get("inner_path") or "")
    image = _image_of(case_dir, path)
    if not image:
        own = _case_path(case_dir, path)
        if own and os.path.isfile(os.path.join(os.path.realpath(case_dir), own)):
            return {**t, "inner_path": ""}, f"{path} is a case file and no image: it holds no inner path"
        if own and not inner and item.get("tool"):
            return _pair_fix(case_dir, item, t)
        return None
    from core.evidence_identity import Resolver
    with Resolver(case_dir) as r:
        if r.name(inner).inner:
            return None
    held = _in_listing(case_dir, str(t.get("host") or ""), image, inner)
    case_path = _case_path(case_dir, inner)
    if held is True:
        done = _complete_inner(case_dir, str(t.get("host") or ""), image, inner)[0]
        fixed = _pair_fix(case_dir, item, {**t, "inner_path": done}, folders_only=True) if item.get("tool") else None
        if fixed:
            return fixed
        return ({**t, "inner_path": done}, f"{inner} completed to the listed path {done}") if done != inner else None
    if held is None and not case_path:
        return None
    folder = _series_folder(case_dir, item)
    if folder or case_path:
        new = {**t, "inner_path": "", "path": folder or case_path}
        fixed = _pair_fix(case_dir, item, new) if case_path and not folder and item.get("tool") else None
        return fixed or (new, f"{inner} is not a path inside {image}")
    return None, f"its target {inner} in {image} is not in the case: no read can reach it"


def _pair_fix(case_dir: str, item: dict, target: dict, *, folders_only: bool = False) -> tuple | None:
    """A target the item's tool cannot read (the plan door's and the gate's
    verdict, question_plan.pair_refusal): a folder holding files the tool
    reads is split as the plan door splits it (question_plan.folder_reads):
    the item becomes its first file, and ``siblings`` (target, why) the
    others, each an item of its own; with none it reads, the item is moot
    with the reason (which names the folder's files and their readers):
    (target, why, siblings), (None, why); None when the pair holds, or,
    ``folders_only``, when the target is no folder (an inner path, by the
    image's listing: a file the tool cannot read fails at the gate)."""
    from core.question_plan import folder_reads, pair_refusal
    inner = str(target.get("inner_path") or "")
    if folders_only and inner:
        from core.contents_index import listed_entry
        host = str(target.get("host") or "")
        entry = listed_entry(case_dir, host, inner, image="" if host else str(target.get("path") or ""))
        if not entry or entry[0] is not True:
            return None
    v = {"tool": item.get("tool"), "target": target, "why": str(item.get("why") or "")}
    why, files = pair_refusal(case_dir, v)
    if not why:
        return None
    split = folder_reads(case_dir, v, files) if files else []
    if not split:
        return None, why
    return (split[0]["target"],
            f"{inner or target.get('path')} is a folder: read as the files {item.get('tool')} reads in it "
            f"({len(split)} of {len(files)} as items)",
            [(s["target"], s["why"]) for s in split[1:]])


_STORED_FIX: dict[tuple, Any] = {}


def _settle_stored_targets(log, case_dir: str | None) -> list[int]:
    """The backstop of the promote door for the due items already stored:
    one whose target names an image and an inner path no read can reach,
    or a case folder or listed inner folder its tool cannot read, is
    given the target the door would give it (a folder: its first file the
    tool reads, the others new items), or becomes moot
    (``unreachable``) with the reason (_stored_target_fix). Never on a
    handle, a listing that is absent or in part, or a listed path the tool
    reads. The lookups run outside the lock and are memoised by the index
    file's state and the target; the item is checked again under the lock.
    Returns the ids that changed."""
    from core.execution_log import _touched
    if not case_dir:
        return []
    def folder_of(t: dict) -> str:
        # A tool's item on a case folder (a resumed run's, or one the
        # promote door stored): its pair is judged too (_pair_fix).
        p = os.path.join(str(case_dir), str(t.get("path") or ""))
        return p if not t.get("inner_path") and not t.get("handle") and os.path.isdir(p) else ""

    with log._lock:
        cands = [{**e, "target": dict(e["target"])} for e in _log_items(log)
                 if e.get("status") == "due" and not is_point(e) and isinstance(e.get("target"), dict)
                 and e["target"].get("path") and not e["target"].get("handle")
                 and ((e["target"].get("inner_path") and "::" not in str(e["target"]["inner_path"]))
                      or (e.get("tool") and folder_of(e["target"])))]
    if not cands:
        return []
    try:
        state = _listing_state(case_dir)
    except Exception:  # noqa: BLE001
        return []
    fixes: dict[int, tuple] = {}
    for e in cands:
        folder = folder_of(e["target"])
        try:
            stamp = os.stat(folder).st_mtime_ns if folder else 0       # a folder's files changed: judged again
        except OSError:
            stamp = 0
        key = (str(case_dir), state, json.dumps(e["target"], sort_keys=True, default=str),
               str((e.get("source_ref") or {}).get("directory") or ""), str(e.get("tool") or ""), stamp)
        if key not in _STORED_FIX:
            if len(_STORED_FIX) > 20_000:
                _STORED_FIX.clear()
            try:
                _STORED_FIX[key] = _stored_target_fix(case_dir, e)
            except Exception:  # noqa: BLE001 - an item it cannot judge stays as stored
                _STORED_FIX[key] = None
        if _STORED_FIX[key] is not None:
            fixes[e["call_id"]] = (e["target"], *_STORED_FIX[key])
    if not fixes:
        return []
    done: list[int] = []
    split: list[tuple[dict, list]] = []
    with log._lock:
        for e in _log_items(log):
            was, new, why, *more = fixes.get(e.get("call_id")) or (None, None, "")
            if was is None or e.get("status") != "due" or e.get("target") != was:
                continue
            if new is not None:
                e["target"], e["retargeted"] = new, why[:300]
                e["args_summary"] = _summary(e.get("tool", ""), new)
                if more and more[0]:
                    split.append((e, more[0]))
            else:
                e["status"], e["moot_by_call_id"], e["unreachable"] = "moot", None, True
                e["moot_reason"] = why[:300]
            _touched(e)
            done.append(e["call_id"])
        if done:
            log._index_version += 1
            log._flush()
        # A folder split into its files (_pair_fix): the item reads the
        # first, each other file is an item of its own, from the same source.
        for e, siblings in split:
            for target, why in siblings:
                new = add_work_item(log, str(e.get("origin") or "director"), e.get("task_ids") or [],
                                    str(e.get("tool") or ""), target, why, status="due",
                                    source_ref=e.get("source_ref"), case_dir=case_dir)
                done.append(new["call_id"])
    return done


# A call id as a model writes one in a note: "call 12", "calls 12/15",
# "call ids 12, 15 and 16", "call_id 12", "Call #12", "call: 12", and the
# trace's own field names "tool_call 12", "tool_call_id 12", "basis_call_id
# 12", "dair_call 12" (the word may follow "_", so no \b before it; a word
# ending in "call", "recall 5", is not one). A lexical shape of how a model
# names a trace call, universal, never a case's. Limits: "#12" alone (an
# item's id in the director's input) and a bare number (a count) are not read
# as calls; a range "calls 5-7" is read as 5; a count after a joiner ("call
# 5, 12 files") is read as call 12 too, so the keep is refused and the
# director rewrites (fails closed); bracketed forms ("calls [12, 15]") and
# other languages are not read. The check reads only whether a named call
# reached the item (_reaches): a call cited for another ground (a same-host
# observation of another file) is refused too.
_CITED_CALL_RE = re.compile(
    r"(?i)(?<![a-z0-9])calls?(?:[ _-]?ids?)?[\s:#=_-]*(\d+(?:\s*(?:[/,&+]|\band\b|\bor\b)\s*#?\d+)*)")


def _cited_calls(text: str) -> list[int]:
    """The call ids a note names (_CITED_CALL_RE), in order, once each."""
    out: list[int] = []
    for m in _CITED_CALL_RE.finditer(text or ""):
        for n in re.findall(r"\d+", m.group(1)):
            if int(n) not in out:
                out.append(int(n))
    return out


def dispose_work_item(log, item_id: int, action: str, basis_call_id: int | None = None,
                      target: dict | None = None, note: str = "") -> dict:
    """``promote`` (a proposal becomes due, with the target _resolve_promote
    gives it: the item's own, else the ruling's checked against the case),
    ``keep`` (a note; every call the note names (_cited_calls) must have
    reached the item's target as a dismissal's basis must, else the keep is
    refused and the item and its earlier note stand; a note naming no call
    is stored as written), ``dismiss`` (only with a basis call that reached
    the target and read it or failed to; a reason alone is refused). A
    promote that set aside part of the ruling says so under ``note``."""
    from core.execution_log import _touched
    from core.forensic_citation import own_words_entry
    # Only the calls the ruling names are worked out, not every call's: a
    # dismissal's basis, the calls a keep note cites. An id a keep note
    # cites that is a work item is the ruling's way of naming an item
    # (call_id), not a call: skipped. Any other id that is not a tool call
    # of a forensic tool (own words, a director or deferred entry, no
    # entry) reaches nothing.
    case = _case_dir(log)
    named = ([basis_call_id] if action == "dismiss" else
             _cited_calls(str(note or "")[:300]) if action == "keep" else [])
    named = [c for c in named if c is not None]
    views: dict[int, dict | None] = {}
    if named:
        with log._lock:
            entries = {e.get("call_id"): e for e in log._entries if e.get("call_id") in named}
        for cid in named:
            e = entries.get(cid)
            if action == "keep" and e is not None and e.get("type") == "work_item":
                continue
            views[cid] = (_call_view(e, case_dir=case) if e is not None and e.get("type") == "tool_call"
                          and not own_words_entry(e) else None)
    resolved = seen = None
    said = ""
    if action == "promote":
        # The target is resolved outside the lock (the listing, the ledger
        # and the disk are asked); the item is asked again under it.
        with log._lock:
            seen = next(({**e, "target": dict(e.get("target") or {})} for e in _log_items(log)
                         if e.get("call_id") == item_id), None)
        if seen is not None and not is_point(seen) and seen.get("status") in OPEN:
            resolved = _resolve_promote(_case_dir(log), seen, target)
    with log._lock:
        item = next((e for e in _log_items(log) if e.get("call_id") == item_id), None)
        if item is None:
            return {"ok": False, "error": f"no work item #{item_id}"}
        if is_point(item):
            # A review point is an open question about a class on a host,
            # no read: a target would make it due with nothing to close it,
            # a note would stand as its state. Only a review closes it.
            return {"ok": False, "error": f"{action} of #{item_id} refused: #{item_id} {POINT_RULING}"}
        if item.get("status") not in OPEN:
            # A closed item keeps its record (a failure, a read, a basis):
            # no ruling rewrites it.
            return {"ok": False, "error": (f"#{item_id} is {item.get('status')}: closed items take no ruling; "
                                           "rulings are for due and proposed items")}
        if action == "promote":
            if resolved is None or seen["target"] != (item.get("target") or {}):
                # The item changed while its target was resolved.
                resolved = _resolve_promote(_case_dir(log), item, target)
            new, refusal, said = resolved
            if refusal:
                return {"ok": False, "error": f"promote of #{item_id} refused: {refusal}"}
            if new is not None:
                item["target"] = new
                item["args_summary"] = _summary(item.get("tool", ""), new)
            if item.get("status") == "proposed":
                item["status"] = "due"
        elif action == "keep":
            missed = [c for c, v in views.items() if v is None or not _reaches(item, v, case)]
            if missed:
                # The first five ids keep the guidance inside the refused
                # line's 300 characters.
                ids = (", ".join(str(c) for c in missed[:5])
                       + (f" and {len(missed) - 5} more" if len(missed) > 5 else ""))
                s = "s" if len(missed) > 1 else ""
                if not has_target(item.get("target")):
                    # No call reaches an item without a target (_reach), so
                    # the refusal offers no call to name; the one open way
                    # is a note without a citation.
                    return {"ok": False, "error": (f"keep of #{item_id} refused: #{item_id} has no target a call "
                                                   f"can reach, so its note cannot cite call{s} {ids} as having "
                                                   "read or listed it; keep it with a note that names no call")}
                return {"ok": False, "error": (f"keep of #{item_id} refused: its note names "
                                               f"call{s} {ids}, which neither read "
                                               "nor failed to read this item's target; name a call that did, "
                                               "or keep it with a note that names no call")}
            item["keep_note"] = str(note or "")[:300]
        elif action == "dismiss":
            basis = views.get(basis_call_id)
            if basis is None or not _reaches(item, basis, case):
                return {"ok": False, "error": (f"dismiss of #{item_id} refused: call {basis_call_id} neither "
                                               "read nor failed to read its target")}
            item["status"] = "dismissed"
            item["basis_call_id"] = basis_call_id
            item["note"] = str(note or "")[:300]
        else:
            return {"ok": False, "error": f"unknown action {action!r}"}
        _touched(item)
        log._index_version += 1
        log._flush()
        return {"ok": True, "item": item, **({"note": said} if said else {})}


def resolve_items(log, origin: str, source_ref: dict, outcome: str, status: str = "resolved") -> list[int]:
    """Close the open items of ``origin`` whose source_ref holds every key
    of ``source_ref`` as ``status`` (resolved: a condition outside the
    trace was met, such as a view row filling; moot: the reason for the
    item went, such as the row leaving its view). Returns the ids closed."""
    from core.execution_log import _touched
    done: list[int] = []
    with log._lock:
        for e in _log_items(log):
            ref = e.get("source_ref") or {}
            if e.get("origin") == origin and e.get("status") in OPEN and all(ref.get(k) == v for k, v in source_ref.items()):
                e["status"], e["outcome"] = status, outcome
                _touched(e)
                done.append(e["call_id"])
        if done:
            log._index_version += 1
            log._flush()
    return done


# ── series items: one item per series and member set ─────────────────────

def series_why(s: dict) -> str:
    """A series item's reason, from the series check's state of the series
    (core.source_sets.series_states)."""
    return f"{s['examined']} of {s['total']} {s['pattern']} under {s['directory']} read"


def _series_members(s: dict) -> str:
    return hashlib.sha1("\n".join(sorted(s["members"])).encode("utf-8", "replace")).hexdigest()[:12]


def _series_key(s: dict) -> str:
    """A series item's identity: the series (directory, pattern) and its
    member set, never its count, which moves with every member read."""
    return f"series:{s['directory']}/{s['pattern']}:{_series_members(s)}"


def _series_ref(s: dict) -> dict:
    """What a series item keeps of its series: the directory and pattern
    that name it, its member set (a digest), and the first unread members
    with how many there are (the report names them)."""
    return {"kind": "series", "directory": s["directory"], "pattern": s["pattern"],
            "members": _series_members(s), "unread": list(s["unexamined"][:3]), "unread_n": len(s["unexamined"])}


def _series_of(item: dict) -> tuple[str, str]:
    """(directory, pattern) of a series item, ("", "") when it names none.
    An item stored without a pattern is read from its reason's frame
    ("<n> of <m> <pattern> under <directory> read", the directory its
    own); a reason that does not fit the frame whole names none."""
    ref = item.get("source_ref") or {}
    directory, pattern = str(ref.get("directory") or ""), str(ref.get("pattern") or "")
    if directory and not pattern:
        m = re.fullmatch(r"\d+ of \d+ (.+) under " + re.escape(directory) + " read", str(item.get("why") or ""))
        pattern = m.group(1) if m else ""
    return (directory, pattern) if directory and pattern else ("", "")


def _series_text(item: dict) -> str:
    """A series item's state for the report: its reason and the unread
    members it last stored (the first of them, then how many more). An
    item stored without them gives its reason alone."""
    ref = item.get("source_ref") or {}
    unread = [str(u) for u in ref.get("unread") or []]
    more = int(ref.get("unread_n") or 0) - len(unread)
    return str(item.get("why") or "") + (
        "; unread " + ", ".join(unread) + (f" and {more} more" if more > 0 else "") if unread else "")


def _own_folder(item: dict) -> bool:
    """Whether a series item's target is its series' own folder, so a call
    that closed it was pointed at the whole set."""
    t = item.get("target") or {}
    path = _norm_path(t.get("path") or "")
    return bool(path) and path == _norm_path((item.get("source_ref") or {}).get("directory") or "") \
        and not (t.get("inner_path") or t.get("handle") or t.get("source_hint"))


def _walk_saw(scan, case_dir: str, directory: str) -> bool:
    """Whether the series walk saw ``directory``: it yielded a file of it,
    or the directory is gone and the walk yielded a file at or under its
    parent. One that stands with no file (an off-line mount's empty point)
    or lies behind a link that does not resolve was not seen."""
    if directory in scan.walked:
        return True
    if os.path.lexists(os.path.join(str(case_dir), directory)):
        return False
    parent = directory.rpartition("/")[0]
    return any(not parent or w == parent or w.startswith(parent + "/") for w in scan.walked)


def settle_series(log, case_dir: str | None, scan=None, *, due_only: bool = False) -> list[int]:
    """Bring the open series items in line with the series check
    (core.source_sets.series_states), the one place a series item's own
    condition is asked again; a call closes such an item only through a
    target a promote gave it. A proposal follows the check's word (the
    examined members, the list the obligation names); a due item the reads
    a read item closes by and the leaves (the check's ``read``), so words
    that are no read never close adopted work. Every member counted:
    resolved. A series the check no longer finds in a directory its walk
    saw (_walk_saw): a proposal is moot (it may be made again when the set
    returns); a due item keeps its target and that target's close. Still in
    part: the reason, the unread members and, when the member set changed,
    the fingerprint are rewritten in place (id, status, keep note and
    showings stay), so a count that moves makes no second item and changes
    no digest of the order. Two open items of one series (a trace written
    before items followed their series): the newest due one, else the
    newest, stays and the others are moot.

    Nothing is written for a series with no member examined (a read that
    left the trace's window says nothing), for a scan that cannot say or
    whose walk was cut at its bound (an absent or smaller set may be an
    unwalked one), and when the log is not this case's: a report built for
    another case prints the stored state. A process started in the case
    directory binds its log to the case (ExecutionLog._auto_recover) and
    settles too; its write merges with a running writer's on flush. The
    scan runs outside the log's lock, which only the item writes take, and
    only when an open series item stands; ``due_only``: only when a due
    one does (the finish readers and the label count due items, and a
    proposal holds nothing). Returns the ids that changed."""
    from core.execution_log import _touched
    if not case_dir:
        return []
    # A failed series item (one stored before a call's failure was its
    # attempt, _close_by) is due again here: a failure is no state of the set.
    asked = ("due", "failed") if due_only else (*OPEN, "failed")
    with log._lock:
        if not any(e.get("origin") == "series" and e.get("status") in asked for e in _log_items(log)):
            return []
    if os.path.realpath(_case_dir(log) or os.sep) != os.path.realpath(str(case_dir)):
        return []
    if scan is None:
        from core.source_sets import series_states
        scan = series_states(case_dir, memo=True)
    if scan is None or scan.cut:
        return []
    from core.source_sets import MIN_SERIES_MEMBERS
    done: list[int] = []
    with log._lock:
        items = [e for e in _log_items(log) if e.get("origin") == "series"
                 and (e.get("status") in OPEN or e.get("status") == "failed" and _series_of(e)[1])]
        for e in items:
            if e.get("status") == "failed":
                prior = e.get("basis_call_id")
                attempts = e.setdefault("attempts", [])
                if prior and prior not in attempts:
                    attempts.append(prior)
                e.update(status="due", basis_call_id=None, closed_by_tool="", outcome="")
                _touched(e)
                done.append(e["call_id"])
        first: dict[tuple[str, str], dict] = {}
        for e in items:
            k = _series_of(e)
            best = first.get(k)
            if k[1] and (best is None or (e.get("status") == "due", e["call_id"])
                         > (best.get("status") == "due", best["call_id"])):
                first[k] = e
        for e in items:
            directory, pattern = _series_of(e)
            if not pattern:
                continue
            due = e.get("status") == "due"
            s = scan.series.get((directory, pattern))
            if first[(directory, pattern)] is not e:
                e["status"], e["moot_by_call_id"] = "moot", None
                e["moot_reason"] = f"the same series as #{first[(directory, pattern)]['call_id']}"
            elif s is None:
                if due or not _walk_saw(scan, case_dir, directory):
                    continue
                e["status"], e["moot_by_call_id"] = "moot", None
                e["moot_reason"] = (f"the series check no longer finds {pattern} under {directory} (fewer than "
                                    f"{MIN_SERIES_MEMBERS} non-empty members)")[:300]
            elif not s["examined"]:
                continue
            elif (s["read"] if due else s["examined"]) == s["total"]:
                e["status"] = "resolved"
                e["outcome"] = (f"the series check finds every member {'read or left' if due else 'examined'}, "
                                f"{s['total']} of {s['total']} {pattern} under {directory}")[:300]
            else:
                if due:
                    s = {**s, "examined": s["read"], "unexamined": s["unread"]}
                had = e.get("source_ref") or {}
                ref = {**had, **_series_ref(s)}
                why = series_why(s)[:400]
                fp = e.get("fingerprint") if had.get("members") == ref["members"] else \
                    fingerprint("series", "", None, "", _series_key(s))
                if (why, ref, fp) == (e.get("why"), had, e.get("fingerprint")):
                    continue
                e["why"], e["source_ref"], e["fingerprint"] = why, ref, fp
            _touched(e)
            done.append(e["call_id"])
        if done:
            log._index_version += 1
            log._flush()
    return list(dict.fromkeys(done))


def propose_series(log, scan, limit: int = 8) -> list[dict]:
    """Propose the series the check finds read in part (the first ``limit``
    of core.source_sets.partial_series, the list the obligation and the
    nudge name), one item per series and member set. A series with an open
    item gets none (settle_series keeps that item current). A closed item
    of the same member set stands for the series, which is not proposed
    again, unless a call closed that item through a target other than the
    series' own folder (a promote may name one member): the read of that
    target says nothing of the set, and the series is proposed again under
    a key that carries the closed item's id."""
    from core.source_sets import partial_series
    with log._lock:
        items = [dict(e) for e in _log_items(log) if e.get("origin") == "series"]
    open_now = {_series_of(i) for i in items if i.get("status") in OPEN}
    made: list[dict] = []
    for s in partial_series(scan, limit):
        if (s["directory"], s["pattern"]) in open_now:
            continue
        key = _series_key(s)
        while True:
            fp = fingerprint("series", "", None, "", key)
            other = next((i for i in items if i.get("fingerprint") == fp and i.get("status") in CLOSED
                          and i.get("basis_call_id") and not _own_folder(i)), None)
            if other is None:
                break
            key = f"{key}:{other['call_id']}"
        made.append(log.add_work_item("series", [], "", None, series_why(s), status="proposed",
                                      source_ref=_series_ref(s), extra_key=key))
    return made


def close_item(log, item_id: int, status: str, outcome: str, call_ids: Iterable[int] = ()) -> dict | None:
    """Close one item as its executor ended it (the frontier: ``resolved``
    when it yielded, ``dismissed`` when not, ``failed`` on an error), with
    the calls it made as the basis. An item a call of its own already
    closed keeps that status; the run's record is added either way."""
    from core.execution_log import _touched
    with log._lock:
        item = next((e for e in _log_items(log) if e.get("call_id") == item_id), None)
        if item is None:
            return None
        if item.get("status") in OPEN:
            item["status"] = status
            item["outcome"] = str(outcome or "")[:300]
        item["item_calls"] = [int(c) for c in call_ids][:200]
        _touched(item)
        log._index_version += 1
        log._flush()
        return item


def moot_items(log, case_dir: str | None) -> list[int]:
    """Items of plan, director and proposal origins whose every question has
    left the actionable set: an answered question never says the host is
    done, so such an item stays due (``outlived_question``, counted like a
    source item, ranked after the open questions' items) until the class
    its target names on its host is decided (read, parsed or left with a
    same-host observation), and then becomes moot with that reason. An item
    whose target names no class of the evidence has nothing to observe it
    by and becomes moot with the call that closed its last question, saying
    so. An index item (a proposal of the case index, adopted or not) serves
    no question, so its class alone decides it: it becomes moot when every
    class its target names was read or left (INDEX_RETIRING_STATES), and is
    otherwise untouched. A director entry on the same target merges into
    the index item (add_work_item: the fingerprint has no origin), which
    keeps its origin and gains the question: it then outlives the question
    like a plan item, and its class retires it on the index states too,
    since it still names one member. Source and absence items stay, and so do review
    points (is_point): an answered question settles no host, a review or
    the point's class does. First, whatever the questions say (a case with
    no question file too): a due item whose stored target no read can reach
    is given a reachable one or becomes moot (_settle_stored_targets). One
    resolver and one index connection serve the whole pass. Returns the
    ids that changed."""
    from core.execution_log import _touched
    try:
        n: list[int] = _settle_stored_targets(log, case_dir)
    except Exception:  # noqa: BLE001 - the backstop never costs the turn
        n = []
    tasks = _task_status(case_dir)
    from core.investigation_tasks import ACTIONABLE_STATUSES
    closer: dict[str, int] | None = None
    classes: dict | None = None
    resolver = None
    try:
        with log._lock:
            for e in _log_items(log):
                if e.get("status") not in OPEN or e.get("origin") in SURVIVES_CLOSE or is_point(e):
                    continue
                ids = [t for t in e.get("task_ids") or [] if t in tasks]
                if (not ids and e.get("origin") != "index") or any(tasks[t] in ACTIONABLE_STATUSES for t in ids):
                    continue
                if classes is None:
                    classes = _ledger_classes(case_dir)
                    resolver = _resolver(case_dir) if classes else None
                states = INDEX_RETIRING_STATES if e.get("origin") == "index" else RETIRING_STATES
                if not ids:
                    # An index item with no question: decided by its class alone.
                    decided = retired_classes(e, case_dir, classes, states, resolver) if classes else None
                    if not decided:
                        continue
                    e["status"] = "moot"
                    e["moot_by_call_id"] = None
                    e["moot_reason"] = "; ".join(_retired_why(c) for c in decided[:3])
                else:
                    decided = _target_classes(e, case_dir, classes, resolver) if classes else None
                    if closer is None:
                        closer = _task_close_calls(log)
                    closed_by = max((closer.get(t, 0) for t in ids), default=0) or None
                    if decided is None:
                        e["status"] = "moot"
                        e["moot_by_call_id"] = closed_by
                        e["moot_reason"] = (f"the question was closed by call {closed_by or '?'}; its target names "
                                            "no class of the evidence to observe it by")
                    elif all(c.get("state") in states for c in decided):
                        e["status"] = "moot"
                        e["moot_by_call_id"] = None
                        e["moot_reason"] = "; ".join(_retired_why(c) for c in decided[:3])
                    elif not e.get("outlived_question"):
                        e["outlived_question"] = True        # stays due: no same-host observation yet
                    else:
                        continue
                _touched(e)
                n.append(e["call_id"])
            if n:
                log._index_version += 1
                log._flush()
    finally:
        if resolver is not None:
            resolver.close()
    return n


# The class states that retire an item its question outlived: the class was
# read, its parse is on disk, or it was left with a checked reason.
RETIRING_STATES = frozenset({"read", "parsed", "left"})
# The states that retire an index item, which names one member and serves no
# question: "parsed" is left out, since a class is parsed when another member
# was processed and this one was not (a member a parse did cover is closed by
# its own processed reach), and that state is open, with its next step.
INDEX_RETIRING_STATES = frozenset({"read", "left"})


def retired_classes(item: dict, case_dir: str | None, classes: dict, states: frozenset,
                    resolver=None) -> list[dict] | None:
    """The classes an item's target names (_target_classes) when every one
    is in ``states``, so they decide the item; None when it names none or one
    is still open. ``states``: the set of the item's origin (RETIRING_STATES,
    or INDEX_RETIRING_STATES for an index item), named by every caller.
    ``resolver``: one shared by a whole pass."""
    decided = _target_classes(item, case_dir, classes, resolver)
    return decided if decided and all(c.get("state") in states for c in decided) else None


def _resolver(case_dir: str | None):
    """One evidence resolver for a pass over many items; None when the case
    has no index to open."""
    if not case_dir:
        return None
    try:
        from core.evidence_identity import Resolver
        return Resolver(case_dir)
    except Exception:  # noqa: BLE001
        return None


def _ledger_classes(case_dir: str | None) -> dict:
    """{(item path, label casefold): class unit} of the coverage ledger. A
    class names its item by the item's id, which equals the item's case
    path only while the id sanitiser (coverage_ledger._unit_id) leaves the
    path as it is: the path is read from the item, the join every other
    reader of the ledger makes. A class whose item the ledger lacks is
    skipped."""
    try:
        from core.coverage_ledger import load_ledger
        led = load_ledger(case_dir) if case_dir else {}
    except Exception:  # noqa: BLE001
        return {}
    items = led.get("items") or {}
    out: dict = {}
    for c in (led.get("classes") or {}).values():
        item = items.get(c.get("item")) if isinstance(c, dict) else None
        if isinstance(item, dict) and item.get("path"):
            out[(str(item["path"]), str(c.get("label") or "").casefold())] = c
    return out


def _target_classes(item: dict, case_dir: str | None, classes: dict, resolver=None) -> list[dict] | None:
    """The ledger class units an item's target names (an entry of an image
    by its index class and the format class of its suffix, an image-wide
    target by every class of the image, a case file that is an item by
    every class of that item, a file below a collected tree's folder by its
    own class there); None when it names none. ``resolver``: a shared
    evidence resolver whose index connection also serves the entry lookup
    (none: one of each per call)."""
    if not case_dir:
        return None
    try:
        tg = _target(item, case_dir, resolver)
    except Exception:  # noqa: BLE001
        return None
    out: list[dict] = []
    if tg.get("image"):
        out = [c for (img, _l), c in classes.items() if img == tg["image"]]
    else:
        entry_ids = [i for k, i in (x[:2] for x in tg.get("ids") or () if len(x) >= 2) if k == "entry"]
        files = [i for k, i in (x[:2] for x in tg.get("ids") or () if len(x) == 2) if k == "file"]
        if entry_ids:
            try:
                from contextlib import closing, nullcontext
                from core.contents_index import _connect
                shared = resolver is not None and resolver.con is not None
                con = resolver.con if shared else _connect(case_dir)
                if con is not None:
                    with (nullcontext(con) if shared else closing(con)):
                        from core.evidence_disposition import REFUTED, _label, suffix_label
                        q = ",".join("?" * len(entry_ids))
                        for img, raw, name, refuted in con.execute(
                                f"SELECT image, class, name, {REFUTED} FROM entries WHERE id IN ({q})", entry_ids):
                            # Every class the member rule counts the entry in.
                            for label in (_label(raw)[0].casefold(), suffix_label(name, bool(refuted))):
                                c = classes.get((str(img), label)) if label else None
                                if c is not None and c not in out:
                                    out.append(c)
            except Exception:  # noqa: BLE001
                pass
        if files:
            # A case file that is an item (a loose file, a memory image the
            # container pattern does not list): every class of that item. A
            # file strictly below an item's folder: its own class there, by
            # the member rule the classes were built by (_member_labels), in
            # the nearest item folder above it. The branch runs on every
            # pass for as long as the item is due, so the classes are grouped
            # by path once and the holder is found by walking the file's
            # folders up, not by a scan of every class per file.
            by_path: dict[str, list[dict]] = {}
            for (it, _l), c in classes.items():
                by_path.setdefault(it, []).append(c)
            for rel in files:
                own = by_path.get(rel)
                if own:
                    out += [c for c in own if c not in out]
                    continue
                held = os.path.dirname(rel)
                while held and held not in by_path:
                    held = os.path.dirname(held)
                for label in _member_labels(held, rel) if held else ():
                    c = classes.get((held, label))
                    if c is not None and c not in out:
                        out.append(c)
    return out or None


@functools.lru_cache(maxsize=65536)
def _member_labels(holder: str, rel: str) -> tuple[str, ...]:
    """The casefolded labels a file below a collected tree's folder is
    counted under there (_tree_members, the rule the classes were built
    by). A pure function of the two paths and the static value rules, so
    the answer is kept per (holder, path) across passes; past the bound a
    path's labels are computed again, correct but slower."""
    from core.evidence_disposition import _tree_members
    return tuple(label.casefold() for label in _tree_members({"path": holder}, [{"path": rel}]))


def _retired_why(c: dict) -> str:
    """Why a class retires an item: its state on its host, and the leave's
    proof calls when it was left."""
    where = f" on {c['host']}" if c.get("host") else ""
    calls = ", ".join(str(x) for x in (c.get("proof_call_ids") or [])[:3])
    how = {"read": "was read", "parsed": "was parsed"}.get(str(c.get("state")), "was left")
    return f"its class {c.get('label')}{where} {how}" + (f" (proof calls {calls})" if calls and how == "was left" else "")


def _task_status(case_dir: str | None) -> dict[str, str]:
    if not case_dir:
        return {}
    try:
        from core.investigation_tasks import load_tasks
        return {str(t.get("id")): str(t.get("status") or "") for t in load_tasks(case_dir).get("tasks") or []
                if isinstance(t, dict) and t.get("id")}
    except Exception:  # noqa: BLE001
        return {}


def _task_close_calls(log) -> dict[str, int]:
    """The last call that updated each question (the call a moot item names)."""
    out: dict[str, int] = {}
    for e in log._entries:
        if e.get("type") == "tool_call" and "update_investigation_task" in str(e.get("cmd") or "") + str(
                e.get("mcp_tool") or ""):
            m = re.search(r"task-\d+", str(e.get("args") or ""))
            if m:
                out[m.group(0)] = int(e.get("call_id") or 0)
    return out


def retire_protocol_intents(log, note: str) -> int:
    """Open and prescribed protocol intents of a resumed trace become
    ``retired`` (no deferral: nothing will ever re-run them)."""
    from core.execution_log import _touched
    n = 0
    with log._lock:
        for e in log._entries:
            if e.get("type") == "deferred_intent" and e.get("status") in ("open", "prescribed"):
                e["status"] = "retired"
                e["note"] = note
                _touched(e)
                n += 1
        if n:
            log._deferred_latch = False
            log._index_version += 1
            log._flush()
    return n


# ── the matcher ───────────────────────────────────────────────────────────

def _call_view(entry: dict, args: dict | None = None, *, case_dir: str | None = None, resolver=None) -> dict:
    """What a trace call read and named (core.evidence_identity.call_reads),
    its tool and its pattern text. ``args``: the typed arguments when the
    caller has them (live)."""
    from core.coverage_ledger import _entry_tool
    from core.evidence_identity import call_args, call_reads
    typed = args
    args = call_args(entry, args)
    tool = _entry_tool(entry) or listed(str(entry.get("mcp_tool") or ""))
    case = case_dir or _active_case()
    reads = call_reads(case, entry, typed, resolver=resolver) if case else {}
    pattern = " ".join(str(_held_where(v) if k == "where" else v) for k in _PATTERN_KEYS if (v := args.get(k)))
    pattern = re.sub(r"\\(.)", r"\1", pattern).casefold()
    return {"entry": entry, "tool": listed(tool), "reads": reads, "pattern": pattern, "args": args,
            "typed": typed, "case": case}


def _held_where(where: Any) -> str:
    """The items of a where filter that name what a matching row holds, as
    the toolbox coerces the filter (a list sent as text is the list): a
    negated item (tools.tabular.NEGATED_OPS) names what the rows lack, and an
    item the tool cannot parse selects nothing; neither gives a search term."""
    from core.tool_arg_coerce import coerce_value
    from tools.tabular import NEGATED_OPS, split_where_item
    items = coerce_value(where, {"type": "array", "items": {"type": "string"}})
    held = []
    for raw in items if isinstance(items, list) else ():
        try:
            if split_where_item(raw)[1] not in NEGATED_OPS:
                held.append(raw)
        except ValueError:
            continue
    return " ".join(held)


def _active_case() -> str:
    try:
        from core.paths import active_case_dir
        return active_case_dir() or ""
    except Exception:  # noqa: BLE001
        return ""


def takes_target(schema: dict | None) -> bool:
    """Whether a tool's input schema lets a call carry an item's target:
    _reaches finds the target among a call's string arguments, whatever
    their names (_call_view), so a tool with no string-valued parameter can
    never close an item. Unknown (None) is no refusal.
    Any string parameter counts, also one that cannot name a file
    (a job id, a pattern); such a tool's item passes and still never closes.
    A schema-declared input role per parameter is the upgrade."""
    if schema is None:
        return True

    def stringy(v: Any) -> bool:
        if not isinstance(v, dict):
            return False
        if v.get("type") == "string":
            return True
        if v.get("type") == "array":
            return stringy(v.get("items"))
        return any(stringy(x) for x in (v.get("anyOf") or v.get("oneOf") or []))
    return any(stringy(v) for v in (schema.get("properties") or {}).values())


def has_target(target: dict | None) -> bool:
    """Whether a target is one a call can reach, so an item on it can
    close: a case path (normalised; a bare "./" is none), or a source
    hint. A host alone, or an inner path without the image it is in, is
    not: ``_reaches`` matches a call by exactly these two values, so an
    item without them stays open for good."""
    t = target or {}
    return bool(_norm_path(t.get("path") or "") or t.get("source_hint"))


_TARGETS: dict[tuple, dict] = {}


def _target(item: dict, case_dir: str, resolver=None) -> dict:
    """What an item's target names (core.evidence_identity): its handle, else
    its path and inner path, else its path; ``image`` for an image-wide
    target (an image and no file inside it), ``folder`` for a case folder.
    A source hint alone (a file of a kind on a host) names no one file."""
    from core.evidence_identity import Resolver
    t = item.get("target") or {}
    own = resolver is None
    r = resolver or Resolver(case_dir)
    try:
        key = (r.generation, json.dumps(t, sort_keys=True, default=str))
        hit = _TARGETS.get(key)
        if hit is not None:
            return hit
        path, inner, handle = str(t.get("path") or ""), str(t.get("inner_path") or ""), str(t.get("handle") or "")
        out: dict = {"ids": frozenset(), "image": "", "folder": "", "hint": str(t.get("source_hint") or ""),
                     "host": str(t.get("host") or "")}
        # The image as the case names it (a director may write it in another
        # case); an inner path that is the image itself names no file in it
        # (parse_director_entries' rule, for an item stored before it).
        img = r.match_image(_norm_path(path)) if path else None
        if img and inner and (_norm_inner(inner) == _norm_inner(path) or r.match_image(_norm_path(inner))):
            inner = ""
        if handle:
            n = r.name(handle)
            out["ids"] = n.ids | n.inner
        elif path and inner and r.name(inner).inner:
            # An inner path written as a handle or under the readable form
            # (an item stored before parse_director_entries made it true).
            n = r.name(inner)
            out["ids"] = n.ids | n.inner
        elif path and inner:
            image = img["rel"] if img else (r.name(path).image or (_norm_path(path) if _is_container(path) else ""))
            n = r.name(f"{image}::{inner.lstrip('/')}" if image else f"{path.rstrip('/')}/{inner.lstrip('/')}")
            out["ids"] = n.ids | n.inner | ({("inner", image, _norm_inner(inner))} if image else frozenset())
        elif path and img:
            out["image"] = img["rel"]              # an image, no file inside it
        elif path:
            n = r.name(path)
            if n.folder:
                out["folder"], out["ids"] = _norm_path(path), n.ids
            elif n.image and (n.image in r.meta() or _is_container(n.image)) \
                    and not any(k == "entry" for k, _i in n.ids) and not n.paths:
                out["image"] = n.image             # an image, no file inside it
            else:
                out["ids"] = n.ids | n.paths       # a mount path: also the case path
        if len(_TARGETS) > 20_000:
            _TARGETS.clear()
        _TARGETS[key] = out
        return out
    finally:
        if own:
            r.close()


def _reach(item: dict, call: dict, case_dir: str, resolver=None) -> str:
    """How a call reached an item's target, by what the call read (its
    ``reads``, core.evidence_identity.call_reads) against what the target
    names (_target): "read" (a file of the target by name), "processed"
    (its parser reported processing it), "swept" (a folder holding the target that
    the call was pointed at, with no report of what it processed), "listed"
    (named only), "" (not reached). A search must also carry the target's
    pattern terms; an image-wide item is reached by an in-image name of the
    image, and closed only by its own tool."""
    t = item.get("target") or {}
    if not has_target(t):
        return ""
    reads = call.get("reads") or {}
    if case_dir and call.get("case") != case_dir:
        from core.evidence_identity import call_reads
        reads = call_reads(case_dir, call["entry"], call.get("typed"), resolver=resolver)
    tg = _target(item, case_dir, resolver)
    kind = tool_kind(item.get("tool") or "")
    level = ""
    if tg["image"]:
        if tg["image"] in reads.get("images", ()):
            level = "read" if not item.get("tool") or kind == "search" or call["tool"] == item["tool"] else ""
    elif tg["folder"]:
        if tg["folder"] in {_norm_path(f) for f in reads.get("folders", ())}:
            # A folder whose expansion stopped at its bound (the call's
            # ``cut``: N of M files) was read in part: the call named it,
            # which is an attempt and closes no read of the folder.
            cut = {_norm_path(str(c[0]).strip().rstrip("/")) for c in reads.get("cut", ())}
            level = "listed" if tg["folder"] in cut else "read"
    elif tg["ids"]:
        ids = tg["ids"]

        def where(entries: list) -> dict:
            # The index's place of an entry a parser stamped (as _hint_reach
            # maps entries), for a target that is a folder inside an image.
            if resolver is not None:
                return resolver.where(entries)
            from core.evidence_identity import Resolver
            with Resolver(case_dir) as own:
                return own.where(entries)
        # A stamped entry below the target is the target processed only for
        # a call pointed at a folder that holds the target (a sweep its
        # report upgrades): a parse of one file there, a copy included, is
        # no parse of the folder.
        swept = bool(_meets(ids, reads.get("folder", frozenset())))
        for key, name in (("content", "read"), ("processed", "processed"), ("folder", "swept"),
                          ("listed", "listed")):
            how = _meets(ids, reads.get(key, frozenset()), where if key == "processed" and swept else None)
            # A file below a folder the item names is the item's work only
            # when its own tool read it: another reader of one file there
            # did not do what the item plans.
            if how == "below" and item.get("tool") and kind != "search" and call["tool"] != item["tool"]:
                how = ""
            if how:
                level = name
                break
    elif tg["hint"]:
        level = _hint_reach(tg, reads, case_dir, resolver)
    if level and kind == "search":
        terms = _pattern_terms(t.get("pattern") or "")
        if any(term not in call["pattern"] for term in terms):
            return ""
        level = "read"
    win = target_window(t)
    if level and win:
        # A windowed item: the call's window must meet the item's, and the
        # reads (this call and the earlier ones, window_parts) cover it, by
        # one call or by a union; short of that the call is an attempt.
        part = _window_part(item, call)
        if part is None:
            return ""
        if not _covers([tuple(x) for x in item.get("window_parts") or []] + ([part] if part else []), *win):
            return "listed"
    return level


def _window_part(item: dict, call: dict) -> tuple[str, str] | tuple[()] | None:
    """The part of a windowed item's window a call that reached its target
    read: the call's own window (tools.tabular._window of its arguments)
    clipped to the item's; for a call with no window all of it, but () (met
    the item, covers none of it) for a search whose view was cut
    (universal_from_truncated.view_cut_reason: a capped page, a truncation),
    since its rows come in file order and may hold none of the window's;
    None when the two miss each other, or the item names no terms and the
    call selects rows (a where, a pattern): such an item asks for every row
    of its window. A windowed read has no capping rule, as for an item with
    no window: its first page is rows of the window. Ceiling: a call that
    is no search (a text read of the table in pages) covers the window
    whatever its view."""
    win = target_window(item.get("target"))
    if not win:
        return None
    if not _pattern_terms((item.get("target") or {}).get("pattern") or "") and call.get("pattern"):
        return None
    from tools.tabular import _window
    args = call.get("args") or {}
    cw = _window(args.get("time_start"), args.get("time_end"))
    if cw is None:
        from tools._gates.universal_from_truncated import view_cut_reason
        cut = tool_kind(call.get("tool") or "") == "search" and view_cut_reason(call.get("entry") or {})
        return () if cut else win
    part = (max(cw[0], win[0]), min(cw[1], win[1]))
    return part if part[0] <= part[1] else None


def _meets(target: frozenset, got: frozenset, where=None) -> str:
    """How what a call read meets a target's identities: "same" (one in
    common), "below" (a path inside an image below the target's path in it:
    a file of the folder the target names; with ``where``, entry ids ->
    {id: (host, image, volume, path)}, also an entry at such a path, the
    form a parser's stamped file and a read copy take), "" (not at all)."""
    if target & got:
        return "same"
    inner = [(i[1], i[2]) for i in target if i[0] == "inner"]
    if not inner:
        return ""

    def under(img: str, p: str) -> bool:
        return any(img == ti and p.startswith(tp + "/") for ti, tp in inner)
    if any(g[0] == "inner" and under(g[1], g[2]) for g in got):
        return "below"
    entries = [g[1] for g in got if g[0] == "entry"]
    if where is not None and entries and any(under(str(img or ""), _norm_inner(str(p or "")))
                                             for _h, img, _v, p in where(entries).values()):
        return "below"
    return ""


def _hint_reach(tg: dict, reads: dict, case_dir: str, resolver=None) -> str:
    """A source hint (a file of a kind on a host, by the tail of its path)
    against the paths of what the call read: an entry by its path in the
    image on the target's host, a case file by its path."""
    from core.evidence_identity import Resolver
    host = tg["host"].casefold()
    own = resolver is None
    r = resolver or Resolver(case_dir)
    try:
        for key, level in (("content", "read"), ("processed", "read"), ("folder", "swept"), ("listed", "listed")):
            idents = reads.get(key, frozenset())
            entries = [x[1] for x in idents if x[0] == "entry"]
            where = r.where(entries) if entries else {}
            for k, i in (x for x in idents if len(x) == 2):
                if k == "entry":
                    h, _img, _vol, p = where.get(i) or ("", "", None, "")
                    if host and str(h or "").casefold() != host:
                        continue
                    if _shares_tail(tg["hint"], str(p or "")):
                        return level
                elif k == "file" and _shares_tail(tg["hint"], str(i)):
                    from core.forensic_citation import host_mentioned
                    if not host or host_mentioned(tg["host"], str(i)):
                        return level
            for ident in idents:
                if ident[0] == "inner" and _shares_tail(tg["hint"], ident[2]) and (not host or _image_host(
                        case_dir, ident[1]) == host):
                    return level
        return ""
    finally:
        if own:
            r.close()


def _image_host(case_dir: str, image: str) -> str:
    """The host an image stands for (the Evidence Links), case-folded."""
    try:
        from core.evidence_links import host_for_image
        from core.forensic_citation import host_mentioned  # noqa: F401
        return str(host_for_image(image, case_dir) or "").casefold()
    except Exception:  # noqa: BLE001
        return ""


def _reaches(item: dict, call: dict, case_dir: str) -> bool:
    """Whether a call reaches an item's target at all (_reach): named, read
    or parsed. Whether it closes the item is _close_by's question."""
    return bool(_reach(item, call, case_dir))


def _reads_rows(call: dict) -> bool:
    """A search-family call proven to show its source's rows unselected: no
    aggregate, and every argument it ran with a view argument (_VIEW_KEYS).
    What it ran with is its entry's record, whole, on every path: the
    toolbox coerces the model's arguments before the tool runs (an
    annotation key dropped, a list sent as text parsed) and the trace
    records the coerced ones, so the live close, handed the model's own,
    answers from the record as the recount and the close at creation do.
    No record (a call with no argument, an entry another writer left in the
    call's window) and a record the trace cut (its lenient reading has lost
    a pattern or a filter) prove nothing, with typed arguments at hand too.
    A selection under a name this rule does not know (a query text, an id
    list) is a selection. A table query with no filter is a page of the
    table, as a text read is a page of the file; a page, one sheet or a
    projection of columns is a ceiling of that read, no selection of rows."""
    return not _AGGREGATE_TOOL_RE.search(call["tool"]) and _selecting(call) == []


def _selecting(call: dict, view: frozenset = _VIEW_KEYS) -> list[str] | None:
    """The names of the arguments a call ran with that may select rows (any
    given argument but a view argument, ``view``), from its entry's
    record (_reads_rows); None with no record or one that does not parse."""
    ran = call["entry"].get("args")
    if not isinstance(ran, dict):
        try:
            ran = json.loads(ran)
        except (TypeError, ValueError):
            return None
    return [k for k, v in ran.items() if v and k not in view] if isinstance(ran, dict) else None


# The arguments a count (table_pivot) may run with and still count every row
# of each table it names: the tables, the columns counted, the sheet, and
# how the groups are ranked and paged. Any other argument (a filter, a
# period, one this list does not know) is a selection.
_WHOLE_COUNT_KEYS = frozenset({"path", "group_by", "sheet", "top", "order", "across", "offset"})


def counts_whole(call: dict) -> bool:
    """An aggregate call that counted every row of the tables it names: its
    record (_selecting) holds only _WHOLE_COUNT_KEYS and its result met no
    scan bound (``scan_capped``). A series member it counted is read
    (core.source_sets._credit_reads); a read item keeps its own rule, rows
    shown (_closes)."""
    return bool(_AGGREGATE_TOOL_RE.search(call["tool"])) and _selecting(call, _WHOLE_COUNT_KEYS) == [] \
        and not (call["entry"].get("result_meta") or {}).get("scan_capped")


def counted_sources(meta: dict | None) -> tuple[list[str], set[str]]:
    """A count's tables as the trace keeps them (core.middleware.
    _result_meta's ``sources``: their folder, their names below it, the
    indices of those whose grouped columns held no value), as paths, and
    those void-grouped ones."""
    import posixpath
    s = (meta or {}).get("sources")
    if not isinstance(s, dict):
        return [], set()
    d = str(s.get("dir") or "")
    names = [posixpath.join(d, str(n)) if d else str(n) for n in s.get("names") or ()]
    return names, {names[i] for i in s.get("void") or () if type(i) is int and 0 <= i < len(names)}


# The header columns a series line names for a count's group_by.
_SERIES_COLUMNS = 12


def _series_line(case_dir: str | None, item: dict) -> str:
    """A series item's next read, in place of _not_closed: its first unread
    members (source_ref, kept by settle_series), the call that reads them
    whole, and the leave. A member the table tools take (delimited text,
    or JSON records: _json_records) is read whole by a
    count of every row (counts_whole): table_pivot over the stored unread
    members as a list, or over the series' glob when the glob's expansion
    fits the bound of the tables a result names (core.middleware.
    COUNTED_SOURCES), so a count that succeeds credits every member it is
    given (core.stack counts several tables on any host: the native pass is
    a speed-up); one member with ATLAS_STACK off (table_pivot then takes one
    table). Its group_by is one of the first member's header columns, which
    the line lists but for its time columns (_time_valued: a count by a
    moment groups row by row); Atlas picks none. A text member the table
    tools do not read: the text reader's call on the first unread member,
    one member per call, its pages to the end, no grep (the reader takes one
    file). Any other member: a read of its content with no filter or
    pattern. "" with no unread member stored. A series above the bound is
    offered its three stored members per count."""
    ref = item.get("source_ref") or {}
    unread = [str(u) for u in ref.get("unread") or [] if u]
    if not unread:
        return ""
    from core.coverage_ledger import shown_name
    more = int(ref.get("unread_n") or 0) - len(unread)
    head = "unread: " + ", ".join(shown_name(u) for u in unread) + (f" and {more} more" if more > 0 else "") + "; "
    leave = "; or leave a member with its reason (coverage.set_evidence_disposition)"
    case = str(case_dir or "")
    first = os.path.join(case, unread[0])

    def arg(p: str) -> str:
        # A path the call passes: escaped as every shown name, never cut (a
        # cut path resolves to no file).
        return shown_name(p, limit=4096)
    try:
        from core.input_kind import _looks_like_text_file, table_tools_take
        real = bool(case) and os.path.isfile(first)
        table = real and (table_tools_take(first) or _json_records(first))
        text = real and not table and _looks_like_text_file(first)
    except Exception:  # noqa: BLE001 - a member it cannot classify gets the generic read
        table = text = False
    if text:
        return (head + "a member is text the table tools do not read: read whole by "
                f"strings_read_text(file_path={arg(unread[0])}) and its next pages (start_line=next_start_line) "
                "to the end, one member per call, no grep" + leave)
    if not table:
        return head + "a member is read whole by a read of its content with no filter or pattern (no grep)" + leave
    import glob as _glob
    from core.middleware import COUNTED_SOURCES
    from core.stack import stack_on
    if not stack_on():
        path = arg(unread[0])
    else:
        pattern = _glob.escape(f"{ref.get('directory') or '.'}/{ref.get('pattern') or ''}").replace("#", "*")
        # Below the case folder, so a "[" in the case's own path is no class.
        hits = _glob.glob(pattern, root_dir=case) if ref.get("pattern") else []
        # The glob when the stored members are not every unread one.
        path = arg(pattern) if more > 0 and len(hits) <= COUNTED_SOURCES and unread[0] in {
            h.replace(os.sep, "/") for h in hits} else "[" + ", ".join(arg(u) for u in unread) + "]"
    try:
        from tools.tabular import _peek_headers
        cols = [str(c) for c in _peek_headers(first) or [] if str(c)]
    except Exception:  # noqa: BLE001 - no header read: the columns are not named
        cols = []
    times = _time_valued(first, cols)
    rest = [c for c in cols if c not in times] or cols
    named = ", ".join(shown_name(c, limit=60) for c in rest[:_SERIES_COLUMNS]) \
        + (f" and {len(rest) - _SERIES_COLUMNS} more" if len(rest) > _SERIES_COLUMNS else "")
    apart = [c for c in cols if c in times and c not in rest]
    return (head + f"read whole by a count of every row: table_pivot(path={path}, group_by=[one column of its "
            "header" + (f": {named}" if named else "") + "])"
            + (f" (not {', '.join(shown_name(c, limit=60) for c in apart[:3])}: a time column counts row by row)"
               if apart else "") + ", no where, no time window" + leave)


# The rows a series line samples to tell a member's time columns.
_TIME_SAMPLE = 20


def _json_records(path: str) -> bool:
    """A JSON table the table tools count by rows (JSON Lines, or one array
    of objects): their kind and gate take it and its first record names
    fields. A JSON document of another shape is text for the text reader."""
    from tools.tabular import _kind, _peek_headers, _refuse_nontabular
    try:
        return _kind(path) == "jsonl" and _refuse_nontabular(path) is None and bool(_peek_headers(path))
    except Exception:  # noqa: BLE001 - records the reader cannot parse are no table
        return False


def _time_valued(path: str, cols: list[str]) -> set[str]:
    """The columns of a table that hold a moment: the table tools' time
    columns (core.table_rows.time_column_names), and any column whose first
    rows' values all read as a moment (row_time), whatever its name. A
    whole column of ten- or thirteen-digit counts reads as epoch moments,
    the parser's ceiling: such a column is named apart too. Kept per file
    version: a JSON array is parsed whole to give its first rows, and the
    line is built on every work order."""
    try:
        st = os.stat(path)
    except OSError:
        return set()
    return set(_time_valued_at(path, st.st_size, st.st_mtime_ns, tuple(cols)))


@functools.lru_cache(maxsize=256)
def _time_valued_at(path: str, _size: int, _mtime_ns: int, cols: tuple[str, ...]) -> frozenset[str]:
    from core import table_rows as T
    from tools.tabular import _iter_rows
    rows: list[dict] = []
    try:
        for i, (_s, row) in enumerate(_iter_rows(path, None)):
            if i >= _TIME_SAMPLE:
                break
            rows.append(row)
    except Exception:  # noqa: BLE001 - no row read: the header names alone
        pass
    out = set(T.time_column_names(list(cols), [[T.cell(r.get(c)) for c in cols] for r in rows]))
    for c in cols:
        vals = [v for v in (T.cell(r.get(c)).strip() for r in rows) if v]
        if vals and all(T.row_time([v], [0]) for v in vals):
            out.add(c)
    return frozenset(out)


def _not_closed(log, case_dir: str | None, item: dict) -> str:
    """A due read item's last attempt whose tool family cannot close it (a
    listing or a description of the source, a search that selected rows),
    as one line: the call reached the target and the item is shown again,
    so the line names that call and what closes the item; without it the
    analyst sees the same line after a call it took for the read and does
    the same again. "" for no such attempt, an attempt of the closing family
    (refused, cut or in part: its own lines say so), a read in part
    (paged_note) and an item of another family."""
    attempts = item.get("attempts") or []
    if not attempts or item.get("paged") or tool_kind(item.get("tool") or "") != "read":
        return ""
    entry = log.index().by_call_id.get(attempts[-1])
    if entry is None:
        return ""
    call = _cached_view(entry, case_dir)
    if _closes(item, call):
        return ""
    if _AGGREGATE_TOOL_RE.search(call["tool"]):
        how = "it counts rows, shows none"
    elif tool_kind(call["tool"]) == "search":
        # The arguments that select by their name (a pattern, a period), in
        # that order; a record's keys are sorted, so a switch or a ceiling of
        # the search (a case flag, a hit count) would stand before its
        # pattern, and a line that names those sends the next call out with
        # the pattern kept. Only a selection under no known name is named
        # as it was given.
        keys = _selecting(call) or []
        keys = [k for k in (*_PATTERN_KEYS, "time_start", "time_end") if k in keys] or keys
        how = f"its {', '.join(keys[:3])} select{'s' if len(keys) == 1 else ''} rows" if keys else "a search"
    else:
        how = "it lists or describes, reads no content"
    return (f"not closed by call {attempts[-1]} ({call['tool']}: {how}); "
            "a read of its content with no filter or pattern closes it")


def _closes(item: dict, call: dict) -> bool:
    """The tool family: a content read closes a read item, a listing a
    listing item, a search a search item; a timeline grep never closes a
    read of a raw source. A search-family call that showed the rows
    unselected (_reads_rows) is a content read of its source. An item whose
    table an unfiltered query read in part (a "rows" mark: more rows matched
    than it showed) is closed by a filtered query of that table: no page
    makes such a table whole, the filter is the read of what it can answer
    (core.coverage_ledger.next_step), as the ledger credits it. A filter
    every row matched selects nothing: that call carries a rows mark of its
    own and is no outcome (_outcome), so it never closes the item."""
    from core.coverage_ledger import reads_content
    kind = tool_kind(item.get("tool") or "")
    ckind = tool_kind(call["tool"])
    if kind == "search":
        return ckind == "search"
    mark = item.get("paged")
    if isinstance(mark, dict) and mark.get("kind") == "rows" and call["tool"] == "table_query" \
            and set(_selecting(call) or ()) & {"where", "time_start", "time_end"}:
        return True
    if ckind == "search" and _reads_rows(call):
        ckind = "read"
    if kind == "listing":
        return ckind in ("listing", "read") and (ckind == "listing" or reads_content(call["tool"]))
    return ckind == "read" and reads_content(call["tool"])


def _part_rule(item: dict):
    """What counts as a read in part of an item's target: for an index item
    (one unread file the case lists, no question asked of it) whatever put
    only part of the file in front of the model (core.coverage_ledger
    .read_part: also a filter's scan from start to end); for every other
    item a page or a cut (read_extent): a filter's scan is the read a plan
    or director item asked for."""
    from core.coverage_ledger import read_extent, read_part
    return read_part if item.get("origin") == "index" else read_extent


def _outcome(entry: dict, part=None) -> str | None:
    """``resolved``, ``failed`` or None (not an attempt: a gate refusal, a
    protocol block, an argument error, a call a stop cut short; or no end:
    a read in part, ``part`` (the item's _part_rule; read_extent by
    default), a page or a cut whose chain has not read the file from its
    start to its end)."""
    from core.coverage_ledger import _failed_attempt, read_extent
    if (part or read_extent)(entry) is not None:
        return None              # read in part: an attempt, the item stays open
    if entry.get("incomplete") is True:
        from core.timeout import inprocess_deadline_on
        if inprocess_deadline_on():
            return None          # cut at its deadline: an attempt, the item stays open
    if entry.get("success") is True:
        return "resolved"
    if _failed_attempt(entry):
        return "failed"
    return None


def _close_by(item: dict, call: dict, case_dir: str, *, closing_call_id: int | None = None,
              resolver=None) -> bool:
    """Close ``item`` by ``call`` when the call reaches its target with the
    right tool family and was an attempt; else record the call under
    ``attempts`` when it reached the target. True when the item closed.
    A failed item stays failed but for a resolved read of its target, by
    name or by a parser's report of it (failed -> resolved). ``resolver``:
    the walk's one core.evidence_identity.Resolver (the reach's lookups)."""
    from core.execution_log import _touched
    failed = item.get("status") == "failed"
    if (item.get("status") not in OPEN and not failed) or item.get("origin") == "triage" \
            or (item.get("source_ref") or {}).get("closed_by") == EXECUTOR:
        # An evidence triage item closes when its classes are credited from
        # the evidence (core.evidence_triage.sync_triage), never by one call;
        # an item an executor runs (the frontier's host passes, folded joins,
        # follow-ups and syntheses) closes only when its run ends
        # (close_item): a read of its host is part of its work, not its end.
        # Told before the call's reach is resolved, which is the costly part.
        return False
    level = _reach(item, call, case_dir, resolver)
    if not level:
        return False
    # The call as the read rule sees it (core.coverage_ledger.resolved_entry):
    # a background job's start is no outcome while the job runs.
    from core.coverage_ledger import resolved_entry
    cid = closing_call_id or call["entry"].get("call_id")
    entry = resolved_entry(case_dir, call["entry"])
    part_of = _part_rule(item)
    outcome = _outcome(entry, part_of) if entry is not None else None
    part = _window_part(item, call) if outcome == "resolved" else None
    if part and list(part) not in (item.get("window_parts") or []):
        item.setdefault("window_parts", []).append(list(part))
        _touched(item)
    closing = level in ("read", "processed") or (level == "listed" and tool_kind(item.get("tool") or "") == "listing") \
        or (level == "swept" and call["tool"] == item.get("tool"))
    if outcome == "failed" and (level == "swept" or item.get("origin") == "series"):
        # A call pointed at a folder above the target, which names no file
        # of it and reports none: its failure is no failed read of the
        # target, as its success is no read of it (parsed). A series item's
        # condition is its members' reads (settle_series): one call's
        # failure on its folder or a member is no state of the set. An attempt.
        outcome = None
    if failed:
        # Only a resolved read by name or by report (a listing item: by a
        # listing) outdoes the failure; a sweep, a second failure and a read
        # in part are attempts, and a failed item takes no page mark. The
        # failing call stays an attempt.
        if outcome == "resolved" and closing and level != "swept" and _closes(item, call):
            prior = item.get("basis_call_id")
            if prior and prior not in item["attempts"]:
                item["attempts"].append(prior)
            item.update(status="resolved", basis_call_id=cid, closed_by_tool=call["tool"], outcome="")
            _touched(item)
            return True
        outcome, closing = None, False
    mark = item.get("paged")
    if outcome == "failed" and isinstance(mark, dict) and call["tool"] != listed(str(mark.get("tool") or "")) \
            and closing and _closes(item, call):
        # A read in part does not end failed by another tool's failure on
        # the file: the rest is unread and the stamped call can go on. The
        # call is an attempt and its tool goes on the mark, so the next read
        # never names it (core.coverage_ledger.whole_reader, _paged_ready).
        # A failure of the stamped tool itself closes the item below.
        if call["tool"] not in (mark.get("failed") or ()):
            mark["failed"] = sorted({*(mark.get("failed") or ()), call["tool"]})
            _touched(item)
        outcome = None
    if outcome and closing and _closes(item, call):
        swept = level == "swept" and outcome == "resolved"
        item["status"] = "parsed" if swept else outcome
        item["basis_call_id"] = cid
        item["closed_by_tool"] = call["tool"]
        item["outcome"] = (PARSED_UNREPORTED if swept else "" if outcome == "resolved" else
                           str(entry.get("stderr") or entry.get("error") or entry.get("stdout_excerpt") or "")[:300])
        _touched(item)
        return True
    # A call's result record beside an entry of the call already counted is
    # no second attempt ("N calls near it" counts calls).
    from core.execution_log import is_result_record
    again = is_result_record(call["entry"]) and any(
        c in item["attempts"] for c in call["entry"].get("input_call_ids") or ())
    if cid and cid not in item["attempts"] and not again:
        item["attempts"].append(cid)
        _touched(item)
    if entry is not None and closing and _closes(item, call):
        # A call that would have closed the item had it read the file whole:
        # its stamp (for an index item also a filter's scan) is the item's
        # read in part, the farthest one kept.
        from core.coverage_ledger import extent_key
        part = part_of(entry)
        if part is not None and extent_key(part) > extent_key(item.get("paged")):
            # The tools that failed on the file stay on the mark.
            gone = (item.get("paged") or {}).get("failed")
            item["paged"] = {"call_id": cid, **part, **({"failed": gone} if gone else {})}
            _touched(item)
    return False


def close_items_for_call(log, tool: str, args: dict | None, call_entries: list[dict],
                         abandoned: list[dict] | None = None, *, closing_call_id: int | None = None,
                         case_dir: str | None = None, paged: set | None = None) -> list[int]:
    """Close the open items a just-run call reached (the hook inside the
    loop's _run_tool and its memo replay branch). ``call_entries``: the
    trace entries the call wrote (its tool_call). ``abandoned``: the
    call_abandoned entries written during the call; a wrong-input-kind or
    evidence-compat refusal of an item's own ready call closes the item as
    failed with the refusal as outcome. A failed item is walked too: a
    resolved read of its target resolves it (_close_by). Returns the ids
    closed. ``paged``: gains the ids of the open items whose read in part
    the call took farther (a next page; the same page again moves nothing)."""
    case_dir = case_dir if case_dir is not None else _case_dir(log)
    closed: list[int] = []
    from contextlib import nullcontext
    from core.evidence_identity import Resolver
    # One index connection for the walk: what a call reached depends on the
    # call and the index, not on the item (_reach, _target).
    with Resolver(case_dir) if case_dir else nullcontext() as res:
        # What each call read, worked out once before the items are walked.
        views = [_call_view(e, dict(args) if args else None, case_dir=case_dir, resolver=res)
                 for e in call_entries if e.get("type") == "tool_call"]
        with log._lock:
            items = [e for e in _log_items(log) if e.get("status") in OPEN or e.get("status") == "failed"]
            if not items:
                return closed
            refusal = next((a for a in abandoned or []
                            if str(a.get("reason") or "").startswith(CLOSING_REFUSALS)), None)
            if refusal is not None:
                refused = {**refusal, "tool": refusal.get("tool") or tool,
                           "args": refusal.get("args") or json.dumps(dict(args or {}), default=str)}
                for item in items:
                    if _refused_ready_call(item, refused, case_dir, res):
                        closed.append(item["call_id"])
            from core.coverage_ledger import extent_key
            before = {item["call_id"]: extent_key(item.get("paged")) for item in items}
            for view in views:
                for item in items:
                    if _close_by(item, view, case_dir, closing_call_id=closing_call_id, resolver=res):
                        closed.append(item["call_id"])
            if paged is not None:
                paged.update(i["call_id"] for i in items if i.get("status") in OPEN
                             and extent_key(i.get("paged")) != before[i["call_id"]])
            log._index_version += 1
            log._flush()
    return closed


# ── presentation ──────────────────────────────────────────────────────────

def counted(item: dict, tasks: dict[str, str]) -> bool:
    """An item that holds the run (settle, wait, neglect, the close-out):
    a due item of an actionable question, or a due source or absence item
    of any question. Moot, proposed and folded items never hold it."""
    from core.investigation_tasks import ACTIONABLE_STATUSES
    if item.get("status") != "due" or item.get("folded_into"):
        return False
    if item.get("origin") == "triage" and (item.get("source_ref") or {}).get("classes"):
        # The classes stand in the open-work list on their own, each with a
        # read and a leave; the bundle's line (an image-wide target no call
        # closes) is not shown or counted, and closes by credit.
        return False
    if item.get("origin") in SURVIVES_CLOSE or item.get("outlived_question"):
        return True
    ids = item.get("task_ids") or []
    return not ids or not tasks or any(tasks.get(t, "open") in ACTIONABLE_STATUSES for t in ids)


def _rank(items: list[dict], tasks: dict[str, str], resolved_tasks: set[str]) -> list[dict]:
    """Items of actionable questions before source and absence items whose
    every question is closed; round-robin across questions (questions with
    no resolved item first, then by the oldest due item); inside a question
    by origin, then age; an item unattended three times moves behind the
    other items of its question."""
    from core.investigation_tasks import ACTIONABLE_STATUSES

    def open_q(it: dict) -> bool:
        ids = it.get("task_ids") or []
        return not ids or not tasks or any(tasks.get(t, "open") in ACTIONABLE_STATUSES for t in ids)
    groups: dict[str, list[dict]] = {}
    for it in items:
        q = (it.get("task_ids") or ["-"])[0]
        groups.setdefault(q, []).append(it)
    for q in groups:
        groups[q].sort(key=lambda it: (int(it.get("unattended") or 0) >= UNATTENDED_DEMOTE,
                                       _ORIGIN_RANK.get(it.get("origin"), 9), it.get("call_id") or 0))
    order = sorted(groups, key=lambda q: (q in resolved_tasks, min(i.get("call_id") or 0 for i in groups[q])))
    out: list[dict] = []
    for tier in (True, False):
        queues = [[i for i in groups[q] if open_q(i) == tier] for q in order]
        while any(queues):
            for qu in queues:
                if qu:
                    out.append(qu.pop(0))
    return out


def _item_handle(target: dict) -> str:
    """The image handle that reads a target inside an image, when image
    handles are on: the target's own, or its image and inner path."""
    try:
        from core.contents_index import image_handles_on
        if not image_handles_on():
            return ""
    except Exception:  # noqa: BLE001
        return ""
    if target.get("handle"):
        return str(target["handle"])
    if target.get("path") and target.get("inner_path") and _is_container(_norm_path(target["path"])):
        return f"{target['path']}::{str(target['inner_path']).lstrip('/')}"
    return ""


def ready_call(item: dict, params: Iterable[str] | None = None) -> str:
    """The item as a call the analyst can make: the next read of a read in
    part by its own tool (or by any, for an item that names none), which is
    its next page or the format's parser (_paged_ready), else ``args`` when
    the source gave them, else the target by the tool's own argument names;
    without the schema, the tool and its target. ``params``: the argument
    names of ready_tool(item). A table an unfiltered query read in part (a
    "rows" mark) is offered as a filtered query of it, never as the
    unfiltered call that made the mark (core.coverage_ledger.rows_call)."""
    mark = item.get("paged")
    if isinstance(mark, dict) and mark.get("kind") == "rows" and item.get("tool") in ("", "table_query") \
            and not any((item.get("args") or {}).get(k) for k in ("where", "time_start", "time_end")):
        from core.coverage_ledger import rows_call
        return rows_call(mark)
    kind, reader = _paged_ready(item)
    if kind == "whole" and mark.get("kind") == "filter":
        # A filter's scan passed every record: the dump of every record to a
        # file, by the item's own name of the log (core.coverage_ledger
        # .dump_call); a dump with no output_path is a page of its start.
        from core.coverage_ledger import dump_call
        t = item.get("target") or {}
        return dump_call(mark, _item_handle(t) or str(t.get("path") or ""))
    if kind == "whole":
        # The parser on the file the page read: by the page's own file
        # argument when the parser takes one of that name, else by the
        # item's target like any tool's call. The source's arguments are
        # the item's own tool's, never the parser's.
        mark = item["paged"]
        base = str(mark.get("file") or "").replace("\\", "/").rsplit("/", 1)[-1]
        named = [(k, v) for k, v in (mark.get("args") or {}).items() if isinstance(v, str) and k in (params or ())
                 and v.replace("\\", "/").rsplit("/", 1)[-1] == base]
        return ready_call({**{k: v for k, v in item.items() if k != "paged"}, "tool": reader,
                           "args": dict(named[:1]) or None}, params)
    if kind:
        from core.coverage_ledger import page_call
        return page_call(item["paged"])
    tool = item.get("tool") or ""
    t = item.get("target") or {}
    handle = _item_handle(t)
    if not tool:
        # No tool named by the source (a timeline row's file, an index
        # entry): the read is the analyst's choice of reader.
        # Evidence-derived names (a handle, a path) are shown quoted and
        # escaped (core.coverage_ledger.shown_name): the name is the evidence's.
        from core.coverage_ledger import shown_name
        if handle:
            return f"read {shown_name(handle)} (pass the handle as the file argument of a parser for its type)"
        return f"read {shown_name(item.get('args_summary') or '?')} (a tool that reads its content)"
    if item.get("args"):
        return f"{tool}({', '.join(f'{k}={json.dumps(v)}' for k, v in item['args'].items())})"
    names = list(params or [])

    def place(t: dict) -> str:
        bits: list[str] = []
        used: set[str] = set()

        def put(value: str, candidates: tuple[str, ...]) -> bool:
            for c in candidates:
                if c in names and c not in used:
                    bits.append(f"{c}={json.dumps(value)}")
                    used.add(c)
                    return True
            return False
        ok = True
        if t.get("path"):
            ok = put(t["path"], _FILE_PARAMS)
        if t.get("inner_path"):
            ok = put(t["inner_path"], _INNER_PARAMS) and ok
        elif t.get("source_hint") and not t.get("path"):
            ok = put(t["source_hint"], _FILE_PARAMS) and ok
        if t.get("pattern"):
            ok = put(t["pattern"], _PATTERN_KEYS) and ok
        w = t.get("window") if target_window(t) else None
        for k, v in (("time_start", (w or {}).get("from")), ("time_end", (w or {}).get("to"))):
            if v:
                ok = put(str(v), (k,)) and ok
        return f"{tool}({', '.join(bits)})" if names and ok and bits else ""
    # A tool that takes the image and the inner path gets both; a reader
    # that takes one file reads it through its handle.
    call = place(t)
    if not call and handle:
        call = place({**{k: v for k, v in t.items() if k not in ("path", "inner_path", "source_hint")},
                      "path": handle})
    from core.coverage_ledger import shown_name
    return call or f"{tool} on {shown_name(item.get('args_summary') or '?')}"


def paged_note(item: dict, *, page_is_ready: bool = True) -> str:
    """An item's read in part (``paged``, kept by _close_by) as one line:
    how far, by which call and query, and what makes it whole
    (core.coverage_ledger.next_step: the ready call's way first); with
    ``page_is_ready`` False the page's next call is named in full (the
    item's own ready call is another tool's). "" when the item has none.
    A filter's mark (an index item's, _part_rule) names no leave: its file
    is no unit a leave takes when it lies inside an image, and a proposal
    holds nothing; its classes' leave retires it (INDEX_RETIRING_STATES)."""
    mark = item.get("paged")
    if not isinstance(mark, dict):
        return ""
    from core.coverage_ledger import LEAVE, extent_text, next_step, page_call
    call = "" if page_is_ready else page_call(mark)
    if call:
        return f"{extent_text(mark)}; its next read: {call}"
    if mark.get("kind") == "filter":
        t = item.get("target") or {}
        return f"{extent_text(mark)}; " + next_step(mark, leave="", path=_item_handle(t) or str(t.get("path") or ""))
    return f"{extent_text(mark)}; " + next_step(mark, leave=LEAVE)


def _paged_ready(item: dict) -> tuple[str, str]:
    """How an item read in part is read next when that read is its ready
    call (an item paged by its own tool, or one that names none), as (kind,
    listed tool) by core.coverage_ledger.next_read: the stamped call's next
    page or its start, or the format's parser where the pages left are
    more than one and the parser is installed. ("", "") for an item not
    read in part, for one whose own tool is another (its own call stays
    its ready call, until that tool failed on the file: the mark's
    ``failed``) and for a page with no recorded arguments."""
    mark = item.get("paged")
    if not isinstance(mark, dict) or (item.get("tool") and listed(str(mark.get("tool") or "")) != item["tool"]
                                      and item["tool"] not in (mark.get("failed") or ())):
        return "", ""
    from core.coverage_ledger import next_read, page_call
    kind, tool = next_read(mark)
    if kind != "whole" and not page_call(mark):
        return "", ""
    return kind, listed(tool)


def ready_tool(item: dict) -> str:
    """The tool an item's ready call names (ready_call), for its argument
    names and its namespace: the reader a read in part goes on with, else
    the item's own."""
    return _paged_ready(item)[1] or (item.get("tool") or "")


def _line(n: int, item: dict, params, folded: dict[int, dict], not_closed: str = "") -> str:
    q = ",".join(item.get("task_ids") or []) or "no question"
    origin = {"plan": "question plan", "director": "director", "absence": "absence check",
              "source": "source of the rows"}.get(item.get("origin"), item.get("origin"))
    if item.get("origin") == "absence" and (item.get("source_ref") or {}).get("claim_id"):
        origin += f", claim {item['source_ref']['claim_id']}"
    from core.coverage_ledger import shown_name
    page = _paged_ready(item)[0]
    head = f"{n}. #{item['call_id']} {q} ({origin}): {ready_call(item, params)}"
    lines = [head]
    if not (item.get("paged") and item.get("origin") == "index"):
        # The index's own why says no call read the file: a read in part
        # says how far one did instead.
        lines.append(f"   why: {shown_name(str(item.get('why') or '')[:200], quote=False)}")
    if not_closed:
        lines.append(f"   {not_closed}")
    if item.get("paged"):
        lines.append(f"   {paged_note(item, page_is_ready=bool(page))}")
    for fid in item.get("folded") or []:
        f = folded.get(fid)
        if f is not None and f.get("status") == "due":
            lines.append(f"   first read there (#{fid}): "
                         f"{shown_name((f.get('target') or {}).get('source_hint') or '')}")
            break
    return "\n".join(lines)


def fold(items: list[dict]) -> None:
    """A source item whose hint lies under a due plan or director item's
    directory target on the same host is shown inside that item (in memory,
    for this presentation; the trace keeps both entries)."""
    dirs = [i for i in items if i.get("origin") in ("plan", "director") and i.get("status") == "due"
            and tool_kind(i.get("tool") or "") != "search"]
    for it in items:
        it.setdefault("folded", [])
    for src in items:
        if src.get("origin") != "source" or src.get("status") != "due":
            continue
        hint = _norm_inner((src.get("target") or {}).get("source_hint") or "")
        for d in dirs:
            dt = d.get("target") or {}
            base = _norm_inner(dt.get("inner_path") or "")
            same_host = str(dt.get("host") or "").casefold() == str((src.get("target") or {}).get("host")
                                                                     or "").casefold()
            if base and same_host and (("/" + base + "/") in ("/" + hint)):
                src["folded_into"] = d["call_id"]
                if src["call_id"] not in d["folded"]:
                    d["folded"].append(src["call_id"])
                break


def work_order_block(log, case_dir: str | None, params_of=None, *, header_lines: Iterable[str] = (),
                     only: Iterable[int] = (), points: Iterable[dict] = ()) -> tuple[str, list[int]]:
    """The per-turn block and the ids it shows: up to six items in rank
    order while the block stays under BLOCK_CHARS, at least one. ``only``:
    the block lists these due ids alone, in rank order, and counts the rest
    in its tail (the finish deferral's items no deferral showed yet, and the
    turn's block until the model acts on it); none of them due, the rank
    order as without it. A shown item listed beside them is the one a model
    resumes, so they share the list with none. ``points``: the turn's
    review point rows (point_rows), ranked in the pool beside the due reads
    and shown by their own line (point_line); left out when ``only`` picks
    a due id. With no rows the block is as before."""
    moot_items(log, case_dir)
    tasks = _task_status(case_dir)
    with log._lock:
        items = [dict(e) for e in _log_items(log)]
    due = [i for i in items if i.get("status") == "due"]
    for i in due:
        i["folded_into"] = None
        i["folded"] = []
    fold(due)
    shown_pool = [i for i in due if not i.get("folded_into") and counted(i, tasks)]
    rows = [dict(r) for r in points or ()]
    if not shown_pool and not rows:
        # No read due: the header lines (the director's note, the progress
        # line, the estate counts) are shown on their own counters still.
        return "\n".join(str(h) for h in header_lines if h), []
    resolved_tasks = {t for i in items if i.get("status") == "resolved" for t in i.get("task_ids") or []}
    wanted = set(only or ())
    if rows and any(i["call_id"] in wanted for i in shown_pool):
        rows = []
    ranked = _rank(shown_pool + rows, tasks, resolved_tasks)
    pick = [i for i in ranked if i["call_id"] in wanted and "point" not in i]
    cap = min(len(pick), BLOCK_ITEMS) if pick else BLOCK_ITEMS
    if pick:
        ranked = pick + [i for i in ranked if i["call_id"] not in wanted]
    planned = [i for i in items if i.get("status") not in ("proposed", "moot")]
    done = sum(1 for i in planned if i.get("status") == "resolved")
    failed = sum(1 for i in planned if i.get("status") == "failed")
    from core.investigation_tasks import ACTIONABLE_STATUSES
    with_items = {t for i in items for t in i.get("task_ids") or []}
    no_read = sorted(t for t, s in tasks.items() if s in ACTIONABLE_STATUSES and t in with_items
                     and t not in resolved_tasks)
    head = [*header_lines,
            f"[work order] {done} of {len(planned)} planned reads done, {failed} failed."
            + (f" Questions with no read yet: {', '.join(no_read[:8])}." if no_read else ""),
            "Run these next; each item closes when a call reads its target or fails to:"]
    by_id = {i["call_id"]: i for i in due}
    lines: list[str] = []
    shown: list[int] = []
    plain = head[-1]
    if any("point" in it for it in ranked[:cap]):
        # Measured with the longer head; a block that shows no row keeps the plain one.
        head[-1] = ("Run these next; a read closes when a call reads its target or fails to, a review point as "
                    "its line says:")
    quoted = False      # the first wording row with a re-record step quotes its basis (point_material)

    def read_line(n: int, it: dict) -> str:
        params = params_of(ready_tool(it)) if params_of else None
        return _line(n, it, params, by_id, _series_line(case_dir, it) if it.get("origin") == "series"
                     else _not_closed(log, case_dir, it))

    for n, it in enumerate(ranked[:cap], start=1):
        if "point" in it:
            line = f"{n}. {point_line(it['point'])}"
            basis = ""
            if not quoted:
                # The quote takes what the block leaves beside the next read row, never that row's place.
                nxt = next(((k, r) for k, r in enumerate(ranked[n:cap], start=n + 1) if "point" not in r), None)
                room = (BLOCK_CHARS - len("\n".join(head + lines + [line])) - 2
                        - (1 + len(read_line(*nxt)) if nxt else 0))
                basis = point_material(log, case_dir, it["point"], room=room)
            if basis:
                line = f"{n}. {point_line(it['point'], basis)}"
                if shown and len("\n".join(head + lines + [line])) > BLOCK_CHARS:
                    # A later row its quote would push out of the block is shown without it.
                    basis, line = "", f"{n}. {point_line(it['point'])}"
            quoted = quoted or bool(basis)
        else:
            line = read_line(n, it)
        if shown and len("\n".join(head + lines + [line])) > BLOCK_CHARS:
            break
        lines.append(line)
        shown.append(it["call_id"])
    if not any("point" in it for it in ranked[:len(shown)]):
        head[-1] = plain
    rest = ranked[len(shown):]
    rest_points = sum(1 for i in rest if "point" in i)
    rest = [i for i in rest if "point" not in i]
    if rest:
        qs = sorted({t for i in rest for t in i.get("task_ids") or []})
        tail = sum(1 for i in rest if i.get("origin") in SURVIVES_CLOSE
                   and not any(tasks.get(t, "open") in ACTIONABLE_STATUSES for t in i.get("task_ids") or []))
        lines.append(f"{len(rest)} more due ({', '.join(qs[:6])}"
                     + (f"; {tail} of them sources of answered questions" if tail else "") + ")"
                     + (f"; {rest_points} more review points" if rest_points else "") + ".")
    elif rest_points:
        lines.append(f"{rest_points} more review points.")
    return "\n".join(head + lines), shown


def mark_presented(log, shown: list[int], moved: set[int], *, presented: bool = True,
                   flush: bool = True) -> None:
    """Count a showing: ``presented`` counts at show time (the turn's block,
    the finish deferral's, the escape's); an item shown in a turn without
    moving gains ``unattended`` at the next turn's start, with ``presented``
    False (it orders items and decides nothing else). ``flush`` False counts
    in memory only: the turn's unattended pass runs before the block, which
    ranks on the count, and reaches the trace with the shown pass after it,
    one write of the trace per turn."""
    from core.execution_log import _touched
    if not shown:
        return
    with log._lock:
        for e in _log_items(log):
            if e.get("call_id") in shown:
                if presented:
                    e["presented"] = int(e.get("presented") or 0) + 1
                if e["call_id"] not in moved:
                    e["unattended"] = int(e.get("unattended") or 0) + 1
                _touched(e)
        log._index_version += 1
        if flush:
            log._flush()


# Views keyed by the entry and its revision; a copy the index ties
# to its entry after the call was viewed is not seen until the entry changes.
_VIEWS: dict[tuple, dict] = {}


def _cached_view(entry: dict, case_dir: str | None = None, resolver=None) -> dict:
    key = (id(entry), entry.get("call_id"), entry.get("_rev"), entry.get("args"), case_dir)
    view = _VIEWS.get(key)
    if view is None:
        if len(_VIEWS) > 20_000:
            _VIEWS.clear()
        view = _VIEWS[key] = _call_view(entry, case_dir=case_dir, resolver=resolver)
    return view


def read_verb(hit: dict) -> str:
    """A reads_of hit in words: how the call read the item's target, a
    filtered read with what it kept (core.evidence_disposition.only_clause)."""
    if hit["how"] == "read":
        from core.evidence_disposition import only_clause
        verb = only_clause([hit["filter"]], "read with") if hit["filter"] else "read"
    else:
        verb = "parsed" + (f" with {hit['filter']}" if hit["filter"] else "")
    return verb + (" (no report of what it processed)" if hit["how"] == "unreported" else "")


def reads_of(log, case_dir: str | None, items: list[dict], entries: list[dict] | None = None) -> dict[int, dict]:
    """For each due, moot or failed item, the call that read its target as
    the live close reads one (the target reached, the closing tool family,
    a resolved outcome), from the trace, whenever it ran: the one recount
    the finish's due list, the report's lines and the answer sheet's READS
    lines share. ``entries``: a trace read from disk, in place of the
    log's; its calls are viewed for this pass and not kept (_VIEWS is for
    the log's own entries, which stay). {item id: {"call",
    "how" ("read"; "parsed": its parser reported processing it;
    "unreported": a folder parse by the item's own tool that reports
    nothing), "when" ("after", "before": the target was read before
    the item was planned; for a failed item a read after its failure),
    "filter" (the parse's own filter, from its processed stamp)}}. A read
    after the item wins over one before it. An item the triage or an
    executor closes is not recounted (_close_by's rule)."""
    todo = [i for i in items if i.get("status") in ("due", "moot", "failed") and i.get("origin") != "triage"
            and (i.get("source_ref") or {}).get("closed_by") != EXECUTOR]
    if not todo or not case_dir:
        return {}
    from core.coverage_ledger import read_part, resolved_entry
    from core.evidence_identity import Resolver
    from core.forensic_citation import own_words_entry
    own = entries is None
    if own:
        with log._lock:
            entries = list(log._entries)
    entries = [e for e in entries if e.get("type") == "tool_call"]
    out: dict[int, dict] = {}
    with Resolver(case_dir) as r:
        calls = [_cached_view(e, case_dir, r) if own else _call_view(e, case_dir=case_dir, resolver=r)
                 for e in entries if not own_words_entry(e)]
        for item in todo:
            born = int(item.get("call_id") or 0)
            after_of = int(item.get("basis_call_id") or 0) if item.get("status") == "failed" else born
            best = None
            for call in calls:
                cid = int(call["entry"].get("call_id") or 0)
                if item.get("status") == "failed" and cid <= after_of:
                    continue
                level = _reach(item, call, case_dir, r) if _closes(item, call) else ""
                if level not in ("read", "processed", "swept") \
                        or (level == "swept" and call["tool"] != item.get("tool")):
                    continue
                entry = resolved_entry(case_dir, call["entry"])
                if entry is None or _outcome(entry, _part_rule(item)) != "resolved":
                    continue
                stamp = call["entry"].get("processed") if isinstance(call["entry"].get("processed"), dict) else {}
                # What the read kept: the parse's own filter, else a filter's
                # scan's (core.coverage_ledger.read_part), which closed a plan
                # or director item and read its file in part.
                part = read_part(entry) if not stamp else None
                hit = {"call": cid, "how": {"swept": "unreported", "processed": "parsed"}.get(level, "read"),
                       "when": "after" if cid > born else "before",
                       "filter": str(stamp.get("filter") or "") if stamp else
                       "; ".join(part.get("filters") or ()) if part and part.get("kind") == "filter" else ""}
                if hit["when"] == "after":
                    best = hit
                    break
                best = best or hit
            if best is not None:
                out[item["call_id"]] = best
    return out


def later_reads(log, case_dir: str | None, items: list[dict]) -> dict[int, int]:
    """{item id: the call that read its target} (reads_of)."""
    return {k: v["call"] for k, v in reads_of(log, case_dir, items).items()}


def counted_due(log, case_dir: str | None) -> list[dict]:
    tasks = _task_status(case_dir)
    with log._lock:
        items = [dict(e) for e in _log_items(log)]
    # A due item whose target a call read is no longer owed (reads_of),
    # whether the read came after the item or before it was planned.
    read = later_reads(log, case_dir, [i for i in items if i.get("status") == "due"])
    due = [i for i in items if i.get("status") == "due" and i.get("call_id") not in read]
    for i in due:
        i["folded_into"] = None
        i["folded"] = []
    fold(due)
    return [i for i in due if counted(i, tasks)]


def closed_ids(log) -> frozenset:
    """Items closed or moot: each is movement for the report ladder."""
    with log._lock:
        return frozenset(("item", e["call_id"]) for e in _log_items(log)
                         if e.get("status") in CLOSED | {"moot"})


def shortest_ready(log, case_dir: str | None = None, params_of=None) -> tuple[str, int | None]:
    """The first counted due item as a ready call and its id, ("", None)
    when none."""
    items = counted_due(log, case_dir or _case_dir(log))
    if not items:
        return "", None
    tasks = _task_status(case_dir or _case_dir(log))
    first = _rank(items, tasks, set())[0]
    return ready_call(first, params_of(ready_tool(first)) if params_of else None), first.get("call_id")


def shortest_ready_call(log, case_dir: str | None = None, params_of=None) -> str:
    """The first counted due item as a ready call, "" when none."""
    return shortest_ready(log, case_dir, params_of)[0]


def report_lines(log, case_dir: str | None = None, host: str = "") -> list[str]:
    """Evidence Gaps lines for the reads the order planned and did not get:
    due (shown N times), failed, moot, proposed and never adopted; and each
    review point in its own form whatever its status (point_report_lines).
    ``host``: a host report's lines, its own host's points only. The open
    series items are settled first (settle_series), so the lines read the
    state the finish and the label read; a series has one line (the newest
    proposal stands for the earlier ones of a trace that holds several),
    which gives the count and names the first unread members; a series
    proposal the check made moot was never adopted and its set is gone: no
    line."""
    case = case_dir if case_dir is not None else _case_dir(log)
    try:
        settle_series(log, case)
    except Exception:  # noqa: BLE001 - the stored state is printed
        pass
    with log._lock:
        items = [dict(e) for e in _log_items(log)]
    points = [i for i in items if is_point(i)]
    items = [i for i in items if not is_point(i)]
    newest: dict[tuple[str, str], int] = {}
    for i in items:
        if i.get("origin") == "series" and i.get("status") == "proposed" and _series_of(i)[0]:
            newest[_series_of(i)] = max(newest.get(_series_of(i), 0), i["call_id"])
    # The same recount as the finish's due list: a due or moot item a later
    # call read says so, whatever its stored word.
    read = reads_of(log, case, items)
    out: list[str] = point_report_lines(log, case, points, host=host)
    for i in items:
        what = f"#{i['call_id']} {','.join(i.get('task_ids') or []) or '-'} {i.get('tool') or ''} " \
               f"{i.get('args_summary') or ''}".strip()
        st = i.get("status")
        if i.get("call_id") in read:
            hit = read[i["call_id"]]
            closer = int(i.get("moot_by_call_id") or 0)
            verb = read_verb(hit)
            when = (" before it was planned" if hit["when"] == "before"
                    else " after it failed" if st == "failed"
                    else " after its question closed" if st == "moot" and closer and hit["call"] > closer else "")
            out.append(f"- Planned reads: {what}: {verb} by call {hit['call']}{when}")
        elif st == "parsed":
            out.append(f"- Planned reads: {what}: parsed by call {i.get('basis_call_id')}, which reports no "
                       "files it processed: not counted read")
        elif st == "due":
            from core.coverage_ledger import extent_text
            note = (f"shown {i.get('presented', 0)} times, {len(i.get('attempts') or [])} calls near it, "
                    + (extent_text(i["paged"]) if isinstance(i.get("paged"), dict) else "never read")
                    if i.get("attempts") else f"shown {i.get('presented', 0)} times, not attempted")
            if i.get("origin") == "series" and i.get("why"):
                # The calls near a folder target are not the members read
                # one by one: the series' own count and unread members.
                note = f"{_series_text(i)} (shown {i.get('presented', 0)} times)"
            out.append(f"- Planned reads not done: {what}: {note}")
        elif st == "failed":
            out.append(f"- Planned reads not done: {what}: failed: {i.get('outcome') or 'no output'} "
                       f"(call {i.get('basis_call_id')})")
        elif st == "moot" and i.get("origin") == "series" and not has_target(i.get("target")):
            continue
        elif st == "moot":
            # An item a question's close made moot names that call; one made
            # moot for another reason gives its outcome.
            why = (i.get("moot_reason") or (i["outcome"] if i.get("outcome") and not i.get("moot_by_call_id") else
                   f"the question was closed by call {i.get('moot_by_call_id') or '?'}"))
            out.append(f"- Planned reads not done: {what}: not read: {why}")
        elif st == "proposed":
            who = {"blocker": "the reviewer", "index": "the case index", "series": "the series check"}.get(
                i.get("origin"), i.get("origin"))
            if i.get("origin") == "series":
                if newest.get(_series_of(i), i["call_id"]) != i["call_id"]:
                    continue
                what = f"{what} {_series_text(i)}".rstrip()
            out.append(f"- Planned reads not done: {what}: proposed by {who}, not adopted"
                       + (f": {i['keep_note']}" if i.get("keep_note") else ""))
    return out


# ── what the run still owes: one list for the close-out ─────────────────

def open_question_parts(case_dir: str | None) -> list[tuple[dict, list[dict]]]:
    """(question, its open parts) for each actionable question that has one:
    the standard parts stand for their umbrella, which is never listed beside
    them; a question without parts stands for itself unless it is blocked on
    missing evidence (dispositioned)."""
    if not case_dir:
        return []
    from core.investigation_tasks import actionable_tasks
    from core.request_parts import open_parts
    out: list[tuple[dict, list[dict]]] = []
    for t in actionable_tasks(case_dir):
        parts = [p for p in t.get("parts") or [] if isinstance(p, dict)]
        if not parts:
            if t.get("status") != "blocked_missing_evidence":
                out.append((t, [{"id": "", "text": str(t.get("text") or ""), "type": ""}]))
            continue
        pending = open_parts(t)
        if any(p.get("kind") == "standard" for p in parts):
            pending = [p for p in pending if p.get("kind") != "umbrella"]
        if pending:
            out.append((t, pending))
    return out


def offer_terms(parts: list[tuple[dict, list[dict]]]) -> tuple[frozenset[str], frozenset[str]]:
    """(formats, names) the open parts name: the terms that order the offer
    of core.coverage_ledger.extracted_outputs. Words = each open part's text
    (core.answer_values._tokens; a standard part gives its question's text,
    its own is Atlas's template). A name is a dotted word (a file name, an
    account, a domain, an address); a format is a plain word, a -/_
    component of one (three characters or more) or a name's extension that
    is a file extension of the public list (core.entities.FILE_EXTENSIONS),
    so a structure word of a path ("local", "desktop") links no class. No
    list of its own. Ceilings: a list entry that is also a plain word (for
    example log, bin, url, key, tmp, war, old, raw) and a dotted number (a
    build) are terms like
    any other, each worth one read ahead of a true link; "PDFs" names
    nothing (no stemming)."""
    from core.answer_values import _tokens
    from core.entities import FILE_EXTENSIONS
    texts = {str(t.get("text") or "") if p.get("kind") == "standard" else str(p.get("text") or "")
             for t, ps in parts for p in ps}
    words = set().union(*map(_tokens, texts)) if texts else set()
    names = {w for w in words if "." in w}
    plain = {c for w in words - names for c in (w, *re.split(r"[-_]", w)) if len(c) >= 3}
    formats = (plain | {n.rsplit(".", 1)[-1] for n in names}) & FILE_EXTENSIONS
    return frozenset(formats), frozenset(names)


def open_outputs(case_dir: str | None, parts: list[tuple[dict, list[dict]]] | None = None) -> list[dict[str, Any]]:
    """The extracted outputs with an open class, in the offer order the open
    question parts give (extracted_outputs with offer_terms): the one join
    of parts and outputs, read by open_work, the per-turn class block and
    the legacy finish, so the head, the list and the block show one order.
    ``parts`` None reads open_question_parts; the terms fail open to none
    (the report's order)."""
    if not case_dir:
        return []
    from core.coverage_ledger import extracted_outputs
    try:
        terms = offer_terms(open_question_parts(case_dir) if parts is None else parts)
    except Exception:  # noqa: BLE001
        terms = None
    return [o for o in extracted_outputs(case_dir, readers=True, terms=terms) if o["open"]]


# ── refused findings: a refused finding stays on the table ───────────────

# Gates whose objection is that a value or a name the finding states is in no
# cited output: such a finding is withdrawn or grounded, never just recorded
# again. Every other refusal is about form or scope (a universal, an
# absence, the tier, the evaluation): recorded again without the sentence a
# gate named, or with the count or evaluation the refusal named
# (REFUSED_STEP_DROP).
_GROUNDING_GATES = frozenset({"citation_support", "confidence_and_citation", "lineage_relevance"})


# Gates whose objection is about the form or the scope of the content: a
# universal, an absence, the tier and its evaluation, an attribution. With
# the grounding gates these are the content gates; a refused finding is open
# work only when one of them refused it. A dedupe, a note sent to the
# messages, a protocol step (DAIR, routing, lineage, supersedes) is no
# finding left unrecorded: recording it again is refused again.
_FORM_GATES = frozenset({"universal_from_truncated", "negative_completeness", "negative_from_truncated",
                         # negative_completeness's void check, named by its own gate so the refusal keeps it
                         "absence_on_void_read",
                         "confirmed_requires_supported_evaluate", "confirmed_requires_linked_call_id",
                         "indicator_absence", "attribution_required"})


def _grounding_gate(gate: str) -> bool:
    return gate.endswith("_grounding") or gate in _GROUNDING_GATES


def _content_gate(gate: str) -> bool:
    return gate in _FORM_GATES or _grounding_gate(gate)


def refusal_call_id(old_id: object) -> int | None:
    """The refusal's call id as claim.supersede's old_id names it: "182" or
    "call 182" (the form the open-work line writes); None for a claim id."""
    text = str(old_id or "").strip()
    text = text[4:].strip() if text.casefold().startswith("call") else text
    return int(text) if text.isdigit() else None


_ABBREVIATION_RE = re.compile(r"(?:[a-z]\.)+[a-z]?")
# Atlas's own ids as a text copies them: a review point P<n> (the open-work
# lines), a belief id (core.tier_words.BELIEF_ID_RE), a finding id F-<nnn>
# (core.finding_index), a task id task-<nnnn> (core.investigation_tasks). A
# lexical shape of Atlas's own output, no case knowledge. Bounded on both
# sides by no name character and no separator joined to one, so a file name
# such as P1.txt, P2.dll or C:\P3 stays a name.
_OWN_ID_RE = re.compile(r"(?<![\w.:\\/@$-])(?:P\d+|" + BELIEF_ID_RE.pattern.replace(r"\b", "")
                        + r"|F-\d{3,}|task-\d{4,})(?![\w$]|[.:\\/@$-][\w$])")


def _fact_names(text: str, lex: set[str]) -> set[str]:
    """The names of ``text`` that state a fact of the case: the names
    (core.entities.names_in) left once Atlas's own ids are blanked
    (_OWN_ID_RE), less every token written as digits only (a count, a
    number the reader cut from its label at '#', a call reference) and
    every abbreviation ("i.e.", "e.g."), which has the inner-separator shape
    of a name and names nothing. names_in stays strict for the grounding
    checks, where every number a text states has to be in its basis.
    Limit: a digit piece of a compound (0042 of 0042-7781) is dropped when
    the same digits also stand alone in the text."""
    from core.entities import name_tokens, names_in
    body = _OWN_ID_RE.sub(" ", text or "")
    bare = {t for t in name_tokens(body) if t.isdigit()}
    return {n for n in names_in(body, lex) if n not in bare and not _ABBREVIATION_RE.fullmatch(n)}


def _same(a: str) -> str:
    return " ".join(re.sub(r"[\W_]+", " ", a or "").split()).casefold()


def _refusal_withdrawal(entry: dict) -> tuple[int, str] | None:
    """(refusal call id, reason) when a successful claim_supersede entry
    withdrew a refused finding, else None. The tool's own result says so
    (withdrawn_refused_finding, reason: tools.claim_tools._withdraw_refused):
    the argument record is keys-sorted and cut, so a long reason, its last
    key, is the first thing the cut takes. A result that reads and names no
    refusal is a claim's withdrawal. Only a result that is absent or does
    not read (the trace cut it) leaves the arguments to say it; the reason
    is "" when neither record holds it."""
    from core.claim_graph import WITHDRAW_REASON_CHARS
    from core.indicators import _parsed_args
    try:
        result = json.loads(str(entry.get("stdout_excerpt") or ""))
    except (ValueError, RecursionError):
        args = _parsed_args(entry)[0]
        old = refusal_call_id(args.get("old_id")) if isinstance(args, dict) else None
        if old is None or str(args.get("new_id") or "").strip():
            return None
        return old, str(args.get("reason") or "").strip()[:WITHDRAW_REASON_CHARS]
    cid = result.get("withdrawn_refused_finding") if isinstance(result, dict) else None
    if not isinstance(cid, int) or isinstance(cid, bool):
        return None
    return cid, str(result.get("reason") or "").strip()[:WITHDRAW_REASON_CHARS]


def refused_findings(log, case_dir: str | None) -> tuple[list[dict], list[dict]]:
    """(open, withdrawn): the record_finding refusals of the trace whose
    facts the record does not hold and no later withdrawal names, and those
    withdrawn. Covered = every fact name (_fact_names) of the sentences no
    gate objected to (of the whole text when those name no fact) stands in
    the accepted findings of the trace, recorded before or after the
    refusal (a rest an earlier finding states is on the record); computed
    from the trace on each read, nothing stored; no model word but a
    withdrawal with its reason clears one. A refusal is its text: the same
    text refused again is one refusal, its latest, and a withdrawal that
    names any refusal of that text withdraws it when it comes after the
    latest (a deferral shown before the text was refused again names the
    earlier call). An open one carries ``rest``: the sentences no gate
    objected to when a gate named sentences and those name a fact, else ""
    (what a withdrawal loses, tools.claim_tools._withdraw_refused).

    The refusal's own words never hold it open: a plain word is no name,
    Atlas's own ids are blanked, and a tool name copied into a finding is
    not filtered (no list is kept; none was seen in refused texts).
    Limits: (a) a number written apart from its label or unit (PID 4120,
    port 8443, 512 bytes, ticket 4471) is no fact alone, so it protects a
    withdrawal only beside another fact; a value glued to its unit or
    address (2m13s, 203.0.113.5:8443) stays one name. (b) A digit piece of a
    compound is dropped when the same digits stand alone in the text
    (_fact_names). (c) The pool is every finding, so names scattered over
    unrelated findings, before or after the refusal, cover it together
    (pinned in tests/core/test_open_work_refused.py); a withdrawn finding
    still counts as cover. A refusal as a review point's copy
    (REVIEW_POINT_COPY) is neither: its facts are its claim's own."""
    from core.entities import NamePool
    from tools._gates.universal_from_truncated import split_sentences
    with log._lock:
        entries = list(log._entries)
    refusals: dict[str, dict] = {}
    findings: list[dict] = []
    text_of: dict[int, str] = {}
    withdrawals: dict[str, tuple[int, str]] = {}
    for e in entries:
        cmd = str(e.get("cmd") or "")
        if e.get("type") == "finding":
            findings.append(e)
        elif e.get("type") != "tool_call":
            continue
        elif e.get("refused_description") and cmd.endswith("record_finding"):
            # The same text refused again is one refusal: its latest.
            key = _same(str(e["refused_description"]))
            refusals[key] = e
            text_of[int(e.get("call_id") or 0)] = key
        elif cmd.endswith("claim_supersede") and e.get("success") is True:
            w = _refusal_withdrawal(e)
            if w is not None and w[0] in text_of:
                withdrawals[text_of[w[0]]] = (int(e.get("call_id") or 0), w[1])
    lex: set[str] = set()
    try:
        from core.forensic_citation import known_case_hosts
        lex = {h.lower() for h in known_case_hosts(case_dir)} if case_dir else set()
    except Exception:  # noqa: BLE001
        lex = set()
    spaced = _spaced_case_names(case_dir)
    # The cover pools every accepted finding: the same for every refusal.
    texts = [str(f.get("description") or "") for f in findings]
    pool = NamePool.from_texts(texts)
    still, gone = [], []
    for r in sorted(refusals.values(), key=lambda x: int(x.get("call_id") or 0)):
        rid = int(r.get("call_id") or 0)
        desc = str(r["refused_description"])
        gates = [str(g) for g in r.get("refused_gates") or []]
        # A review point's copy (supersedes_target: review_point_copy) shows
        # only facts its claim states: recording or withdrawing it is a
        # wasted turn, whatever content gate objected beside it.
        if REVIEW_POINT_COPY in gates or not any(_content_gate(g) for g in gates):
            continue
        item = {"call_id": rid, "gates": gates, "description": desc,
                "grounding": any(_grounding_gate(g) for g in gates),
                "objected": [str(s) for s in r.get("objected_sentences") or []],
                "steps": [s for s in r.get("gate_steps") or [] if isinstance(s, dict)]}
        w = withdrawals.get(_same(desc))
        if w and w[0] > rid:
            gone.append({**item, "withdrawn_by": w[0], "reason": w[1]})
            continue
        objected = {_same(s) for s in r.get("objected_sentences") or []}
        sentences = split_sentences(desc)
        names = set().union(*(_fact_names(s, lex) for s in sentences if _same(s) not in objected)) if sentences else set()
        # The part a withdrawal would lose: the sentences no gate objected
        # to, when a gate named sentences and the rest names a fact.
        rest = " ".join(s for s in sentences if _same(s) not in objected) if objected and names else ""
        if not names:
            names = _fact_names(desc, lex)
        # A file name of the case with a space in it is one name: the name
        # reader cuts it at its spaces, so its pieces leave and the whole
        # name stands, covered by a finding that writes it.
        whole = [n for n in spaced if n in desc.casefold()]
        for n in whole:
            names -= set(n.split())
        # Names scattered over unrelated findings cover a refusal together;
        # the upgrade is to count a finding toward the cover only when it
        # shares two or more of the refused names.
        missing = sorted([n for n in names if not pool.covers(n)]
                         + [n for n in whole if not any(n in t.casefold() for t in texts)])
        if texts and not missing:
            continue
        still.append({**item, "missing": missing, "rest": rest})
    return still, gone


def _spaced_case_names(case_dir: str | None) -> list[str]:
    """The case's evidence file names that hold a space, case-folded,
    longest first: the ledger's items and units by their base name."""
    if not case_dir:
        return []
    try:
        from core.coverage_ledger import load_ledger
        ledger = load_ledger(case_dir)
    except Exception:  # noqa: BLE001
        return []
    names = {str(u.get("path") or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
             for key in ("items", "units") for u in (ledger.get(key) or {}).values() if isinstance(u, dict)}
    return sorted((n for n in names if " " in n.strip()), key=len, reverse=True)


# A refused finding's next step on its line, by what the refusal was about:
# a value no cited output holds (grounding), or anything else: the objected
# sentence dropped, or the count or evaluation the refusal named. A step
# that asks for the objected sentence cut down instead meets the sentence
# gates again, which read a sentence's words, not the bound it states, so a
# correct cut-down sentence can be refused once more. The sentences no gate
# objected to are kept because the first withdrawal of the refusal is
# refused while they are off the record and hands the call that records
# them (tools.claim_tools._rest_refusal). Limit: what an objected sentence
# did show of the rows it read is lost. Once that record covers the
# refusal, refused_findings drops it, so the objected sentence is in
# neither the record nor Evidence Gaps, and the refused withdrawal's reason
# is read by nothing (_refusal_withdrawal reads accepted calls only).
REFUSED_STEP_GROUNDING = ("a value or a name in it is in no cited output: withdraw it, or read what shows it and "
                          "record it again citing that read")
REFUSED_STEP_DROP = "record it again without the objected sentence, or with the count or evaluation the refusal named"

REFUSED_HEAD = ("Findings refused and not recorded again come before the due reads; each stays listed until a "
                "finding records its content, or until claim.supersede(old_id=\"<call>\", reason=...) withdraws it "
                "with its reason:")


def refused_lines(refused: list[dict], *, limit: int = 6, chars: int = 200) -> list[str]:
    """One line per refused finding, those with the most names not yet on
    the record first: its call, the gates, its text (JSON-quoted and cut to
    ``chars`` with a middle ellipsis, as every evidence-derived text in a
    block Atlas writes, core.coverage_ledger.shown_name; the whole text stays
    on the refusal entry), its next step and every name not yet on the
    record."""
    lines = [REFUSED_HEAD] if refused else []
    refused = sorted(refused, key=lambda r: (-len(r.get("missing") or []), r["call_id"]))
    for r in refused[:limit]:
        from core.coverage_ledger import shown_name
        text = shown_name(" ".join(r["description"].split()), limit=chars)
        step = REFUSED_STEP_GROUNDING if r["grounding"] else REFUSED_STEP_DROP
        missing = f"; not yet on the record: {', '.join(r['missing'])}" if r.get("missing") else ""
        lines.append(f"- call {r['call_id']} ({', '.join(r['gates']) or 'refused'}): {text}: {step}{missing}")
    if len(refused) > limit:
        lines.append(f"- +{len(refused) - limit} more refused findings")
    return lines


def refused_pending(log, refused: list[dict]) -> list[dict]:
    """The open refused findings no finish deferral has named yet. The
    state is on the refusal's own trace entry (finish_deferred) and belongs
    to the finding's text: the same text refused again is not new (a
    reworded finding is)."""
    with log._lock:
        done = {_same(str(e.get("refused_description") or "")) for e in log._entries
                if e.get("type") == "tool_call" and e.get("finish_deferred") and e.get("refused_description")}
    by_id = log.index().by_call_id or {}
    return [r for r in refused if isinstance(by_id.get(int(r["call_id"])), dict) and _same(r["description"]) not in done]


def refused_line(r: dict) -> str:
    """One refused finding in full, on one line: its call, gates, text and
    next step, the names not yet on the record, the objected sentences and
    what each refusing gate asked for, so it says what to change after the
    refusal itself has left the context. The objected sentences and the
    gates' steps quote analyst and evidence text: JSON-quoted (shown_name),
    so a quote mark or a sentence in them never reads as Atlas's own words.
    A step is shown at the bound it is stored at (record_finding's
    gate_steps, 600): cut again here, it would lose the way out its gate
    names last."""
    from core.coverage_ledger import shown_name
    line = refused_lines([r])[1][2:]
    said = ""
    if r.get("objected"):
        said += " Objected: " + "; ".join(shown_name(" ".join(s.split())) for s in r["objected"]) + "."
    if r.get("steps"):
        said += " Gates asked: " + " | ".join(
            f"[{s.get('gate')}] {shown_name(str(s.get('step') or ''), limit=600)}" for s in r["steps"])
    return f"{line}.{said}"


def refused_block(log, refused: list[dict], pending: list[dict], head: str = REFUSED_HEAD) -> list[str]:
    """Every open refused finding in full (refused_line), the most names
    not on the record first, under ``head``, each with the call that
    withdraws it; the ``pending`` ones (refused_pending) are marked as named
    by this deferral. All of them at once: each is handled by its own record
    or withdrawal, and one list costs one turn where one finding per
    deferral cost two turns each."""
    for r in pending:
        log.annotate_tool_call(int(r["call_id"]), finish_deferred=True)
    ordered = sorted(refused, key=lambda r: (-len(r.get("missing") or []), r["call_id"]))
    return [head, *(f"- {refused_line(r)} To withdraw it: claim.supersede(old_id=\"{r['call_id']}\", "
                    "reason=\"<why>\")." for r in ordered)] if ordered else []


def refused_deferral(log, refused: list[dict]) -> str:
    """The refused findings' block when one of them was named by no finish
    deferral yet (refused_pending), else "". The loop's finish deferral
    carries it with the rest of the open work (agent.loop
    _finish_open_work_check); this form serves a caller that wants it on its
    own."""
    pending = refused_pending(log, refused)
    return "\n".join(refused_block(log, refused, pending)) if pending else ""


def parsed_pending(log, parsed: list[dict]) -> list[dict]:
    """The parsed outputs no row of which was looked at (parsed_outputs) that
    have a query step, when their set holds an output no finish deferral
    named yet, else []. Classes no output holds a row of (0 rows matched, or
    the output written over) have no query step. Once per set of outputs:
    the same outputs again, or fewer, are not new; a new output is."""
    todo = [o for o in parsed if o.get("output") and not o.get("no_rows") and not o.get("overwritten")]
    if not todo:
        return []
    with log._lock:
        done = {str(x) for e in log._entries if e.get("type") == "tool_call" for x in e.get("parsed_deferred") or []}
        anchor = any(e.get("type") == "tool_call" and e.get("call_id") for e in log._entries)
    return [] if not anchor or {o["output"] for o in todo} <= done else todo


def mark_parsed_deferred(log, todo: list[dict]) -> None:
    """Record the outputs a deferral named (``parsed_deferred`` on the
    latest tool call)."""
    with log._lock:
        anchor = next((e for e in reversed(log._entries) if e.get("type") == "tool_call" and e.get("call_id")), None)
    if anchor is None:
        return
    names = {o["output"] for o in todo}
    log.annotate_tool_call(int(anchor["call_id"]),
                           parsed_deferred=sorted(names | {str(x) for x in anchor.get("parsed_deferred") or []}))


def parsed_deferral(log, parsed: list[dict], *, outputs: int = 6) -> str:
    """The parsed outputs' own deferral text, each output with its query
    step, when parsed_pending names a new set (and records it), else "".
    The loop's finish deferral lists them with the rest of the open work;
    this form serves a caller that wants them on their own."""
    from core.coverage_ledger import shown_name
    todo = parsed_pending(log, parsed)
    if not todo:
        return ""
    mark_parsed_deferred(log, todo)
    lines = ["atlas_finish deferred for the parsed outputs no row of which was looked at (not a hard stop; "
             "atlas_finish called again goes on). Query each with table.table_query (path=<output>, a where= on "
             "the class's source) for what it can answer; a class stays open until a row of it is shown or it is "
             "left with its reason (coverage.set_evidence_disposition):"]
    for o in todo[:outputs]:
        more = f", +{len(o['classes']) - 8}" if len(o["classes"]) > 8 else ""
        from core.evidence_disposition import only_clause
        filt = f" ({only_clause(o['filters'], 'parsed with')})" if o.get("filters") else ""
        lines.append(f"- query {shown_name(o['output'])}: {len(o['classes'])} class(es){filt}: "
                     + ", ".join(o["classes"][:8]) + more)
    if len(todo) > outputs:
        lines.append(f"- +{len(todo) - outputs} more parsed outputs")
    return "\n".join(lines)


def refused_report_lines(log, case_dir: str | None) -> list[str]:
    """Evidence Gaps lines: each refused finding still open, and each one
    withdrawn, with the text that was refused and the reason it was
    withdrawn for. Both are the analyst's words: folded to one line,
    JSON-quoted and cut in the middle (core.coverage_ledger.shown_name), so
    a line break, a heading or a list marker in them stays inside its quotes
    and starts no line of the report. A reason neither trace record holds is
    said to be missing, never invented."""
    from core.coverage_ledger import shown_name
    still, gone = refused_findings(log, case_dir)
    out = [f"- Refused finding not recorded: call {r['call_id']} ({', '.join(r['gates'])}): "
           f"{' '.join(r['description'].split())[:300]}" for r in still]
    for r in gone:
        reason = (shown_name(" ".join(r["reason"].split()), limit=400) if r["reason"].strip()
                  else "its reason is not in the trace record")
        out.append(f"- Refused finding withdrawn: refused at call {r['call_id']} ({', '.join(r['gates'])}): "
                   f"{shown_name(' '.join(r['description'].split()), limit=300)}; withdrawn by call "
                   f"{r['withdrawn_by']}: {reason}")
    return out


def open_work(log, case_dir: str | None, *, derived: bool = True) -> dict[str, Any]:
    """What the run still owes, the one list the finish, the report gate and
    the director's open parts read: the open question parts
    (open_question_parts), the extracted outputs with a file class no call
    read (open_outputs: the files and formats the open parts name offered
    first; ``derived`` False leaves them out), the counted due reads and
    the refused findings not recorded again (refused_findings). Each source
    fails open."""
    try:
        parts = open_question_parts(case_dir)
    except Exception:  # noqa: BLE001
        parts = []
    outputs: list[dict] = []
    if derived and case_dir:
        try:
            outputs = open_outputs(case_dir, parts)
        except Exception:  # noqa: BLE001
            outputs = []
    try:
        # A due series item is the series check's to close (settle_series),
        # before the count: the walk it takes is too slow for counted_due,
        # which runs with every call.
        if log is not None and case_dir:
            settle_series(log, case_dir, due_only=True)
            # Then the items no read can reach and those their question
            # outlived (moot_items), on this case's own log only.
            if os.path.realpath(_case_dir(log) or os.sep) == os.path.realpath(str(case_dir)):
                moot_items(log, case_dir)
    except Exception:  # noqa: BLE001
        pass
    try:
        due = counted_due(log, case_dir) if log is not None and case_dir else []
    except Exception:  # noqa: BLE001
        due = []
    try:
        refused = refused_findings(log, case_dir)[0] if log is not None else []
    except Exception:  # noqa: BLE001
        refused = []
    try:
        parsed = parsed_outputs(case_dir) if derived and case_dir else []
    except Exception:  # noqa: BLE001
        parsed = []
    try:
        classes = open_classes(case_dir) if case_dir else []
    except Exception:  # noqa: BLE001
        classes = []
    try:
        # The review points with a next step: their class's, or a gap's
        # or a statement's own (open_points).
        points = [p for p in open_points(log, case_dir) if p["step"]] if log is not None and case_dir else []
    except Exception:  # noqa: BLE001
        points = []
    return {"parts": parts, "derived": outputs, "due": due, "refused": refused, "parsed": parsed,
            "classes": classes, "points": points, "case_dir": case_dir}


# ── the content classes with neither a read nor a reason ───────────────

def host_yield_order(case_dir: str | None, hosts: Iterable[str]) -> list[str]:
    """``hosts`` in the order the open questions and the brief name them
    (most named first), then the hosts the findings name, then the rest
    as given: the order the host-first view uses (core.contents_index),
    from the case's own texts, never a list of artefacts."""
    labels = list(dict.fromkeys(str(h) for h in hosts if h))
    if not case_dir or len(labels) < 2:
        return labels
    try:
        from core.contents_index import _claim_hosts, _mentions, _seed_texts
        questions, brief = _seed_texts(case_dir)
        in_q, in_b = _mentions(labels, questions), _mentions(labels, brief)
        claims = _claim_hosts(case_dir)
        named = {h.casefold(): n for h, n in claims.items()}
    except Exception:  # noqa: BLE001
        return labels
    return sorted(labels, key=lambda h: (-in_q[h], -in_b[h], -named.get(h.casefold(), 0), labels.index(h)))


def open_classes(case_dir: str | None) -> list[dict[str, Any]]:
    """One entry per class label with neither a read credited nor a reason,
    grouped over the hosts that hold it: {label, handle, hosts [(host,
    files, id, tier)], score, readers, installed, known, tier}, hosts in
    yield order and labels by the best yield: the host the open questions
    and the brief name first, then the cheap tier, then the class's
    artefact score (the index's own, format knowledge), a reader installed
    before none, fewer files first. Then one entry per item the ledger
    holds no class for that is still to be read (core.evidence_disposition
    .undecided_items: a capture, an archive, a loose file, an image whose
    files no class rule shapes or whose index is missing), ``item`` True,
    label and handle its path (the unit a read or a leave names), one host
    entry (the name the depth and the report count it under, core
    .evidence_depth.item_labels; 0 files; the item's id; the cheap tier,
    the depth count's rule), ``opened`` when its kind is one Atlas's own
    tools open (core.evidence_leave._OPENED_KINDS), in the same order. This is the one list every
    model-facing consumer reads (the finish and close-out keys, the class
    block, the count line, the Report push), so it names every unit the
    verdicts count as undecided. Reads the ledger; the readers come from
    the class's member names, or the item's format and name
    (core.evidence_leave.unit_readers), never from an index query."""
    from core.coverage_ledger import load_ledger
    from core.evidence_disposition import undecided_classes, undecided_items
    from core.evidence_leave import _OPENED_KINDS, label_handle, unit_readers
    ledger = load_ledger(case_dir)
    units = undecided_classes(ledger)
    loose = undecided_items(ledger)
    if not units and not loose:
        return []
    from core.evidence_depth import item_labels, unit_host
    items = ledger.get("items") or {}
    # A class stands under unit_host's name (a hosts= leave resolves those
    # names); an item under item_labels' (two hostless items sharing a file
    # name count under their paths, as the depth and the report count them).
    labels = item_labels(items)
    item_name = {str(i.get("id")): labels.get(str(i.get("id")), unit_host(i, items)) for i in loose}
    order = host_yield_order(case_dir, [unit_host(c, items) for c in units] + list(item_name.values()))
    rank = {h: i for i, h in enumerate(order)}
    try:
        from tools.tool_capabilities import _not_installed, is_installed
        gone = _not_installed()
    except Exception:  # noqa: BLE001
        gone, is_installed = set(), (lambda r, g=None: True)
    try:
        from core.evidence_depth import class_tiers
        tiers = class_tiers(case_dir, ledger)
    except Exception:  # noqa: BLE001
        tiers = {}
    groups: dict[str, dict[str, Any]] = {}
    readers_of: dict[str, tuple[list[str], bool]] = {}
    for c in units:
        label = str(c.get("label") or "")
        g = groups.setdefault(label, {"label": label, "handle": label_handle(label), "hosts": [], "score": 0,
                                      "readers": [], "installed": False, "known": True, "tier": "hard"})
        g["hosts"].append((unit_host(c, items), int(c.get("files") or 0), str(c.get("id")),
                           tiers.get(str(c.get("id")), "hard")))
        g["score"] = max(g["score"], int(c.get("score") or 0))
        if label not in readers_of:
            try:
                readers_of[label] = unit_readers(case_dir, "class", c, items.get(c.get("item")) or {})
            except Exception:  # noqa: BLE001
                readers_of[label] = ([], False)
        readers, known = readers_of[label]
        g["known"] = g["known"] and known
        if readers and not g["readers"]:
            g["readers"] = [r for r in readers if is_installed(r, gone)][:3] or readers[:3]
            g["installed"] = any(is_installed(r, gone) for r in readers)
    from core.evidence_depth import TIERS
    out = list(groups.values())
    for g in out:
        g["hosts"].sort(key=lambda h: (rank.get(h[0], len(rank)), h[1]))
        g["tier"] = min((h[3] for h in g["hosts"]), key=TIERS.index)
    for i in loose:
        iid = str(i.get("id"))
        try:
            readers, known = unit_readers(case_dir, "item", i, i)
        except Exception:  # noqa: BLE001
            readers, known = [], False
        out.append({"label": str(i.get("path") or iid), "handle": str(i.get("path") or iid), "item": True,
                    "hosts": [(item_name[iid], 0, iid, "cheap")], "score": 0,
                    "readers": [r for r in readers if is_installed(r, gone)][:3] or readers[:3],
                    "installed": any(is_installed(r, gone) for r in readers), "known": known, "tier": "cheap",
                    "opened": i.get("kind") in _OPENED_KINDS})
    # Hosts in scope first, then the cheap tier, then higher yield, a reader
    # installed, fewer files.
    out.sort(key=lambda g: (min(rank.get(h[0], len(rank)) for h in g["hosts"]), TIERS.index(g["tier"]),
                            -g["score"], not g["installed"], min(h[1] for h in g["hosts"]), g["label"]))
    return out


def open_class_keys(work: dict[str, Any]) -> frozenset:
    """The undecided classes by identity, apart from open_work_keys: the
    class guard reads them on its own step (agent.loop class_deferral). A
    classless item's entry carries the item's id; the key changes only by
    a read credited to it, a leave or a reopen, as a class's does."""
    return frozenset(("class", h[2]) for g in work.get("classes") or [] for h in g["hosts"])


CLASS_HEAD = ("Content classes with neither a read nor a reason, by label (hosts in yield order with file counts, "
              "the cost tier, the reader): read one file of a class, or leave the label with an observation from "
              "reads on that host that reach every file of it (each file, or one parse of the folder holding "
              "them): coverage.set_evidence_disposition(unit=\"<label>\", "
              "state=\"left\", reason_kind=\"unlikely_to_help\", reason=\"<a fact those reads showed about this "
              "class on this host>\", proof=[<call ids of those reads>]); a read of another class, or of some of "
              "its files, is no proof; hosts= names some hosts only; one call "
              "leaves the label on every host whose reads it cites. A question being answered is never the reason. "
              "The run cannot end while one stands; ledger_status lists them all:")


def class_lines(work: dict[str, Any], *, limit: int = 12, chars: int = BLOCK_CHARS) -> list[str]:
    """The class block: one line per label, its hosts with file counts in
    yield order and the reader to use, cut at ``limit`` labels or ``chars``
    with the count of the rest. A review point on one of a label's classes
    (``work["points"]``) is named once, inside that label's line. A
    classless item's line (open_classes ``item``) quotes its path as the
    unit and says it is the item itself, with the ledger's own note."""
    from core.coverage_ledger import shown_name
    from core.evidence_disposition import NO_CLASSES_NOTE
    groups = work.get("classes") or []
    if not groups:
        return []
    lines = [CLASS_HEAD]
    used = len(CLASS_HEAD)
    shown = 0
    on_class: dict[str, list[dict]] = {}
    for p in work.get("points") or []:
        for cid in p.get("classes") or []:
            on_class.setdefault(cid, []).append(p)
    for g in groups:
        mine = list({p["id"]: p for h in g["hosts"] for p in on_class.get(h[2], [])}.values())
        hosts = g["hosts"]
        if g.get("item"):
            where = f"{hosts[0][0] or 'no host'} (the item itself; {NO_CLASSES_NOTE})"
        else:
            where = ", ".join(f"{h or 'no host'} ({n})" for h, n, _i, _t in hosts[:4]) + (
                f", +{len(hosts) - 4} hosts" if len(hosts) > 4 else "")
        # No reader: the table declares none for a known format, or no
        # channel declares the format at all (the registry's gap, said so).
        # Readers none of which runs here (missing, or marked by their own
        # call: tools.tool_capabilities.cannot_run_tools) are named as such,
        # in core.evidence_leave._unreadable's words, never as the one to use.
        readers = g.get("readers") or []
        reader = ((" reader: " + ", ".join(readers[:2])) if readers and g.get("installed", True) else
                  f" reader: none runs on this host ({', '.join(readers[:3])}: not installed or unable to run here)"
                  if readers else
                  " reader: not declared" if g.get("known") is False else " reader: none registered")
        if g.get("opened") and not readers:
            # An item of a kind Atlas's own tools open (an image, a memory
            # image, a capture, an archive: open_classes ``opened``) names
            # no reader; any other item keeps a class's reader text.
            reader = ""
        line = (f"- {shown_name(g['handle'], quote=True)}: {where}; {g.get('tier', 'hard')}"
                + (f";{reader}" if reader else "")) + "".join(
            f"; review point P{p['id']} on {p['host']} (review, call {p['call_id']}): {_quoted(p['text'], 160)}"
            for p in mine[:2])
        if shown and used + len(line) > chars:
            break
        lines.append(line)
        used += len(line)
        shown += 1
        if shown >= limit:
            break
    rest = len(groups) - shown
    if rest > 0:
        lines.append(f"- +{rest} more labels on {len({h[0] for g in groups[shown:] for h in g['hosts']})} host(s); "
                     "coverage.ledger_status lists them")
    return lines


def class_count_line(work: dict[str, Any], case_dir: str | None = None) -> str:
    """One line with the undecided classes per host and the depth of
    analysis per host (core.evidence_depth), "" when none is undecided."""
    per: dict[str, int] = {}
    for g in work.get("classes") or []:
        for h, _n, _i, _t in g["hosts"]:
            per[h or "no host"] = per.get(h or "no host", 0) + 1
    if not per:
        return ""
    total = sum(per.values())
    depth = ""
    if case_dir:
        try:
            from core.evidence_depth import DEPTH_LABEL, depth_by_host, depth_line
            depth = depth_line(depth_by_host(case_dir))
            depth = depth and f" {DEPTH_LABEL}: {depth}."
        except Exception:  # noqa: BLE001
            depth = ""
    return (f"[coverage] {total} content class(es) on {len(per)} host(s) have neither a read nor a reason ("
            + ", ".join(f"{h}: {n}" for h, n in list(per.items())[:8])
            + (f", +{len(per) - 8} hosts" if len(per) > 8 else "")
            + "); the run cannot end while one stands; coverage.ledger_status lists them."
            + depth)


def parsed_outputs(case_dir: str | None) -> list[dict[str, Any]]:
    """The parser outputs whose rows nobody looked at, one per output file:
    {output, classes ["<host or item>: <class>"], filters}, from the
    disposition's ``parsed`` classes (core.evidence_disposition), largest
    first. Open work with its next step: query the output. Classes no output
    holds a row of are their own groups, never "query": those 0 rows matched
    the parse's filter (``no_rows``), and those parsed into an output a later
    parse wrote over (``overwritten``, its output named)."""
    from core.coverage_ledger import load_ledger
    ledger = load_ledger(case_dir) if case_dir else {}
    items = ledger.get("items") or {}
    by_out: dict[str, dict[str, Any]] = {}
    for c in (ledger.get("classes") or {}).values():
        if not isinstance(c, dict) or c.get("state") != "parsed":
            continue
        item = items.get(c.get("item")) or {}
        key = "" if c.get("no_rows") else (c.get("outputs") or ["?"])[0]
        if c.get("no_rows"):
            key = "\0" + "; ".join(c.get("parse_filters") or [])
        elif c.get("overwritten"):
            key = "\1" + c["overwritten"][0]
        o = by_out.setdefault(key, {"classes": [], "filters": set()})
        o["classes"].append(f"{item.get('host') or item.get('path') or c.get('item')}: {c.get('label')}")
        o["filters"].update(c.get("parse_filters") or [])
    return [{"output": "" if k.startswith("\0") else k.removeprefix("\1"), "no_rows": k.startswith("\0"),
             "overwritten": k.startswith("\1"), "classes": sorted(v["classes"]), "filters": sorted(v["filters"])}
            for k, v in sorted(by_out.items(), key=lambda kv: (-len(kv[1]["classes"]), kv[0]))]


PARSED_HEAD = ("Parsed outputs no row of which was looked at: query each with table.table_query (path=<output>, a "
               "where= on the class's source) for what it can answer; a class stays open until a row of it is "
               "shown or it is left with a reason:")


def open_work_keys(work: dict[str, Any]) -> frozenset:
    """The list's items by identity: a question part, an extracted output's
    class, a due item, a refused finding, a review point with a next step
    (a new point defers the finish once, as any new key does)."""
    return frozenset([("part", str(t.get("id")), str(p.get("id") or "")) for t, ps in work["parts"] for p in ps]
                     + [("derived", o["path"], c) for o in work["derived"] for c in o["open"]]
                     + [("item", i.get("call_id")) for i in work["due"]]
                     + [("refused", r["call_id"]) for r in work.get("refused") or []]
                     + [("parsed", ("overwritten " if o.get("overwritten") else "")
                         + (o["output"] or "; ".join(o.get("filters") or [])), c)
                        for o in work.get("parsed") or [] for c in o["classes"]]
                     + [("point", p["id"]) for p in work.get("points") or []])


def _part_label(p: dict, said: dict[str, str] | None = None) -> str:
    """An open part as the open-work list names it; a part an answer was
    withdrawn from says which value and why (request_parts.refuted_note),
    so a later turn does not derive that value again from the same row.
    ``said``: the record-again steps one of the task's parts already
    stated."""
    from core.coverage_ledger import shown_name
    from core.request_parts import refuted_note
    text = shown_name(" ".join(str(p.get("text") or "").split())[:60], quote=False)
    return (" ".join(x for x in (str(p.get("id") or ""), text) if x) + (f" ({p['type']})" if p.get("type") else "")
            + refuted_note(p, said))


# The next step each open part offers, the same for every reader: a read,
# or a limitation with its basis. PART_HOW invites no answer (a value bound
# at the finish fits the part no better than the reads behind it). An
# answer is offered only on a part's own line in open_work_lines, when a
# current finding at or above the answer floor is tied to the part (the
# strict read, or restating the values of the finding whose replacement
# reopened it) and the update's own test binds it (request_parts.part_offers).
PART_HOW = ("read evidence for each, or limit one the evidence cannot answer with its basis "
            "(misc.update_investigation_task)")


def next_read(work: dict[str, Any]) -> tuple[str, str] | None:
    """The first file the open-work list names a read of (open_outputs: a
    file or a format an open part names before the largest class), with the
    first installed reader the reader table gives for its class ("" when
    none): one action a small model can take as it stands."""
    for o in work.get("derived") or []:
        sample, readers = o.get("sample") or {}, o.get("readers") or {}
        for k in o.get("open") or []:
            if k in sample:
                names = [str(n) for n, _meta in readers.get(k) or []]
                return str(sample[k]), names[0] if names else ""
    return None


CLOSE_OUT_HEAD = "The report gate passed. Before the loop writes the reports, this work is still open."


def close_out_head(work: dict[str, Any]) -> str:
    """The head of the open work when the gate-ready close-out gives it: the
    one next step, then the way out. While a refused finding is open the
    step is the refused findings, which every text under this head lists
    first: a head that named a read would send the model past them. Else the
    one next read, by its path and reader."""
    from core.coverage_ledger import shown_name
    if work.get("refused"):
        return (CLOSE_OUT_HEAD + " Next: handle the refused findings listed first below (record each again, or "
                "withdraw it with the call its line gives). Then act on the rest of the list, or call atlas_finish "
                "to end the run now; the report states what stays open.")
    nxt = next_read(work)
    if nxt is None:
        return (CLOSE_OUT_HEAD + " Act on it, or call atlas_finish to end the run now; the report states what "
                "stays open.")
    path, reader = nxt
    return (CLOSE_OUT_HEAD + f" Next: read {shown_name(path)}" + (f" with {reader}" if reader else "")
            + ". Then read the next file the list names, or call atlas_finish to end the run now; the report "
            "states what stays open.")


OFFERS_SHOWN = 3


def _shown_offers(work: dict[str, Any], shown: list[tuple[dict, dict]]) -> dict[tuple[str, str], list]:
    """request_parts.part_offers for the parts a list shows, by (task id,
    part id): one graph load and one host read per call, nothing without
    the case (``work`` built by hand) or on any failure."""
    case_dir = work.get("case_dir")
    if not case_dir or not shown:
        return {}
    try:
        from core.claim_graph import load_graph
        from core.forensic_citation import known_case_hosts
        from core.request_parts import part_offers
        nodes = dict(load_graph(case_dir).get("nodes") or {})
        hosts, memo = tuple(known_case_hosts(case_dir)), {}
        got = {(str(t.get("id")), str(p.get("id"))): part_offers(t, p, nodes, hosts, memo) for t, p in shown}
    except Exception:  # noqa: BLE001 - the parts keep their read
        return {}
    return {k: v for k, v in got.items() if v}


def _offer_text(task: dict, part: dict, offers: list) -> str:
    """A part line's offer: findings that agree give one value set and the
    ready call binding the strongest; findings that differ are listed with
    their values, the read first and no single-finding call."""
    from core.investigation_tasks import _link_call
    said = lambda o: f"{o[0]} [{o[1]}] states {', '.join(o[2])}"    # noqa: E731
    if len({tuple(v.casefold() for v in o[2]) for o in offers}) == 1:
        return (f"{said(offers[0])}; if it answers the part, bind it: "
                + _link_call(str(task.get("id")), [str(part.get("id"))], offers[0][0]))
    more = f"; +{len(offers) - OFFERS_SHOWN} more" if len(offers) > OFFERS_SHOWN else ""
    return ("; ".join(said(o) for o in offers[:OFFERS_SHOWN]) + more + "; they differ: read evidence for it, "
            f'then bind the one the reads support (parts={{"{part.get("id")}": {{"claim_ids": ["<id>"]}}}})')


def open_work_lines(work: dict[str, Any], *, questions: int = 8, per_question: int = 6,
                    outputs: int = 6) -> list[str]:
    """The open parts and the extracted outputs' unread classes, at most
    ``questions`` x ``per_question`` parts and ``outputs`` folders, each cut
    saying how many more there are. Each line names its next step: a part a
    read or a limitation with its basis, a class a read of one named file
    (core.coverage_ledger.extracted_open_head). A shown part that a standing
    finding answers (request_parts.part_offers) gets a line of its own under
    its question with that finding and the bind; its question's read list
    holds the other parts, and none when every shown part has one."""
    from core.coverage_ledger import extracted_lines, extracted_open_head
    # A refused finding is listed first: it is the run's own result, lost
    # unless recorded or withdrawn, and a reader works a list from the top.
    lines: list[str] = refused_lines(work.get("refused") or [])
    if work["parts"]:
        offers = _shown_offers(work, [(t, p) for t, ps in work["parts"][:questions] for p in ps[:per_question]
                                      if p.get("id")])
        bind = ("a part whose line names a finding is bound to it with the call that line gives when the finding "
                "answers it; for the rest, " if offers else "")
        lines.append(f"Question parts still open: {bind}{PART_HOW}; a part left open is stated as open in the "
                     "report:")
        for t, ps in work["parts"][:questions]:
            more = f"; +{len(ps) - per_question} more parts" if len(ps) > per_question else ""
            said: dict[str, str] = {}
            tid = str(t.get("id"))
            rest = [p for p in ps[:per_question] if (tid, str(p.get("id"))) not in offers]
            if rest:
                lines.append(f"- {tid}: read evidence for " + "; ".join(_part_label(p, said) for p in rest) + more)
            elif more:
                lines.append(f"- {tid}: read evidence for {more[3:]}")
            lines += [f"- {tid} {_part_label(p, said)}: {_offer_text(t, p, offers[(tid, str(p.get('id')))])}"
                      for p in ps[:per_question] if (tid, str(p.get("id"))) in offers]
        if len(work["parts"]) > questions:
            lines.append(f"- +{len(work['parts']) - questions} more questions")
    if work["derived"]:
        lines.append(extracted_open_head())
        lines += [f"- {ln}" for ln in extracted_lines(work["derived"][:outputs], only_open=True)]
        if len(work["derived"]) > outputs:
            lines.append(f"- +{len(work['derived']) - outputs} more extracted outputs")
    if work.get("parsed"):
        from core.coverage_ledger import shown_name
        queried = [o for o in work["parsed"] if not o.get("no_rows") and not o.get("overwritten")]
        if queried:
            lines.append(PARSED_HEAD)
        for o in queried[:outputs]:
            more = f", +{len(o['classes']) - 8}" if len(o["classes"]) > 8 else ""
            from core.evidence_disposition import only_clause
            filt = f" ({only_clause(o['filters'], 'parsed with')})" if o["filters"] else ""
            lines.append(f"- {shown_name(o['output'])}: {len(o['classes'])} class(es){filt}: "
                         + ", ".join(o["classes"][:8]) + more)
        if len(queried) > outputs:
            lines.append(f"- +{len(queried) - outputs} more parsed outputs")
        for o in [o for o in work["parsed"] if o.get("overwritten")][:outputs]:
            more = f", +{len(o['classes']) - 8}" if len(o["classes"]) > 8 else ""
            lines.append(f"Parsed into {shown_name(o['output'])}, which a later parse wrote over, for "
                         f"{len(o['classes'])} class(es) (" + ", ".join(o["classes"][:8]) + more + "): parse them "
                         "again into an output of their own (output_file), or leave each with that reason "
                         "(coverage.set_evidence_disposition)")
        for o in [o for o in work["parsed"] if o.get("no_rows")][:outputs]:
            more = f", +{len(o['classes']) - 8}" if len(o["classes"]) > 8 else ""
            lines.append(f"0 rows matched {'; '.join(o['filters'][:2]) or 'the parse'} for {len(o['classes'])} "
                         "class(es) (" + ", ".join(o["classes"][:8]) + more + "): parse without the filter, or "
                         "leave each with that reason (coverage.set_evidence_disposition)")
    # A point on an undecided class is named in that class's line (class_lines).
    points = [p for p in work.get("points") or [] if p["state"] not in UNDECIDED_POINT_STATES]
    if points:
        lines.append(POINTS_HEAD)
        lines += [f"- {point_line(p)}" for p in points[:outputs]]
        if len(points) > outputs:
            lines.append(f"- +{len(points) - outputs} more review points")
    if work.get("classes"):
        lines += class_lines(work)
    return lines


def parts_summary(work: dict[str, Any], *, questions: int = 8, per_question: int = 6) -> str:
    """The open question parts in one clause: their count and each
    question's part ids, cut saying how many more there are."""
    n = sum(len(ps) for _t, ps in work["parts"])
    ids = "; ".join(f"{t.get('id')} " + ", ".join(str(p.get("id") or "the question") for p in ps[:per_question])
                    + (f", +{len(ps) - per_question} more" if len(ps) > per_question else "")
                    for t, ps in work["parts"][:questions])
    if len(work["parts"]) > questions:
        ids += f"; +{len(work['parts']) - questions} more questions"
    return f"{n} question part(s) in {len(work['parts'])} question(s) ({ids})"


def refused_summary(refused: list[dict]) -> str:
    """The open refused findings in one clause: their count, their calls (up
    to eight) and the two ways to handle one. The report gate's line holds
    it (open_work_summary), and so does the line that stands at the head of
    the closing stage's last block (agent.loop._refused_standing_line)."""
    return (f"{len(refused)} refused finding(s) not recorded again (calls "
            + ", ".join(str(r["call_id"]) for r in refused[:8]) + "): record each again, or withdraw "
            "it with claim.supersede(old_id=\"<call>\", reason=...)")


def rest_counts(work: dict[str, Any]) -> str:
    """The open work other than the refused findings, each kind with its
    count and the open question parts by id (parts_summary), "" when there
    is none: what a finish deferral that lists the refused findings alone
    says of the rest (agent.loop._finish_open_work_check), so no kind of
    open work goes unsaid at a finish."""
    bits: list[str] = []
    if work["parts"]:
        bits.append(parts_summary(work))
    if work["due"]:
        bits.append(f"{len(work['due'])} planned read(s) due")
    if work["derived"]:
        bits.append(f"{sum(len(o['open']) for o in work['derived'])} unread file class(es) in "
                    f"{len(work['derived'])} extracted output(s)")
    if work.get("parsed"):
        bits.append(f"{sum(len(o['classes']) for o in work['parsed'])} parsed class(es) no row of which was "
                    "looked at")
    if work.get("points"):
        bits.append(f"{len(work['points'])} review point(s) not established")
    if work.get("classes"):
        n = sum(len(g["hosts"]) for g in work["classes"])
        bits.append(f"{n} content class(es) on {len({h[0] for g in work['classes'] for h in g['hosts']})} host(s) "
                    "with neither a read nor a reason")
    return "; ".join(bits)


def open_work_summary(work: dict[str, Any], *, questions: int = 8, per_question: int = 6) -> str:
    """The report gate's one line on the list's parts and due reads, "" when
    neither is open."""
    bits: list[str] = []
    if work["parts"]:
        bits.append(parts_summary(work, questions=questions, per_question=per_question))
    if work["due"]:
        bits.append(f"{len(work['due'])} planned read(s) due, each listed as not read")
    if work.get("refused"):
        bits.append(refused_summary(work["refused"]))
    if work.get("classes"):
        n = sum(len(g["hosts"]) for g in work["classes"])
        hosts = {h[0] for g in work["classes"] for h in g["hosts"]}
        cheap = sum(1 for g in work["classes"] for h in g["hosts"] if h[3] == "cheap")
        bits.append(f"{n} content class(es) on {len(hosts)} host(s) with neither a read nor a reason"
                    + (f", {cheap} of them cheap" if cheap else "") + ": read one file of each, or leave its "
                    "label with an observation from reads that reach every file of it on that host "
                    "(coverage.set_evidence_disposition); the "
                    "run cannot end while one stands")
    if not bits:
        return ""
    how = f" For the parts: {PART_HOW}." if work["parts"] else ""
    return "Open work, which the report states as open: " + "; ".join(bits) + "." + how


# ── the director (its prompt with the order appended) ───────────────────

def work_order_for_director(log, case_dir: str | None) -> str:
    """The order as the director sees it (appended to the gaps block):
    due items in the analyst's rank (up to 12), failed items newest first
    (up to 6), proposals by origin newest first (up to 12), each section
    ending with how many more there are."""
    moot_items(log, case_dir)
    tasks = _task_status(case_dir)
    with log._lock:
        items = [dict(e) for e in _log_items(log)]
    view = ""
    try:
        from core.contents_index import host_view, host_view_on
        if case_dir and host_view_on():
            view = host_view(case_dir)
    except Exception:  # noqa: BLE001
        view = ""
    if not items and not view:
        return ""
    due = [i for i in items if i.get("status") == "due"]
    for i in due:
        i["folded_into"], i["folded"] = None, []
    fold(due)
    resolved_tasks = {t for i in items if i.get("status") == "resolved" for t in i.get("task_ids") or []}
    ranked = _rank([i for i in due if counted(i, tasks)], tasks, resolved_tasks)
    failed = sorted((i for i in items if i.get("status") == "failed"), key=lambda i: -(i.get("call_id") or 0))
    order = {"series": 0, "blocker": 1, "index": 2, "director": 3, "reason": 4}
    # Within one origin newest first; the map's joins most specific first.
    proposed = sorted((i for i in items if i.get("status") == "proposed" and not is_point(i)),
                      key=lambda i: (order.get(i.get("origin"), 5),
                                     (i.get("source_ref") or {}).get("rarity", 0) if i.get("origin") == "join_hit" else 0,
                                     -(i.get("call_id") or 0)))

    def row(i: dict) -> str:
        return (f"- #{i['call_id']} {','.join(i.get('task_ids') or []) or '-'} {i.get('priority_tool') or i.get('tool')}"
                f" {i.get('args_summary') or ''}".rstrip())
    lines: list[str] = []
    if ranked:
        lines.append("WORK ORDER (due; id, question, tool, target, shown/attempts):")
        lines += [row(i) + f" (shown {i.get('presented', 0)}, attempts {len(i.get('attempts') or [])})"
                  + (f"; {paged_note(i)}" if i.get("paged") else "")
                  for i in ranked[:12]]
        if len(ranked) > 12:
            lines.append(f"- {len(ranked) - 12} more due")
    if failed:
        lines.append("FAILED:")
        lines += [row(i) + (f" by call {i['basis_call_id']}" if i.get("basis_call_id") else "")
                  + f" ({str(i.get('outcome') or 'no output')[:80]})" for i in failed[:6]]
        if len(failed) > 6:
            lines.append(f"- {len(failed) - 6} more failed")
    try:
        points = open_points(log, case_dir) if any(is_point(i) for i in items) else []
    except Exception:  # noqa: BLE001
        points = []
    if points:
        lines.append(DIRECTOR_POINTS_HEAD)
        lines += [f"- {point_line(p)}" for p in points[:12]]
        if len(points) > 12:
            lines.append(f"- {len(points) - 12} more review points")
    if proposed or view:
        lines.append("PROPOSED (name a priority tool with host and path to adopt one; it then becomes due):")
        # "(no target)": a proposal whose record names nothing a call can
        # reach (its why may still name a file), so a promote by id alone is
        # refused (_resolve_promote); a series adopts its folder.
        lines += [f"- #{i['call_id']} {i.get('origin')}"
                  + ("" if has_target(i.get("target")) or _series_folder(case_dir, i) else " (no target)")
                  + ": " + _proposal_text(i) for i in proposed[:12]]
        if len(proposed) > 12:
            lines.append(f"- {len(proposed) - 12} more proposed")
        if view:
            # The map: what is unread inside the images, host by host.
            lines.append(view)
    return "\n".join(lines)


def _proposal_text(i: dict) -> str:
    """A proposal's row text: its why, or its tool and target; an item read
    in part says how far in place of the why (an index proposal's says no
    call read the file)."""
    target = f"{i.get('priority_tool') or i.get('tool') or ''} {i.get('args_summary') or ''}".strip()
    if i.get("paged"):
        return (f"{target}; " if target else "") + paged_note(i)
    return str(i.get("why") or "")[:120] if not i.get("args_summary") else \
        f"{i.get('priority_tool') or i.get('tool')} {i.get('args_summary')}"


def order_digest(log) -> list[str]:
    """Every open or failed item id with its status (and the cursor of a read
    in part), for the standing assessment's signature: a changed order is
    never answered from it."""
    with log._lock:
        return sorted(f"{e['call_id']}:{e.get('status')}"
                      + (":{}:{}".format(*e["paged"]["to"]) if isinstance(e.get("paged"), dict) else "")
                      for e in _log_items(log) if e.get("status") in OPEN | {"failed"})


_PATH_SHAPED_RE = re.compile(r"[\w.$~-]*[\\/][^\s|,;\"']+|\b[\w.$~-]+\.[A-Za-z0-9]{1,5}\b")


NOT_TRACKED = ("no closable target (name the image path, or a host with one image, and the inner path); "
               "not tracked as work")


def parse_director_entries(data: dict, case_dir: str | None, refused: list[str] | None = None) -> list[dict]:
    """The director's output as items, without any artefact vocabulary:
    an entry that names a case host, a tool that reads content or searches
    a table and a path-shaped token is a due item with that target; a case
    file named without a host is a proposal with that target. A case whose
    links name no host takes a path-shaped token that is a case file as a
    due target. An entry that leaves no target a call can reach
    (has_target: a tool name alone, a host alone, a host whose image is
    not one) makes no item: an item no call closes would stay open for
    good. Such an entry is appended to ``refused`` as "<tool>: <NOT_TRACKED>"
    so the next review shows it; the tool name still reaches the analyst
    through the directives. A path the host's listing lacks makes no item
    either (an invented path)."""
    from core.forensic_citation import host_mentioned, known_case_hosts
    hosts = known_case_hosts(case_dir) if case_dir else []
    only = _only_host(case_dir)
    raw: list[str] = []
    # The argument names each entry gives (a key of an entry written as an
    # object, or "name=value" / "name: value" in its text), by entry text.
    given: dict[str, set[str]] = {}
    holders = [data.get("directives") or {}, data] if isinstance(data, dict) else []
    for holder in holders:
        for entry in (holder.get("priority_tools") or []) if isinstance(holder, dict) else []:
            if isinstance(entry, dict):
                # The tool first, whatever key order the director wrote.
                tool = str(entry.get("tool") or entry.get("name") or "")
                rest = [str(v) for k, v in entry.items() if k not in ("tool", "name") and isinstance(v, (str, int))]
                raw.append(" | ".join([tool, *rest]) if tool else " | ".join(rest))
                given.setdefault(raw[-1], set()).update(str(k) for k in entry)
            elif isinstance(entry, str):
                raw.append(entry)
        if raw:
            break
    focus = [str(p) for p in (data.get("focus_paths") or (data.get("directives") or {}).get("focus_paths") or [])
             if isinstance(p, str)] if isinstance(data, dict) else []
    out: list[dict] = []
    for text in raw:
        tool = re.split(r"[\s|(]", text.strip(), maxsplit=1)[0]
        name = listed(tool)
        if not is_reading_tool(name):
            continue
        rest = text[len(tool):]
        # The host as the entry writes it: a label, else any name an argument
        # may give it (an image's file name, a mount folder, a computer
        # name) as a whole token.
        host = next((h for h in hosts if host_mentioned(h, rest)), "") or _named_host(case_dir, rest)
        paths = [m.group(0).strip("`'\"()[]") for m in _PATH_SHAPED_RE.finditer(rest)]
        if not paths and len(raw) == 1:
            paths = [p for p in focus]
        tasks = re.findall(r"task-\d+", text)
        target: dict = {"host": host}
        # A path under an image's readable form (the device the image was
        # read through) is that image and the path inside it; the image
        # itself named as the inner path is no inner path.
        named_image = ""
        if case_dir:
            from core.evidence_identity import image_path
            kept = []
            for p in paths:
                hit = image_path(case_dir, p) if "::" not in p else None
                if hit:
                    named_image = named_image or hit[0]
                    if hit[1]:
                        kept.append(hit[1])
                    continue
                kept.append(p)
            paths = kept
        handle = next((p for p in paths if "::" in p), "")
        # A case file, or a folder of the case the image's listing does not
        # hold (the plan's and the promote door's rule), is that case path.
        case_files = [p for p in paths if "::" not in p and case_dir and (
            _is_case_file(case_dir, p) or (_case_path(case_dir, p) and _in_listing(
                case_dir, host, named_image or _host_image(case_dir, host), p) is not True))]
        inner = [p for p in paths if "::" not in p and p not in case_files]
        if handle:
            # An image handle names the image and the path inside it.
            parts = None
            try:
                from core.contents_index import handle_parts
                parts = handle_parts(case_dir, handle) if case_dir else None
            except Exception:  # noqa: BLE001
                parts = None
            image, _sep, within = handle.partition("::")
            image = image.split("@", 1)[0]
            # The image part is a case image (resolved by the index's image
            # list, or a case file), else a host label: never the path.
            img = (parts or {}).get("image") if (parts or {}).get("matched") else ""
            if not img and case_dir and _is_case_file(case_dir, image):
                img = image
            if not img:
                host = host or next((h for h in hosts if host_mentioned(h, image)), "")
                img = _host_image(case_dir, host) if host else ""
            if img:
                target["path"] = img
            target["inner_path"] = (parts or {}).get("inner_path") or within.strip("/")
            if img and not target["inner_path"]:
                found = _whole_image_input(case_dir, tool, img, refused)
                if found is None:
                    continue
                target["inner_path"] = found
            if (parts or {}).get("host"):
                host = host or parts["host"]
            target["host"] = host
        elif case_files:
            if _is_container(case_files[0]) and not inner:
                found = _whole_image_input(case_dir, tool, case_files[0], refused)
                if found is None:
                    continue
                inner = [found] if found else inner
            if _is_container(case_files[0]) and not inner:
                missing = _missing_arguments(name, text, given.get(text, set()))
                if missing:
                    if refused is not None:
                        refused.append(_needs(tool, missing, case_files[0]))
                    continue
            target["path"] = case_files[0]
            if _is_container(case_files[0]) and inner:
                # The image first, then the file inside it: both are kept,
                # when the image's listing holds the file (_complete_inner:
                # a tail of one listed path is that path), as every planned
                # read's must (question_plan.check_reads); with no listing,
                # as written.
                done, why, held = _complete_inner(case_dir, host, case_files[0], inner[0])
                if held is False:
                    continue
                if why:
                    if refused is not None:
                        refused.append(f"{tool}: {why}")
                    continue
                target["inner_path"] = done
        elif inner:
            # A path inside the host's image stands only when the image's
            # listing holds it (a tail of one listed path is that path,
            # _complete_inner), as every planned read's does
            # (question_plan.check_reads); with no listing indexed, or a
            # listing that is not complete, as written. A path a complete
            # listing lacks is refused with its reason (an invented one
            # would be due and never close).
            if not host and not named_image:
                # A path inside an image on a case with one host is that
                # host's (a case file named alone stays a proposal below).
                host = target["host"] = only
            img = named_image or _host_image(case_dir, host)
            done, why, _held = _complete_inner(case_dir, host, img, inner[0])
            if why or _in_listing(case_dir, host, img, inner[0]) is False:
                if refused is not None:
                    refused.append(f"{tool}: " + (why or f"'{inner[0]}' is not in the complete listing of {img}"))
                continue
            target["inner_path"] = done
            if img:
                target["path"] = img
        elif named_image:
            # The image alone: a reader of one declared file in it reads
            # that file, or nothing when the listing lacks it; a tool whose
            # schema requires an argument the entry does not give is
            # refused, naming it, never made image-wide (any call on the
            # image would close it).
            found = _whole_image_input(case_dir, tool, named_image, refused)
            if found is None:
                continue
            missing = [] if found else _missing_arguments(name, text, given.get(text, set()))
            if missing:
                if refused is not None:
                    refused.append(_needs(tool, missing, named_image))
                continue
            target["path"] = named_image
            if found:
                target["inner_path"] = found
        if not has_target(target):
            if refused is not None:
                if inner and not target.get("path") and case_dir:
                    # A path inside an image with no image to put it in: the
                    # images are named, so the next review can name one.
                    images = _disk_images_of(case_dir)
                    refused.append(f"{tool}: '{inner[0]}' names no image of the case (images: "
                                   + (", ".join(images[:6]) or "none") + "); name the image or its host")
                else:
                    refused.append(f"{tool}: {NOT_TRACKED}")
            continue
        if case_dir and target.get("path"):
            # The pair a plan read is checked by (the gate's verdict): a tool
            # on an input it cannot read makes no item; a one-file tool on a
            # folder makes one item per file of it the tool reads, as the plan
            # door splits it (question_plan.folder_reads).
            from core.question_plan import folder_reads, pair_refusal
            v = {"tool": tool, "target": target, "why": text.strip()}
            why, files = pair_refusal(case_dir, v)
            reads = (folder_reads(case_dir, v, files) if files else []) if why else [v]
            if not reads:
                if refused is not None:
                    refused.append(f"{tool}: {why}")
                continue
        else:
            reads = [{"target": target, "why": text.strip()}]
        # A case file named without a host, on a case whose links name
        # hosts, stays a proposal (adoptable by its fingerprint).
        status = "due" if host or (not hosts and target.get("path")) else "proposed"
        for r in reads:
            out.append({"origin": "director", "status": status, "tool": name, "target": r["target"],
                        "task_ids": tasks, "why": str(r["why"])[:300]})
    return out


def _whole_image_input(case_dir: str | None, tool: str, image: str, refused: list[str] | None) -> str | None:
    """A director entry naming a whole image for a reader of one declared
    file in it (question_plan.image_input, as every planned read's): that
    file's inner path, "" when the entry stands as named, None when the
    image's complete listing holds no such file (the reason appended to
    ``refused``)."""
    if not case_dir:
        return ""
    from core.question_plan import image_input
    found, absent = image_input(case_dir, tool, image)
    if absent:
        if refused is not None:
            refused.append(f"{tool}: {absent}")
        return None
    return found


_GIVEN_ARG_RE = re.compile(r"\b([A-Za-z_]\w*)\s*[=:]")


def _missing_arguments(tool: str, text: str, given: set[str]) -> list[str]:
    """The required arguments of a tool's registered schema that a director
    entry naming the image alone does not give: the image fills the
    argument a ready call would put it in (the first of _FILE_PARAMS the
    tool takes, as ready_call places a target's path); where the tool writes (an
    output path, an output file name, a mount point) the call supplies
    itself; an argument the entry names ("name=value", or a key of an entry
    written as an object) is given. What is left is an object inside the
    image (an inode, a path in it) or what a scan searches for (its rules,
    its filters). Unknown tools miss nothing."""
    try:
        from core.paths import _OUTPUT_PARAM_NAMES, MOUNT_PARAM_NAMES, OUTPUT_NAME_PARAM_NAMES
        from tools.tool_capabilities import registered_tool_schemas
        written = set(_OUTPUT_PARAM_NAMES) | set(OUTPUT_NAME_PARAM_NAMES) | set(MOUNT_PARAM_NAMES)
        named = set(given) | set(_GIVEN_ARG_RE.findall(text))
        for name, schema, *_rest in registered_tool_schemas():
            if name == tool or name.endswith("_" + tool):
                need = [r for r in schema.get("required") or [] if r not in written]
                takes = set(schema.get("properties") or {}) | set(need)
                filled = next((c for c in _FILE_PARAMS if c in takes), None)
                return [r for r in need if r != filled and r not in named]
    except Exception:  # noqa: BLE001
        return []
    return []


def _needs(tool: str, missing: list[str], image: str) -> str:
    return f"{tool}: needs {', '.join(missing)}, which {image} alone does not give; name it in the entry"


def note_untracked_entries(log, call_id: int | None, texts: list[str]) -> bool:
    """Record the director entries its review made no item of with that
    review's own directives (``work_items_refused`` on the dair_call
    entry), the list the next review shows as refused at the last review.
    True when the entry was found."""
    from core.execution_log import _touched
    if not texts or not call_id:
        return False
    with log._lock:
        entry = next((e for e in log._entries if e.get("type") == "dair_call" and e.get("call_id") == call_id), None)
        if entry is None:
            return False
        directives = entry.get("directives")
        if not isinstance(directives, dict):
            directives = entry["directives"] = {}
        held = list(directives.get("work_items_refused") or [])
        directives["work_items_refused"] = held + [t for t in texts if t not in held]
        _touched(entry)
        log._index_version += 1
        log._flush()
    return True


def _is_case_file(case_dir: str, p: str) -> bool:
    import os
    root = os.path.realpath(str(case_dir))
    q = p if os.path.isabs(p) else os.path.join(root, p)
    return os.path.isfile(q) and os.path.realpath(q).startswith(root + os.sep)


def _only_host(case_dir: str | None) -> str:
    """The case's one host label (core.evidence_links.case_host_labels), ""
    when it has none or several."""
    try:
        from core.evidence_links import case_host_labels
        labels = case_host_labels(case_dir)
    except Exception:  # noqa: BLE001
        return ""
    return labels[0] if len(labels) == 1 else ""


def _named_host(case_dir: str | None, text: str) -> str:
    """The case host a text names by a name an argument may give it
    (core.evidence_links._argument_names: a label, an alias, an image's
    file name, stem, case path or mount folder, a computer name the
    baseline read) as a whole token of at least four characters, the
    longest first; "" when none or several hosts. For the director's
    structured entries, never a finding's prose: a stem that is an ordinary
    word could name a host in prose that does not mean it."""
    if not case_dir or not text:
        return ""
    try:
        from core.evidence_links import _argument_names, _fold
        table = _argument_names(case_dir)
    except Exception:  # noqa: BLE001
        return ""
    low = _fold(text)
    found = {label for name, label in sorted(table.items(), key=lambda kv: -len(kv[0]))
             if len(name) >= 4 and re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", low)}
    return next(iter(found)) if len(found) == 1 else ""


def _disk_images_of(case_dir: str) -> list[str]:
    """The disk images a read names an inner path of, case-relative: the
    ledger's intake disk containers that the index lists by that path
    (contents_index._disk_images, the list an image handle resolves
    against), so a part the access plan reads through another image, an
    earlier state and a file it opens as no disk are none; every one when
    the index lists no image (no access plan: nothing to check against)."""
    try:
        from core.coverage_ledger import load_ledger
        disks = [str(u.get("path")) for u in (load_ledger(case_dir).get("units") or {}).values()
                 if isinstance(u, dict) and _is_container(str(u.get("path") or ""))
                 and not _MEMORY_EXT_RE.search(str(u.get("path") or ""))]
    except Exception:  # noqa: BLE001
        return []
    try:
        from pathlib import Path
        from core import contents_index as ci
        root = Path(case_dir)
        listed = {ci._rel(root, str(i["path"])).casefold() for i in ci._disk_images(root)}
    except Exception:  # noqa: BLE001
        listed = set()
    return [p for p in disks if p.casefold() in listed] if listed else disks


def _host_image(case_dir: str | None, host: str) -> str:
    """The disk image the evidence ties to ``host``, case-relative: the one
    the Evidence Links tie to it, else the one whose path names it; with no
    host, the case's one disk image; "" when none or several."""
    if not case_dir:
        return ""
    try:
        from core.forensic_citation import host_mentioned
        disks = _disk_images_of(case_dir)
        if not host:
            return disks[0] if len(disks) == 1 else ""
        try:
            from core.evidence_links import host_for_image
            linked = [p for p in disks if (host_for_image(p, case_dir) or "").casefold() == host.casefold()]
        except Exception:  # noqa: BLE001
            linked = []
        if len(linked) == 1:
            return linked[0]
        from core.evidence_links import host_of_path, host_of_path_on
        if host_of_path_on():
            found = [p for p in disks if host_of_path(case_dir, p).casefold() == host.casefold()]
        else:
            found = [p for p in disks if host_mentioned(host, p)]
        return found[0] if len(found) == 1 else ""
    except Exception:  # noqa: BLE001
        return ""


# ── review points ───────────────────────────────────────────────────────
# A reviewer's blocker under the point contract (tools.reasoning, review
# points): an open question about one class label on one host (EVIDENCE),
# a step the claims leave unexplained (GAP), a statement of the analyst no
# claim settles (a "not determined" ruling, core.review_rulings), or a
# finding's wording (WORDING), carried as a proposed blocker item with no
# target. It never becomes due and takes no ruling. One close rule: a later
# review that was shown it closes it with a line naming the claim that
# settles it (a point on a class also by that class, once read or left); a
# point no line closes stays open, whatever the review left out, and one
# whose closing claims no longer stand is open again (open_point_items).

POINT_RULING = ("is a review point: no ruling applies; a later reason.synthesize closes it by the claim that "
                "settles it (a point on a class also once that class is read, or left with a same-host reason, "
                "coverage.set_evidence_disposition)")
POINTS_HEAD = ("Review points not established (what a review found open): a later reason.synthesize closes one by "
               "the claim that settles it, a point on a class also once that class is read or left with a same-host "
               "reason; the point itself takes no ruling:")
DIRECTOR_POINTS_HEAD = ("REVIEW POINTS (read only; no ruling applies: a later reason.synthesize closes each by the "
                        "claim that settles it, a point on a class also once that class is read or left with a "
                        "same-host reason):")
# What the analyst can do about a gap: nothing is owed. A finding is only
# for an event a read shows that no claim states yet (the gap's line lists
# the moments claims state in its window, its bounds' own included); an absence is carried
# by the report's line (the reads made in the window), never by a finding.
# GAP_STEP for a gap with a window no output was read whole in, GAP_STEP_OPEN
# for one without a window (point_row); a windowed gap read whole is settled
# (GAP_STEP_SETTLED) or bears rows (GAP_STEP_BEARING) by gap_state.
GAP_STEP = ("nothing is owed. A complete read of the window settles it: table_query with its time_start/time_end, "
            "no where, every row returned (returned_rows == matched_rows; a window holding more rows than one call "
            "returns takes several calls, by offset); code then checks the window's rows for the values findings "
            "and questions name. A read that shows nothing needs no finding, nor does a read of routine rows: only "
            "an event a read shows inside the window that no claim states yet is recorded, as a finding with its "
            "time inside the window")
GAP_STEP_SETTLED = ("nothing to record: settled by {by}, and no row in the window names a value a finding or "
                    "question names; the next reason.synthesize closes it")
GAP_STEP_BEARING = ("rows in the window name a value a finding or question names at moments no claim states: {rows}; "
                    "record the event as one finding stating its time or period inside the window")
GAP_STEP_OPEN = ("nothing is owed. Only an event a read shows that no claim states yet is recorded, as a finding "
                 "(one on the host the point names, if it names one, lets the next reason.synthesize close the "
                 "point). A read that shows nothing needs no finding: the report states the point as open")
STATEMENT_STEP = ("a finding that supports or contradicts it (cite its id) lets the next reason.synthesize rule it; "
                  "else the report states it as not determined")
# The class states a point waits on in the class block (class_lines).
UNDECIDED_POINT_STATES = frozenset({"pending", "relevant"})
# The least settled state first: a point on several classes (one label on
# several items of one host) is as open as its least settled class.
_POINT_STATE_ORDER = ("pending", "relevant", "parsed", "partial", "walked", "swept", "read", "left")


def is_point(item: dict) -> bool:
    """A review point (its source_ref names a point kind)."""
    return bool((item.get("source_ref") or {}).get("point"))


def _quoted(text: Any, limit: int) -> str:
    """The reviewer's own words or a record as a quote: spacing folded, cut
    at the last space past half the limit, else at the last field
    delimiter (",", ";", "|": a table row whose only early space is in its
    timestamp keeps its fields whole), else hard; JSON-quoted (no line of
    Atlas's own block is forged)."""
    t = " ".join(str(text or "").split())
    if len(t) > limit:
        head = t[:limit]
        cut = head.rfind(" ")
        if cut <= limit // 2:
            cut = max(head.rfind(c) for c in ",;|")
        t = (head[:cut] if cut > limit // 2 else head) + " ..."
    return json.dumps(t, ensure_ascii=False)


def _output_columns(case_dir: str | None, out: str, shown: int = 12) -> str:
    """The column names of a parsed output that is a delimited table, read
    from its head (core.evidence_resolver._delimited_header), for a step
    that asks for a filter on them: a turn whose context no longer holds a
    read of the table has no other source of them. "" for any other
    output. Limit: ``shown`` names, the rest counted."""
    if not case_dir or not out:
        return ""
    try:
        from pathlib import Path
        from core.evidence_resolver import _delimited_header, resolve_artifact_path
        found = resolve_artifact_path(Path(case_dir), out)
        cols = [h[:40] for h in (_delimited_header(found)[0] if found is not None else []) if h]
    except Exception:  # noqa: BLE001 - the step stands without them
        return ""
    return ", ".join(cols[:shown]) + (f" +{len(cols) - shown} more" if len(cols) > shown else "")


def _point_step(c: dict, ledger: dict, case_dir: str | None) -> str:
    """The next step a point's class offers, by its state; "" for a read or
    left class (the point is stated, the next review settles it)."""
    st = c.get("state")
    if st in UNDECIDED_POINT_STATES:
        # No class block is shown before the closing stage: the step names
        # the reader itself and the files it reads.
        readers = _class_readers(c, ledger, case_dir)
        return ((f"read it with {readers[0]}{_class_files(c, ledger, case_dir)}" if readers
                 else "read it (the class block names the reader)")
                + ", or leave it with a same-host reason (coverage.set_evidence_disposition)")
    if st == "parsed":
        if c.get("no_rows"):
            return ("0 rows matched its parse's filter: parse it without the filter, or leave it with that reason "
                    "(coverage.set_evidence_disposition)")
        if c.get("overwritten"):
            return "parse it again into an output of its own (output_file), or leave it with that reason"
        out = (c.get("outputs") or [""])[0]
        cols = _output_columns(case_dir, out)
        return (f"query its parsed output: table_query(path={json.dumps(out)}, where=[\"<column>=<value>\"]) on what "
                "the point asks" + (f" (its columns: {cols})" if cols else "")
                + ", or leave it with a same-host reason (coverage.set_evidence_disposition)")
    if st == "partial":
        if c.get("outputs"):
            # Its rows are in a parsed output: the parser again cannot make
            # it read, a query of the output that selects rows does.
            return _point_step({**c, "state": "parsed", "no_rows": False, "overwritten": []}, ledger, case_dir)
        readers = _class_readers(c, ledger, case_dir)
        why = str(c.get("reason") or "").strip()
        return (f"read the rest of it{f' ({why[:120]})' if why else ''}"
                + (f" with {readers[0]}" if readers else "")
                + ", or leave it with a same-host reason (coverage.set_evidence_disposition)")
    return ""


def _class_files(c: dict, ledger: dict, case_dir: str | None) -> str:
    """The files of a point's class on an image as a reader takes them:
    the handles a leave's refusal names on the class's own image
    (core.evidence_leave.image_class_handles, the two of highest value)
    and the count of its files there when it holds more. A step that names
    a reader without its files leaves the next call to guess a path. ""
    when image handles are off (no handle resolves) or the class is no
    image's (limit: a collected tree's members are not named here)."""
    try:
        from core.contents_index import image_handles_on
        from core.evidence_leave import image_class_handles
        item = (ledger.get("items") or {}).get(c.get("item")) or {}
        if not case_dir or not image_handles_on():
            return ""
        handles, n = image_class_handles(case_dir, c, item)
    except Exception:  # noqa: BLE001 - the step stands without them
        return ""
    if not handles:
        return ""
    names = ", ".join(json.dumps(h, ensure_ascii=False) for h in handles)
    return f" on {names}" if n <= len(handles) else f" (its {n} files, for example {names})"


def _class_readers(c: dict, ledger: dict, case_dir: str | None) -> list[str]:
    """The readers of a point's class (core.evidence_leave.unit_readers)."""
    try:
        from core.evidence_leave import unit_readers
        return list(unit_readers(case_dir, "class", c, (ledger.get("items") or {}).get(c.get("item")) or {})[0])
    except Exception:  # noqa: BLE001
        return []


def _load_graph(case_dir: str | None) -> dict:
    try:
        from core.claim_graph import load_graph
        return load_graph(case_dir) if case_dir else {}
    except Exception:  # noqa: BLE001 - no graph, no chain
        return {}


def point_calls(log, graph: dict, ref: dict) -> list[int]:
    """The calls a wording point is judged against: those the analyst cited
    (the ones Atlas located excluded) for the finding entries on the pointed
    claim's chain (core.review_rulings.claim_chain: each node's finding and
    the twins folded into it) recorded before the review that raised the
    point. A re-record's own citations never widen them: the review read
    the claim on these calls, and a later record could cite any read."""
    from core.review_rulings import claim_chain
    review = int(ref.get("call_id") or 0)
    by = log.index().by_call_id if log is not None else {}
    out: list[int] = []
    for n in claim_chain(graph, str(ref.get("finding") or "")):
        for f in [n.get("source_finding_call_id"), *(n.get("merged_finding_call_ids") or [])]:
            if not str(f or "").isdigit() or (review and int(f) >= review):
                continue
            e = by.get(int(f))
            if not isinstance(e, dict) or e.get("type") != "finding":
                continue
            located = set(e.get("located_call_ids") or [])
            for c in [*(e.get("input_call_ids") or []), e.get("linked_call_id")]:
                if c and c not in located and c not in out:
                    out.append(c)
    return out


def point_call_entries(log, calls: list[int]) -> list[dict]:
    by = log.index().by_call_id if log is not None else {}
    return [by[c] for c in calls if c in by]


def chain_statements(graph: dict, ref: dict) -> list[str]:
    """The statements a wording point's review read, oldest first: the
    pointed claim's, and those of the chain's later nodes (claim_chain)
    whose own finding was recorded before that review (point_calls'
    cutoff). A re-record's words never widen what the claim stated (the
    key's K2, K3): an added sentence passes as a refinement without the
    key, and its identifiers would then tie a decoy to the claim. Only a
    node's own finding dates its words (a merged one dates the twin's); a
    node with none, stated by hand, counts only as the pointed claim."""
    from core.review_rulings import claim_chain
    review = int(ref.get("call_id") or 0)
    return [str(n.get("statement") or "") for i, n in enumerate(claim_chain(graph, str(ref.get("finding") or "")))
            if i == 0 or (str(n.get("source_finding_call_id") or "").isdigit()
                          and (not review or int(n["source_finding_call_id"]) < review))]


def no_call_exits(claim: str) -> str:
    """The ways out of a wording point no call of this run stands behind
    (point_calls empty: a claim stated by hand, one of an earlier run, a
    finding that cited no call). The key reads a record in other words
    against those calls, so none passes, and a re-record is no way out."""
    return (f"no call of this run stands behind {claim}, so no record in other words can replace it: withdraw it, "
            f"claim.supersede(old_id={claim}, reason=<why it does not hold>), or, if calls of this run show it as "
            f"worded, claim.revalidate(claim_id={claim}, call_ids=[<the calls that show it>], note=<why>)")


def _owed_values(graph: dict, fid: str, live: str, entries: list[dict]) -> list[str]:
    """What a changed re-record still asserts that the point's calls do not
    show and the pointed claim asserted too (citation_support.unshown_items
    of both over the same calls): the correction left undone."""
    from tools._gates.citation_support import unshown_items
    nodes = (graph or {}).get("nodes") or {}
    old, new = nodes.get(fid) or {}, nodes.get(live) or {}
    host = str(new.get("host") or old.get("host") or "")
    was = set(unshown_items(str(old.get("statement") or ""), entries, host=host))
    return [v for v in unshown_items(str(new.get("statement") or ""), entries, host=host) if v in was] if was else []


def _value_text(values: list[str]) -> str:
    return ", ".join(v.partition(":")[2] for v in values[:6]) + (f" (+{len(values) - 6} more)" if len(values) > 6 else "")


def _wording_fields(item: dict, graph: dict, log) -> dict[str, Any]:
    """A wording point's state, derived from where its claim stands now
    (core.review_rulings.claim_now), never stored: the live claim; whether
    it was re-recorded (the chain ends in a current claim with other words
    or another confidence); the analyst's decline; the calls it is judged
    against (point_calls); and the step. Owed (a step): the claim stands in
    the pointed words, or a re-record still asserts a value the pointed
    claim asserted that those calls do not show (_owed_values). A
    re-record that asserts none of them, or a decline, is stated, not
    owed: only a review closes the point. With no calls behind the claim
    the step names no re-record (no_call_exits)."""
    from core.claim_graph import rerecord_call
    from core.review_rulings import claim_now
    ref = item.get("source_ref") or {}
    fid = str(ref.get("finding") or "")
    live, same = claim_now(graph, fid)
    nodes = (graph or {}).get("nodes") or {}
    node = nodes.get(live) or nodes.get(fid) or {}
    calls = point_calls(log, graph, ref)
    declined = dict(ref["declined"]) if isinstance(ref.get("declined"), dict) else {}
    rerecorded = bool(live) and live != fid and not same
    ids = ", ".join(str(c) for c in calls) or "none recorded"
    host = str(node.get("host") or "")
    owed: list[str] = []
    step = ""
    if live and not declined:
        if rerecorded:
            owed = _owed_values(graph, fid, live, point_call_entries(log, calls))
        if not calls and (owed or not rerecorded):
            step = no_call_exits(live)
        elif not rerecorded:
            # The decline stays a placeholder, never a ready call on the
            # point's calls: its gate passes an overstated verb over shown
            # identifiers (claim_tools._decline_point's limit), so a ready
            # decline would be offered exactly where it cannot be told wrong.
            step = (f"{rerecord_call(live, host)} stating only what calls {ids} show; or, if {live} stands as "
                    f"worded, claim.revalidate(claim_id={live}, call_ids=[<the calls that show it>], note=<why>)")
        elif owed:
            step = (f"{live} still states {_value_text(owed)}, which calls {ids} do not show: record it "
                    f"again without them ({rerecord_call(live, host)}), or claim.revalidate(claim_id={live}, "
                    "call_ids=[<the calls that show them>], note=<why>)")
    said = ref.get("said") if isinstance(ref.get("said"), dict) else {}
    return {"live": live, "rerecorded": rerecorded, "declined": declined, "calls": calls, "owed_values": owed,
            "step": step, "now": " ".join(str(node.get("statement") or "").split()) if rerecorded else "",
            "tools": ([] if not step else ["claim.supersede", "claim.revalidate"] if not calls
                      else ["misc.record_finding", "claim.revalidate"]),
            **({"text": str(said.get("text") or ""), "call_id": said.get("call_id")} if said.get("text") else {})}


# The table tools whose time bounds a gap's look reads (tools.tabular
# table_query, under the names a trace records it by).
_TABLE_QUERY_NAMES = frozenset({"table_query", "table_table_query"})
_WINDOW_QUERIES: dict[str, tuple] = {}


def _window_queries(log) -> list[tuple]:
    """The successful table_query calls of the trace that set a period:
    (call id, path, start, end, filtered by a where, capped, view whole,
    offset, returned rows, matched rows) as tools.tabular._window reads the
    bounds, from the calls' arguments and their result_meta stamp
    (core.middleware: capped = returned_rows below matched_rows, rows of its
    period it did not show; view whole = no cut of the view itself, _view_whole;
    the counts None when not stamped); no output is read.
    A refused or failed call read nothing. One pass per trace version (the
    key LogIndex uses), shared by every gap point and reader."""
    with log._lock:
        key = (id(log), log._index_version, len(log._entries or []))
    hit = _WINDOW_QUERIES.get("v")
    if hit is not None and hit[0] == key:
        return hit[1]
    from core.indicators import _parsed_args
    from tools.tabular import _window
    out: list[tuple] = []
    for tool, entries in (log.index().by_tool or {}).items():
        if re.split(r"[.:]", str(tool))[-1] not in _TABLE_QUERY_NAMES:
            continue
        for e in entries:
            if e.get("type") != "tool_call" or e.get("success") is not True:
                continue
            args = _parsed_args(e)[0]
            if not isinstance(args, dict) or not args.get("path"):
                continue
            win = _window(args.get("time_start"), args.get("time_end"))
            if win is not None:
                meta = e.get("result_meta") if isinstance(e.get("result_meta"), dict) else {}
                m, r = meta.get("matched_rows"), meta.get("returned_rows")
                counted = all(isinstance(x, int) and not isinstance(x, bool) for x in (m, r))
                capped = counted and r < m
                try:
                    offset = max(0, int(args.get("offset") or 0))
                except (TypeError, ValueError):
                    offset = 0
                out.append((int(e.get("call_id") or 0), str(args["path"]), win[0], win[1],
                            bool(args.get("where")), capped, _view_whole(e), offset,
                            r if counted else None, m if counted else None))
    _WINDOW_QUERIES["v"] = (key, out)
    return out


def _view_whole(e: dict) -> bool:
    """No cut of a call's view itself: its output not truncated (unless
    built from the whole saved output), no row of it omitted or cut out of
    the shown copy, no scan cap. A window and a page are not view cuts here
    (gap_state reads them from the counts); the cuts are those of
    tools._gates.universal_from_truncated.view_cut_reason."""
    from tools._gates.universal_from_truncated import _SCAN_CAP_RE, read_whole_saved_output
    if e.get("truncated") and not read_whole_saved_output(e):
        return False
    if e.get("view_complete") is True:
        return True
    body = " ".join(str(e.get(k) or "") for k in ("output", "result", "stdout", "stdout_excerpt"))
    return not (e.get("view_omitted_rows") or e.get("view_truncated")
                or (e.get("result_meta") or {}).get("scan_capped") or _SCAN_CAP_RE.search(body))


LOOK_SHOWN = 3


def _covers(periods: list[tuple[str, str]], lo: str, hi: str) -> bool:
    """Whether the union of periods (inclusive) covers lo..hi with no hole."""
    reach = lo
    for a, b in sorted(periods):
        if a > reach:
            return False
        reach = max(reach, b)
        if reach >= hi:
            return True
    return reach >= hi


def _gap_reads(log, ledger: dict, case_dir: str | None, ref: dict,
               after: int) -> tuple[list[str], list[tuple[str, bool, list[tuple[int, bool, bool]]]]]:
    """What a gap with a host and a window offers to look at, and what was
    read in it: (look, reads). The parsed outputs of the host's classes (by
    the class's score, then path) with a time column are each weighed
    against the successful table_query calls on them made after ``after``
    (the review that first raised the point's identity, so a re-raised
    point and a later review naming it refill nothing) whose period meets
    the window (_window_queries). ``look``: those outputs the union of such
    periods leaves a hole in; the look ends on an output once its whole
    window was queried, in one call or in parts. ``reads``: each output with
    such calls, as (output, whole window queried, [(call id, filtered by a
    where, capped)]) in call order; the report's only record of a read that
    showed nothing, so it marks what each read left out. Never owed.
    Ceilings: a where-filtered, row-limited (capped) query, or one whose
    matches had no readable time (untimed_rows), covers its period (the
    report marks the first two); a hole of one second between two queries
    keeps the look; a point raised after a read covered its window offers
    that output once more; a query on a path no class of the host lists is
    not seen. ([], []) with the time arguments off, no host or no window.
    ``seen_by`` is not read here; tools.reasoning._review_items still
    reads it."""
    w = ref.get("window") or {}
    host = str(ref.get("host") or "")
    if not host or not w.get("from") or not w.get("to") or not case_dir or log is None:
        return [], []
    try:
        from core.table_rows import time_column_names
        from tools.tabular import _peek_headers, _time_args_on, _window
        win = _window(w["from"], w["to"]) if _time_args_on() else None
        if win is None:
            return [], []
        lo, hi = win
        items = ledger.get("items") or {}
        cs = [c for c in (ledger.get("classes") or {}).values() if isinstance(c, dict) and c.get("outputs")
              and _class_host(c, items).casefold() == host.casefold()]
        cs.sort(key=lambda c: (-float(c.get("score") or 0), str((c.get("outputs") or [""])[0])))
        outs = list(dict.fromkeys(str(o) for c in cs for o in c.get("outputs") or [] if o))
        met = sorted((cid, _norm_path(p), max(a, lo), min(b, hi), f, k)
                     for cid, p, a, b, f, k, *_rest in _window_queries(log) if cid > after and a <= hi and b >= lo)
        look, reads = [], []
        for o in outs:
            n = _norm_path(o)
            mine = [q for q in met if q[1] == n or _shares_tail(n, q[1])]
            whole = _covers([(q[2], q[3]) for q in mine], lo, hi)
            if mine:
                reads.append((o, whole, [(q[0], q[4], q[5]) for q in mine]))
            if whole:
                continue
            path = o if os.path.isabs(o) else os.path.join(case_dir, o)
            try:
                if time_column_names(_peek_headers(path)):
                    look.append(o)
            except Exception:  # noqa: BLE001 - an output that does not read offers no look
                continue
        return look, reads
    except Exception:  # noqa: BLE001 - no look
        return [], []


def _class_host(c: dict, items: dict) -> str:
    from tools.reasoning import _class_host as host_of
    return host_of(c, items)


def _windowed_gap(item: dict) -> bool:
    ref = item.get("source_ref") or {}
    w = ref.get("window") or {}
    return ref.get("point") == "gap" and bool(ref.get("host")) and bool(w.get("from")) and bool(w.get("to"))


def _timed_outputs(ledger: dict, host: str, case_dir: str) -> list[str]:
    """The parsed outputs of a host's classes (by the class's score, then
    path) whose table has a time column: what a gap on the host reads."""
    from core.table_rows import time_column_names
    from tools.tabular import _peek_headers
    items = ledger.get("items") or {}
    cs = [c for c in (ledger.get("classes") or {}).values() if isinstance(c, dict) and c.get("outputs")
          and _class_host(c, items).casefold() == host.casefold()]
    cs.sort(key=lambda c: (-float(c.get("score") or 0), str((c.get("outputs") or [""])[0])))
    out = []
    for o in dict.fromkeys(str(o) for c in cs for o in c.get("outputs") or [] if o):
        try:
            if time_column_names(_peek_headers(o if os.path.isabs(o) else os.path.join(case_dir, o))):
                out.append(o)
        except Exception:  # noqa: BLE001 - an output that does not read is no timed output
            continue
    return out


def _whole_periods(queries: list[tuple]) -> list[tuple[str, str, list[int]]]:
    """The periods (start, end, call ids) that calls on one output returned
    every row of, with no where and nothing cut from the view: one call
    whose returned rows are its matched rows, or the offset pages of one
    window whose returned ranges tile its matched rows. Calls with no
    stamped counts read nothing whole."""
    periods: list[tuple[str, str, list[int]]] = []
    pages: dict[tuple, list[tuple]] = {}
    for q in queries:
        cid, _p, a, b, where, _capped, whole, offset, returned, matched = q[:10]
        if where or not whole or returned is None or matched is None:
            continue
        if offset == 0 and returned >= matched:
            periods.append((a, b, [cid]))
        else:
            pages.setdefault((a, b, matched), []).append((offset, returned, cid))
    for (a, b, matched), got in pages.items():
        reach, cids = 0, []
        for offset, returned, cid in sorted(got):
            if offset > reach:
                break
            if offset + returned > reach:
                reach, cids = offset + returned, cids + [cid]
        if reach >= matched:
            periods.append((a, b, cids))
    return periods


_BEARING: dict[str, tuple] = {}


def bearing_values(case_dir: str | None) -> list[tuple[str, str, list[str], str]]:
    """The values a gap's rows are checked for, (value, origin, search
    terms, the pattern a search for it takes: core.ioc_pivots.pattern_term):
    the IOC catalog's attacker-side values on current claims
    (core.ioc_pivots.indicators_from_beliefs, origin the claim) and the
    pivotable entities of the questions' texts (origin the task), less every
    value that names a case host (a machine account, a host's FQDN): a
    host's own name is in its every row. Values only, no event kind; the
    one relevance set (a withdrawal's relevance test can read it).
    Memoized per claim graph and task file state."""
    if not case_dir:
        return []
    from pathlib import Path

    from core.claim_graph import claim_graph_path
    from core.investigation_tasks import tasks_path

    def stamp(path: Path):
        try:
            st = path.stat()
            return st.st_size, st.st_mtime_ns
        except OSError:
            return None
    key = (stamp(claim_graph_path(case_dir)), stamp(Path(tasks_path(case_dir))))
    hit = _BEARING.get(str(case_dir))
    if hit is not None and hit[0] == key:
        return hit[1]
    from core.entities import extract
    from core.forensic_citation import host_mentioned, known_case_hosts
    from core.ioc_pivots import (
        _is_pivotable,
        _search_terms,
        indicators_from_beliefs,
        ioc_value,
        pattern_term,
    )
    found: dict[str, str] = {}
    try:
        found.update(indicators_from_beliefs(case_dir))
    except Exception:  # noqa: BLE001 - no catalog, no attacker values
        pass
    try:
        from core.investigation_tasks import load_tasks
        for t in load_tasks(case_dir).get("tasks") or []:
            if isinstance(t, dict) and t.get("id"):
                for ent in extract(str(t.get("text") or "")):
                    if _is_pivotable(ent):
                        found.setdefault(ent, str(t["id"]))
    except Exception:  # noqa: BLE001 - no questions
        pass
    hosts = known_case_hosts(case_dir)
    from core.evidence_links import case_host_for

    def a_host(v: str) -> bool:
        # A label in the value, or the value's host-like part (an account's
        # name less a machine account's "$", a name's first label) a case
        # host is known by (a computer name the baseline read, an image's
        # name: core.evidence_links.case_host_for).
        name = v.rsplit("/", 1)[-1].rstrip("$")
        return any(host_mentioned(h, v) for h in hosts) or any(
            case_host_for(case_dir, x) for x in dict.fromkeys((v, name, name.split(".", 1)[0])) if x)
    out = [(ioc_value(i), origin, _search_terms(i), pattern_term(i)) for i, origin in found.items()
           if _search_terms(i) and not a_host(ioc_value(i))]
    _BEARING[str(case_dir)] = (key, out)
    return out


def _host_claims(host: str, gaps: dict) -> list[tuple[str, list[tuple[str, str]]]]:
    """(statement, the spans it states: moments and periods) of each current
    claim on ``host`` (tools.reasoning._on_host), once per host and
    _gap_context."""
    memo = gaps.setdefault("host_claims", {})
    if host.casefold() not in memo:
        from core.incident_window import moment_spans, stated_periods
        from tools.reasoning import _on_host
        ctx = gaps.get("inside") or {}
        memo[host.casefold()] = [
            (r["statement"], [(lo, hi) for lo, hi, _s, _e in (*moment_spans(r["statement"]),
                                                               *stated_periods(r["statement"]))])
            for r in ctx.get("claims") or [] if _on_host(r, host, ctx)]
    return memo[host.casefold()]


def gap_state(log, case_dir: str | None, ledger: dict, ref: dict, gaps: dict) -> dict:
    """What a windowed gap's reads settle: {"state": "unread" | "bearing" |
    "settled", "whole": the host's timed outputs (_timed_outputs) read whole
    in the window by any call, before the raise too (_whole_periods, their
    union covering it), "rest": the host's other timed outputs, "reads":
    those calls, "bearing": (output, value, origin, rows, first, last,
    output read whole, the value's search pattern) per value of
    bearing_values whose rows in the window lie at moments no current claim
    on the host that names the value states (a moment or period of it holds
    the row's; the bounds' own claims included), "untimed": (output, value,
    rows) of such rows that carry no time, "counts": (output, rows) a no-where
    read of exactly the window reported}. The rows are read from every
    timed output of the host, read or not, every cell whole
    (tools.tabular.term_moments). Bearing when any row bears; settled when
    an output was read whole and none bears; else unread. Untimed rows
    neither block the read nor bear (named apart). Ceiling: a value no
    finding or question names yet is not judged."""
    out: dict[str, Any] = {"state": "unread", "whole": [], "rest": [], "reads": [], "bearing": [], "untimed": [],
                           "counts": []}
    w = ref.get("window") or {}
    host = str(ref.get("host") or "")
    if not host or not w.get("from") or not w.get("to") or not case_dir or log is None:
        return out
    try:
        from core.ioc_pivots import _EDGE
        from tools.tabular import _time_args_on, _window, term_moments
        win = _window(w["from"], w["to"]) if _time_args_on() else None
        if win is None:
            return out
        lo, hi = win
        outs = _timed_outputs(ledger, host, case_dir)
        met = [q for q in _window_queries(log) if q[2] <= hi and q[3] >= lo]
        for o in outs:
            n = _norm_path(o)
            mine = [q for q in met if q[1] == n or _shares_tail(n, q[1])]
            periods = _whole_periods(mine)
            if _covers([(a, b) for a, b, _c in periods], lo, hi):
                out["whole"].append(o)
                out["reads"] += [c for a, b, cs in periods for c in cs]
            count = next((q[9] for q in reversed(mine) if not q[4] and q[2] == lo and q[3] == hi
                          and q[9] is not None), None)
            if count is not None and o not in out["whole"]:
                out["counts"].append((o, count))
        out["rest"] = [o for o in outs if o not in out["whole"]]
        values = gaps.get("values") or []
        if values:
            claims = _host_claims(host, gaps)
            terms = sorted({t for _v, _o, ts, _p in values for t in ts})
            # The spans the host's claims naming each value state, once per gap.
            said = {v: [s for text, spans in claims
                        if any(re.search(f"(?<!{_EDGE}){re.escape(t)}(?!{_EDGE})", text, re.IGNORECASE) for t in ts)
                        for s in spans] for v, _o, ts, _p in values}
            for o in outs:
                got = term_moments(o if os.path.isabs(o) else os.path.join(case_dir, o), terms)
                for v, origin, ts, pat in values:
                    lists = [got.get(t) or ([], 0) for t in ts]
                    moments = max((m for m, _u in lists), key=len, default=[])
                    rows = [m for m in moments if lo <= m <= hi and not any(a <= m <= b for a, b in said[v])]
                    if rows:
                        out["bearing"].append((o, v, origin, len(rows), rows[0], rows[-1], o in out["whole"], pat))
                    untimed = max((u for _m, u in lists), default=0)
                    if untimed:
                        out["untimed"].append((o, v, untimed))
        out["reads"] = sorted(set(out["reads"]))
        out["state"] = "bearing" if out["bearing"] else "settled" if out["whole"] else "unread"
        return out
    except Exception:  # noqa: BLE001 - a gap whose reads cannot be weighed is unread
        return {"state": "unread", "whole": [], "rest": [], "reads": [], "bearing": [], "untimed": [], "counts": []}


def _bearing_text(g: dict, window: dict) -> str:
    """GAP_STEP_BEARING's rows: per output and value its rows and span, and
    for an output not read in the window yet the search that reads them
    (the value's pattern, core.ioc_pivots.pattern_term, which matches it
    with either path separator, inside the window, printed as written so it
    is copied unescaped). The first LOOK_SHOWN, the rest counted."""
    rows = g.get("bearing") or []
    more = len(rows) - LOOK_SHOWN
    return "; ".join(
        f"{o}: {v} ({origin}) {n} row{'s' if n != 1 else ''} {first}" + (f"..{last}" if last != first else "")
        + ("" if whole else
           f" [not read in the window yet: search {o} with table.table_grep, pattern {pat}, "
           f"time_start {window.get('from')}, time_end {window.get('to')}]")
        for o, v, origin, n, first, last, whole, pat in rows[:LOOK_SHOWN]) + (f" +{more} more" if more > 0 else "")


def settled_by(g: dict) -> str:
    """What settled a gap (gap_state "whole", "rest", "reads"): a complete
    read of its window only when every timed output of its host was read
    whole in it; else the outputs read whole and those code alone checked.
    One output read whole settles a gap; the others are named, never
    claimed read."""
    calls = ", ".join(str(c) for c in g.get("reads") or [])
    rest = g.get("rest") or []
    if not rest:
        return f"a complete read of its window (calls {calls})"

    def names(paths: list[str]) -> str:
        more = len(paths) - LOOK_SHOWN
        return ", ".join(paths[:LOOK_SHOWN]) + (f" +{more} more" if more > 0 else "")
    return (f"a read of {names(g.get('whole') or [])} whole in its window (calls {calls}); "
            f"{names(rest)} not read whole in it, checked by code for the values findings and questions name only")


def _settled_text(host: str) -> str:
    """What a settled gap's report line states, with its ceiling."""
    return (f"no row in it on {host}'s timed outputs names a value a finding or question names (a value no finding "
            "names yet is not judged)")


def _untimed_text(g: dict) -> str:
    """The rows naming a checked value that carry no time, named once."""
    return "; ".join(f"{n} row{'s' if n != 1 else ''} naming {v} in {o} carry no time"
                     for o, v, n in (g.get("untimed") or [])[:LOOK_SHOWN])


def _count_text(counts: list[tuple[str, int]]) -> str:
    """The unread step's count: rows a read of the window reported, and the
    calls of table_query's largest page a whole read takes."""
    from tools.tabular import MAX_RETURN_ROWS as k
    return "; ".join(f"{o} holds {n} rows in it: {max(1, -(-n // k))} call{'s' if n > k else ''} of limit={k}"
                     + (" by offset" if n > k else "") for o, n in counts[:LOOK_SHOWN])


def _gap_context(log, case_dir: str | None, ledger: dict, graph: dict, items: list[dict]) -> dict:
    """What the gap rows of one open_points / point_report_lines call read
    once: {"first": the review that first raised each point identity
    (_point_base_key, any status: a re-raised #r point keeps the first
    raise as the lower bound of its reads), "inside": the current claims
    with their moments (tools.reasoning.gap_inside_context)}. {} when no gap
    with a host and a window is among ``items``."""
    if log is None or not any(_windowed_gap(i) for i in items):
        return {}
    first: dict[str, int] = {}
    with log._lock:
        for i in _log_items(log):
            if is_point(i):
                k, c = _point_base_key(i), int((i.get("source_ref") or {}).get("call_id") or 0)
                first[k] = min(first.get(k, c), c)
    try:
        from tools.reasoning import gap_inside_context
        inside = gap_inside_context(case_dir, ledger, graph)
    except Exception:  # noqa: BLE001 - no claim is listed inside
        inside = {}
    try:
        values = bearing_values(case_dir)
    except Exception:  # noqa: BLE001 - nothing is checked for
        values = []
    return {"first": first, "inside": inside, "values": values}


def point_row(item: dict, ledger: dict, case_dir: str | None, *, graph: dict | None = None,
              log=None, gaps: dict | None = None, claims: tuple | None = None) -> dict[str, Any]:
    """A point as its readers show it: its kind, host, class label, finding,
    the reviewer's text and the review that raised it, and its classes'
    state (the least settled), their reason and the next step; a wording
    point also its state (_wording_fields); a gap with a window its look and
    reads (_gap_reads: outputs to query in its window, ranked, never owed;
    the calls that read in it) and the moments claims state in it, its
    bounds' own included (tools.reasoning.gap_inside). ``graph``, ``log`` and ``gaps``
    (_gap_context): read once by a caller that rows many points. ``claims``
    (the current and every claim row, core.review_rulings.claim_rows, with
    ``graph``): ``over`` (_point_over); without it a point reads as
    fresh."""
    ref = item.get("source_ref") or {}
    units = ledger.get("classes") or {}
    cs = [units[c] for c in ref.get("classes") or [] if isinstance(units.get(c), dict)]
    rank = {s: n for n, s in enumerate(_POINT_STATE_ORDER)}
    c = min(cs, key=lambda u: rank.get(str(u.get("state")), len(rank))) if cs else None
    kind = str(ref.get("point") or "")
    w = ref.get("window") or {}
    step = ((GAP_STEP if w.get("from") and w.get("to") else GAP_STEP_OPEN) if kind == "gap"
            else STATEMENT_STEP if kind == "statement" else _point_step(c, ledger, case_dir) if c else "")
    row = {"id": item.get("call_id"), "kind": kind, "host": str(ref.get("host") or ""),
           "label": str(ref.get("label") or ""), "finding": str(ref.get("finding") or ""),
           "text": str(item.get("why") or ""), "call_id": ref.get("call_id"), "status": item.get("status"),
           "state": str(c.get("state") or "") if c else "", "reason": str(c.get("reason") or "")[:160] if c else "",
           "classes": [str(u.get("id")) for u in cs], "step": step,
           "statement": str(ref.get("statement") or ""),
           "window": dict(ref["window"]) if isinstance(ref.get("window"), dict) else {},
           "look": [], "reads": [], "inside": [], "gap": {}, "tools": [], "live": "", "rerecorded": False,
           "declined": {},
           "task_ids": list(item.get("task_ids") or []), "unattended": int(item.get("unattended") or 0)}
    if log is None:
        from core.execution_log import log as _elog
        log = _elog
    if kind == "wording":
        row.update(_wording_fields(item, graph if graph is not None else _load_graph(case_dir), log))
    elif kind == "gap" and _windowed_gap(item):
        if gaps is None:
            gaps = _gap_context(log, case_dir, ledger, graph if graph else _load_graph(case_dir), [item])
        after = (gaps.get("first") or {}).get(_point_base_key(item), int(ref.get("call_id") or 0))
        row["look"], row["reads"] = _gap_reads(log, ledger, case_dir, ref, after)
        if gaps.get("inside"):
            from tools.reasoning import gap_inside
            row["inside"] = gap_inside(ref, gaps["inside"])
        g = row["gap"] = gap_state(log, case_dir, ledger, ref, gaps)
        if g["state"] == "settled":
            row["look"], row["step"] = [], GAP_STEP_SETTLED.format(by=settled_by(g))
        elif g["state"] == "bearing":
            row["step"] = GAP_STEP_BEARING.format(rows=_bearing_text(g, w))
        elif g["counts"]:
            row["step"] = f"{GAP_STEP} ({_count_text(g['counts'])})"
        row["tools"] = (["table.table_query"] if row["look"] else []) + (
            ["table.table_grep"] if any(not b[6] for b in g["bearing"]) else [])
    elif c is not None and step:
        readers = _class_readers(c, ledger, case_dir) if c.get("state") in UNDECIDED_POINT_STATES else []
        row["tools"] = readers[:1] or (["table.table_query"] if "table_query(" in step else [])
    row["over"] = _point_over(row, graph, claims) if claims and graph else []
    return row


def _point_over(row: dict, graph: dict, claims: tuple) -> list[tuple[str, str]]:
    """(claim id, what it is now) for each claim a point's words name
    (core.review_rulings.claim_refs, every claim read after the current
    ones): the id itself while it stands as itself, the live end of its
    chain once replaced in other words or at another confidence, "" once
    withdrawn (claim_now); [] when every named claim stands as itself, so
    the words are as current as when they were raised. A wording point's own
    claim and its re-records are that point's own flow and not read here.
    Ceiling: words that carry values but name no claim never go stale."""
    from core.review_rulings import claim_chain, claim_now, claim_refs
    own = {str(n.get("id")) for n in claim_chain(graph, row["finding"])} if row["kind"] == "wording" else set()
    out: list[tuple[str, str]] = []
    for cid in claim_refs(row["text"], *claims):
        if cid not in own:
            live, same = claim_now(graph, cid)
            out.append((cid, cid if live == cid or same else live))
    return out if any(now != cid for cid, now in out) else []


def over_note(over: list[tuple[str, str]]) -> str:
    """What changed under a point's words since they were written, to stand
    after them: " (C1 named here was replaced by C2 after these words)"; ""
    when nothing did."""
    gone = [f"{c} named here was " + (f"replaced by {now}" if now else "withdrawn") for c, now in over if now != c]
    return f" ({'; '.join(gone)} after these words)" if gone else ""


def is_owed(p: dict) -> bool:
    """A point the analyst has a step for that holds the finish: one on a
    class with a step, or a wording point with one; never a gap or a
    statement (core.investigation_exit's rule)."""
    return p["kind"] not in ("gap", "statement") and bool(p["step"])


def _point_base_key(item: dict) -> str:
    """A point's identity without its generation (tools.reasoning._point_key)."""
    return re.sub(r"#r\d+$", "", str((item.get("source_ref") or {}).get("key") or ""))


def open_point_items(log, case_dir: str | None) -> list[dict[str, Any]]:
    """The review points that are open, oldest first: each proposed one;
    and a resolved one every closing claim of which (``closed_by``) left
    the current beliefs (core.review_rulings.live_claims: a claim folded
    into its twin stands as the twin), its status untouched (open again
    until a review closes it by a claim that stands; not when a newer point
    of its identity is open). A statement point only while its statement
    stands with the text the review ruled. A wording point while its claim
    stands as some current claim (core.review_rulings.claim_now: a
    re-record, a fold or a hand supersede keeps it open on the live claim,
    a withdrawal leaves nothing to word); a resolved one reopens only when
    the claim it was closed by left, or was replaced in other words or at
    another confidence (an identical re-record of it keeps it closed). The
    one rule every reader of a point's state reads (open_points)."""
    if log is None:
        return []
    with log._lock:
        items = [dict(e) for e in _log_items(log) if is_point(e) and e.get("status") in (*OPEN, "resolved")]
    live = [i for i in items if i.get("status") in OPEN]
    closed = [i for i in items if i.get("status") not in OPEN and (i.get("source_ref") or {}).get("closed_by")]
    graph = None
    if (closed or any((i.get("source_ref") or {}).get("point") == "wording" for i in live)) and case_dir:
        try:
            from core.claim_graph import load_graph
            graph = load_graph(case_dir)
        except Exception:  # noqa: BLE001 - a point stays as stored
            graph = None
    if closed and graph is not None:
        from core.review_rulings import claim_now, live_claims

        def left(i: dict) -> bool:
            by = i["source_ref"]["closed_by"]
            if i["source_ref"].get("point") == "wording":
                return any(not now[0] or not now[1] for now in (claim_now(graph, c) for c in by))
            return not live_claims(graph, by)
        keys = {_point_base_key(i) for i in live}
        for i in closed:
            if left(i) and _point_base_key(i) not in keys:
                keys.add(_point_base_key(i))
                live.append(i)
    if graph is not None and any((i.get("source_ref") or {}).get("point") == "wording" for i in live):
        from core.review_rulings import claim_now
        live = [i for i in live if i["source_ref"].get("point") != "wording"
                or claim_now(graph, str(i["source_ref"].get("finding") or ""))[0]]
    if case_dir and any((i.get("source_ref") or {}).get("point") == "statement" for i in live):
        from core.review_rulings import statements
        stand = {(s["id"], s["digest"]) for s in statements(case_dir)}
        live = [i for i in live if i["source_ref"].get("point") != "statement"
                or (i["source_ref"].get("statement"), i["source_ref"].get("digest")) in stand]
    return sorted(live, key=lambda i: int(i.get("call_id") or 0))


def open_points(log, case_dir: str | None, host: str = "") -> list[dict[str, Any]]:
    """The open review points (open_point_items as point_row), oldest
    first; ``host``: those on that host only (case-folded). The one list
    the work order, the director view, the report check and the case label
    read."""
    items = open_point_items(log, case_dir)
    if not items:
        return []
    from core.coverage_ledger import load_ledger
    ledger = load_ledger(case_dir) if case_dir else {}
    graph = _load_graph(case_dir)
    gaps = _gap_context(log, case_dir, ledger, graph, items)
    claims = _point_claims(graph)
    rows = [point_row(i, ledger, case_dir, graph=graph, log=log, gaps=gaps, claims=claims) for i in items]
    return [r for r in rows if not host or r["host"].casefold() == host.casefold()]


def _point_claims(graph: dict) -> tuple | None:
    """point_row's ``claims``, built once per call that rows many points;
    None without a claim (nothing a point names can have changed)."""
    from core.review_rulings import claim_rows
    every = claim_rows(graph, every=True) if graph else []
    return (claim_rows(graph), every) if every else None


POINT_CALLS_SHOWN = 3
POINT_RECORDS_SHOWN = 2


def point_material(log, case_dir: str | None, p: dict, *, room: int | None = None) -> str:
    """What a wording row's step is written from, for the row to quote: the
    live claim's words and, per call the point is judged against, the
    records of it that hold a value of those words (the report's evidence
    reader, core.evidence_resolver._resolve_call_id, by the citation
    check's row test), or that none does. A turn rarely holds either: its
    conversation keeps the tool results and call arguments of its last few
    turns (core.llm_check.compact_aged_messages) and a review raises a point
    after the reads it is about, so a step that names the calls by id alone
    leaves the model nothing to restate. "" for a row whose step is no
    re-record, or when the trace cannot be read. Limit: POINT_CALLS_SHOWN
    calls, POINT_RECORDS_SHOWN records each, a record cut at 160 characters
    and the claim at 300; the calls past them are counted. ``room``: the
    characters it may take (None: no bound); over it, records are left out
    from the last call's first and counted at their call (the claim and
    the call names always stay)."""
    calls, live = list(p.get("calls") or []), str(p.get("live") or "")
    if p.get("kind") != "wording" or not p.get("step") or not calls or not live or not case_dir or log is None:
        return ""
    try:
        from pathlib import Path

        from core.evidence_resolver import _resolve_call_id
        from core.forensic_citation import known_case_hosts
        from tools._gates.citation_support import claim_terms
        node = (_load_graph(case_dir).get("nodes") or {}).get(live) or {}
        said = str(node.get("statement") or "")
        if not said:
            return ""
        hosts = list(known_case_hosts(case_dir))
        claim = (said, claim_terms(said, hosts, host=str(node.get("host") or "")))
        by = log.index().by_call_id
        shown_calls: list[tuple[str, list[str]]] = []
        for cid in calls[:POINT_CALLS_SHOWN]:
            e = by.get(cid)
            found = _resolve_call_id(Path(case_dir), cid, e, claim=claim, limit=POINT_RECORDS_SHOWN,
                                     hosts=hosts)[0] if isinstance(e, dict) else []
            cmd = " ".join(str((e or {}).get("cmd") or "").split())[:80]
            shown_calls.append((f"call {cid}" + (f" ({cmd})" if cmd else ""),
                                [_quoted(ev.text, 160) for ev, _bound in found[:POINT_RECORDS_SHOWN]]))
    except Exception:  # noqa: BLE001 - the row stands without its quote
        return ""
    more = len(calls) - POINT_CALLS_SHOWN

    def text(keep: int) -> str:
        parts = [f"{live} states {_quoted(said, 300)}"]
        for call, recs in shown_calls:
            kept, keep = recs[:keep], keep - len(recs[:keep])
            left = len(recs) - len(kept)
            parts.append(call + (f" prints no record that holds a value {live} states" if not recs else
                                 f" prints {left} record{'s' * (left != 1)} that hold a value {live} states, "
                                 "not quoted here"
                                 if not kept else " prints " + ", ".join(kept) + (f" (+{left} more)" if left else "")))
        return "; ".join(parts) + (f"; +{more} more calls" if more > 0 else "")

    keep = sum(len(recs) for _call, recs in shown_calls)
    while keep > 0 and room is not None and len(text(keep)) > room:
        keep -= 1
    return text(keep)


INSIDE_SHOWN = 3


def _inside_text(inside: list, *, bounds: bool) -> str:
    """The moments claims state in a gap's window (gap_inside) as "<claim>
    at <moment>", sorted by moment: the first INSIDE_SHOWN strictly inside
    and, with ``bounds`` (the analyst's line: a read of the window returns
    the bound rows too), one claim per bound moment, the first gap_inside
    orders there (the window's own when current), so claims sharing one
    bound's second never push the other bound off; the rest counted. Limit:
    a window holding more than INSIDE_SHOWN inner moments shows only its
    earliest, the later ones counted in "+n". The report passes no
    ``bounds``: its line names them."""
    edge = {}
    for p in inside if bounds else []:
        if p[2]:
            edge.setdefault(p[1], p)
    inner = [p for p in inside if not p[2]]
    more = max(len(inner) - INSIDE_SHOWN, 0) + (sum(1 for p in inside if p[2]) - len(edge) if bounds else 0)
    shown = sorted([*edge.values(), *inner[:INSIDE_SHOWN]], key=lambda p: p[1])
    return ", ".join(f"{c} at {t}" for c, t, _ in shown) + (f" +{more}" if more > 0 else "")


def _reads_text(reads: list) -> str:
    """The outputs read in a gap's window (_gap_reads) with their calls: an
    output whose window was not queried whole marked "part of the window",
    a call marked filtered (a where) and capped (it showed fewer rows than
    it matched). The first INSIDE_SHOWN outputs and calls per output, the
    rest counted."""
    def calls(cs: list) -> str:
        more = len(cs) - INSIDE_SHOWN
        return ", ".join(f"{c}" + (" filtered" if f else "") + (" capped" if k else "")
                         for c, f, k in cs[:INSIDE_SHOWN]) + (f" +{more}" if more > 0 else "")
    more = len(reads) - INSIDE_SHOWN
    return "; ".join(f"{o} (" + ("" if whole else "part of the window; ")
                     + f"call{'s' if len(cs) > 1 else ''} {calls(cs)})"
                     for o, whole, cs in reads[:INSIDE_SHOWN]) + (f" +{more} more" if more > 0 else "")


def point_line(p: dict, material: str = "") -> str:
    """One point as a line: id, where, its class's state, the quote with
    its attribution, the next step; a gap the claims that state a moment
    inside its window and its look (the outputs to query in its window); a
    wording point on its live claim, re-recorded or declined with what that
    leaves. A point whose named claims changed (point_row's ``over``) keeps
    its words, the ask the step is read for, with what changed under them
    (over_note), as the review's input shows it too. ``material``: what the
    step is written from (point_material), placed before it."""
    if p["kind"] == "gap":
        where = " ".join(x for x in (p["host"], window_text(p["window"])) if x) or "no host named"
    elif p["kind"] == "statement":
        where = f"statement {p['statement']}" + (f" ({p['host']})" if p["host"] else "") + ", not determined"
    elif p["kind"] == "wording":
        live = p.get("live") or p["finding"]
        where = f"finding {live}" + (f" (re-record of {p['finding']})" if live != p["finding"] else "")
    else:
        where = ", ".join(x for x in (p["host"], p["label"]) if x) or (
            f"finding {p['finding']}" if p["finding"] else "no class named")
    state = (f" ({p['state']}" + (f": {p['reason']}" if p["reason"] and p["state"] != "pending" else "") + ")"
             if p["state"] else "")
    tail = ((f"; {material}" if material else "")
            + (f"; stated in it: {_inside_text(p['inside'], bounds=True)} (already stated: no finding restates "
               "them)" if p.get("inside") else "")
            + (f"; next: {p['step']}" if p["step"] else "")
            + (f"; {_untimed_text(p['gap'])}" if (p.get("gap") or {}).get("untimed") else ""))
    if p.get("look"):
        w = p["window"]
        more = len(p["look"]) - LOOK_SHOWN
        tail += ("; to look (never owed): " + "; ".join(
            f"table_query(path={json.dumps(o)}, time_start={json.dumps(w.get('from'))}, "
            f"time_end={json.dumps(w.get('to'))})" for o in p["look"][:LOOK_SHOWN])
            + (f" +{more} more" if more > 0 else ""))
    if p["kind"] == "wording" and not p["step"]:
        if p.get("declined"):
            d = p["declined"]
            tail += (f"; declined (calls {', '.join(str(c) for c in d.get('calls') or [])}): "
                     f"{_quoted(d.get('note'), 160)}; the next reason.synthesize rules it")
        elif p.get("rerecorded"):
            tail += (f"; re-recorded as {p['live']}: only reason.synthesize closes it; the report states it "
                     "until then")
    return (f"P{p['id']} {where}{state}: {_quoted(p['text'], 200)}{over_note(p.get('over') or [])} "
            f"(review, call {p['call_id']})" + tail)


def point_stated(pid, live: str) -> str:
    """A wording point whose re-record states no value its calls do not
    show: open, owed nothing, waiting for the next review's ruling."""
    return f"P{pid} stays open: the next reason.synthesize rules the re-record {live}, nothing more is owed on it"


def point_next(item: dict, graph: dict, log) -> tuple[str, bool]:
    """(sentence, owed): where the open wording point ``item`` stands, in
    the words every text that answers a record or a revision of its claim
    uses (the beside note, the hand refusal, the copy refusal): owed,
    "P<id> is still owed: <step>"; stated, point_stated. Derived from the
    claim as it stands now (_wording_fields), never from the record."""
    f = _wording_fields(item, graph, log)
    pid = item.get("call_id")
    return (f"P{pid} is still owed: {f['step']}", True) if f["step"] else (point_stated(pid, f["live"]), False)


# The detail gate of a record refused as a review point's copy
# (tools._gates.supersedes_target): it shows only facts its claim states.
REVIEW_POINT_COPY = "review_point_copy"


def point_after_supersede(log, case_dir: str | None, old_id: str) -> str:
    """What a replacement or withdrawal of ``old_id`` left of the review
    points on its chain, for the result of the call that made it
    (record_finding, claim.supersede): still owed, with its step; open
    and stated, the next review ruling the re-record; or closed, nothing
    left to word. With the typed rows the re-record did not carry. ""
    when no wording point stands on it."""
    graph = _load_graph(case_dir)
    from core.review_rulings import claim_chain
    out: list[str] = []
    for i in (x for x in _log_items(log) if is_point(x) and x.get("status") in OPEN
              and (x.get("source_ref") or {}).get("point") == "wording"):
        if old_id not in {str(n.get("id")) for n in claim_chain(graph, str(i["source_ref"].get("finding") or ""))}:
            continue
        p = point_row(i, {}, case_dir, graph=graph, log=log)
        if not p["live"]:
            out.append(f"P{p['id']} is closed: {p['finding']} was withdrawn, nothing is left to word")
        elif p["step"] and not p["rerecorded"]:
            out.append(f"unchanged: P{p['id']} is still owed: {p['step']}")
        elif p["step"]:
            out.append(f"P{p['id']} stays owed: {p['step']}")
        else:
            out.append(point_stated(p["id"], p["live"]))
        node = ((graph.get("nodes") or {}).get(p["live"]) or {}) if p["live"] else {}
        gone = [d for d in node.get("indicators_dropped") or [] if isinstance(d, dict)
                and d.get("refusal") == NOT_CARRIED and d.get("carried_from") == old_id]
        if gone:
            out.append(f"rows of {old_id} not carried to {p['live']} (it no longer names them): "
                       + ", ".join(f"{d.get('type')} {d.get('value')}" for d in gone[:6])
                       + f"; type one again with claim.add_indicators on {p['live']} when its evidence holds it")
    return ". ".join(out)


# The refusal a typed row takes when a re-record a wording point asked for
# no longer names its value (core.claim_graph._supersede, named_only).
NOT_CARRIED = "not_carried"


def wording_point_of(log, case_dir: str | None, claim_id: str, graph: dict | None = None) -> dict | None:
    """The open, undeclined wording point whose claim stands now as
    ``claim_id`` (core.review_rulings.claim_now), or None: the point the
    record or the supersede replacing ``claim_id`` answers."""
    if log is None or not claim_id:
        return None
    from core.review_rulings import claim_now
    for i in open_point_items(log, case_dir):
        ref = i.get("source_ref") or {}
        if ref.get("point") != "wording" or isinstance(ref.get("declined"), dict):
            continue
        if graph is None:
            graph = _load_graph(case_dir)
        if claim_now(graph, str(ref.get("finding") or ""))[0].casefold() == str(claim_id).casefold():
            return i
    return None


def point_rows(points: list[dict]) -> list[dict]:
    """The open points the work order ranks among its reads, as pseudo-items
    of the pool (work_order_block): an owed one (is_owed: a wording point or
    a class with a step), origin "review", ranked as a director's read (a
    second reader's ask); a gap with a look, origin "look", after the absence
    items. Each keeps its own item's id, questions and unattended count, so
    a showing counts on the point (mark_presented) and an unattended one
    sinks as any item does."""
    out = []
    for p in points:
        origin = "review" if is_owed(p) else "look" if p.get("look") else ""
        if origin:
            out.append({"call_id": p["id"], "origin": origin, "task_ids": list(p.get("task_ids") or []),
                        "unattended": int(p.get("unattended") or 0), "point": p})
    return out


POINTS_OPEN_HEAD = ("Review points open (no read is owed; the report states each as not determined unless a "
                    "later reason.synthesize closes it):")
POINTS_OPEN_SHOWN = 3


def point_header_lines(log, case_dir: str | None, points: list[dict] | None = None) -> list[str]:
    """The open points no row of the work order carries, for the per-turn
    block: a gap with no look, a statement, a wording point with no step
    (re-recorded or declined); a head, the first POINTS_OPEN_SHOWN in full
    (point_line), the rest counted. A point with a step or a look is a row
    of the block (point_rows); a point on a class is in its class's line or
    the finish list. ``points``: the turn's open_points, read once."""
    points = [p for p in (open_points(log, case_dir) if points is None else points)
              if (p["kind"] in ("gap", "statement") and not p.get("look"))
              or (p["kind"] == "wording" and not p["step"])]
    if not points:
        return []
    return ([POINTS_OPEN_HEAD] + [f"- {point_line(p)}" for p in points[:POINTS_OPEN_SHOWN]]
            + ([f"- +{len(points) - POINTS_OPEN_SHOWN} more review points"] if len(points) > POINTS_OPEN_SHOWN
               else []))


def window_text(w: dict) -> str:
    """A gap point's window as data: the two moments, the claims that
    bound it, and what the index held inside it when the review ran (the
    entries created or modified, those no call had read), with the call
    that lists them as one way to look, never as the next read. "" for a
    gap with no window."""
    if not w:
        return ""
    out = f"{w.get('from')}..{w.get('to')} between {w.get('a')} and {w.get('b')}"
    if "changed" in w:
        out += (f", {w['changed']} index entries created or modified in it, {w.get('unread', 0)} unread at the "
                f"review ({w.get('call')} lists them)")
    return out


def _point_followed(log, item: dict) -> str:
    """What followed a gap or statement point, for the report: the tool
    calls after the review that raised it and the later reviews shown it."""
    cid, pid = int((item.get("source_ref") or {}).get("call_id") or 0), item.get("call_id")
    with log._lock:
        later = [e for e in log._entries or [] if int(e.get("call_id") or 0) > cid]
    from core.execution_log import is_result_record
    calls = sum(1 for e in later if e.get("type") == "tool_call" and not is_result_record(e))
    reviews = sum(1 for e in later if e.get("type") == "reason_call"
                  and pid in ((e.get("review_input") or {}).get("points") or []))
    return f"; {calls} tool call(s) followed, {reviews} later review(s) were shown it"


def _kept_by(log, pid) -> int | None:
    """The newest review that was shown point ``pid`` (its review_input)."""
    with log._lock:
        return next((e.get("call_id") for e in reversed(log._entries or []) if e.get("type") == "reason_call"
                     and pid in ((e.get("review_input") or {}).get("points") or [])), None)


def point_report_lines(log, case_dir: str | None, points: list[dict], host: str = "") -> list[str]:
    """Evidence Gaps lines for the review points, each in its own form
    whatever its status: an open one as not determined, with its class's
    state; a wording point as a correction not applied; a settled one with
    the review that settled it. A host report names its host's points only;
    the case report also those with no host and the last review's notes
    (lines that made no point: a WORDING line whose id named no finding,
    an EVIDENCE line on evidence read whole; untracked). Then the spans
    between dated claims no review ruled (span_report_lines)."""
    out: list[str] = []
    if points:
        from core.coverage_ledger import load_ledger
        ledger = load_ledger(case_dir) if case_dir else {}
        # A point's state is open_point_items', never its stored status
        # alone: one closed by a claim that left is not determined again,
        # and a statement point whose statement left has no line.
        open_ids = {i["call_id"] for i in open_point_items(log, case_dir)}
        shown = [i for i in points if not host or str((i.get("source_ref") or {}).get("host") or "").casefold()
                 == host.casefold()]
        graph = _load_graph(case_dir) if shown else {}
        gaps = _gap_context(log, case_dir, ledger, graph,
                            [i for i in shown if _windowed_gap(i) and i["call_id"] in open_ids])
        claims = _point_claims(graph)
        moved: set[int] | None = None
        for i in shown:
            p = point_row(i, ledger, case_dir, graph=graph, log=log, gaps=gaps, claims=claims)
            said = f"(review, call {p['call_id']})"
            # An open point's words stay as the review wrote them, with what
            # changed under them since.
            note = over_note(p["over"]) if p["id"] in open_ids else ""
            g = p.get("gap") or {}
            if p["id"] not in open_ids:
                ref = i.get("source_ref") or {}
                if p["status"] == "resolved" and ref.get("closed_reads"):
                    by = settled_by({"reads": ref["closed_reads"], "whole": ref.get("closed_whole"),
                                     "rest": ref.get("closed_rest")})
                    out.append(f"- Review point {said} settled by {by}, closed at review call "
                               f"{i.get('basis_call_id')}; {_settled_text(p['host'])}: {_quoted(p['text'], 240)}{note}")
                elif p["status"] == "resolved":
                    out.append(f"- Review point {said} settled by review call {i.get('basis_call_id')}: "
                               f"{_quoted(p['text'], 240)}{note}")
            elif p["kind"] == "gap" and g.get("state") == "settled":
                out.append(f"- Review point {said} settled by {settled_by(g)}, no review since; {_settled_text(p['host'])}: "
                           f"{_quoted(p['text'], 240)}{note}" + (f"; {_untimed_text(g)}" if g.get("untimed") else ""))
            elif p["kind"] == "gap":
                where = " ".join(x for x in (p["host"], window_text(p["window"])) if x)
                inner = _inside_text(p["inside"], bounds=False)
                out.append(f"- Not determined {said}: {_quoted(p['text'], 240)}{note}" + (f"; {where}" if where else "")
                           + (f"; moments inside it that claims state: {inner}" if inner else "")
                           + (f"; read in the window since it was first raised: {_reads_text(p['reads'])}"
                              if p["reads"] else "")
                           + (f"; rows in it name a value a finding or question names at moments no claim states: "
                              f"{_bearing_text({'bearing': [(*b[:6], True, b[7]) for b in g['bearing']]}, p['window'])}"
                              if g.get("state") == "bearing" else "")
                           + (f"; {_untimed_text(g)}" if g.get("untimed") else "")
                           + _point_followed(log, i))
            elif p["kind"] == "statement":
                out.append(f"- Not determined {said}: statement {p['statement']} {_quoted(p['text'], 240)}{note}"
                           + (f"; {p['host']}" if p["host"] else "") + _point_followed(log, i))
            elif p["kind"] == "wording" and p["declined"]:
                d = p["declined"]
                out.append(f"- Reviewer correction not applied {said} on {p['live'] or p['finding']}: "
                           f"{_quoted(p['text'], 240)}{note}; the analyst's reason (calls "
                           f"{', '.join(str(c) for c in d.get('calls') or [])}): {_quoted(d.get('note'), 240)}")
            elif p["kind"] == "wording" and p["rerecorded"]:
                if moved is None:
                    try:
                        from tools.reasoning import moved_points
                        moved = set(moved_points(log))
                    except Exception:  # noqa: BLE001 - read as not yet reviewed
                        moved = set()
                kept = None if p["id"] in moved else _kept_by(log, p["id"])
                out.append(f"- Reviewer correction re-recorded as {p['live']}, closed by no review {said} on "
                           f"{p['finding']}: {_quoted(p['text'], 240)}{note}; now: {_quoted(p['now'], 240)}"
                           + (f"; still states {_value_text(p['owed_values'])}, which the finding's calls do not "
                              "show" if p["owed_values"] else "")
                           + (f"; kept open by review call {kept}" if kept else
                              "; no review has read the re-record"))
            elif p["kind"] == "wording":
                out.append(f"- Reviewer correction not applied {said} on {p['live'] or p['finding']}: "
                           f"{_quoted(p['text'], 240)}{note}")
            else:
                where = ", ".join(x for x in (p["host"], p["label"]) if x)
                state = (f": {p['state']}" + (f": {p['reason']}" if p["reason"] else "") if p["state"]
                         else ": no class of the evidence by that name" if p["label"] else "")
                out.append(f"- Not determined {said}: {_quoted(p['text'], 240)}{note}" + (f"; {where}{state}" if where else ""))
    if not host:
        with log._lock:
            last = next((e for e in reversed(log._entries) if e.get("type") == "reason_call"
                         and e.get("review_notes")), None)
        for note in (last or {}).get("review_notes") or []:
            out.append(f"- Reviewer's note (review, call {last.get('call_id')}), untracked: {_quoted(note, 240)}")
    return out + span_report_lines(log, host)


def span_report_lines(log, host: str = "") -> list[str]:
    """Evidence Gaps lines for the spans between a host's consecutive dated
    claims that are owed a ruling and have none (tools.reasoning
    .unruled_spans), once a review was listed spans at all: per host one
    line, its longest such span a review listed and how many more of that
    host (worded apart when a review ruled it and the ruling's claims no
    longer stand); in the case report also one count of those no review
    was listed (the per-host bound or the input bound left them out, or
    they came due after the last review) with the longest of them, so the
    count can be weighed: the owed spans of a host with many dated claims
    run down to seconds. No line for a trace whose reviews predate the
    list."""
    try:
        from core.review_rulings import _reviews, duration, span_key
        listed: set[tuple[str, str, str]] = set()
        ruled: set[tuple[str, str, str]] = set()
        ran = False
        for e in _reviews(log):
            shown = (e.get("review_input") or {}).get("spans")
            ruled |= {span_key(r) for r in e.get("span_rulings") or []}
            if isinstance(shown, dict):
                ran = True
                listed |= {span_key(s) for s in shown.values()}
        if not ran:
            return []
        from tools.reasoning import unruled_spans
        spans = unruled_spans(log)
    except Exception:  # noqa: BLE001 - the report stands without these lines
        return []
    out: list[str] = []
    per: dict[str, list[dict]] = {}
    for s in spans:
        if span_key(s) in listed and (not host or s["host"].casefold() == host.casefold()):
            per.setdefault(s["host"], []).append(s)
    for h, rows in per.items():
        s = max(rows, key=lambda r: r["secs"])
        what = "Span whose ruling no longer stands" if span_key(s) in ruled else "Span no review ruled"
        out.append(f"- {what}: {h} {s['a']} {s['from']} .. {s['b']} {s['to']} ({duration(s['secs'])})"
                   + (f" (+{len(rows) - 1} more on this host)" if len(rows) > 1 else ""))
    unseen = [s for s in spans if span_key(s) not in listed]
    if unseen and not host:
        s = max(unseen, key=lambda r: r["secs"])
        out.append(f"- {len(unseen)} span(s) between consecutive dated claims of a host were listed to no review; "
                   f"the longest: {s['host']} {s['a']} {s['from']} .. {s['b']} {s['to']} ({duration(s['secs'])})")
    return out


def update_point(log, item_id: int, *, ref: dict | None = None, status: str = "",
                 basis_call_id: int | None = None, outcome: str = "", reopened: bool = False) -> dict | None:
    """Change an open review point: merge ``ref`` into its source_ref (the
    review that repeated it, its basis, the claims that close it), or close
    it as ``status`` with the review call that settled it. ``reopened``: a
    resolved point that is open again (open_point_items) takes the change
    too. None for no such open point."""
    from core.execution_log import _touched
    with log._lock:
        e = next((x for x in _log_items(log) if x.get("call_id") == item_id and is_point(x)), None)
        if e is None or e.get("status") not in ((*OPEN, "resolved") if reopened else OPEN):
            return None
        if ref:
            e["source_ref"] = {**(e.get("source_ref") or {}), **ref}
        if status:
            e["status"], e["basis_call_id"], e["outcome"] = status, basis_call_id, str(outcome or "")[:300]
        _touched(e)
        log._index_version += 1
        log._flush()
        return e

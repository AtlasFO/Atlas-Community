"""The leave checks of the evidence disposition (ATLAS_EVIDENCE_DISPOSITION):
one function, used by the triage reply and by the analyst's
coverage.set_evidence_disposition, decides whether an item or a class may
be left unread. A leave names one closed kind and its proof; code checks
the proof. Nothing else (a question answered, time, effort) leaves
evidence.

- outside_window: the unit's data ends before the window starts. A memory
  image is never outside (it is acquired after the fact and holds what
  ran). The window start is the earliest stated start, including starts
  held as "stated by a noted claim", and the brief's earliest stated date.
- other_scope: the item's host is named by no current finding or work item
  and shares no account (a profile folder few hosts hold, or the export
  rows of a named host) with a host that is. The sweep reads listing paths
  and tabular exports; the content of files no call extracted is outside
  it, and the result says so.
- duplicate_of: the same content hash, or for images the same volumes with
  the same listing (file count and total size).
- unreadable: two failed calls of readers that take the unit's format, or
  no registered reader declares that format.
- unrelated_content: no registered reader parses any of the unit's
  classes.
Any leave is refused while the sweep finds a current attacker entity in
the unit's listing or exports.
"""
from __future__ import annotations

from core.coverage_ledger import one_walk as _one_walk
from core.store_lock import locked as _locked

import functools
import json
import os
import re
from contextlib import closing
from pathlib import Path
from typing import Any, Literal, Optional, get_args

# The kinds a model states: the tool's parameter type (tools.coverage), so
# its schema lists them as an enum.
StatedKind = Literal["outside_window", "other_scope", "duplicate_of", "unreadable", "unrelated_content",
                     "unlikely_to_help"]
STATED_KINDS = get_args(StatedKind)
# Kinds only code states (a fact of the evidence, recomputed by the pass
# that makes it): the writer refuses them from the model.
CODE_KINDS = ("empty", "no_reader")
KINDS = STATED_KINDS + CODE_KINDS
# The kind whose ground is the model's own reading of what the unit would
# add. Every other kind's check verifies a fact of the evidence (the end of
# its data, the scope, the identity of a duplicate, failed readers,
# content no reader parses, no reader of its format, emptiness), whoever
# stated it. A judged leave decides a unit for
# the finish and carries no depth (core.evidence_depth.how).
JUDGED_KINDS = ("unlikely_to_help",)
# The phrases that state the forbidden ground of a leave (a leave rests
# on an observation from a read on the same host, never on a question
# being answered or a report being due): whole phrases at word
# boundaries, so "the printer in question", "spooler report",
# "insufficient quota" or "write cache not required for a volume" are
# observations ("not needed for the ..." names a purpose, not a fact; a
# bare "not needed" is a NON_REASON). The rule's own vocabulary.
FORBIDDEN_GROUND_RE = re.compile(
    r"(?i)(?<![\w-])(?:task-\d{4}(?:/[ps]\d+)?|[ps]\d+ (?:is|was) answered|answered|the question|for the report|"
    r"not (?:needed|required) for (?:the|this|that|these|those|any|our|answering)|enough evidence|"
    r"already covered|superseded by)(?![\w-])")
# A kind whose own vocabulary is one of those phrases: a duplicate is the
# copy another item supersedes ("the dd is superseded by the E01 of the same
# medium"), which is its reason, not a question's.
_KIND_OWN_GROUND = {"duplicate_of": re.compile(r"(?i)(?<![\w-])superseded by(?![\w-])")}


def _forbidden_ground(kind: str, reason: str) -> bool:
    """Whether a leave's reason rests on a question or a report
    (FORBIDDEN_GROUND_RE), for every kind, the phrase a kind's own
    vocabulary uses aside."""
    text = str(reason or "")
    own = _KIND_OWN_GROUND.get(kind)
    if own is not None:
        text = own.sub(" ", text)
    return bool(FORBIDDEN_GROUND_RE.search(text))


# The reason field never holds a non-reason: a lexical list of the
# non-answers a model writes when it has none (not an artefact list).
NON_REASONS = frozenset({"no reason", "none", "n/a", "na", "not relevant", "not needed", "irrelevant",
                         "see above", "as above", "not required", "skip", "skipped", "unknown", "tbd"})
MIN_REASON_CHARS = 20
SWEEP_BLIND = ("the sweep reads listing paths and tabular exports; the content of files no call has "
               "extracted is outside it")
# A profile folder this share of the listed hosts holds is the platform's
# own (a default or public profile), never an account two hosts share.
COMMON_SHARE = 0.10
_PROFILE_RE = re.compile(r"(?i)^(?:[^/]+/)?(?:users|home|documents and settings)/([^/]+)/")


# ── units ────────────────────────────────────────────────────────────────

_DASHES = "\u2014\u2013\u2012\u2010-"


def label_handle(label: str) -> str:
    """A class label as a model types it: the head before the dash that
    opens its gloss, dash variants and spacing folded, case folded."""
    text = str(label or "")
    for d in _DASHES:
        text = text.replace(f" {d} ", " \u2014 ")
    head = text.split(" \u2014 ", 1)[0]
    return " ".join(head.replace("\u2014", "-").split()).casefold()


def find_unit(ledger: dict[str, Any], ref: str, case_dir: Any = None) -> tuple[str, Optional[dict[str, Any]]]:
    """("item" | "class", unit) for an item path or id, or a class id. With
    ``case_dir`` (the leave writer and check_leave pass it; a lookup of
    another item never does) an extracted output's address resolves after
    both missed: its folder as the open-work list prints it to
    ("derived_item", the ledger unit); "<folder> (<class>)", "<folder>:
    <class>" or a member's path to ("derived", a class unit of it:
    {id "<unit id>#<class>", level, label = the class, item = the unit id,
    path = the folder, kind "derived", source_rel, host = the host of the
    source (core.evidence_links.host_of_path)}); a class form whose class
    the folder does not hold to ("derived_none", the ledger unit), which
    the callers answer with the folder's open classes (_name_the_class).
    The class is taken as the block prints it (quoted when it is no
    extension), the folder with or without a trailing slash, a member's
    path to the deepest output that holds it."""
    ref = str(ref or "").strip()
    classes = ledger.get("classes") or {}
    if ref in classes:
        return "class", classes[ref]
    for iid, item in (ledger.get("items") or {}).items():
        if isinstance(item, dict) and ref in (iid, item.get("path")):
            return "item", item
    if case_dir and ref:
        return _derived_unit(ledger, ref, case_dir)
    return "", None


_DERIVED_CLASS_RE = re.compile(r"^(.*\S) \(([^()]+)\)$")


def _derived_unit(ledger: dict[str, Any], ref: str, case_dir: Any) -> tuple[str, Optional[dict[str, Any]]]:
    from core.coverage_ledger import _class_of, _norm_rel, derived_members, member_unit
    units = {str(u.get("path")): u for u in (ledger.get("units") or {}).values()
             if isinstance(u, dict) and u.get("kind") == "derived" and u.get("path") and not u.get("atlas_read")}
    if not units:
        return "", None

    def norm(text: str) -> str:
        return _norm_rel(text).rstrip("/")
    head, cls = ref, ""
    m = _DERIVED_CLASS_RE.match(ref)
    if m and norm(m.group(1)) in units:
        head, cls = m.group(1), m.group(2)
    elif ": " in ref and norm(ref.split(": ", 1)[0]) in units:
        head, cls = ref.split(": ", 1)
    # The class as the block prints it: bare, or quoted when it is no
    # extension (core.coverage_ledger._class_shown); no class key holds a
    # quote.
    cls = cls.strip().strip('"').strip()
    folder = norm(head)
    rel = ""
    if folder in units and head == ref:
        return "derived_item", units[folder]
    if folder not in units:
        # A member's path: its class is the class of its name, its output
        # the deepest one that holds it (a tool may write below another's
        # output folder), by the rule the members are counted by
        # (core.coverage_ledger.member_unit). A file of an output Atlas
        # read itself is owed by no output and names none.
        rel = norm(ref)
        folder = member_unit(case_dir, ledger, rel)
        if folder not in units:
            return "", None
        cls = _class_of(rel.rsplit("/", 1)[-1])
    members = derived_members(case_dir, folder)
    if cls not in members:
        # A class form naming none of the folder's classes (a line's head
        # copied with what made it, a class the folder does not hold).
        return ("derived_none", units[folder]) if head != ref else ("", None)
    if head == ref and not any(r == rel for _f, r in members[cls]):
        return "", None                                 # no such member
    unit = units[folder]
    source_rel = str(unit.get("source_rel") or "")
    try:
        from core.evidence_links import host_of_path
        host = host_of_path(case_dir, source_rel) if source_rel else ""
    except Exception:  # noqa: BLE001
        host = ""
    return "derived", {"id": f"{unit['id']}#{cls}", "level": "derived", "label": cls, "item": unit["id"],
                       "path": folder, "kind": "derived", "source_rel": source_rel, "host": host,
                       "members": len(members[cls])}


def classes_by_handle(ledger: dict[str, Any], ref: str, hosts: list[str] | None = None,
                      case_dir: Any = None) -> list[dict[str, Any]]:
    """The class units a label handle names (label_handle: the head before
    the dash, dashes and spaces folded), on ``hosts`` when given; "" or a
    class id names nothing here (find_unit does). A handle written as
    "<host>: <label>" names that host's class. With ``case_dir`` a host is
    also matched by any name an argument may give it (core.evidence_links
    .case_host_for: an image's file name, its mount folder, a computer
    name)."""
    text = str(ref or "").strip()
    if not text or text in (ledger.get("classes") or {}):
        return []
    want_hosts = {str(h).casefold() for h in (hosts or []) if str(h).strip()}
    if ":" in text and not want_hosts:
        head, _sep, tail = text.partition(":")
        if tail.strip():
            want_hosts, text = {head.strip().casefold()}, tail.strip()
    if want_hosts and case_dir:
        from core.evidence_links import case_host_for
        want_hosts |= {case_host_for(case_dir, h).casefold() for h in list(want_hosts)} - {""}
    handle = label_handle(text)
    from core.evidence_depth import unit_host
    items = ledger.get("items") or {}
    out = []
    for c in (ledger.get("classes") or {}).values():
        if not isinstance(c, dict) or label_handle(c.get("label")) != handle:
            continue
        # A host is matched as the block names it: the host, else the
        # item's file name (unit_host), so "usb-a.dd (1)" copied back finds
        # the class.
        if want_hosts and unit_host(c, items).casefold() not in want_hosts:
            continue
        out.append(c)
    return out


def handle_candidates(ledger: dict[str, Any], ref: str) -> list[str]:
    """The distinct label handles that start with the words of ``ref``: the
    names to offer when a handle names nothing."""
    words = label_handle(ref).split()
    if not words:
        return []
    seen = []
    for c in (ledger.get("classes") or {}).values():
        if not isinstance(c, dict):
            continue
        h = label_handle(c.get("label"))
        if all(w in h for w in words) and h not in seen:
            seen.append(h)
    return seen[:8]


def _item_of(ledger: dict[str, Any], level: str, unit: dict[str, Any]) -> dict[str, Any]:
    """The item a unit belongs to: a class's item; an item, and a derived
    class unit (which carries its folder, source and host itself), as is."""
    return unit if level != "class" else (ledger.get("items") or {}).get(unit.get("item")) or {}


def _classes_of(ledger: dict[str, Any], level: str, unit: dict[str, Any]) -> list[dict[str, Any]]:
    if level == "class":
        return [unit]
    return [c for c in (ledger.get("classes") or {}).values() if isinstance(c, dict) and c.get("item") == unit["id"]]


def _index(case_dir):
    from core.contents_index import _connect
    return _connect(case_dir)


def _entries_where(level: str, unit: dict[str, Any], item: dict[str, Any]) -> tuple[str, list]:
    """The SQL filter of the unit's live listing entries."""
    where = "origin = 'image' AND image = ? AND is_dir = 0 AND deleted = 0 AND version_of IS NULL"
    args: list = [item.get("path")]
    if level == "class":
        from core.evidence_disposition import class_member_where
        clause, more = class_member_where(unit["label"])
        where += " AND " + clause
        args += more
    return where, args


# ── the window ───────────────────────────────────────────────────────────

def window_start(case_dir) -> str:
    """The earliest stated start: every host start, every start held as
    stated by a noted claim, and the brief's earliest stated date."""
    from core.claim_graph import load_graph
    from core.incident_window import _iso, incident_window
    w = incident_window(load_graph(case_dir), case_dir=case_dir)
    starts = [v[0][0] for v in w["hosts"].values()] + [v[0][0] for v in w["accounts"].values()]
    starts += [t for _k, _v, t, _c in w.get("noted") or []]
    try:
        from core.question_plan import _DATE_RE, _narrative
        for _h, body in _narrative(str(case_dir)):
            for m in _DATE_RE.finditer(body):
                iso = _iso(m.group(0))
                if iso:
                    starts.append(iso)
    except Exception:  # noqa: BLE001
        pass
    return min(starts) if starts else ""


def data_end(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """The latest moment the unit's data shows: an image's (or class's)
    newest listed entry, a log file's last record from its survey; "" when
    not known."""
    from core.incident_window import _iso
    if item.get("kind") == "image":
        con = _index(case_dir)
        if con is None:
            return ""
        where, args = _entries_where(level, unit, item)
        with closing(con):
            row = con.execute(f"SELECT MAX(mtime) FROM entries WHERE {where}", args).fetchone()
        return _iso(row[0]) if row and row[0] else ""
    try:
        from core.evidence_survey import _load
        text = str((_load(case_dir).get(item.get("id")) or {}).get("text") or "")
    except Exception:  # noqa: BLE001
        text = ""
    m = re.search(r"last (?:record at|line:) ?(\S+ ?\S*)", text)
    return _iso(m.group(1)) if m else ""


# ── the sweep ────────────────────────────────────────────────────────────

# {case: (what the set is read from, the values, {value: kind})}: the
# attacker set is read by every leave check and every leave written; within
# a turn the beliefs (claim_graph.json) and the trace do not change, so one
# read serves the turn (the incident map derives from those two and
# rewrites its store on every read, so its file is no signal). One entry
# per case.
_ATTACKER_MEMO: dict[str, tuple[tuple, list[str], dict[str, str]]] = {}


def _attacker_key(case_dir) -> tuple:
    root = Path(case_dir)

    def stat(p: Path) -> tuple:
        try:
            st = p.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return ()
    try:
        from core.execution_log import log
        n = len(log._entries) if str(log.case_dir() or "") == str(root.resolve()) else -1
    except Exception:  # noqa: BLE001
        n = -1
    return (stat(root / ".atlas" / "claim_graph.json"), n)


def attacker_entities(case_dir) -> list[str]:
    """The values current beliefs type as the attacker's: the incident
    map's attacker entities when the map is on (one attacker set for the
    map and disposition), else the typed rows. Read once per change of the
    beliefs, the map or the trace (_ATTACKER_MEMO)."""
    return _attacker_set(case_dir)[0]


def _attacker_set(case_dir) -> tuple[list[str], dict[str, str]]:
    root = str(Path(case_dir).resolve())
    key = _attacker_key(case_dir)
    hit = _ATTACKER_MEMO.get(root)
    if hit is not None and hit[0] == key:
        return list(hit[1]), dict(hit[2])
    values, kinds = _attacker_entities(case_dir)
    if len(_ATTACKER_MEMO) > 16:
        _ATTACKER_MEMO.clear()
    _ATTACKER_MEMO[root] = (key, list(values), dict(kinds))
    return list(values), dict(kinds)


def _breadth(kind: str) -> int:
    """How widely a kind's rule reads a value with a separator
    (entity_term), the widest first: a typed class or an account (its last
    component), a declared file (its name), a path (its shape), a host or an
    endpoint (as written)."""
    return {"file": 1, "path": 2, "": 2, "host": 3, "endpoint": 3}.get(kind, 0)


def _typed_rows(case_dir):
    """The typed rows of the current beliefs."""
    from core.claim_graph import is_current_belief, load_graph
    for n in (load_graph(case_dir).get("nodes") or {}).values():
        if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion") and is_current_belief(n):
            for r in n.get("indicators") or []:
                if isinstance(r, dict) and r.get("value"):
                    yield r


def _fold(value: str) -> str:
    # One value in any case and separator spelling (the map's file key).
    return " ".join(str(value).split()).lower().replace("\\", "/")


def _attacker_entities(case_dir) -> tuple[list[str], dict[str, str]]:
    """The attacker set as (sorted values, {value: kind}). The kind is what
    the current rows typed the value. From the map: the entity's kind (host,
    account, endpoint); for a value it keeps keyed as typed
    (attrs.kind_as_typed: registry, task, service, ...) that type; its file
    entities, which fold path, file and hash rows into one kind, as "path".
    Without the map the attacker rows' own types. A value carrying several
    kinds takes the widest rule (_breadth), and a path a current row of any
    side types file is a file (the rows are read for it only when the set
    holds a value that type decides)."""
    kinds: dict[str, str] = {}
    rows: list[dict] | None = None

    def note(value: str, kind: str) -> None:
        if value not in kinds or _breadth(kind) < _breadth(kinds[value]):
            kinds[value] = kind
    try:
        from core import incident_map
        m = incident_map.open(case_dir)
        mapped = m is not None
        if mapped:
            for e in m.attacker_entities(proposals=True):
                attrs = e.get("attrs") if isinstance(e.get("attrs"), dict) else {}
                kind = str(attrs.get("kind_as_typed") or e.get("kind") or "")
                note(str(e["value"]), "path" if kind == "file" else kind)
    except Exception:  # noqa: BLE001 - the typed rows still give the set
        mapped = False
    if not mapped:
        rows = list(_typed_rows(case_dir))
        for r in rows:
            if r.get("side") == "attacker":
                note(str(r["value"]), str(r.get("type") or ""))
    if any(k == "path" and _fs_parts(v, k) is not None for v, k in kinds.items()):
        # With the map, one read of the claim graph per rebuild of
        # the set while it holds such a value; a memo on the graph's stat if
        # a case shows it.
        read = _typed_rows(case_dir) if rows is None else rows
        files = {_fold(r["value"]) for r in read if r.get("type") == "file"}
        for v in [v for v, k in kinds.items() if k == "path" and _fold(v) in files]:
            kinds[v] = "file"
    return sorted(kinds), kinds


# ── the shape of a value ─────────────────────────────────────────────────
#
# A value is matched by the shape of what it names, never by its last
# component alone: a file travels by its name (a copy under another folder
# is the same file); a folder, or the root folder of a drive, by its parent
# and its name (the name alone, "DC" or "Run", is a word every listing and
# export holds). What it names is read, in this order, from: its lexical
# shape (a URL's scheme, a registry root, separators, a drive letter, an
# extension, a trailing separator); the type a current row declared (a
# value typed file is a file whatever its extension); one fact of the
# evidence (an extensionless path is a file when a listing holds a file
# entry at its last two components). A term is (shape, parts, drive), the
# parts lowered: ("name", (token,), ""), ("folder", (parent, name), ""),
# ("root", (name,), drive). A URL's name term is (the URL, what a listing
# path can hold of it) when the two differ: an export row is read by the
# first part of a name term, a listing path by the last.
# Ceilings: an extensionless file no row types file and no listing holds at
# its own path (seen in exports only, or on a host whose image is not
# listed) is folder-shaped and is missed when relocated under another
# parent; a folder a row types file keeps the name rule, with the hits of
# its bare name (a listing that holds it as a directory is not asked); a
# dotted folder ("v1.2") is file-shaped and keeps the name rule; a root
# folder named without a drive has no left boundary in an export row; a
# drive's root folder is read in an export row where the row writes a
# volume's root (_VOLUME_ROOTS), not where the name stands alone: in a cell
# of its own (the folder's own file-table row, parent and name in two
# cells), behind nothing in a share-relative cell ("name\file"), or behind
# another tool's volume prefix ("NTFS:\name"); a folder whose parent and
# name both stand on every host ("Local\Temp") hits every host, and only
# the reopen pass weighs a listing hit by its rarity;
# a URL is read in listings and extracted members by its host only
# (core.ioc_catalog.url_host), in export rows as written: a file an object
# extraction names by the URL's last segment, or one under a web root at the
# URL's path, is found through the file's own value, never through the URL
# (a bare file name stands on any volume); a URL on a single-label host is
# read as written only.

_FS_KINDS = ("", "file", "path")           # the kinds the filesystem shape applies to
_PATH_SEP_RE = re.compile(r"[\\/]+")
_DRIVE_RE = re.compile(r"^[a-z]:$")
_SEP_FORMS = ("\\", "/", "\\\\")           # how a row spells a separator (an escaped export doubles it)
_SEP_PATTERN = r"(?:\\\\|\\|/)"             # the same three as a regex
# How a row writes the root of a volume before the separator of its first
# component, the drive letter aside (public Windows path forms, no folder
# names): the file table's relative form (".\p1"); a volume GUID
# ("\Volume{...}\p1", "\\?\Volume{...}\p1"); an NT device
# ("\Device\HarddiskVolume3\p1", a shadow copy's device too); the two
# variables that hold a drive ("%SystemDrive%\p1", "$env:HOMEDRIVE\p1");
# and a path that starts at the root: nothing before the separator, or a
# character no path component ends with (a delimiter, a quote, a space,
# "=", ">"), so a nested folder of the name, another drive's root
# ("d:\p1"), a share of the name and a URL's first segment are no root.
# Each reads the same over a line and over a cell: a positive class behind
# a negative lookbehind, no anchor, no delimiter or quote in the class.
_VOLUME_ROOTS = (r"(?<![a-z0-9.])\.", r"volume\{[0-9a-f-]+\}", r"harddiskvolume(?:shadowcopy)?[0-9]+",
                 r"(?:systemdrive|homedrive)[%}]?", r"(?<![a-z0-9_.~)\]}!#$%&+@^:\\/-])")
# The kernel's spelling of the two registry roots a key is logged under
# (public Windows names, as the root key names of _registry_roots are).
_KERNEL_ROOTS = (["registry", "machine"], ["registry", "user"])


def _ext(name: str) -> str:
    from core.contents_index import _ext as ext
    return ext(name)


def _split_path(value: str) -> tuple[list[str], str]:
    """A path's components, lowered, and its drive ("" when none)."""
    parts = [p.lower() for p in _PATH_SEP_RE.split(value) if p]
    drive = parts.pop(0) if parts and _DRIVE_RE.match(parts[0]) else ""
    return parts, drive


@functools.lru_cache(maxsize=1)
def _registry_roots() -> frozenset:
    # The registry's root key names, long and short (public Windows names);
    # the hive file names of the same list double as folder names and are
    # left out.
    from core.indicators import _HIVE_ROOTS
    return frozenset(r for r in _HIVE_ROOTS if r.startswith("hk"))


def _registry_rooted(value: str) -> bool:
    """Whether a value starts at a registry root: its first component is a
    root key's name (also with the colon of PowerShell's registry drives,
    "HKLM:"), or it is the kernel's spelling (a leading separator, then
    REGISTRY and MACHINE or USER). Such a value is a key whatever a row
    typed it."""
    parts = [p.lower() for p in _PATH_SEP_RE.split(value) if p]
    return bool(parts) and (parts[0].rstrip(":") in _registry_roots()
                            or (value[:1] in ("\\", "/") and parts[:2] in _KERNEL_ROOTS))


def _url_token(url: str) -> str:
    """What a listing path can hold of a (lowered) URL: its host
    (core.ioc_catalog.url_host, the term the pivot ledger searches a URL by),
    so a path that holds the host, alone or before the URL's path tail,
    matches. Never the file or folder its path names: a same-named file
    stands on any volume and would block the leave of a class the URL has
    nothing to do with. A URL with no such host is its own token, which no
    listing path holds."""
    from core.ioc_catalog import url_host
    return url_host(url) or url


def _fs_parts(value: str, kind: str) -> tuple[list[str], str] | None:
    """The components of a value whose shape only a listing can decide (a
    path or an untyped value, extensionless, no trailing separator, no URL,
    no registry key), else None. A value typed file is not asked: the type
    decided."""
    if (kind not in ("", "path") or "://" in value or not ("\\" in value or "/" in value)
            or value.endswith(("\\", "/")) or _registry_rooted(value)):
        return None
    parts, drive = _split_path(value)
    if not parts or _ext(parts[-1]):
        return None
    return parts, drive


def entity_term(value: str, kind: str, file_shaped: bool = False) -> tuple:
    """The term of a value: a URL as written, with the host a listing path
    can hold of it (_url_token); a host, an endpoint or a value
    without a separator as written; an account, a registry key (typed so, or
    any value that starts at a registry root), a task, a service or any other
    typed value by its last component (the name rule); a path or file value
    by its filesystem shape: a file (an extension, a row that types it file,
    or ``file_shaped``: a listing holds it as a file) by its name, else (and
    always with a trailing separator) a folder by its last two components,
    or a drive's root folder by its name and the drive."""
    v, k = str(value), str(kind or "")
    low = v.lower()
    if "://" in v:
        return ("name", tuple(dict.fromkeys((low, _url_token(low)))), "")
    if k in ("host", "endpoint") or not ("\\" in v or "/" in v):
        return ("name", (low,), "")
    parts, drive = _split_path(v)
    if not parts:
        return ("name", (low,), "")
    if (k not in _FS_KINDS or _registry_rooted(v)
            or (not v.endswith(("\\", "/")) and (k == "file" or file_shaped or _ext(parts[-1])))):
        return ("name", (parts[-1],), "")
    if len(parts) >= 2:
        return ("folder", (parts[-2], parts[-1]), "")
    return ("root", (parts[0],), drive)


def entity_terms(case_dir, kinds: dict[str, str], gen: int | None = None) -> dict[str, tuple]:
    """{value: term} for ``kinds`` ({value: kind}); the values whose shape
    the listing decides are asked in one batch (_file_shaped)."""
    ask = [v for v, k in kinds.items() if _fs_parts(str(v), str(k or "")) is not None]
    found = _file_shaped(case_dir, ask, gen) if ask and case_dir is not None else {}
    return {v: entity_term(v, k, found.get(v, False)) for v, k in kinds.items()}


def terms_for(case_dir, values, gen: int | None = None) -> dict[str, tuple]:
    """{value: term} for any values: a value of the current attacker set
    with its kind, any other with kind "" (an untyped value's rule; never
    dropped)."""
    vals = [str(v) for v in values]
    kinds = _attacker_set(case_dir)[1] if case_dir is not None and vals else {}
    return entity_terms(case_dir, {v: kinds.get(v, "") for v in vals}, gen)


# {case: (listing generation, {value: file-shaped})}: the listing's answer
# for the extensionless values, asked once per batch of new values and once
# more per listing change for the values it did not hold (a positive stays:
# a file entry seen is a fact of the evidence).
_FILE_SHAPE_MEMO: dict[str, tuple[int, dict[str, bool]]] = {}


def _file_shaped(case_dir, values: list[str], gen: int | None = None) -> dict[str, bool]:
    root = str(Path(case_dir).resolve())
    gen = _generation(case_dir) if gen is None else gen
    held, known = _FILE_SHAPE_MEMO.get(root) or (None, {})
    if held != gen:
        known = {v: True for v, f in known.items() if f}
    missing = [v for v in dict.fromkeys(values) if v not in known]
    if missing:
        found = _listed_files(case_dir, missing)
        known.update((v, v in found) for v in missing)
    if len(_FILE_SHAPE_MEMO) > 16:
        _FILE_SHAPE_MEMO.clear()
    _FILE_SHAPE_MEMO[root] = (gen, known)
    return {v: known.get(v, False) for v in values}


def _listed_files(case_dir, values: list[str]) -> set[str]:
    """The values the index holds as a file (is_dir = 0) at their last two
    components (a path ending in parent/name, or equal to it); a root-only
    value at its name under the volume root or under a drive-letter folder
    (a triage container keeps one). One scan for the batch."""
    want: dict[str, list[tuple[str, list[str], str]]] = {}
    for v in values:
        parts, drive = _split_path(v)
        if parts:
            want.setdefault(parts[-1], []).append((v, parts, drive))
    con = _index(case_dir)
    if con is None or not want:
        return set()
    found: set[str] = set()
    marks = ",".join("?" * len(want))
    # A full scan of entries (no index on name), once per listing
    # generation for the batch; an index on entries(name) if a case shows it.
    with closing(con):
        rows = con.execute(f"SELECT lower(path) FROM entries WHERE is_dir = 0 AND lower(name) IN ({marks})",
                           list(want))
        for (path,) in rows:
            comps = str(path).strip("/").split("/")
            for v, parts, drive in want.get(comps[-1], ()):
                if len(parts) >= 2:
                    ok = comps[-2:] == parts[-2:]
                else:
                    ok = len(comps) == 1 or (len(comps) == 2 and _drive_first(comps[0], drive))
                if ok:
                    found.add(v)
    return found


def _drive_first(comp: str, drive: str) -> bool:
    """Whether a listing's first component is a volume's drive-letter
    folder: the term's own drive, with or without its colon, or any single
    letter when the value named none."""
    return comp in (drive, drive[:1]) if drive else (len(comp) == 1 and comp.isalpha())


@functools.lru_cache(maxsize=4096)
def _token_re(part: str) -> re.Pattern:
    # The value as a whole token of the path (any character that is not a
    # letter or a digit delimits it), so a short value does not match inside
    # longer names.
    return re.compile(r"(?<![a-z0-9])" + re.escape(part) + r"(?![a-z0-9])")


def listing_match(term: tuple, path_lower: str) -> bool:
    """Whether a lowered, slash-separated path holds the term: a name (its
    last part: what a listing can hold of the value) as a whole token
    anywhere; a folder as two consecutive components; a root as the first
    component, or the second behind a drive-letter folder."""
    shape, parts, drive = term
    if shape == "name":
        return _token_re(parts[-1]).search(path_lower) is not None
    comps = path_lower.strip("/").split("/")
    if shape == "folder":
        p2, p1 = parts
        return any(comps[i] == p2 and comps[i + 1] == p1 for i in range(len(comps) - 1))
    return comps[0] == parts[0] or (len(comps) > 1 and _drive_first(comps[0], drive) and comps[1] == parts[0])


def _export_strings(term: tuple) -> list[tuple[str, str]]:
    """(fixed string, count kind) pairs the native count prefilters an
    export by: a name as one substring (its first part: the value's name,
    or a URL as written); a folder or a root as its two components in each
    separator spelling, under a kind that gives the count no last-component
    term; a root as its name behind a separator, with or without a drive
    (every spelling _bounded reads holds one of the two strings)."""
    shape, parts, _drive = term
    if shape == "name":
        return [(parts[0], "value")]
    if shape == "folder":
        return [(sep.join(parts), "folder") for sep in _SEP_FORMS]
    return [(sep + parts[0], "folder") for sep in _SEP_FORMS[:2]]


def _bounded(term: tuple) -> str:
    """The re-check regex of a folder or root term: its components as
    whole tokens around one separator in any spelling; a subset of the
    prefilter's strings, read the same per line and per cell (no anchor,
    no negated class), so grep and the row loop agree. A root with a drive
    is read behind its letter (with its colon, without it: a collection's
    drive-letter folder, or with the "$" of its admin share) and behind
    every spelling of a volume's root that carries no letter
    (_VOLUME_ROOTS); one group, so the term stays one alternative of the
    count."""
    shape, parts, drive = term
    if shape == "folder":
        return r"(?<![a-z0-9])" + re.escape(parts[0]) + _SEP_PATTERN + re.escape(parts[1]) + r"(?![a-z0-9])"
    tail = _SEP_PATTERN + re.escape(parts[0]) + r"(?![a-z0-9])"
    if drive:
        lettered = r"(?<![a-z0-9])" + re.escape(drive[:1]) + r"(?::|\$)?"
        return "(?:" + "|".join((lettered, *_VOLUME_ROOTS)) + ")" + tail
    return tail


def _host_exports(case_dir, host: str) -> list[str]:
    return [e for e, _n in exports_of_hosts(case_dir, [host])] if host else []


def exports_of_hosts(case_dir, hosts: list[str]) -> list[tuple[str, int]]:
    """The exports holding rows of any of ``hosts`` (the contents index's
    sources, by host), each with how many of those hosts it covers, the
    widest first. One query."""
    want = sorted({str(h).casefold() for h in hosts if h})
    con = _index(case_dir)
    if con is None or not want:
        return []
    marks = ",".join("?" * len(want))
    with closing(con):
        rows = con.execute(f"SELECT export, COUNT(DISTINCT lower(host)) FROM sources WHERE lower(host) IN ({marks}) "
                           "GROUP BY export ORDER BY 2 DESC, export", want).fetchall()
    return [(str(r[0]), int(r[1])) for r in rows if r[0]]


def _class_exports(case_dir, unit: dict[str, Any], item: dict[str, Any]) -> list[str]:
    """The exports holding rows of a member of this class (the index's
    sources, joined to the entries by image and class): a class is swept
    over what was parsed out of its own files, never over every export of
    its host. A whole export counts when any of its sources is a member;
    an export that mixes classes is counted for each."""
    con = _index(case_dir)
    if con is None:
        return []
    where, args = _entries_where("class", unit, item)
    with closing(con):
        rows = con.execute("SELECT DISTINCT export FROM sources WHERE entry_id IN "
                           f"(SELECT id FROM entries WHERE {where}) ORDER BY export", args).fetchall()
    return [str(r[0]) for r in rows if r[0]]


def unattributed_exports(case_dir) -> list[str]:
    """The exports none of whose sources the index ties to a host: what they
    cover cannot be told by host."""
    con = _index(case_dir)
    if con is None:
        return []
    with closing(con):
        rows = con.execute("SELECT export FROM sources GROUP BY export "
                           "HAVING SUM(CASE WHEN host IS NULL OR host = '' THEN 0 ELSE 1 END) = 0 "
                           "ORDER BY export").fetchall()
    return [str(r[0]) for r in rows if r[0]]


# The sweep's scans, each done once and shared: an image's entries are
# scanned once per value set and listing generation for every class of
# the image, and each export is counted once per version for every value
# and every class that sweeps it (a value already counted in an export is
# never counted there again; a new export, a grown one or a new value
# costs that export, that value). Bounded: cleared whole when full; the
# bound holds a large case's exports times its classes.
_SWEEP_MEMO: dict[tuple, Any] = {}


def _memo(key: tuple, build):
    hit = _SWEEP_MEMO.get(key)
    if hit is not None:
        return hit
    if len(_SWEEP_MEMO) > 4096:
        _SWEEP_MEMO.clear()
    value = build()
    _SWEEP_MEMO[key] = value
    return value


def _generation(case_dir) -> int:
    try:
        from core.contents_index import listing_generation
        return listing_generation(case_dir)
    except Exception:  # noqa: BLE001
        return 0


def _sources_version(case_dir) -> tuple:
    """(rows, highest id) of the index's sources table: it changes whenever
    an export is registered, which the listing generation (bumped by a
    listing alone) does not."""
    con = _index(case_dir)
    if con is None:
        return ()
    with closing(con):
        row = con.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM sources").fetchone()
    return (int(row[0]), int(row[1])) if row else ()


def _image_value_paths(case_dir, item: dict[str, Any], terms: list[tuple[str, tuple]]) -> dict[str, dict[str, str]]:
    """{value: {class label: first live path of that class holding the
    value's term (listing_match), "": the first of any class}} over an
    image's live entries, one scan per value for the whole image. A path
    stands under every label the member rule gives its entry
    (core.evidence_disposition.class_member_where): its column class and
    the format class of its suffix. ``terms``: (value, term) pairs."""
    from core.contents_index import _like_escape
    from core.evidence_disposition import REFUTED, _label, suffix_label
    out: dict[str, dict[str, str]] = {}
    con = _index(case_dir)
    if con is None:
        return out
    where, args = _entries_where("item", {}, item)
    with closing(con):
        for v, term in terms:
            # The scan is narrowed by a superset of the term (a folder's
            # two components as the listing joins them, else the term's last
            # part); the term decides.
            tail = "/".join(term[1]) if term[0] == "folder" else term[1][-1]
            per: dict[str, str] = {}
            for path, raw, refuted in con.execute(f"SELECT path, class, {REFUTED} FROM entries WHERE {where} "
                                                  "AND lower(path) LIKE ? ESCAPE '\\'",
                                                  [*args, f"%{_like_escape(tail)}%"]):
                if not listing_match(term, str(path).lower()):
                    continue
                per.setdefault("", str(path))
                for lab in (_label(raw)[0], suffix_label(path, bool(refuted))):
                    if lab:
                        per.setdefault(lab, str(path))
            out[v] = per
    return out


def _export_versions(case_dir, exports: list[str]) -> tuple:
    out = []
    for e in exports:
        try:
            st = os.stat(os.path.join(str(case_dir), e))
            out.append((e, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((e, 0, 0))
    return tuple(out)


def sweep(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any], values: list[str]) -> list[str]:
    """Where the unit's listing paths or its host's exports hold one of
    ``values``: "<value> in <where>" lines. Each value is matched by its
    term (terms_for: a file by its name, a folder by its two components,
    an account by its name part) on both texts; a URL by its host on a
    listing path and as written in an export row. The scans are shared
    (_SWEEP_MEMO): the image's entries once per term set, each export
    counted once per term and export version; a class reads its own
    label's paths and its own exports out of them."""
    hits: list[str] = []
    vals = [v for v in values if len(v) >= 3]
    if not vals:
        return hits
    root = str(case_dir)
    if level == "derived":
        # An extracted class is swept over its own members only (their names
        # below the folder, their bytes), never over its host's exports or
        # an image's listing: the run wrote these files itself.
        from core.coverage_ledger import derived_members, entity_in_members
        members = derived_members(case_dir, str(unit.get("path") or "")).get(str(unit.get("label") or "")) or []
        unit_dir = os.path.realpath(os.path.join(root, str(unit.get("path") or "")))
        hit = entity_in_members(unit_dir, [f for f, _rel in members], vals, vals, root=case_dir)
        if hit:
            rel = next(r for f, r in members if f == hit[1])
            hits.append(f"{hit[0]} in {rel}")
        return hits
    gen = _generation(case_dir)
    terms = terms_for(case_dir, vals, gen)
    pairs = [(v, terms[v]) for v in dict.fromkeys(vals)]
    if item.get("kind") == "image":
        found = _memo(("image", root, str(item.get("path") or ""), tuple(pairs), gen),
                      lambda: _image_value_paths(case_dir, item, pairs))
        label = str(unit.get("label") or "") if level == "class" else ""
        for v in vals:
            path = (found.get(v) or {}).get(label)
            if path:
                hits.append(f"{v} in {item.get('path')}::{path}")
    host = str(item.get("host") or "")
    if level == "class" and item.get("kind") == "image":
        # Keyed by the sources table's version too: an export registered
        # mid-run (its rows may hold the value) must reach the next sweep.
        exports = _memo(("class_exports", root, str(item.get("path") or ""), str(unit.get("label") or ""),
                         _generation(case_dir), _sources_version(case_dir)),
                        lambda: _class_exports(case_dir, unit, item))
    else:
        exports = _host_exports(case_dir, host)
    if exports:
        # Each export counted on its own and kept per version: {(value,
        # term): hit}; only the pairs not yet counted in it are counted
        # (_count_pairs is per source, so the merge is exact).
        try:
            counted: dict[str, dict] = {}
            for src, mtime, size in _export_versions(case_dir, exports):
                known = _memo(("count", root, src, mtime, size), dict)
                missing = [p for p in pairs if p not in known]
                if missing:
                    known.update(_count_pairs(root, src, missing))
                counted[src] = known
            for v, t in pairs:
                for src in exports:
                    if counted[src].get((v, t)):
                        hits.append(f"{v} in {src}")
        except Exception:  # noqa: BLE001
            pass
    return hits


def _count_pairs(case_dir, src: str, pairs: list[tuple[str, tuple]]) -> dict[tuple[str, tuple], bool]:
    """{(value, term): whether a row of export ``src`` holds the term}. One
    native pass with every term's own strings (count_values, _export_strings:
    a folder's two components in each spelling, never a bare last component,
    so a generic name no longer makes the pass read most of the export);
    then the folder and root pairs the strings hit are re-checked once per
    source by their bounded form (_recheck), a subset of the strings, so
    nothing is lost between the passes. Two pairs that share a string both
    take its hit. The roots' strings are counted in a pass of their own: a
    root's string is its bare name behind a separator, a generic one
    ("\\temp") stands on a large share of the lines, and the native pass
    reads each line it hits against every string of its call."""
    from tools.tabular import count_values
    by_string: dict[str, list[tuple[str, tuple]]] = {}
    kinds: dict[str, str] = {}
    for v, t in pairs:
        for s, k in _export_strings(t):
            by_string.setdefault(s, []).append((v, t))
            kinds[s] = k
    strings = list(by_string)
    rooted = [s for s in strings if any(t[0] == "root" for _v, t in by_string[s])]
    counts: dict = {}
    for group in ([s for s in strings if s not in rooted], rooted):
        if group:
            counts.update(count_values(str(case_dir), group, [src], kinds).get("counts") or {})
    hit = {s for s in strings if any(((counts.get(s) or {}).get(src) or {}).get(k) for k in ("full", "name"))}
    cands = {p for s in hit for p in by_string[s]}
    kept = _recheck(case_dir, src, {t for _v, t in cands if t[0] != "name"})
    return {p: p in cands and (p[1][0] == "name" or p[1] in kept) for p in pairs}


def _recheck(case_dir, src: str, terms: set) -> set:
    """The folder and root terms a row of ``src`` holds in bounded form
    (_bounded), one count_matches with the terms as alternatives. A count
    that cannot run keeps every term: the prefilter's hit stands, a leave
    is never granted on a count that did not read."""
    if not terms:
        return set()
    from tools.tabular import count_matches
    ordered = sorted(terms)
    path = src if os.path.isabs(src) else os.path.join(str(case_dir), src)
    # count_matches counts every row of every term where one row
    # per term would do; an existence pass if a root that stands on a large
    # share of a large export shows it.
    res = count_matches(path, "|".join(_bounded(t) for t in ordered))
    rows = res.get("terms") or []
    if res.get("error") or len(rows) != len(ordered):
        return set(ordered)
    return {t for t, r in zip(ordered, rows) if r.get("rows")}


# ── scope ────────────────────────────────────────────────────────────────

def _named_hosts(case_dir) -> set[str]:
    """Hosts a current finding or a work item names."""
    from core.claim_graph import is_current_belief, load_graph
    from core.forensic_citation import host_mentioned, known_case_hosts
    hosts = known_case_hosts(case_dir)
    named: set[str] = set()
    from core.evidence_links import case_host_for
    for n in (load_graph(case_dir).get("nodes") or {}).values():
        if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion") and is_current_belief(n):
            if n.get("host"):
                # The host a finding names by an image's file name or a
                # computer name is the case host of that name.
                named.add(str(n["host"]).casefold())
                named.add(case_host_for(case_dir, str(n["host"])).casefold())
            named |= {h.casefold() for h in hosts if host_mentioned(h, str(n.get("statement") or ""))}
    try:
        from core.execution_log import log
        for wi in log.work_items():
            h = str((wi.get("target") or {}).get("host") or "")
            if h:
                named.add(h.casefold())
    except Exception:  # noqa: BLE001
        pass
    # The hosts the brief and the questions put in scope.
    texts = []
    try:
        texts.append((Path(case_dir) / "CASE.md").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass
    try:
        from core.investigation_tasks import load_tasks
        texts += [str(t.get("text") or "") for t in load_tasks(str(case_dir)).get("tasks") or []
                  if isinstance(t, dict)]
    except Exception:  # noqa: BLE001
        pass
    blob = "\n".join(texts)
    named |= {h.casefold() for h in hosts if blob and host_mentioned(h, blob)}
    named.discard("")
    return named


_PROFILES_CACHE: dict[tuple, dict[str, set[str]]] = {}


def _profiles(case_dir) -> dict[str, set[str]]:
    """{host (casefold): profile folder names} from the listing, cached by
    the listing generation (one scan per new listing, not per check)."""
    try:
        from core.contents_index import db_path, listing_generation
        key = (str(db_path(case_dir).resolve()), listing_generation(case_dir))
    except Exception:  # noqa: BLE001
        key = None
    if key is not None and key in _PROFILES_CACHE:
        return _PROFILES_CACHE[key]
    found = _scan_profiles(case_dir)
    if key is not None:
        _PROFILES_CACHE.clear()
        _PROFILES_CACHE[key] = found
    return found


def _scan_profiles(case_dir) -> dict[str, set[str]]:
    con = _index(case_dir)
    if con is None:
        return {}
    out: dict[str, set[str]] = {}
    with closing(con):
        for host, path in con.execute("SELECT host, path FROM entries WHERE origin = 'image' "
                                      "AND host IS NOT NULL AND host != ''"):
            m = _PROFILE_RE.match(str(path))
            if m:
                out.setdefault(str(host).casefold(), set()).add(m.group(1).casefold())
    return out


def _own_accounts(profiles: dict[str, set[str]], host: str) -> set[str]:
    """A host's profile accounts that are not common to the estate (held
    by at most COMMON_SHARE of the listed hosts, plus one)."""
    import math
    limit = max(1, math.ceil(COMMON_SHARE * len(profiles)))
    holders: dict[str, int] = {}
    for names in profiles.values():
        for p in names:
            holders[p] = holders.get(p, 0) + 1
    return {p for p in profiles.get(host, set()) if holders.get(p, 0) <= limit + 1}


def scope_facts(case_dir, item: dict[str, Any]) -> list[str]:
    """The facts the scope and sweep checks read for an item, as lines for
    the triage: whether its host is in scope, the accounts it shares with
    hosts in scope, its accounts in their exports, and the current attacker
    values found in it. The same inputs the checks use, so a model sees
    what a leave will be held to."""
    out: list[str] = []
    host = str(item.get("host") or "")
    named = _named_hosts(case_dir)
    if not host:
        out.append("its host: none the case names (its Evidence Links or its evidence folders)")
    elif host.casefold() in named:
        out.append(f"its host {host} is in scope")
    else:
        profiles = _profiles(case_dir)
        own = _own_accounts(profiles, host.casefold()) if profiles else set()
        shared = sorted({p for other in named for p in own & profiles.get(other, set())})
        out.append(f"accounts its host shares with hosts in scope: {len(shared)}"
                   + (f" ({', '.join(shared[:5])})" if shared else ""))
        exports = [e for h in named for e in _host_exports(case_dir, h)]
        seen: list[str] = []
        if own and exports:
            try:
                from tools.tabular import count_values
                counts = count_values(str(case_dir), sorted(own), exports,
                                      {a: "account" for a in own}).get("counts") or {}
                seen = sorted(a for a, per in counts.items() if any((c or {}).get("full") for c in (per or {}).values()))
            except Exception:  # noqa: BLE001
                seen = []
        out.append(f"its accounts in the exports of hosts in scope: {len(seen)}"
                   + (f" ({', '.join(seen[:5])})" if seen else ""))
    try:
        hits = sweep(case_dir, "item", item, item, attacker_entities(case_dir))
    except Exception:  # noqa: BLE001
        hits = []
    out.append(f"current attacker values found in it: {len(hits)}" + (f" ({'; '.join(hits[:3])})" if hits else ""))
    return out


def _scope_check(case_dir, item: dict[str, Any], ctx: dict[str, Any] | None = None) -> str:
    """"" when the item may be other_scope, else why not. ``ctx``: inputs a
    reopen pass computed once for every unit (named hosts, the accounts the
    named hosts' exports show)."""
    host = str(item.get("host") or "").casefold()
    try:
        from core.evidence_links import case_host_labels
        labels = case_host_labels(case_dir)
    except Exception:  # noqa: BLE001
        labels = []
    if len(labels) == 1:
        # One host is the whole case: nothing of it lies outside the scope.
        return (f"other_scope is for evidence of a host outside the case's scope; {labels[0]} is this case's only "
                "host, so its evidence is in scope (read it, or leave it under the kind that states what it is)")
    if not host:
        return ("the item has no host the case names (its Evidence Links or its evidence folders), so its scope "
                "cannot be checked; read it, or leave it under the kind that states what it is")
    named = (ctx or {}).get("named") if ctx and "named" in ctx else _named_hosts(case_dir)
    if host in named:
        return f"its host {item.get('host')} is named by a current finding or a work item"
    profiles = _profiles(case_dir)
    if profiles:
        own = _own_accounts(profiles, host)
        for other in named:
            shared = own & profiles.get(other, set())
            if shared:
                return f"it shares the account {sorted(shared)[0]} with {other.upper()}, a host in scope"
        if ctx is not None and "accounts_in_exports" in ctx:
            hit = sorted(own & ctx["accounts_in_exports"])
            if hit:
                return f"its account {hit[0]} appears in the exports of a host in scope"
            return ""
        named_exports = [e for h in named for e in _host_exports(case_dir, h)]
        if own and named_exports:
            try:
                from tools.tabular import count_values
                counts = count_values(str(case_dir), sorted(own), named_exports,
                                      {a: "account" for a in own}).get("counts") or {}
                for acct, per in counts.items():
                    if any((c or {}).get("full") for c in (per or {}).values()):
                        return f"its account {acct} appears in the exports of a host in scope"
            except Exception:  # noqa: BLE001
                pass
    return ""


# ── duplicates and readers ───────────────────────────────────────────────

def _duplicate(case_dir, item: dict[str, Any], other: dict[str, Any]) -> str:
    """"" when ``other`` holds the same content, else why not."""
    if not other or other.get("id") == item.get("id"):
        return "duplicate_of names no other item of the case"
    try:
        from core.hash_index import _load
        idx = _load(str(case_dir))
        shas = {sha for sha, rows in idx.items()
                if any(isinstance(r, dict) and r.get("path") == item.get("path") for r in rows)}
        if any(any(isinstance(r, dict) and r.get("path") == other.get("path") for r in idx.get(sha, []))
               for sha in shas):
            return ""
    except Exception:  # noqa: BLE001
        pass
    if item.get("kind") == "image" and other.get("kind") == "image":
        con = _index(case_dir)
        if con is not None:
            with closing(con):
                a, b = (_image_shape(con, x) for x in (item, other))
            if a[0] and a == b:
                return ""
    return "no equal content hash, and the images' volumes and listings differ"


def _image_shape(con, item: dict[str, Any]) -> tuple:
    """(the listed volumes, (entry count, size sum)) of an image: two images
    alike in both hold the same content (_duplicate)."""
    from core.contents_index import _meta_get
    path = item.get("path")
    return (_meta_get(con, f"image:{path}").get("volumes"),
            tuple(con.execute("SELECT COUNT(*), SUM(size) FROM entries WHERE origin = 'image' AND image = ?",
                              (path,)).fetchone()))


def _duplicate_found(case_dir, ledger: dict[str, Any], item: dict[str, Any],
                     ctx: dict[str, Any] | None = None) -> str:
    """The path of another item of the case that holds the same content as
    ``item`` by _duplicate's two tests (an equal content hash; equal volumes
    and listing shapes of two images), else "". The hash index is loaded
    once (``ctx["hash_index"]`` where a label leave loaded it for all its
    hosts); an image's shape is counted once per listing generation, and
    only for an image whose volumes equal this one's."""
    path = item.get("path")
    others = [o for o in (ledger.get("items") or {}).values()
              if isinstance(o, dict) and o.get("path") and o.get("id") != item.get("id")]
    try:
        idx = ctx["hash_index"] if ctx and "hash_index" in ctx else _hash_index(case_dir)
        for rows in idx.values():
            paths = {r.get("path") for r in rows if isinstance(r, dict)}
            if path in paths:
                hit = next((o["path"] for o in others if o["path"] in paths), "")
                if hit:
                    return hit
    except Exception:  # noqa: BLE001
        pass
    images = [o for o in others if o.get("kind") == "image"]
    if item.get("kind") != "image" or not images:
        return ""
    con = _index(case_dir)
    if con is None:
        return ""
    from core.contents_index import _meta_get
    gen = _generation(case_dir)
    with closing(con):
        def shape(x):
            return _memo(("image_shape", str(case_dir), gen, x.get("path")), lambda: _image_shape(con, x))
        mine = shape(item)
        if not mine[0]:
            return ""
        return next((o["path"] for o in images
                     if _meta_get(con, f"image:{o['path']}").get("volumes") == mine[0] and shape(o) == mine), "")


def _hash_index(case_dir) -> dict:
    from core.hash_index import _load
    return _load(str(case_dir))


def unit_format(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """The input format of a unit: an image or memory item's kind, an
    extracted class's key, else the commonest extension of its files."""
    if level == "derived":
        return str(unit.get("label") or "")
    if level == "item" and item.get("kind") in ("image", "memory", "capture", "archive"):
        return str(item["kind"])
    con = _index(case_dir)
    if con is None or item.get("kind") != "image":
        p = str(item.get("path") or "")
        return p.rsplit(".", 1)[-1].lower() if "." in p.rsplit("/", 1)[-1] else ""
    where, args = _entries_where(level, unit, item)
    counts: dict[str, int] = {}
    with closing(con):
        for (name,) in con.execute(f"SELECT name FROM entries WHERE {where}", args):
            ext = str(name).rsplit(".", 1)[-1].lower() if "." in str(name) else ""
            if ext:
                counts[ext] = counts.get(ext, 0) + 1
    return max(counts.items(), key=lambda kv: kv[1])[0] if counts else ""


def _format_declared(fmt: str, heads: dict[str, list[str]] | None = None) -> bool:
    """Whether the reader table declares a format: a label's head, a media
    type an extension names (tools.media_types.EXTENSIONS) or a text
    format. An extension outside all three is unknown, never "no reader"."""
    from core.artifact_value import TEXT_FORMATS
    from tools.media_types import EXTENSIONS
    if not fmt:
        return False
    if heads is None:
        from tools.tool_capabilities import readers_by_format, registered_tool_schemas
        heads = _label_heads(readers_by_format(registered_tool_schemas()))
    return fmt in heads or bool(EXTENSIONS.get(fmt)) or fmt in TEXT_FORMATS


def _label_heads(table: dict[str, list[str]]) -> dict[str, list[str]]:
    """{head: readers} of the reader table's parameter-declared labels: the
    label before its gloss, whole ("evtx" and "evtx (folder)" are the evtx
    readers, "evtx csv" is its own), and its singular, every label of a
    head accumulated (never one overwriting another)."""
    from tools.tool_capabilities import is_media_label
    heads: dict[str, list[str]] = {}
    for label, tools in table.items():
        if is_media_label(label):
            continue
        head = label.split(" (", 1)[0].strip().lower()
        if not head:
            continue
        for key in {head, head.rstrip("s")}:
            heads.setdefault(key, []).extend(tools)
    return heads


def unit_readers(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any],
                 whole: bool = False) -> tuple[list[str], bool]:
    """(readers, known) of a unit. An item: the readers of its format
    (readers_for), of its name (a reader that declares the name,
    tools.tool_capabilities.readers_by_input_name) and, when it is a file
    here, of its content type (the declared readers of what the file is: a
    store under an extension other formats share). A content class of an
    image: per member name, the readers that declare the name, else the
    readers of its extension (the table's labels by their head, the media
    type the extension names, the text tools for a text format); a reader
    that declares names is never reached through a parameter label by an
    extension (it said what it reads: a thumbnail cache's ``.db`` is no
    SQLite store), while a media type it declares reaches it.
    ``known``: every member's format is one the readers declare (a name a
    reader declares, or an extension the table names); a member with an
    extension the table never names, or an extensionless name no reader
    declares, makes the class unknown, and an unknown format is never "no
    reader" nor costed as hard. ``whole``: every member name of the class
    (one SELECT of the distinct names), as a code leave must rest on; else
    the sample the class unit carries, or the first 500 names."""
    if not (level == "class" and item.get("kind") == "image"):
        from tools.tool_capabilities import readers_by_input_name
        fmt = unit_format(case_dir, level, unit, item)      # the class route reads member names, never this
        readers = list(readers_for(fmt))
        if level == "item":
            from tools.media_types import content_type
            from tools.tool_capabilities import readers_of_type
            p = str(item.get("path") or "")
            readers += readers_by_input_name(p)
            # The declared set, as the leave's proof counts readers: installed or not.
            readers += readers_of_type(content_type(str(Path(str(case_dir or ""), p))), installed=False)
        known = fmt in _OPENED_KINDS or bool(readers) or _format_declared(fmt)
        return list(dict.fromkeys(readers)), known
    names = set() if whole else {str(n).lower() for n in (unit.get("names") or [])}
    if not names:
        con = _index(case_dir)
        if con is not None:
            where, args = _entries_where(level, unit, item)
            limit = "" if whole else " LIMIT 500"
            with closing(con):
                names = {str(n).rsplit("/", 1)[-1].lower() for (n,) in
                         con.execute(f"SELECT DISTINCT name FROM entries WHERE {where}{limit}", args)}
    if not names:
        return [], False
    tables = name_tables()
    readers: list[str] = []
    known = True
    for name in sorted(names):
        found, k = readers_for_name(name, tables)
        readers += found
        known = known and k
    return list(dict.fromkeys(readers)), known


def name_tables(tools: list[tuple] | None = None) -> tuple:
    """What the per-name route reads, built once per resolution: ``(tools,
    reader table, label heads, name declarations, declaring readers, text
    readers)``. Empty tables when the registry cannot be read: every name
    is then undeclared, never "no reader"."""
    from tools.tool_capabilities import (
        input_name_declarations,
        readers_by_format,
        registered_tool_schemas,
        text_readers,
    )
    try:
        tools = registered_tool_schemas() if tools is None else tools
        table, decl = readers_by_format(tools), input_name_declarations(tools)
    except Exception:  # noqa: BLE001
        tools, table, decl = [], {}, []
    heads = _label_heads(table)
    declaring = {r for r, _pats in decl}
    text = text_readers(tools) if tools else []
    return tools, table, heads, decl, declaring, text


def readers_for_name(name: str, tables: tuple) -> tuple[list[str], bool]:
    """(readers, known) of one file by its name (a path's last segment,
    normalised as tools.tool_capabilities.readers_by_input_name does): the
    readers that declare the name; else the readers of its extension (the
    table's labels by their head, the media type the extension names, the
    text tools for a text format). A reader that declares names is never
    reached through a parameter label by an extension (one label names
    readers of different stores); the media type it declares reaches it.
    ``known`` false for an extension no channel declares, an extensionless
    name no reader declares, and an extension whose only readers are label
    readers that all declare other names: what such a file is, is not known
    from its name, which is never "no reader"."""
    from core.artifact_value import TEXT_FORMATS
    from tools.media_types import EXTENSIONS
    from tools.tool_capabilities import _media_readers, readers_by_input_name
    tools, table, heads, decl, declaring, text = tables
    base = str(name or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
    by_name = readers_by_input_name(base, decl)
    if by_name:
        return list(by_name), True                  # a name a reader declares
    ext = base.rsplit(".", 1)[-1] if "." in base[1:] else ""
    media = EXTENSIONS.get(ext, "") if ext else ""
    if not ext or not (ext in heads or media or ext in TEXT_FORMATS):
        return [], False                            # no channel declares it
    readers = [r for r in heads.get(ext, []) if r not in declaring]
    if media:
        readers += _media_readers([media], table, tools)
    if ext in TEXT_FORMATS:
        readers += text                             # plain text is read by the text tools
    if heads.get(ext) and not readers and not media and ext not in TEXT_FORMATS:
        return [], False                            # only name-declaring label readers, none of this name
    return readers, True


def readers_for(fmt: str) -> list[str]:
    """The registered readers whose declared input format is ``fmt`` (an
    extension or a kind): by a parameter-declared format's name, and by the
    media type the extension names (tools.tool_capabilities
    .declared_readers_for_extension)."""
    if not fmt:
        return []
    from core.artifact_value import TEXT_FORMATS
    from tools.tool_capabilities import (declared_readers_for_extension, is_media_label, readers_by_format,
                                         registered_tool_schemas, text_readers)
    out = []
    for label, tools in readers_by_format(registered_tool_schemas()).items():
        if is_media_label(label):
            continue
        head = label.split(" (")[0].split()[0].lower()
        if head == fmt or head.rstrip("s") == fmt:
            out += tools
    out += declared_readers_for_extension(fmt)
    if fmt in TEXT_FORMATS:
        out += text_readers()            # plain text is read by the text tools
    return list(dict.fromkeys(out))


def _runnable(readers: list[str]) -> list[str]:
    """The readers a refusal tells the model to call: the ones this host
    runs (tools.tool_capabilities.runnable)."""
    from tools.tool_capabilities import runnable
    return runnable(readers)


# Item kinds Atlas opens itself (filesystem, memory and capture readers):
# "no reader declares the format" never holds for them.
_OPENED_KINDS = {"image": "", "memory": "", "capture": "pcap", "archive": ""}
# The namespaces whose tools open an item of each kind Atlas opens itself
# (the filesystem readers and the image mount tools for an image, the memory framework for a
# memory image, the archive tools for an archive): wiring of the tool
# namespaces, so a strings pass or a parser of another format failing on an
# item never makes it unreadable.
_OPENING_NAMESPACES = {"image": ("tsk", "ewf", "img"), "memory": ("vol",), "archive": ("archive",)}


def _unreadable_readers(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> tuple:
    """(opened, format, readers, known) of a unit, as _unreadable judges it:
    an item Atlas opens itself has its opening format's readers; any other
    unit the readers its format declares."""
    opened = level == "item" and item.get("kind") in _OPENED_KINDS
    if opened:
        fmt = _OPENED_KINDS.get(item.get("kind"), "")
        return True, fmt, readers_for(fmt), True
    fmt = unit_format(case_dir, level, unit, item)
    readers, known = unit_readers(case_dir, level, unit, item)
    return False, fmt, readers, known


def _unreadable_who(here: list[str], item: dict[str, Any]) -> str:
    """Who makes the failed calls an unreadable leave cites."""
    return (f"readers that take it ({', '.join(here[:6])})" if here else
            f"tools that open it ({', '.join(_OPENING_NAMESPACES.get(item.get('kind'), ()))})")


def _unreadable_act(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """What an unreadable leave of the unit takes, by _unreadable's tests:
    two failed calls and who makes them; "" when the kind cannot hold for it
    (a known format no reader declares is code's no_reader, an unknown one
    names no reader to lack, and with no reader of it runnable here no read
    of it can fail)."""
    opened, fmt, readers, _known = _unreadable_readers(case_dir, level, unit, item)
    if not readers and not opened:
        return ""
    try:
        here = _runnable(readers)
    except Exception:  # noqa: BLE001
        here = list(readers)
    if readers and not here:
        return ""
    return (f"after two failed calls on this {fmt or item.get('kind') or 'unit'} by {_unreadable_who(here, item)}: "
            "cite those calls as proof")


def _unreadable(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any], proof: list[int],
                by_code: bool = False) -> str:
    opened, fmt, readers, known = _unreadable_readers(case_dir, level, unit, item)
    if not readers and not opened:
        if not known:
            # An unknown format says nothing about readers: the clause
            # that no reader declares it never holds for it.
            return ("the format of this unit is not known (its files carry no extension a reader declares), so "
                    "no reader can be said to lack; read it, or cite two failed reads of it")
        if not by_code:
            # A known format no reader declares is code's fact (no_reader,
            # set by the credit pass), never a model's unreadable leave.
            return ("no registered reader declares its format: Atlas records that itself as no_reader; cite two "
                    "failed reads of it for unreadable, or leave it to the code")
        return ""                                       # no registered reader declares the format
    from core.coverage_ledger import _TABLE_TOOLS, _entry_tool, failed_read_attempt
    from core.execution_log import log
    by = log.index().by_call_id or {}
    failed = set()
    cannot_run = 0                                      # cited calls of a reader the host cannot run
    for cid in proof:
        e = by.get(int(cid))
        if isinstance(e, dict) and e.get("type") == "tool_call" and e.get("failure_class") == "reader_cannot_run":
            cannot_run += 1
        # A call a gate refused, one with invalid arguments, an expected
        # nonzero exit or a host fault tried nothing: it is no failed read.
        if not isinstance(e, dict) or e.get("type") != "tool_call" or not failed_read_attempt(e):
            continue
        tool = (str(e.get("cmd") or "").removeprefix("<py>:").split() or [""])[0]
        dotted = {tool, tool.replace("_", ".", 1)}
        # The tool that opens an item Atlas opens itself is the entry's own
        # (_entry_tool): a program's record starts with the program
        # (``fsstat -o N <image>``) and names its tool beside it, so the
        # first word alone would not count the call a refusal asks for. A
        # partition-table answer opens no filesystem: its failure ("no
        # table") is a single volume's normal state, never a failed open.
        named = _entry_tool(e)
        takes = (dotted & set(readers) or any(tool.endswith(r.split(".", 1)[-1]) for r in readers)
                 or (opened and not readers and named not in _TABLE_TOOLS
                     and any(n.replace(".", "_").split("_", 1)[0] in _OPENING_NAMESPACES.get(item.get("kind"), ())
                             for n in (named, tool))))
        if takes:
            if str(item.get("path") or "").rsplit("/", 1)[-1] in str(e.get("cmd") or "") + str(e.get("args") or ""):
                failed.add(int(cid))
    if len(failed) >= 2:
        if level == "item" and item.get("kind") == "image":
            # Unreadable is a verdict on the whole image, as blocked is: the
            # block verb's volume test, over the trace's read attempts on
            # the image, with the leave's own test of a failed read.
            from core.coverage_ledger import unasked_volumes
            return unasked_volumes(
                case_dir, [str(item.get("path") or ""), *(item.get("segments") or [])],
                "unreadable says the image cannot be read: when every listed volume fails, leave it as "
                "unreadable with two of those failed calls as proof.", failed_read_attempt)
        return ""
    # The text names the readers that run here; the proof above was judged
    # against every declared reader (a failed call is what it was when it
    # was made). A cited call of a reader the host cannot run is told apart:
    # it is the host's fact and no failed read of the file.
    try:
        here = _runnable(readers)
    except Exception:  # noqa: BLE001
        here = list(readers)
    what = fmt or item.get("kind") or "unit"
    held = f"the proof holds {len(failed)}" + (
        f" ({cannot_run} cited call(s) are a reader that cannot run on this host, which is no failed read of "
        "the file)" if cannot_run else "")
    if readers and not here:
        return (f"unreadable needs two failed calls on this {what} by readers that take it, and none of them can "
                f"run on this host ({', '.join(readers[:6])}: not installed or unable to run here); read it with "
                "a tool that runs here, or leave it as unlikely_to_help on an observation from a read on its "
                f"host; {held}")
    return f"unreadable needs two failed calls on this {what} by {_unreadable_who(here, item)}; {held}"


# ── the check ────────────────────────────────────────────────────────────

# The one kind an extracted class is left by, and the proof form, told to a
# model that named another kind (empty files and failed readers are code
# facts the block shows by itself).
_DERIVED_ONE_KIND = ("{ref} is an extracted class and is left only as unlikely_to_help: an observation from a "
                     "successful read of this output (a file under {folder}) or of its source {source} whose rows "
                     "show a file of the class; name that file in the reason and cite the read's call number as "
                     "proof; empty files and failed readers are stated by code")


def _name_the_class(case_dir, ref: str, unit: dict[str, Any]) -> str:
    """The refusal of an extracted address whose class its folder does not
    hold: the folder's open classes in the address form (as
    handle_candidates offers the labels a handle may mean)."""
    from core.coverage_ledger import extracted_outputs
    folder = str(unit.get("path") or "")
    out = next((o for o in extracted_outputs(case_dir) if o["path"] == folder), None)
    names = [f"{folder} ({cls})" for cls in (out["open"] if out else [])[:6]]
    if not names:
        return f"{ref!r} names no class of {folder}, and it has no open class to leave"
    return (f"{ref!r} names no class of {folder}; name the class: {', '.join(names)}, or {folder} alone for "
            "every open class")


def _kind_why(case_dir, ledger: dict[str, Any], level: str, unit: dict[str, Any], item: dict[str, Any],
              kind: str, reason: str, proof: list, ctx: dict[str, Any] | None = None,
              by_code: bool = False) -> str:
    """Why ``unit`` cannot be left by ``kind`` (check_leave's test of the
    kind itself, after the reason and the sweep), "" when it can."""
    why = ""
    if kind == "unlikely_to_help":
        why = _unlikely_to_help(case_dir, level, unit, item, reason, proof)
    elif kind == "no_reader":
        readers, known = unit_readers(case_dir, level, unit, item, whole=True)
        if readers:
            why = f"registered readers declare its format ({', '.join(readers[:4])})"
        elif not known:
            why = "no reader declares a format for all of its files"
    elif kind == "empty":
        why = _empty(case_dir, level, unit, item)
    elif kind == "outside_window":
        if item.get("kind") == "memory":
            why = "a memory image holds what ran when it was taken and is never outside the window"
        else:
            start = (ctx or {}).get("window") if ctx and "window" in ctx else window_start(case_dir)
            end = data_end(case_dir, level, unit, item)
            if not start:
                why = "no belief or brief states when the incident started"
            elif not end:
                why = "when this unit's data ends is not known"
            elif end >= start:
                why = f"its data runs to {end}, after the window's earliest start {start}"
    elif kind == "other_scope":
        why = _scope_check(case_dir, item, ctx)
    elif kind == "duplicate_of":
        other = find_unit(ledger, str(proof[0]) if proof else "")[1] or {}
        why = _duplicate(case_dir, item, other)
    elif kind == "unreadable":
        why = _unreadable(case_dir, level, unit, item, proof_call_ids(proof)[0], by_code=by_code)
    elif kind == "unrelated_content":
        own = _classes_of(ledger, level, unit)
        parsed = [c["label"] for c in own if unit_readers(case_dir, "class", c, item)[0]]
        if not own:
            why = "it has no content classes, so nothing shows its content is unrelated"
        elif item.get("kind") == "memory":
            why = "the memory readers parse the structures a memory image holds"
        elif parsed:
            why = f"registered readers parse its classes ({', '.join(parsed[:4])})"
    return why


@_one_walk()
def check_leave(case_dir: str | os.PathLike, ledger: dict[str, Any], ref: str, kind: str, reason: str,
                proof: list | None = None, ignore_entities: frozenset | set = frozenset(),
                ctx: dict[str, Any] | None = None, by_code: bool = False) -> dict[str, Any]:
    """{"ok": True, "note"} when the unit may be left by ``kind`` with this
    proof, else {"ok": False, "error"}. ``proof``: call ids, or for
    duplicate_of the other item's path. ``by_code``: the leave is a code
    fact (CODE_KINDS are only accepted so). An unreadable unit is left even
    where the sweep hits: the hit goes into the note for a person."""
    level, unit = find_unit(ledger, ref, case_dir)
    if unit is None:
        return {"ok": False, "error": f"{ref!r} is no evidence item or class of this case"}
    if level == "derived_item":
        return {"ok": False, "error": f"name the class: {unit.get('path')} (<class>)"}
    if level == "derived_none":
        return {"ok": False, "error": _name_the_class(case_dir, ref, unit)}
    if level == "derived" and kind != "unlikely_to_help":
        return {"ok": False, "error": _DERIVED_ONE_KIND.format(ref=ref, folder=unit.get("path"),
                                                                 source=unit.get("source_rel") or "its source")}
    if not kind:
        return {"ok": False, "error": EMPTY_KIND}
    if kind not in KINDS:
        return {"ok": False, "error": (f"a unit is left by one of {', '.join(k for k in KINDS if k not in CODE_KINDS)}; "
                                       f"{kind!r} is not one")}
    if kind in CODE_KINDS and not by_code:
        return {"ok": False, "error": f"{kind!r} is a fact code states from the evidence, never a stated reason"}
    bad = non_reason(ledger, unit, reason)
    if bad:
        return {"ok": False, "error": bad}
    if not by_code and _forbidden_ground(kind, reason):
        # A question being answered is never why evidence cannot help,
        # whatever kind the leave names.
        return {"ok": False, "error": (f"{ref} cannot be left as {kind}: the reason rests on a question or a report, "
                                       "which is never why evidence cannot help; state what this evidence is (its "
                                       "host, its window, a read of it) under the kind that fits")}
    item = _item_of(ledger, level, unit)
    proof = list(proof or [])
    # The attacker set once per pass where a pass hands it in (ctx), else
    # the case's current one.
    entities = ctx["attacker"] if ctx and "attacker" in ctx else attacker_entities(case_dir)
    hits = sweep(case_dir, level, unit, item, [e for e in entities if e not in ignore_entities])
    if hits and kind != "unreadable":
        return {"ok": False, "error": ("the sweep finds a current attacker entity here: " + "; ".join(hits[:3])
                                       + "; read it")}
    why = _kind_why(case_dir, ledger, level, unit, item, kind, reason, proof, ctx, by_code)
    if why:
        return {"ok": False, "error": f"{ref} cannot be left as {kind}: {why}"}
    note = SWEEP_BLIND if kind in ("other_scope", "outside_window") else ""
    if hits:
        # An unreadable unit cannot be decided by the model: it is left,
        # and what its listing holds is written where a person reads it.
        note = "its listing holds " + "; ".join(hits[:3]) + ": a person must look"
    return {"ok": True, "level": level, "id": unit["id"], "note": note}


def non_reason(ledger: dict[str, Any], unit: dict[str, Any], reason: str) -> str:
    """Why ``reason`` is no reason: empty, shorter than MIN_REASON_CHARS, or
    a non-answer (NON_REASONS). "" when it may be stored. The same words on
    another host are not refused here: each host's leave rests on that
    host's own proof read (_unlikely_to_help), which is the check that
    tells an observation from a paste."""
    text = " ".join(str(reason or "").split())
    folded = text.casefold().strip(" .!")
    if not folded:
        return "a leave needs a reason in words beside its kind"
    if folded in NON_REASONS or len(text) < MIN_REASON_CHARS:
        return (f"a leave needs a reason of at least {MIN_REASON_CHARS} characters saying why this evidence "
                "cannot help; a word such as 'not needed' or 'n/a' is no reason")
    return ""


_TASK_REF_RE = re.compile(r"(?i)\btask-\d{4}(?:/[ps]\d+)?\b")
# The forms a model writes a call id in: the number alone, or behind a
# "call" word (with "id"), a "#" or a "c", joined by a space, a dash or an
# underscore ("5", "call 5", "call-5", "call_5", "#5", "c5", "call id 5");
# the "c" form takes no leading zero, since "C0010" is a belief id's shape.
# A lexical shape, universal, never a case's.
_PROOF_ID_RE = re.compile(r"(?i)^(?:(?:#|call(?:[ _-]?id)?)?[ _-]*(\d+)|c[ _-]*([1-9]\d*))$")
_BELIEF_ID_RE = re.compile(r"(?i)^c0\d+$")
# Atlas's own hint writes "call 5 (misc_evtx_filter)": every parenthesised
# part is dropped before matching; one string may cite several ids,
# joined by commas or "and".
_PROOF_TAIL_RE = re.compile(r"\s*\([^)]*\)")
_PROOF_SPLIT_RE = re.compile(r"(?i)\s*,\s*|\s+and\s+")


def proof_call_ids(proof: list | None) -> tuple[list[int], list[str]]:
    """(the call ids a proof cites, the tokens that are no call id): a
    number as such, or a string in one of the forms _PROOF_ID_RE names,
    its parenthesised parts and trailing punctuation dropped, several per
    string when joined by commas or "and"."""
    ids: list[int] = []
    bad: list[str] = []
    for p in proof or []:
        if isinstance(p, bool):
            bad.append(str(p))
            continue
        if isinstance(p, int):
            ids.append(int(p))
            continue
        text = _PROOF_TAIL_RE.sub("", str(p)).strip(" ,.;:")
        for tok in (t for t in _PROOF_SPLIT_RE.split(text) if t.strip()) if text else [str(p)]:
            m = _PROOF_ID_RE.match(tok.strip(" ,.;:"))
            if m:
                ids.append(int(m.group(1) or m.group(2)))
            else:
                bad.append(tok)
    return ids, bad


def _proof_token_why(tok: str) -> str:
    """Why a proof token is no call id: a belief id's shape, or no shape."""
    return "is a belief id, not a call number" if _BELIEF_ID_RE.match(tok.strip()) else "is no call number"
# A bare number of up to three digits in a reason is a count or a type code
# ("type 10", "0 logons"), never an investigative handle to trace.
_BARE_NUMBER_RE = re.compile(r"^\d{1,3}$")
# A name that is a date or a clock, as core.entities.names_in writes them:
# the only kind of value the case's own statements may ground.
_TEMPORAL_RE = re.compile(r"^\d{4}-\d{2}-\d{2}|^\d{1,2}:\d{2}")


def _case_statements(case_dir) -> list[str]:
    """The case's own statements of time a leave may restate without a read
    showing them: the brief (CASE.md), the task texts, and the run's
    computed incident window (the starts the current beliefs anchor, the
    earliest stated start). They ground dates and times only: an address,
    an account, a file or a hash the brief names is a value a read must
    show ("no sign of the brief's indicator" rests on a read that looked)."""
    out: list[str] = []
    try:
        from core.investigation_tasks import load_tasks, read_case_markdown
        out.append(read_case_markdown(case_dir))
        for t in load_tasks(case_dir).get("tasks") or []:
            if isinstance(t, dict):
                out.append(str(t.get("text") or ""))
                out += [str(p.get("text") or "") for p in (t.get("parts") or []) if isinstance(p, dict)]
    except Exception:  # noqa: BLE001 - no brief or tasks to read
        pass
    try:
        from core.claim_graph import load_graph
        from core.incident_window import incident_window
        w = incident_window(load_graph(case_dir), case_dir=case_dir)
        out += [t for v in list(w.get("hosts", {}).values()) + list(w.get("accounts", {}).values()) for t, _c in v]
        if w.get("estate"):
            out.append(str(w["estate"][0]))
        out.append(window_start(case_dir))
    except Exception:  # noqa: BLE001 - no beliefs: the brief alone states the window
        pass
    return [s for s in out if s]


def _unlikely_to_help(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any], reason: str,
                      proof: list) -> str:
    """Why an unlikely_to_help leave does not hold. The leave rests on an
    observation: the reason names a fact seen in a read on the same host
    (never a question being answered, FORBIDDEN_GROUND), the proof cites
    that read (a successful content read on this host; a listing is no
    read), and every value the reason names is grounded: an indicator (an
    address, a domain, an account, a hash, a file name or path) by that
    read's printed rows, its command or its arguments only (the composed
    answer's grounding check, core.entities.unstated), a date or a time
    also by the case's own statements (_case_statements: the brief, the
    task texts, the computed incident window), a host name of the case
    (core.forensic_citation.known_case_hosts) by itself, and a bare number
    under four digits being a count or a type code, not a value; an
    observation of absence names what the rows do not show. A reason with
    no checkable value must name the read's own source. The refusal names
    the missing piece and the qualifying reads on this host, so a small
    model copies one."""
    if _forbidden_ground("unlikely_to_help", reason):
        return ("the reason rests on a question or a report, which is never why evidence cannot help; name "
                "a fact seen in a read of this evidence (for example what a read of one of its own files shows) "
                "and cite that read")
    ids, bad = proof_call_ids(proof)
    host = str(item.get("host") or "").casefold()
    from core.coverage_ledger import _entry_tool, reads_content, resolved_entry
    from core.execution_log import log
    by = log.index().by_call_id or {}
    reads: list[dict] = []
    lacking: list[str] = []
    if bad:
        # A token that is no call number: told the form, with a real call
        # number of this host's reads to write.
        example = next(iter(_qualifying_read_ids(case_dir, host, by, 1)), None)
        lacking.append("; ".join(f"{b[:40]!r} {_proof_token_why(b)}" for b in bad[:3])
                       + f" (proof ids are call numbers, write {example[0] if example else 'the call number'})")
    for cid in ids:
        e = by.get(cid) or by.get(str(cid))
        if not isinstance(e, dict) or e.get("type") != "tool_call":
            lacking.append(f"call {cid} is not in this run's trace")
            continue
        e = resolved_entry(case_dir, e)
        if e is None or e.get("success") is not True or not reads_content(_entry_tool(e)):
            lacking.append(f"call {cid} is no successful content read")
            continue
        if level == "derived":
            # An extracted output's own read carries no host token: a read
            # in its scope (a file under the folder, its source, an output
            # made from either) or on its host proves a leave of it.
            where = _call_host(case_dir, e)
            if not _reads_derived_scope(case_dir, e, item) and not (host and where == host):
                lacking.append(f"call {cid} read another host's evidence" if where and host and where != host else
                               f"call {cid} read neither this output (a file under {item.get('path')}) nor its "
                               f"source {item.get('source_rel') or ''}".rstrip())
                continue
        elif host:
            where = _call_host(case_dir, e)
            if where != host:
                # A read whose paths name no host of the case (or two) is no
                # host's own read: it proves a leave on none.
                lacking.append(f"call {cid} read another host's evidence" if where else
                               f"call {cid} names no host of the case in its paths (or two), so it is no read "
                               f"of {item.get('host')}'s own evidence")
                continue
        reads.append(e)
    if not reads:
        hint = _qualifying_reads(case_dir, host, by, item=item if level == "derived" else None)
        if level == "derived":
            return ("proof must cite a successful content read of this output or its source that shows the "
                    "observation (" + ("; ".join(lacking[:4]) if lacking else "none cited") + ")"
                    + (f"; reads of it: {hint}" if hint else ""))
        return ("proof must cite a successful content read on this host that shows the observation ("
                + ("; ".join(lacking[:4]) if lacking else "none cited") + ")"
                + (f"; reads on this host: {hint}" if hint else ""))
    # The reason's names against the proof reads' printed rows, the call's
    # command line and its arguments (a filter with no match states what
    # it looked for in its request, not in its rows).
    from core.entities import NamePool, names_in, unstated
    texts = _shown_texts(reads)
    try:
        from core.answer_synthesis import case_name_lexicon
        from core.claim_graph import load_graph
        from core.coverage_ledger import _once
        # One build per leave call: a folder or label leave checks each of
        # its classes or hosts in turn under the store lock, and every build
        # reads all the Brain's notes. A leave writes neither the beliefs
        # nor the Brain, so the call's first build is every check's.
        lex = _once(("lexicon", str(Path(case_dir).resolve())),
                    lambda: case_name_lexicon(load_graph(case_dir)))
    except Exception:  # noqa: BLE001
        lex = frozenset()
    try:
        from core.forensic_citation import known_case_hosts
        hosts = {h.casefold() for h in known_case_hosts(case_dir)}
    except Exception:  # noqa: BLE001
        hosts = set()
    if host:
        hosts.add(host)
    lex = frozenset(lex) | hosts                    # a host name stays one name, never its pieces
    reads_pool = NamePool.from_texts(texts)
    case_pool = NamePool.from_texts(_case_statements(case_dir))
    missing = []
    for m in unstated(str(reason or ""), reads_pool, lex):
        value = m.split("=")[-1]
        if _BARE_NUMBER_RE.fullmatch(value) or value.casefold() in hosts:
            continue                                # a count or a type code; a host of the case
        if _TEMPORAL_RE.match(value) and case_pool.covers(m):
            continue                                # a date or a time the case states
        missing.append(m)
    if missing:
        return ("the reason names " + ", ".join(m.split("=")[-1] for m in missing[:6])
                + ", which the cited reads' rows, command and arguments do not show (a date or a time may also "
                "stand in the brief, the task texts or the incident window; a host of the case stands by itself); "
                "name what the read showed, or cite the read that shows these")
    # The observation is about this unit: the cited reads read it (the
    # item itself; of a class, every member file, by identity, through a
    # folder a reader of its format was pointed at or through a parser
    # output made from them), or the reason names files of it that those
    # reads show (_class_coverage). A read of another class shows what that
    # class holds, never what this one would; a read of some of a class's
    # files says nothing about the rest, which stay what the read credit
    # calls them (partial, their planned reads due). An extracted class is
    # held to its own read credit, which one read file of its content
    # closes (core.coverage_ledger._covering): one such file covered leaves
    # it, so the leave never asks more than the read it stands for.
    if level == "item" or str(item.get("kind") or "") == "memory":
        if _observes_unit(case_dir, level, unit, item, reads, reason) is False:
            return _none_read(level, _unit_handles(case_dir, level, unit, item))
    else:
        cov = _class_coverage(case_dir, unit, item, reads, reason)
        if cov is not None:
            covered, members = cov
            uncovered = [row for row in members["rows"] if row[0] not in covered]
            if level == "derived":
                covering = _derived_covering(case_dir, unit, item)
                if not any(("file", rel) in covered for rel in covering):
                    wiring = [row[1] for row in members["rows"] if row[0] in covered]
                    return (_wiring_only(wiring, covering[:2]) if wiring
                            else _none_read("class", covering[:2], by_name=True))
            elif uncovered and len(members["rows"]) > 1:
                return _part_read(members, uncovered, case_dir, item)
            elif uncovered:
                return _none_read("class", _unit_handles(case_dir, level, unit, item), by_name=True)
    if not names_in(str(reason or ""), lex):
        # A reason with no checkable value rests on the read it cites: it
        # names that read's source (a file name its call carries).
        sources = _read_sources(reads)
        low = str(reason or "").casefold()
        if sources and not any(src.casefold() in low for src in sources):
            return ("the reason names no value the cited reads show, so it must name the read's source it rests "
                    "on (" + ", ".join(sources[:4]) + ") and say what that source showed")
    return ""


def _class_members(case_dir, unit: dict[str, Any], item: dict[str, Any]) -> dict[str, Any] | None:
    """A class's members by the rule its read credit uses
    (core.evidence_disposition): an image's live entries of the label (the
    index's class column, the empty mark aside, or the label's format
    suffixes), or a collected tree's, a loose file's or an extracted
    output's member files, as {"ids": identities, "names": case-folded file
    names, "paths": case-folded paths inside the image (empty for case
    files), "rows": ((id, name, path, handle), ...) as listed, the handle
    the form a reader takes (<image>::<path>, a case path)}. None for a
    kind with no member files (a memory structure)."""
    label = str(unit.get("label") or "")
    kind = str(item.get("kind") or "")
    if kind == "image":
        con = _index(case_dir)
        if con is None:
            return None
        from core.contents_index import _multi_volume, handle_for
        from core.evidence_disposition import class_member_where
        clause, more = class_member_where(label)
        # Live entries only, as the class's file count and its read credit
        # count them (class_member_where leaves liveness to the caller).
        where = "origin = 'image' AND image = ? AND is_dir = 0 AND deleted = 0 AND version_of IS NULL AND " + clause
        image = str(item.get("path") or "")
        with closing(con):
            multi = image in _multi_volume(con)
            rows = con.execute(f"SELECT id, name, path, volume FROM entries WHERE {where}",
                               [image, *more]).fetchall()
        return _members([(("entry", int(r[0])), str(r[1] or ""), str(r[2] or "").replace("\\", "/").strip("/"),
                          handle_for(image, int(r[3] or 0), str(r[2] or ""), multi)) for r in rows], inner=True)
    if kind in ("tree", "file"):
        from core.evidence_disposition import _tree_members
        from core.evidence_profile import ensure_evidence_profile
        files = ensure_evidence_profile(str(case_dir)).get("files") or []
        members = [rel for rel, _e in _tree_members(item, files).get(label) or []]
    elif kind == "derived":
        # An extracted class's members are the folder's files of its class
        # (core.coverage_ledger.derived_members), by their case paths.
        from core.coverage_ledger import derived_members
        members = [rel for _f, rel in derived_members(case_dir, str(item.get("path") or "")).get(label) or []]
    else:
        return None
    return _members([(("file", rel), rel.rsplit("/", 1)[-1], rel, rel) for rel in members])


def _members(rows: list[tuple], inner: bool = False) -> dict[str, Any]:
    return {"ids": frozenset(r[0] for r in rows),
            "names": frozenset(r[1].casefold() for r in rows if r[1]),
            "paths": frozenset(r[2].casefold() for r in rows) if inner else frozenset(),
            "rows": tuple(rows)}


def _entry_paths(case_dir, entry: dict) -> set[str]:
    """The case-relative, case-folded path tokens of a call's command and
    arguments, a folder without its closing slash: "dir/" and the "dir/"
    a glob below it is cut to are the folder "dir", as a member listing
    and the provenance ledger spell it."""
    from core.coverage_ledger import _blob_paths, _norm_rel
    paths = set(_blob_paths(str(entry.get("cmd") or "")))
    args = entry.get("args")
    if isinstance(args, str):
        paths |= set(_blob_paths(args))
    elif isinstance(args, dict):
        for v in args.values():
            if isinstance(v, str):
                paths |= set(_blob_paths(v))
    return {_norm_rel(p).rstrip("/").casefold() for p in paths} - {""}


def _reads_derived_scope(case_dir, entry: dict, item: dict[str, Any], depth: int = 0,
                         own: frozenset | None = None) -> bool:
    """Whether a call read in an extracted output's scope: a path at or
    under its folder, its source, or (one level, through the provenance
    ledger, as _members_read) a file made by a call that read one of
    those (a parsed export of the same capture). Paths compare case-relative
    and case-folded, absolute ones cut to the case. ``own`` (the output's
    member files as its classes list them, case-folded): given, a path
    under the folder counts only when it is one of them or a folder that
    holds one. A file below an output registered inside this one is that
    output's (core.coverage_ledger._owner_dir): a read of it is a read of
    that output and counts for this one by neither route. The proof check
    passes none, so a cited read of such a file reaches the member check,
    whose refusal names a file of this class; a refusal's list of reads to
    cite passes it, so it names no call that check would refuse outright."""
    folder = str(item.get("path") or "").casefold()
    source = str(item.get("source_rel") or "").casefold()
    paths = _entry_paths(case_dir, entry)
    if own is not None:
        paths = {p for p in paths if not p.startswith(folder + "/") or p in own
                 or any(f.startswith(p + "/") for f in own)}
    if any(p == folder or p.startswith(folder + "/") or (source and p == source) for p in paths):
        return True
    if depth:
        return False
    try:
        from core.execution_log import log
        from core.provenance import load_ledger
        ledger = load_ledger(str(case_dir))
        by = log.index().by_call_id or {}
    except Exception:  # noqa: BLE001
        return False
    folded = {str(k).casefold(): v for k, v in ledger.items()}
    for p in paths:
        producer = by.get((folded.get(p) or {}).get("call"))
        if isinstance(producer, dict) and _reads_derived_scope(case_dir, producer, item, depth + 1, own):
            return True
    return False


_NAME_TOKEN_RE = re.compile(r"[^\s,;()\[\]{}\"'`]+")


def _folder_readers():
    """A lookup of a file name's registered readers, keyed as the tool list
    spells them with the reader table's own spelling as the value, and
    whether a reader declares its format (readers_for_name); the tables are
    built on first use and each name resolved once. The one reader test of
    a folder call: what it credits (_members_read) and what a refusal
    advises (_many_reader)."""
    from core.coverage_ledger import listed_tool_name
    tables: list = []

    @functools.lru_cache(maxsize=None)
    def of(name: str) -> tuple[dict[str, str], bool]:
        if not tables:
            tables.append(name_tables())
        readers, known = readers_for_name(name, tables[0])
        return {listed_tool_name(r): r for r in readers}, known
    return of


def _members_read(case_dir, entry: dict, item: dict[str, Any], members: dict[str, Any],
                  depth: int = 0, readers_of=None) -> frozenset:
    """The members of the class one proof call read, the four rules
    unioned: by identity (a file it read, one its parser reported
    processing, an inner path it named); through a folder it was pointed
    at (the folder's index entries, an image folder by the inner path, a
    case folder by the case path: a reader that stamps nothing, or a stamp
    the bound cut, still read the folder whole), for the members the call's
    tool is a registered reader of (``readers_of``, _folder_readers) or
    whose format no reader declares: a parser pointed at a folder reads its
    own format there, never the files beside them, and the read credit
    counts no file through a folder at all; through a parser output it
    read (the members whose rows the export holds, by the contents index's
    sources, and the members the output's producing call read, one level:
    a filtered parse's export holds rows of some of the files it parsed).
    A cited call of a tool that rewrites its input for another reader
    (meta ``rewrites_input``: replayed hives) read no member: it showed no
    content; a reader of its output reads them through it as its producer."""
    from core.coverage_ledger import listed_tool_name
    from core.evidence_identity import Resolver, _entry_tool, call_reads
    from tools.tool_capabilities import tool_declares
    if not depth and tool_declares(_entry_tool(entry), "rewrites_input"):
        return frozenset()
    r = call_reads(case_dir, entry)
    got = r["content"] | r["processed"]
    ids = members["ids"]
    covered = set(ids & got)
    image = str(item.get("path") or "")
    inners = [x[2].strip("/").casefold() for x in got | r["listed"]
              if len(x) == 3 and x[0] == "inner" and x[1] == image]
    if members["paths"] and r["folders"]:
        with Resolver(case_dir) as res:
            for folder in r["folders"]:
                hit = res.by_readable_form(folder)
                if hit and hit[0] == image:
                    inners.append(str(hit[1] or "").replace("\\", "/").strip("/").casefold())
    inners = [i for i in inners if i]
    folders = {f.replace("\\", "/").strip("/").casefold() for f in r["folders"]}
    readers_of = readers_of or _folder_readers()
    tool = listed_tool_name(_entry_tool(entry))
    for mid, name, path, _handle in members["rows"]:
        if mid in covered:
            continue
        p = path.casefold()
        if p and mid[0] == "entry" and p in inners:
            covered.add(mid)                        # the file itself, by the inner path the call named
            continue
        under = inners if mid[0] == "entry" else folders
        if mid in r["folder"] or (p and any(p.startswith(f + "/") for f in under)):
            readers, known = readers_of(name)
            if not known or tool in readers:
                covered.add(mid)
    files = [x[1] for x in got if len(x) == 2 and x[0] == "file"]
    if not files:
        return frozenset(covered)
    con = _index(case_dir)
    if con is not None:
        with closing(con):
            covered |= ids & {("entry", int(row[0])) for f in files for row in con.execute(
                "SELECT entry_id FROM sources WHERE export = ? AND entry_id IS NOT NULL", (f,))}
    if depth:
        return frozenset(covered)
    try:
        from core.execution_log import log
        from core.provenance import load_ledger
        ledger = load_ledger(str(case_dir))
        by = log.index().by_call_id or {}
    except Exception:  # noqa: BLE001
        return frozenset(covered)
    for f in files:
        producer = by.get((ledger.get(f) or {}).get("call"))
        if isinstance(producer, dict):
            covered |= _members_read(case_dir, producer, item, members, depth + 1, readers_of)
    return frozenset(covered)


def _class_coverage(case_dir, unit: dict[str, Any], item: dict[str, Any], reads: list[dict],
                    reason: str) -> tuple[frozenset, dict[str, Any]] | None:
    """(the member ids the proof reads and the reason cover, the members)
    of a class; None when its members cannot be told (no index, a kind
    without files): the leave then stands on its other checks. A read
    covers what _members_read gives. Beyond that the reason selects and
    the reads prove: a member whose name is a word of the reason is covered
    when the cited reads' printed rows or a count's tables show it
    (_rows_and_tables, _stands_in), by its name
    when that name is one member's alone and has an extension, else by its
    path (members sharing a name, one profile's hive among many; a name
    without an extension, which is a plain word in any prose), a file in a
    volume's root never. What the model typed proves nothing: a name or a
    path in the reason, or in a call's command or arguments (a search
    pattern, a filter, an output name), is no read; the file a call was
    pointed at is covered by identity above."""
    members = _class_members(case_dir, unit, item)
    if members is None or not members["ids"]:
        return None
    readers_of = _folder_readers()
    covered: set = set()
    for e in reads:
        covered |= _members_read(case_dir, e, item, members, readers_of=readers_of)
    words = {w.strip(".:").replace("\\", "/").rsplit("/", 1)[-1].casefold()
             for w in _NAME_TOKEN_RE.findall(str(reason or ""))}
    by_name: dict[str, list[tuple]] = {}
    count: dict[str, int] = {}
    for row in members["rows"]:
        low = row[1].casefold()
        count[low] = count.get(low, 0) + 1
        if low and row[0] not in covered:
            by_name.setdefault(low, []).append(row)
    shown = None
    for name in words & by_name.keys():
        if shown is None:
            shown = _PATH_SEP_RE.sub("/", "\n".join(_rows_and_tables(e) for e in reads)).casefold()
        if count[name] == 1 and "." in name.strip("."):
            if _stands_in(name, shown):
                covered.add(by_name[name][0][0])
            continue
        covered |= {row[0] for row in by_name[name] if "/" in row[2] and _stands_in(row[2].casefold(), shown)}
    return frozenset(covered), members


def _shown_texts(reads: list[dict]) -> list[str]:
    """What the proof reads show for grounding the reason's values: each
    call's printed rows, its command line and its arguments (a filter with
    no match states what it looked for in its request, not in its rows).
    Never what covers a class member: _class_coverage reads the rows only."""
    import json as _json
    texts: list[str] = []
    for e in reads:
        args = e.get("args")
        texts += [_rows_and_tables(e), str(e.get("cmd") or ""),
                  args if isinstance(args, str) else _json.dumps(args, ensure_ascii=False, default=str) if args else ""]
    return texts


def _rows_and_tables(e: dict) -> str:
    """A call's printed rows (core.indicators.rows_text) and the tables a
    count read (core.work_order.counted_sources of its result_meta): a
    count's rows are its groups only (core.indicators._count_groups), the
    tables it counted are a fact of its result, not of its rows."""
    from core.indicators import rows_text
    from core.work_order import counted_sources
    return "\n".join([rows_text(e), *counted_sources(e.get("result_meta"))[0]])


def _stands_in(value: str, text: str) -> bool:
    """Whether a case-folded file name or path stands in ``text`` whole,
    not inside a longer name (a.txt in data.txt, notes.txt in
    notes.txt.lnk). A longer path that ends in a member's path
    (a mount prefix, but also an older copy of the same tree) counts; a
    row printing the path in another form (a short name) covers nothing."""
    return value in text and re.search(rf"(?<![\w.$%~-]){re.escape(value)}(?![\w$%~-]|\.\w)", text) is not None


def _observes_unit(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any], reads: list[dict],
                   reason: str) -> bool | None:
    """Whether the proof reads read the unit itself (an item; of a class
    every member, _class_coverage) or the reason names its files; None
    when it cannot be told (no index, an unknown kind): the leave then
    stands on its other checks."""
    from core.evidence_identity import call_reads
    path = str(item.get("path") or "")
    if level == "item":
        for e in reads:
            r = call_reads(case_dir, e)
            if path in r["images"] or any(len(x) == 2 and x[0] == "file" and (x[1] == path or x[1].startswith(path + "/"))
                                          for x in r["content"] | r["processed"]):
                return True
        return False
    if str(item.get("kind") or "") == "memory":
        from core.evidence_disposition import MEMORY_STRUCTURES
        plugins = MEMORY_STRUCTURES.get(str(unit.get("label") or "")) or ()
        if not plugins:
            return None
        name = path.rsplit("/", 1)[-1].casefold()
        for e in reads:
            text = f"{e.get('cmd') or ''} {e.get('args') or ''}".casefold()
            if name in text and any(re.search(rf"(?<![a-z]){p}(?![a-z])", text) for p in plugins):
                return True
        return False
    cov = _class_coverage(case_dir, unit, item, reads, reason)
    if cov is None:
        return None
    covered, members = cov
    return members["ids"] <= covered


def _none_read(level: str, handles: list[str], by_name: bool = False, act: bool = False) -> str:
    """The refusal of a leave whose reads reach no file of the unit.
    ``by_name``: the unit is a class whose member the reason may name
    (_class_coverage): the refusal then says what that route takes, the
    file named and a cited read whose rows show its path (a path shows
    the name too). An item and a memory structure have no such route.
    ``act``: the read alone, for a refusal that cited no read
    (leave_kinds)."""
    return (("" if act else "the cited reads read no file of this " + ("item" if level == "item" else "class")
             + (", and their rows show no file of it the reason names" if by_name else "")
             + ": a finding from another class is no observation about this one; ")
            + "read one of its files" + (f" (for example {', '.join(handles)})" if handles else "")
            + " and say what it shows"
            + (", or name the file of it the observation is about and cite a read whose rows show that file's path"
               if by_name else ""))


def _wiring_only(names: list[str], handles: list[str]) -> str:
    """The refusal of a leave of an extracted class whose reads and reason
    reach only files that are a package's own wiring
    (core.coverage_ledger._package_structure): they say how the package is
    put together, nothing of what the class holds."""
    return ("the cited reads read, or the reason names, only the package's own wiring of this class ("
            + ", ".join(names[:2]) + "), no content of it: read one of its content files (for example "
            + ", ".join(handles) + ") and say what it shows, or name a content file the cited reads' rows show")


# The words of a part-read refusal that name the one-call parse; a
# refusal carrying them gets no second reader list (set_disposition).
_ONE_CALL = "in one call with"


# The characters of a refusal that a label leave keeps per host
# (_set_group); a part-read refusal is composed to fit them.
_WHY_CUT = 300


def _part_read(members: dict[str, Any], uncovered: list[tuple], case_dir=None,
               item: dict[str, Any] | None = None, head: str | None = None) -> str:
    """The refusal of a leave of a class of several files whose reads reach
    some of them or none, in the order the next call needs it: the counts,
    the one-call parse (the folders that hold every unread file,
    _folder_targets, with the reader that covers them, _many_reader) and
    the leave that follows it, the unread files as a reader takes them:
    every one when they fit, so the next call reads them without a listing
    to find them first, else one as an example. The leave is named with
    the parse only: a folder parse leaves the class open (the read credit
    counts no file through a folder), while reads of every file make it
    read, with nothing left to leave. The text fits _WHY_CUT by leaving a
    piece out whole (the full list, then the example, then the leave's
    words, then the parse): a handle cut short is a path that does not
    exist. Beside a parse the read route stands only with a file named: a
    bare "read them" sends the next call to list the class first, where
    the parse needs no listing. A reader whose parse of the folder failed
    in this run (``case_dir`` and ``item`` given: _many_reader) is not
    named again: the text then stands on the read route as it is built
    with no parse, bare when no file fits, which is then the one route
    left. ``head``: the words before the read in place of the counts (""
    for the read alone, leave_kinds)."""
    n, k = len(members["rows"]), len(members["rows"]) - len(uncovered)
    if head is None:
        head = (f"the cited reads cover {k} of {n} files of this class, not the other {n - k}: " if k else
                "the cited reads read no file of this class, and a finding from another class is no observation "
                "about this one: ")
    rest = "read them" if k else f"read its {n} files"
    reader = _many_reader(uncovered, trace=(case_dir, item, members) if case_dir and item else None)
    targets = _folder_targets(uncovered, case_dir, members) if reader else []
    parse = ("parse " + ", then ".join(targets) + (", each " if len(targets) > 1 else " ")
             + f"{_ONE_CALL} {reader}") if targets else ""
    then = " and leave this class on what that shows"
    every = f" ({', '.join(row[3] for row in uncovered)})"
    example = f" (for example {uncovered[0][3]})"
    for p in (parse + then, parse) if parse else ():
        for tail in (", or " + rest + every, ", or " + rest + example, ""):
            if len(head + p + tail) <= _WHY_CUT:
                return head + p + tail
    return head + rest + next((e for e in (every, example) if len(head + rest + e) <= _WHY_CUT), "")


def _folder_targets(uncovered: list[tuple], case_dir=None, members: dict[str, Any] | None = None) -> list[str]:
    """The folders, two at most, that together hold every uncovered member,
    as a reader takes them (<image>::<folder>, a case folder): the members
    grouped by volume and top folder, each group's deepest common folder.
    [] when a member lies in a volume's root or more folders are needed: a
    root is never a target (an image file names no folder to a reader, and
    a parse of a whole volume is no read of one class). Case files share
    their first folder, so a collected tree gives one target, which may be
    the collection's root: the reader named with it reads its own format
    there and nothing beside it, in place. With ``case_dir`` an image
    folder is a target only when its parse reads the class rather than
    copying a tree (_image_folder_bounded): a class spread over profiles
    has the profiles' root as its common folder."""
    import posixpath
    groups: dict[tuple[str, str], list[str]] = {}
    for row in uncovered:
        if "/" not in row[2]:
            return []
        groups.setdefault(_folder_key(row), []).append(row[2])
        if len(groups) > 2:
            return []
    out = []
    for (head, _top), paths in groups.items():
        folder = posixpath.commonpath(paths) if len(paths) > 1 else posixpath.dirname(paths[0])
        target = f"{head}::{folder}" if head else folder
        if head and case_dir and not _image_folder_bounded(case_dir, target, folder, [
                row for row in (members or {}).get("rows") or uncovered
                if row[0][0] == "entry" and str(row[3]).split("::", 1)[0] == head]):
            return []
        out.append(target)
    return out


def _image_folder_bounded(case_dir, target: str, folder: str, kin: list[tuple]) -> bool:
    """Whether a parse of an image folder reads the class (``kin``, its
    entry rows on that volume) rather than a copy of a tree: the folder is
    on a mounted volume (read in place, core.contents_index.resolve), or
    its live files beyond the class's own come to at most one large input
    by the index's sizes (core.input_scale.MAX_FILE_BYTES): tsk.recover
    copies the whole folder of an unmounted volume. False when the index
    cannot say. Sizes the index lacks count as none."""
    from core import contents_index as ci
    from core.input_scale import MAX_FILE_BYTES
    try:
        mounted = bool(ci.resolve(case_dir, target).get("mounted_path"))
    except Exception:  # noqa: BLE001
        mounted = False
    if mounted:
        return True
    own = {int(row[0][1]) for row in kin}
    con = _index(case_dir)
    if con is None or not own:
        return False
    with closing(con):
        at = con.execute("SELECT image, volume FROM entries WHERE id = ?", (next(iter(own)),)).fetchone()
        if at is None:
            return False
        extra = 0
        for eid, size in con.execute(
                "SELECT id, size FROM entries WHERE image = ? AND volume IS ? AND origin = 'image' AND is_dir = 0 "
                "AND deleted = 0 AND version_of IS NULL AND path LIKE ? ESCAPE '\\'",
                (at[0], at[1], ci._like_escape(folder.strip("/")) + "/%")):
            if eid not in own:
                extra += int(size or 0)
                if extra > MAX_FILE_BYTES:
                    return False
    return True


def _folder_key(row: tuple) -> tuple[str, str]:
    """The volume (an image's handle head, "" for a case file) and the top
    folder a member lies in: the members one parse folder holds
    (_folder_targets)."""
    mid, _name, path, handle = row
    return (str(handle).split("::", 1)[0] if mid[0] == "entry" else "", path.split("/", 1)[0])


def _many_reader(uncovered: list[tuple], readers_of=None, trace: tuple | None = None) -> str:
    """The reader a one-call parse names, as the reader table spells it: an
    installed reader that takes a folder or a list of files in one call
    (core.evidence_depth.reader_takes_many) and is a registered reader of
    every uncovered member whose format a reader declares (_folder_readers,
    the test _members_read credits a folder call by), so the advised call
    covers the files the refusal counts, whatever the item's kind and
    however many formats the class holds. With ``trace`` (the case, the
    item, the class's members) never a reader whose parse of those files'
    folder failed in this run (_failed_parses): the next such reader is
    named. "" when no reader is one for all of them, no member's format is
    declared or every such reader failed there."""
    try:
        from core.evidence_depth import reader_takes_many
        from tools.tool_capabilities import _not_installed, is_installed, registered_tool_schemas
        readers_of = readers_of or _folder_readers()
        common: dict[str, str] | None = None
        for name in dict.fromkeys(row[1] for row in uncovered):
            readers, known = readers_of(name)
            if known:
                common = dict(readers) if common is None else {k: v for k, v in common.items() if k in readers}
        if not common:
            return ""
        gone, tools = _not_installed(), registered_tool_schemas()
        able = {k: r for k, r in common.items() if is_installed(r, gone) and reader_takes_many(r, tools)}
        failed = _failed_parses(*trace, uncovered, readers_of, frozenset(able)) if trace and able else ()
        return next((r for k, r in able.items() if k not in failed), "")
    except Exception:  # noqa: BLE001
        return ""


def _failed_parses(case_dir, item: dict[str, Any], members: dict[str, Any], uncovered: list[tuple],
                   readers_of, names: frozenset) -> frozenset:
    """Of the readers ``names`` (as the tool list spells them), those whose
    last call that reached every uncovered member of one parse folder
    (_folder_key: the folder, one above it, or the files themselves) was a
    failed attempt (core.coverage_ledger._failed_attempt: the reader ran
    and failed, a timeout and a reader that cannot run on this host
    included). What a call reached is the credit's own test
    (_members_read), so a failed call counts exactly where its success
    would have covered the folder's files; a failure on one file of
    several, or on another folder, says nothing of the parse. A call a
    gate refused, one with invalid arguments and a stopped one are no
    attempt and change nothing; a later success of the reader on the same
    files clears the failure. A refusal naming such a reader again sends
    the next call into the same failure and comes back word for word."""
    from core.coverage_ledger import _failed_attempt, listed_tool_name, resolved_entry
    from core.evidence_identity import _entry_tool
    from core.execution_log import log
    by = log.index().by_call_id or {}
    groups: dict[tuple[str, str], set] = {}
    for row in uncovered:
        groups.setdefault(_folder_key(row), set()).add(row[0])
    last: dict[tuple, bool] = {}
    for cid in sorted(int(k) for k in by if str(k).isdigit()):
        e = by.get(cid) or by.get(str(cid))
        if not isinstance(e, dict) or e.get("type") != "tool_call":
            continue
        tool = listed_tool_name(_entry_tool(e))
        if tool not in names:
            continue
        e = resolved_entry(case_dir, e)
        if e is None or not (e.get("success") is True or _failed_attempt(e)):
            continue
        reached = _members_read(case_dir, e, item, members, 1, readers_of)
        for key, ids in groups.items():
            if ids <= reached:
                last[tool, key] = e.get("success") is not True
    return frozenset(tool for (tool, _key), bad in last.items() if bad)


def _derived_covering(case_dir, unit: dict[str, Any], item: dict[str, Any]) -> list[str]:
    """The case paths of an extracted class's files any one of which covers
    it, by the read credit's own rule (core.coverage_ledger._covering)."""
    from core.coverage_ledger import derived_members
    rows = derived_members(case_dir, str(item.get("path") or ""), covering=True)
    return [rel for _f, rel in rows.get(str(unit.get("label") or "")) or []]


def _unit_handles(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> list[str]:
    """Two files of the unit to name in a refusal: an item's path, or a
    class's top handles on its own image (image_class_handles)."""
    if level != "class":
        return [str(item.get("path") or "")] if item.get("path") else []
    return image_class_handles(case_dir, unit, item)[0]


def image_class_handles(case_dir, unit: dict[str, Any], item: dict[str, Any], limit: int = 2) -> tuple[list[str], int]:
    """A class's ``limit`` top handles and its file count on its own image,
    where its members and its read credit are counted (_class_members,
    ``image = <item path>``): a file of another image of the same host
    credits nothing on it. ([], 0) for a class that is no image's (limit:
    a collected tree's or a loose file's members get no handle here)."""
    if str(item.get("kind") or "") != "image" or not item.get("path"):
        return [], 0
    try:
        from core.contents_index import class_handles
        return class_handles(case_dir, "", str(unit.get("label") or ""), limit=limit, image=str(item["path"]))
    except Exception:  # noqa: BLE001
        return [], 0


def _read_sources(reads: list[dict]) -> list[str]:
    """The file names a read's command line and arguments carry: the last
    component of each path token, each side of an inner-path separator."""
    import json as _json
    from core.coverage_ledger import _blob_paths
    out: list[str] = []
    for e in reads:
        args = e.get("args")
        blob = str(e.get("cmd") or "") + " " + (args if isinstance(args, str) else
                                                 _json.dumps(args, ensure_ascii=False, default=str) if args else "")
        for p in _blob_paths(blob):
            for part in p.split("::"):
                base = part.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip("\"'")
                if base and base not in out:
                    out.append(base)
    return out


def _qualifying_read_ids(case_dir, host: str, by: dict, limit: int = 4,
                         item: dict[str, Any] | None = None) -> list[tuple[int, str]]:
    """The successful content reads on ``host`` a leave may cite, newest
    first, as (call id, tool); with ``item`` a derived class unit, the reads
    in its scope (_reads_derived_scope) instead, a file under its folder
    counted only when the output owns it (the members its classes list)."""
    from core.coverage_ledger import _entry_tool, derived_members, reads_content
    own = None if item is None else frozenset(
        rel.casefold() for rows in derived_members(case_dir, str(item.get("path") or "")).values()
        for _f, rel in rows)
    out: list[tuple[int, str]] = []
    for cid in sorted((int(k) for k in by if str(k).isdigit()), reverse=True):
        e = by.get(cid) or by.get(str(cid))
        if not isinstance(e, dict) or e.get("type") != "tool_call" or e.get("success") is not True:
            continue
        tool = _entry_tool(e)
        if not reads_content(tool):
            continue
        if item is not None:
            if not _reads_derived_scope(case_dir, e, item, own=own):
                continue
        elif host and _call_host(case_dir, e) != host:
            continue
        out.append((cid, tool))
        if len(out) >= limit:
            break
    return out


def _qualifying_reads(case_dir, host: str, by: dict, limit: int = 4, item: dict[str, Any] | None = None) -> str:
    """_qualifying_read_ids as "call N (tool), ..."."""
    return ", ".join(f"call {cid} ({tool})" for cid, tool in _qualifying_read_ids(case_dir, host, by, limit, item))


def _call_host(case_dir, entry: dict) -> str:
    """The case host a call's paths belong to (the Evidence Links, else the
    host label as a path token), casefolded; "" when its paths name none
    or name two."""
    from core.coverage_ledger import _blob_paths
    from core.evidence_links import host_of_path
    paths = set(_blob_paths(str(entry.get("cmd") or "")))
    args = entry.get("args")
    if isinstance(args, str):
        paths |= set(_blob_paths(args))
    elif isinstance(args, dict):
        for v in args.values():
            if isinstance(v, str):
                paths |= set(_blob_paths(v))
    found = {str(host_of_path(case_dir, p) or "").casefold() for p in paths}
    found.discard("")
    return next(iter(found)) if len(found) == 1 else ""


def _empty(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """Why an empty leave does not hold: a live member of the class does
    not appear empty in the index."""
    if level != "class" or item.get("kind") != "image":
        return "only a content class of an image is left as empty by the index"
    con = _index(case_dir)
    if con is None:
        return "the contents index is not here to say the class's files are empty"
    where, args = _entries_where(level, unit, item)
    with closing(con):
        rows = con.execute(f"SELECT class FROM entries WHERE {where}", args).fetchall()
    if not rows:
        return "the index lists no live file of this class"
    if any(not str(r[0] or "").endswith("(appears empty)") for r in rows):
        return "a live file of this class does not appear empty"
    return ""


# The refusal of a leave that names no kind (check_leave). It names no
# parameter: the tool's model calls it reason_kind, the triage model kind,
# and a person reads it in the report's triage line.
EMPTY_KIND = f"a leave names its kind (one of {', '.join(STATED_KINDS)}); none was given"
# The states of a unit a leave may still change (set_disposition).
_OPEN_STATES = ("pending", "relevant", "parsed")
# What a fact kind states when its check holds (leave_kinds): words that
# hold for every unit it is listed for, so a label's hosts group by them.
_HOLDS = {"outside_window": "holds: its data ends before {start}, the incident window's earliest start",
          "other_scope": "holds: its host is named by no finding or work item and shares no account with a host "
                         "in scope",
          "unrelated_content": "holds: no registered reader parses any of its classes",
          "duplicate_of": "holds: {other} has the same content; proof: [\"{other}\"]"}
_NONE_HOLDS = "none: no kind holds for this {what} without a read of it"


def _read_act(case_dir, ledger: dict[str, Any], level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """The read an unlikely_to_help leave of the unit takes, built as its
    check's refusals build it (_unlikely_to_help): for a class of several
    files the one-call parse or every file (_part_read, none covered), else
    one of its files (_none_read with _unit_handles). An item is left whole
    only when the proof also meets each open class (set_disposition), said
    with their count."""
    memory = str(item.get("kind") or "") == "memory"
    if level == "class" and not memory:
        try:
            members = _class_members(case_dir, unit, item)
        except Exception:  # noqa: BLE001
            members = None
        if members and len(members["rows"]) > 1:
            return _part_read(members, list(members["rows"]), case_dir, item, head="") + "; cite that call as proof"
    act = _none_read(level, _unit_handles(case_dir, level, unit, item), by_name=level == "class" and not memory,
                     act=True) + "; cite that call as proof"
    if level == "item":
        n = sum(1 for c in _classes_of(ledger, "item", unit) if c.get("state") in _OPEN_STATES)
        if n:
            act += (f"; the item is left whole only when the cited reads also reach every file of each of its {n} "
                    "open classes, else leave each class on a read of its own files")
    return act


def leave_kinds(case_dir, ledger: dict[str, Any], level: str, unit: dict[str, Any], item: dict[str, Any],
                ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """What a model can leave a refused unit by, from check_leave's own
    tests: {"kinds_that_hold": {kind: the fact} (or the sentence that none
    does), "kinds_after_a_read": {kind: the read it takes}}. A fact kind
    (outside_window, other_scope, unrelated_content) is listed when its
    check holds for the unit and, for an item, for each open class (an item
    is left only with all of them); duplicate_of when another item holds
    the same content, its path the proof; unlikely_to_help with the read
    its check asks for; unreadable with the failed calls it takes, never for
    a format no reader declares (code's no_reader) or none runs here. While
    the sweep finds a current attacker entity, unreadable alone. ``ctx``: a
    label leave's shared inputs (_reopen_context and the attacker set)."""
    entities = ctx["attacker"] if ctx and "attacker" in ctx else attacker_entities(case_dir)
    hold: dict[str, str] = {}
    after: dict[str, str] = {}
    if not sweep(case_dir, level, unit, item, entities):
        units = [(level, unit)] + ([("class", c) for c in _classes_of(ledger, "item", unit)
                                    if c.get("state") in _OPEN_STATES] if level == "item" else [])
        start = ""
        for kind in ("outside_window", "other_scope", "unrelated_content"):
            # The scope is the item's own fact: one check serves its classes.
            judged = units[:1] if kind == "other_scope" else units
            if not any(_kind_why(case_dir, ledger, lv, u, item, kind, "", [], ctx) for lv, u in judged):
                if kind == "outside_window":
                    start = (ctx or {}).get("window") if ctx and "window" in ctx else window_start(case_dir)
                hold[kind] = _HOLDS[kind].format(start=start)
        other = _duplicate_found(case_dir, ledger, item, ctx)
        if other:
            hold["duplicate_of"] = _HOLDS["duplicate_of"].format(other=other)
        after["unlikely_to_help"] = _read_act(case_dir, ledger, level, unit, item)
    act = _unreadable_act(case_dir, level, unit, item)
    if act:
        after["unreadable"] = act
    return {"kinds_that_hold": hold or _NONE_HOLDS.format(what="item" if level == "item" else "class"),
            "kinds_after_a_read": after}


def _group_kinds(case_dir, ledger: dict[str, Any], refused: list[tuple[str, dict[str, Any]]]) -> list[dict]:
    """leave_kinds of a label's refused hosts, one entry per set (the hosts
    whose kinds and facts agree), on inputs computed once. A read names
    files of one host: an entry of several hosts says the first one's."""
    ctx = _reopen_context(case_dir, ledger, [dict(c, level="class") for _h, c in refused])
    ctx["attacker"] = attacker_entities(case_dir)
    try:
        ctx["hash_index"] = _hash_index(case_dir)
    except Exception:  # noqa: BLE001
        pass
    groups: dict[str, dict[str, Any]] = {}
    for host, c in refused:
        kinds = leave_kinds(case_dir, ledger, "class", c, _item_of(ledger, "class", c), ctx)
        key = json.dumps([kinds["kinds_that_hold"], sorted(kinds["kinds_after_a_read"])], sort_keys=True)
        if key in groups:
            groups[key]["hosts"].append(host)
        else:
            groups[key] = {"hosts": [host], **kinds}
    for g in groups.values():
        if len(g["hosts"]) > 1:
            g["kinds_after_a_read"] = {k: f"on {g['hosts'][0]} (each host its own files): {v}"
                                       for k, v in g["kinds_after_a_read"].items()}
    return list(groups.values())


# One read proves at most this many judged leaves on its host. A folder
# parse covers every class under the folder by identity (_members_read), so
# the proof rule alone lets one parse leave them all, each on a sentence
# about rows nobody looked at; past the cap a leave needs another read that
# reaches the class: a query of its own parse output, or a read of its own
# files (_reaches_own). A query of another output of the capped parse is not
# one: _members_read credits through an output every member its producer
# read, which is the capped read again. Limit: a query of the class's own
# output counts whatever its filter selects. A backstop under the proof rule
# and the judge, not a measure of what a read is worth: a parse that truly
# shows three classes' content shows it for a fourth only through another
# read of that one.
PROOF_READ_CLASSES = 3


def set_disposition(case_dir: str | os.PathLike, ref: str, state: str, kind: str = "", reason: str = "",
                    proof: list | None = None, hosts: list[str] | None = None,
                    by_code: bool = False, *, explain: bool = False) -> dict[str, Any]:
    """Set a unit's disposition: relevant (to be read), or left only through
    check_leave. Read and partial are never stated: the evidence sets them
    (core.evidence_disposition.credit_dispositions), and a unit it calls
    read is not left. ``ref`` is an item
    path, a class id, or a class label handle (the head before the dash):
    a handle leaves that label on every host, or on ``hosts``, one check per
    host, and answers per host. ``explain`` (the model's tool): a refused
    leave also says which kinds hold and what the others take
    (leave_kinds). A judged leave (JUDGED_KINDS, not by code) that passes
    check_leave is decided by _accept after the store lock is released: the
    per-read cap, then one leave-judge call over every unit of the call,
    then the write onto the ledger as it then stands. Returns {"success", ...}."""
    out = _set_disposition(case_dir, ref, state, kind, reason, proof, hosts, by_code, explain=explain)
    pend = out.pop("_pending", None)
    return _accept(case_dir, pend) if pend else out


@_locked
@_one_walk()
def _set_disposition(case_dir, ref: str, state: str, kind: str, reason: str, proof: list | None,
                     hosts: list[str] | None, by_code: bool, *, explain: bool = False) -> dict[str, Any]:
    """set_disposition under the store lock: every check, and every write
    but a judged leave's, which comes back as {"_pending": ...} for _accept."""
    from core.coverage_ledger import load_ledger, save_ledger
    ledger = load_ledger(case_dir)
    if state not in ("relevant", "left"):
        return {"success": False, "error": ("state is relevant or left; read and partial are set from the "
                                            "reads the case records, never stated")}
    level, unit = find_unit(ledger, ref, case_dir)
    if unit is None:
        group = classes_by_handle(ledger, ref, hosts, case_dir)
        if not group:
            cands = handle_candidates(ledger, ref)
            return {"success": False, "error": f"{ref!r} is no evidence item or class of this case"
                    + (f"; labels that match: {', '.join(repr(c) for c in cands)}" if cands else "")}
        return _set_group(case_dir, ledger, group, state, kind, reason, proof, by_code, explain)
    if level == "derived_none":
        return {"success": False, "gate": "evidence_leave", "error": _name_the_class(case_dir, ref, unit)}
    if level in ("derived", "derived_item"):
        if state != "left":
            return {"success": False, "error": "an extracted class is read or left; there is nothing to mark "
                                                "relevant on it"}
        return _leave_derived(case_dir, ledger, level, unit, kind, reason, proof)
    if state == "left":
        if unit.get("state") == "read":
            # Read is the evidence's own word (credit_dispositions) and says
            # more than a leave: a leave never replaces it, here as on the
            # label route (_set_group). Partial and parsed stay checkable.
            return {"success": False, "already_decided": [f"{unit['id']} (read)"],
                    "error": f"{ref} is read already: there is nothing to leave"}
        item = _item_of(ledger, level, unit)
        try:
            readers = _runnable(readers_for(unit_format(case_dir, level, unit, item)))
        except Exception:  # noqa: BLE001
            readers = []

        def refusal(error: str) -> dict[str, Any]:
            # Name the unit's readers, so the next step is a read of it
            # (a cap or judge refusal names its own read: _own_read).
            out = {"success": False, "gate": "evidence_leave", "error": error
                   + (f"; read it with {', '.join(readers[:4])}" if readers and _ONE_CALL not in error
                      and _OWN_READ_MARK not in error else "")}
            if explain:
                out.update(leave_kinds(case_dir, ledger, level, unit, item))
            return out
        verdict = check_leave(case_dir, ledger, ref, kind, reason, proof, by_code=by_code)
        if not verdict["ok"]:
            return refusal(verdict["error"])
        judged = kind in JUDGED_KINDS and not by_code
        entries: list[dict[str, Any]] = []
        failing: list[str] = []
        if level == "item":
            # An item is left as a whole only when each of its unread
            # classes can be left by the same reason; the classes that can
            # are left, the item stays when any cannot.
            for c in _classes_of(ledger, "item", unit):
                if c.get("state") not in ("pending", "relevant", "parsed"):
                    continue
                cv = check_leave(case_dir, ledger, c["id"], kind, reason, proof)
                if not cv["ok"]:
                    failing.append(f"{c['label']} ({cv['error'].split(': ', 1)[-1][:120]})")
                elif judged:
                    entries.append(_entry(case_dir, ledger, "class", c, str(c["label"]),
                                          _with_item_apply(case_dir, c["id"], kind, reason, proof)))
                else:
                    _with_item(case_dir, c, kind, reason, None, proof)

        def answer(left: list[str], refused: dict[str, str]) -> dict[str, Any]:
            if not failing and not refused:
                return {"success": True, "unit": unit["id"], "state": "left", "note": verdict.get("note", "")}
            if not left and not failing:
                # Nothing was written: the unit's own refusal is the answer.
                return refusal(refused.get(ref) or next(iter(refused.values())))
            bits = failing + [f"{k} ({w.split(': ', 1)[-1][:120]})" for k, w in refused.items() if k != ref]
            return {"success": False, "gate": "evidence_leave",
                    "error": (f"{ref} cannot be left as a whole as {kind}: its classes "
                              + "; ".join(bits[:4]) + " do not meet it; the others were left")}
        if judged:
            # The item itself is counted when it has no class of its own;
            # with classes, they are what the cap counts.
            if not failing:
                entries.append(_entry(case_dir, ledger, level, unit, ref,
                                      _leave_apply(case_dir, level, unit["id"], kind, reason, proof, verdict),
                                      count=not (level == "item" and _classes_of(ledger, "item", unit)),
                                      whole=level == "item"))
            if entries:
                return {"_pending": {"kind": kind, "reason": reason, "proof": proof, "entries": entries,
                                     "finish": answer}}
            return answer([], {})
        if failing:
            save_ledger(case_dir, ledger)
            return answer([], {})
        _leave(case_dir, unit, kind, reason, proof, verdict)
        save_ledger(case_dir, ledger)
        return answer([ref], {})
    unit.update(state=state, reason=str(reason)[:500])
    save_ledger(case_dir, ledger)
    return {"success": True, "unit": unit["id"], "state": state}


def _with_item(case_dir, c: dict[str, Any], kind: str, reason: str, judge: Any, proof: list | None = None) -> None:
    """Leave a class with its item (in place). A judged kind keeps the
    item's proof on the class too, so the per-read cap counts it when the
    item itself is not left whole; and the judge's verdict."""
    c.update(state="left", reason_kind=kind, reason=f"with its item: {str(reason)[:400]}",
             scope_fingerprint=scope_fingerprint(case_dir))
    if kind in JUDGED_KINDS:
        c["proof_call_ids"] = proof_call_ids(proof)[0][:12]
    if judge is None:
        c.pop("judge", None)
    else:
        c["judge"] = judge


def _fresh_unit(led: dict[str, Any], level: str, uid: str) -> dict[str, Any] | None:
    unit = (led.get("items" if level == "item" else "classes") or {}).get(uid)
    return unit if isinstance(unit, dict) else None


def _with_item_apply(case_dir, uid: str, kind: str, reason: str, proof: list | None):
    def apply(led: dict[str, Any], judge: Any, expect: dict[str, Any]) -> bool:
        c = _fresh_unit(led, "class", uid)
        if c is None or not _unchanged(c, expect):
            return False
        _with_item(case_dir, c, kind, reason, judge, proof)
        return True
    return apply


def _leave_apply(case_dir, level: str, uid: str, kind: str, reason: str, proof: list | None, verdict: dict):
    def apply(led: dict[str, Any], judge: Any, expect: dict[str, Any]) -> bool:
        u = _fresh_unit(led, level, uid)
        if u is None or not _unchanged(u, expect):
            return False
        _leave(case_dir, u, kind, reason, proof, verdict, judge)
        return True
    return apply


def _unchanged(unit: dict[str, Any], expect: dict[str, Any]) -> bool:
    """Whether a unit on the ledger as it stands now is in the state and
    holds the proof it had when its leave was checked."""
    return (str(unit.get("state") or "") == expect["state"]
            and list(unit.get("proof_call_ids") or []) == expect["proof"])


def _entry(case_dir, ledger: dict[str, Any], level: str, unit: dict[str, Any], key: str, apply, *,
           count: bool = True, whole: bool = False, host: str = "", label: str = "", names=None,
           files: Any = None) -> dict[str, Any]:
    """One unit of a judged leave awaiting _accept: what the judge and the
    cap read of it, the state its write expects, and its write."""
    from core.evidence_depth import unit_host
    items = ledger.get("items") or {}
    if level == "item":
        host = host or str(unit.get("host") or "")
        label = label or f"{unit.get('kind') or 'item'} {unit.get('path')}"
        names = names if names is not None else [str(unit.get("path") or "").rsplit("/", 1)[-1]]
        files = files if files is not None else len(_classes_of(ledger, "item", unit)) or 1
    elif level == "class":
        host = host or unit_host(unit, items) or ""
        label = label or str(unit.get("label") or "")
        names = names if names is not None else [str(n) for n in (unit.get("names") or [])]
        files = files if files is not None else unit.get("files")
    return {"key": key, "level": level, "id": str(unit.get("id") or key), "host": host, "label": label,
            "names": list(names or [])[:5], "files": files, "state": str(unit.get("state") or ""),
            "outputs": list(unit.get("outputs") or []), "count": count, "whole": whole, "apply": apply,
            "expect": {"state": str(unit.get("state") or ""), "proof": list(unit.get("proof_call_ids") or [])},
            # The unit's readers by the route its level has (unit_readers: an
            # image class by its member names, which a format lookup of
            # the class misses), and one of its files as a reader takes it.
            "readers_of": (lambda: _runnable(unit_readers(case_dir, level, unit, _item_of(ledger, level, unit))[0]))
            if level in ("item", "class") else (lambda: _runnable(readers_for(label))),
            "handle_of": (lambda: _own_handle(case_dir, level, unit, _item_of(ledger, level, unit)))
            if level in ("item", "class") else (lambda: "")}


def _own_handle(case_dir, level: str, unit: dict[str, Any], item: dict[str, Any]) -> str:
    """One file of the unit as a reader takes it, or "": an item's path, an
    image class's top handle (_unit_handles), else a class's first member
    (_class_members). A memory structure has no file of its own."""
    handles = _unit_handles(case_dir, level, unit, item)
    if not handles and level == "class" and str(item.get("kind") or "") != "memory":
        members = _class_members(case_dir, unit, item)
        handles = [str(row[3]) for row in (members or {}).get("rows") or [] if row[3]][:1]
    return handles[0] if handles else ""


_CAP_HEAD = "{ref} cannot be left as unlikely_to_help on "
_CAP_MARK = "one read proves at most"
# Every cap and judge refusal ends on the read it names (_own_read) and this
# mark: the routes then add no reader list of their own. check_leave's
# forbidden-ground text ends on it too; that text is reached only by a
# by_code leave (a model's leave is refused earlier, check_leave's first
# test), so no model-read refusal loses its readers.
_OWN_READ_MARK = "and cite that read"
# No verdict is the judge's failure, said as that (the reason was not judged):
# the judge asks an unparsable reply again itself (core.leave_judge.judge),
# so no text tells the model to send its leave again. What the judge did,
# by that result: two replies with no verdict; no reply; one, then none.
_JUDGE_UNJUDGED = ("{ref} was not left: the leave judge{on} {said}, so the reason was not judged; {how}, and "
                   "cite that read")
_JUDGE_NONE = "named no verdict in two replies"
_JUDGE_DOWN = "gave no reply"
_JUDGE_NONE_DOWN = "named no verdict, then gave no reply"
# The characters _own_read may take: with a judge's why (_JUDGE_WHY_CUT) and
# the refusal's fixed words it bounds a cap or judge refusal up to its way
# out, the part a several-unit answer keeps whole (_keep_way_out).
_OWN_READ_ROOM = 280
_JUDGE_QUESTION = ("{ref} cannot be left as unlikely_to_help: the leave judge ({on}) finds no observation of its "
                   "own files{host} in the reason ({why}); {how}, then say what {what} hold or lack, and cite that "
                   "read")
# The judge's words and each open part or point as the refusal quotes them.
_JUDGE_WHY_CUT = 140
_JUDGE_OPEN_CUT = 80


def _read_identity(case_dir, e: dict) -> tuple:
    """What makes two calls one read: the host, the tool, the targets it
    read (core.evidence_identity.call_reads, else the paths it names) and
    its arguments that name no path (a filter, a query). A re-run of a
    parse on the same folder is the same read, whatever output it names; a
    query with another filter is another."""
    import json as _json
    from core.coverage_ledger import _blob_paths, _entry_tool
    try:
        from core.evidence_identity import call_reads
        r = call_reads(case_dir, e)
        targets = frozenset(r["content"] | r["processed"] | r["folders"] | r["images"])
    except Exception:  # noqa: BLE001
        targets = frozenset()
    args = e.get("args") if isinstance(e.get("args"), dict) else {}
    if not targets:
        targets = frozenset(_blob_paths(str(e.get("cmd") or "")) + [
            p for v in args.values() if isinstance(v, str) for p in _blob_paths(v)])
    plain = []
    for k, v in sorted(args.items()):
        text = _json.dumps(v, sort_keys=True, default=str)
        if not _blob_paths(text):
            plain.append((str(k), " ".join(text.split())))
    return (_call_host(case_dir, e), _entry_tool(e), targets, tuple(plain))


def _proof_reads(case_dir, ids: list[int], by: dict) -> list[tuple[int, tuple]]:
    """(call id, read identity) of the cited calls that are successful
    content reads."""
    from core.coverage_ledger import _entry_tool, reads_content, resolved_entry
    out = []
    for cid in ids:
        e = by.get(cid) or by.get(str(cid))
        if not isinstance(e, dict) or e.get("type") != "tool_call":
            continue
        e = resolved_entry(case_dir, e)
        if e is not None and e.get("success") is True and reads_content(_entry_tool(e)):
            out.append((cid, _read_identity(case_dir, e)))
    return out


def _proven(case_dir, ledger: dict[str, Any], by: dict, skip: set[str]) -> dict[tuple, list[str]]:
    """{read identity: the judged leaves standing on it}: every left class
    (a class left with its item by the item's proof), every item left with
    no class, and every extracted class left (left_classes; counted while
    stored). ``skip``: unit ids of the call being judged."""
    items = ledger.get("items") or {}
    with_classes = {c.get("item") for c in (ledger.get("classes") or {}).values() if isinstance(c, dict)}
    units: list[tuple[str, list]] = []
    for c in (ledger.get("classes") or {}).values():
        if not isinstance(c, dict) or c.get("state") != "left" or c.get("reason_kind") not in JUDGED_KINDS \
                or str(c.get("id")) in skip:
            continue
        ids = c.get("proof_call_ids") or []
        if not ids and str(c.get("reason") or "").startswith("with its item:"):
            ids = (items.get(c.get("item")) or {}).get("proof_call_ids") or []
        units.append((str(c.get("label") or c.get("id")), list(ids)))
    for iid, i in items.items():
        if isinstance(i, dict) and iid not in with_classes and i.get("state") == "left" \
                and i.get("reason_kind") in JUDGED_KINDS and iid not in skip:
            units.append((str(i.get("path") or iid), list(i.get("proof_call_ids") or [])))
    for d in (ledger.get("units") or {}).values():
        for cls, rec in ((d.get("left_classes") or {}) if isinstance(d, dict) else {}).items():
            if isinstance(rec, dict) and rec.get("kind") in JUDGED_KINDS and f"{d.get('path')} ({cls})" not in skip:
                units.append((f"{d.get('path')} ({cls})", list(rec.get("proof_call_ids") or [])))
    out: dict[tuple, list[str]] = {}
    seen: dict[int, list] = {}
    for name, ids in units:
        for cid in {int(p) for p in ids if str(p).isdigit()}:
            if cid not in seen:
                seen[cid] = _proof_reads(case_dir, [cid], by)
            for _cid, ident in seen[cid]:
                out.setdefault(ident, []).append(name)
    return out


def _own_read(e: dict[str, Any], tool: str = "") -> str:
    """The read of the unit's own rows a cap or judge refusal names, as a
    call the model can make: its parse output through the query tool, else
    one of its files (handle_of) with the readers that run here (other than
    ``tool``, the capped read's). A class of several files is named with
    its count (the judge's UNITS show the same): the one file is an example
    of the call, and "its own files" beside it reads as that file alone,
    which the leave then rests on for the others. The example is left out
    whole when the text would pass _OWN_READ_ROOM: a path cut short does
    not exist. With no reader that runs here the file alone is named (the
    cited read is a reader of it); the bare words stand only where no file
    is known. Limit: the count asks for every file, nothing checks that the
    next leave's reads printed rows of each (a cited folder parse covers
    the members by identity, and the judge reads the reason, not a file
    count)."""
    if e["outputs"]:
        return (f"query its parse output with table.table_query (path={e['outputs'][0]}, a where= on this "
                "class's rows)")
    try:
        readers = [r for r in e["readers_of"]()
                   if not tool or (r != tool and r.split(".")[-1] != tool.split(".")[-1])]
    except Exception:  # noqa: BLE001
        readers = []
    try:
        handle = str(e["handle_of"]() or "")
    except Exception:  # noqa: BLE001
        handle = ""
    n = e["files"] if e["level"] != "item" and isinstance(e["files"], int) else 0
    head = (f"read its {n} files" if n > 1 else "read its own files") + (
        f" with {', '.join(readers[:4])}" if readers else "")
    example = f" (for example {handle})" if handle else ""
    return head + example if len(head + example) <= _OWN_READ_ROOM else head


def _keep_way_out(why: str, room: int) -> str:
    """A cap or judge refusal as a several-unit answer shows it: whole
    within ``room``, else without what follows its way out (a QUESTION's
    open parts), left out whole. The text up to the way out is never cut,
    whatever its length (bounded by construction: _OWN_READ_ROOM): a path
    or the words to cite the read, cut short, name no act. Any other
    refusal is cut at ``room``."""
    if len(why) <= room or _OWN_READ_MARK not in why:
        return why[:room]
    return why[:why.rindex(_OWN_READ_MARK) + len(_OWN_READ_MARK)]


def _cap_refusal(case_dir, e: dict[str, Any], cid: int, names: list[str], tool: str) -> str:
    """The cap's refusal: the read and the leaves it proves already, and a
    read of this class's own rows (_own_read)."""
    shown = "; ".join(names[:PROOF_READ_CLASSES])
    return (_CAP_HEAD.format(ref=e["key"]) + f"call {cid}: one read proves at most {PROOF_READ_CLASSES} "
            f"classes, and call {cid} already proves the leaves of {shown}" + (f" on {e['host']}" if e["host"]
                                                                               else "")
            + f"; {_own_read(e, tool)}, and cite that read")


def _reaches_own(e: dict[str, Any], ident: tuple, produced: set[str]) -> bool:
    """Whether a read (its _read_identity) reaches a parsed unit's own rows
    past the cap: it reads one of the unit's outputs, or something that is
    no parse output at all (its own files: check_leave then decides). A
    read of parse outputs that are all another unit's is the capped parse
    again (_members_read credits it through the producer)."""
    own = {str(o).replace("\\", "/").strip("/") for o in e["outputs"]}
    for t in ident[2]:
        f = t[1] if isinstance(t, tuple) and len(t) == 2 and t[0] == "file" else t if isinstance(t, str) else None
        f = str(f).replace("\\", "/").strip("/") if f is not None else None
        if f is None or f in own or f not in produced:
            return True
    return False


def _over_cap(case_dir, ledger: dict[str, Any], e: dict[str, Any], kind: str, reason: str, proof: list | None,
              proven: dict[tuple, list[str]], by: dict) -> str:
    """Why the entry's leave is over the per-read cap, or "": a cited read
    already proving PROOF_READ_CLASSES judged leaves proves no more, and
    the leave holds only when the rest of its proof holds it alone
    (check_leave again without those reads), and for a parsed unit only
    the rest that reaches its own rows (_reaches_own). The entry is then
    counted against the reads it rests on."""
    if not e["count"]:
        return ""
    reads = _proof_reads(case_dir, proof_call_ids(proof)[0], by)
    full = [(cid, ident) for cid, ident in reads if len(proven.get(ident, [])) >= PROOF_READ_CLASSES]
    rest = [(cid, ident) for cid, ident in reads if (cid, ident) not in full]
    if full:
        if e["outputs"] and rest:
            from core.provenance import load_ledger as provenance
            produced = {str(p).replace("\\", "/").strip("/") for p, rec in provenance(str(case_dir)).items()
                        if isinstance(rec, dict) and rec.get("call") is not None}
            rest = [(cid, ident) for cid, ident in rest if _reaches_own(e, ident, produced)]
        ok = bool(rest) and check_leave(
            case_dir, ledger, e["id"], kind, reason, [cid for cid, _i in rest])["ok"]
        if not ok:
            cid, ident = full[0]
            return _cap_refusal(case_dir, e, cid, proven[ident], ident[1])
    name = e["key"] if e["level"] in ("derived", "item") else e["label"] or e["key"]
    for _cid, ident in rest:
        proven.setdefault(ident, []).append(name)
    return ""


def _judge_refusal(e: dict[str, Any], v: dict[str, Any]) -> str:
    """The refusal of a QUESTION or no verdict, in the gate's own words
    (the helper's error goes to the trace only): each names the read of the
    unit's own rows (_own_read), never a resend; a QUESTION names that read
    first and the sentence after it, so the next reason rests on rows a
    cited read showed."""
    on = f"call {v.get('call_id')}" if v.get("call_id") else ""
    how = _own_read(e)
    if v["verdict"] == "none":
        said = (_JUDGE_NONE_DOWN if v.get("unparsed") else _JUDGE_DOWN) if v.get("failed") else _JUDGE_NONE
        return _JUDGE_UNJUDGED.format(ref=e["key"], on=f" ({on})" if on else "", said=said, how=how)
    if v.get("sticky"):
        on = f"the same reason on it was judged at {on}"
    host = e["host"]
    open_ = [p.split(": ", 1)[-1] for p in v.get("points") or [] if host and p.casefold().startswith(
        host.casefold() + ":")] + list(v.get("parts") or [])
    why = " ".join(str(v.get("why") or "it names no content of the class").split()).rstrip(".")
    return (_JUDGE_QUESTION.format(ref=e["key"], on=on or "no call", host=f" on {host}" if host else "",
                                   why=why[:_JUDGE_WHY_CUT], how=how,
                                   what="those rows" if e["outputs"] else "they")
            + (f"; open on {host or 'the case'}: {'; '.join(p[:_JUDGE_OPEN_CUT] for p in open_[:2])}"
               if open_ else ""))


def _accept(case_dir, pend: dict[str, Any]) -> dict[str, Any]:
    """The acceptance of a judged leave that passed check_leave, outside the
    store lock: the per-read cap per unit (_over_cap), one leave-judge call
    over the units still standing (core.leave_judge.judge), then the write
    under the store lock onto the ledger as it stands then, of the units
    whose state and proof are what was checked (a whole-item write only
    when every other unit of the call was written). A QUESTION verdict
    refuses every unit, and so does a configured judge that gave no
    verdict (counted in the ledger's meta and the trace); with no reason
    role the leave is written with judge "off". Returns the caller's answer
    (pend["finish"](left keys, {key: refusal}))."""
    from core import leave_judge
    from core.coverage_ledger import load_ledger, update_ledger
    from core.execution_log import log
    entries = pend["entries"]
    kind, reason, proof = pend["kind"], pend["reason"], pend["proof"]
    refused: dict[str, str] = {}
    ledger = load_ledger(case_dir)
    by = log.index().by_call_id or {}
    proven = _proven(case_dir, ledger, by, {e["id"] for e in entries} | {e["key"] for e in entries})
    standing = []
    for e in entries:
        why = _over_cap(case_dir, ledger, e, kind, reason, proof, proven, by)
        if why:
            refused[e["key"]] = why
        else:
            standing.append(e)
    if any(e["whole"] for e in standing) and refused:
        standing = [e for e in standing if not e["whole"]]
    judge: Any = None
    if standing:
        units = [{"id": e["id"], "label": e["label"], "host": e["host"], "state": e["state"], "files": e["files"],
                  "names": e["names"]} for e in standing]
        v = leave_judge.judge(case_dir, units, reason, proof_call_ids(proof)[0])
        if v["verdict"] in ("question", "none"):
            for e in standing:
                refused[e["key"]] = _judge_refusal(e, v)
            standing = []
            if v["verdict"] == "none":
                def count(led: dict[str, Any]) -> None:
                    meta = led.setdefault("meta", {})
                    meta["judge_no_verdict"] = int(meta.get("judge_no_verdict") or 0) + 1
                update_ledger(case_dir, count)
                try:
                    log.record_system_error("leave_judge_no_verdict", f"{len(entries)} units: {v.get('error')}",
                                            input_call_ids=[v["call_id"]] if v.get("call_id") else None)
                except Exception:  # noqa: BLE001
                    pass
        else:
            judge = "off" if v["verdict"] == "off" else {"verdict": "observation", "call_id": v.get("call_id")}
    left: list[str] = []
    if standing:
        def write(led: dict[str, Any]) -> list[str]:
            done = [e["key"] for e in standing if not e["whole"] and e["apply"](led, judge, e["expect"])]
            if len(done) == sum(1 for e in standing if not e["whole"]) and not refused:
                done += [e["key"] for e in standing if e["whole"] and e["apply"](led, judge, e["expect"])]
            return done
        left = update_ledger(case_dir, write)
        for e in standing:
            if e["key"] not in left and e["key"] not in refused:
                refused[e["key"]] = (f"{e['key']} was not left: its state or proof changed while the leave was "
                                     "judged; send the leave again")
    return pend["finish"](left, refused)


def _leave_derived(case_dir, ledger: dict[str, Any], level: str, unit: dict[str, Any], kind: str, reason: str,
                   proof: list | None) -> dict[str, Any]:
    """Leave an extracted class, or each open class of an extracted output
    (the folder alone, as _set_group answers per host): each through
    check_leave (level derived), the leave that held stored on the ledger's
    derived unit under left_classes[class] with the members it covered (a
    fingerprint and, while few, their paths), the attacker set it
    acknowledged and the leave judge's verdict (_accept);
    core.coverage_ledger.extracted_outputs shows it while those hold. A
    refusal names the class's readers."""
    from core.coverage_ledger import class_fingerprint, derived_members, extracted_outputs, _LEFT_MEMBERS_CAP
    folder = str(unit.get("path") or "")
    if level == "derived":
        refs = [(str(unit.get("label") or ""), f"{folder} ({unit.get('label')})")]
    else:
        out = next((o for o in extracted_outputs(case_dir) if o["path"] == folder), None)
        refs = [(cls, f"{folder} ({cls})") for cls in (out["open"] if out else [])]
        if not refs:
            return {"success": False, "error": f"{folder}: no open class to leave"}
    members = derived_members(case_dir, folder)
    sid = str(unit.get("item") if level == "derived" else unit.get("id"))
    refused: dict[str, str] = {}
    entries: list[dict[str, Any]] = []

    def readers_suffix(cls: str) -> str:
        try:
            readers = _runnable(readers_for(cls))
        except Exception:  # noqa: BLE001
            readers = []
        return f"; read it with {', '.join(readers[:4])}" if readers else ""
    for cls, cref in refs:
        verdict = check_leave(case_dir, ledger, cref, kind, reason, proof)
        if not verdict["ok"]:
            refused[cls] = verdict["error"] + readers_suffix(cls)
            continue
        # The members by their paths below the folder, as the reader
        # fingerprints them (core.coverage_ledger._stored_leave_state).
        rels = [rel[len(folder) + 1:] for _f, rel in members.get(cls) or []]
        rec = {"kind": kind, "reason": str(reason)[:500], "proof_call_ids": proof_call_ids(proof)[0][:12],
               "members": class_fingerprint(rels), "acknowledged_entities": attacker_entities(case_dir)[:200]}
        if len(rels) <= _LEFT_MEMBERS_CAP:
            rec["member_rels"] = sorted(rels)

        def apply(led: dict[str, Any], judge: Any, _expect: dict[str, Any], cls=cls, rec=rec) -> bool:
            # A folder the ledger holds no unit of keeps no leave, as before.
            stored = (led.get("units") or {}).get(sid)
            if isinstance(stored, dict):
                stored.setdefault("left_classes", {})[cls] = {**rec, **({"judge": judge} if judge else {})}
            return True
        entries.append({**_entry(case_dir, ledger, "derived", {"id": cref}, cref, apply,
                                 host=str(unit.get("host") or ""), label=cls,
                                 names=[r.rsplit("/", 1)[-1] for r in sorted(rels)[:5]], files=len(rels)),
                        "state": "extracted", "cls": cls,
                        "handle_of": (lambda rels=rels: f"{folder}/{min(rels)}" if rels else "")})

    def answer(left_refs: list[str], late: dict[str, str]) -> dict[str, Any]:
        by_ref = {e["key"]: e["cls"] for e in entries}
        left = [by_ref[r] for r in left_refs]
        bad = dict(refused)
        bad.update({by_ref[r]: w + ("" if _OWN_READ_MARK in w else readers_suffix(by_ref[r]))
                    for r, w in late.items()})
        if level == "derived":
            cls = refs[0][0]
            if bad:
                return {"success": False, "gate": "evidence_leave", "error": bad[cls]}
            n = len(members.get(cls) or [])
            return {"success": True, "unit": refs[0][1], "state": "left", "class": cls, "files": n,
                    "note": f"left {cls}: {n} files of {folder}"}
        out: dict[str, Any] = {"success": bool(left) and not bad, "unit": folder, "state": "left", "left": left,
                               "refused": bad}
        if bad:
            ref_of = {c: r for r, c in by_ref.items()}
            out["error"] = (f"{folder}: " + (f"left {', '.join(left)}; " if left else "")
                            # A cap or judge refusal without its ref (the folder and the class
                            # stand before it) and with its way out whole, as on a label
                            # (_set_group); "refused" holds every refusal uncut.
                            + "refused " + "; ".join(
                                f"{c}: " + (_keep_way_out(w.removeprefix(ref_of.get(c, "") + " "), 2 * _WHY_CUT)
                                            if _OWN_READ_MARK in w else w[:300]) for c, w in bad.items()))
            if not left:
                # Nothing was left: the gate declined the call, as on one unit.
                # A partial result wrote leaves and is no refusal.
                out["gate"] = "evidence_leave"
        return out
    if entries and kind in JUDGED_KINDS:
        return {"_pending": {"kind": kind, "reason": reason, "proof": proof, "entries": entries,
                             "finish": answer}}
    if entries:
        # Another kind never passes check_leave here (_DERIVED_ONE_KIND);
        # written at once, unjudged, as the writer always did.
        from core.coverage_ledger import save_ledger
        done = [e["key"] for e in entries if e["apply"](ledger, None, e["expect"])]
        save_ledger(case_dir, ledger)
        return answer(done, {})
    return answer([], {})


def _leave(case_dir, unit: dict[str, Any], kind: str, reason: str, proof: list | None, verdict: dict,
           judge: Any = None) -> None:
    """Write a leave that held onto the unit (in place): the hit an
    unreadable unit's listing holds joins its reason for the report; the
    leave judge's verdict (_accept) when it judged one, else none."""
    text = str(reason)[:500]
    if verdict.get("note") and kind == "unreadable" and "a person must look" in verdict["note"]:
        text = (text + "; " + verdict["note"])[:500]
    # Call ids are stored as the numbers they parse to (a model's "call 5"
    # is 5); a duplicate's proof is the other item's path and stays.
    cited = list(proof or []) if kind == "duplicate_of" else proof_call_ids(proof)[0]
    unit.update(state="left", reason_kind=kind, reason=text,
                proof_call_ids=cited[:12], scope_fingerprint=scope_fingerprint(case_dir),
                scope_parts=scope_parts(case_dir), acknowledged_entities=attacker_entities(case_dir)[:200])
    if judge is None:
        unit.pop("judge", None)
    else:
        unit["judge"] = judge


def _set_group(case_dir, ledger: dict[str, Any], group: list[dict[str, Any]], state: str, kind: str,
               reason: str, proof: list | None, by_code: bool, explain: bool = False) -> dict[str, Any]:
    """One label on several hosts: each open class of the group checked
    and left on its own; the answer names the hosts left and, per host
    refused, the checker's words. A leave naming no kind is refused once.
    ``explain``: the refused hosts' kinds (_group_kinds) stand before the
    per-host words, which a long answer's cut reaches first. A judged
    leave's hosts that pass go to _accept together: one judge call."""
    from core.coverage_ledger import save_ledger
    from core.evidence_depth import unit_host
    items = ledger.get("items") or {}
    label = str(group[0].get("label") or "")
    ordered = sorted(group, key=lambda c: str(c.get("host") or ""))
    if state == "left" and not kind:
        open_ = [(unit_host(c, items) or str(c.get("item") or "?"), c) for c in ordered
                 if c.get("state") in _OPEN_STATES]
        if open_:
            out = {"success": False, "gate": "evidence_leave", "label": label, "state": state, "hosts": []}
            if explain:
                out["leave_kinds"] = _group_kinds(case_dir, ledger, open_)
            out["error"] = f"{label!r}: {EMPTY_KIND}"
            return out
    judged = state == "left" and kind in JUDGED_KINDS and not by_code
    left: list[str] = []
    refused: dict[str, str] = {}
    refused_units: list[tuple[str, dict[str, Any]]] = []
    skipped: list[str] = []
    entries: list[dict[str, Any]] = []
    host_of: dict[str, tuple[str, dict[str, Any]]] = {}
    for c in ordered:
        # Each host as the block names it (unit_host: the host, else the
        # item's file name), so the answer and the block agree.
        host = unit_host(c, items) or str(c.get("item") or "?")
        if c.get("state") not in ("pending", "relevant", "parsed"):
            skipped.append(f"{host} ({c.get('state')})")
            continue
        if state == "relevant":
            c.update(state="relevant", reason=str(reason)[:500])
            left.append(host)
            continue
        verdict = check_leave(case_dir, ledger, c["id"], kind, reason, proof, by_code=by_code)
        if verdict["ok"] and judged:
            entries.append(_entry(case_dir, ledger, "class", c, c["id"],
                                  _leave_apply(case_dir, "class", c["id"], kind, reason, proof, verdict),
                                  host=host))
            host_of[c["id"]] = (host, c)
        elif verdict["ok"]:
            _leave(case_dir, c, kind, reason, proof, verdict)
            left.append(host)
        else:
            refused[host] = verdict["error"].split(": ", 1)[-1][:_WHY_CUT]
            refused_units.append((host, c))
    if left:
        save_ledger(case_dir, ledger)

    def answer(done: list[str], late: dict[str, str]) -> dict[str, Any]:
        hosts = left + [host_of[k][0] for k in done]
        bad = dict(refused)
        for k, w in late.items():
            # Past the room a judge refusal loses its open parts whole,
            # never a piece of its way out (_keep_way_out).
            bad[host_of[k][0]] = _keep_way_out(w[len(_CAP_HEAD.format(ref=k)):] if _CAP_MARK in w else
                                               w.split(": ", 1)[-1], 2 * _WHY_CUT)
        bad_units = refused_units + [host_of[k] for k in late]
        out: dict[str, Any] = {"success": bool(hosts) and not bad, "label": label, "state": state, "hosts": hosts}
        if bad and explain:
            out["leave_kinds"] = _group_kinds(case_dir, ledger, bad_units)
        out["refused"] = bad
        if skipped:
            out["already_decided"] = skipped
        if bad:
            out["error"] = (f"{label!r}: " + ("left on " + ", ".join(hosts) + "; " if hosts else "")
                            + "refused on " + "; ".join(f"{h}: {w}" for h, w in bad.items()))
            if not hosts:
                # Nothing was left: the gate declined the call, as on one unit.
                # A partial result wrote leaves and is no refusal.
                out["gate"] = "evidence_leave"
        elif not hosts:
            out["error"] = f"{label!r}: no open class to leave" + (f" ({', '.join(skipped)})" if skipped else "")
        return out
    if entries:
        return {"_pending": {"kind": kind, "reason": reason, "proof": proof, "entries": entries,
                             "finish": answer}}
    return answer([], {})


def _rare_hit(case_dir, hit: str, memo: dict | None = None) -> bool:
    """A listing hit counts for a reopen only outside the paths most hosts
    share (the digest's rarity rule); an export hit always counts.
    ``memo``: per reopen pass, each folder judged once."""
    if "::" not in hit:
        return True
    path = hit.split("::", 1)[1]
    folder = path.rpartition("/")[0]
    if memo is not None and folder in memo:
        return memo[folder]
    rare = _folder_rare(case_dir, folder)
    if memo is not None:
        memo[folder] = rare
    return rare


def _folder_rare(case_dir, folder: str) -> bool:
    con = _index(case_dir)
    if con is None or not folder:
        return True
    from core.contents_index import _like_escape, is_specific
    with closing(con):
        total = con.execute("SELECT COUNT(DISTINCT host) FROM entries WHERE origin = 'image' AND host != ''").fetchone()[0]
        holders = con.execute("SELECT COUNT(DISTINCT host) FROM entries WHERE origin = 'image' AND path LIKE ? "
                              "ESCAPE '\\'", (_like_escape(folder) + "/%",)).fetchone()[0]
    return is_specific(holders, total or 1)


def scope_parts(case_dir) -> dict[str, str]:
    """The parts of the scope a leave is judged against, each hashed: the
    window start (outside_window), the hosts in scope (other_scope), the
    attacker entities (the sweep) and the reader registry (the kinds
    _KIND_PART maps to it; tools.tool_capabilities.reader_registry_digest).
    "readers" is "" when the registry cannot be read: no part to judge
    against."""
    import hashlib

    from tools.tool_capabilities import reader_registry_digest

    def h(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    digest = reader_registry_digest()
    return {"window": h(window_start(case_dir)), "hosts": h(",".join(sorted(_named_hosts(case_dir)))),
            "entities": h(",".join(attacker_entities(case_dir))), "readers": h(digest) if digest else ""}


# The part of the scope each kind's check reads; the other kinds do not
# depend on the scope. A code leave (a kind in CODE_KINDS, or a reason
# code wrote: "by code:") is re-checked as the code fact it is (by_code),
# never as a stated reason. Three kinds read the registry: no_reader and
# unrelated_content rest on no reader taking the format, and unreadable
# on failed calls by the readers that take it, or, for a code leave of a
# class no reader declares, on none existing. Under a changed registry
# an unreadable leave holds while its failed calls are by readers still
# registered, or while no reader declares the format.
_KIND_PART = {"outside_window": "window", "other_scope": "hosts", "no_reader": "readers",
              "unrelated_content": "readers", "unreadable": "readers"}


@_locked
def reopen_left(log, case_dir: str | os.PathLike) -> list[str]:
    """Once per turn: every left unit whose scope changed since its leave is
    checked again, only in the part its kind reads. A new attacker entity
    the sweep finds outside the paths most hosts share, or a leave that no
    longer holds (a reader now declares the format of a no_reader class or
    of a class left unreadable for want of one, or parses a class of an
    unrelated_content unit), returns the unit to pending with the reason,
    as a due triage item of its own. A reopened item no longer speaks for
    its classes: each class left with it stands on the item's leave as its
    own and is judged in the same pass, so it stays left on that reason or
    is reopened beside the item (a class left under a pending item could
    be credited by no read). An entity acknowledged at a unit's last
    disposition never reopens it again. A part that cannot be read this
    pass (the registry, "") is neither judged nor rewritten: the unit keeps
    its stored part for the next readable pass. The inputs every unit
    shares (the window, the hosts in scope, the accounts their exports
    show, each folder's rarity) are computed once per pass. Returns the
    reopened unit ids."""
    from core.coverage_ledger import load_ledger, save_ledger
    ledger = load_ledger(case_dir)
    current = scope_fingerprint(case_dir)
    parts = scope_parts(case_dir)
    entities = attacker_entities(case_dir)
    reopened: list[str] = []
    touched = False
    ctx: dict[str, Any] | None = None
    memo: dict[str, bool] = {}
    left = [(level, u) for level, units in (("item", ledger.get("items") or {}),
                                             ("class", ledger.get("classes") or {}))
            for u in units.values()
            if isinstance(u, dict) and u.get("state") == "left" and u.get("scope_fingerprint") != current
            and not (level == "class" and str(u.get("reason") or "").startswith("with its item:"))
            and u.get("reason_kind")]
    for level, unit in left:
        old = unit.get("scope_parts") or {}
        item = _item_of(ledger, level, unit)
        seen = set(unit.get("acknowledged_entities") or [])
        new = [e for e in entities if e not in seen] if old.get("entities") != parts["entities"] else []
        hits = [h for h in sweep(case_dir, level, unit, item, new) if _rare_hit(case_dir, h, memo)] if new else []
        why = f"reopened: {hits[0]}" if hits else ""
        said = why[:200]              # the triage item's text: a hit's path is cut, a verdict (reader names) is not
        kind = str(unit.get("reason_kind") or "")
        stated, cited = str(unit.get("reason") or ""), list(unit.get("proof_call_ids") or [])
        part = _KIND_PART.get(kind)
        if not why and part and parts[part] and old.get(part) != parts[part]:
            if ctx is None and part != "readers":       # the registry part reads none of the shared inputs
                ctx = _reopen_context(case_dir, ledger, [u for _l, u in left])
            verdict = check_leave(case_dir, ledger, unit["id"] if level == "class" else item["path"],
                                  kind, stated or "kept", cited, ignore_entities=frozenset(entities),
                                  ctx=ctx, by_code=kind in CODE_KINDS or stated.startswith("by code:"))
            if not verdict["ok"]:
                why = said = f"reopened: {verdict['error']}"
        unit["acknowledged_entities"] = sorted(seen | set(new))[:200]
        unit["scope_fingerprint"] = current
        unit["scope_parts"] = {k: v if v else old.get(k, "") for k, v in parts.items()}
        touched = True
        if not why:
            continue
        from core.evidence_disposition import reopen
        reopen(unit, why)
        unit["reason_kind"] = ""
        reopened.append(unit["id"])
        if level == "item":
            # Its classes left with it take the item's leave as their own
            # (reason, proof, the parts and entities it was judged against)
            # and join this pass behind the units it already holds.
            for c in _classes_of(ledger, "item", unit):
                if c.get("state") == "left" and str(c.get("reason") or "").startswith("with its item:"):
                    c.update(reason=stated, proof_call_ids=list(cited), scope_parts=dict(old),
                             acknowledged_entities=sorted(seen)[:200])
                    if "judge" in unit:
                        c["judge"] = unit["judge"]
                    left.append(("class", c))
        try:
            from core.evidence_triage import reopen_item
            reopen_item(log, case_dir, item, unit if level == "class" else None,
                        f"triage: {unit.get('label') or item['path']} {said}")
        except Exception:  # noqa: BLE001
            pass
    # Code leaves of the pass: a class whose data ends before the stated
    # window start is left outside_window by code, through the same check
    # a model leave takes (the window is this pass's, computed once).
    meta = ledger.setdefault("meta", {})
    if code_leaves_on() and meta.get("code_leave_window") != parts["window"]:
        # Once per window: the pass runs the code leaves again only when
        # the stated start moved (the part this kind reads).
        meta["code_leave_window"] = parts["window"]
        touched = True
        if ctx is None:
            ctx = {"window": window_start(case_dir)}
        if ctx.get("window"):
            for c in list((ledger.get("classes") or {}).values()):
                if not isinstance(c, dict) or c.get("state") not in ("pending", "relevant"):
                    continue
                item = _item_of(ledger, "class", c)
                if item.get("kind") == "memory":
                    continue
                verdict = check_leave(case_dir, ledger, c["id"], "outside_window",
                                      f"by code: its data ends before the earliest stated start {ctx['window']}",
                                      [], ctx=ctx, by_code=True)
                if verdict["ok"]:
                    _leave(case_dir, c, "outside_window", f"by code: its data ends before the earliest stated "
                           f"start {ctx['window']}", [], verdict)
                    touched = True
    if touched:
        save_ledger(case_dir, ledger)
    return reopened


@_locked
def review_reopen(log, case_dir: str | os.PathLike, points: list[dict[str, Any]], call_id: Any) -> list[str]:
    """A reviewer's open points (tools.reasoning, review points: a class
    label on a host the review says is not established) reopen each class
    they name that a model's reason left: back to pending with the point's
    text, as a due triage item of its own, once per class (``review_reopened``,
    so a class left again after its reopen is stated, never forced again).
    A code leave (a code kind, a "by code:" reason) is not reopened: the
    next code pass would leave it again. A class left "with its item:" is
    reopened alone; its item stays left. Called only by the review that
    raised the point (the synthesis hook), never by a backfill. Returns the
    reopened class ids."""
    from core.coverage_ledger import load_ledger, save_ledger
    from core.evidence_disposition import reopen
    ledger = load_ledger(case_dir)
    classes = ledger.get("classes") or {}
    out: list[tuple[dict, dict, str]] = []
    for p in points or []:
        for cid in p.get("classes") or []:
            c = classes.get(cid)
            if not isinstance(c, dict) or c.get("state") != "left" or c.get("review_reopened") \
                    or not c.get("reason_kind") or c.get("reason_kind") in CODE_KINDS \
                    or str(c.get("reason") or "").startswith("by code:"):
                continue
            why = f"reopened by review call {call_id}: {str(p.get('text') or '')[:300]}"
            reopen(c, why)
            c["review_reopened"] = call_id
            out.append((c, _item_of(ledger, "class", c), why))
    if not out:
        return []
    save_ledger(case_dir, ledger)
    from core.evidence_triage import reopen_item
    for c, item, why in out:
        try:
            reopen_item(log, case_dir, item, c, f"triage: {c.get('label')} {why}"[:400])
        except Exception:  # noqa: BLE001 - the class is pending; the item is its listing
            pass
    return [c["id"] for c, _i, _w in out]


def code_leaves_on() -> bool:
    """ATLAS_CODE_LEAVES: the kinds code decides itself (empty at build,
    unreadable on a failed read, outside_window in the reopen pass)."""
    from core.envfile import env_flag
    return env_flag("ATLAS_CODE_LEAVES", True)


def _reopen_context(case_dir, ledger: dict[str, Any], units: list[dict[str, Any]]) -> dict[str, Any]:
    """The inputs every re-judged leave shares: the window start, the hosts
    in scope, and in one native count over those hosts' exports which of the
    left items' accounts appear there."""
    named = _named_hosts(case_dir)
    ctx: dict[str, Any] = {"window": window_start(case_dir), "named": named, "accounts_in_exports": set()}
    profiles = _profiles(case_dir)
    hosts = {str(_item_of(ledger, u.get("level") or "item", u).get("host") or "").casefold() for u in units}
    accounts = sorted({p for h in hosts for p in profiles.get(h, set())})
    exports = [e for h in named for e in _host_exports(case_dir, h)]
    if accounts and exports:
        try:
            from tools.tabular import count_values
            counts = count_values(str(case_dir), accounts, exports, {a: "account" for a in accounts}).get("counts") or {}
            ctx["accounts_in_exports"] = {a for a, per in counts.items()
                                          if any((c or {}).get("full") for c in (per or {}).values())}
        except Exception:  # noqa: BLE001
            pass
    return ctx


def scope_fingerprint(case_dir) -> str:
    """What a leave was judged against: the window start, the hosts in
    scope, the attacker entities and the reader registry (the same inputs
    as scope_parts: the fingerprint changes when, and only when, a part
    does)."""
    import hashlib

    from tools.tool_capabilities import reader_registry_digest
    blob = "|".join([window_start(case_dir), ",".join(sorted(_named_hosts(case_dir))),
                     ",".join(attacker_entities(case_dir)), reader_registry_digest()])
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

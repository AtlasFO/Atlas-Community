"""Evidence items: every piece of evidence the case was handed, and
whether the run read it.

The coverage ledger's units are the finish floor (core.coverage_ledger).
An item is the reader's view beside them: each piece of evidence as it was
delivered. Every container under evidence/, at any depth, is an item of
its own: a disk or memory image with its segments, a capture, an archive.
The remaining files group by the top level of evidence/: a loose file, or
one tree per top-level folder, entered through folders that hold a single
entry. Items are grouped from the file list the unit walk reads (the
evidence profile), so a container is one for its unit and its item alike.
Items never hold the floor: they are disclosed in the report, carried into
a rerun and named before the finish.

Examined means contact, as for a unit: a successful call from a probe tool
named a path at or under one of the item's roots (its path and segments,
an image's mounts and raw exports, the folders an archive was extracted
to). A call naming only an ancestor of the item credits nothing, and a call
that records the model's own words credits nothing. For a tree or an
extracted archive the report says how many of its files and folders the
calls named, not what a recursive tool may have read.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
from pathlib import Path
from typing import Any, Callable, NamedTuple

from core.artifact_kind import is_ewf_continuation_segment

KINDS = ("image", "memory", "capture", "archive", "file", "tree")
_CLASS_KIND = {"disk": "image", "memory": "memory", "pcap": "capture"}
# The archive item kind: a top-level file of one of these suffixes is
# tracked through its extraction folders. Another container the archive
# tools open (tools/archives.py: a cab, an msi) is a file item, read by
# its declared reader.
_ARCHIVE_SUFFIXES = (".zip", ".7z", ".rar", ".tar", ".tgz", ".tbz2", ".txz", ".gz", ".bz2", ".xz")
_SPLIT_RE = re.compile(r"\.(\d{3})$")
_VMDK_EXTENT_RE = re.compile(r"^(.+)-(?:flat|s\d{3}|f\d{3})\.vmdk$", re.I)
# read_by and listed_by too: a rebuild that dropped them would turn a listing
# into a read (was_read reads an item without either as read).
_STATE_KEYS = ("status", "touched", "calls", "examined_by", "examined_at", "blocked_reason",
               "read_by", "listed_by")
# A run naming more distinct paths under one item than this
# undercounts it; a set per item would lift it at the cost of ledger size.
MAX_TOUCHED = 2000
MAX_CALLS = 200
_ARCHIVE_SCAN_CAP = 20_000


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _container_suffixes() -> tuple[str, ...]:
    from core.evidence_profile import _EXT_CLASS
    return tuple(e for e, c in _EXT_CLASS.items() if c in ("disk", "memory")) + _ARCHIVE_SUFFIXES


def _head(rel: str, present: set[str]) -> str:
    """The first segment a continuation segment is read through, "" for
    anything else. A numbered .002 folds into its .001 only when the stem
    names an image or an archive (or nothing), so rotated logs stay apart."""
    folder, _, name = rel.rpartition("/")
    cand = ""
    split = _SPLIT_RE.search(name)
    vmdk = _VMDK_EXTENT_RE.match(name)
    if is_ewf_continuation_segment(name):
        cand = name[:-2] + "01"
    elif split and int(split.group(1)) > 1:
        stem = name[:-4]
        if "." not in stem or stem.lower().endswith(_container_suffixes()):
            cand = stem + ".001"
    elif vmdk:
        cand = vmdk.group(1) + ".vmdk"
    if cand and folder:
        cand = f"{folder}/{cand}"
    return cand if cand in present else ""


def _kind(rel: str, cls: str, segmented: bool) -> str:
    """The container kind of a file, "" for a file that is not one."""
    if cls in _CLASS_KIND:
        return _CLASS_KIND[cls]
    low = rel.lower()
    base = low[:-4] if segmented and _SPLIT_RE.search(low) else low
    if base.endswith(_ARCHIVE_SUFFIXES):
        return "archive"
    return "image" if segmented else ""


def _split(files: list[dict[str, Any]]) -> tuple[dict[str, tuple[str, list[str]]], list[str]]:
    """Containers (head -> kind and segments) and the remaining files."""
    from core.coverage_ledger import is_noise_path
    cls: dict[str, str] = {}
    for f in files or []:
        if not isinstance(f, dict):
            continue
        rel = str(f.get("path") or "").replace("\\", "/").lstrip("./")
        if rel and "/" not in rel:
            rel = f"evidence/{rel}"
        if rel.startswith("evidence/") and not is_noise_path(rel):
            cls[rel] = str(f.get("class") or "")
    present = set(cls)
    segments: dict[str, list[str]] = {}
    heads: list[str] = []
    for rel in sorted(cls):
        head = _head(rel, present)
        if head:
            segments.setdefault(head, []).append(rel)
        else:
            heads.append(rel)
    containers: dict[str, tuple[str, list[str]]] = {}
    rest: list[str] = []
    for rel in heads:
        kind = _kind(rel, cls[rel], rel in segments)
        if kind:
            containers[rel] = (kind, segments.get(rel, []))
        else:
            rest.append(rel)
    return containers, rest


def _new(path: str, kind: str, segments: list[str] | None = None) -> dict[str, Any]:
    from core.coverage_ledger import _unit_id
    return {"id": _unit_id(path), "path": path, "kind": kind, "segments": list(segments or []),
            "status": "unseen", "touched": [], "calls": [], "examined_by": None,
            "examined_at": None, "blocked_reason": ""}


def build_items(files: list[dict[str, Any]], prev: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Items from the evidence profile's file list, keyed by id; the state
    of an item whose path is unchanged is carried over from ``prev``."""
    containers, rest = _split(files)
    found = [_new(rel, kind, segs) for rel, (kind, segs) in containers.items()]
    top: dict[str, Any] = {}
    for rel in rest:
        node = top
        parts = rel.split("/")[1:]
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = None
    for name, node in sorted(top.items()):
        path = f"evidence/{name}"
        while isinstance(node, dict) and len(node) == 1:
            (sub, node), = node.items()
            path = f"{path}/{sub}"
        found.append(_new(path, "file" if node is None else "tree"))
    items: dict[str, dict[str, Any]] = {}
    for item in found:
        old = (prev or {}).get(item["id"])
        if isinstance(old, dict) and old.get("path") == item["path"]:
            item.update({k: old[k] for k in _STATE_KEYS if k in old})
        items[item["id"]] = item
    return items


# ── contact ──────────────────────────────────────────────────────────────

def _extraction_dirs(ledger: dict[str, Any], item: dict[str, Any]) -> list[str]:
    """Case-relative folders the run extracted an archive item to."""
    own = {s.casefold() for s in [item["path"], *(item.get("segments") or [])]}
    return [str(u.get("path")) for u in (ledger.get("units") or {}).values()
            if isinstance(u, dict) and u.get("kind") == "derived"
            and str(u.get("source_rel") or "").casefold() in own]


def _roots(ledger: dict[str, Any]) -> list[tuple[str, str]]:
    """(casefolded root, item id), longest first, so a container inside a
    tree takes what lies under it."""
    out: list[tuple[str, str]] = []
    for iid, item in (ledger.get("items") or {}).items():
        if not isinstance(item, dict):
            continue
        roots = [item["path"], *(item.get("segments") or [])]
        if item.get("kind") == "archive":
            roots += _extraction_dirs(ledger, item)
        out += [(r.rstrip("/").casefold(), iid) for r in roots if r]
    return sorted(out, key=lambda r: -len(r[0]))


def observe(ledger: dict[str, Any], case_root: Path, reads: dict[str, Any], *,
            tool: str = "", call_id: str = "", content: bool | None = None,
            extent: dict[str, Any] | None = None) -> bool:
    """Credit the items a successful probe call read or named (``reads``:
    core.evidence_identity.call_reads): an image item by an in-image name of
    it (a handle, the readable form, an icat argument list, a mount, the
    image file or a segment), any other item by a file of it the call
    named. A copy extracted from an image credits the extraction, not the
    image (the coverage ledger's rule). Returns whether anything changed;
    the caller saves the ledger. ``content``: the call read content
    (core.coverage_ledger.reads_content when not given); a listing, or a
    file reached only through a folder the call listed, records
    ``listed_by``, a read ``read_by``. ``extent``: the call read its file
    in part (core.coverage_ledger.read_extent); the item that is that file
    gets the read in part (read_mark), any item holding it a plain read."""
    if content is None:
        from core.coverage_ledger import reads_content
        content = reads_content(tool) if tool else True
    items = ledger.get("items")
    if not isinstance(items, dict) or not items or _own_words(tool or ""):
        return False
    # A folder the call was pointed at is touched as that folder, never as
    # the files below it (a search over evidence/ examined no item).
    swept = set(reads.get("folder", ())) - set(reads.get("content", ())) - set(reads.get("processed", ()))
    named = {str(i).casefold(): True for i in reads.get("images", ())}
    for key in ("content", "processed", "listed"):
        for kind, ident in (x[:2] for x in reads.get(key, ()) if len(x) == 2):
            if kind == "file" and (kind, ident) not in swept:
                low = str(ident).casefold()
                named[low] = named.get(low, False) or key != "listed"
    for f in reads.get("folders", ()):
        named[str(f).casefold()] = True
    roots = _roots(ledger)
    # The file a read in part scanned: a file the call read by its path.
    scanned = {str(i).casefold() for k, i in (x[:2] for x in reads.get("content", ()) if len(x) == 2)
               if k == "file"} if extent else set()
    changed = False
    for n in sorted(named):
        for root, iid in roots:
            if n == root or n.startswith(root + "/"):
                changed |= _touch(items[iid], n, tool, call_id, content and named[n],
                                  extent if n == root and n in scanned else None)
                break
    return changed


def _own_words(tool: str) -> bool:
    """A call whose arguments are the model's own words, by the registry the
    citation judge uses (core.forensic_citation): a finding or a coverage
    verdict that names a file is no read of it. A job's start runs its tool
    over the evidence it names, and credits it once the job's outcome says
    the job read it (tools.jobs._credit_collected); the other job tools name
    only a job id."""
    if tool.startswith("job_"):
        return False
    from core.forensic_citation import own_words_entry
    return own_words_entry({"type": "tool_call", "cmd": f"<py>:{tool}"})


def read_mark(current: dict[str, Any] | None, call_id: str, tool: str,
              extent: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The ``read_by`` a read leaves on a unit or an item, None to keep the
    current one. The first whole read stands ({"call_id", "tool"}); a read in
    part (``extent``, core.coverage_ledger.read_extent) adds ``scanned`` (its
    from and to cursors), ``done`` and ``total``; a whole read replaces a
    read in part, and a farther read in part a nearer one. A mark that names
    no call (its writer had no call id) gives way to a read with one that read
    as far or farther: a whole read to a whole read, a read in part to a read
    as far; a nearer read in part never replaces it."""
    from core.coverage_ledger import extent_key
    new: dict[str, Any] = {"call_id": call_id, "tool": tool}
    if extent:
        new.update(scanned=[list(extent["from"]), list(extent["to"])], end=bool(extent.get("end")),
                   done=extent.get("done"), total=extent.get("total"))
        if extent.get("kind") == "filter":
            # A filter's scan (core.coverage_ledger.read_part): ranked below
            # every page (extent_key), its filters for the item's reason.
            new.update(kind="filter", filters=list(extent.get("filters") or []),
                       **({"chain": True} if extent.get("chain") else {}))
    if not current:
        return new
    fills = bool(call_id) and not current.get("call_id")
    if "scanned" not in current:
        return new if fills and not extent else None
    if not extent:
        return new

    def key(mark: dict[str, Any]) -> tuple:
        frm, to = (mark.get("scanned") or [[0, 0], [0, 0]])[:2]
        return extent_key({"from": frm, "to": to, "end": mark.get("end"), "kind": mark.get("kind"),
                           "chain": mark.get("chain")})
    return new if key(new) > key(current) or (fills and key(new) == key(current)) else None


def first_mark(current: dict[str, Any] | None, call_id: str, tool: str) -> dict[str, Any] | None:
    """The mark of the first call of a kind (``listed_by``, ``examined_by``),
    None to keep the current one: the first call stands, and a mark that names
    no call is filled by the next call that has an id."""
    if current and (current.get("call_id") or not call_id):
        return None
    return {"call_id": call_id, "tool": tool}


def _touch(item: dict[str, Any], path: str, tool: str, call_id: str, content: bool = True,
           extent: dict[str, Any] | None = None) -> bool:
    changed = False
    # Listed and read kept apart: the first call of each kind (a read in part
    # gives way to a whole read or a farther page: read_mark).
    key = "read_by" if content else "listed_by"
    mark = read_mark(item.get(key), call_id, tool, extent) if content else first_mark(item.get(key), call_id, tool)
    if mark is not None:
        item[key] = mark
        changed = True
    touched = item.setdefault("touched", [])
    if path not in touched and len(touched) < MAX_TOUCHED:
        touched.append(path)
        changed = True
    calls = item.setdefault("calls", [])
    if call_id and call_id not in calls and len(calls) < MAX_CALLS:
        calls.append(call_id)
        changed = True
    if item.get("status") != "examined":
        item.update(status="examined", examined_at=_utcnow(), blocked_reason="",
                    examined_by={"call_id": call_id, "tool": tool})
        changed = True
    elif isinstance(item.get("examined_by"), dict) and first_mark(item["examined_by"], call_id, tool):
        item["examined_by"] = {"call_id": call_id, "tool": tool}
        changed = True
    return changed


def reset(ledger: dict[str, Any]) -> int:
    """Every item back to unseen, for a cleared run. Returns how many changed."""
    n = 0
    for item in (ledger.get("items") or {}).values():
        if isinstance(item, dict) and (item.get("status") != "unseen" or item.get("touched")
                                       or item.get("read_by") or item.get("listed_by")):
            item.update(status="unseen", touched=[], calls=[], examined_by=None,
                        examined_at=None, blocked_reason="", read_by=None, listed_by=None)
            n += 1
    return n


def find(ledger: dict[str, Any], path: str) -> dict[str, Any] | None:
    from core.coverage_ledger import _norm_rel
    want = _norm_rel(path).rstrip("/").casefold()
    for item in (ledger.get("items") or {}).values():
        if isinstance(item, dict) and str(item.get("path") or "").casefold() == want:
            return item
    return None


# ── what the report, the rerun and the checks read ───────────────────────

def _ancestors(rel: str, root: str) -> list[str]:
    parts = rel.split("/")
    depth = root.count("/") + 1
    return ["/".join(parts[:i]) for i in range(depth, len(parts))]


def _files_under(case_root: Path, rel_dir: str) -> list[str]:
    out: list[str] = []
    for dirpath, _dirs, names in os.walk(case_root / rel_dir):
        for name in names:
            out.append(os.path.relpath(os.path.join(dirpath, name), case_root).replace(os.sep, "/"))
            if len(out) >= _ARCHIVE_SCAN_CAP:
                return out
    return out


def rows(case_dir: str | os.PathLike, ledger: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every item with, for a tree or an extracted archive, the number of
    files it holds and how many of its files and folders the calls named."""
    from core.coverage_ledger import load_ledger
    case_root = Path(case_dir).resolve()
    ledger = ledger if ledger is not None else load_ledger(case_root)
    items = ledger.get("items")
    if not isinstance(items, dict) or not items:
        return []
    rest: list[str] | None = None
    out: list[dict[str, Any]] = []
    for item in sorted((i for i in items.values() if isinstance(i, dict)), key=lambda i: i["path"]):
        row = dict(item)
        files: list[str] = []
        roots: list[str] = []
        if item.get("kind") == "tree":
            if rest is None:
                try:
                    from core.evidence_profile import ensure_evidence_profile
                    rest = _split(ensure_evidence_profile(str(case_root)).get("files") or [])[1]
                except Exception:  # noqa: BLE001 - no profile, no counts
                    rest = []
            prefix = item["path"].casefold() + "/"
            files = [r.casefold() for r in rest if r.casefold().startswith(prefix)]
            roots = [item["path"].casefold()]
        elif item.get("kind") == "archive":
            for d in _extraction_dirs(ledger, item):
                files += [f.casefold() for f in _files_under(case_root, d)]
                roots.append(d.rstrip("/").casefold())
            # An extraction folder registered below another one (a tool call
            # registers its output folder and the folder of each file it
            # reports) is walked with it: each file counts once.
            files = list(dict.fromkeys(files))
        if files:
            touched = set(item.get("touched") or [])
            folders = {a for f in files for r in roots if f.startswith(r + "/") for a in _ancestors(f, r)}
            folders |= set(roots)
            row.update(files=len(files), named_files=len(touched & set(files)),
                       named_folders=len(touched & folders))
        out.append(row)
    return out


def withheld_test(case_dir: str | os.PathLike) -> Callable[[dict[str, Any]], bool]:
    """Which items the report lists without a name under a standing
    handling stop: a media file, and anything on a device handed over."""
    case_root = Path(case_dir).resolve()
    try:
        from core import handling_stop as hs
        st = hs.state(case_root)
    except Exception:  # noqa: BLE001
        st = None
    if not st:
        return lambda item: False
    roots = hs.device_paths(case_root, st.get("device") or "") if st.get("frame") in hs.HANDOVER_FRAMES else []

    def test(item: dict[str, Any]) -> bool:
        p = case_root / str(item.get("path") or "")
        if roots and hs._under(str(p), roots):
            return True
        return item.get("kind") != "tree" and hs.path_is_media(p)
    return test


def _honest() -> bool:
    from core.deferred_intents import coverage_honesty_on
    return coverage_honesty_on()


def was_read(item: dict[str, Any]) -> bool:
    """Whether an item counts as examined: under ATLAS_COVERAGE_HONESTY a
    call read its content (a listing identifies it without reading it);
    else any probe. An item touched before the split (no read_by or
    listed_by recorded) keeps its old status."""
    if item.get("status") != "examined":
        return False
    if not _honest() or not (item.get("read_by") or item.get("listed_by")):
        return True
    return bool(item.get("read_by"))


def counts(item_rows: list[dict[str, Any]]) -> dict[str, int]:
    c = {"total": len(item_rows), "examined": 0, "blocked": 0, "unseen": 0, "read": 0, "listed_only": 0}
    for r in item_rows:
        if r.get("status") == "blocked":
            c["blocked"] += 1
        elif was_read(r):
            c["examined"] += 1
            c["read"] += 1
        else:
            c["unseen"] += 1
            if r.get("status") == "examined":
                c["listed_only"] += 1
    return c


def unseen(case_dir: str | os.PathLike | None, *, limit: int = 40) -> list[str]:
    """Paths of the items no call has read, blocked ones and ones handed
    over under a handling stop left out: what a rerun still has to do."""
    if not case_dir:
        return []
    try:
        from core.coverage_ledger import load_ledger
        items = load_ledger(case_dir).get("items") or {}
        withheld = withheld_test(case_dir)
    except Exception:  # noqa: BLE001
        return []
    out = [str(i["path"]) for i in sorted((i for i in items.values() if isinstance(i, dict)),
                                          key=lambda i: i["path"])
           if i.get("status") != "blocked" and not was_read(i) and not withheld(i)]
    return out[:limit]


_T = {
    "en": {
        "title": "Evidence coverage",
        "summary": "{examined} of {total} delivered items examined, {blocked} blocked, {unseen} not examined.",
        "legend": ("Examined means a tool call read the item (contact, not full analysis): for an image, "
                   "its content was reached through a mount, an export or a read. For a folder or an "
                   "extracted archive the status says how many of its files and folders the calls named."),
        # Under coverage honesty the status of a folder is a call, not a count
        # (_status), and the headline carries the depth its rows state.
        "legend_read": ("Examined means a tool call read the item (contact, not full analysis): for an image, "
                        "its content was reached through a mount, an export or a read. For a folder or an "
                        "extracted archive the status names the first call that read a file of it (or that only "
                        "listed it), not how much of it was read: Evidence Gaps list its high-value files no "
                        "call read, by file or by content class."),
        "summary_inside": "; inside the images {read} of {total} high-value files read.",
        "head": "| Item | Kind | Status | Examined by | Findings |",
        "unseen": "not examined", "examined": "examined", "blocked": "blocked",
        "named": "examined: named {n} of {m} files", "folders": " and {k} folders",
        "segments": " (+{n} segments)", "withheld": "withheld under the handling stop",
        "call": "call {id}", "call_ref": " (call {id})",
        "gap_unseen": "- Not examined: {name} ({kind}); no content of it was read.",
        "gap_blocked": "- Blocked: {name} ({kind}): {reason}",
        "gap_listed": "- Listed only, content never read: {name} ({kind}): {tool} listed it{call}; no file inside it was read.",
        "gap_volume": "- Volume not opened: {name} offset_sectors={start}{desc}{text}{call}",
        "listed_only": "listed only: {tool}{call}", "read": "read: {tool}{call}",
        "read_part": "read in part: {tool}{call}",
        "inside": "; {read} of {total} high-value files read inside",
        "void": "; no row holds a value in column {cols} ({calls})",
        "void_in": "; no row of {file} holds a value in column {cols} ({calls})",
        "void_more": "; {n} more table(s) with such a column",
        "image": "image", "memory": "memory", "capture": "capture", "archive": "archive",
        "file": "file", "tree": "folder",
    },
    "de": {
        "title": "Auswertung der Beweismittel",
        "summary": "{examined} von {total} gelieferten Beweismitteln ausgewertet, {blocked} blockiert, {unseen} nicht ausgewertet.",
        "legend": ("Ausgewertet heißt, ein Werkzeugaufruf hat das Beweismittel gelesen (Kontakt, keine vollständige "
                   "Analyse): bei einem Abbild wurde sein Inhalt über eine Einbindung, einen Export oder einen "
                   "Lesezugriff erreicht. Bei einem Ordner oder einem entpackten Archiv nennt der Status, wie viele "
                   "seiner Dateien und Ordner die Aufrufe benannt haben."),
        "legend_read": ("Ausgewertet heißt, ein Werkzeugaufruf hat das Beweismittel gelesen (Kontakt, keine "
                        "vollständige Analyse): bei einem Abbild wurde sein Inhalt über eine Einbindung, einen "
                        "Export oder einen Lesezugriff erreicht. Bei einem Ordner oder einem entpackten Archiv "
                        "nennt der Status den ersten Aufruf, der eine Datei daraus gelesen (oder es nur "
                        "aufgelistet) hat, nicht wie viel davon gelesen wurde: die Beweislücken führen seine "
                        "wertvollen Dateien, die kein Aufruf gelesen hat, je Datei oder je Inhaltsklasse."),
        "summary_inside": "; in den Abbildern {read} von {total} wertvollen Dateien gelesen.",
        "head": "| Beweismittel | Art | Status | Ausgewertet durch | Erkenntnisse |",
        "unseen": "nicht ausgewertet", "examined": "ausgewertet", "blocked": "blockiert",
        "named": "ausgewertet: {n} von {m} Dateien benannt", "folders": " und {k} Ordner",
        "segments": " (+{n} Segmente)", "withheld": "zurückgehalten wegen des Umgangsstopps",
        "call": "Aufruf {id}", "call_ref": " (Aufruf {id})",
        "gap_unseen": "- Nicht ausgewertet: {name} ({kind}); kein Inhalt davon wurde gelesen.",
        "gap_blocked": "- Blockiert: {name} ({kind}): {reason}",
        "gap_listed": "- Nur aufgelistet, Inhalt nie gelesen: {name} ({kind}): {tool} hat es aufgelistet{call}; keine Datei darin wurde gelesen.",
        "gap_volume": "- Volume nicht geöffnet: {name} offset_sectors={start}{desc}{text}{call}",
        "listed_only": "nur aufgelistet: {tool}{call}", "read": "gelesen: {tool}{call}",
        "read_part": "teilweise gelesen: {tool}{call}",
        "inside": "; {read} von {total} wertvollen Dateien darin gelesen",
        "void": "; keine Zeile enthält einen Wert in Spalte {cols} ({calls})",
        "void_in": "; keine Zeile von {file} enthält einen Wert in Spalte {cols} ({calls})",
        "void_more": "; {n} weitere Tabelle(n) mit einer solchen Spalte",
        "image": "Abbild", "memory": "Arbeitsspeicher", "capture": "Mitschnitt", "archive": "Archiv",
        "file": "Datei", "tree": "Ordner",
    },
}


def _tx(language: str) -> dict[str, str]:
    return _T["de" if language == "de" else "en"]


def _name(row: dict[str, Any], withheld: bool, tx: dict[str, str]) -> str:
    if withheld:
        return tx["withheld"]
    segs = row.get("segments") or []
    return f"`{row['path']}`" + (tx["segments"].format(n=len(segs)) if segs else "")


def _legend(item_rows: list[dict[str, Any]], tx: dict[str, str]) -> str:
    """The legend whose folder sentence says what _status prints for the
    rows at hand: the call mark under coverage honesty, the count of named
    files for an item touched before listed and read were kept apart."""
    counted = any(r.get("status") == "examined" and r.get("files") and not (r.get("read_by") or r.get("listed_by"))
                  for r in item_rows)
    return tx["legend_read" if _honest() and not counted else "legend"]


def item_hosts(case_dir: str | os.PathLike, ledger: dict[str, Any] | None = None, *,
               known: list[str] | None = None,
               links: dict[str, Any] | None = None) -> list[tuple[dict[str, Any], str]]:
    """``(item, host)`` of every delivered item the report names, in the
    item table's path order: an item withheld under a handling stop
    (withheld_test) is left out. The host is resolved now, from the Evidence
    Links as they stand (core.evidence_links.host_of_path over the case's
    known hosts; the hosts and the links each read once), and is "" when no
    known case host names the item, so a label the case does not take as a
    host (core.forensic_citation.NON_HOST_LABELS) is none. The host an item
    stored when the ledger was built (the evidence disposition's ``host``)
    is not read: after a relink the item names its new label."""
    from core.coverage_ledger import load_ledger
    from core.evidence_links import host_of_path, load_evidence_links
    from core.forensic_citation import known_case_hosts
    root = Path(case_dir).resolve()
    ledger = ledger if ledger is not None else load_ledger(root)
    items = ledger.get("items")
    if not isinstance(items, dict) or not items:
        return []
    known = known_case_hosts(root) if known is None else known
    links = load_evidence_links(root) if links is None else links
    fold = {h.casefold(): h for h in known if h}
    withheld = withheld_test(root)
    out: list[tuple[dict[str, Any], str]] = []
    for item in sorted((i for i in items.values() if isinstance(i, dict) and i.get("path")), key=lambda i: i["path"]):
        if not withheld(item):
            host = host_of_path(root, str(item["path"]), hosts=known, links=links)
            out.append((item, fold.get(host.casefold(), "")))
    return out


def delivered_hosts(case_dir: str | os.PathLike, ledger: dict[str, Any] | None = None) -> list[str]:
    """The case hosts the delivered items belong to (item_hosts), each once,
    in the item table's path order; only known case hosts, never a path. A
    tree lying above several item folders (_units_of) belongs also to the
    host each of those folders resolves to (host_of_path of the folder), so
    one tree item over evidence/hosts/<HOST>/ names every host it holds."""
    from core.coverage_ledger import load_ledger
    from core.evidence_links import host_of_path, load_evidence_links
    from core.forensic_citation import known_case_hosts
    root = Path(case_dir).resolve()
    ledger = ledger if ledger is not None else load_ledger(root)
    known = known_case_hosts(root)
    links = load_evidence_links(root)
    fold = {h.casefold(): h for h in known if h}
    folders = _unit_memo(root, ledger)[0]
    out: list[str] = []
    seen: set[str] = set()
    for item, host in item_hosts(root, ledger, known=known, links=links):
        names = [host]
        if item.get("kind") == "tree":
            names += [fold.get(host_of_path(root, u, hosts=known, links=links).casefold(), "")
                      for u in _units_of(root, item, folders) if _below(u, str(item["path"]))]
        for name in names:
            if name and name.casefold() not in seen:
                seen.add(name.casefold())
                out.append(name)
    return out


class MachineHosts(NamedTuple):
    """The machines among a case's delivered items (machine_hosts). Unit
    paths are evidence folders, never hosts: only the one-host test reads
    ``hostless`` and ``units``."""
    resolved: tuple[str, ...]      # known host of each machine that has one (its own, or its unit's)
    hostless: tuple[str, ...]      # case path of the unit of each machine no known host names
    units: tuple[str, ...]         # case path of every machine's unit, hosted or not
    bound: frozenset[str]          # casefolded known labels a links row names a delivered item (or unit) by path
    loose: int                     # hostless memory images lying directly in evidence/


# Per case: (the ledger's item path set, the item folders of each top-level
# folder, whether a unit holds a collected installation). Delivered evidence
# does not change while its item set stays the same; a rebuilt ledger with
# another item set drops the entry.
_UNIT_MEMO: dict[str, tuple[frozenset[str], dict[str, list[str]], dict[str, bool]]] = {}


def _unit_memo(root: Path, ledger: dict[str, Any]) -> tuple[dict[str, list[str]], dict[str, bool]]:
    paths = frozenset(str(i.get("path")) for i in (ledger.get("items") or {}).values() if isinstance(i, dict))
    memo = _UNIT_MEMO.get(str(root))
    if memo is None or memo[0] != paths:
        memo = _UNIT_MEMO[str(root)] = (paths, {}, {})
    return memo[1], memo[2]


def _under(path: str, unit: str) -> bool:
    low, u = path.casefold(), unit.casefold()
    return low == u or low.startswith(u + "/")


def _below(unit: str, path: str) -> bool:
    """Whether ``unit`` is a folder strictly below the item ``path``."""
    return unit.casefold() != path.casefold() and _under(unit, path)


def _units_of(root: Path, item: dict[str, Any], folders: dict[str, list[str]]) -> list[str]:
    """The units of a delivered item, split as core.evidence_links
    .derive_hosts splits the layout: the item folder (_host_folders) of its
    top-level folder that holds the item; for a tree lying above item
    folders of its top-level folder, each of those folders (build_items
    makes one tree item of evidence/hosts/{WS01,WS02}/..., derive two
    hosts); a disk image lying directly in evidence/ is its own unit, and a
    memory image or a file lying there has none (""). ``folders`` is the
    per-case memo of each top-level folder's item folders."""
    from core.evidence_links import _host_folders
    path = str(item["path"])
    parts = path.split("/")
    if len(parts) <= 2 and item.get("kind") != "tree":
        return [path if item.get("kind") == "image" else ""]
    top = "/".join(parts[:2])
    if top not in folders:
        folders[top] = [u for _label, u in _host_folders(root / top, top)] or [top]
    held = next((u for u in folders[top] if _under(path, u)), "")
    if held:
        return [held]
    below = [u for u in folders[top] if _below(u, path)] if item.get("kind") == "tree" else []
    return below or [top]


def machine_hosts(case_dir: str | os.PathLike, ledger: dict[str, Any] | None = None) -> MachineHosts | None:
    """The machines of the delivered items (item_hosts) and the hosts they
    resolve to, or None when no delivered item is a machine. A machine is a
    disk or memory image, or a tree or file whose unit holds a collected
    Windows installation (a Windows/System32/config with a SYSTEM hive:
    core.baseline._find_config_dirs, the test derive_hosts applies); an
    archive, a capture or other files are none (derive reads no archive).
    Units as _units_of: a tree above several item folders is a machine per
    folder holding an installation, each resolved by its own folder path
    (host_of_path) and binding the label a links row names it by
    (path_label). A machine no known host names takes the host of another
    machine of its unit; a capture, an archive or other files named after a
    host lend none (their token binds nothing). Else its unit stands for a
    host of its own (``hostless``). Limit: a collected tree of another
    system (no Windows/System32/config) holds no installation by this test
    and is no machine, as in derive."""
    from core.baseline import _find_config_dirs
    from core.coverage_ledger import load_ledger
    from core.evidence_links import host_of_path, load_evidence_links, path_label
    from core.forensic_citation import known_case_hosts
    root = Path(case_dir).resolve()
    ledger = ledger if ledger is not None else load_ledger(root)
    links = load_evidence_links(root)
    known = known_case_hosts(root)
    fold = {h.casefold(): h for h in known if h}
    rows = item_hosts(root, ledger, known=known, links=links)
    folders, installs = _unit_memo(root, ledger)

    def installed(unit: str) -> bool:
        if unit not in installs:
            try:
                installs[unit] = bool(_find_config_dirs(root / unit, max_depth=6))
            except Exception:  # noqa: BLE001 - an unreadable folder holds no installation
                installs[unit] = False
        return installs[unit]

    def label(path: str) -> str:
        lab = path_label(path, root, links=links)
        return lab.casefold() if lab and lab.casefold() in fold else ""

    bound = {lab for item, _h in rows if (lab := label(str(item["path"])))}
    machines: list[tuple[str, str]] = []          # (unit, own host) per machine
    for item, host in rows:
        kind, path = item.get("kind"), str(item["path"])
        for unit in _units_of(root, item, folders):
            split = _below(unit, path)
            if split and (lab := label(unit)):
                bound.add(lab)
            if not (kind in ("image", "memory") or (kind in ("tree", "file") and unit and installed(unit))):
                continue
            own = fold.get(host_of_path(root, unit, hosts=known, links=links).casefold(), "") if split else host
            machines.append((unit, own))
    if not machines:
        return None
    resolved: list[str] = []
    hostless: list[str] = []
    units: list[str] = []
    loose = 0
    for unit, host in machines:
        if unit:
            units.append(unit)
        if not host and unit:
            host = next((h for u, h in machines if h and u == unit), "")
        if host:
            resolved.append(host)
        elif unit:
            hostless.append(unit)
        else:
            loose += 1
    return MachineHosts(tuple(resolved), tuple(hostless), tuple(units), frozenset(bound), loose)


def _call_ref(by: dict[str, Any], tx: dict[str, str]) -> str:
    """" (call N)" for a mark that names its call, "" for one that names none."""
    return tx["call_ref"].format(id=by["call_id"]) if by.get("call_id") else ""


def _status(row: dict[str, Any], tx: dict[str, str]) -> str:
    st = row.get("status")
    if st == "blocked":
        return tx["blocked"] + (f": {str(row.get('blocked_reason') or '')[:160]}" if row.get("blocked_reason") else "")
    if st != "examined":
        return tx["unseen"]
    if _honest() and (row.get("read_by") or row.get("listed_by")):
        by = row.get("read_by") or row.get("listed_by")
        word = ("read_part" if "scanned" in by else "read") if row.get("read_by") else "listed_only"
        return tx[word].format(tool=by.get("tool") or "?", call=_call_ref(by, tx))
    if row.get("files"):
        return (tx["named"].format(n=row.get("named_files", 0), m=row["files"])
                + (tx["folders"].format(k=row["named_folders"]) if row.get("named_folders") else ""))
    return tx["examined"]


# ── columns without a value ──────────────────────────────────────────────
# A table call that filtered or grouped on a column no row holds a value in
# says so in its result and its trace stamp (tools.tabular, core.middleware
# _result_meta: void_sources). Everything the report and the answer sheet say
# of it is derived here, from the trace, never stored a second time.

def _case_path(root: str, source: str) -> str:
    """A stamped table path as the case names it: inside the case its
    case-relative path, else the path as stamped."""
    if os.path.isabs(source):
        try:
            rel = os.path.relpath(os.path.realpath(source), root)
        except ValueError:
            return source
        return source if rel.startswith("..") else rel.replace(os.sep, "/")
    return source.replace(os.sep, "/").strip("/")


def void_reads(case_dir: str | os.PathLike | None,
               entries: list[dict[str, Any]] | None = None) -> tuple[dict[str, dict[str, list]], dict]:
    """The tables a call filtered or grouped on a column no row holds a
    value in: ``{case path of the table: {column: [call ids]}}``, and for a
    call whose stamp reached its bound ``{call id: sources it does not
    name}``. The one reader of that fact: the scope rows, the code-made
    limitation and the answer sheet say it from here. A table is keyed by
    its path inside the case, as the items and the work order's targets
    name it."""
    if not case_dir:
        return {}, {}
    if entries is None:
        from core.execution_log import trace_entries
        entries = trace_entries(case_dir) or []
    root = os.path.realpath(str(case_dir))
    tables: dict[str, dict[str, list]] = {}
    cut: dict = {}
    for e in entries:
        meta = e.get("result_meta") if isinstance(e, dict) else None
        per = meta.get("void_sources") if isinstance(meta, dict) else None
        if not isinstance(per, dict) or e.get("success") is False:
            continue
        cid = e.get("call_id")
        for source, cols in per.items():
            for c in cols if isinstance(cols, list) else []:
                calls = tables.setdefault(_case_path(root, str(source)), {}).setdefault(str(c), [])
                if cid not in calls:
                    calls.append(cid)
        if isinstance(meta.get("void_sources_cut"), int) and meta["void_sources_cut"] > 0:
            cut[cid] = meta["void_sources_cut"]
    return tables, cut


def void_under(tables: dict[str, dict[str, list]], path: str, case_dir: str | os.PathLike) -> list[str]:
    """Of the void tables, those that are ``path`` or lie under it. The
    path is named as void_reads keys a table (_case_path): case-relative
    inside the case, as written outside it (a mount path stays absolute)."""
    low = _case_path(os.path.realpath(str(case_dir)), str(path or "")).rstrip("/").casefold()
    return [rel for rel in sorted(tables) if low and (rel.casefold() == low or rel.casefold().startswith(low + "/"))]


def _void_calls(cols: dict[str, list]) -> str:
    return ", ".join(str(c) for c in sorted({i for ids in cols.values() for i in ids if isinstance(i, int)}))


def void_phrase(rel: str, cols: dict[str, list], named: bool = True) -> str:
    """One table's fact as a block for the model states it: the names
    JSON-quoted (core.coverage_ledger.shown_name), so a column or file name
    forges no line of the block."""
    from core.coverage_ledger import shown_name
    return (f"no row{' of ' + shown_name(rel) if named else ''} holds a value in column "
            f"{', '.join(shown_name(c, limit=80) for c in cols)} (call {_void_calls(cols)})")


def void_limit_line(case_dir: str | os.PathLike | None) -> str:
    """The one code-made limitation for the columns without a value: every
    table, its columns and the calls, none left out."""
    tables, cut = void_reads(case_dir)
    if not tables:
        return ""
    from core.coverage_ledger import shown_name
    bits = [f"{shown_name(rel)}: {', '.join(shown_name(c, limit=80) for c in cols)} (call {_void_calls(cols)})"
            for rel, cols in sorted(tables.items())]
    more = "".join(f"; call {cid} names {n} more table(s) not listed here" for cid, n in sorted(cut.items()))
    return ("Columns no row holds a value in, so a search or a count on them is no evidence, for or against "
            f"({len(tables)} table(s)): " + "; ".join(bits) + more)


def _void_marks(case_dir: str | os.PathLike, ledger: dict[str, Any]) -> tuple[dict[str, list[str]], dict]:
    """Per item path: the void tables at or under one of its roots (the
    item's own path, a segment, an archive's extraction folder), each under
    the longest root that holds it; and the tables themselves."""
    tables, _cut = void_reads(case_dir)
    out: dict[str, list[str]] = {}
    if tables:
        roots = _roots(ledger)
        for rel in sorted(tables):
            low = rel.casefold()
            iid = next((i for root, i in roots if low == root or low.startswith(root + "/")), None)
            if iid is not None:
                out.setdefault(str(ledger["items"][iid]["path"]), []).append(rel)
    return out, tables


def _void_clause(item_path: str, held: list[str], tables: dict[str, dict[str, list]], tx: dict[str, str]) -> str:
    """The scope row's clause. Names are escaped as a model block's are and
    a pipe as the table cell needs it, so a header holding a pipe or a line
    break stays one cell of one row."""
    from core.coverage_ledger import shown_name

    def cell(text: str) -> str:
        return shown_name(text, quote=False, limit=80).replace("|", "\\|")
    bits = []
    for rel in held[:3]:
        cols = list(tables[rel])
        names = ", ".join(cell(c) for c in cols[:8]) + (f" (+{len(cols) - 8})" if len(cols) > 8 else "")
        bits.append(tx["void" if rel.casefold() == item_path.casefold() else "void_in"].format(
            file=cell(rel), cols=names, calls=tx["call"].format(id=_void_calls(tables[rel]))))
    return "".join(bits) + (tx["void_more"].format(n=len(held) - 3) if len(held) > 3 else "")


def _finding_ids(row: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
    calls = {str(c) for c in row.get("calls") or []}
    out: list[str] = []
    for f in findings or []:
        cited = {str(c) for c in (f.get("input_call_ids") or [])}
        cited |= {str(e.get("call_id")) for e in (f.get("evidence") or []) if isinstance(e, dict)}
        fid = str(f.get("finding_id") or f.get("id") or "")
        if fid and calls & cited and fid not in out:
            out.append(fid)
    return out


def report_lines(case_dir: str | os.PathLike, findings: list[dict[str, Any]] | None = None,
                 language: str = "en") -> list[str]:
    """The Scope and Evidence block: one line of counts, the legend, and a
    row per item, the ones not examined first. A table item, or an item
    holding tables, whose filtered or grouped column no row holds a value in
    says so in its status (_void_clause)."""
    from core.coverage_ledger import load_ledger
    ledger = load_ledger(Path(case_dir).resolve())
    item_rows = rows(case_dir, ledger)
    if not item_rows:
        return []
    try:
        void_of, void_tables = _void_marks(case_dir, ledger)
    except Exception:  # noqa: BLE001 - the rows stand without the clause
        void_of, void_tables = {}, {}
    tx = _tx(language)
    withheld = withheld_test(case_dir)
    inside: dict = {}
    try:
        from core.contents_index import index_status_on, inside_counts
        if index_status_on():
            inside = inside_counts(case_dir).get("per_image") or {}
    except Exception:  # noqa: BLE001
        inside = {}
    # The headline counts contact; beside it the depth, as the sum of the
    # inside counts the rows below print, so the two cannot disagree. No
    # listed image, no clause.
    held_rows = [h for r in item_rows if (h := inside.get(str(r.get("path") or "")))]
    summary = tx["summary"].format(**counts(item_rows))
    if sum(h["high_value"] for h in held_rows):
        summary = summary.rstrip(".") + tx["summary_inside"].format(
            read=sum(h["read"] for h in held_rows), total=sum(h["high_value"] for h in held_rows))
    lines = [f"**{tx['title']}:** " + summary, "", _legend(item_rows, tx), "",
             tx["head"], "|---|---|---|---|---|"]
    def rank(r: dict[str, Any]) -> float:
        if r.get("status") == "blocked":
            return 1
        if r.get("status") == "examined":
            return 2 if was_read(r) else 0.5          # listed only: after the unseen, before the read
        return 0
    for row in sorted(item_rows, key=lambda r: (rank(r), r["path"])):
        by = row.get("examined_by") or {}
        who = (tx["call"].format(id=by["call_id"]) + f" ({by.get('tool')})") if by.get("call_id") else (by.get("tool") or "—")
        fids = _finding_ids(row, findings or [])
        status = _status(row, tx)
        held = inside.get(str(row.get("path") or ""))
        if held:
            # An image listed at intake: how much of what it holds was read.
            status += tx["inside"].format(read=held["read"], total=held["high_value"])
        if void_of.get(str(row.get("path") or "")):
            status += _void_clause(str(row["path"]), void_of[str(row["path"])], void_tables, tx)
        lines.append(f"| {_name(row, withheld(row), tx)} | {tx.get(row.get('kind'), row.get('kind'))} | "
                     f"{status} | {who} | {', '.join(fids) or '—'} |")
    return lines


def _shown(text: object, limit: int) -> str:
    """Evidence text inside a gap line (a partition's name, a program's
    words): one line cut at ``limit``, escaped as the report escapes a
    statement it prints inline (core.report_assemble._md_inline), with a
    backtick made literal too, so it opens no code span over the rest of
    the line."""
    from core.report_assemble import _md_inline
    return _md_inline(" ".join(str(text or "").split())[:limit]).replace("`", "\\`")


def gap_lines(case_dir: str | os.PathLike, language: str = "en") -> list[str]:
    """Evidence Gaps: every item not examined, every blocked one with its
    reason, and after an image's own line each of its listed volumes no
    call opened (core.coverage_ledger.unopened_volumes: the status of an
    image says nothing of a volume beside the one that was read). A blocked
    image has its reason; a withheld one gets the offset and the call, no
    text of the evidence."""
    item_rows = rows(case_dir)
    tx = _tx(language)
    withheld = withheld_test(case_dir)
    images = {str(r["path"]): [str(r["path"]), *(r.get("segments") or [])] for r in item_rows
              if r.get("kind") == "image" and r.get("status") != "blocked"}
    volumes: dict[str, list[dict[str, Any]]] = {}
    if images:
        try:
            from core.coverage_ledger import unopened_volumes
            volumes = unopened_volumes(case_dir, images)
        except Exception:  # noqa: BLE001 - the item lines stand without the volume lines
            volumes = {}
    out: list[str] = []
    for row in item_rows:
        kind = tx.get(row.get("kind"), row.get("kind"))
        if row.get("status") == "blocked":
            out.append(tx["gap_blocked"].format(name=_name(row, withheld(row), tx), kind=kind,
                                                reason=str(row.get("blocked_reason") or "")[:200]))
        elif row.get("status") != "examined":
            out.append(tx["gap_unseen"].format(name=_name(row, withheld(row), tx), kind=kind))
        elif not was_read(row):
            by = row.get("listed_by") or {}
            out.append(tx["gap_listed"].format(name=_name(row, withheld(row), tx), kind=kind,
                                               tool=by.get("tool") or "?", call=_call_ref(by, tx)))
        for vol in volumes.get(str(row.get("path") or ""), ()):
            hidden = withheld(row)
            out.append(tx["gap_volume"].format(
                name=_name(row, hidden, tx), start=vol["start"],
                desc=f" ({_shown(vol['description'], 80)})" if vol["description"] and not hidden else "",
                text=f": {_shown(vol['text'], 200)}" if vol["text"] and not hidden else "",
                call=_call_ref(vol, tx)))
    return out

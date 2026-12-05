"""What evidence a token of a call names, as one identity, and what a call read.

The same file inside an image is written in many forms over a run: an index
handle with or without its volume offset, a registered extracted copy, a
path under the image's readable form, an icat argument list, a case path.
``identify`` turns each into the identities the contents index gives it:
``("entry", <entry id>)`` for a file the index lists, ``("file", <case-
relative path>)`` for a case file the index does not tie to an entry.

``call_reads`` is the one reader of a call: what its input tokens
(core.provenance.input_tokens), its command line's Sleuth Kit object form
(an icat, a tsk_recover -d) and its parser's own ``processed`` report name, split into what it read (content),
what a parser reported processing (processed) and what it only named
(listed: a listing tool's tokens, a folder, an ambiguous handle), with the
images it named in-image. Every site that decides "was this read" asks it;
none parses a call's text itself (tests/core/test_identity_pin.py).

``argument_paths`` gives the path-shaped values of a call's arguments whole,
read from the typed (or leniently parsed) arguments, so a path with a space
in it ("Root - Mailbox", "Windows PowerShell.evtx") is one token; a text
tokenizer over the command line cannot know where such a path ends.

Mechanism only: no tool or artifact names.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

# A folder expansion stops here and says how far it got.
# A fixed bound per expansion; a streaming credit per call lifts it.
FOLDER_BOUND = 5000

Identity = tuple[str, Any]

# The Sleuth Kit's argument order for one object: -o <offset> <image> <inode>
# (an NTFS address carries its type and id: 1234-128-1), the image never a
# flag; icat is the program run (a command's head, after a separator or
# sudo, by its path), not a word of another command, and takes its flags
# in any order before the image (-f/-i/-b/-o take a value), without -o
# the filesystem at sector 0, the one volume of an image without a
# partition table. tsk_recover names its object by -d <directory inode>
# among its flags and writes an output folder after the image: the
# allocated files with -a, the deleted ones too with -e, only the deleted
# ones with neither. -o takes a sector count; any other value names no
# volume. Public tool syntax. The image is a single-quoted word (an
# argument core.executor.command_line quoted: a space, a parenthesis, an
# apostrophe in its name) before a bare run, read back by _operand; the
# output folder stays a bare run, an anchor only, which still matches once
# Resolver.name has stripped the quotes off the line's ends.
_PROGRAM = r"(?:^|[;&|(]|\bsudo)\s*(?:\S*/)?"
_WORD = r"(?:'[^']*'|\S+)"
_ICAT_RE = re.compile(r"(?:^|\s)-o\s+(?P<off>\d+)\s+(?P<img>(?!-)" + _WORD + r")\s+(?P<inode>\d+(?:-\d+-\d+)?)(?:\s|$)"
                      r"|" + _PROGRAM + r"icat(?P<flags0>(?:\s+-[fibo]\s+\S+|\s+-[hrRsvV]+)*)\s+(?P<img0>(?!-)"
                      + _WORD + r")\s+(?P<inode0>\d+(?:-\d+-\d+)?)(?:\s|$)")
_RECOVER_RE = re.compile(_PROGRAM + r"tsk_recover(?P<flags>(?:\s+-[fibod]\s+\S+|\s+-[aevV]+)*)\s+(?P<img>(?!-)"
                         + _WORD + r")\s+(?P<out>(?!-)\S+)(?:\s|$)")


def _operand(word: str) -> str:
    """One operand of a recorded command line as the program received it:
    a quoted word unquoted, a bare word as written."""
    from core.executor import command_words
    words = command_words(word)
    return words[0] if len(words) == 1 else word


_VALUE_FLAG_RE = re.compile(r"-([fibod])\s+(\S+)")


def _tsk_object(value: str) -> Optional[tuple[int, str, str]]:
    """The (volume offset, image, inode) a Sleuth Kit command line names
    (an icat of one object, a tsk_recover of one directory), None for any
    other text."""
    text = " " + str(value or "") + " "
    m = _RECOVER_RE.search(text)
    if m:
        flags = dict(_VALUE_FLAG_RE.findall(m.group("flags")))
        inode = flags.get("d", "")
        if not re.fullmatch(r"\d+(?:-\d+-\d+)?", inode):
            return None
        off = flags.get("o", "0")
        return (int(off), _operand(m.group("img")), inode) if off.isdigit() else None
    m = _ICAT_RE.search(text)
    if not m:
        return None
    if m.group("img") is not None:
        return int(m.group("off")), _operand(m.group("img")), m.group("inode")
    off = dict(_VALUE_FLAG_RE.findall(m.group("flags0"))).get("o", "0")
    return (int(off), _operand(m.group("img0")), m.group("inode0")) if off.isdigit() else None


def _recovers_allocated_only(value: str) -> bool:
    """Whether a command line is a tsk_recover of allocated files only: an
    -a and no -e among its flags (a line carrying both is taken as writing
    deleted files)."""
    m = _RECOVER_RE.search(" " + str(value or "") + " ")
    letters = "".join(re.findall(r"-([aevV]+)", _VALUE_FLAG_RE.sub(" ", m.group("flags")))) if m else ""
    return "a" in letters and "e" not in letters

# The entries at one path of an image, keyed by the host the image's rows
# carry so entries_host_path (host, path NOCASE) serves the lookup.
AT_SQL = ("SELECT id, volume FROM entries WHERE host IS ? AND path = ? COLLATE NOCASE AND image = ? "
          "AND origin = 'image' AND version_of IS NULL")
# The copies' signature in one statement, so the three values come from one
# read snapshot: a fresh start in another process between two statements
# would pair the old count and rowid with the new mark, a signature a
# later state of the new run can equal.
COPIES_SIG_SQL = ("SELECT COUNT(*), MAX(rowid), (SELECT value FROM meta WHERE key = 'copies_generation') "
                  "FROM copies")

_LOCK = threading.Lock()
_NAMES: dict[tuple, "Named"] = {}
_READS: dict[tuple, dict[str, Any]] = {}
_MEMO_MAX = 50_000
# Moved by copies_rewritten and folded into every Resolver's generation: a
# registered copy's path written again changes no row of the copies table
# (no writer retires one), so the counters alone would keep the names
# resolved from it. Process-local: a reader in another process learns of
# the rewrite at its next uncached lookup (copy_state) or restart.
_EPOCH = 0


class Named(NamedTuple):
    """What one token names: its identities, the image it named in-image
    ("" for none), whether it is a folder, the expansion's (kept, total)
    when a folder bound cut it, and whether an offset-less handle matched
    entries on more than one volume (no content credit for such a name)."""
    ids: frozenset
    image: str = ""
    folder: bool = False
    cut: Optional[tuple[int, int]] = None
    ambiguous: bool = False
    inner: frozenset = frozenset()       # {("inner", image, path)}: the path in the image, any volume
    # {("file", rel)}: a path under a mount, also read as the case path it is
    # (what a volume file or folder the case knows by that path matches),
    # whichever volume's entry the read names.
    paths: frozenset = frozenset()
    # {(entry id, when)}: the registered copies the name covers that the
    # disk no longer holds as registered, each with when the disk last
    # moved there (_left_at). The name says what is there now; a recorded
    # call that began before ``when`` read the copy (_call_reads).
    was: frozenset = frozenset()


_NOTHING = Named(frozenset())


def _rel(root: Path, value: str) -> str:
    from core.contents_index import _rel as rel
    return rel(root, value).replace("\\", "/").strip("/")


def _moved(path: str) -> str:
    """The case-relative tail of an absolute path written under another
    root (a case recorded on one machine and read on another): from the
    first case directory it names (core.coverage_ledger._norm_rel), "" when
    it names none."""
    from core.coverage_ledger import _CASE_SUBDIRS, _norm_rel
    tail = _norm_rel(path)
    return tail if tail.startswith(_CASE_SUBDIRS) and not tail.startswith("evidence//") else ""


def _left_at(root: Path, rel: str, state: str) -> Optional[float]:
    """When the disk last moved at a registered copy's path that no longer
    holds the copy (contents_index.copy_state): the mtime of the file
    written there ("changed"), or of the folder a removed one sat in
    ("absent": the removal moved it). None when no disk fact says: the
    folder is gone too. An upper bound either way (a second write, another
    file added to the folder), so a call between two changes counts as
    before both."""
    try:
        return os.stat(root / rel if state == "changed" else (root / rel).parent).st_mtime
    except OSError:
        return None


def _latest_start(entry: dict) -> float:
    """The latest moment a recorded call can have begun: its record's time
    (written when the call ended, cut to the second: up to a second early)
    less the duration it recorded (rounded to a tenth); 0.0 for a record
    without a time."""
    from core.provenance import _entry_end
    end = _entry_end(entry)
    try:
        took = max(float(entry.get("elapsed_seconds") or 0.0), 0.0)
    except (TypeError, ValueError):
        took = 0.0
    return end + 1.1 - took if end else 0.0


# {case: (the copies' signature (Resolver._copies_sig), {case path,
# case-folded: the registered copies at or under it})}: Resolver.copies_at.
_COPIES_AT: dict[str, tuple[tuple, dict[str, int]]] = {}


def argument_paths(entry: dict, args: Optional[dict] = None) -> list[str]:
    """The call's path-shaped argument values, whole: each string (or list
    element) holding a separator or an image handle's "::". ``args``: the
    typed arguments when the caller has them, else the entry's recorded
    ones read leniently (core.indicators._parsed_args)."""
    args = call_args(entry, args)
    out: list[str] = []
    for v in args.values():
        for s in (v if isinstance(v, list) else [v]):
            if isinstance(s, str) and ("/" in s or "\\" in s or "::" in s) and "\n" not in s and len(s) <= 1024:
                s = s.strip()
                if s and s not in out:
                    out.append(s)
    return out


_DRIVE_RE = re.compile(r"^(?:[a-z]:|[a-z](?=/))/?", re.IGNORECASE)
# A parser's source label in front of a path ("OS:/C/...", "TSK:/..."): the
# label of a timeline's filename column, not a path segment.
_SOURCE_LABEL_RE = re.compile(r"^[a-z][a-z0-9]{1,7}:/+", re.IGNORECASE)


def norm_inner(p: str) -> str:
    """A path inside an image case-folded, one separator, no leading slash,
    source label or drive: the form an ``("inner", image, path)`` identity
    holds, so "C:\\Users\\x", "/Users/x" and "C/Users/x" are one path."""
    s = str(p or "").replace("\\", "/").strip().casefold()
    s = _SOURCE_LABEL_RE.sub("", s, count=1).strip("/")
    s = re.sub(r"/+", "/", s)
    s = _DRIVE_RE.sub("", s, count=1)
    return s.strip("/")


def call_args(entry: dict, args: Optional[dict] = None) -> dict:
    """A call's arguments: the typed ones when the caller has them, else
    the entry's recorded ones read leniently (a record cut mid-value still
    gives its whole fields)."""
    if isinstance(args, dict):
        return args
    from core.indicators import _parsed_args
    parsed, _keys = _parsed_args(entry)
    return parsed if isinstance(parsed, dict) else {}


class Resolver:
    """One connection, one read of the image meta and the case images, for
    many lookups (a recount over a whole trace). Lookups inside an image are
    keyed by the image's host so the index's (host, path) index serves them:
    by the image alone the planner walks every row of the image (hundreds
    of thousands on a full disk) per lookup. ``con``: a connection the caller
    holds (the index builder's), else one of its own."""

    def __init__(self, case_dir: str | os.PathLike, con=None):
        from core import contents_index as ci
        self.ci = ci
        self.root = Path(case_dir)
        self._own = con is None
        self.con = ci._connect(self.root) if con is None else con
        self._meta: Optional[dict[str, dict[str, Any]]] = None
        self._hosts: dict[str, Any] = {}
        self._images: dict[str, Any] = {}
        self._readables: Optional[list[tuple[str, str, Optional[int], bool]]] = None
        self._copies: Optional[tuple[dict[str, int], bool]] = None
        self.generation = self._generation()
        # The image listings alone (the generation without the copies and
        # entries counters): what a recorded call's read set is keyed by,
        # beside the fresh-start mark (the copies' signature's third value).
        self.listings = (self.generation[0], self.generation[2]) if len(self.generation) == 3 else self.generation
        self.copies_mark = self.generation[1][2] if len(self.generation) == 3 else 0

    def close(self) -> None:
        if self._own and self.con is not None:
            self.con.close()
        self.con = None

    def __enter__(self) -> "Resolver":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- the index as read once -------------------------------------------------
    def meta(self) -> dict[str, dict[str, Any]]:
        if self._meta is None:
            self._meta = {}
            if self.con is not None:
                for key, raw in self.con.execute("SELECT key, value FROM meta WHERE key LIKE 'image:%'"):
                    try:
                        self._meta[key[6:]] = json.loads(raw) or {}
                    except (TypeError, ValueError):
                        self._meta[key[6:]] = {}
        return self._meta

    def _copies_sig(self) -> tuple:
        """(count, highest rowid, fresh-start mark) of the registered copies,
        one statement. Every write but a fresh start's delete moves the
        first two (a replaced row gets a new rowid); the delete restarts the
        rowid and raises the mark (contents_index.reset_run_scoped). An
        index that never saw a fresh start reads the mark as 0."""
        if self.con is None:
            return ()
        row = self.con.execute(COPIES_SIG_SQL).fetchone() or (0, None, None)
        try:
            mark = int((json.loads(row[2]) or {}).get("n") or 0) if row[2] else 0
        except (TypeError, ValueError, AttributeError):
            mark = 0
        return (row[0], row[1], mark)

    def _generation(self) -> tuple:
        """What a cached name depends on: the registered copies (their
        signature and the process's rewrite epoch), the entries (a new
        listing, an export's own entries) and the image listings."""
        if self.con is None:
            return (str(self.root),)
        c = self._copies_sig()
        c += tuple(self.con.execute("SELECT MAX(rowid) FROM entries").fetchone() or ())
        c += (_EPOCH,)
        m = hashlib.blake2b(json.dumps(sorted(self.meta().items()), sort_keys=True, default=str).encode(),
                            digest_size=8).hexdigest()
        return (str(self.root), c, m)

    def host(self, image: str) -> Any:
        """The host value the image's rows carry (one indexed probe)."""
        if image not in self._hosts:
            row = self.con.execute("SELECT host FROM entries WHERE image = ? LIMIT 1", (image,)).fetchone() \
                if self.con is not None else None
            self._hosts[image] = row[0] if row else None
        return self._hosts[image]

    def match_image(self, part: str) -> Optional[dict[str, Any]]:
        if part not in self._images:
            self._images[part] = self.ci._match_image(self.root, part)[0]
        return self._images[part]

    def at(self, image: str, inner: str, volume: Optional[int] = None, *,
           live_only: bool = False) -> list[tuple[int, Any]]:
        """(entry id, volume) of the live entries at ``inner`` in the image
        (one volume when given), deleted ones after live ones; ``live_only``:
        no deleted one (what a mounted filesystem shows)."""
        if self.con is None or not inner:
            return []
        q = (AT_SQL + (" AND volume IS ?" if volume is not None else "")
             + (" AND deleted = 0" if live_only else "") + " ORDER BY deleted, id")
        params = [self.host(image), inner, image] + ([volume] if volume is not None else [])
        return [(int(r[0]), r[1]) for r in self.con.execute(q, params)]

    def readables(self) -> list[tuple[str, str, Optional[int], bool]]:
        """(readable form, image, volume, mounted) of every form the run reads
        an image through, case-relative: the index meta's ``readable`` (the
        device, raw view or image file the listing read: any volume) and each
        filesystem the access plan mounted from the image
        (core.provenance.plan_mounts: its volume when the plan recorded it,
        else None)."""
        if self._readables is None:
            out: list[tuple[str, str, Optional[int], bool]] = []
            for image, m in self.meta().items():
                readable = str(m.get("readable") or "").replace("\\", "/").strip("/")
                if readable:
                    out.append((readable, image, None, False))
            from core.provenance import plan_mounts
            real_root = os.path.realpath(self.root)
            for point, image_path, volume in plan_mounts(str(self.root)):
                image = _rel(self.root, image_path)
                rel = os.path.relpath(point, real_root).replace(os.sep, "/")
                if image in self.meta() and not rel.startswith(".."):
                    out.append((rel.strip("/"), image, volume, True))
            self._readables = out
        return self._readables

    def by_readable_form(self, value: str) -> Optional[tuple[str, str, Optional[int], bool]]:
        """(image, inner path, volume, mounted) when ``value`` lies under one
        of an image's readable forms (readables)."""
        rel = _rel(self.root, value)
        low = rel.casefold()
        for readable, image, volume, mounted in self.readables():
            r = readable.casefold()
            if low == r:
                return image, "", volume, mounted
            if low.startswith(r + "/"):
                return image, rel[len(readable) + 1:], volume, mounted
        return None

    def by_readable(self, value: str) -> Optional[tuple[str, str]]:
        """(image, inner path) when ``value`` lies under a readable form of an
        image (readables)."""
        hit = self.by_readable_form(value)
        return (hit[0], hit[1]) if hit else None

    def copies_at(self) -> tuple[dict[str, int], bool]:
        """{case path, case-folded: the registered copies at or under it}
        (the copies a name resolves, entry_id set), remembered per case and
        the copies' part of the generation, and whether they are this
        resolver's generation's copies (none registered since it was read):
        a name cached under the generation lacks a later copy, so only
        such counts may be kept beside a set resolved from it."""
        if self._copies is None:
            sig = tuple(self.generation[1][:3]) if len(self.generation) == 3 else ()
            hit = _COPIES_AT.get(str(self.root))
            if hit is None or hit[0] != sig:
                counts: dict[str, int] = {}
                for path in self.copies():
                    parts = path.split("/")
                    for i in range(1, len(parts) + 1):
                        k = "/".join(parts[:i])
                        counts[k] = counts.get(k, 0) + 1
                now = self._copies_sig()
                hit = (now, counts)
                if now == sig:
                    with _LOCK:
                        _COPIES_AT[str(self.root)] = hit
            self._copies = (hit[1], hit[0] == sig)
        return self._copies

    def copies(self) -> dict[str, int]:
        """{copy path (case-relative, case-folded): entry id} of every
        registered copy, one query, the rows as registered (copies_at counts
        them; a name goes through copy_rows, which checks the file)."""
        if self.con is None:
            return {}
        return {str(p).casefold(): int(e) for p, e in self.con.execute(
            "SELECT copy_path, entry_id FROM copies WHERE entry_id IS NOT NULL")}

    def copy_rows(self, paths: Iterable[str]) -> dict[str, tuple[int, str]]:
        """{case path: (entry id, state)} of the given case-relative paths
        that are registered copies; the state is what the disk holds there
        now (contents_index.copy_state: the row says a call once wrote the
        entry there, the disk says whether the file is still that copy, was
        written again or is gone). One indexed query per 500 paths, one
        stat per copy (the sha only for a file written since its row)."""
        out: dict[str, tuple[int, str]] = {}
        want = list(dict.fromkeys(str(p) for p in paths if p))
        if self.con is None or not want:
            return out
        for k in range(0, len(want), 500):
            chunk = want[k:k + 500]
            for r in self.con.execute(
                    f"SELECT c.copy_path, c.entry_id, c.size, c.sha256, s.mtime_ns FROM {self.ci._COPIES} "
                    f"WHERE c.entry_id IS NOT NULL AND c.copy_path IN ({','.join('?' * len(chunk))})", chunk):
                out[str(r[0])] = (int(r[1]), self.ci.copy_state(
                    self.root, {"size": r[2], "sha256": r[3], "mtime_ns": r[4]}, str(r[0])))
        return out

    def copy_entries(self, paths: Iterable[str]) -> dict[str, int]:
        """{case path: entry id} of the given paths that are registered
        copies and still are, now (copy_rows "same"). A copy written again
        is what it is now: a case file."""
        return {p: e for p, (e, state) in self.copy_rows(paths).items() if state == "same"}

    def where(self, ids: Iterable[int]) -> dict[int, tuple[Any, str, Any, str]]:
        """{entry id: (host, image, volume, path)}, in batches."""
        out: dict[int, tuple[Any, str, Any, str]] = {}
        want = sorted({int(i) for i in ids})
        for k in range(0, len(want), 500):
            chunk = want[k:k + 500]
            if self.con is None:
                break
            for r in self.con.execute(f"SELECT id, host, image, volume, path FROM entries WHERE id IN "
                                      f"({','.join('?' * len(chunk))})", chunk):
                out[int(r[0])] = (r[1], r[2], r[3], r[4])
        return out

    # -- one token ------------------------------------------------------------
    def name(self, token: str, tool: str = "") -> Named:
        """What a token names (memoised by case, token, tool and the index
        generation)."""
        value = str(token or "").strip().strip("\"'")
        if not value:
            return _NOTHING
        key = (self.generation, value, tool)
        hit = _NAMES.get(key)
        if hit is None:
            hit = self._name(value, tool)
            # Only what the index answered is kept: a case file or folder
            # is looked at again (it may exist now, or hold more files).
            if any(k == "entry" for k, _i in hit.ids) or "::" in value or _tsk_object(value) is not None:
                with _LOCK:
                    if len(_NAMES) > _MEMO_MAX:
                        _NAMES.clear()
                    _NAMES[key] = hit
        return hit

    def _name(self, value: str, tool: str) -> Named:
        root, con = self.root, self.con
        m = self.ci.HANDLE_RE.match(value)
        if m and con is not None:
            img = self.match_image(m.group("image").split("@", 1)[0])
            if img is None:
                return _NOTHING
            inner = m.group("path").replace("\\", "/").strip().strip("/")
            offset = int(m.group("offset")) if m.group("offset") else None
            rows = self.at(img["rel"], inner, offset)
            return Named(frozenset(("entry", i) for i, _v in rows), img["rel"],
                         ambiguous=offset is None and len({v for _i, v in rows}) > 1,
                         inner=frozenset({("inner", img["rel"], norm_inner(inner))}))
        if m:
            img = self.match_image(m.group("image").split("@", 1)[0])
            rel = img["rel"] if img else _rel(root, m.group("image").split("@", 1)[0])
            return Named(frozenset(), rel, inner=frozenset({("inner", rel, norm_inner(m.group("path")))}))
        obj = _tsk_object(value)
        if obj and con is not None:
            offset, token, inode = obj
            hit = self.by_readable(token)
            image = hit[0] if hit else _rel(root, token)
            # The exact inode, and a bare number's dashed forms ("5" names
            # "5-128-1") as a range the (image, inode) index serves ("5-" up
            # to, not including, "5."); a LIKE scanned every row of the image.
            if "-" in inode:
                rows = con.execute("SELECT id FROM entries WHERE image = ? AND volume IS ? AND origin = 'image' "
                                   "AND inode = ?", (image, offset, inode)).fetchall()
            else:
                rows = con.execute("SELECT id FROM entries WHERE image = ? AND volume IS ? AND origin = 'image' "
                                   "AND (inode = ? OR (inode >= ? AND inode < ?))",
                                   (image, offset, inode, inode + "-", inode + ".")).fetchall()
            return Named(frozenset(("entry", int(r[0])) for r in rows), image if image in self.meta() else "")
        rel = _rel(root, value)
        if os.path.isabs(rel):
            rel = _moved(rel)
        if not rel or rel == "." or os.path.isabs(rel) or rel.startswith(".."):
            return _NOTHING
        was: frozenset = frozenset()
        if con is not None:
            row = self.copy_rows([rel]).get(rel)
            if row is not None:
                when = None if row[1] == "same" else _left_at(root, rel, row[1])
                if when is None:
                    # A copy is the entry it was extracted from, and a case
                    # file: one still on disk as registered, and one gone
                    # with its folder (a case read without its copies).
                    return Named(frozenset({("entry", row[0]), ("file", rel)}))
                # Written again or removed: the case file it is now (below),
                # and the entry for a call that began before then.
                was = frozenset({(row[0], when)})
            hit = self.by_readable_form(rel)
            if hit:
                image, inner, volume, mounted = hit
                # A mounted filesystem shows its live files only; without the
                # mounted volume's offset a path on several volumes names
                # every volume's entry, so the read is listed, not content
                # (an offset-less handle's rule).
                rows = self.at(image, inner, volume, live_only=mounted) if inner else []
                return Named(frozenset(("entry", i) for i, _v in rows), image,
                             ambiguous=mounted and volume is None and len({v for _i, v in rows}) > 1,
                             inner=frozenset({("inner", image, norm_inner(inner))}) if inner else frozenset(),
                             paths=frozenset({("file", rel)}) if mounted else frozenset(), was=was)
        path = root / rel
        image = rel if rel in self.meta() else self._plan_image(rel)
        # os.path, not pathlib: a token that cannot be a path (a free-text
        # argument with a segment past the file-name limit) is no folder,
        # where Path.is_dir() raises.
        if os.path.isdir(path):
            if con is not None:
                copies = self.ci.copies_under(root, rel, tool)
                if copies:
                    # The copies still their entries name those (one gone
                    # with its folder too); one written again is the case
                    # file it is now, one removed is no file of the folder,
                    # and each is its entry for a call that began before
                    # then (was). A folder with no copy left standing is a
                    # folder of files (below, its cut).
                    paths = [str(c["copy_path"]) for c in copies]
                    rows = self.copy_rows(paths)
                    ids: set = set()
                    gone: set = set()
                    for p in paths:
                        eid, state = rows.get(p, (None, "changed"))
                        when = None if state == "same" else _left_at(root, p, state)
                        if eid is not None and when is None:
                            ids.add(("entry", eid))
                            continue
                        if eid is not None:
                            gone.add((eid, when))
                        if state == "changed":
                            ids.add(("file", p))
                    was = frozenset(gone)
                    if any(k == "entry" for k, _i in ids):
                        return Named(frozenset(ids), image, folder=True, was=was)
            found, total = folder_files(root, rel)
            return Named(frozenset(("file", f) for f in found), image, folder=True,
                         cut=(len(found), total) if len(found) < total else None, was=was)
        # A case path is that file whether or not it is on this disk now (a
        # case read where its evidence was not copied, a file since removed).
        return Named(frozenset({("file", rel)}), image, was=was)

    def _plan_images(self) -> list[tuple[str, str]]:
        """(image path, source) of the access plan's images, case-relative:
        a raw export of an image names its source (the plan's ``source``)."""
        if not hasattr(self, "_plan"):
            self._plan: list[tuple[str, str]] = []
            try:
                from core.mount_plan import load_mount_plan
                for img in load_mount_plan(self.root).get("images") or []:
                    if isinstance(img, dict) and img.get("path"):
                        self._plan.append((_rel(self.root, str(img["path"])),
                                           _rel(self.root, str(img.get("source") or "")) if img.get("source") else ""))
            except Exception:  # noqa: BLE001 - no plan: the image file alone names itself
                pass
        return self._plan

    def _plan_image(self, rel: str) -> str:
        """The image a case path reaches through the access plan (a mount
        point, a device, the image file, a raw export of it:
        core.provenance.image_for_path), the export's source when the plan
        names one; "" for none."""
        if not rel.startswith(("evidence/", "mnt/", "exports/")):
            return ""
        from core.provenance import image_for_path
        image = image_for_path(rel, self.root) or ""
        for path, source in self._plan_images():
            if image == path or rel == path:
                return source or path
        # An image file of the evidence tree; a raw-device node under mnt/
        # the plan does not reach is no image of its own.
        return image if image.startswith("evidence/") and os.path.isfile(self.root / image) else ""

    def source_entry(self, cell: str) -> Optional[int]:
        """The one entry an export row's source cell names (a registered
        copy, a handle, a path under the readable form), None when it names
        none or more than one."""
        ids = [i for k, i in self.name(cell).ids if k == "entry"]
        return int(ids[0]) if len(ids) == 1 else None


def identify(case_dir: str | os.PathLike, token: str, *, tool: str = "") -> frozenset[Identity]:
    """The identities a token names (see the module docstring). A handle
    without an offset on an image of several volumes names every volume's
    entry at that path, or none: never the first. The case root, and a
    token the case does not know, name nothing. A folder names the
    registered copies below it (those ``tool``'s input kind takes), else its
    files, up to FOLDER_BOUND (``Named.cut`` says how many there were)."""
    if not case_dir or not str(token or "").strip():
        return frozenset()
    with Resolver(case_dir) as r:
        n = r.name(token, tool)
        return n.ids | n.paths


def identities_of(case_dir: str | os.PathLike, tokens: Iterable[str], *, tool: str = "") -> frozenset[Identity]:
    """The union of the identities of several tokens."""
    out: set[Identity] = set()
    with Resolver(case_dir) as r:
        for t in tokens:
            n = r.name(t, tool)
            out |= n.ids | n.paths
    return frozenset(out)


def image_path(case_dir: str | os.PathLike, token: str) -> Optional[tuple[str, str]]:
    """(image, inner path) a token names inside an image: a handle, or a
    path under the image's readable form; ("<image>", "") for the readable
    form or the image itself; None for anything else."""
    value = str(token or "").strip().strip("\"'")
    if not value or not case_dir:
        return None
    root = Path(case_dir)
    from core import contents_index as ci
    m = ci.HANDLE_RE.match(value)
    if m:
        img, _err = ci._match_image(root, m.group("image").split("@", 1)[0])
        return (img["rel"], m.group("path").replace("\\", "/").strip().strip("/")) if img else None
    with Resolver(root) as r:
        if r.con is None:
            return None
        hit = r.by_readable(value)
        if hit:
            return hit
        rel = _rel(root, value)
        return (rel, "") if rel in r.meta() else None


def listing_complete(case_dir: str | os.PathLike, image: str) -> bool:
    """Whether the index holds the image's whole listing: complete, and over
    every volume the partition table names (volumes_all; a listing of a
    remembered volume offset alone may miss another volume). The rule under
    which a path the listing lacks is absent, as
    core.contents_index.input_entries reads it."""
    with Resolver(case_dir) as r:
        m = r.meta().get(image) or {}
        return bool(m.get("listed")) and bool(m.get("complete")) and bool(m.get("volumes_all"))


def folder_files(root: Path, rel: str, bound: Optional[int] = None) -> tuple[list[str], int]:
    """The case-relative files below a case folder, at most ``bound``
    (FOLDER_BOUND), and how many there are (the caller says "N of M" when
    they differ)."""
    bound = FOLDER_BOUND if bound is None else bound
    found: list[str] = []
    total = 0
    for dirpath, _dirs, files in os.walk(Path(root) / rel):
        for name in files:
            total += 1
            if len(found) < bound:
                found.append(_rel(Path(root), os.path.join(dirpath, name)))
    return found, total


def _entry_tool(entry: dict) -> str:
    """The tool the read rule names a call by (as artifact_value's reading
    calls do): the analyst tool's listed name, else the command's program."""
    from core.coverage_ledger import _entry_tool as tool_of
    name = tool_of(entry)
    if name:
        return name
    tool = str(entry.get("mcp_tool") or entry.get("tool") or "")
    if not tool:
        cmd = str(entry.get("cmd") or "")
        tool = cmd[5:] if cmd.startswith("<py>:") else (cmd.split() or [""])[0]
    return tool.split(":")[-1]


def call_reads(case_dir: str | os.PathLike, entry: dict, args: Optional[dict] = None, *,
               resolver: Optional[Resolver] = None) -> dict[str, Any]:
    """What a call read, from its own record (and its typed ``args`` when
    the caller has them, live): ``content`` (identities a content tool read
    by name), ``processed`` (what its parser reported processing: the
    ``processed`` stamp), ``listed`` (identities it only named: a listing
    tool's, a folder's expansion, an offset-less handle that matched several
    volumes), ``folder`` (what it reached through a folder it was pointed
    at, with ``folders`` the folders: a content tool reads the folder as a
    whole, no file of it on its own), ``images`` (the images it named
    in-image or by file: a handle,
    the readable form, an icat argument list, a mount, the image file; a
    copy of a file names no image) and ``cut`` ([(token, kept, total)] for a
    folder the bound stopped: "N of M"). Whether the call succeeded is the
    caller's question. Memoised by case, call id, the entry's record time
    (a fresh start numbers its calls from one again), revision, the args
    and the image listings (Resolver.listings): a call's read set is fixed
    once its record and the listings it names stand, so a copy registered
    or an export indexed later (the generation's counters, which move with
    every extraction) resolves only calls not yet seen, never the whole
    trace again. The one exception is a copy registered later at or under
    a path the call named (a background job's copies are registered when
    the job is collected, and its output can be read before that): each
    set keeps the copies counted at or under the call's paths, and a call
    whose count moved is resolved again. An export adds no image entry and
    no copy, so it changes no set. A fresh start empties the copies and
    they are registered anew, with the same counts at the same paths
    possible, so the key carries the fresh-start mark (Resolver.copies_mark)
    as well: the agent process clears the index, the memo may live in
    another (the dashboard's)."""
    empty = {"content": frozenset(), "processed": frozenset(), "listed": frozenset(), "folder": frozenset(),
             "folders": frozenset(), "images": frozenset(), "cut": ()}
    if not case_dir or not isinstance(entry, dict):
        return empty
    own = resolver is None
    r = resolver or Resolver(case_dir)
    try:
        digest = json.dumps(args, sort_keys=True, default=str) if args else ""
        key = (r.listings, r.copies_mark, entry.get("call_id"), str(entry.get("ts") or ""), entry.get("_rev"),
               str(entry.get("args") or ""), digest,
               json.dumps(entry.get("processed"), sort_keys=True, default=str) if entry.get("processed") else "",
               str(entry.get("cmd") or ""), str(entry.get("evidence_ref") or ""))
        if entry.get("call_id") is None:
            return _call_reads(r, entry, args)
        counts, current = r.copies_at()
        hit = _READS.get(key)
        if hit is not None and all(counts.get(p, 0) == n for p, n in hit[1]):
            return hit[0]
        named: set[str] = set()
        out = _call_reads(r, entry, args, named)
        if current:
            with _LOCK:
                if len(_READS) > _MEMO_MAX:
                    _READS.clear()
                _READS[key] = (out, tuple((p, counts.get(p, 0)) for p in {x.casefold() for x in named if x}))
        return out
    finally:
        if own:
            r.close()


def _call_reads(r: Resolver, entry: dict, args: Optional[dict], named: Optional[set] = None) -> dict[str, Any]:
    """call_reads' resolution; ``named`` collects the case paths the call
    named (a file a token or its processed stamp names, a folder it was
    pointed at, an output)."""
    from core.coverage_ledger import reads_content
    from core.provenance import input_tokens
    tool = _entry_tool(entry)
    content_tool = bool(tool) and reads_content(tool)
    content: set = set()
    listed: set = set()
    folder: set = set()
    folders: set = set()
    images: set = set()
    cut: list = []
    resolved: list = []                    # each content token's whole resolution
    tokens = input_tokens(entry, r.root, args)
    cmd = str(entry.get("cmd") or "")
    if _tsk_object(cmd) is not None:
        tokens.append(cmd)
    named = set() if named is None else named
    # A name says what its path holds now; the call read what it held when
    # the call began. A registered copy written again or removed after that
    # (Named.was) was the copy then: the call keeps its entry. A change the
    # record's time cannot place after the call's start (the same second,
    # a record without a time) leaves the name as it is now.
    began = _latest_start(entry)

    def then(n: Named) -> frozenset:
        return n.ids | frozenset(("entry", e) for e, when in n.was if began and when >= began)
    for tok in tokens:
        n = r.name(tok, tool)
        ids = then(n)
        if n.image:
            images.add(n.image)
        if n.cut:
            cut.append((tok, n.cut[0], n.cut[1]))
        if n.folder:
            folder |= ids
            path = _rel(r.root, tok)
            folders.add(path)
            named.add(path)
        else:
            named.update(p for k, p in ids | n.paths if k == "file")
        if n.folder or n.ambiguous or not content_tool:
            listed |= ids | n.inner
        else:
            content |= ids | n.inner
            resolved.append(ids | n.inner | n.paths)
        # The mount path was read as named, whatever volume its entries are on.
        if content_tool and not n.folder:
            content |= n.paths
        else:
            listed |= n.paths
    # An extraction read what it extracted: an output that is a registered
    # copy names the entry the copy was taken from (never the copy itself,
    # which the call wrote).
    if content_tool and r.con is not None:
        from core.paths import output_paths
        for out in output_paths(call_args(entry, args)):
            rel = _rel(r.root, out)
            named.add(rel)
            row = r.con.execute("SELECT entry_id FROM copies WHERE copy_path = ?", (rel,)).fetchone()
            if row is not None and row[0] is not None:
                content.add(("entry", int(row[0])))
    # An image named beside a path inside it (an argument that is no case
    # path: icat's image and path, a reader's image and inner path): that
    # path in each image the call named, as the call wrote it.
    if images:
        for v in call_args(entry, args).values():
            for x in (v if isinstance(v, list) else [v]):
                if not isinstance(x, str) or "::" in x or not ("/" in x or "\\" in x) or "\n" in x:
                    continue
                rel = _rel(r.root, x)
                if rel.startswith(("evidence/", "analysis/", "exports/", "mnt/", "reports/")) or \
                        os.path.exists(r.root / rel):
                    continue
                inner = norm_inner(x)
                if inner:
                    target = content if content_tool else listed
                    target |= {("inner", img, inner) for img in images}
    processed: set = set()
    stamp = entry.get("processed") if isinstance(entry.get("processed"), dict) else {}
    # A parser whose console is a summary (core: the stamp's ``console``,
    # declared by its wrapper, tools.eztools._stamp_files) put no record of
    # a file in front of the model: the files its stamp names, written to
    # an output, are processed, not read, until a row of that output is
    # shown (the folder rule, for one file). The token's whole resolution
    # leaves ``content`` (its identities, its in-image path, its mount
    # path). A file the stamp counts 0 rows for under no filter was shown
    # whole (it holds nothing) and stays read.
    summary = content_tool and stamp.get("console") == "summary" and bool(stamp.get("output"))
    moved: set = set()
    for f in stamp.get("files") or []:
        n = r.name(str((f or {}).get("path") or ""))
        if not n.folder:                   # a report names files; a folder in it credits nothing
            processed |= then(n) | n.paths
            named.update(p for k, p in n.ids | n.paths if k == "file")
            if summary and not ((f or {}).get("rows") == 0 and not stamp.get("filter")):
                moved |= then(n) | n.paths
    for res in resolved if moved else ():
        if res & moved:
            content -= res
            processed |= res
    return {"content": frozenset(content), "processed": frozenset(processed),
            "listed": frozenset(listed - content), "folder": frozenset(folder), "folders": frozenset(folders),
            "images": frozenset(images), "cut": tuple(cut)}


def record_extraction(case_dir: str | os.PathLike, entry: dict, args: Optional[dict],
                      reads: dict[str, Any], call_id: Any) -> bool:
    """Register what a Sleuth Kit extraction wrote as a copy of the entry it
    read, so a later read of the copy reads that entry: the call's command
    names one object (_tsk_object), its reads name one entry, and its one
    output is inside the case (the case directory itself is no output: it
    holds the evidence and the mounts). A directory entry's output is the
    folder a recover of allocated files only wrote: every file in it is
    tied to its entry (contents_index.record_folder_copy). The folder
    itself is no copy: the call chose it, it can hold other files and
    receive more, so it never names the directory and never serves a later
    read of it. A recover that writes deleted files registers nothing: a
    deleted file lands on the path a live one holds in the index. A file
    entry's output is a file of the entry's size (a slack read, a cut write
    or a transform of another size is no copy), stored with its sha256 (or,
    above the per-file input bound, by its size alone). A folder for a file
    entry or a file for a directory entry is no copy. The caller says the
    call succeeded. Returns whether a copy was registered."""
    from core import contents_index as ci
    cmd = str(entry.get("cmd") or "")
    if not case_dir or not ci.copy_provenance_on() or _tsk_object(cmd) is None:
        return False
    ids = [t[1] for t in reads.get("content") or () if t and t[0] == "entry"]
    from core.paths import output_paths
    outs = output_paths(call_args(entry, args))
    if len(ids) != 1 or len(outs) != 1:
        return False
    root = Path(case_dir)
    rel = _rel(root, outs[0])
    if not rel or os.path.isabs(rel) or rel.startswith(".."):
        return False
    # Strictly inside the case, by the real path (core.paths.is_inside's
    # reading of an output): the case directory itself, as ".", as
    # "analysis/.." or through a link, holds the evidence and the mounts.
    if not os.path.realpath(root / rel).startswith(os.path.realpath(root) + os.sep):
        return False
    con = ci._connect(root)
    if con is None:
        return False
    try:
        row = con.execute("SELECT size, is_dir FROM entries WHERE id = ?", (int(ids[0]),)).fetchone()
    finally:
        con.close()
    if row is None:
        return False
    cid = int(call_id) if str(call_id or "").isdigit() else None
    if row[1]:
        if not _recovers_allocated_only(cmd) or not (root / rel).is_dir():
            return False
        return ci.record_folder_copy(root, str(root / rel), int(ids[0]), cid, whole=False) > 0
    if not (root / rel).is_file():
        return False
    size = (root / rel).stat().st_size
    if row[0] is None or int(row[0]) != size:
        return False
    ci.record_copy(root, str(root / rel), int(ids[0]), cid, size)     # hashed there, within the per-file bound
    return True


def reset_cache() -> None:
    """Forget the memoised names and reads (a test, a new case)."""
    with _LOCK:
        _NAMES.clear()
        _READS.clear()
        _COPIES_AT.clear()


def copies_rewritten() -> None:
    """A registered copy's path was written again in this process
    (core.provenance.record_outputs saw the change): the copies table keeps
    its row, so the names resolved from it stand in the memos until told.
    The epoch moves every memo keyed by a Resolver's generation (_NAMES
    here, work_order._TARGETS). The reads memo stands: a recorded call read
    what the path held when it began, which a later write does not change
    (_call_reads), and a call after the write is not in the memo yet. The
    copy counts (_COPIES_AT) hold: no row moved."""
    global _EPOCH
    with _LOCK:
        _EPOCH += 1
        _NAMES.clear()

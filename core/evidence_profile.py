"""Case evidence profile — factual inventory of artifact *classes* present.

This is intentionally NOT an investigation playbook. It answers only:
  - which evidence files exist under ``evidence/``
  - which artifact classes they belong to (disk, tabular, pcap, …)
  - which common classes are absent

Strategy, tool order, and which *compatible* tools to run remain LLM decisions.
Hard constraints (``tools.evidence_compat``) only refuse tools that need a
class the package does not contain.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

# 1.1: a file a disk or memory tool may read lists both in "classes" and
# the profile names it under "ambiguous"; 1.3: a header-less raw file is a
# file inside a collected OS tree and an image elsewhere, at any depth. An
# older profile is rebuilt.
SCHEMA_VERSION = "1.3"
PROFILE_NAME = "evidence_profile.json"

_LOCK = threading.RLock()

# Skip non-evidence noise under evidence/
try:
    from core.coverage_ledger import NOISE_DIR_NAMES as _SKIP_DIR_NAMES
except Exception:  # pragma: no cover
    _SKIP_DIR_NAMES = frozenset({
        ".git", "__pycache__", ".cache", "lost+found",
        "node_modules", "tools_temp_dir", ".venv", "venv",
        "site-packages",
    })
_SKIP_SUFFIXES = frozenset({".tmp", ".swp", ".lock", ".gitkeep"})
_SKIP_NAMES = frozenset({".gitkeep", "Thumbs.db", ".DS_Store"})

# Extension → primary class. Multiple extensions can share a class.
# Keep this a classifier, not a "what to do next" map.
_EXT_CLASS: dict[str, str] = {
    # Disk / volume images
    ".e01": "disk",
    ".ex01": "disk",
    ".s01": "disk",
    ".l01": "disk",
    ".aff": "disk",
    ".afd": "disk",
    ".afm": "disk",
    ".vmdk": "disk",
    ".vhd": "disk",
    ".vhdx": "disk",
    ".qcow": "disk",
    ".qcow2": "disk",
    ".vdi": "disk",
    ".dd": "disk",
    ".raw": "disk",
    ".img": "disk",
    ".iso": "disk",
    ".bin": "disk",  # often raw; gate still allows LLM to use non-disk tools on it
    # Memory
    ".vmem": "memory",
    ".mem": "memory",
    ".dmp": "memory",
    ".dump": "memory",
    ".lime": "memory",
    ".coredump": "memory",
    # Network
    ".pcap": "pcap",
    ".pcapng": "pcap",
    ".cap": "pcap",
    # Windows event logs (standalone)
    ".evtx": "windows_eventlog",
    ".evt": "windows_eventlog",
    # Tabular / SIEM-style exports
    ".csv": "tabular",
    ".tsv": "tabular",
    ".xlsx": "tabular",
    ".xls": "tabular",
    ".jsonl": "tabular",
    ".parquet": "tabular",
    # Mail
    ".eml": "email",
    ".msg": "email",
    ".pst": "email",
    ".ost": "email",
    ".mbox": "email",
}
# Every suffix the profile classes; the one table the Evidence Links parser
# prefixes a bare file name by.
EVIDENCE_SUFFIXES = frozenset(_EXT_CLASS)

# Classes we always mention as present/absent so the agent sees gaps clearly.
_TRACKED_CLASSES = (
    "disk",
    "memory",
    "pcap",
    "windows_eventlog",
    "tabular",
    "email",
    "file",
    "live",
)


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atlas_dir(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas"


def profile_path(case_dir: str | os.PathLike) -> Path:
    return atlas_dir(case_dir) / PROFILE_NAME


# Extensions that say nothing about structure. A firewall export, a Zeek
# log or an IIS log is a delimited table that happens to be called ".log";
# treating it as an opaque file refuses every table tool on it and keeps it
# out of coverage, so its rows are only ever grepped.
_SNIFF_SUFFIXES = frozenset({".log", ".txt", ".out", ".export", ".dat", ""})


def _looks_delimited(path: Path) -> bool:
    """One verdict shared with the table tools and the byte-scanner gate,
    so what the profile calls tabular is exactly what table.* accepts."""
    from core.input_kind import looks_delimited
    return looks_delimited(path)


# Packet-capture magic: the headers libpcap itself opens (public format
# knowledge) — pcap in both byte orders in its microsecond, nanosecond and
# modified (Kuznetsov) variants, and the pcapng section header. A capture
# is recognised by these bytes, never by its name — exporters and sensors
# write captures as .log, .dump or .dat, and a name-only classifier then
# reports the pcap class absent from a case that is mostly packet data.
# The one definition: the profile, the refusal of a non-capture handed to a
# libpcap reader (core.input_kind.refuse_non_capture) and the staging of a
# misnamed capture (tools.network) all read this set.
_PCAP_MAGICS = frozenset({
    b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\xcd\x34", b"\x34\xcd\xb2\xa1",
    b"\x0a\x0d\x0d\x0a",
})


# The suffixes whose class is counted by name (a capture, a mail store, an
# Outlook item) and whose format is binary: plain text under such a name is
# no member (a program's message catalog named .msg, a text note named .cap).
# .eml and .mbox are text formats and are never asked. Public format
# knowledge, not case logic.
HEAD_CHECKED = frozenset({".pcap", ".pcapng", ".cap", ".pst", ".ost", ".msg"})
HEAD_BYTES = 64
# The text charsets libmagic names for a text file; unknown-8bit (and
# binary) is how it names bytes that are no text, so they never refute.
_TEXT_CHARSETS = ("us-ascii", "utf-8", "utf-16", "utf-32", "iso-8859-")
# The first line of a mail held as text, after any blank lines: an RFC 5322
# header field ("Name:", printable characters but the colon) or an mbox
# separator ("From "). Matched on the head decoded by libmagic's charset.
_MAIL_FIRST_LINE = re.compile(r"^(?:[ \t]*\r?\n)*(?:[\x21-\x39\x3b-\x7e]+:|From )")
_MAGIC_LOCK = threading.Lock()
_MAGIC: list = []


def _libmagic():
    """One libmagic handle for the mime type with its charset (python-magic,
    in process, as tools.media_types); None without libmagic."""
    with _MAGIC_LOCK:
        if not _MAGIC:
            try:
                import magic
                _MAGIC.append((magic.Magic(mime=True, mime_encoding=True), magic.Magic()))
            except Exception:  # noqa: BLE001 - no libmagic: nothing is refuted
                _MAGIC.append(None)
        return _MAGIC[0]


def head_says(suffix: str, head: bytes | None) -> tuple[bool | None, str]:
    """Whether a file's first bytes (HEAD_BYTES) refute the format its
    HEAD_CHECKED suffix names, as (verdict, libmagic's short name):
    False (refuted) only when a read of at least one byte succeeded,
    libmagic's mime type is text/* with a text charset (_TEXT_CHARSETS),
    and, for a mail suffix, the first line is no mail header
    (_MAIL_FIRST_LINE); True for every other head (a member: a capture or a
    store by its signature, and as well zeros, encrypted or compressed
    bytes); None when nothing was read or libmagic is missing or fails
    (undecided: a member by its name). Ceiling: a zip or any other binary
    under a capture or mail name stays a member; only text is refuted."""
    if not head:
        return None, ""
    magic_pair = _libmagic()
    if magic_pair is None:
        return None, ""
    try:
        with _MAGIC_LOCK:
            mime = str(magic_pair[0].from_buffer(head) or "").lower()
            said = " ".join(str(magic_pair[1].from_buffer(head) or "").split(",")[0].split())[:60]
    except Exception:  # noqa: BLE001
        return None, ""
    kind, _, charset = mime.partition("; charset=")
    if not (kind.startswith("text/") and charset.startswith(_TEXT_CHARSETS)):
        return True, said
    if _EXT_CLASS.get(suffix.lower()) == "email":
        try:
            text = head.decode(charset.split(";")[0].strip(), errors="ignore")
        except LookupError:                  # a charset Python does not know: its bytes as Latin-1
            text = head.decode("latin-1")
        if _MAIL_FIRST_LINE.match(text.lstrip("\ufeff")):
            return True, said
    return False, said


def _head(path: Path) -> bytes | None:
    try:
        with open(path, "rb") as fh:
            return fh.read(HEAD_BYTES)
    except OSError:
        return None


def _is_packet_capture(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in _PCAP_MAGICS
    except OSError:
        return False


# Folders of a collected Windows tree whose .bin/.raw/.img files are program
# data (Defender, side-by-side store, system binaries), never an image.
_RAW_NOISE_PARTS = frozenset({
    "programdata", "program files", "program files (x86)",
    "windows defender", "defender", "wdav", "support",
    "winsxs", "system32", "syswow64",
})
_RAW_IMAGE_SUFFIXES = (".bin", ".raw", ".img")
# Top-level folders of an installed operating system (public layouts: the
# Windows system root, the Linux FHS, the macOS root). A raw-suffixed file
# below one of them in a collected tree is program data or a payload, not an
# image; outside any such tree a header-less .bin/.raw/.img is a capture.
# These are common words an intake folder may carry too: a name is a guess
# about the layout and never outranks a disk signature (path_classes).
_OS_TREE_PARTS = frozenset({
    # Windows
    "windows", "winnt", "users", "programdata", "program files", "program files (x86)",
    "$recycle.bin", "documents and settings", "perflogs", "recovery",
    "system volume information", "windows.old", "$windows.~bt", "$windows.~ws",
    "inetpub",
    # Linux (FHS)
    "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "media",
    "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var",
    # macOS
    "library", "system", "applications", "private", "volumes", "cores",
})
# A collector names a volume by its letter ("C", "C:", "C%3A", "C$"), by the
# URL-encoded device path of that letter ("%5C%5C.%5CC%3A", the folder a
# collector's NTFS accessor stores an upload under) or by the marker
# "[root]": public lexical shapes, not folder names. Only a collector writes
# the shaped forms, so such a part settles the tree whatever the file's
# header. A bare letter is also what an intake folder is called after the
# medium imaged from it (_in_volume).
_VOLUME_PART_RE = re.compile(r"(?:%5c%5c\.%5c)?[a-z](?::|%3a|\$)?|\[root\]")


def _in_volume(folders: list[str]) -> bool:
    """Whether a case-folded folder name below ``evidence/`` is a
    collector's volume root. A bare letter that is the one folder between
    ``evidence/`` and the file is the intake's own, as in _in_os_tree, and
    is not read as one; a shaped part is a volume root wherever it lies."""
    return any(_VOLUME_PART_RE.fullmatch(f) and (len(f) > 1 or len(folders) > 1) for f in folders)


def _in_os_tree(folders: list[str]) -> bool:
    """Whether the case-folded folders between ``evidence/`` and a file name
    a top-level OS folder. The one folder directly below ``evidence/`` that
    holds the file itself is the intake's own (a host, a kind, a medium) and
    is not read as one."""
    return len(folders) > 1 and any(f in _OS_TREE_PARTS for f in folders)

# A Windows crash dump and hibernation file hold memory whatever their
# suffix says (public Windows file names); their header confirms it.
_MEMORY_DUMP_NAMES = ("memory.dmp", "hiberfil.sys")

# Evidence Links kinds (core.evidence_links) as profile classes. alias,
# principal, live and other name no class of file.
_DECLARED_CLASS = {
    "disk": "disk", "memory": "memory", "pcap": "pcap", "tabular": "tabular",
    "evtx": "windows_eventlog", "email": "email", "file": "file",
}


def declared_kinds(case_dir: str | os.PathLike) -> dict[str, str]:
    """The class the analyst declared for single evidence files in the
    brief's Evidence Links, by case-relative path. A row that names a folder
    declares nothing here: a whole tree is not one kind of evidence."""
    try:
        from core.evidence_links import sync_evidence_links
        entries = sync_evidence_links(case_dir, persist=False, derive=False).get("entries") or []
    except Exception:  # noqa: BLE001 - no brief, nothing declared
        return {}
    root = Path(case_dir).resolve()
    out: dict[str, str] = {}
    for e in entries:
        cls = _DECLARED_CLASS.get(str(e.get("kind") or ""))
        rel = str(e.get("path") or "").strip().rstrip("/")
        if cls and rel and (root / rel).is_file():
            out[rel] = cls
    return out


# The kinds tools settled: {case-relative path: {"class", "tool", "at",
# "size", "mtime_ns"}}. A row is read only while the file's size and mtime
# are the row's: a file replaced under the same name is judged afresh.
KINDS_NAME = "evidence_kinds.json"


def kinds_path(case_dir: str | os.PathLike) -> Path:
    return atlas_dir(case_dir) / KINDS_NAME


@contextlib.contextmanager
def _kinds_lock(case_dir: str | os.PathLike):
    """The kinds file's lock (.atlas/evidence_kinds.lock), held for one
    load-modify-save: a run and a dashboard chat are separate processes
    writing the same case, and _LOCK is this process's alone."""
    path = kinds_path(case_dir).with_name("evidence_kinds.lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _load_kinds(case_dir: str | os.PathLike) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(kinds_path(case_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def settled_kinds(case_dir: str | os.PathLike) -> dict[str, str]:
    """The class a tool's reading settled for an evidence file both tool
    families could have read, by case-relative path. A row whose file's
    size or mtime changed since is ignored."""
    root = Path(case_dir).resolve()
    out: dict[str, str] = {}
    for rel, row in _load_kinds(root).items():
        if not isinstance(row, dict) or not row.get("class"):
            continue
        try:
            st = (root / rel).stat()
        except OSError:
            continue
        if st.st_size == row.get("size") and st.st_mtime_ns == row.get("mtime_ns"):
            out[rel] = str(row["class"])
    return out


def known_kinds(case_dir: str | os.PathLike) -> dict[str, str]:
    """Every kind known for a single evidence file: the ones tools settled,
    overlaid by the analyst's declarations (the analyst's word outranks a
    tool's). Every reader of a file's kind reads this, never declared_kinds
    alone."""
    return {**settled_kinds(case_dir), **declared_kinds(case_dir)}


def _kinds_signature(case_dir: str | os.PathLike) -> str:
    """The kinds file's size and mtime, '' without one: the profile's
    rebuild signal for a settlement."""
    try:
        st = kinds_path(case_dir).stat()
    except OSError:
        return ""
    return f"{st.st_size}:{st.st_mtime_ns}"


def _first_json(text: str) -> dict[str, Any]:
    start = (text or "").find("{")
    if start < 0:
        return {}
    try:
        data = json.loads(text[start:])
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _case_relative(root: Path, p: Path) -> str:
    """``p``'s path below the case root, through whatever spelling of the
    root it was written with (a case directory reached through a link), or
    '' outside the case. Nothing below the root is resolved: an evidence
    entry may itself be a link out of the case."""
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        pass
    for anc in p.parents:
        try:
            if anc.samefile(root):
                return p.relative_to(anc).as_posix()
        except OSError:
            continue
    return ""


def _note_contradiction(root: Path, rel: str, st: os.stat_result, cls: str, tool: str) -> None:
    """A proof of the other class for a file a tool already settled is kept
    on the settled row (``contradicted_by``, the first one only): the first
    proof still stands, and the row says that a reading disagreed with it."""
    with _kinds_lock(root):
        rows = _load_kinds(root)
        row = rows.get(rel)
        if (not isinstance(row, dict) or row.get("class") in ("", None, cls)
                or row.get("contradicted_by")
                or row.get("size") != st.st_size or row.get("mtime_ns") != st.st_mtime_ns):
            return
        row["contradicted_by"] = {"class": cls, "tool": str(tool or ""), "at": _utcnow()}
        from core.store_lock import write_atomic
        write_atomic(kinds_path(root), json.dumps(rows, indent=2, ensure_ascii=False) + "\n")


def settle_kind(case_dir: str | os.PathLike, path: str | os.PathLike, cls: str, *,
                tool: str = "") -> bool:
    """Record that a tool's reading proved an ambiguous evidence file (one
    path_classes lists under more than one class) to be ``cls``: a disk tool
    opened its filesystem, a memory tool walked its structures. Only a file
    under ``evidence/``; the first proof wins, and a declared or settled file
    is left as it is. Judged on the file itself, never on a profile (a
    caller may hold the plan lock or run inside a listing). A file settled
    as memory is not disk media: its access-plan entry leaves at once, with
    the access_failed a disk tool's failed open may have written. Returns
    whether the file was settled by this call."""
    root = Path(case_dir).resolve()
    p = Path(os.path.expanduser(str(path)))
    if not p.is_absolute():
        p = root / p
    rel = _case_relative(root, Path(os.path.abspath(p)))
    if not rel.startswith("evidence/"):
        return False
    p = root / rel
    try:
        st = p.stat()
    except OSError:
        return False
    if not p.is_file():
        return False
    known = known_kinds(root).get(rel, "")
    if len(path_classes(p, known)) <= 1:
        if known and known != cls:
            _note_contradiction(root, rel, st, cls, tool)
        return False
    with _kinds_lock(root):
        rows = _load_kinds(root)
        prior = rows.get(rel) or {}
        if prior.get("size") == st.st_size and prior.get("mtime_ns") == st.st_mtime_ns:
            return False                        # another process's proof came first
        rows[rel] = {"class": cls, "tool": str(tool or ""), "at": _utcnow(),
                     "size": st.st_size, "mtime_ns": st.st_mtime_ns}
        from core.store_lock import write_atomic
        write_atomic(kinds_path(root), json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
    if cls == "memory":
        from core.mount_plan import drop_image
        drop_image(root, p)
    return True


# The head of a Volatility JSON rendering (-r json) that holds a row.
_VOL_ROW_RE = re.compile(r"\s*\[\s*\{")


def settle_kind_from_tool(case_dir: str | os.PathLike, tool_name: str, args_blob: str,
                          result_text: str) -> bool:
    """A memory tool's reading settles the image it named as memory (the
    disk side is settled where the access plan records the open,
    core.evidence_access.record_open_from_tool). A probe tool of the vol
    namespace only (vol_symbol_check reads no structure), a result that is a
    success and not a deferred or still-queued batch answer, the image from
    the call's own image/memory_image argument. The proof is a row, not the
    exit code: a plugin with no layer requirement of its own (one that runs
    other plugins and skips each whose requirements fail) exits 0 with an
    empty list on any file, while a row is a structure read from a memory
    layer."""
    from core.coverage_ledger import is_probe_tool, listed_tool_name
    name = listed_tool_name(tool_name)
    if not name.startswith("vol_") or not is_probe_tool(name):
        return False
    from core.evidence_access import parse_tool_result_success
    ok, _err = parse_tool_result_success(result_text)
    if not ok:
        return False
    data = _first_json(result_text)
    if data.get("deferred") or data.get("still_queued"):
        return False
    if not _VOL_ROW_RE.match(str(data.get("stdout") or "")):
        return False
    args = _first_json(args_blob)
    image = args.get("image") or args.get("memory_image")
    if not isinstance(image, str) or not image.strip():
        return False
    return settle_kind(case_dir, image.strip(), "memory", tool=name)


def path_classes(path: Path, declared: str = "") -> tuple[str, ...]:
    """The classes a file may belong to, the primary one first.

    A kind the analyst declared wins. A raw image or a dump is judged by its
    first sectors (core.artifact_kind.head_signature): a memory format is
    memory wherever it lies, a user-mode minidump is a file. A raw-suffixed
    file under ``evidence/`` outside a collected file system is an image at
    any depth: a disk when its bytes say so, otherwise it may be either and
    counts as both until a tool reads it. Two things say "collected file
    system", of unequal weight: a collector's volume part below ``evidence/``
    (_in_volume) makes the file a file unless declared, whatever its header
    short of a memory one; a top-level OS folder name (_in_os_tree) does so
    only for a file with no disk signature, the bytes outrank the name. A
    raw file with no ``evidence/`` part (a mount path, an export) is a file.
    """
    if declared:
        return (declared,)
    name = path.name
    if name in _SKIP_NAMES:
        return ("file",)
    lower = name.lower()
    # Multi-part E01: foo.E01, foo.E02, …
    if len(lower) > 4 and lower[-4] == "." and lower[-3] == "e" and lower[-2:].isdigit():
        return ("disk",)
    suf = path.suffix.lower()
    # Folder names are read below evidence/ only, never from the case's own
    # location (a case under a home, tmp or support folder is not a tree); a
    # path with no evidence part is read whole.
    folded = [p.casefold() for p in path.parts]
    below = folded[folded.index("evidence") + 1:-1] if "evidence" in folded else None
    # A collected tree carries thousands of program .bin files: they are not
    # read, the noise folders settle them.
    raw_noise = suf in _RAW_IMAGE_SUFFIXES and not _RAW_NOISE_PARTS.isdisjoint(
        folded if below is None else below)
    sig = ""
    if not raw_noise and (suf in (*_RAW_IMAGE_SUFFIXES, ".dmp") or lower in _MEMORY_DUMP_NAMES):
        from core.artifact_kind import head_signature
        sig = head_signature(path)
    if sig == "memory":
        return ("memory",)
    if sig == "minidump":
        return ("file",)
    # Application DBs / dumps that reuse .raw/.bin (SRUM, EseDB, pagefile…).
    try:
        from core.artifact_kind import is_non_disk_container
        if is_non_disk_container(path):
            return ("file",)
    except Exception:
        pass
    # A raw suffix names an image only by where the file lies: an intake
    # file under evidence/ is one, a file of a collected tree is program
    # data. A volume part settles the tree; an OS folder name is weaker than
    # a disk signature.
    if suf in _RAW_IMAGE_SUFFIXES:
        if raw_noise:
            return ("file",)
        if below is not None:
            if _in_volume(below) or (sig != "disk" and _in_os_tree(below)):
                return ("file",)
        elif not path.parent.name.lower().endswith((".e01", ".ex01", ".vmdk", ".dd")):
            return ("file",)
        return ("disk",) if sig == "disk" else ("disk", "memory")
    if suf in _EXT_CLASS:
        # A capture or mail name over text is no member (head_says): a
        # structured export is tabular as under any sniffed name, other text
        # a file. A path that is no file here keeps its name's class.
        if suf in HEAD_CHECKED and path.is_file() and head_says(suf, _head(path))[0] is False:
            return ("tabular",) if _looks_delimited(path) else ("file",)
        return (_EXT_CLASS[suf],)
    # An ambiguous suffix says nothing about structure: judge the bytes.
    # Packet capture first — a capture is binary, so the delimited check
    # below could never claim it, but it would otherwise land as "file".
    if suf in _SNIFF_SUFFIXES and _is_packet_capture(path):
        return ("pcap",)
    # A structured export is tabular whatever it is called — judged by its
    # first two lines, never by a vendor's choice of extension.
    if suf in _SNIFF_SUFFIXES and suf != ".dat" and _looks_delimited(path):
        return ("tabular",)
    # Compound suffixes (.tar.gz) — fall through to generic file
    return ("file",)


# The classes a file inside an image is counted under by its suffix alone:
# a suffix that names its format whatever folder holds it. Disk, memory and
# tabular are left out: inside an image a .bin, .dmp or .csv is as often a
# program's own file as evidence, and their class is read from the bytes,
# which the listing does not hold.
_INSIDE_IMAGE_CLASSES = ("windows_eventlog", "email", "pcap")


def _derived_signature(case_dir: str | os.PathLike) -> str:
    """A digest of the derived files the profile reads (_iter_derived_files:
    each one's relative path, size and mtime). The run's own writes under
    analysis/ and exports/ (the trace document, the run's files) are not
    among them, so they never make the profile stale; a new or changed
    parser output does."""
    import hashlib
    root = Path(case_dir).resolve()
    h = hashlib.sha1()
    for p in _iter_derived_files(root):
        try:
            st = p.stat()
            rel = p.relative_to(root)
        except (OSError, ValueError):
            continue
        h.update(f"{rel}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8"))
    return h.hexdigest()


def _listing_generation(case_dir: str | os.PathLike) -> int:
    try:
        from core.contents_index import listing_generation
        return listing_generation(case_dir)
    except Exception:  # noqa: BLE001
        return 0


def inside_images_on() -> bool:
    """ATLAS_PROFILE_INSIDE_IMAGES: a class whose files the contents index
    lists inside the case's images is present, not absent."""
    from core.envfile import env_flag
    return env_flag("ATLAS_PROFILE_INSIDE_IMAGES", True)


def inside_images(case_dir: str | os.PathLike) -> dict[str, dict[str, Any]]:
    """``{class: {"files": n, "hosts": m}}`` for the files the contents index
    lists inside the images (live, not deleted, not a version), by suffix;
    {} without an index."""
    try:
        from core.contents_index import _connect, index_on
        if not index_on():
            return {}
        con = _connect(case_dir)
    except Exception:  # noqa: BLE001
        return {}
    if con is None:
        return {}
    by_class: dict[str, list[str]] = {}
    for suffix, cls in _EXT_CLASS.items():
        if cls in _INSIDE_IMAGE_CLASSES:
            by_class.setdefault(cls, []).append(suffix)
    out: dict[str, dict[str, Any]] = {}
    try:
        for cls, suffixes in by_class.items():
            like = " OR ".join("lower(name) LIKE ?" for _ in suffixes)
            # A member by its name whose head did not refute it
            # (core.evidence_disposition.NOT_REFUTED).
            from core.evidence_disposition import NOT_REFUTED
            where = (f"origin = 'image' AND is_dir = 0 AND deleted = 0 AND version_of IS NULL AND ({like}) "
                     f"AND {NOT_REFUTED}")
            args = [f"%{s}" for s in suffixes]
            row = con.execute(f"SELECT COUNT(*), COUNT(DISTINCT host) FROM entries WHERE {where}", args).fetchone()
            if row and row[0]:
                out[cls] = {"files": int(row[0]), "hosts": int(row[1])}
                # The directory holding most of them, so the reader can tell
                # a class's files from a program's same-suffix files.
                top: dict[str, int] = {}
                for (path,) in con.execute(f"SELECT path FROM entries WHERE {where}", args):
                    d = str(path).rpartition("/")[0]
                    top[d] = top.get(d, 0) + 1
                if top:
                    out[cls]["example_dir"] = max(top.items(), key=lambda kv: (kv[1], kv[0]))[0]
    except Exception:  # noqa: BLE001
        return {}
    finally:
        con.close()
    return out


def inside_refuted(case_dir: str | os.PathLike) -> dict[str, dict[str, Any]]:
    """``{class: {"files": n, "said": {libmagic's short name: n}}}`` of the
    live image entries named as a class (HEAD_CHECKED) whose head is text
    (core.contents_index format_checks, ok 0): no members, named apart so
    nothing leaves a class unsaid; {} without an index."""
    try:
        from core.contents_index import _connect, index_on
        con = _connect(case_dir) if index_on() else None
    except Exception:  # noqa: BLE001
        return {}
    if con is None:
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        for name, said in con.execute(
                "SELECT e.name, f.said FROM format_checks f JOIN entries e ON e.id = f.entry_id WHERE f.ok = 0 "
                "AND e.origin = 'image' AND e.is_dir = 0 AND e.deleted = 0 AND e.version_of IS NULL"):
            cls = _EXT_CLASS.get(os.path.splitext(str(name or ""))[1].lower())
            if not cls:
                continue
            acc = out.setdefault(cls, {"files": 0, "said": {}})
            acc["files"] += 1
            key = str(said or "text")
            acc["said"][key] = acc["said"].get(key, 0) + 1
    except Exception:  # noqa: BLE001 - an index built before the table
        return {}
    finally:
        con.close()
    return out


def refuted_text(cls: str, n: dict[str, Any]) -> str:
    """One class's line of files named as it whose head is text."""
    said = ", ".join(f"{k}: {v:,}" for k, v in sorted((n.get("said") or {}).items(), key=lambda kv: -kv[1])[:3])
    return (f"{n.get('files', 0):,} files inside the images are named as {cls} but hold text ({said}): not "
            f"counted as {cls}; tsk.index_find(host, pattern) lists them")


def inside_text(n: dict[str, Any]) -> str:
    """One class's inside-images line."""
    where = f" (most under {n['example_dir']})" if n.get("example_dir") else ""
    return (f"{n.get('files', 0):,} files inside {n.get('hosts', 0)} hosts' images{where}; "
            "tsk.index_find(host, pattern) lists them")


def classify_path(path: Path, declared: str = "") -> str:
    """Return the primary artifact class for a single file path."""
    return path_classes(path, declared)[0]


def _iter_evidence_files(evidence_root: Path) -> Iterable[Path]:
    if not evidence_root.is_dir():
        return
    for root, dirs, files in os.walk(evidence_root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIR_NAMES and not d.startswith(".")]
        for fn in files:
            if fn in _SKIP_NAMES:
                continue
            p = Path(root) / fn
            if p.suffix.lower() in _SKIP_SUFFIXES:
                continue
            if not p.is_file():
                continue
            yield p


def _iter_derived_files(case: Path) -> Iterable[Path]:
    """Artifacts the run itself carved out, under ``analysis/`` and ``exports/``.

    On a disk-image case these are the only searchable sources that exist:
    ``evidence/`` holds a VMDK, and everything an analyst can actually query
    — EVTX, hives, parsed CSVs — is extracted from it during the run. Judging
    the case only by its intake tree told Atlas that ``tabular`` was absent
    while its own EvtxECmd CSVs sat in ``analysis/``, and the evidence-compat
    gate then refused ``table_*`` on them.
    """
    try:
        from core.evidence_catalog import iter_case_files, is_atlas_output
    except Exception:  # noqa: BLE001
        return
    for rel, abs_p in iter_case_files(case, ("analysis", "exports")):
        if is_atlas_output(rel):
            continue
        try:
            if abs_p.is_file() and abs_p.stat().st_size > 0:
                yield abs_p
        except OSError:
            continue


def live_hosts_configured() -> bool:
    """True when at least one live endpoint is registered for the operator."""
    try:
        from core.ssh import list_configured_hosts
        return bool(list_configured_hosts())
    except Exception:
        candidates = [
            # The one file core.ssh reads (DEFAULT_HOSTS_CONFIG).
            Path.home() / "cases" / ".common" / "live_hosts.json",
        ]
        for path in candidates:
            if not path.is_file():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and data.get("hosts"):
                return True
            if isinstance(data, list) and data:
                return True
        return False


def build_evidence_profile(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Scan ``<case>/evidence/`` and return a fresh profile dict."""
    case = Path(case_dir).resolve()
    evidence_root = case / "evidence"
    counts: Counter[str] = Counter()
    samples: dict[str, list[str]] = {}
    files: list[dict[str, Any]] = []
    declared = known_kinds(case)
    ambiguous: list[str] = []
    maybe: set[str] = set()

    for path in _iter_evidence_files(evidence_root):
        try:
            rel = str(path.relative_to(case))
        except ValueError:
            rel = str(path)
        classes = path_classes(path, declared.get(rel, ""))
        cls = classes[0]
        counts[cls] += 1
        entry: dict[str, Any] = {"path": rel, "class": cls, "size": path.stat().st_size}
        if len(classes) > 1:
            # Counted under its primary class, present under every class a
            # tool of which may read it.
            entry["classes"] = list(classes)
            ambiguous.append(rel)
            maybe.update(classes)
        files.append(entry)
        for c in classes:
            bucket = samples.setdefault(c, [])
            if len(bucket) < 5:
                bucket.append(rel)

    present = sorted({c for c, n in counts.items() if n > 0} | maybe)
    if live_hosts_configured():
        present = sorted(set(present) | {"live"})
        counts["live"] = max(counts.get("live", 0), 1)

    # Derived artifacts extend what the case can *answer* without rewriting
    # what was handed to us: files/file_count/counts stay the intake
    # inventory (the staleness check compares file_count against the evidence
    # catalog, and high_value_tabular_index reads files), while
    # present_classes becomes the honest answer to "which tools apply here".
    derived_counts: Counter[str] = Counter()
    derived_samples: dict[str, list[str]] = {}
    for path in _iter_derived_files(case):
        cls = classify_path(path)
        derived_counts[cls] += 1
        try:
            rel = str(path.relative_to(case))
        except ValueError:
            rel = str(path)
        bucket = derived_samples.setdefault(cls, [])
        if len(bucket) < 5:
            bucket.append(rel)
    if derived_counts:
        present = sorted(set(present) | set(derived_counts))

    inside = inside_images(case) if inside_images_on() else {}
    if inside:
        present = sorted(set(present) | set(inside))
    refuted = inside_refuted(case) if inside_images_on() else {}
    absent = [c for c in _TRACKED_CLASSES if c not in present]
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case.name,
        "updated_at": _utcnow(),
        "evidence_root": str(evidence_root),
        "file_count": len(files),
        "present_classes": present,
        "absent_classes": absent,
        "counts": dict(counts),
        "samples": samples,
        "files": files,
        "ambiguous": ambiguous[:50],
        "derived_counts": dict(derived_counts),
        "derived_samples": derived_samples,
        "derived_file_count": int(sum(derived_counts.values())),
        "inside_images": inside,
        "named_as_text": refuted,
        "listing_generation": _listing_generation(case),
        "derived_signature": _derived_signature(case),
        "kinds_signature": _kinds_signature(case),
        "notes": [
            "Profile is factual inventory only — not an investigation plan.",
            "Choose tools whose required evidence classes intersect present_classes.",
            "Tools needing only absent classes are refused by the evidence-compat gate.",
        ],
    }


def save_profile(case_dir: str | os.PathLike, profile: dict[str, Any]) -> Path:
    path = profile_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(profile)
    payload["updated_at"] = _utcnow()
    payload["schema_version"] = SCHEMA_VERSION
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
    return path


def load_profile(case_dir: str | os.PathLike) -> dict[str, Any] | None:
    path = profile_path(case_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def ensure_evidence_profile(
    case_dir: str | os.PathLike,
    *,
    refresh: bool = False,
) -> dict[str, Any]:
    """Load existing profile or build+persist one. Thread-safe.

    When ``refresh`` is False, still rebuild if the evidence catalog (or the
    evidence tree) is newer than the cached profile — closes the
    stale-profile class without requiring callers to remember refresh=True.
    The dict returned is the memoised one, shared by every caller of the
    process: read it, never write to it or to its ``files`` rows.
    """
    root = str(Path(case_dir).resolve())
    with _LOCK:
        if not refresh:
            # The profile read last for this case, keyed by the signals the
            # staleness rule reads: unchanged, the same dict is handed back
            # without a load, and never a rebuild inside the loop.
            key = _profile_key(root)
            hit = _PROFILE_MEMO.get(root)
            if hit is not None and hit[0] == key:
                return hit[1]
            existing = load_profile(case_dir)
            if (existing and existing.get("present_classes") is not None
                    and not _profile_is_stale(case_dir, existing)):
                _remember(root, key, existing)
                return existing
        profile = build_evidence_profile(case_dir)
        try:
            save_profile(case_dir, profile)
        except OSError:
            pass
        _remember(root, _profile_key(root), profile)
        return profile


def _remember(root: str, key: tuple, profile: dict[str, Any]) -> None:
    """One entry per case; a long-lived process (the dashboard) serving many
    cases keeps a bounded number."""
    if len(_PROFILE_MEMO) > 64:
        _PROFILE_MEMO.clear()
    _PROFILE_MEMO[root] = (key, profile)


# {case root: (the signals read last, the profile)}: one entry per case.
_PROFILE_MEMO: dict[str, tuple[tuple, dict[str, Any]]] = {}


def _profile_key(root: str) -> tuple:
    """The signals _profile_is_stale reads, as one tuple: the profile file,
    the brief, the kinds tools settled, the catalog, the evidence tree, the
    listing generation and the derived files' signature."""
    r = Path(root)

    def stat(p: Path) -> tuple:
        try:
            st = p.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return ()
    return (stat(profile_path(r)), stat(r / "CASE.md"), stat(r / "CLAUDE.md"), stat(kinds_path(r)),
            stat(r / ".atlas" / "evidence_catalog.json"), stat(r / "evidence"),
            _listing_generation(r) if inside_images_on() else -1, _derived_signature(r))


def _profile_is_stale(
    case_dir: str | os.PathLike,
    profile: dict[str, Any],
) -> bool:
    """True when on-disk evidence likely drifted since the profile was saved."""
    root = Path(case_dir).resolve()
    if str(profile.get("schema_version") or "") != SCHEMA_VERSION:
        return True
    ppath = profile_path(root)
    try:
        profile_mtime = ppath.stat().st_mtime if ppath.is_file() else 0.0
    except OSError:
        profile_mtime = 0.0

    # The kinds the analyst declares live in the brief's Evidence Links.
    for name in ("CASE.md", "CLAUDE.md"):
        brief = root / name
        try:
            if brief.is_file() and brief.stat().st_mtime > profile_mtime + 0.01:
                return True
        except OSError:
            pass
    # So do the kinds a tool's reading settled (settle_kind): compared by
    # the file's own stat, not by its age against the profile, since a
    # settlement may follow a rebuild within the clock's resolution.
    if str(profile.get("kinds_signature") or "") != _kinds_signature(root):
        return True

    # The contents index lists what the images hold (inside_images): a new
    # listing, not a write of the index database (reads write to it).
    if inside_images_on() and int(profile.get("listing_generation") or 0) != _listing_generation(root):
        return True

    # Catalog is updated by Plane A on evidence change — authoritative signal.
    cat = root / ".atlas" / "evidence_catalog.json"
    try:
        if cat.is_file() and cat.stat().st_mtime > profile_mtime + 0.01:
            return True
    except OSError:
        pass

    # Cheap tree signal: evidence/ directory mtime (updates on add/remove in
    # that directory; nested adds usually bump intermediate dirs on Linux).
    evidence = root / "evidence"
    try:
        if evidence.is_dir() and evidence.stat().st_mtime > profile_mtime + 0.01:
            return True
    except OSError:
        pass

    # Artifacts the run extracts land in analysis/ and exports/, never in
    # evidence/ — without this the profile stayed frozen at intake for the
    # whole run and kept reporting tabular/windows_eventlog as absent. The
    # signal is the derived files themselves (their paths, sizes and
    # mtimes), not the folders' mtimes: the run rewrites its trace document
    # under analysis/ every turn, which bumped the folder and rebuilt the
    # profile each turn for nothing.
    if str(profile.get("derived_signature") or "") != _derived_signature(root):
        return True

    # Catalog unit count vs profile file_count (when both present)
    try:
        from core.evidence_catalog import load_catalog
        units = len((load_catalog(root).get("units") or {}))
        cached = int(profile.get("file_count") or 0)
        if units and cached and units != cached:
            return True
    except Exception:
        pass
    return False


def present_class_set(profile: dict[str, Any] | None) -> frozenset[str]:
    if not profile:
        return frozenset()
    raw = profile.get("present_classes") or []
    return frozenset(str(c) for c in raw)


def format_profile_for_prompt(profile: dict[str, Any]) -> str:
    """Compact system-prompt block. Facts + soft guidance; no playbook steps."""
    present = profile.get("present_classes") or []
    absent = profile.get("absent_classes") or []
    counts = profile.get("counts") or {}
    samples = profile.get("samples") or {}
    lines = [
        "────────────────────────────────────────────────────────",
        "# EVIDENCE PROFILE (factual inventory — not a playbook)",
        "",
        "Built from `evidence/` plus what this run extracted into",
        "`analysis/` and `exports/`. Use it to avoid tools that need artifact",
        "classes this case does not contain. Strategy, tool order, and which",
        "*compatible* tools to run are still your decisions.",
        "",
        f"- files scanned: {profile.get('file_count', 0)}",
        f"- present classes: {', '.join(present) if present else '(none)'}",
        f"- absent classes: {', '.join(absent) if absent else '(none)'}",
    ]
    for cls, n in sorted((profile.get("inside_images") or {}).items()):
        lines.append(f"- {cls}: {inside_text(n)}")
    for cls, n in sorted((profile.get("named_as_text") or {}).items()):
        lines.append(f"- {cls}: {refuted_text(cls, n)}")
    lines += [
        "",
        "Counts:",
    ]
    for cls in sorted(counts):
        lines.append(f"  - {cls}: {counts[cls]}")
    if samples:
        lines.append("")
        lines.append("Samples (up to 5 paths per class):")
        for cls in sorted(samples):
            for path in samples[cls]:
                lines.append(f"  - [{cls}] {path}")
    ambiguous = profile.get("ambiguous") or []
    if ambiguous:
        lines += ["",
                  f"Raw image(s) with neither a disk nor a memory signature, listed under "
                  f"both classes until a tool reads them: {', '.join(ambiguous[:5])}"
                  + (" and more" if len(ambiguous) > 5 else "")
                  + ". A raw file deeper in a collected tree is not guessed at: CASE.md's "
                  "Evidence Links can declare its kind."]
    derived_counts = profile.get("derived_counts") or {}
    if derived_counts:
        lines += ["",
                  f"Extracted during this run ({profile.get('derived_file_count', 0)} "
                  "files under analysis/ and exports/ — queryable like any "
                  "other source, and counted in present classes):"]
        for cls in sorted(derived_counts):
            lines.append(f"  - {cls}: {derived_counts[cls]}")
        for cls in sorted(profile.get("derived_samples") or {}):
            for path in (profile["derived_samples"][cls])[:3]:
                lines.append(f"  - [{cls}] {path}")
    lines += [
        "",
        "Rules:",
        *_brief_rule(),
        "- FIRST after start_execution_log: misc.inventory_evidence "
        "  (hard gate). It returns what exists, what is already parsed, "
        "  what still needs processing, and what to skip — follow "
        "  assessment.recommended_first_actions before any other evidence tool.",
        "- Prefer tools whose required classes intersect the present set.",
        "- Do not invent missing evidence (no EVTX parsing without event logs/",
        "  a disk image that could contain them; no EWF mount without a disk image;",
        "  no Volatility without memory; no PCAP tools without captures).",
        _framed("profile_rule", "- Prefer already-parsed exports (assessment.already_processed) with "
                "  table.* before re-running path parsers on raw sources."),
        "- When unsure of a basename, call misc.list_evidence_dir — do not guess",
        "  MFT.csv / USNJRNL.csv. Listing alone does not unlock the gate.",
        "- Loading an incompatible namespace still fails at the evidence-compat",
        "  gate — treat that as a signal to pick a different approach, not to retry.",
        "- Within the compatible set, investigate freely.",
    ]
    try:
        hv = high_value_tabular_index(profile, limit=12)
        if hv:
            lines += ["", "High-value parsed tabular (sample):"]
            for item in hv:
                lines.append(f"  - {item}")
    except Exception:
        pass
    return "\n".join(lines)


def high_value_tabular_index(
    profile: dict[str, Any],
    *,
    limit: int = 12,
) -> list[str]:
    """The tabular files most worth reading first: parser exports of the
    artifacts investigations rest on (named after the public tools that write
    them), files in a parser's output folder, and tables delivered at the top
    of the evidence tree, where a collection puts the exports it was asked
    for."""
    from core.path_hints import PARSER_DIR_RE

    files = profile.get("files") or []
    if not isinstance(files, list):
        return []
    # Artifact and parser names: universal, not any delivery's file names.
    tokens = (
        "mft", "usn", "usnjrnl", "evtx", "hayabusa", "chainsaw",
        "regripper", "amcache", "timeline",
    )
    scored: list[tuple[int, str]] = []
    for f in files:
        if not isinstance(f, dict):
            continue
        if f.get("class") not in ("tabular", "file"):
            continue
        rel = str(f.get("path") or "")
        low = rel.casefold().replace("\\", "/")
        if not low.endswith((".csv", ".tsv", ".txt")):
            continue
        score = 0
        if PARSER_DIR_RE.search(low):
            score += 20
        # A delimited table directly under evidence/ or one folder below it
        # (paths here are case-relative: evidence/x.csv, evidence/a/x.csv).
        # A README or a hash list is class "file", not "tabular".
        if f.get("class") == "tabular" and low.count("/") <= 2:
            score += 10
        for tok in tokens:
            if tok in low:
                score += 10
        if score:
            scored.append((score, rel))
    scored.sort(key=lambda x: (-x[0], x[1]))
    out: list[str] = []
    seen: set[str] = set()
    for _s, rel in scored:
        if rel in seen:
            continue
        seen.add(rel)
        out.append(rel)
        if len(out) >= limit:
            break
    return out


def _framed(key: str, today: str) -> str:
    """A framing sentence from core.evidence_framing, or the plain text with
    ATLAS_EVIDENCE_FRAMING off."""
    from core.evidence_framing import framing_lines, framing_on
    if not framing_on():
        return today
    return framing_lines()[key]


def _brief_rule() -> list[str]:
    """The brief above the defaults, first among the rules."""
    from core.evidence_framing import framing_lines, framing_on
    return ["- " + framing_lines()["brief"]] if framing_on() else []

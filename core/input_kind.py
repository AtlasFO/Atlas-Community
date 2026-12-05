"""Refuse wrong input *kinds* before forensic parsers run.

Agents often pass pre-parsed KAPE/EZTools outputs (``*.regripper.txt``,
``all-evtx.csv``) into hive/EVTX parsers. Obscure subprocess errors then
pollute reports as “parser failure / missing evidence”. Refuse early with an
actionable redirect instead.

Middleware also enforces this as ``gate: wrong_input_kind`` (TOOL INFO) and
quarantines identical tool+path retries so CSV→EvtxECmd storms cannot
inflate investigate-latch debt.
"""
from __future__ import annotations

import csv
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Optional

FAILURE_CLASS = "wrong_input_kind"
GATE = "wrong_input_kind"

_EVTX_TOOL_RE = re.compile(
    r"(?i)(?:evtxecmd|evtx_?ecmd|chainsaw_hunt|hayabusa|sigma_hunt|"
    r"ez_ez_evtx|misc_chainsaw_hunt|misc_hayabusa|misc_evtx_)"
)
_HIVE_TOOL_RE = re.compile(
    r"(?i)(?:recmd|regripper|amcacheparser|appcompatcache|"
    r"ez_ez_recmd|ez_ez_amcache|ez_ez_appcompat)"
)
# The mirror image of the two above. Those catch a *parser* pointed at
# already-parsed text; this catches a *raw byte scanner* pointed at
# structured text. strings/hexdump exist to recover strings from binary
# containers — running them over a CSV the case just produced is a category
# error that always "succeeds": exit 0, plausible output, no error to
# investigate. A run can burn most of its grep calls doing exactly that
# against its own exports, half of them truncated, while the structured
# query tools that answer those questions properly go unused.
_RAW_SCAN_TOOL_RE = re.compile(
    r"(?i)(?:strings_(?!read_text)|_strings(?!_read_text)|hexdump|xxd|"
    r"bulk_extractor|foremost|scalpel)"
)
# Structured documents a table tool cannot query (no rows and columns): the
# text reader decodes them.
_DOCUMENT_EXT = frozenset({".xml", ".json", ".yaml", ".yml"})

_RAW_SCAN_PARAMS = (
    "path", "file_path", "input_path", "source_path", "target", "image",
)

# Extensions whose content is structured by construction — a table tool can
# answer questions about them that a byte scanner cannot.
_STRUCTURED_EXT = frozenset({
    ".csv", ".tsv", ".psv", ".json", ".jsonl", ".ndjson", ".xml", ".yaml",
    ".yml", ".parquet", ".sqlite", ".db",
})

_EVTX_PARAMS = (
    "evtx_path", "path", "input_path", "source_path", "file_path",
    "directory", "dir_path",
)
_HIVE_PARAMS = (
    "hive_path", "amcache_path", "system_hive", "path", "input_path",
    "source_path", "file_path",
)


_BOMS = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe", "utf-16"),
    (b"\xfe\xff", "utf-16"),
)


def text_encoding(path: str | os.PathLike) -> str | None:
    """The encoding a text export was written in, or None when it is binary.

    Windows writes a lot of its text as UTF-16: ``reg export``, PowerShell's
    ``Out-File`` and ``Export-Csv -Encoding Unicode``, ``wevtutil`` output.
    Every reader here decoded as UTF-8 and every binary probe treated a NUL
    byte as proof of a binary file, so such an export was refused by the
    table tools ("contains NUL bytes") and unreadable by anything else. Exports without a BOM in a Windows code page
    (an umlaut in a user name) lost those characters to U+FFFD, and a
    grep for the real name silently missed.

    BOM first; then bare UTF-16 recognised by NUL in every other byte;
    then strict UTF-8; then cp1252, the Windows default for the rest.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    if not head:
        return "utf-8"
    for bom, enc in _BOMS:
        if head.startswith(bom):
            return enc
    if b"\x00" in head:
        half = max(1, len(head) // 2)
        even, odd = head[0::2].count(0), head[1::2].count(0)
        if len(head) >= 64:              # a few bytes cannot show the pattern
            if odd >= 0.6 * half and even <= 0.05 * half:
                return "utf-16-le"
            if even >= 0.6 * half and odd <= 0.05 * half:
                return "utf-16-be"
        return None
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as e:
        # A multi-byte sequence cut by the sample boundary is still UTF-8.
        return "utf-8" if e.start >= len(head) - 3 else "cp1252"


def open_text(path: str | os.PathLike, **kwargs):
    """``open()`` for an evidence text file in the encoding it was written
    in. Undecodable bytes are replaced rather than raised: a citation
    reader must never fail on one odd byte in a 2 GB export."""
    kwargs.setdefault("encoding", text_encoding(path) or "utf-8")
    kwargs.setdefault("errors", "replace")
    return open(path, **kwargs)


def read_text_head(path: str | os.PathLike, nbytes: int) -> str | None:
    """The first ``nbytes`` of a text file decoded properly; None if binary."""
    enc = text_encoding(path)
    if enc is None:
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(nbytes)
    except OSError:
        return None
    return head.decode(enc, errors="replace")


def _looks_like_text_file(path: str, *, sample: int = 256) -> bool:
    enc = text_encoding(path)
    if enc is None:
        return False
    if enc.startswith("utf-16"):
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(sample)
    except OSError:
        return False
    if not chunk:
        return True
    printable = sum(1 for b in chunk if 9 <= b <= 13 or 32 <= b <= 126 or b >= 0x80)
    return printable / len(chunk) >= 0.85


def _hive_magic_ok(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"regf"
    except OSError:
        return False


def _evtx_magic_ok(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(7) == b"ElfFile"
    except OSError:
        return False


# Parsers that take any bytes and "succeed": analyzeMFT writes rows for a
# file that is no MFT, mactime prints its header for a file that is no
# bodyfile. Each input is judged by its own content. The signatures are the
# formats' public definitions: an MFT is a run of file records, each opening
# with "FILE" (or "BAAD" for a record NTFS marked bad); a bodyfile line is
# eleven "|"-separated fields (The Sleuth Kit's body format 3).
_MFT_RECORD_MAGICS = (b"FILE", b"BAAD")
_MFT_PROBE_BYTES = 65536
_BODYFILE_FIELDS = 11


def _wrong_kind(path: str, what: str, fix: str) -> dict[str, Any]:
    return {"success": False, "gate": GATE, "failure_class": FAILURE_CLASS, "path": path,
            "error": f"{path!r} is not {what}, so the parser's output would mean nothing; {fix}."}


def refuse_non_mft(path: str) -> Optional[dict[str, Any]]:
    """The refusal for a file that does not open with an MFT file record,
    None for one that does (or that cannot be read: the parser says why)."""
    try:
        with open(path, "rb") as f:
            head = f.read(_MFT_PROBE_BYTES)
    except OSError:
        return None
    # Any record start at the 1024-byte stride (1 KiB and 4 KiB records alike)
    # counts: record 0 of a wiped, carved or partly extracted MFT may be gone.
    if any(head[o:o + 4] in _MFT_RECORD_MAGICS for o in range(0, len(head), 1024)):
        return None
    return _wrong_kind(path, f"an MFT (no FILE record in its first {len(head)} bytes; it begins with bytes "
                             f"{head[:4].hex() or 'none'})",
                       "extract the $MFT (inode 0 of an NTFS volume) and pass that")


_BODYFILE_FIX = "tsk.tsk_fls with bodyfile=True writes one"


def refuse_non_bodyfile(path: str) -> Optional[dict[str, Any]]:
    """The refusal for a file whose first line is no bodyfile line, None
    for a bodyfile, an empty file (no entries) or one that cannot be read."""
    head = read_text_head(path, 65536) if _looks_like_text_file(path) else None
    if head is None:
        try:
            if os.path.getsize(path) == 0:
                return None
        except OSError:
            return None
        return _wrong_kind(path, "a bodyfile (it is binary, a bodyfile is text)", _BODYFILE_FIX)
    first = next((ln for ln in head.splitlines() if ln.strip()), "")
    if not first or first.count("|") + 1 >= _BODYFILE_FIELDS:
        return None
    return _wrong_kind(path, f"a bodyfile (its first line has {first.count('|') + 1} '|'-separated field(s), "
                             f"a bodyfile line {_BODYFILE_FIELDS})", _BODYFILE_FIX)


def table_tools_take(path: str) -> bool:
    """Whether a text file is a table the table tools read whatever it is
    named: its lines share a delimiter and their own gate accepts it (it
    refuses delimited text under some names). The one predicate a refusal
    that routes to table.* and the evidence-compat gate that lets table.*
    through both read, so no route names a table tool another gate refuses."""
    from tools.tabular import _refuse_nontabular   # lazy: tools import this module
    return looks_delimited(path) and _refuse_nontabular(str(path)) is None


def refuse_non_capture(path: str) -> Optional[dict[str, Any]]:
    """The refusal for a regular file a libpcap reader (tcpdump, ngrep,
    Zeek, Suricata, tcpxtract) cannot open, None for a capture and for a
    path that is no regular file here or cannot be read (the reader says
    why itself).

    libpcap opens a file by its header alone, whatever it is named, and
    answers anything else with "unknown file format": a text log handed to
    one of its readers is such a file. The refusal says what the bytes are
    and names only readers whose own gates take this file: the table tools
    by their own verdict (they refuse delimited text under some names), the
    text reader for any text."""
    from core.evidence_profile import _PCAP_MAGICS   # lazy: that module imports this one
    real = os.path.expanduser(str(path or ""))
    if not os.path.isfile(real):
        return None
    try:
        with open(real, "rb") as f:
            head = f.read(4)
    except OSError:
        return None
    if head in _PCAP_MAGICS:
        return None
    if not head:
        what = "it is empty, so there are no packets to read"
        use = "no reader: the file holds no bytes"
        summary = "An empty file - no packets and nothing else to read; do not retry this path."
    elif _looks_like_text_file(real):
        if table_tools_take(real):
            what = ("it is text whose lines share a delimiter, a table: table.table_schema shows its columns, "
                    "then table.table_query or table.table_grep reads its rows; strings.read_text reads it as "
                    "plain lines (its grep= parameter searches)")
            use = "table.table_schema / table.table_query / table.table_grep / strings.read_text"
            summary = ("A delimited text table, not a packet capture - do not retry a capture reader on this "
                       "path; query it with the table tools in use_instead.")
        else:
            what = "it is text: strings.read_text reads it (its grep= parameter searches)"
            use = "strings.read_text"
            summary = ("A text file, not a packet capture - do not retry a capture reader on this path; "
                       "read it with strings.read_text.")
    else:
        what = (f"it begins with bytes {head.hex()}, no pcap or pcapng header: strings.file_identify names its "
                "type; the net.tshark_* tools read it only if that type is a capture in another format")
        use = "strings.file_identify"
        summary = ("Not a pcap or pcapng file - do not retry this tool on the same path; "
                   "strings.file_identify names its type.")
    return _with_gate({"success": False, "path": path, "use_instead": use, "summary": summary,
                       "error": f"{path!r} is not a packet capture this tool opens (it reads pcap and pcapng "
                                f"files, told by their header, never by their name): {what}."})


# A memory image by its name, when nothing else says what an input is.
_MEMORY_NAME_RE = re.compile(r"\.(?:mem|vmem|dmp|lime)$", re.IGNORECASE)


# The memory format's readers per registry read (the registry is read once
# per process): the readers table is built over every registered tool, too
# dear to build again for each file a folder holds.
_MEMORY_READERS: list = [None, ()]          # [the registry list it was built from, readers]


def _memory_reader(tool: str) -> bool:
    """A reader of the memory image format (its plugins, by the readers
    table: tools.tool_capabilities.MEMORY_FORMAT)."""
    try:
        from tools.tool_capabilities import MEMORY_FORMAT, readers_by_format, registered_tool_schemas
        schemas = registered_tool_schemas()
        if _MEMORY_READERS[0] is not schemas:
            _MEMORY_READERS[:] = [schemas, tuple(readers_by_format(schemas).get(MEMORY_FORMAT) or [])]
        mem = _MEMORY_READERS[1]
    except Exception:  # noqa: BLE001
        return False
    norm = str(tool or "").replace(".", "_")
    return any(norm.endswith(m.replace(".", "_").split("_", 1)[-1]) and norm.split("_", 1)[0] == m.split(".", 1)[0]
               for m in mem)


def reads_kind(tool_name: str, path: str, kind: str = "") -> Optional[bool]:
    """Whether a parser takes this file when run over a folder that holds
    it: an event-log parser only event logs, a hive parser only hives (by
    their header), a memory plugin only a memory image (``kind``, the
    evidence item's kind, when known, else its name); None for a tool this
    registry does not know."""
    tool = str(tool_name or "")
    if _memory_reader(tool):
        if kind:
            return kind == "memory"
        # Without the item's kind only a memory name says yes; any other
        # name (.raw, .img hold either) says nothing.
        return True if _MEMORY_NAME_RE.search(str(path)) else None
    if _EVTX_TOOL_RE.search(tool):
        return str(path).lower().endswith(".evtx")
    if _HIVE_TOOL_RE.search(tool):
        return os.path.isfile(path) and _hive_magic_ok(path)
    return None


_TABLE_USE = "table.table_query / table.table_grep (tabular) or the correct raw artifact path"


def _with_gate(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    out.setdefault("gate", GATE)
    out.setdefault("failure_class", FAILURE_CLASS)
    out.setdefault("use_instead", _TABLE_USE)
    out.setdefault(
        "summary",
        "Wrong input kind — do not retry this tool on the same path. "
        "Use use_instead / table.* on tabular exports.",
    )
    return out


def _hive_folder_refusal(path: str) -> dict[str, Any]:
    return _with_gate({
        "success": False,
        "error": (
            f"{path!r} is a directory, not a registry hive. Pass a hive "
            f"file (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT/Amcache.hve) "
            f"or use ez.recmd_dir on a hives directory."
        ),
    })


def _evtx_folder_refusal(path: str) -> dict[str, Any]:
    return _with_gate({
        "success": False,
        "error": (
            f"{path!r} has no .evtx files at the top level. "
            f"If you have EvtxECmd CSV output (e.g. all-evtx.csv), use "
            f"table.table_grep / table.table_query instead of re-parsing."
        ),
        "use_instead": "table.table_grep / table.table_query",
    })


def refuse_preparsed_hive(path: str) -> Optional[dict[str, Any]]:
    """Return an error dict if ``path`` is not a raw registry hive."""
    if not path:
        return None
    if not os.path.exists(path):
        # Fail closed: invented / missing hive paths must not fall through
        # to the parser (Amcache at System32/config/... phantom).
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} does not exist. Discover the real hive path "
                f"(typically AppCompat/Programs/Amcache.hve or "
                f"Windows/System32/config/{{SYSTEM,SOFTWARE,…}}) before "
                f"calling a hive parser — do not invent locations."
            ),
            "failure_class": "missing_input",
            "use_instead": "misc.list_directory / discovery on evidence/",
        })
    if os.path.isdir(path):
        return _hive_folder_refusal(path)
    name = Path(path).name.casefold()
    norm = path.replace("\\", "/").casefold()
    if name.endswith(".regripper.txt") or (
        "/regripper/" in norm and name.endswith(".txt")
    ):
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} looks like RegRipper *output*, not a hive. "
                f"Grep/read it with table.table_grep / table.table_query. "
                f"For a fresh parse, pass the raw hive from the host's raw "
                f"extract: …/Windows/System32/config/ (or Amcache.hve)."
            ),
            "use_instead": "table.table_grep / table.table_query",
        })
    if name.endswith((".csv", ".tsv", ".json", ".jsonl", ".xlsx")):
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} is tabular/text output, not a registry hive. "
                f"Use table.* tools on this file instead of hive parsers."
            ),
            "use_instead": "table.table_query / table.table_grep",
        })
    if not _hive_magic_ok(path):
        if _looks_like_text_file(path) or name.endswith(".txt"):
            return _with_gate({
                "success": False,
                "error": (
                    f"{path!r} is not a registry hive (missing 'regf' signature). "
                    f"If this is already-parsed text, use table.table_grep. "
                    f"Otherwise pass the raw hive binary."
                ),
            })
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} is not a registry hive (missing 'regf' signature). "
                f"Pass SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT/Amcache.hve."
            ),
        })
    return None


def refuse_preparsed_evtx(path: str) -> Optional[dict[str, Any]]:
    """Return an error dict if ``path`` is not raw EVTX (file or dir of EVTX)."""
    if not path:
        return None
    if not os.path.exists(path):
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} does not exist. Discover the real .evtx path "
                f"(usually winevt/Logs/) before calling EvtxECmd — do not "
                f"invent locations under System32 or evidence roots."
            ),
            "failure_class": "missing_input",
            "use_instead": "misc.list_directory / discovery on evidence/",
        })
    if os.path.isdir(path):
        try:
            entries = list(os.scandir(path))
        except OSError:
            return None
        if not entries:
            return None
        if any(e.is_file() and e.name.casefold().endswith(".evtx")
               for e in entries):
            return None
        return _evtx_folder_refusal(path)
    name = Path(path).name.casefold()
    if name.endswith((".csv", ".tsv", ".json", ".jsonl", ".xlsx", ".txt")):
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} looks like parsed event-log *output*, not an .evtx. "
                f"Use table.table_grep / table.table_query on this file. "
                f"Raw logs sit in the host's raw extract under "
                f"…/Windows/System32/winevt/Logs/."
            ),
            "use_instead": "table.table_grep / table.table_query",
            "discovery_next": {
                "tool": "table.table_grep",
                "arguments": {"path": path, "pattern": ".", "max_hits": 20},
                "reason": (
                    "This path is already tabular. Query/grep it — never "
                    "pass CSV/TSV/JSON to EvtxECmd."
                ),
            },
        })
    if not _evtx_magic_ok(path):
        # Whatever the name says, a file without the signature is not an
        # event log, and an in-process parser handed one walks it as if it
        # were: a raw disk image of tens of gigabytes took a whole run down
        # that way. Text gets the table hint; anything else is told what
        # would produce an event log from it.
        if _looks_like_text_file(path):
            return _with_gate({
                "success": False,
                "error": (
                    f"{path!r} is not an EVTX log (no ElfFile signature). "
                    f"Use table.* if this is CSV/text output."
                ),
                "use_instead": "table.table_query / table.table_grep",
            })
        if name.endswith(".evtx"):
            return _with_gate({
                "success": False,
                "error": (
                    f"{path!r} has a .evtx name but no ElfFile signature "
                    f"(truncated/corrupt or wrong file)."
                ),
            })
        return _with_gate({
            "success": False,
            "error": (
                f"{path!r} is not an EVTX log (no ElfFile signature at "
                f"offset 0). A disk image or another container holds event "
                f"logs inside a filesystem: extract the .evtx first "
                f"(tsk.fls to find winevt/Logs, tsk.icat to copy it out), "
                f"then parse the extracted file."
            ),
            "failure_class": "wrong_input_kind",
            "use_instead": "tsk.fls / tsk.icat, then this tool on the .evtx",
        })
    return None


def refuse_raw_scan_of_structured_text(path: str) -> Optional[dict[str, Any]]:
    """Refuse a byte scanner aimed at text a table tool should query.

    Deliberately narrow. ``strings`` over a disk image, memory dump, EVTX,
    hive or any other binary container is exactly right and must stay
    untouched — the check only fires when the target is *text*, because
    only then is a structured query strictly better. On text, a byte
    scanner is at best grep with extra steps: it cannot filter by column,
    cannot aggregate, and truncates long output, so a subset of the file gets mistaken for the
    answer.
    """
    if not path or not os.path.isfile(path):
        return None
    if not _looks_like_text_file(path):
        return None  # binary container — raw scanning is the right tool
    ext = os.path.splitext(path)[1].lower()
    structured = ext in _STRUCTURED_EXT
    if not structured:
        # Delimited text without a telling extension (exported logs often
        # land as .log/.txt): treat as structured only when the first lines
        # agree on a separator, which is what makes column queries possible.
        structured = looks_delimited(path)
    if not structured:
        return None
    if ext in _DOCUMENT_EXT and not looks_delimited(path):
        return {
            "error": (
                f"{os.path.basename(path)} is a text document, not a binary "
                "container. A byte scanner returns its bytes as fragments and "
                "cannot decode UTF-16 — read it as text instead."
            ),
            "use_instead": "strings.read_text",
            "discovery_next": {
                "tool": "strings.read_text",
                "arguments": {"file_path": path, "max_lines": 200},
                "reason": "Text document — read it decoded; do not scan raw bytes.",
            },
        }
    return {
        "error": (
            f"{os.path.basename(path)} is structured text, not a binary "
            "container. A byte scanner cannot filter by field, cannot "
            "aggregate, and truncates its output — query it instead so the "
            "whole file answers the question rather than the first N hits."
        ),
        "use_instead": "table.table_query / table.table_grep",
        "discovery_next": {
            "tool": "table.table_grep",
            "arguments": {"path": path, "pattern": ".", "max_hits": 20},
            "reason": (
                "Structured text — query columns and aggregate; do not "
                "scan raw bytes."
            ),
        },
    }


# ── one verdict on a (tool, target) pair: the plan door and the gate ──────
# The tools whose bodies refuse a file by a rule of their own: the table
# tools (tools.tabular._refuse_nontabular) and the ESE readers
# (refuse_non_ese). Wiring: the names of the bodies that call the rule.
_TABLE_TOOL_RE = re.compile(r"(?i)(?:^|[._])table_(?:schema|query|pivot|grep)$")
_TABLE_PARAMS = ("path",)
_ESE_TOOL_RE = re.compile(r"(?i)(?:^|[._])(?:esedb_info|esedb_export|srumecmd)$")
_ESE_PARAMS = ("db_path", "srum_path")
# The families judged by a member rule, in the order they are picked:
# (the rule's name, the tool name pattern, the parameters the rule reads).
# evtx, hive and raw are the gate's rules, table and ese the bodies' own:
# the gate refuses what the body would, naming the file's readers.
_FAMILIES = (("evtx", _EVTX_TOOL_RE, _EVTX_PARAMS), ("hive", _HIVE_TOOL_RE, _HIVE_PARAMS),
             ("raw", _RAW_SCAN_TOOL_RE, _RAW_SCAN_PARAMS), ("table", _TABLE_TOOL_RE, _TABLE_PARAMS),
             ("ese", _ESE_TOOL_RE, _ESE_PARAMS))
# Files one shape refusal judges: a folder of thousands at its top level is
# named by its first ones (the count then says "of the first N").
_SHAPE_JUDGED = 256


def _family(tool: str) -> tuple[str, tuple[str, ...]]:
    """(rule, its parameters) of the first family whose name pattern the
    tool's name matches, as registered or in any spelling (the planner
    writes dotted names); ("", ()) for none."""
    try:
        from core.coverage_ledger import listed_tool_name
        names = (tool, listed_tool_name(tool))
    except Exception:  # noqa: BLE001
        names = (tool,)
    for rule, rx, params in _FAMILIES:
        if any(rx.search(n) for n in names):
            return rule, params
    return "", ()


def _members(path: str, shown: str) -> list[tuple[str, bool, str]] | None:
    """(the path as shown, is a folder, the path on disk) of a folder's
    top-level entries, in path order; None when it cannot be listed."""
    try:
        entries = sorted(os.scandir(path), key=lambda e: e.name)
        return [(os.path.join(shown, e.name), e.is_dir(), e.path) for e in entries]
    except OSError:
        return None


def _file_readers(path: str) -> str:
    """The readers a refusal of a file names: those its format declares
    (readers_for_input), else, for a file here, the readers of the format
    its signature says (a hive, an event log: the gate's two header
    checks), else table.* for a file the table tools' body takes; "" when
    none says."""
    try:
        from tools.tool_capabilities import readers_by_format, readers_for_input, registered_tool_schemas, runnable
        readers = readers_for_input(path)[1]
        head = "" if readers or not os.path.isfile(path) else (
            "hive" if _hive_magic_ok(path) else "evtx" if _evtx_magic_ok(path) else "")
        if head:
            readers = runnable(next((rs for label, rs in readers_by_format(registered_tool_schemas()).items()
                                     if label.split(" (", 1)[0] == head), []))
    except Exception:  # noqa: BLE001
        readers = []
    if readers:
        return ", ".join(readers[:4])
    if os.path.isfile(path):
        from tools.tabular import _refuse_nontabular   # lazy: tools import this module
        if _refuse_nontabular(path) is None:
            return "table.table_query / table.table_grep"
    return ""


def _member_detail(rule: str, path: str) -> Optional[dict[str, Any]]:
    """The family's member rule over a path on this disk: its refusal, None
    when it holds. A folder is the shape's to judge for the table rule (the
    ESE rule leaves it too). A body's refusal without a reader of its own
    names the file's readers, never the table default; with none found
    (_file_readers ""), _NO_READER: what was looked up and found nothing."""
    if rule == "table":
        if os.path.isdir(path):
            return None
        from tools.tabular import _refuse_nontabular   # lazy: tools import this module
        bad = _refuse_nontabular(path)
    elif rule == "ese":
        bad = refuse_non_ese(path)
    else:
        return {"evtx": refuse_preparsed_evtx, "hive": refuse_preparsed_hive,
                "raw": refuse_raw_scan_of_structured_text}[rule](path)
    if not bad:
        return None
    out = dict(bad)
    if out.get("use_instead") in (None, _TABLE_USE):
        out["use_instead"] = _file_readers(path) or _NO_READER
    return out


# The way out of a refusal whose file no lookup of _file_readers resolves:
# true by construction (extension and media type, the hive and event-log
# headers, the table body were asked), and the choice stays the model's.
_NO_READER = ("no installed reader declares this file's extension, media type or header; "
              "choose its reader from the tool list by what the file is")


def _format_route(tool: str, path: str, pattern: str, disk: bool) -> str:
    """The format route's refusal of a generic text tool on a file
    (tools.tool_capabilities.generic_text_refusal, the gate's first check);
    "" for any other tool or when it may read it."""
    try:
        from tools.tool_capabilities import generic_text_refusal, is_generic_text_tool
        if not is_generic_text_tool(tool):
            return ""
        return generic_text_refusal(tool, path, pattern=pattern,
                                    is_text=_looks_like_text_file(path) if disk and os.path.isfile(path) else None)
    except Exception:  # noqa: BLE001 - the routing check never decides on its own error
        return ""


def target_verdict(tool_name: str, path: str, *, param: str | None = None, is_dir: bool | None = None,
                   members: list[tuple[str, bool]] | None = None, kind: str = "",
                   shown: str = "", on_disk: bool = True,
                   pattern: str = "") -> tuple[Optional[bool], Optional[dict[str, Any]]]:
    """Whether ``tool_name`` (any spelling) reads ``path`` given as
    ``param`` (None: its registered input parameter): (True, None) it
    does, (None, None) not known, (False, detail) it does not, ``detail``
    the refusal (None for a name test that has no words of its own).

    A file is first judged by the format route of a generic text tool
    (generic_text_refusal; ``pattern``: the call's search term). A path on
    this disk is judged by its content: the family's member rule over a
    file or over a folder's top-level files (refuse_preparsed_evtx,
    refuse_preparsed_hive, refuse_raw_scan_of_structured_text, the gate's
    rules; the table and ESE bodies' own rules, _member_detail; read only
    for a parameter of the family), then the shape the
    tool takes (tools.tool_capabilities.input_shape) for its input
    parameter: a one-file tool on a folder is refused naming the files of
    the folder it reads. A path not on this disk (an inner path of an
    image) is judged by ``is_dir`` and ``members`` (shown path, is a
    folder) as the image's listing gives them (``on_disk`` False: an inner
    path is never looked up on this disk); unknown gives no verdict, and a
    negative name test on a path that may be a folder is None. A memory
    reader is judged by ``kind`` (the evidence item's), else by the name
    (reads_kind's rule)."""
    tool = str(tool_name or "")
    path = str(path or "")
    shown = shown or path
    try:
        from tools.tool_capabilities import input_shape, tool_input_param
        own = tool_input_param(tool)
        shape = input_shape(tool)
    except Exception:  # noqa: BLE001 - no registry: no shape verdict
        own, shape = "", ""
    param = own if param is None else param
    rule, params = _family(tool)
    disk = on_disk and bool(path) and os.path.exists(path)
    rows: list[tuple[str, bool, str]] | None = None
    if disk:
        is_dir = os.path.isdir(path)
        # Listed only when a rule reads the members (a folder of a reader
        # that takes folders is not walked on every call).
        if is_dir and ((rule == "evtx" and param in params) or (shape == "file" and param == own)):
            rows = _members(path, shown)
    elif members is not None:
        rows = [(str(p), bool(d), "") for p, d in members]
    if is_dir is not True and path:
        why = _format_route(tool, path, pattern, disk)
        if why:
            return False, {"error": why, "use_instead": why.rsplit(": ", 1)[-1].split(";", 1)[0]}
    verdict: Optional[bool] = None
    if is_dir is not True and _memory_reader(tool):
        if kind:
            if kind != "memory":
                return False, None
            verdict = True
        elif _MEMORY_NAME_RE.search(path):
            verdict = True
    if rule and param in params:
        files = [p for p, d, _q in rows or () if not d]
        if disk:
            detail = _member_detail(rule, path)
            if detail:
                return False, detail
            if (rule in ("hive", "table", "ese") and not is_dir) or (
                    rule == "evtx" and (not is_dir or any(f.casefold().endswith(".evtx") for f in files))):
                verdict = True
        elif rule == "hive" and is_dir:
            return False, _hive_folder_refusal(shown)
        elif rule == "evtx":
            if is_dir:
                if rows:
                    if not any(f.casefold().endswith(".evtx") for f in files):
                        return False, _evtx_folder_refusal(shown)
                    verdict = True
            elif path.casefold().endswith(".evtx"):
                verdict = True
            elif is_dir is False or shape == "file":
                return False, None
        elif rule == "table" and not is_dir:
            # The body's rule by the name alone: an extension it never reads
            # as a table (.dat aside, which a SQLite store may carry).
            from tools.tabular import _BINARY_EXTS
            if os.path.splitext(path)[1].lower() in _BINARY_EXTS - {".dat"}:
                return False, None
    if param != own or not param:
        return verdict, None
    if is_dir and shape == "file":
        return False, shape_refusal(tool, shown, param, rows, kind=kind, pattern=pattern)
    if verdict is None and is_dir and shape == "either":
        verdict = True
    return verdict, None


def reads_target(tool_name: str, path: str, **kw: Any) -> Optional[bool]:
    """target_verdict's verdict alone."""
    return target_verdict(tool_name, path, **kw)[0]


def shape_refusal(tool: str, shown: str, param: str, rows: list[tuple[str, bool, str]] | None,
                  *, kind: str = "", pattern: str = "") -> dict[str, Any]:
    """The refusal of a one-file tool given a folder, in one text the plan
    check and the gate both show: the folder's top-level files the tool
    reads (target_verdict not False: every rule the gate and the body apply
    holds; a body with no rule of its own reads any file), in the order
    given, to call it on, and a reader of the same format that takes the
    folder, when one runs here. With none it reads, the first file's own
    refusal names that file's readers when one is found, and its way out when that call
    passes this gate; a folder of folders alone names them. ``files``: the
    files it reads among the first _SHAPE_JUDGED, for a door that turns
    the folder into them."""
    known = rows is not None
    rows = list(rows or ())
    plain = [r for r in rows if not r[1]]
    files: list[str] = []
    other: list[tuple[str, str, dict[str, Any]]] = []      # (shown, judged path, refusal) of the files it does not read
    for p, _d, q in plain[:_SHAPE_JUDGED]:
        verdict, detail = target_verdict(tool, q or p, param=param, is_dir=False, kind=kind, on_disk=bool(q),
                                         pattern=pattern)
        if verdict is False:
            other.append((p, q or p, detail or {}))
        else:
            files.append(p)
    of = f"the first {_SHAPE_JUDGED} of the {len(plain)}" if len(plain) > _SHAPE_JUDGED else f"the {len(plain)}"
    try:
        from tools.tool_capabilities import folder_reader
        reader = folder_reader(tool)
    except Exception:  # noqa: BLE001
        reader = ""
    use, nxt = "", None
    if files:
        said = (f": call it on each file; it reads {len(files)} of {of} files at its top level"
                + (", the first 6: " if len(files) > 6 else ": ") + ", ".join(files[:6]))
    elif plain:
        p0, q0, d0 = other[0]
        use = str(d0.get("use_instead") or "") or _file_readers(q0)
        use = "" if use == _NO_READER else use     # a file with no reader found gets no reader clause
        nxt = d0.get("discovery_next") if _next_passes(d0.get("discovery_next")) else None
        said = (f"; none of {of} files at its top level is one it reads ("
                + ", ".join(p for p, _d, _q in plain[:3]) + (", ..." if len(plain) > 3 else "") + ")"
                + (f"; {p0.rsplit('/', 1)[-1]}: {use}" if use else ""))
    elif known and rows:
        subs = [p for p, _d, _q in rows]
        said = ("; it holds no file at its top level, only folders: " + ", ".join(subs[:3])
                + (", ..." if len(subs) > 3 else ""))
        use = f"{tool} on a file in one of its folders"
    elif known:
        said = "; it holds no file at its top level"
    else:
        said = "; name one file in it"
    out: dict[str, Any] = {
        "shape": "file", "files": files,
        "error": (f"{tool} reads one file and {shown!r} is a folder{said}"
                  + (f"; {reader} reads the folder whole" if reader else "") + "."),
        "use_instead": reader or (f"{tool} on {files[0]}" if files else use or f"{tool} on a file it reads"),
    }
    if files and param:
        nxt = {"tool": tool, "arguments": {param: files[0]},
               "reason": "A file of the refused folder: one call per file."}
    if nxt:
        out["discovery_next"] = nxt
    return out


def _next_passes(nxt: Any) -> bool:
    """Whether a refusal's way out passes this gate: its tool on the path
    its arguments give the tool's input parameter (target_verdict not
    False)."""
    if not isinstance(nxt, dict) or not nxt.get("tool"):
        return False
    args = nxt.get("arguments") or {}
    try:
        from tools.tool_capabilities import tool_input_param
        key = tool_input_param(str(nxt["tool"])) or next(iter(args), "")
        val = args.get(key)
        return isinstance(val, str) and bool(val.strip()) and target_verdict(
            str(nxt["tool"]), _norm(val), param=key, pattern=str(args.get("pattern") or ""))[0] is not False
    except Exception:  # noqa: BLE001 - a way out it cannot judge is not offered
        return False


_SNIFF_BYTES = 262_144      # two lines of a 60 000-column export fit
_SNIFF_SEPS = (";", "\t", ",", "|")


# Field shapes a record can open with. Learned from the first record of each
# file, never assumed: knowledge about what dates, times and addresses look
# like, not about any exporter.
_SHAPE_RES = (
    ("int", re.compile(r"^-?\d{1,12}$")),
    ("date", re.compile(r"^(?:\d{1,2}[A-Za-z]{3}\d{2,4}|\d{4}-\d{2}-\d{2}"
                        r"|\d{1,2}[./]\d{1,2}[./]\d{2,4})$")),
    ("time", re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?$")),
    ("ip", re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")),
)


_GLUED_COUNTER_RE = re.compile(r"^(.*?[^\d\s])(\d{1,12})$")


def _shape(field: str) -> str:
    for name, rx in _SHAPE_RES:
        if rx.match(field):
            return name
    return "text"


def unterminated_records(text: str, sep: str, *, prefix: int = 3,
                         min_records: int = 3):
    """``(header, records)`` for a delimited export whose records were
    written without any line terminator, or None when the text is not one.

    Some firewall exports are a single line: a wide header followed by
    thousands of records with nothing between them. No reader turns that
    into rows, so the traffic is only ever grepped as one line and cut at
    the output cap. Records are recovered from the *shape* of
    the first record's leading fields — the record that starts right after
    the header names — an integer, a date, a time, an address: whatever
    this file's records open with. The header is everything before it.

    Known limit: when a record's last field is itself a number and the next
    record's counter is glued to it ("…;18446744073709551615;1" + "2;4Feb…"),
    the two digit strings cannot be told apart; the leading counter column
    then carries both. Every other column is aligned.
    """
    # The one line break such a file may still have sits between the header
    # and the first record; it separates fields like everything else here.
    for eol in ("\r\n", "\n", "\r"):
        text = text.replace(eol, sep)
    fields = text.strip(sep).split(sep)
    if len(fields) < 3 * prefix + min_records:
        return None
    # The header is names; the first record is the first place where the
    # next `prefix` fields carry at least two typed shapes.
    start = None
    for i in range(1, min(len(fields) - prefix, 4096)):
        shapes = [_shape(f) for f in fields[i:i + prefix]]
        # The record begins *at* a typed field; a window that merely ends
        # in one still sits on the last header names.
        if shapes[0] != "text" and sum(sh != "text" for sh in shapes) >= 2:
            start = i
            break
    if start is None or start < 2:
        return None
    header = fields[:start]
    signature = tuple(_shape(f) for f in fields[start:start + prefix])
    if signature[0] == "int":
        # A record whose last field carries no trailing separator swallows
        # the next record's counter ("inbound" + "63013"); a text field
        # ending in digits right before this file's date/time opener is
        # two fields.
        tail = signature[1:]
        repaired: list[str] = []
        i = 0
        while i < len(fields):
            f = fields[i]
            m = _GLUED_COUNTER_RE.match(f) if i + len(tail) < len(fields) else None
            if (m and i >= start
                    and tuple(_shape(x) for x in fields[i + 1:i + 1 + len(tail)]) == tail):
                repaired.append(m.group(1))
                repaired.append(m.group(2))
            else:
                repaired.append(f)
            i += 1
        fields = repaired
    starts = [start]
    j = start + 3
    n = len(fields)
    while j < n - prefix + 1:
        if (_shape(fields[j]) == signature[0]
                and tuple(_shape(f) for f in fields[j:j + prefix]) == signature
                and j - starts[-1] >= 3):
            starts.append(j)
            j += 3
        else:
            j += 1
    if len(starts) < min_records:
        return None
    records = [fields[a:b] for a, b in zip(starts, starts[1:] + [n])]
    lengths = sorted(len(r) for r in records)
    median = lengths[len(lengths) // 2]
    if median < 3 or median > len(header):
        return None
    return header, records


def unterminated_separator(text: str) -> str | None:
    """The separator of a one-line delimited text, or None."""
    best = max(_SNIFF_SEPS, key=lambda sp: text.count(sp))
    return best if text.count(best) >= 20 else None


_FIELDS_DIRECTIVE_RE = re.compile(r"#fields(?::|[ \t])[ \t]*(.*)", re.IGNORECASE)


def directive_fields(text: str) -> tuple[list[str], str] | None:
    """The column names and the separator a fields directive gives, or None.

    A W3C extended log (IIS web, FTP, SMTP and HTTPERR logs, the Windows
    Firewall log, Exchange tracking and protocol logs, CloudFront) and a
    Zeek TSV log open with ``#`` directive lines and name their columns in
    one of them (``#Fields: date time c-ip``, ``#fields<TAB>ts<TAB>uid``),
    never on line 1. ``text`` is the head of a file, or one line of it:
    every non-blank line before the first record has to be a directive, and
    the first fields directive among them gives the names. The separator is
    the one of _SNIFF_SEPS the names are written with, else " " (any run of
    blanks, as the IIS family writes). The syntax of public log formats;
    nothing here says what to look for in such a log."""
    for line in text.lstrip("\ufeff").splitlines():
        if not line.strip():
            continue
        if not line.startswith("#"):
            return None
        m = _FIELDS_DIRECTIVE_RE.match(line)
        if m:
            rest = m.group(1)
            sep = max(_SNIFF_SEPS, key=rest.count)
            if sep not in rest:
                sep = " "
            names = [n.strip() or f"col{i+1}"
                     for i, n in enumerate(rest.split() if sep == " " else rest.split(sep))]
            return (names, sep) if len(names) >= 2 else None
    return None


def looks_delimited(path: str | os.PathLike, *, lines: int = 5) -> bool:
    """True when the first lines of a text file agree on a field separator.

    The one definition of "delimited text" every gate shares. The table
    tools, the byte-scanner refusal and the evidence profile each judged
    this differently, so a semicolon-delimited firewall ``.log`` was
    refused by ``strings`` ("query it instead") *and* by ``table_schema``
    ("not a tabular export"): no typed tool would take the file and the
    agent fell back to ``cat``, which truncates it at the output cap.
    Whatever this says, the table tools accept and the
    byte scanners refuse — there is no file both turn away.

    A line may hold one separator more or fewer than the others (a quoted
    field with an embedded comma); a possibly cut-off last line of the
    sample is ignored. A log whose columns a fields directive names
    (directive_fields) is delimited whatever separates its records: its
    first lines are directives that hold no separator, and its records may
    be separated by single spaces, which the agreement test leaves out
    because prose has them.
    """
    text = read_text_head(path, _SNIFF_BYTES)
    if not text:
        return False                      # binary, missing or empty
    if directive_fields(text):
        return True
    rows = [ln for ln in text.splitlines() if ln.strip()]
    if len(rows) > 2:
        rows.pop()                        # the last sampled line may be cut
    rows = rows[:lines]
    if len(rows) < 3:
        # One line — or a header line and one endless line of records: a
        # delimited export whose records lost their line terminators is
        # still a table (see unterminated_records).
        joined = "\n".join(rows)
        sep = unterminated_separator(joined) if rows else None
        endless = len(rows) == 1 or (
            rows[-1].count(sep) >= 3 * max(1, rows[0].count(sep)) if sep else False)
        if sep and endless and unterminated_records(joined, sep) is not None:
            return True
        if len(rows) < 2:
            return False
    for sep in _SNIFF_SEPS:
        counts = [r.count(sep) for r in rows]
        if counts[0] >= 2 and max(counts) - min(counts) <= 1:
            return True
    return False


def csv_dialect(sample: str):
    """The csv dialect the head of a delimited text is read with.

    csv.Sniffer votes on the exact count of a character per line, so a
    table whose records leave optional fields out or append extra ones has
    no winning count. It then raises (and a reader that falls back to a
    comma binds every line of a semicolon, tab or pipe table as one cell),
    or it takes a character that occurs once in every record but not in the
    header (the comma of a decimal or of a millisecond), and the header is
    one column either way.

    Rule: a delimiter Sniffer found and the first non-blank line carries
    stands. Else the separators that the first line carries and that nine
    in ten later lines carry compete (the last line is left out, the sample
    may cut it): most on the first line, then the larger share, then the
    one Sniffer or the comma fallback named, so an exact tie changes
    nothing. A delimiter Sniffer found is replaced only when the first line
    carries the winner at least as often as the later lines most commonly
    carry the found one: a title line over the records names fewer.

    Ceilings: a found delimiter the first line carries is never questioned
    (a header name that holds it, over records that each hold it as often,
    keeps it: "date;bytes, total;host" over "2031-03-10;1,5;CORP-WS01"
    lines is read on the comma), and so is a narrow table whose
    records carry more of the found character than its header has
    separators.
    """
    lines = [ln for ln in sample.splitlines() if ln.strip()]
    head = lines[0] if lines else ""
    try:
        dialect, found = csv.Sniffer().sniff(sample, delimiters="".join(_SNIFF_SEPS)), True
        # A doubled quote inside a quoted field is one quote (RFC 4180).
        # Sniffer says so only when its sample holds one; read without it,
        # a later record's field ends at its first doubled quote, splits at
        # its inner separator and shifts every column after it. Sniffer
        # names no escape character, so no table it reads right changes.
        dialect.doublequote = True
    except csv.Error:
        dialect, found = csv.excel, False
    if found and dialect.delimiter in head:
        return dialect
    body = (lines[1:-1] if len(lines) > 2 else lines[1:]) or lines
    shares = {s: sum(s in ln for ln in body) / len(body) for s in _SNIFF_SEPS if s in head}
    seps = [s for s, share in shares.items() if share >= 0.9]
    if not seps:
        return dialect
    sep = max(seps, key=lambda s: (head.count(s), shares[s], s == dialect.delimiter))
    if sep == dialect.delimiter:
        return dialect
    if found:
        counts = [ln.count(dialect.delimiter) for ln in body]
        if head.count(sep) < max(set(counts), key=counts.count):
            return dialect
    # skipinitialspace as Sniffer derives it: every separator of the first
    # line is followed by a blank.
    return type("delimited", (csv.excel,), {
        "delimiter": sep, "skipinitialspace": head.count(sep) == head.count(sep + " ")})


def _norm(path: str) -> str:
    return os.path.normpath(os.path.expanduser((path or "").strip()))


def _knowledge_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / "wrong_input_kind.json"


def _load_quarantine(case_dir: str | os.PathLike | None) -> dict[str, Any]:
    if not case_dir:
        return {"entries": {}}
    path = _knowledge_path(case_dir)
    if not path.is_file():
        return {"entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"entries": {}}
    if not isinstance(data, dict):
        return {"entries": {}}
    data.setdefault("entries", {})
    return data


def _save_quarantine(case_dir: str | os.PathLike, data: dict[str, Any]) -> None:
    path = _knowledge_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)


def quarantine_key(tool_name: str, path: str) -> str:
    return f"{(tool_name or '').strip()}::{_norm(path)}"


def remember_wrong_kind(
    case_dir: str | os.PathLike | None,
    tool_name: str,
    path: str,
    *,
    error: str = "",
) -> int:
    if not case_dir or not path:
        return 0
    try:
        data = _load_quarantine(case_dir)
        key = quarantine_key(tool_name, path)
        prev = (data.get("entries") or {}).get(key) or {}
        count = int(prev.get("count") or 0) + 1
        data.setdefault("entries", {})[key] = {
            "count": count,
            "last_at": time.time(),
            "error": (error or prev.get("error") or "")[:400],
        }
        _save_quarantine(case_dir, data)
        return count
    except OSError:
        return 1


def wrong_kind_count(
    case_dir: str | os.PathLike | None, tool_name: str, path: str,
) -> int:
    if not case_dir:
        return 0
    data = _load_quarantine(case_dir)
    hit = (data.get("entries") or {}).get(quarantine_key(tool_name, path)) or {}
    return int(hit.get("count") or 0)


def _check_path_for_tool(tool_name: str, path: str) -> Optional[dict[str, Any]]:
    name = tool_name or ""
    if _EVTX_TOOL_RE.search(name):
        return refuse_preparsed_evtx(path)
    if _HIVE_TOOL_RE.search(name):
        return refuse_preparsed_hive(path)
    if _RAW_SCAN_TOOL_RE.search(name):
        return refuse_raw_scan_of_structured_text(path)
    return None


def build_wrong_kind_refusal(
    tool_name: str,
    *,
    param: str,
    path: str,
    detail: dict[str, Any],
    repeat: bool = False,
) -> dict[str, Any]:
    """The gate's refusal of a family's member rule. Its default way out,
    table.table_grep on the path, is given only where that call passes this
    gate: on a folder, on the first file of it table_grep reads; none when
    there is no such file. The parsers' principle is not a table or ESE
    reader's."""
    nxt = detail.get("discovery_next")
    if not nxt:
        try:
            verdict, grep = target_verdict("table.table_grep", path, param="path")
        except Exception:  # noqa: BLE001 - not judged: the default stands
            verdict, grep = None, None
        on = path if verdict is not False else next(iter((grep or {}).get("files") or []), "")
        nxt = {
            "tool": "table.table_grep",
            "arguments": {"path": on, "pattern": ".", "max_hits": 20},
            "reason": "Tabular/preparsed input — query it; do not pass to EVTX/hive parsers.",
        } if on else None
    return _with_gate({
        "success": False,
        "error": (
            f"{tool_name} refused: wrong input kind for {param}={path!r}"
            + (" (repeat — do not retry the same tool on this path)."
               if repeat else ".")
            + " "
            + str(detail.get("error") or "")
        ),
        "param": param,
        "path": path,
        "use_instead": detail.get("use_instead")
        or "table.table_query / table.table_grep",
        **({"discovery_next": nxt} if nxt else {}),
        **({} if _family(tool_name)[0] in ("table", "ese") else {"principle": (
            "Tabular class / preparsed exports are never inputs to "
            "EvtxECmd, RECmd, or AmcacheParser.")}),
    })


def check_tool_input_kind(
    tool_name: str,
    args: dict,
    *,
    case_dir: str | os.PathLike | None = None,
) -> None:
    """Raise ``ValueError`` with JSON refusal when input kind is wrong.

    Caller turns that into ToolError + PROTOCOL_MARKER (TOOL INFO).
    """
    name = tool_name or ""
    try:
        from tools.tool_capabilities import generic_text_refusal, is_generic_text_tool
        if is_generic_text_tool(name):
            for key in _RAW_SCAN_PARAMS:
                val = args.get(key)
                # is_text is known only for a file here; a handle or an inner
                # path is None, which the media-type rule never refuses.
                why = (generic_text_refusal(name, val, pattern=str(args.get("pattern") or ""),
                                            is_text=_looks_like_text_file(val) if os.path.isfile(val) else None)
                       if isinstance(val, str) and val.strip() else "")
                if why:
                    _label_readers = why.rsplit(": ", 1)[-1]
                    raise ValueError(json.dumps(_with_gate({
                        "success": False, "error": f"{name} refused: {why}.", "param": key, "path": val,
                        "use_instead": _label_readers}), ensure_ascii=False))
    except ValueError:
        raise
    except Exception:  # noqa: BLE001 - the routing check never breaks a call on its own
        pass
    # The family's parameters, then the tool's own input parameter (the
    # registry's, never an output*): every tool's input meets the one
    # verdict the plan check gives (target_verdict), not only a family's.
    _rule, params = _family(name)
    try:
        from tools.tool_capabilities import tool_input_param
        own = tool_input_param(name)
    except Exception:  # noqa: BLE001 - no registry: the family's parameters alone
        own = ""
    for key in list(params) + ([own] if own and own not in params else []):
        val = args.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        path = _norm(val)
        if not os.path.exists(path):
            continue
        try:
            verdict, detail = target_verdict(name, path, param=key, shown=val.strip(),
                                             pattern=str(args.get("pattern") or ""))
        except Exception:  # noqa: BLE001 - the check never breaks a call on its own
            continue
        if verdict is not False or not detail:
            continue
        repeat = wrong_kind_count(case_dir, name, path) >= 1
        if case_dir:
            remember_wrong_kind(
                case_dir, name, path, error=str(detail.get("error") or ""))
        if detail.get("shape"):
            body = _with_gate({
                "success": False,
                "error": (f"{name} refused: wrong input shape for {key}={path!r}"
                          + (" (repeat — do not retry the same tool on this path)." if repeat else ".")
                          + " " + str(detail["error"])),
                "param": key, "path": path, "use_instead": detail["use_instead"],
                "summary": "Wrong input shape: do not call this tool on this folder again; use use_instead.",
                **({"discovery_next": detail["discovery_next"]} if detail.get("discovery_next") else {})})
        else:
            body = build_wrong_kind_refusal(name, param=key, path=path, detail=detail, repeat=repeat)
        raise ValueError(json.dumps(body, ensure_ascii=False))


# ── ESE databases and legacy .evt logs ────────────────────────────────
# Both are told by their header: ESE files carry 0xef 0xcd 0xab 0x89 at
# offset 4, pre-Vista event logs the ASCII "LfLe" there, .evtx files
# "ElfFile" at offset 0. A parsed CSV or a hive handed to either exporter
# fails obscurely; the header check refuses it and names the right tool.
_ESE_MAGIC = b"\xef\xcd\xab\x89"
_EVT_MAGIC = b"LfLe"
_EVTX_MAGIC = b"ElfFile"


def _head8(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(8)
    except OSError:
        return b""


# A SQLite database starts with this 16-byte string (the public file
# format), whatever the file is named: a browser or application store has
# no extension, or one another kind of file shares (.db, .dat).
_SQLITE_MAGIC = b"SQLite format 3\x00"


def is_sqlite(path: str) -> bool:
    """Whether the file at ``path`` is a SQLite database, by its header: the
    one predicate the table tools and the gates that route to them share."""
    try:
        with open(path, "rb") as f:
            return f.read(16) == _SQLITE_MAGIC
    except OSError:
        return False


# Explorer's thumbnail caches (thumbcache_*.db, iconcache_*.db; Vista and
# later) start with "CMMM", their index (thumbcache_idx.db) with "IMMM",
# in Windows 11 after a 4-byte prefix (the two layouts Vinetto reads);
# the older Thumbs.db is an OLE compound file, which every Office document
# and installer also is, so an OLE file counts as a cache only under a name
# Windows gives one (the names Vinetto's directory mode takes).
_THUMBCACHE_MAGICS = (b"CMMM", b"IMMM")
_OLE_MAGICS = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"\x0e\x11\xfc\x0d\xd0\xcf\x11\xe0")
_OLE_THUMBS_NAME_RE = re.compile(r"(?i)^(?:\w*humbs(?:_\w+)?|image|video|tvthumb)\.db$")


def is_thumbnail_cache(path: str) -> bool:
    """Whether the file at ``path`` is an Explorer thumbnail cache by its
    header (CMMM/IMMM), or an OLE file under a Thumbs.db name."""
    head = _head8(path)
    if head[:4] in _THUMBCACHE_MAGICS or head[4:8] == b"IMMM":
        return True
    return head in _OLE_MAGICS and bool(_OLE_THUMBS_NAME_RE.match(os.path.basename(path)))


# The Windows 11 search index (Windows.db) is a SQLite store whose
# properties sit in SystemIndex_<n>_PropertyStore (WorkId, ColumnId, Value)
# beside a SystemIndex_<n>_PropertyStore_Metadata table that names each
# ColumnId; a catalog per <n>. Table names of the format, never content.
_SEARCH_STORE_RE = re.compile(r"(?i)^SystemIndex_\d+_PropertyStore$")


def search_index_stores(tables) -> list[str]:
    """The property stores of a Windows search index among ``tables`` (a
    SQLite store's table names): each SystemIndex_<n>_PropertyStore that has
    its _Metadata sibling."""
    names = {str(t).casefold(): str(t) for t in tables}
    return [t for t in names.values()
            if _SEARCH_STORE_RE.match(t) and (t + "_Metadata").casefold() in names]


def is_search_index(path: str) -> bool:
    """Whether ``path`` is a SQLite Windows search index: its header, then
    the table names of the main file's schema (read immutable, no
    write-ahead log replayed: a store whose tables exist only in an
    uncheckpointed -wal answers False and is taken as plain SQLite)."""
    if not is_sqlite(path):
        return False
    return bool(search_index_stores(_sqlite_table_names(path)))


_SEARCH_INDEX_TEXT = ("the Windows search index (SQLite Windows.db, Windows 11): winsearch.index_export reads "
                      "it (one row per indexed item, its properties decoded); passed as thumbcache.extract's "
                      "edb_path it maps thumbnail-cache entries to file paths")
_THUMBCACHE_TEXT = ("an Explorer thumbnail cache (thumbcache_*.db, Thumbs.db): thumbcache.extract writes its "
                    "pictures out and lists them, with the file path of each from the search index when "
                    "edb_path names it")


def _sqlite_table_names(path: str) -> list[str]:
    import sqlite3
    try:
        con = sqlite3.connect(Path(os.path.realpath(path)).as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        finally:
            con.close()
    except sqlite3.Error:
        return []


def refuse_non_search_index(path: str) -> Optional[dict[str, Any]]:
    """Error dict unless ``path`` is a SQLite Windows search index
    (is_search_index); an ESE Windows.edb is sent to the ESE reader."""
    if not path:
        return None
    if not os.path.exists(path):
        return _with_gate({
            "success": False,
            "error": (f"{path!r} does not exist. The search index lives at ProgramData/Microsoft/Search/Data/"
                      "Applications/Windows/Windows.db (Windows 11; Windows.edb before); discover the real "
                      "path first."),
            "failure_class": "missing_input",
            "use_instead": "the real path of the index",
        })
    if os.path.isdir(path):
        return _with_gate({"success": False, "error": f"{path!r} is a directory; pass the Windows.db file",
                           "use_instead": "the Windows.db file in it"})
    if _head8(path)[4:8] == _ESE_MAGIC:
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is an ESE database (Windows.edb, the search index before Windows 11, or "
                      "another ESE store), not the SQLite Windows.db: ese.esedb_export reads it."),
            "use_instead": "ese.esedb_export",
        })
    if is_search_index(path):
        return None
    if is_sqlite(path):
        tables = _sqlite_table_names(path)
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is a SQLite database without the search index's tables "
                      f"(SystemIndex_<n>_PropertyStore and its _Metadata); its tables: {tables[:20]}. "
                      "Read it with table.table_schema, then table.table_query with sheet=<table>."),
            "use_instead": "table.table_schema",
        })
    return _with_gate({
        "success": False,
        "error": f"{path!r} is not a SQLite database (no SQLite header); pass the Windows.db file itself.",
    })


def refuse_non_thumbcache(path: str) -> Optional[dict[str, Any]]:
    """Error dict unless ``path`` is a thumbnail cache (is_thumbnail_cache);
    a directory is left to the caller, which takes its members one by one."""
    if not path or os.path.isdir(path):
        return None
    if not os.path.exists(path):
        return _with_gate({
            "success": False,
            "error": (f"{path!r} does not exist. Thumbnail caches live in each profile's "
                      "AppData/Local/Microsoft/Windows/Explorer (thumbcache_*.db, Vista and later) and as "
                      "Thumbs.db beside the pictures (XP and network folders); discover the real path first."),
            "failure_class": "missing_input",
            "use_instead": "the real path of the cache",
        })
    if is_thumbnail_cache(path):
        return None
    head = _head8(path)
    if head[4:8] == _ESE_MAGIC:
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is an ESE database, not a thumbnail cache: ese.esedb_export reads it; a "
                      "Windows.edb (the search index before Windows 11) passed as edb_path maps cache "
                      "entries to file paths."),
            "use_instead": "ese.esedb_export",
        })
    if is_search_index(path):
        return _with_gate({
            "success": False,
            "error": f"{path!r} is not a thumbnail cache: it is {_SEARCH_INDEX_TEXT}.",
            "use_instead": "winsearch.index_export",
        })
    if is_sqlite(path):
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is a SQLite database, not a thumbnail cache. Read it with table.table_schema, "
                      "then table.table_query with sheet=<table>."),
            "use_instead": "table.table_schema",
        })
    if head in _OLE_MAGICS:
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is an OLE compound file (an Office document, an installer, a mail item) "
                      "under a name no thumbnail cache has (Thumbs.db, ehthumbs*.db); it is no cache."),
        })
    return _with_gate({
        "success": False,
        "error": (f"{path!r} is not a thumbnail cache (no CMMM/IMMM header, no Thumbs.db OLE "
                  "file); pass a thumbcache_*.db, a Thumbs.db or the Explorer folder that holds them."),
    })


def refuse_non_ese(path: str) -> Optional[dict[str, Any]]:
    """Error dict unless ``path`` is an ESE database (SRUDB.dat,
    WebCacheV01.dat, Windows.edb, ...); a directory is left to the caller."""
    if not path or os.path.isdir(path):
        return None
    if not os.path.exists(path):
        return _with_gate({
            "success": False,
            "error": (f"{path!r} does not exist. Discover the real path (SRUM lives at "
                      "Windows/System32/sru/SRUDB.dat, WebCache under the user's "
                      "AppData/Local/Microsoft/Windows/WebCache) before calling an ESE parser."),
            "failure_class": "missing_input",
        })
    if _head8(path)[4:8] != _ESE_MAGIC:
        if is_search_index(path):
            return _with_gate({
                "success": False,
                "error": (f"{path!r} is a SQLite database, not an ESE database: it is "
                          f"{_SEARCH_INDEX_TEXT}."),
                "use_instead": "winsearch.index_export",
            })
        if is_sqlite(path):
            return _with_gate({
                "success": False,
                "error": (f"{path!r} is a SQLite database, not an ESE database (its header says so; the "
                          "extension does not tell the two apart). Read it with table.table_schema "
                          "(its tables and columns), then table.table_query with sheet=<table>."),
                "use_instead": "table.table_schema",
            })
        if is_thumbnail_cache(path):
            return _with_gate({
                "success": False,
                "error": f"{path!r} is not an ESE database: it is {_THUMBCACHE_TEXT}.",
                "use_instead": "thumbcache.extract",
            })
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is not an ESE database (no ESE header at offset 4). A parsed "
                      "CSV, a hive or a log is not the database; pass the .dat/.edb file itself."),
        })
    return None


def refuse_non_evt(path: str) -> Optional[dict[str, Any]]:
    """Error dict unless ``path`` is a legacy .evt event log; an .evtx is
    sent to its own parsers."""
    if not path:
        return None
    if not os.path.exists(path):
        return _with_gate({
            "success": False,
            "error": (f"{path!r} does not exist. Legacy logs live at Windows/System32/config/"
                      "*.Evt (AppEvent, SecEvent, SysEvent); discover the real path first."),
            "failure_class": "missing_input",
        })
    if os.path.isdir(path):
        return _with_gate({"success": False,
                           "error": f"{path!r} is a directory; pass one .evt file"})
    head = _head8(path)
    if head[:7] == _EVTX_MAGIC:
        return _with_gate({
            "success": False,
            "error": (f"{path!r} is an .evtx log (Vista and later); use ez.evtxecmd, "
                      "misc.chainsaw_hunt or hayabusa.triage"),
        })
    if head[4:8] != _EVT_MAGIC:
        return _with_gate({
            "success": False,
            "error": f"{path!r} is not a legacy .evt event log (no LfLe header at offset 4).",
        })
    return None


# ── NTFS directory index ($I30) ───────────────────────────────────────
# A directory's index allocation stream is a run of 4 KiB records that each
# start with "INDX" (a record never used is all zeros); an MFT record starts
# with "FILE". Public NTFS on-disk format knowledge. INDXParse reads only the
# former and fails on anything else.
_EXTRACT_I30 = ("locate the directory with tsk.resolve_path or tsk.fls, extract its $I30 "
                "index allocation with tsk.icat on the image with inode '<dir-inode>-160' "
                "(and the volume's offset_sectors) into analysis/, then call this tool on "
                "that file")


def refuse_non_indx(path: str) -> Optional[dict[str, Any]]:
    """Error dict unless ``path`` holds INDX records, a directory's $I30
    index allocation stream, the only input INDXParse reads."""
    def refuse(error: str, use_instead: str, **extra) -> dict[str, Any]:
        return _with_gate({"success": False, "error": error + _EXTRACT_I30 + ".",
                           "use_instead": use_instead, "summary": (
                               "Wrong input kind - do not retry this tool on the same path; "
                               "use use_instead."), **extra})

    extract = "tsk.icat <image> '<dir-inode>-160', then this tool on the extracted file"
    if not path or not os.path.exists(path):
        return refuse(f"{path!r} does not exist; ", extract, failure_class="missing_input")
    if os.path.isdir(path):
        return refuse(f"{path!r} is a directory, not its index; ", extract)
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError as exc:
        return refuse(f"{path!r} cannot be read ({exc}); ", extract)
    if head[:4] == b"INDX" or (head and not any(head)):
        return None
    if head[:4] == b"FILE":
        return refuse(f"{path!r} holds MFT records, not a directory index. Deleted MFT "
                      "records are ez.mftecmd's job; for what a directory's index keeps "
                      "in its slack, ", "ez.mftecmd, or " + extract)
    from core.artifact_kind import head_signature
    if head_signature(path) == "disk":
        return refuse(f"{path!r} is a disk or volume image, not a directory index; ", extract)
    return refuse(f"{path!r} does not start with an INDX record; ", extract)

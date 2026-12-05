"""Tabular evidence reader — typed access to xlsx / csv / tsv / jsonl exports
and to SQLite databases.

SIEM, EDR, and cloud-audit evidence routinely arrives as spreadsheet or
JSON-lines exports, and browsers and applications keep their records in
SQLite stores: both are tables of rows and columns. These tools give the
analyst schema discovery, filtered queries, group-by pivots, and regex grep
over such files without dropping to raw python/openpyxl/sqlite3 shell
one-liners the MCP-routing gate can't audit. A database's tables are its
sheets (``sheet`` names one).

Read-only with respect to evidence; the only write path is the optional
``output_csv`` spill (validated by @output_safe). Backed by openpyxl for
workbooks and the stdlib for csv/tsv/jsonl and SQLite (sqlite3, opened
read-only) — no pandas.
"""
from __future__ import annotations

import contextlib
import csv
import functools
import heapq
import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Iterable, Iterator, Optional

from core.tool_server import ToolServer

from tools import media_types as MT

from core import output_safe
from core.input_kind import (csv_dialect, directive_fields, is_sqlite, looks_delimited, open_text,
                             read_text_head, text_encoding)
from core.envfile import env_int
from core.paths import MAX_TOOL_OUTPUT_LINES, OUTPUT_CAP

mcp = ToolServer("table")

# Bounded work per call: rows returned, payload size. A scan reads every row
# unless an operator sets ATLAS_TABLE_MAX_SCAN_ROWS (0 or unset: no bound): a
# scan stopped on volume would report part of a file as the whole of it, and
# a search of a timeline longer than the bound would come back empty for what
# lies past it.
MAX_SCAN_ROWS = env_int("ATLAS_TABLE_MAX_SCAN_ROWS", 0)
MAX_RETURN_ROWS = MAX_TOOL_OUTPUT_LINES
_CELL_CAP = 512  # per-cell chars in returned rows

_XLSX_EXTS = {".xlsx", ".xlsm", ".xltx", ".xltm"}
_CSV_EXTS = {".csv", ".tsv", ".txt"}
_JSONL_EXTS = {".jsonl", ".ndjson", ".json"}


def _kind(path: str) -> str | None:
    # A SQLite database is one by its header, whatever it is named: a
    # browser store has no extension, and .db or .dat name other formats too.
    if is_sqlite(path):
        return "sqlite"
    ext = os.path.splitext(path)[1].lower()
    if ext in _XLSX_EXTS:
        return "xlsx"
    if ext in _CSV_EXTS:
        return "csv"
    if ext in _JSONL_EXTS:
        return "jsonl"
    # A delimited export is a table whatever a vendor named it (.log, .out,
    # .export, no extension): the same sniff the byte-scanner gate uses to
    # send the agent *here*, so no text file is refused by both sides.
    if ext not in _BINARY_EXTS and looks_delimited(path):
        return "csv"
    return None


_BINARY_EXTS = frozenset({
    ".hve", ".evtx", ".vmdk", ".e01", ".raw", ".dd", ".bin", ".exe", ".dll",
    ".sys", ".dat", ".hive", ".reg", ".pf", ".lnk", ".zip", ".7z", ".gz",
})


def _refuse_nontabular(path: str) -> dict | None:
    """Refuse binary / non-tabular inputs before the CSV/XLSX parsers choke.

    A binary export (an Amcache hive, say) sent to table_* fails with
    'line contains NUL' / JSONDecodeError. Classification belongs here —
    not a per-artifact special case.
    """
    if not path:
        return None
    if not os.path.isfile(path):
        # Directories are never tabular row sources.
        if os.path.isdir(path):
            return {
                "success": False,
                "gate": "wrong_input_kind",
                "error": (
                    f"{path!r} is a directory — table.* tools read a single "
                    "tabular file (csv/tsv/xlsx/jsonl) or SQLite database, not a folder. Pick "
                    "one file under it (misc.list_evidence_dir) or use a "
                    "directory-aware parser."
                ),
            }
        return None
    # A binary extension with no table behind it has no kind (_kind sniffs no
    # delimiter under one); a SQLite database has one whatever its extension.
    kind = _kind(path)
    if kind is None:
        return {
            "success": False,
            "gate": "wrong_input_kind",
            "error": (
                f"{path!r} is not a tabular export (csv/tsv/xlsx/jsonl, or "
                "text whose lines share a delimiter) and not a SQLite "
                "database. "
                "Do not send binary/registry/EVTX/disk images to table.*. "
                "Use the typed parser for this artifact class — registry "
                "hives: ez.recmd_hive; EVTX: "
                "ez.evtxecmd; $MFT: ez.mftecmd — or query a parsed CSV under "
                "analysis/ / evidence Tools exports. XML, JSON or other text "
                "documents: strings.read_text."
            ),
        }
    # Binary probe for mislabeled *text* formats only. xlsx is a ZIP
    # container and legitimately contains NUL bytes in its binary framing.
    # UTF-16 exports (reg export, PowerShell Out-File) also contain NUL in
    # every other byte and are text — text_encoding tells the two apart.
    if kind in ("csv", "jsonl") and text_encoding(path) is None:
        return {
            "success": False,
            "gate": "wrong_input_kind",
            "error": (
                f"{path!r} contains NUL bytes and is not UTF-16 — treating "
                "as binary, not tabular text. Use a binary-aware tool or a "
                "clean CSV export of this artifact."
            ),
        }
    return None


def _cell(value) -> str:
    if value is None:
        return ""
    return str(value)


def _parse_embedded_csv(cells: list) -> list[str]:
    """One workbook row whose cell(s) hold a raw CSV line → real fields.

    Elastic/Kibana "export to xlsx" ships each record as a single cell
    containing the comma-separated line. Occasionally the line spills across
    a few extra cells — rejoin before parsing."""
    joined = ",".join(_cell(c) for c in cells if c is not None)
    return next(csv.reader([joined]), [])


def _iter_xlsx(path: str, sheet: Optional[str]) -> Iterator[tuple[str, list[str], list]]:
    """Yields (sheet_name, header, row_values) per data row, streaming."""
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        names = [sheet] if sheet else wb.sheetnames
        for name in names:
            if name not in wb.sheetnames:
                raise ValueError(
                    f"sheet {name!r} not in workbook (has: {wb.sheetnames})")
            ws = wb[name]
            header: list[str] | None = None
            embedded_csv = False
            for row in ws.iter_rows(values_only=True):
                if header is None:
                    # Embedded-CSV export: the whole header line sits in the
                    # first cell.
                    embedded_csv = bool(row) and _cell(row[0]).count(",") >= 3
                    cells = _parse_embedded_csv(list(row)) if embedded_csv \
                        else list(row)
                    header = [_cell(c) or f"col{i+1}"
                              for i, c in enumerate(cells)]
                    continue
                yield name, header, (_parse_embedded_csv(list(row))
                                     if embedded_csv else list(row))
    finally:
        wb.close()


_UNTERMINATED_MAX_BYTES = env_int("ATLAS_TABLE_UNTERMINATED_MAX_BYTES", 256 * 1024 * 1024)


def _unterminated(sample: str) -> bool:
    """At most one line break in the sample of a delimited file: its records
    were written without terminators (the one break is the header's), so no
    line of it is a record. The one test of the row reader, of the grep
    stand-in (_grep_ready) and of the stack's native passes (core.stack)."""
    return sample.count("\n") + sample.count("\r") <= 1


def _reads_unterminated(path: str) -> bool:
    """_unterminated on the file's own sample; False for one not readable."""
    try:
        with open_text(path, newline="") as f:
            return _unterminated(f.read(65536))
    except OSError:
        return False


def _iter_unterminated(path: str) -> Iterator[tuple[str, list[str], list]] | None:
    """Rows of a delimited export that has no line terminators, or None."""
    from core.input_kind import unterminated_records, unterminated_separator
    try:
        if os.path.getsize(path) > _UNTERMINATED_MAX_BYTES:
            return None
    except OSError:
        return None
    with open_text(path, newline="") as f:
        text = f.read()
    sep = unterminated_separator(text)
    found = unterminated_records(text, sep) if sep else None
    if not found:
        return None
    header, records = found
    header = [(c or "").strip().lstrip("\ufeff") or f"col{i+1}"
              for i, c in enumerate(header)]
    # Records as written: a sparse record maps onto the leading header
    # columns and is a ragged row (_iter_rows counts it), its other columns
    # absent, never padded to empty cells. The schema still shows every
    # column the export can carry: the columns are the header's names
    # (stats["headers"]), not the first record's.
    return (("-", header, rec) for rec in records)


def _directives(path: str) -> list[str]:
    """The leading ``#`` lines of a text table whose columns a fields
    directive names (core.input_kind.directive_fields: a W3C extended or a
    Zeek log), as written; empty for every other file (a binary one has no
    text head)."""
    head = read_text_head(path, 65536) or ""
    if not directive_fields(head):
        return []
    out: list[str] = []
    for line in head.lstrip("\ufeff").splitlines():
        if line.strip():
            if not line.startswith("#"):
                break
            out.append(line)
    return out


def _directive_columns(path: str) -> list[str]:
    """Every column name a log's fields directives give, in first-seen order
    (a later directive can add or rename columns, _iter_directive), from one
    pass over the file's ``#`` lines; empty for a file whose columns no
    fields directive names. The one list the schema shows and every column
    bind checks against, whichever tool reads the file first."""
    if not _directives(path):
        return []
    names: dict = {}
    with open_text(path, newline="") as f:
        for line in f:
            line = line.lstrip("﻿")
            if line.startswith("#"):
                named = directive_fields(line)
                if named:
                    names.update(dict.fromkeys(named[0]))
    return list(names)


def _split_record(line: str, sep: str, width: int) -> list[str]:
    """The cells of one record of a directive log, split against the
    ``width`` its fields directive names. Whether values are quoted is the
    producer's choice and no directive states it, so the line decides: a tab
    record splits literally (a tab-separated writer quotes nothing, and a
    value that opens with a quote would swallow the tab after it); any other
    separator takes the strict quote-aware split when that gives the
    directive's width (a proxy log's quoted user agent holding spaces, a
    tracking log's quoted subject holding a comma) and the literal split
    otherwise, so a value that only opens with a quote stays as written.
    """
    plain = line.split() if sep == " " else line.split(sep)
    if sep == "\t" or '"' not in line:
        return plain
    # A balanced quoted value from a space-separated producer that
    # does not quote (a web server logging the request's own "x") reads
    # unquoted, as x. Telling the two producers apart needs the file's
    # #Software line per producer; add that when such a value has to be
    # read to the quote.
    try:
        quoted = next(csv.reader([line.strip() if sep == " " else line], delimiter=sep,
                                 skipinitialspace=sep == " ", strict=True))
    except (csv.Error, StopIteration):
        return plain
    return quoted if len(quoted) == width else plain


def _iter_directive(lines: Iterable[str], names: list[str],
                    sep: str) -> Iterator[tuple[str, list[str], list]]:
    """The records of a log whose columns a fields directive names, line by
    line: a ``#`` line is no record, and a later fields directive names the
    columns of the lines after it (a restarted service writes its directives
    again, a changed logging configuration other names). Each line is split
    on its own, so a stray quote damages its row and never the rows after
    it. A byte-order mark is no content: files joined end to end carry each
    one's mark at the start of its first directive."""
    for line in lines:
        line = line.rstrip("\r\n").lstrip("﻿")
        if not line.strip():
            continue
        if line.startswith("#"):
            names, sep = directive_fields(line) or (names, sep)
            continue
        yield "-", names, _split_record(line, sep, len(names))


def _iter_csv(path: str, _sheet: Optional[str]) -> Iterator[tuple[str, list[str], list]]:
    with open_text(path, newline="") as f:
        sample = f.read(65536)
        f.seek(0)
        if _unterminated(sample):
            rows = _iter_unterminated(path)
            if rows is not None:
                yield from rows
                return
        named = directive_fields(sample)
        if named:
            yield from _iter_directive(f, *named)
            return
        reader = csv.reader(f, _csv_dialect(sample))
        header: list[str] | None = None
        for row in reader:
            if header is None:
                header = [
                    (c or "").strip().lstrip("\ufeff") or f"col{i+1}"
                    for i, c in enumerate(row)
                ]
                continue
            yield "-", header, row


def _iter_jsonl(path: str, _sheet: Optional[str]) -> Iterator[tuple[str, list[str], list]]:
    """JSON Lines, or a single top-level JSON array of objects."""
    with open_text(path) as f:
        first = f.read(1)
        f.seek(0)
        if first == "[":
            records = json.load(f)
            if not isinstance(records, list):
                raise ValueError("top-level JSON is not an array of objects")
            for rec in records:
                if isinstance(rec, dict):
                    keys = list(rec.keys())
                    yield "-", keys, [rec.get(k) for k in keys]
            return
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if isinstance(rec, dict):
                keys = list(rec.keys())
                yield "-", keys, [rec.get(k) for k in keys]


# ── SQLite databases ────────────────────────────────────────────────────────
# A store is read with the stdlib's sqlite3 and never written. It is opened
# read-only and immutable: SQLite then creates no -shm or -wal beside the
# evidence and takes no lock, so a store in a read-only folder or on a
# read-only mount opens the same way. An immutable open reads the main file
# alone, and the rows a writer committed to the write-ahead log but never
# checkpointed live only in ``<name>-wal``: when a non-empty one sits beside
# the file, a private copy of both is opened instead, where SQLite replays
# the log. Rows that were deleted (free pages, the freelist) are not read.

# C0 controls other than tab, line feed and carriage return: valid UTF-8 a
# decoded cell may hold, and bytes a CSV of the rows must not (one NUL makes
# the spill a binary file to every text reader, this one included).
_CELL_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sqlite_cell(value):
    """A SQLite value as the row loop takes it: text and BLOBs as UTF-8 with
    every undecodable byte and every control character escaped (\\xNN), so
    a text BLOB reads as its text and a binary one as escaped text; numbers
    and NULL as they are."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "backslashreplace")
    if isinstance(value, str):
        return _CELL_CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", value)
    return value


def _sqlite_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _wal_copy(path: str, parent: Optional[str] = None) -> tempfile.TemporaryDirectory:
    """A private copy of a store and its write-ahead log in a new folder
    under ``parent`` (the temp folder by default)."""
    view = tempfile.TemporaryDirectory(prefix="atlas-sqlite-", dir=parent)
    try:
        shutil.copyfile(path, os.path.join(view.name, "db"))
        shutil.copyfile(path + "-wal", os.path.join(view.name, "db-wal"))
    except OSError as e:
        view.cleanup()
        raise OSError(f"this database has a write-ahead log (-wal) whose rows are read from a private copy "
                      f"of both files, and the copy to {parent or tempfile.gettempdir()} failed: {e}") from e
    return view


@functools.lru_cache(maxsize=4)
def _sqlite_wal_view(path: str, _version: tuple) -> tempfile.TemporaryDirectory:
    """A private copy of a store and its write-ahead log, one per version of
    the two files; the directory removes itself when the cache drops it and
    no read holds it."""
    # Up to four db + -wal copies stay under the temp folder (RAM on a tmpfs
    # host) while the process lives. A reader of one store that can run to
    # GBs (the search index) passes copy_dir to _sqlite_open instead.
    return _wal_copy(path)


@contextlib.contextmanager
def _sqlite_open(path: str, copy_dir: Optional[str] = None):
    """A read-only connection to the store at ``path`` (see the section
    comment); cells of TEXT that is not valid UTF-8 decode escaped instead
    of raising. ``copy_dir``: a store with a -wal is copied under this
    folder for this read alone and the copy removed after it (a call's
    output folder, on the case's disk); without it, the cached copy under
    the temp folder."""
    import sqlite3
    from pathlib import Path
    real = os.path.realpath(path)          # SQLite names the log after the real file
    wal = real + "-wal"
    view = None
    own = False
    if os.path.isfile(wal) and os.path.getsize(wal):
        if copy_dir:
            os.makedirs(copy_dir, exist_ok=True)
            view, own = _wal_copy(real, copy_dir), True
        else:
            a, b = os.stat(real), os.stat(wal)
            view = _sqlite_wal_view(real, (a.st_size, a.st_mtime_ns, b.st_size, b.st_mtime_ns))
        uri = Path(view.name, "db").as_uri() + "?mode=ro"
    else:
        uri = Path(real).as_uri() + "?mode=ro&immutable=1"
    try:
        con = sqlite3.connect(uri, uri=True)
    except Exception:
        if own:
            view.cleanup()
        raise
    con.text_factory = lambda raw: raw.decode("utf-8", "backslashreplace")
    try:
        yield con
    finally:
        con.close()
        if own:
            view.cleanup()
        del view                           # held until here: the cache may drop the copy during a read


_VIRTUAL_TABLE_RE = re.compile(r"\s*CREATE\s+VIRTUAL\s+TABLE\b", re.IGNORECASE)


def _sqlite_tables(con) -> dict[str, list[str]]:
    """{table: its declared columns}, in schema order. A virtual table is
    left out: reading one needs its module, which a stock build may lack,
    and the shadow tables that hold its content are ordinary tables and
    stay listed."""
    names = [name for name, sql in con.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY rowid")
        if not _VIRTUAL_TABLE_RE.match(sql or "")]
    return {name: [c[0] or f"col{i+1}" for i, c in enumerate(
        con.execute(f"SELECT * FROM {_sqlite_ident(name)} LIMIT 0").description)] for name in names}


def _sqlite_schema(path: str) -> dict[str, list[str]]:
    with _sqlite_open(path) as con:
        return _sqlite_tables(con)


def _sqlite_table(tables: dict[str, list[str]], sheet: str) -> str:
    """The table ``sheet`` names, without regard to case (SQLite's own rule
    for table names)."""
    name = next((t for t in tables if t == sheet), None) \
        or next((t for t in tables if t.lower() == str(sheet).lower()), None)
    if name is None:
        raise ValueError(f"table {sheet!r} not in database (has: {list(tables)})")
    return name


def _sqlite_holders(tables: dict[str, list[str]], columns: list[str]) -> dict[str, list[str]]:
    """{column: the tables that hold it} (a name resolved as a query's
    column is, _resolve_column_name)."""
    return {c: [t for t, cols in tables.items() if _resolve_column_name(c, cols) is not None]
            for c in columns}


def _iter_sqlite(path: str, sheet: Optional[str]) -> Iterator[tuple[str, list[str], list]]:
    """Yields (table, columns, row values): the table ``sheet`` names, else
    every table in schema order."""
    with _sqlite_open(path) as con:
        tables = _sqlite_tables(con)
        for name in ([_sqlite_table(tables, sheet)] if sheet else tables):
            for row in con.execute(f"SELECT * FROM {_sqlite_ident(name)}"):
                yield name, tables[name], [_sqlite_cell(v) for v in row]


_ITERATORS = {"xlsx": _iter_xlsx, "csv": _iter_csv, "jsonl": _iter_jsonl, "sqlite": _iter_sqlite}


def _iter_rows(path: str, sheet: Optional[str], stats: Optional[dict] = None) -> Iterator[tuple[str, dict]]:
    """Yields (sheet_name, {column: str_value}); stops at the scan-row
    bound when an operator set one. ``stats`` (a dict) counts the rows
    bound and the ragged ones: a row with more or fewer fields than the
    header is bound by position, so its values may sit under the wrong
    names (_ragged_fields says so in the result, with the header's field
    count and the ragged rows' own). ``stats["headers"]`` holds, per sheet,
    the names the reader itself gives (a delimited file's header, a
    sheet's, a table's declared columns; for records that name their own
    fields, every name met so far), in order: a table's columns are these,
    never the first row's cells alone."""
    kind = _kind(path)
    if kind is None:
        base = os.path.basename(path)
        hint = (
            "Use table.* only on CSV/TSV/JSON/XLSX or a SQLite database. "
            "For $MFT use ez.ez_mftecmd then query the CSV output; "
            "for NTUSER.DAT/hives use ez.ez_recmd_*; "
            "for .evtx use ez.ez_evtxecmd."
        )
        if base.upper() in ("$MFT", "$LOGFILE", "$MFTMIRR") or base.upper().startswith("$"):
            hint = (
                f"{base!r} is a raw NTFS metadata file, not a table. "
                "Call ez.ez_mftecmd (or open an MFTECmd CSV the evidence "
                "already carries) "
                "then table.table_query on the CSV — never table.* on $MFT."
            )
        elif base.upper() in ("NTUSER.DAT", "USRCLASS.DAT") or base.upper().endswith(".DAT"):
            hint = (
                f"{base!r} is a registry hive, not a table. "
                "Use ez.ez_recmd_hive / ez.ez_recmd_batch."
            )
        raise ValueError(
            f"unsupported extension for {path!r} — supported: "
            f"{sorted(_XLSX_EXTS | _CSV_EXTS | _JSONL_EXTS)}, and a SQLite "
            f"database under any name. {hint}")
    scanned = 0
    named: tuple = (None, None)        # the sheet and header last added to stats["headers"]
    for sheet_name, header, values in _ITERATORS[kind](path, sheet):
        scanned += 1
        if MAX_SCAN_ROWS and scanned > MAX_SCAN_ROWS:
            raise _ScanCapReached(scanned - 1)
        values = _repair_unquoted_timestamp(values, len(header))
        if stats is not None:
            stats["rows"] = stats.get("rows", 0) + 1
            if len(values) != len(header):
                stats["ragged"] = stats.get("ragged", 0) + 1
                stats["header_fields"] = len(header)
                counts = stats.setdefault("field_counts", {})
                counts[len(values)] = counts.get(len(values), 0) + 1
            if sheet_name != named[0] or (header is not named[1] and header != named[1]):
                named = (sheet_name, header)
                stats.setdefault("headers", {}).setdefault(sheet_name, {}).update(dict.fromkeys(header))
        row = {header[i] if i < len(header) else f"col{i+1}": _cell(v)
               for i, v in enumerate(values)}
        yield sheet_name, row


class _ScanCapReached(Exception):
    def __init__(self, scanned: int):
        self.scanned = scanned


def _ragged_fields(stats: Optional[dict]) -> dict:
    """What a scan says about rows whose field count differs from the
    header's: their count and share, and that such rows are bound by
    position. Nothing when every row fits the header. A code fact: an
    export whose records carry their own field sets (optional fields left
    out, or written in another order) reads as a column that is empty in
    every row; the reader decides. The note's first sentence is the whole
    warning with its step and fits the 120 characters a shrunk row view
    leaves of a string (core.tool_result_view); "ragged rows" names the
    ragged_rows key beside it, and the counts are the two keys. It says
    nothing of where the header sits: that is the format's. Before them,
    when the scan counted them: header_fields (the header's field count)
    and row_fields (the ragged rows' own field counts, the three most
    frequent, each with its rows), so a reader sees an export whose every
    record is five fields under a header of twelve as that."""
    n = int((stats or {}).get("ragged") or 0)
    rows = int((stats or {}).get("rows") or 0)
    if not n or not rows:
        return {}
    own = sorted(((stats or {}).get("field_counts") or {}).items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return {**({"header_fields": int(stats.get("header_fields") or 0),
                "row_fields": {str(width): count for width, count in own}} if own else {}),
            "ragged_rows": n, "ragged_share": round(n / rows, 3),
            "ragged_note": ("Ragged rows are bound to columns by position, so a value may sit under the wrong "
                            "name: read a few raw rows to check. A ragged row has more or fewer fields than the "
                            "header; fields beyond its width are named col<N>. A column empty in every row can "
                            "be this binding rather than the data.")}


def _scan_fields(scanned: int, capped: bool, found: int) -> dict:
    """How much of the file a scan read. A scan stopped at the bound that
    found nothing says nothing about the rows past it."""
    out = {"rows_scanned": scanned, "scanned_rows": scanned,
           "scan_capped": capped,
           "scan_capped_at": MAX_SCAN_ROWS if capped else None}
    if capped and not found:
        out["inconclusive"] = True
        out["note"] = (f"Only the first {scanned} rows were scanned "
                       "(ATLAS_TABLE_MAX_SCAN_ROWS); nothing found there says "
                       "nothing about the rest of the file.")
    return out


# Kibana/Elastic CSV exports leave the human-readable timestamp UNQUOTED
# ("May 16, 2026 @ 09:00:01.000, …") — its embedded comma shifts every field
# right by one. Detect the split signature and rejoin.
_KIBANA_TS_TAIL_RE = re.compile(r"^\s*\d{4} @ \d{2}:\d{2}")


def _repair_unquoted_timestamp(values: list, ncols: int) -> list:
    if (len(values) == ncols + 1 and len(values) >= 2
            and _KIBANA_TS_TAIL_RE.match(_cell(values[1]))):
        # plain comma: the split kept the original spacing in values[1]
        return [f"{_cell(values[0])},{_cell(values[1])}"] + list(values[2:])
    return values


# where-predicate grammar: "<column><op><value>". An unquoted column ends at
# its first operator character; the operator is the whole run of operator
# characters there and has to be one of _OPS, so a mistyped one (==, <>, =~)
# is refused instead of read as a shorter operator plus a value.
_OPS = ("!=", "!~", ">=", "<=", "~", "=", ">", "<")
_OP_CHARS = "!=<>~"
_REGEX_OPS = ("~", "!~")
# What a matching row lacks, not what it holds.
NEGATED_OPS = ("!=", "!~")
_QUOTES = "`\"'"


def _strip_ident_quotes(name: str) -> str:
    """Strip SQL-style identifier quotes models often emit (`col`, "col")."""
    s = (name or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "`\"'":
        s = s[1:-1].strip()
    return s.lstrip("\ufeff")


_SQL_TREE_RE = re.compile(
    r"\bOR\b|\bAND\b|\bREGEXP\b|\bLIKE\b|\bIN\s*\(",
    re.IGNORECASE,
)


def _or_rewrite_hint(raw: str) -> str | None:
    """Suggest splitting a simple ``col=a OR col=b`` into one query per side;
    only when every side is a where item the parser takes, so the hint never
    names an item the next call is refused for."""
    sides = [s.strip() for s in re.split(r"\s+OR\s+", raw.strip(), flags=re.IGNORECASE)]
    if len(sides) < 2 or any(_SQL_TREE_RE.search(s) for s in sides):
        return None
    try:
        _parse_where(sides)
    except (ValueError, re.error):
        return None
    n = "two" if len(sides) == 2 else str(len(sides))
    return (
        f"Run {n} table.table_query calls (or table_grep): "
        + " then ".join(f"where=[{s!r}]" for s in sides) + ". "
        "List items are ANDed; OR is not supported in one call."
    )


def _refuse_sql_where_tree(where: list[str]) -> dict | None:
    """Refuse SQL boolean/REGEXP trees the tiny where dialect cannot express.

    Models emit ``col='x' OR col='y'``; a parser taking the first
    ``=`` would treat the rest as a literal value → success + 0 rows + forged
    coverage contact. Fail hard with a repair hint instead.
    """
    for raw in where or []:
        if not isinstance(raw, str):
            continue
        if _SQL_TREE_RE.search(raw):
            rewrite = _or_rewrite_hint(raw)
            return {
                "success": False,
                "gate": "unsupported_where_dialect",
                "error": (
                    f"where predicate {raw!r} uses SQL boolean/REGEXP syntax "
                    "that table.table_query does not support. Pass separate "
                    "list items (ANDed): ['col=value', 'col2~regex']. "
                    "OR filters = two queries (or table_grep)."
                ),
                "hint": rewrite or (
                    "where=['Source User=admin'] — not "
                    "`Source User`='admin' OR ..."
                ),
                "rewrite_hint": rewrite,
            }
    return None


def _doubled_escape_hint(where: list[str] | None) -> str:
    """Why a regex predicate may have matched nothing: a doubled backslash.

    A model writing JSON escapes ``\\d`` once for JSON and once more out of
    habit, so the pattern that arrives is ``\\\\d``: a literal backslash
    followed by ``d``, which matches no row. The result stays an honest
    zero; this names the likely cause so the retry is the right one.
    """
    for raw in where or []:
        try:
            _col, op, pattern = split_where_item(raw)
        except ValueError:
            continue
        # Only a ~ item can make a zero: a !~ pattern that matches nothing
        # keeps every row.
        if op == "~" and "\\\\" in pattern:
            return ("No row matched, and the pattern carries a doubled "
                    "backslash (a regex \\d is written \"\\\\d\" once in "
                    "JSON, not twice); retry with single escaping if that "
                    "was not meant literally.")
    return ""


def _where_text(raw: str) -> str:
    """A where item as the tokenizer reads it: trimmed, and out of the one
    pair of quotes that holds all of it."""
    s = raw.strip().lstrip("﻿")
    if len(s) >= 2 and s[0] in _QUOTES and s.find(s[0], 1) == len(s) - 1:
        s = s[1:-1].strip()
    return s


def split_where_item(raw, *, forms: bool = True) -> tuple[str, str, str]:
    """(column, operator, value text) of one where item, the one tokenizer of
    the where grammar. The column is a quoted identifier or the text before
    the first operator character; the operator is the whole run of operator
    characters after it (spaces may surround it); the value is the rest, one
    pair of quotes around it taken off. An item wholly inside one pair of
    quotes is read without them. ValueError: no column, no operator, an
    operator not in _OPS, a value whose first or last character is a quote
    the value holds only once (an unpaired edge quote; forms=False leaves the
    correction forms out of that text), or an item that is not a string."""
    if not isinstance(raw, str):
        raise ValueError(f"where items are strings such as 'column=value', not {type(raw).__name__} {raw!r}")
    s = _where_text(raw)
    close = s.find(s[0], 1) if s[:1] and s[0] in _QUOTES else -1
    if close > 0:
        col, rest = s[1:close].strip(), s[close + 1:].lstrip()
    else:
        cut = next((i for i, ch in enumerate(s) if ch in _OP_CHARS), len(s))
        col, rest = s[:cut].strip(), s[cut:]
    op = rest[:len(rest) - len(rest.lstrip(_OP_CHARS))]
    if not col or not op:
        raise ValueError(
            f"unparseable predicate {raw!r} — use column=value, column!=value, "
            f"column~regex, column!~regex, or column >/</>=/<= number")
    if op not in _OPS:
        # The examples quote the value alone, for = and for ~, and no example
        # sits inside quotes of its own: quotes around the whole item are
        # taken off by _where_text, so they never repair an operator. The
        # regex example is anchored by selection: every pattern this refusal
        # meets is unanchored, because an anchored one starts with ^, no
        # operator character, and parses. A model repairing a starts-with
        # pattern copies the example's anchor back; one meant to match
        # anywhere does not copy it. Limit of the trade: the regex example's
        # quotes are not needed (^ is no operator character), so it shows
        # quoting on a value that parses without them.
        raise ValueError(
            f"unknown operator {op!r} in predicate {raw!r} — the operators are "
            f"{' '.join(_OPS)}, no other. A value that itself starts with one of "
            f"{' '.join(_OP_CHARS)} goes in quotes, the value alone after its operator "
            f"(column='<none>', column~'^<n'), or after a space (column= <none>); a "
            f"column name holding one goes in quotes (`Size(>1MB)`>5).")
    val = rest[len(op):].strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in _QUOTES:
        return col, op, val[1:-1]
    # A quote at an edge of the value that the value holds only once is half
    # of a pair. Read as text it makes a filter nobody wrote: no row under
    # = and ~, every row under != and !~, either one a result about the
    # table. Limit: an edge quote whose character occurs again in the value
    # ('it's) is read as written.
    lone = [q for q in dict.fromkeys((val[:1], val[-1:])) if q and q in _QUOTES and val.count(q) == 1]
    if lone:
        raise ValueError(_unpaired_quote_text(raw, s[:len(s) - len(val)], col, op, val, lone)
                         if forms else "unpaired quote")
    return col, op, val


def _takes_as(form: str, col: str, op: str, val: str) -> bool:
    """Whether the next call runs a correction form as this reading: it
    parses to the column, operator and value, a pattern compiles, and an
    ordered operator gets a value it compares."""
    try:
        if split_where_item(form, forms=False) != (col, op, val):
            return False
        if op in _REGEX_OPS:
            re.compile(val, re.IGNORECASE)
    except (ValueError, re.error):
        return False
    return op in ("=", "!=", *_REGEX_OPS) or _comparable(val)


def _unpaired_quote_text(raw: str, head: str, col: str, op: str, val: str, lone: list[str]) -> str:
    """Refusal text for a value with an unpaired edge quote, with up to two
    corrections built on the item's own head (column and operator as
    written): the closed form, the value without the lone quote inside one
    pair of it, and the literal form, the whole value inside one more pair
    (a quote character the value does not hold, else the lone one's own:
    only the outer pair is taken off). A form is printed only when the next
    call takes it as that reading (_takes_as), and a blank value is never
    offered closed: that filters on the empty cell, another question. The
    forms are JSON strings, the spelling the call's argument carries."""
    q = val[0] if val[0] in lone else val[-1]
    core = val[1:] if val[0] in lone else val
    core = core[:-1] if core and val[-1] in lone else core
    wrap = next((c for c in _QUOTES if c not in val), q)
    closed, literal = f"{head}{q}{core}{q}", f"{head}{wrap}{val}{wrap}"
    edges = ([f"starts with {val[0]} and holds no closing one"] if val[0] in lone else []) + (
        [f"ends with {val[-1]} and holds no opening one"] if len(val) > 1 and val[-1] in lone else [])
    text = (f"unpaired quote in predicate {json.dumps(raw, ensure_ascii=False)} — its value "
            f"{' and '.join(edges)}, so the item was not run. A quote at the start or end of a value is one "
            f"of a pair around the whole value: the pair is taken off and the text inside is the value.")
    shown = bool(core.strip()) and _takes_as(closed, col, op, core)
    if shown:
        text += f" Close it: where=[{json.dumps(closed, ensure_ascii=False)}]."
    if _takes_as(literal, col, op, val):
        text += (f" {'Only when' if shown else 'When'} the cell itself holds that quote, put the whole value "
                 f"inside one more pair: where=[{json.dumps(literal, ensure_ascii=False)}].")
    return text


def _parse_where(where: list[str]):
    preds = []
    for raw in where:
        col, op, val = split_where_item(raw)
        if op == "!~" and not val:
            # An empty pattern matches every cell, so the negated item could
            # only keep no row: a zero that says nothing about the table.
            raise ValueError(
                f"predicate {raw!r} has no pattern after !~ — an empty pattern matches every "
                f"cell, so the item can keep no row. For the rows that hold a value in the "
                f"column use column!='', for the rows that hold none column=''.")
        preds.append((col, op, re.compile(val, re.IGNORECASE) if op in _REGEX_OPS else val))
    return preds


_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?$")


def _iso_like(text: str) -> bool:
    """An ISO-8601 date or timestamp: ordered comparison works on the text."""
    return bool(_ISO_TS_RE.match(str(text or "").strip()))


def _comparable(val) -> bool:
    """A value > < >= <= take: a number or an ISO-8601 date or time."""
    return _to_num(val) is not None or _iso_like(val)


def _refuse_non_numeric_compare(preds, headers: list[str]) -> dict | None:
    """Refuse >/</>=/<= when neither side looks numeric or ISO-8601."""
    for col, op, val in preds:
        if op not in (">", "<", ">=", "<="):
            continue
        if _comparable(val):
            continue
        return {
            "success": False,
            "gate": "non_numeric_compare",
            "error": (
                f"Predicate {col}{op}{val!r} uses a numeric comparator but "
                f"the value is neither a number nor an ISO-8601 date/time. "
                f"table.table_query >/</>=/<= compare numbers, or ISO "
                f"timestamps such as 2031-02-04 or 2031-02-04T10:00:00Z; "
                f"otherwise use column~regex or exact column=value."
            ),
            "available_columns": (headers or [])[:40],
            "hint": "table.table_schema → column~'2031-02-04' (not >= 'Feb 4')",
        }
    return None


def _norm_header(name: str) -> str:
    """BOM-strip + identifier-quote strip + casefold for column identity."""
    return _strip_ident_quotes(name).casefold()


def _alnum_fold(name: str) -> str:
    """Casefold and strip non-alphanumerics for fuzzy column identity."""
    return re.sub(r"[^a-z0-9]+", "", _norm_header(name))


# Generic DFIR column synonym groups (observation semantics, not products).
# A requested name rewrites to a header only when exactly one header in the
# file falls in the same group — ambiguous matches stay refused.
# Source vs destination IP stay in separate groups so dual-IP tables do not
# make every IP synonym ambiguous.
_COLUMN_SYNONYM_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({
        "user", "username", "sourceuser", "srcuser", "accountname", "account",
        "subjectusername", "targetusername", "logonuser", "fromuser",
    }),
    frozenset({
        "time", "timestamp", "timecreated", "timegenerated", "receivetime",
        "generatetime", "updatetimestamp", "eventtime", "datetime", "date",
    }),
    # Source / client IP — keep RemoteIP out (MDE uses Remote* for peer).
    frozenset({
        "ip", "ipaddress", "sourceip", "srcip", "clientip", "requestsourceip",
        "publicip",
    }),
    # Destination / remote peer (MDE Destination* <-> Remote*).
    frozenset({
        "destip", "dstip", "destinationip", "destinationipaddress",
        "remoteip", "remoteipaddress", "targetip",
    }),
    frozenset({
        "destport", "dstport", "destinationport", "remoteport", "targetport",
    }),
    frozenset({
        "host", "hostname", "computer", "computername", "device", "devicename",
        "machine", "machinename", "endpoint",
    }),
    # Peer / destination device (do not merge into DeviceName — distinct).
    frozenset({
        "destinationdevicename", "destinationdevice", "remotedevicename",
        "remotedevice", "targetdevicename", "targetdevice",
    }),
    frozenset({"domain", "vsys", "tenant", "realm"}),
    frozenset({"eventid", "eid"}),
    frozenset({"provider", "providername"}),
    frozenset({"recordid", "eventrecordid", "recordnumber"}),
    frozenset({
        "path", "fullpath", "filepath", "filename", "name", "parentpath",
        "parentfullpath",
    }),
    frozenset({"reason", "updatereasons", "usnreason", "failurereason"}),
    frozenset({"rule", "detections", "ruletitle", "detection"}),
    frozenset({"result", "status", "outcome", "actiontype", "eventtype"}),
    frozenset({"logontype", "logon_type", "logontypeid"}),
)

# Process-local pending schema binds (also persisted under case/.atlas when
# a case root is inferable). Keyed by abspath (any sheet for that file).
_PENDING_SCHEMA_BIND: dict[str, dict] = {}


def _bind_key(path: str) -> str:
    return os.path.abspath(path)


def _load_bind_state(case_dir: str) -> dict:
    path = os.path.join(case_dir, ".atlas", "tabular_schema_bind.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, TypeError):
        return {}


def _save_bind_state(case_dir: str, state: dict) -> None:
    atlas = os.path.join(case_dir, ".atlas")
    try:
        os.makedirs(atlas, exist_ok=True)
        path = os.path.join(atlas, "tabular_schema_bind.json")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        pass


def _bind_entry(path: str) -> dict:
    """Process + durable bind record for a tabular path."""
    key = _bind_key(path)
    entry = _PENDING_SCHEMA_BIND.get(key)
    if isinstance(entry, dict):
        return entry
    case_dir = _infer_case_dir_from_path(path)
    if case_dir:
        entry = _load_bind_state(case_dir).get(key)
        if isinstance(entry, dict):
            _PENDING_SCHEMA_BIND[key] = entry
            return entry
    return {}


def _write_bind_entry(path: str, entry: dict) -> None:
    key = _bind_key(path)
    _PENDING_SCHEMA_BIND[key] = entry
    case_dir = _infer_case_dir_from_path(path)
    if case_dir:
        state = _load_bind_state(case_dir)
        state[key] = entry
        _save_bind_state(case_dir, state)


def _mark_pending_schema_bind(
    path: str, *, missing: list[str], available: list[str],
) -> None:
    """After unknown_columns, require table.table_schema before next query."""
    prev = _bind_entry(path)
    entry = {
        "pending": True,
        "schema_seen": True,  # peek/available_columns established file SoT
        "unknown_columns": list(missing)[:20],
        "available_columns": list(available)[:40],
    }
    if prev.get("schema_seen"):
        entry["schema_seen"] = True
    _write_bind_entry(path, entry)


def _clear_pending_schema_bind(path: str) -> None:
    """Clear pending latch after table_schema; keep schema_seen for exhaust."""
    prev = _bind_entry(path)
    entry = {
        "pending": False,
        "schema_seen": True,
        "unknown_columns": [],
        "available_columns": list(prev.get("available_columns") or [])[:40],
        "schema_cleared": True,
    }
    _write_bind_entry(path, entry)


def _pending_schema_bind(path: str) -> dict | None:
    entry = _bind_entry(path)
    if isinstance(entry, dict) and entry.get("pending"):
        return entry
    return None


def _schema_seen(path: str) -> bool:
    entry = _bind_entry(path)
    return bool(entry.get("schema_seen") or entry.get("schema_cleared"))


def _closest_headers(
    missing: list[str], headers: list[str], *, n: int = 3,
) -> dict[str, list[str]]:
    """Suggest file-local headers (difflib) — never auto-bind ambiguous ones."""
    try:
        from difflib import get_close_matches
    except Exception:
        return {}
    out: dict[str, list[str]] = {}
    hdrs = [str(h) for h in headers]
    for m in missing:
        hits = get_close_matches(str(m), hdrs, n=n, cutoff=0.45)
        if not hits:
            # containment fallback: DestinationDevice <-> RemoteDeviceName
            ml = _alnum_fold(m)
            hits = [
                h for h in hdrs
                if ml and (_alnum_fold(h) in ml or ml in _alnum_fold(h))
            ][:n]
        if hits:
            out[str(m)] = hits
    return out


def _schema_first_redirect(path: str) -> dict | None:
    """Hard redirect when a prior unknown_columns left a pending schema bind."""
    pending = _pending_schema_bind(path)
    if not pending:
        return None
    sample = pending.get("available_columns") or []
    missing = pending.get("unknown_columns") or []
    return {
        "success": False,
        "gate": "schema_first_required",
        "error": (
            f"Prior table.* call on {path!r} hit unknown_columns "
            f"{missing!r}. Call table.table_schema on this path next, then "
            "retry table_query/table_pivot using exact headers from the "
            "schema (or available_columns)."
        ),
        "available_columns": sample,
        "unknown_columns": missing,
        "redirect_to": "table.table_schema",
        "next_required_tool": "table.table_schema",
        "hint": "table.table_schema → table.table_query with real headers",
    }


# When several headers share a synonym group, prefer these alnum names first.
_SYNONYM_PREFER: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "receivetime", "timegenerated", "timecreated", "timestamp",
        "eventtime", "datetime", "time", "generatetime", "date",
    ),
    "time": (
        "receivetime", "timegenerated", "timecreated", "timestamp",
        "eventtime", "datetime", "time", "generatetime", "date",
    ),
}


def _infer_case_dir_from_path(path: str) -> Optional[str]:
    """Walk parents for a case root (CASE.md / .atlas / evidence+analysis)."""
    cur = os.path.dirname(os.path.abspath(path))
    for _ in range(10):
        if (
            os.path.isfile(os.path.join(cur, "CASE.md"))
            or os.path.isdir(os.path.join(cur, ".atlas"))
            or (
                os.path.isdir(os.path.join(cur, "evidence"))
                and os.path.isdir(os.path.join(cur, "analysis"))
            )
        ):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


# Names the rule a file's columns are read by. Bump it with every change to
# how a file's header or separator is found, so that headers cached under the
# earlier rule are read again and not handed on as the file's columns; and
# with every change to what a cell without a value is
# (core.table_rows.EMPTY_CELLS), which the void knowledge kept in the same
# entry (_void_known) rests on.
_HEADER_RULE = "h3"


def _schema_cache_key(path: str, sheet: Optional[str]) -> str:
    try:
        st = os.stat(path)
        stamp = f"{int(st.st_mtime_ns)}:{st.st_size}"
    except OSError:
        stamp = "0:0"
    return f"{os.path.abspath(path)}|{stamp}|{sheet or ''}|{_HEADER_RULE}"


def _load_schema_cache(case_dir: str) -> dict:
    cache_path = os.path.join(case_dir, ".atlas", "tabular_schema_cache.json")
    try:
        with open(cache_path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, TypeError):
        return {}


def _save_schema_cache(case_dir: str, cache: dict) -> None:
    atlas = os.path.join(case_dir, ".atlas")
    try:
        os.makedirs(atlas, exist_ok=True)
        cache_path = os.path.join(atlas, "tabular_schema_cache.json")
        tmp = cache_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cache, fh, indent=2, sort_keys=True)
        os.replace(tmp, cache_path)
    except OSError:
        pass


# A file outside any case has no schema cache: its entries are kept in this
# process (bounded by clearing), so its columns bind as a case file's do and
# it pays a pass once per process, not per call.
_ENTRY_MEMO: dict[str, dict] = {}


def _cache_entry(path: str, sheet: Optional[str]) -> dict:
    """The file version's entry: its columns and what is known of which of
    them hold a value (_void_known)."""
    key = _schema_cache_key(path, sheet)
    case_dir = _infer_case_dir_from_path(path)
    entry = _load_schema_cache(case_dir).get(key) if case_dir else _ENTRY_MEMO.get(key)
    return entry if isinstance(entry, dict) else {}


def _void_known(path: str, sheet: Optional[str]) -> dict:
    """What is known of which columns of a table hold a value, per file
    version: "filled" names the columns some row holds a value in, "empty"
    maps a column no row holds a value in to the rows read."""
    void = _cache_entry(path, sheet).get("void")
    return void if isinstance(void, dict) else {}


def _cache_headers(path: str, sheet: Optional[str], headers: list[str], void: Optional[dict] = None) -> None:
    """Persist peeked/schema headers as SoT for later binds (best-effort),
    and with ``void`` what a pass learned of which columns hold a value
    (_void_known's two keys). Merged into the file version's entry, never
    replacing it: a later header write keeps the void knowledge, and new
    void knowledge adds to the earlier."""
    if not headers and not void:
        return
    key = _schema_cache_key(path, sheet)
    if void:
        known = _void_known(path, sheet)
        void = {"filled": sorted({*(known.get("filled") or []), *(void.get("filled") or [])}),
                "empty": {**(known.get("empty") or {}), **(void.get("empty") or {})}}
    entry = {
        **_cache_entry(path, sheet),
        **({"columns": list(headers)} if headers else {}),
        "path": os.path.abspath(path),
        "sheet": sheet,
        **({"void": void} if void else {}),
    }
    case_dir = _infer_case_dir_from_path(path)
    if not case_dir:
        if len(_ENTRY_MEMO) > 256:
            _ENTRY_MEMO.clear()
        _ENTRY_MEMO[key] = entry
        return
    cache = _load_schema_cache(case_dir)
    cache[key] = entry
    # Bound growth: keep newest ~200 entries
    if len(cache) > 220:
        # Drop keys that look stale (no mtime match) first — simple trim;
        # never the entry just written.
        for k in [k for k in cache if k != key][:-199]:
            cache.pop(k, None)
    _save_schema_cache(case_dir, cache)


def _cached_headers(path: str, sheet: Optional[str]) -> list[str] | None:
    cols = _cache_entry(path, sheet).get("columns")
    return list(cols) if isinstance(cols, list) and cols else None


def _peek_headers(path: str, sheet: Optional[str] = None) -> list[str]:
    """Return column headers — cache hit, else first-row peek + cache write.
    A database's table gives its declared columns (an empty table has them
    too); with no sheet, the columns of every table, each once. A log whose
    columns fields directives name gives every name they give
    (_directive_columns), so a column only a later block carries binds
    whichever tool reads the file first."""
    cached = _cached_headers(path, sheet)
    if cached is not None:
        return cached
    kind = _kind(path)
    if kind == "sqlite":
        tables = _sqlite_schema(path)
        headers = (list(tables[_sqlite_table(tables, sheet)]) if sheet
                   else list(dict.fromkeys(c for cols in tables.values() for c in cols)))
        _cache_headers(path, sheet, headers)
        return headers
    headers = _directive_columns(path) if kind == "csv" else []
    if headers:
        _cache_headers(path, sheet, headers)
        return headers
    stats: dict = {}
    for sheet_name, row in _iter_rows(path, sheet, stats):
        # The reader's own header, then the first row's cells beyond it
        # (col<N>): a first record shorter than the header loses no name.
        # Records that name their own fields (JSON) have no
        # header, so a field only a later record carries is not bound here;
        # its filter is refused once and sent to table_schema (the
        # schema-first latch), whose pass binds every field of every record.
        # Upgrade: read every record here.
        headers = list(dict.fromkeys([*(stats.get("headers") or {}).get(sheet_name, ()), *row.keys()]))
        _cache_headers(path, sheet, headers)
        return headers
    return []


def _empty_columns(path: str, sheet: Optional[str], cols: Iterable[str]) -> tuple[list[str], int, bool]:
    """Of ``cols``, the columns no row of the table holds a value in, the
    rows that is said of, and whether the operator's scan bound ended the
    pass (the rows are then the first ones only). No value is an empty cell,
    a placeholder an export writes for one (core.table_rows.EMPTY_CELLS) or
    no cell at all (a record shorter than the header).

    What is known of the file version is read first (_void_known:
    table_schema learns every column in the pass it makes anyway). A column
    not yet known costs one pass over the rows that ends at the first row
    after which every asked column is filled, so only a column that is in
    fact empty reads the whole table, once per file version. A pass the
    scan bound ended is not kept as "empty". A table with no row has no
    empty column: its zero is the table's own."""
    from core.table_rows import EMPTY_CELLS
    cols = list(dict.fromkeys(cols))
    known = _void_known(path, sheet)
    filled, empty = set(known.get("filled") or []), dict(known.get("empty") or {})
    ask = {c for c in cols if c not in filled and c not in empty}
    capped = False
    if ask:
        still, rows = set(ask), 0
        try:
            for _sheet_name, row in _iter_rows(path, sheet):
                rows += 1
                for c in [c for c in still if (row.get(c) or "").strip() not in EMPTY_CELLS]:
                    still.discard(c)
                if not still:
                    break
        except _ScanCapReached as cap:
            capped, rows = True, cap.scanned
        found = {c: rows for c in still} if rows else {}
        _cache_headers(path, sheet, [], {"filled": sorted(ask - still), "empty": {} if capped else found})
        empty.update(found)
    void = [c for c in cols if c in empty]
    return void, max((int(empty[c]) for c in void), default=0), capped


def _void_asked(preds, keys: Iterable[str] = (), counted: bool = True) -> list[str]:
    """The columns a call's result rests on holding values: its group keys
    and the columns of its predicates. Not a predicate that selects the
    empty cell itself (an equality with an empty marker, "user=-", "c=",
    or a regex the empty text matches, "c~^$") when the call ``counted``
    rows: it asked for the rows without a value, and its count is theirs.
    When it counted none, such a predicate is asked as well: a cell the
    record does not hold (a record shorter than the header) or another
    placeholder than the one asked ("-" under "c=") fails it, so its zero
    over a column without values is the column's, not the rows'. A regex
    that merely also matches a placeholder ("c~.") is never such a
    predicate: over absent or empty cells its zero comes from the column,
    not from what happened."""
    # A zero another predicate made beside one that selects
    # present empty cells is marked as well (no valid zero, never a false
    # one); a per-predicate tally in the row loops would tell them apart.
    from core.table_rows import EMPTY_CELLS
    markers = {m.lower() for m in EMPTY_CELLS}
    out = list(keys)
    for col, op, val in preds:
        if counted and ((op == "=" and str(val).strip().lower() in markers) or (op == "~" and val.search(""))):
            continue
        out.append(col)
    return list(dict.fromkeys(out))


# The second sentence of every void note: why, and where the columns that
# hold values are named.
VOID_WHY = ("The cells of such a column are empty or absent, so a filter on it or a count by it gives the same "
            "result whatever happened; table_schema lists the columns that hold values.")


def _void_fields(path: str, sheet: Optional[str], cols: Iterable[str]) -> dict:
    """``void_columns`` and ``void_note`` when a column the call filtered
    or grouped on holds no value in any row (_empty_columns), nothing
    otherwise. A code fact beside the count: a zero over such a column, one
    empty group, or every row passing a negated filter is what the table
    gives whatever happened, so the result is no evidence about the column.
    The note's first sentence is the whole fact; the keys stand directly
    after the path, in the head every cut of the result keeps. A pass the
    operator's scan bound ended saw the first rows only: ``void_rows_read``
    carries how many, so a statement of the fact can say the rows it is of
    (tools._gates.negative_completeness reads it from the trace stamp)."""
    cols = list(cols)
    if not cols:
        return {}
    try:
        void, rows, capped = _empty_columns(path, sheet, cols)
    except Exception:  # noqa: BLE001 - no claim about a table the pass could not read
        return {}
    if not void:
        return {}
    of = f"the first {rows} rows read" if capped else f"{rows} rows"
    return {"void_columns": void,
            "void_note": (f"0 of {of} hold a value in {', '.join(void)}: this result is no evidence about "
                          f"{'it' if len(void) == 1 else 'them'}, for or against. " + VOID_WHY),
            **({"void_rows_read": rows} if capped else {})}


def _operator_cut(requested: str, headers: list[str]) -> list[str]:
    """The headers a requested column is the head of where the header goes
    on with an operator character: split_where_item ends an unquoted column
    there, so the request was cut out of that header."""
    want = _norm_header(requested)
    out = []
    for h in headers:
        n = _norm_header(h)
        rest = n[len(want):].lstrip() if want and n.startswith(want) else ""
        if rest[:1] and rest[0] in _OP_CHARS:
            out.append(h)
    return out


def quote_pointer(missing: list[str], headers: list[str]) -> str:
    """The refusal's sentence for a column cut out of a header at an operator
    character (_operator_cut): the header and its quoted form, so the next
    call names it in one step."""
    return _quote_sentence(list(dict.fromkeys(h for c in missing for h in _operator_cut(c, headers))))


def _quote_sentence(cut: list[str]) -> str:
    if not cut:
        return ""
    q = next((c for c in _QUOTES if c not in cut[0]), "`")
    example = f"{q}{cut[0]}{q}=value"
    return (f" An unquoted where item ends its column name at the first of {' '.join(_OP_CHARS)}, and the "
            f"header(s) {', '.join(repr(h) for h in cut)} hold one: quote the header, as in where=[{example!r}].")


def _flat(text: str) -> str:
    """Casefolded and without whitespace: the spelling an item's text and a
    header are compared in, so spaces around an operator change nothing."""
    return "".join(str(text).split()).casefold()


def where_two_readings(where, headers: list[str]) -> str:
    """Refusal text for an unquoted where item this table gives two readings,
    "" when it holds none. The tokenizer ends the column at the first operator
    character; when the item's text also starts with a longer header that is
    itself followed by an operator character, the item is the cut column with
    the rest as its value, or a filter on that header. Neither is run, and the
    text gives the quoted form of each. Every caller that holds the raw items
    and a table's headers asks, after the columns resolved."""
    for raw in where or []:
        if not isinstance(raw, str):
            continue
        s = _where_text(raw)
        if not s or s[0] in _QUOTES:  # a quoted column says which one it is
            continue
        try:
            col, op, val = split_where_item(raw)
        except ValueError:
            continue
        flat, longer = _flat(s), []
        for h in headers:
            n = _flat(_strip_ident_quotes(h))
            if len(n) > len(_flat(col)) and flat.startswith(n) and flat[len(n):len(n) + 1] in tuple(_OP_CHARS):
                longer.append(h)
        if not longer:
            continue
        q = next((c for c in "'\"`" if c not in val), "")
        valued = f"{col}{op}{q}{val}{q}"
        return (f"where item {raw!r} reads two ways in this table: as column {col!r} {op} {val!r}, or as a "
                f"filter on the header {', '.join(repr(h) for h in longer)}; neither was run."
                + _quote_sentence(longer)
                + (f" To filter column {col!r} instead, quote the value: where=[{valued!r}]." if q else ""))
    return ""


def _resolve_column_name(requested: str, headers: list[str]) -> str | None:
    """Map a requested column to a real header.

    Order: exact casefold → alphanumeric fold (unique) → synonym group
    (unique header in group). Ambiguous synonym hits return None so the
    unknown_columns gate can surface available headers instead of guessing.
    A request cut out of a header at an operator character (_operator_cut)
    names that header, never another one its folded spelling fits: None, and
    the refusal says how to quote it (quote_pointer).
    """
    want = _norm_header(requested)
    if not want:
        return None
    for h in headers:
        if _norm_header(h) == want:
            return h
    # Also holds for a columns, sort_by, group_by or across name the
    # tokenizer never cut (a request "Time" beside a header "Time > 5 min" is
    # refused with the header named, not folded onto a synonym); pass the
    # where columns apart if such headers turn out to be common.
    if _operator_cut(requested, headers):
        return None

    want_alnum = _alnum_fold(requested)
    if want_alnum:
        alnum_hits = [h for h in headers if _alnum_fold(h) == want_alnum]
        if len(alnum_hits) == 1:
            return alnum_hits[0]

    group = next((g for g in _COLUMN_SYNONYM_GROUPS if want_alnum in g), None)
    if group is not None:
        hits = [h for h in headers if _alnum_fold(h) in group]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            # Prefer primary *time* columns when several synonyms exist
            # (e.g. Receive Time + Generate Time both match "Timestamp").
            # Do NOT prefer among subject/target user or src/dst IP — those
            # are distinct fields and must stay ambiguous/refused.
            prefer = _SYNONYM_PREFER.get(want_alnum)
            if prefer is None and group & set(_SYNONYM_PREFER):
                # Request used a group member not listed as a prefer key
                # (e.g. "datetime") — still apply time preference.
                prefer = next(
                    _SYNONYM_PREFER[k]
                    for k in ("timestamp", "time")
                    if k in group or k in _SYNONYM_PREFER
                )
            if prefer and any(_alnum_fold(h) in prefer for h in hits):
                rank = {n: i for i, n in enumerate(prefer)}
                hits_sorted = sorted(
                    hits,
                    key=lambda h: rank.get(_alnum_fold(h), 10_000),
                )
                if rank.get(_alnum_fold(hits_sorted[0]), 10_000) < 10_000:
                    return hits_sorted[0]
    return None


def _column_rewrites(
    requested: list[str], headers: list[str],
) -> dict[str, str]:
    """Map requested→canonical when the names differ after resolve."""
    out: dict[str, str] = {}
    for raw in requested:
        if not raw:
            continue
        real = _resolve_column_name(raw, headers)
        if real and _norm_header(raw) != _norm_header(real):
            out[raw] = real
    return out


def _unknown_columns_refusal(
    path: str,
    *,
    sheet: Optional[str],
    requested: list[str],
) -> dict | None:
    """Refuse queries that name columns absent from the file schema.

    Headers are peeked / cache-bound automatically (schema SoT). Unambiguous
    synonym rewrites apply before refusal. After ``table.table_schema`` has
    cleared the bind latch, repeating absent columns escalates to
    ``schema_columns_absent`` (exhaust — do not invent another name).
    """
    req = [c for c in requested if c]
    if not req:
        return None
    try:
        headers = _peek_headers(path, sheet)
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    if not headers:
        _mark_pending_schema_bind(path, missing=req, available=[])
        return {
            "success": False,
            "gate": "unknown_columns",
            "error": (
                f"{path!r} has no header row / columns — cannot validate "
                f"requested fields {req!r}."
            ),
            "available_columns": [],
            "schema_columns": [],
            "redirect_to": "table.table_schema",
            "next_required_tool": "table.table_schema",
            "hint": "table.table_schema → table.table_query with real headers",
        }
    missing = [c for c in req if _resolve_column_name(c, headers) is None]
    if not missing:
        return None
    sample = headers[:40]
    closest = _closest_headers(missing, headers)
    pointer = quote_pointer(missing, headers)
    # In a database the next step after a column its table lacks is another
    # table of the same file, never another file: name the tables that hold it.
    store = _kind(path) == "sqlite"
    elsewhere: dict[str, list[str]] = {}
    tables: dict[str, list[str]] = {}
    if store:
        try:
            tables = _sqlite_schema(path)
            here = _sqlite_table(tables, sheet) if sheet else None
            elsewhere = {c: [t for t in ts if t != here][:_TABLES_NAMED]
                         for c, ts in _sqlite_holders(tables, missing).items()}
        except Exception:  # noqa: BLE001
            elsewhere = {}
    # A successful peek IS the file-local schema source of truth.
    # Do not require a separate table.table_schema hop or invent loop —
    # surface schema_columns in-band and exhaust (change file/question).
    _write_bind_entry(path, {
        "pending": False,
        "schema_seen": True,
        "schema_cleared": True,
        "unknown_columns": [],
        "available_columns": sample,
    })
    if store:
        held = "; ".join(f"{c} is in {ts!r}" for c, ts in elsewhere.items() if ts)
        place = f"table {sheet!r} of {path!r}" if sheet else repr(path)
        # The tables the refusal sends the call to, with their columns: the
        # next call is composed from this result, as schema_columns serves a
        # call on this table, with no schema read in between.
        # Three tables of 40 columns keep a column every table holds from
        # flooding the result; the rest are named, not listed, and a cut
        # table says so, so table.table_schema answers the columns not shown.
        holders = list(dict.fromkeys(t for ts in elsewhere.values() for t in ts))
        listed = {t: tables[t][:40] for t in holders[:3] if t in tables}
        rest = len(holders) > len(listed)
        cut = {t: len(tables[t]) for t in listed if len(tables[t]) > 40}
        return {
            "success": False,
            "gate": "schema_columns_absent",
            "error": (
                f"Column(s) {missing!r} are not in {place} (its declared "
                "columns are authoritative). "
                + (f"Other tables of this database hold them: {held}. Call "
                   "again with one of those tables as sheet and only columns "
                   "that table holds: "
                   + "; ".join(f"{t} holds {cs!r}"
                               + (f" (first 40 of {cut[t]})" if t in cut else "")
                               for t, cs in listed.items())
                   + ("; table.table_schema lists the columns of the others"
                      if rest else
                      "; table.table_schema lists every column" if cut else "")
                   + ". " if held else
                   "No other table of this database holds them: do not "
                   "invent alternate names, pick from schema_columns. ")
                + f"Closest columns here: {closest!r}." + pointer
            ),
            "unknown_columns": missing,
            "tables_with_columns": elsewhere,
            **({"holder_columns": listed} if listed else {}),
            "available_columns": sample,
            "schema_columns": list(headers),
            "closest_columns": closest,
            "hint": (
                "Pass a table that holds the column as sheet with columns "
                "from holder_columns, or pick exact names from schema_columns."
                if listed and not rest and not cut else
                "Pass the table that holds the column as sheet, or pick "
                "exact names from schema_columns; table.table_schema lists "
                "every table of the database with its columns."
            ),
        }
    return {
        "success": False,
        "gate": "schema_columns_absent",
        "error": (
            f"Column(s) {missing!r} are not in the schema for {path!r} "
            f"(auto-peeked headers are authoritative). Do not invent "
            f"alternate names — use schema_columns / available_columns or "
            f"query a different file. Closest headers: {closest!r}." + pointer
        ),
        "unknown_columns": missing,
        "available_columns": sample,
        "schema_columns": list(headers),
        "closest_columns": closest,
        "hint": (
            "Pick exact headers from schema_columns / available_columns, "
            "or switch to a file that actually has these fields."
        ),
    }


# How many table names one refusal lists per column: a display bound of the
# message; table.table_schema gives every table.
_TABLES_NAMED = 40


def _sheet_names(path: str, kind: str) -> list[str]:
    """The sheets of a workbook, the tables of a database."""
    if kind == "sqlite":
        return list(_sqlite_schema(path))
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        return list(wb.sheetnames)
    finally:
        wb.close()


def _own_table(name: str) -> bool:
    """A table SQLite keeps for its own bookkeeping (sqlite_sequence,
    sqlite_stat1..4): the file format reserves the prefix, so such a table
    holds no record of the application that wrote the store."""
    return name.lower().startswith("sqlite_")


def bound_sheet_note(sheet: str) -> str:
    """What a result says of the table a call without sheet was bound to."""
    return (f"No sheet was named, and {sheet!r} is the one table of this database that holds every named "
            "column, so the call read that table alone; name another table as sheet to read that one.")


def _table_for_call(path: str, sheet: Optional[str], requested: list[str]) -> tuple[Optional[str], dict | None]:
    """(the sheet a call on ``path`` reads, a refusal) for a workbook or a
    database; (sheet, None) for any other input.

    A named sheet is the file's own spelling of it (a table or sheet name
    is unique without regard to case in both formats); one the file does
    not hold is a gate refusal naming the ones it holds: the call read
    nothing, so it is no failed read of the file.

    A database call that names columns and no table is bound to the one
    table that holds every named column: the call has one meaning, and
    the rows of every other table would fail its filter or count under an
    empty value. It is refused when several tables hold them all (a column
    name means one table's column: two tables' ``id`` are different things)
    or none holds them all, naming the tables that hold each, and reads
    every table when no table holds any (the column refusal then gives the
    schema). SQLite's own tables (_own_table) are neither bound nor make a
    store one of several; a call names one by sheet. It sets no latch: the
    same call with ``sheet`` runs."""
    kind = _kind(path)
    if kind not in ("sqlite", "xlsx"):
        return sheet, None
    if sheet:
        try:
            names = _sheet_names(path, kind)
        except Exception as e:  # noqa: BLE001
            return sheet, {"success": False, "error": f"{type(e).__name__}: {e}"}
        real = next((n for n in names if n == sheet), None) \
            or next((n for n in names if n.lower() == str(sheet).lower()), None)
        if real is not None:
            return real, None
        what = "table" if kind == "sqlite" else "sheet"
        return sheet, {
            "success": False,
            "gate": "unknown_sheet",
            "error": (f"{path!r} holds no {what} named {sheet!r}; its {what}s are {names[:_TABLES_NAMED]!r}. "
                      f"Call again with one of them as sheet; table.table_schema lists each with its columns."),
            "sheets": names[:_TABLES_NAMED],
        }
    req = list(dict.fromkeys(c for c in requested if c))
    if not req or kind != "sqlite":
        return sheet, None
    try:
        tables = _sqlite_schema(path)
    except Exception as e:  # noqa: BLE001
        return sheet, {"success": False, "error": f"{type(e).__name__}: {e}"}
    if len(tables) < 2:
        return sheet, None
    holds = _sqlite_holders(tables, req)
    data = {c: [t for t in holds[c] if not _own_table(t)] for c in req}
    if not any(data.values()):
        return sheet, None
    every = [t for t in tables if not _own_table(t) and all(t in data[c] for c in req)]
    if len(every) == 1:
        return every[0], None
    if every:
        say = (f"Call again with sheet=<table>. The tables that hold every named column: "
               f"{every[:_TABLES_NAMED]!r}.")
    else:
        per = "; ".join(f"{c} is in {holds[c][:_TABLES_NAMED]!r}" if holds[c] else f"{c} is in no table"
                        for c in req)
        say = (f"No one table holds all of them ({per}). Call again with one table as sheet and only "
               "that table's columns.")
    return sheet, {
        "success": False,
        "gate": "table_required",
        "error": (f"{path!r} is a SQLite database of {len(tables)} tables, and this call names column(s) "
                  f"{req!r} without saying which table. {say} table.table_schema lists every table with "
                  "its columns."),
        "tables_with_columns": {c: holds[c][:_TABLES_NAMED] for c in req},
        "hint": "table.table_query(path, sheet=<table>, ...); a call that names no column reads every table",
    }


def _untimed_fields(untimed: int) -> dict:
    """What a windowed read says of the matching rows it could not place: a
    row whose time cells are empty, hold a number (a store's epoch count) or
    a format this reader does not parse is neither inside the window nor
    outside it, so it is counted apart and never dropped in silence."""
    if not untimed:
        return {"untimed_rows": 0}
    return {"untimed_rows": untimed,
            "untimed_note": (f"{untimed} matching row(s) carry no time this tool reads (an empty cell, a number "
                             "or a format it does not parse as a time), so the window could not place them: "
                             "they are neither inside it nor outside it, and nothing is known about when they "
                             "happened. Read them with the same call without time_start/time_end.")}


def _canonicalize_preds(preds, headers: list[str]):
    """Rewrite predicate column names to canonical header spelling."""
    out = []
    for col, op, val in preds:
        real = _resolve_column_name(col, headers) or col
        out.append((real, op, val))
    return out


def _canonicalize_names(names: Optional[list[str]], headers: list[str]) -> list[str]:
    if not names:
        return []
    return [(_resolve_column_name(n, headers) or n) for n in names]


def _to_num(text: str):
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _matches(row: dict, preds) -> bool:
    for col, op, val in preds:
        cell = row.get(col)
        if cell is None:
            return False
        if op == "=":
            if cell.strip().lower() != str(val).lower():
                return False
        elif op == "!=":
            if cell.strip().lower() == str(val).lower():
                return False
        elif op == "~":
            if not val.search(cell):
                return False
        elif op == "!~":
            if val.search(cell):
                return False
        else:  # ordered comparison: numbers, or ISO-8601 timestamps as text
            a, b = _to_num(cell), _to_num(val)
            if a is None or b is None:
                if _iso_like(val) and _iso_like(cell):
                    a, b = cell.strip(), str(val).strip()
                else:
                    return False
            if op == ">" and not a > b:
                return False
            if op == "<" and not a < b:
                return False
            if op == ">=" and not a >= b:
                return False
            if op == "<=" and not a <= b:
                return False
    return True


# What a clipped matched cell keeps: its head (an event-log message begins
# with its event id) and a window around the first match (why the row
# matched), so the trace holds the matched text.
_CLIP_HEAD_CHARS = 200
_CLIP_WINDOW_CHARS = 300


def _clip_cell(value: str, rx: Optional[re.Pattern]) -> str:
    """A cell longer than _CELL_CAP: its first _CLIP_HEAD_CHARS and a window
    of _CLIP_WINDOW_CHARS around the first match when the match lies past
    the head (ATLAS_TABLE_CLIP_AT_MATCH); else its head."""
    if len(value) <= _CELL_CAP:
        return value
    from core.envfile import env_flag
    m = rx.search(value) if (rx is not None and env_flag("ATLAS_TABLE_CLIP_AT_MATCH")) else None
    if not m or m.start() < _CLIP_HEAD_CHARS:
        return value[:_CELL_CAP] + "…"
    start = max(_CLIP_HEAD_CHARS, min(m.start() - _CLIP_WINDOW_CHARS // 3, len(value) - _CLIP_WINDOW_CHARS))
    end = start + _CLIP_WINDOW_CHARS
    return value[:_CLIP_HEAD_CHARS] + " … " + value[start:end] + ("…" if end < len(value) else "")


def _clip_row(row: dict, columns: Optional[list[str]], rx: Optional[re.Pattern] = None,
              matched: Iterable[str] = ()) -> dict:
    if columns:
        row = {c: row.get(c, "") for c in columns}
    matched = set(matched)
    return {k: (_clip_cell(v, rx if k in matched else None) if len(v) > _CELL_CAP else v)
            for k, v in row.items()}


def _payload_capped(rows: list[dict]) -> tuple[list[dict], bool]:
    """Drop tail rows until the JSON payload fits inside OUTPUT_CAP."""
    while rows and len(json.dumps(rows)) > OUTPUT_CAP:
        rows = rows[:max(1, len(rows) // 2)]
        if len(rows) == 1 and len(json.dumps(rows)) > OUTPUT_CAP:
            return [], True
    return rows, False


def _spill_csv(rows: list[dict], output_csv: str) -> str | None:
    """Write matched rows to CSV. Skip writing when there are no matches.

    Empty fieldnames produced a 2-byte ``\\r\\n`` file that later failed as
    'no header' evidence and poisoned Evaluate/coverage. A
    zero-match query is still a successful query — it just has no spill.
    """
    from core.paths import assert_output_safe
    assert_output_safe(output_csv)
    if not rows:
        return None
    os.makedirs(os.path.dirname(output_csv) or ".", exist_ok=True)
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    if not cols:
        return None
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return output_csv


def _refuse_empty_tabular(path: str) -> dict | None:
    """Refuse tiny/headerless spills that are not real tabular evidence."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size > 2:
        return None
    return {
        "success": False,
        "gate": "empty_tabular",
        "error": (
            f"{path!r} is empty or has no header row ({size} bytes). "
            "This is usually a zero-match spill — query the source evidence "
            "file instead of the empty analysis export."
        ),
        "hint": "table.table_query on the original evidence path",
    }


def _format_notes(sheets: dict) -> dict:
    """``{"format_notes": {format: what its columns mean}}`` for the sheets
    whose header is a published format's that has a note
    (core.contents_index), nothing for any other table: the reader of a
    table learns its format's column definitions with its schema."""
    from core.contents_index import FORMAT_NOTES, published_format
    notes: dict[str, str] = {}
    for info in sheets.values():
        fmt = published_format(info.get("columns"))
        if fmt in FORMAT_NOTES:
            notes[fmt] = FORMAT_NOTES[fmt]
    return {"format_notes": notes} if notes else {}


def _value_columns(columns: list[str], void: list[str], rows: int, capped: bool = False) -> dict:
    """What a schema says of the columns no row read holds a value in.
    Nothing when every column holds one. Else the shorter of the two lists
    by name and the other as a count, one type per key: names under
    columns_without_values / columns_with_values, a count under the
    ``_count`` key of the other. When the empty ones are the count, a
    clause says what the unnamed columns are and of how many rows; when
    the operator's scan bound ended the pass (``capped``), a clause says
    so in either form: the rows are the first ones only."""
    if not void or not rows:
        return {}
    of = f"the first {rows} rows read (the scan bound ended the pass)" if capped else f"the {rows} rows read"
    held = [c for c in columns if c not in set(void)]
    if len(void) <= len(held):
        return {"columns_without_values": void, "columns_with_values_count": len(held),
                **({"columns_without_values_note": f"they hold no value in any of {of}"} if capped else {})}
    return {"columns_with_values": held, "columns_without_values_count": len(void),
            "columns_without_values_note": f"every other column in columns holds no value in any of {of}"}


@mcp.tool(meta={"input_shape": "file"})      # a schema names a table's structure (a listing), so it declares no format it reads
@output_safe
def table_schema(path: str, sample_rows: int = 200) -> dict:
    """
    Discover the structure of a tabular evidence file (xlsx/csv/tsv/jsonl)
    or of a SQLite database: sheets (a workbook's sheets, a database's
    tables), column names, row counts, which columns hold no value in any
    row (columns_without_values, or columns_with_values when those are the
    fewer), and per-column example values sampled from the first rows.
    Always start here before table_query.
    """
    bad = _refuse_nontabular(path)
    if bad:
        return bad
    if not os.path.isfile(path):
        return {"success": False, "error": f"file not found: {path}"}
    empty = _refuse_empty_tabular(path)
    if empty:
        return empty
    sheets: dict[str, dict] = {}
    timed = _time_args_on()
    from core import table_rows as T
    tcols_of: dict[str, list[str]] = {}
    widths: dict = {}
    # Per sheet: every field name a row carried, in order, and those of them
    # no row has yet held a value in (what this pass learns of the columns
    # without values; a name is looked at only until a row fills it).
    seen_of: dict[str, dict] = {}
    open_of: dict[str, set] = {}
    scan_capped = False
    try:
        if _kind(path) == "sqlite":
            # Every table of the database, an empty one with its declared columns.
            for name, cols in _sqlite_schema(path).items():
                sheets[name] = {"columns": list(cols), "rows": 0, "examples": {}}
        for sheet_name, row in _iter_rows(path, None, widths):
            info = sheets.setdefault(
                sheet_name, {"columns": list(row.keys()), "rows": 0,
                             "examples": {}})
            info["rows"] += 1
            seen = seen_of.setdefault(sheet_name, {})
            still = open_of.setdefault(sheet_name, set())
            if not row.keys() <= seen.keys():
                fresh = [k for k in row if k not in seen]
                seen.update(dict.fromkeys(fresh))
                still.update(fresh)
            if still:
                for k in [k for k in still if (row.get(k) or "").strip() not in T.EMPTY_CELLS]:
                    still.discard(k)
            if info["rows"] <= sample_rows:
                for k, v in row.items():
                    if v and k not in info["examples"]:
                        info["examples"][k] = v[:80]
            if timed:
                # The time columns (one definition) and the span of
                # their parsed moments over every row the pass reads.
                if sheet_name not in tcols_of:
                    tcols_of[sheet_name] = T.time_column_names(list(row.keys()), [list(row.values())])
                    info["time_columns"] = tcols_of[sheet_name]
                if tcols_of[sheet_name]:
                    m = T.row_moment(row, tcols_of[sheet_name])
                    if m:
                        info["timed_rows"] = info.get("timed_rows", 0) + 1
                        span = info.setdefault("time_span", {"first": m, "last": m})
                        if m < span["first"]:
                            span["first"] = m
                        if m > span["last"]:
                            span["last"] = m
    except _ScanCapReached as cap:
        scan_capped = True
        for info in sheets.values():
            info["row_count_truncated_at"] = cap.scanned
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    directives = _directives(path)
    if directives:
        # A log whose columns a fields directive names: its columns are
        # the names its directives give (_directive_columns, the list
        # _peek_headers binds by), never a row's cells, so the cache below
        # holds a column only a later block carries and no col<N> of a
        # ragged row. A log with no record yet has its directive's names.
        info = sheets.setdefault("-", {"columns": [], "rows": 0, "examples": {}})
        info["columns"] = _directive_columns(path)
    learned: dict[str, dict] = {}
    for sheet_name, info in list(sheets.items()):
        if not directives:
            # A table's columns are the names its reader gives (the header's;
            # for records that name their own fields, every name of every
            # record), then the first row's cells beyond the header: never
            # the first row's alone, which loses the trailing names of a
            # short first record and a field only a later record names. A
            # later row's cells beyond the header stay positional (col<N>
            # in its rows, counted as ragged), no column of the table.
            info["columns"] = list(dict.fromkeys([*(widths.get("headers") or {}).get(sheet_name, ()),
                                                  *info["columns"]]))
        filled = set(seen_of.get(sheet_name, ())) - open_of.get(sheet_name, set())
        void = [c for c in info["columns"] if c not in filled] if info["rows"] else []
        # What the pass learned, for the calls after it (_empty_columns); a
        # pass the scan bound ended knows the filled columns only.
        learned[sheet_name] = {"filled": sorted(filled),
                               "empty": {} if scan_capped else {c: info["rows"] for c in void}}
        # Before the columns: which of them hold no value in any row read.
        # timed_rows beside rows: the rows whose time this tool reads (a
        # window places only those).
        shaped = _value_columns(info["columns"], void, info["rows"], scan_capped)
        for k, v in info.items():
            if k != "timed_rows":
                shaped[k] = v
            if k == "rows" and timed and v:
                shaped["timed_rows"] = info.get("timed_rows", 0)
        sheets[sheet_name] = shaped
    # Persist per-sheet headers as schema SoT for later query binds.
    for sheet_name, info in sheets.items():
        cols = list(info.get("columns") or [])
        if sheet_name in ("-", "", None):
            _cache_headers(path, None, cols, learned[sheet_name])
        else:
            _cache_headers(path, sheet_name, cols, learned[sheet_name])
    # Single-sheet workbooks: also bind the default (sheet=None) key.
    if len(sheets) == 1:
        only = next(iter(sheets))
        _cache_headers(path, None, list(sheets[only].get("columns") or []), learned[only])
    # Clear schema-first latch — caller may now query with real headers.
    _clear_pending_schema_bind(path)
    reader = _search_index_note(sheets)
    return {"success": True, "path": path, "format": _kind(path),
            # Before the sheets: the head of a long schema is what a small
            # output limit keeps, and the cut's tail stays the ragged note's.
            **reader, **_format_notes(sheets),
            "sheets": sheets, **_ragged_fields(widths),
            # The file's own leading directive lines: facts the rows do not
            # repeat (the clock the times are written in, the writing
            # software, the log's start). One call's output, bounded.
            **({"directives": [d[:_CELL_CAP] for d in directives[:16]]} if directives else {}),
            "hint": reader.get("hint") or "Query with table.table_query(path, sheet=…, "
                                          "where=['column=value', 'column~regex'])."}


def _search_index_note(sheets: dict) -> dict:
    """On a Windows search index (core.input_kind.search_index_stores over
    the tables this schema read): its reader, as use_instead and the hint.
    A store's rows are one (WorkId, property id, raw value) triple each;
    the reader joins them to one row per item with the values decoded."""
    from core.input_kind import search_index_stores
    if not search_index_stores(sheets):
        return {}
    return {"use_instead": "winsearch.index_export",
            "hint": ("This is the Windows search index (Windows.db): read it with "
                     "winsearch.index_export(search_index_path=<this file>, output_dir=...), one row per "
                     "indexed item with its properties named and decoded (dates as UTC times); "
                     "table.table_query on the PropertyStore gives raw id/blob triples.")}


# The names a SQLite store has in a filesystem listing where no extension
# says so: the public names the SQLite parsers of the EZ suite declare
# (tools.eztools: a Chromium profile's stores, the Windows activity
# timeline). Wiring of which files this reader takes, never what to look for
# in them; a store under any other name is taken by its header.
_SQLITE_INPUT_NAMES = ["*.sqlite", "*.sqlite3", "History", "Cookies", "Login Data", "Web Data",
                       "ActivitiesCache.db"]


@mcp.tool(meta={"input_shape": "file", "reads": list(MT.SPREADSHEET_OOXML + MT.SQLITE), "input_names": _SQLITE_INPUT_NAMES})
@output_safe
def table_query(
    path: str,
    sheet: Optional[str] = None,
    columns: Optional[list[str]] = None,
    where: Optional[list[str]] = None,
    sort_by: Optional[str] = None,
    descending: bool = False,
    limit: int = 50,
    offset: int = 0,
    output_csv: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
) -> dict:
    """
    Filter/sort rows from a tabular evidence file (xlsx/csv/tsv/jsonl) or a
    SQLite database.
    sheet: a workbook's sheet or a database's table (table_schema lists
      them). On a database, without it a call whose named columns one table
      holds reads that table (the result names it), one whose columns
      several tables hold is refused with their names, and one that names
      no column reads every table.
    where: list of predicates ANDed together — 'column=value' (case-insensitive
      equals), 'column!=value', 'column~regex', 'column!~regex' (rows the regex
      does not match; both case-insensitive), 'column>num' (also < >= <=); no
      other operator. A value that starts with one of ! = < > ~ goes in quotes,
      the value alone after its operator (column='<none>', column~'^<n'), and so
      does a column name holding one (`Size(>1MB)`>5).
    columns: restrict returned columns. sort_by: column name (numeric-aware;
      a time column sorts by the parsed time).
    time_start / time_end: one period (ISO date or date and time; a date
      alone as the end takes the whole day) over the table's time columns.
    offset: the next rows of the same query.
    output_csv: writes every matching row to this CSV under analysis/ or exports/.
    """
    bad = _refuse_nontabular(path)
    if bad:
        return bad
    if not os.path.isfile(path):
        return {"success": False, "error": f"file not found: {path}"}
    empty = _refuse_empty_tabular(path)
    if empty:
        return empty
    schema_first = _schema_first_redirect(path)
    if schema_first:
        return schema_first
    dialect_refuse = _refuse_sql_where_tree(where or [])
    if dialect_refuse:
        return dialect_refuse
    try:
        preds = _parse_where(where or [])
    except (ValueError, re.error) as e:
        return {"success": False, "error": str(e)}
    if columns:
        columns = [_strip_ident_quotes(c) for c in columns]
    if sort_by:
        sort_by = _strip_ident_quotes(sort_by)
    requested_cols = [c for c, _op, _v in preds]
    if columns:
        requested_cols.extend(columns)
    if sort_by:
        requested_cols.append(sort_by)
    asked = sheet
    sheet, refused = _table_for_call(path, sheet, requested_cols)
    refused = refused or _unknown_columns_refusal(path, sheet=sheet, requested=requested_cols)
    if refused:
        return refused
    try:
        headers = _peek_headers(path, sheet)
    except Exception:
        headers = []
    two = where_two_readings(where, headers)
    if two:
        return {"success": False, "error": two}
    cmp_refuse = _refuse_non_numeric_compare(preds, headers)
    if cmp_refuse:
        return cmp_refuse
    rewrites = _column_rewrites(requested_cols, headers) if headers else {}
    if headers:
        preds = _canonicalize_preds(preds, headers)
        if columns:
            columns = _canonicalize_names(columns, headers)
        if sort_by:
            sort_by = _resolve_column_name(sort_by, headers) or sort_by
    limit = max(1, min(limit, MAX_RETURN_ROWS))
    offset = max(0, offset)
    window = _window(time_start, time_end) if _time_args_on() else None
    from core import table_rows as T
    tcols: list[str] = []
    if (window or sort_by) and headers and _time_args_on():
        sample: list[list[str]] = []
        try:
            for _sn, r in _iter_rows(path, sheet):
                sample.append([str(r.get(h) or "") for h in headers])
                if len(sample) >= 20:
                    break
        except Exception:  # noqa: BLE001
            sample = []
        tcols = T.time_column_names(headers, sample)

    def finish(result: dict) -> dict:
        # The one tail of both row paths. hit_cap_reached: the result does not
        # hold every match (table_grep's test); the view's "N of M" and its
        # next step read it.
        result["hit_cap_reached"] = result["returned_rows"] < result["matched_rows"]
        void = _void_fields(path, sheet, _void_asked(preds, counted=result["matched_rows"] > 0))
        if void:
            # A filtered column no row holds a value in: said directly after
            # the path, and a zero over it is no negative.
            result = {"success": result.pop("success"), "path": result.pop("path"), **void, **result,
                      "valid_zero": False}
        if rewrites:
            result["columns_rewritten"] = rewrites
        if not asked and sheet:
            result["sheet"], result["sheet_bound"] = sheet, bound_sheet_note(sheet)
        if not result["matched_rows"]:
            escape_hint = _doubled_escape_hint(where)
            if escape_hint:
                result["hint"] = escape_hint
        return result

    if _survey_on() and not offset and not sort_by and not output_csv and not window:
        try:
            result = _query_counted(path, sheet, preds, columns, limit)
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": f"{type(e).__name__}: {e}"}
        result["schema_columns"] = list(headers) if headers else None
        result["hint"] = ("Every match is counted; when more match than limit the rows are a survey of all of "
                          "them.")
        return finish(result)
    total = scanned = total_all = untimed = 0
    scan_capped = False
    widths: dict = {}
    # Each table of a container read whole (no sheet) has its own time
    # columns: the first table's are from the sample above, a later one's
    # from its first row, as the count pass does (_count_rows).
    first_sheet: Optional[str] = None
    tcols_of: dict[str, list[str]] = {}

    def time_columns_of(sheet_name: str, row: dict) -> list[str]:
        nonlocal first_sheet
        if first_sheet is None:
            first_sheet = sheet_name
        if sheet_name == first_sheet:
            return tcols
        if sheet_name not in tcols_of:
            tcols_of[sheet_name] = T.time_column_names(list(row), [list(row.values())])
        return tcols_of[sheet_name]

    def matches():
        nonlocal total, scanned, scan_capped, total_all, untimed
        try:
            for sheet_name, row in _iter_rows(path, sheet, widths):
                scanned += 1
                if _matches(row, preds):
                    total_all += 1
                    if window is not None:
                        mine = time_columns_of(sheet_name, row)
                        moment = T.row_moment(row, mine) if mine else ""
                        if not moment:
                            untimed += 1       # no readable time: not placed, counted apart
                            continue
                        if not (window[0] <= moment <= window[1]):
                            continue
                    total += 1
                    # The record's place, numbered as the survey path numbers it
                    # (_count_rows: the data row's ordinal in the file), so a page,
                    # a sort or a column list name one record one way.
                    row["_sheet"] = sheet_name
                    row["_row"] = scanned
                    yield row
        except _ScanCapReached:
            scan_capped = True

    by_time = bool(sort_by and sort_by in tcols)

    def key(r):
        if by_time:
            # A time column sorts by the parsed moment, across months and years.
            m = T.row_moment(r, [sort_by])
            return (0 if m else 1, 0.0, m)
        v = r.get(sort_by, "")
        n = _to_num(v)
        return (0, n, "") if n is not None else (1, 0.0, v.lower())

    # Every match is held only when all of them are written out. Otherwise
    # the requested window is, or under sort_by the head of the order up to
    # it: a broad query over a long file costs counting, not memory.
    keep = offset + limit
    try:
        if output_csv:
            matched = list(matches())
            if sort_by:
                matched.sort(key=key, reverse=descending)
        elif sort_by:
            pick = heapq.nlargest if descending else heapq.nsmallest
            matched = pick(keep, matches(), key=key)
        else:
            matched = []
            for row in matches():
                if len(matched) < keep:
                    matched.append(row)
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}

    spilled = None
    if output_csv:
        try:
            spilled = _spill_csv([{k: v for k, v in r.items() if k != "_row"} for r in matched], output_csv)
        except Exception as e:
            return {"success": False, "error": f"output_csv write failed: {e}"}
    requested = matched[offset:offset + limit]
    window_rows = [{"_sheet": r.get("_sheet") or "-", "_row": r.get("_row"),
                    **_clip_row({k: v for k, v in r.items() if k not in ("_sheet", "_row")}, columns)}
                   for r in requested]
    window_rows, payload_overflow = _payload_capped(window_rows)
    result = {
        "success": True, "path": path, "sheet": sheet,
        "matched_rows": total,
        **({"matched_rows_all": total_all, **_untimed_fields(untimed),
            "time_start": time_start, "time_end": time_end}
           if window is not None else {}),
        "returned_rows": len(window_rows),
        "offset": offset,
        "rows": window_rows,
        **_scan_fields(scanned, scan_capped, total), **_ragged_fields(widths),
        "payload_capped": payload_overflow or len(window_rows) < len(requested),
        "output_csv": spilled,
        # A zero is a negative only when every matching row could be placed.
        "valid_zero": total == 0 and not scan_capped and not untimed,
        "schema_columns": list(headers) if headers else None,
    }
    if spilled:
        result["hint"] = "All matches written to output_csv."
    return finish(result)


def _pivot_table(
    path: str,
    group_by: list[str],
    sheet: Optional[str] = None,
    where: Optional[list[str]] = None,
    top: int = 25,
) -> dict:
    """table_pivot over one table: frequency of each distinct value
    combination of the group_by columns, highest count first."""
    bad = _refuse_nontabular(path)
    if bad:
        return bad
    if not os.path.isfile(path):
        return {"success": False, "error": f"file not found: {path}"}
    empty = _refuse_empty_tabular(path)
    if empty:
        return empty
    schema_first = _schema_first_redirect(path)
    if schema_first:
        return schema_first
    dialect_refuse = _refuse_sql_where_tree(where or [])
    if dialect_refuse:
        return dialect_refuse
    try:
        preds = _parse_where(where or [])
    except (ValueError, re.error) as e:
        return {"success": False, "error": str(e)}
    if group_by:
        group_by = [_strip_ident_quotes(c) for c in group_by]
    requested_cols = list(group_by or []) + [c for c, _o, _v in preds]
    asked = sheet
    sheet, refused = _table_for_call(path, sheet, requested_cols)
    refused = refused or _unknown_columns_refusal(path, sheet=sheet, requested=requested_cols)
    if refused:
        return refused
    try:
        headers = _peek_headers(path, sheet)
    except Exception:
        headers = []
    two = where_two_readings(where, headers)
    if two:
        return {"success": False, "error": two}
    cmp_refuse = _refuse_non_numeric_compare(preds, headers)
    if cmp_refuse:
        return cmp_refuse
    rewrites = _column_rewrites(requested_cols, headers) if headers else {}
    if headers:
        preds = _canonicalize_preds(preds, headers)
        group_by = _canonicalize_names(group_by, headers)
    from collections import Counter
    counts: Counter = Counter()
    scanned = 0
    scan_capped = False
    widths: dict = {}
    try:
        for _sheet_name, row in _iter_rows(path, sheet, widths):
            scanned += 1
            if _matches(row, preds):
                counts[tuple(row.get(c, "") for c in group_by)] += 1
    except _ScanCapReached:
        scan_capped = True
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    top = max(1, min(top, MAX_RETURN_ROWS))
    groups = [
        {**{c: v for c, v in zip(group_by, combo)}, "count": n}
        for combo, n in counts.most_common(top)
    ]
    result = {
        "success": True, "path": path, **_void_fields(path, sheet, _void_asked(preds, group_by, bool(counts))),
        "group_by": group_by,
        "distinct_groups": len(counts),
        **_scan_fields(scanned, scan_capped, len(counts)), **_ragged_fields(widths),
        "groups": groups,
        "schema_columns": list(headers) if headers else None,
    }
    if rewrites:
        result["columns_rewritten"] = rewrites
    if not asked and sheet:
        result["sheet"], result["sheet_bound"] = sheet, bound_sheet_note(sheet)
    return result


def _stack_on_at_import() -> bool:
    try:
        from core.stack import stack_on
        return stack_on()
    except Exception:  # noqa: BLE001
        return False


if _stack_on_at_import():
    @mcp.tool(meta={"input_shape": "file"})
    @output_safe
    def table_pivot(
        path: str | list[str],
        group_by: list[str],
        sheet: Optional[str] = None,
        where: Optional[list[str]] = None,
        top: int = 25,
        order: str = "common",
        across: Optional[str] = None,
        offset: int = 0,
        time_start: Optional[str] = None,
        time_end: Optional[str] = None,
    ) -> dict:
        """
        Group-by / count: frequency of each distinct value combination of the
        group_by columns (after optional where filter). The fastest way to find
        the loudest talkers in a SIEM export (src_ip x dst_ip, user x host,
        event_id ...), and to stack: count a column across hosts and read the
        values few hosts hold (order="rare"). Rare is not malicious; a filter
        narrows the population first.
        path: one table, a glob or a list of tables (each counted under its
            host), "index" (the files inside the images: host, path, directory,
            name, extension, size, mtime, deleted) or "call:N" (a prior call's
            saved output).
        sheet: a workbook's sheet or a SQLite database's table (needed when
            several tables of a database hold the named columns), the same one
            in every table of path.
        order: common (most rows first) or rare (fewest hosts first; each group
            gives its hosts, rows and first and last time).
        across: the unit counted per value, a column name; default the host.
        offset: pages through the groups.
        time_start / time_end: one period (ISO date or date and time; a date
            alone as the end takes the whole day) over the time column.
        """
        from core.stack import stack
        many = isinstance(path, list) or any(c in str(path) for c in "*?[")
        special = isinstance(path, str) and (path == "index" or path.startswith("call:"))
        if many or special or order != "common" or across or offset or time_start or time_end:
            from core.paths import active_case_dir
            case = active_case_dir() or os.getcwd()
            return stack(case, path, group_by, where, order, across, top, offset, time_start, time_end,
                         sheet=sheet)
        return _pivot_table(path, group_by, sheet, where, top)
else:
    @mcp.tool(meta={"input_shape": "file"})
    @output_safe
    def table_pivot(
        path: str,
        group_by: list[str],
        sheet: Optional[str] = None,
        where: Optional[list[str]] = None,
        top: int = 25,
    ) -> dict:
        """
        Group-by / count over a tabular evidence file: frequency of each distinct
        value combination of the group_by columns (after optional where filter),
        highest count first. The fastest way to find the loudest talkers in a
        SIEM export (src_ip × dst_ip, user × host, event_id …).
        sheet: a workbook's sheet or a SQLite database's table (needed when
        several tables of a database hold the named columns).
        """
        return _pivot_table(path, group_by, sheet, where, top)


def _case_rel(path: str) -> str:
    """A table named by its path inside the case: two hosts' tables often
    share a file name, so the base name alone would merge them."""
    try:
        from core.paths import active_case_dir
        case = active_case_dir()
        if case:
            rel = os.path.relpath(os.path.realpath(path), os.path.realpath(case))
            if not rel.startswith(".."):
                return rel.replace(os.sep, "/")
    except Exception:  # noqa: BLE001
        pass
    return path


@mcp.tool(meta={"input_shape": "file"})
@output_safe
def table_grep(
    path: str,
    pattern: str,
    sheet: Optional[str] = None,
    max_hits: int = 50,
    ignore_case: bool = True,
    sources: Optional[list[str]] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
    order: str = "asc",
    offset: Optional[int] = None,
    output_csv: Optional[str] = None,
) -> dict:
    """
    Regex search across ALL cells of a tabular evidence file or a SQLite
    database (every table, or the one sheet names); returns each
    matching row with the column that hit. Use for IOC sweeps over SIEM/EDR
    exports (an IP, a username, a hash) when you don't yet know the schema.
    Every match of the file is counted: matched_rows, per term (for a
    pattern of alternatives a|b|c) its rows and first and last time, the
    sources and the days the matches fall on. When more rows match than
    max_hits, the rows returned are a survey of all of them (the first row
    of each term and of each source, the last row of each term, the rest
    spread over time); _n is a row's place in the time order of every match.
    sources: other tables to count the same pattern in. The result is then
    complete as it stands: a "counted" line naming each table and its
    matching rows, and per table its terms with their rows and first and
    last time; it returns no rows (grep one table without sources for
    them).
    time_start / time_end: one period (ISO date or date and time; a date
    alone as the end takes the whole day); matched_rows then counts the
    window and matched_rows_all every match; untimed_rows are matches with
    no time this tool reads, neither inside the window nor outside it.
    order / offset: rows in time order page by page: offset=0 (oldest
    first) or order="desc" (newest first), then offset=<n> for the next
    page; without either, more matches than max_hits give the survey.
    output_csv: writes every matching row (in the window) to this CSV under
    analysis/ or exports/.
    """
    if sources and _survey_on() and (time_start or time_end):
        return {"success": False, "error": ("sources= counts each table whole and takes no time window: "
                                            "drop time_start/time_end, or search one table with the window")}
    if sources and _survey_on():
        counts = [count_matches(p, pattern, ignore_case)
                  for p in dict.fromkeys([path, *[str(x) for x in sources if x]])]
        # One self-contained line first: the answer, not a rows section
        # that looks cut off.
        parts = [f"{_case_rel(str(c.get('path') or ''))}: "
                 + (f"error ({c['error']})" if c.get("error") else f"{c.get('matched_rows', 0)}")
                 for c in counts]
        return {"success": True, "pattern": pattern,
                "counted": f"counted in {len(counts)} tables: " + ", ".join(parts),
                "counts": counts,
                "note": "counts only, complete; no rows are returned for a count across tables"}
    bad = _refuse_nontabular(path)
    if bad:
        return bad
    if not os.path.isfile(path):
        return {"success": False, "error": f"file not found: {path}"}
    empty = _refuse_empty_tabular(path)
    if empty:
        return empty
    sheet, unknown_sheet = _table_for_call(path, sheet, [])
    if unknown_sheet:
        return unknown_sheet
    flags = re.IGNORECASE if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        return {"success": False, "error": f"bad regex: {e}"}
    max_hits = max(1, min(max_hits, MAX_RETURN_ROWS))
    paging = _time_args_on() and (time_start or time_end or offset is not None or order == "desc" or output_csv)
    if _survey_on() or paging:
        return _grep_counted(path, pattern, sheet, max_hits, rx, flags,
                             window=_window(time_start, time_end) if paging else None,
                             order=order if paging else "asc",
                             offset=offset if paging else None,
                             output_csv=output_csv if paging else None)
    hits: list[dict] = []
    scanned = 0
    scan_capped = False
    # A pattern of several alternatives is several searches in one scan. Once
    # the rows to show are collected the scan goes on for the alternatives no
    # row has matched yet, and stops when every one has or at the end of the
    # file: a frequent alternative fills the hit cap in the first rows, and a
    # search that stopped there would say nothing about the others.
    alts = _alternatives(pattern, flags)
    seen: set[int] = set()
    rest: Optional[re.Pattern] = None
    ended = grep_tried = settled = False
    widths: dict = {}
    try:
        for sheet_name, row in _iter_rows(path, sheet, widths):
            scanned += 1
            if len(hits) < max_hits:
                hit_cols = [k for k, v in row.items() if v and rx.search(v)]
                if hit_cols:
                    hits.append({"_sheet": sheet_name, "_row": scanned,
                                 "_matched_columns": hit_cols,
                                 **_clip_row(row, None, rx, hit_cols)})
                    if alts:
                        _mark_alternatives(alts, seen, [row[k] for k in hit_cols])
                    if len(hits) >= max_hits and (not alts or len(seen) == len(alts)):
                        break
                continue
            if not grep_tried:
                grep_tried = True
                if _grep_settle(path, alts, seen, flags):
                    settled = True
                    break
            if rest is None:
                rest = _alternation([a for i, a in enumerate(alts) if i not in seen], flags)
            cells = [v for v in row.values() if v]
            if any(rest.search(v) for v in cells):
                before = len(seen)
                _mark_alternatives(alts, seen, cells)
                if len(seen) == len(alts):
                    break
                if len(seen) != before:
                    rest = None
        else:
            ended = True
    except _ScanCapReached:
        scan_capped = True
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    # hit_cap_reached: the result does not show every row that matched,
    # because the scan stopped at max_hits (decided before any row is dropped)
    # or because rows were dropped to fit the output (payload_capped).
    stopped_at_cap = len(hits) >= max_hits
    shown, _ = _payload_capped(hits)
    payload_capped = len(shown) < len(hits)
    hits = shown
    out = {"success": True, "path": path, "pattern": pattern}
    if alts and (stopped_at_cap or payload_capped):
        out["alternatives"] = _alternatives_field(
            alts, seen, resolved=ended or settled or len(seen) == len(alts))
    return {**out, "hits": hits,
            "hit_count": len(hits), "max_hits": max_hits,
            "hit_cap_reached": stopped_at_cap or payload_capped,
            "payload_capped": payload_capped,
            **_scan_fields(scanned, scan_capped, len(hits)), **_ragged_fields(widths)}


def _alternatives(pattern: str, flags: int) -> Optional[list[tuple[str, re.Pattern]]]:
    """The top-level alternatives of ``pattern`` ("a|b(c|d)|e" gives a,
    b(c|d) and e), each with its own compiled regex; None for a pattern of
    one alternative, or one whose parts do not stand alone (a backreference
    across them, a verbose pattern whose comments may hold a bar)."""
    if "(?x" in pattern or re.search(r"\\[1-9]|\(\?P=", pattern):
        return None
    # Leading global flags apply to every alternative: each carries them as a
    # scoped group, so the alternatives still combine into one pattern.
    lead = re.match(r"\(\?([a-zA-Z]+)\)", pattern)
    letters = lead.group(1) if lead else ""
    if set(letters) - set("ims"):
        return None
    body = pattern[lead.end():] if lead else pattern
    parts: list[str] = []
    cur: list[str] = []
    depth, in_class, i = 0, False, 0
    while i < len(body):
        ch = body[i]
        if ch == "\\":
            cur.append(body[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            # A "]" right after "[" or "[^" is a literal member.
            j = i + 1 + (body[i + 1:i + 2] == "^")
            j += body[j:j + 1] == "]"
            cur.append(body[i:j])
            i, in_class = j, True
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    if len(parts) < 2:
        return None
    try:
        return [(p, re.compile(f"(?{letters}:{p})" if letters else p, flags)) for p in parts]
    except re.error:
        return None


# The encodings in which an ASCII pattern meets the same bytes grep reads.
_GREP_ENCODINGS = frozenset({"utf-8", "utf-8-sig", "cp1252"})
# What reads a line differently from a cell: anchors (a cell ends inside the
# line, and "$" does not match before a CR), and escapes or classes that
# reach a line break inside a quoted cell or a byte grep sees one by one.
# Over-cautious on purpose: such an alternative only costs the row loop.
_GREP_LINE_UNSAFE = re.compile(r"[$^]|\\[AZsWDnrvfxuUN0-7]|\[\^|\(\?[a-zA-Z]*s")


def _grep_settle(path: str, alts: list[tuple[str, re.Pattern]], seen: set[int],
                 flags: int) -> bool:
    """Settle the alternatives no row has matched yet with GNU grep (-P),
    which reads a delimited file at disk speed where the row loop runs the
    regex over every cell of every row: minutes for a wide timeline of a
    gigabyte. Each pass searches the unseen alternatives, tells which one a
    match belongs to with that alternative's own regex, and starts again for
    the rest as soon as one is found; a pass with no match at all leaves
    them absent from the file.
    True when every alternative is settled. False when grep cannot stand in
    for the row loop here (not a delimited text table in an ASCII-compatible
    encoding, a row bound set, an alternative grep would read differently:
    non-ASCII, or a quote, which a CSV cell doubles; grep missing, failing,
    or matching what the alternatives do not), and the caller scans on.
    Accepted gap: grep -i folds ASCII only in the C locale, where Python's
    case-insensitive match also folds a few non-ASCII look-alikes (a long s,
    the Kelvin sign) and its \\w and \\d take non-ASCII letters and digits;
    an indicator written with such a character in the one cell that holds it
    reads as unmatched here. A log with directive lines is left to the row
    loop as well: grep reads a directive line as it reads a record, and an
    alternative only a directive holds would be settled as matching a row."""
    if MAX_SCAN_ROWS or _kind(path) != "csv" or _directives(path):
        return False
    encoding = text_encoding(path)
    grep = shutil.which("grep")
    if encoding not in _GREP_ENCODINGS or not grep:
        return False
    rest = [i for i in range(len(alts)) if i not in seen]
    if any(not alts[i][0].isascii() or '"' in alts[i][0] or "'" in alts[i][0]
           or _line_unsafe(alts[i][1].pattern) for i in rest):
        return False
    env = {**os.environ, "LC_ALL": "C"}
    case = ["-i"] if flags & re.IGNORECASE else []
    while rest:
        pattern = "|".join(f"(?:{alts[i][1].pattern})" for i in rest)
        try:
            proc = subprocess.Popen([grep, "-a", "-o", "-P", *case, "-e", pattern, "--", path],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        except (OSError, ValueError):
            return False
        before, tested, found = len(seen), set(), False
        try:
            for line in proc.stdout:
                if line in tested:
                    continue
                if len(tested) < 50_000:
                    tested.add(line)
                text = line.decode(encoding, "replace").rstrip("\r\n")
                _mark_alternatives(alts, seen, [text])
                # A found alternative would go on printing every occurrence:
                # search again for the rest only.
                if len(seen) > before:
                    found = True
                    break
        finally:
            # Killed only when it was stopped early: after its last line a grep
            # may still be exiting, and a kill would turn its exit 1 into -9.
            if found and proc.poll() is None:
                proc.kill()
            code = proc.wait()
            proc.stdout.close()
        rest = [i for i in rest if i not in seen]
        if not rest:
            return True
        if found:
            continue
        if code == 1:
            return True                  # no line of the file holds any of them
        return False                     # an error, or matches no alternative claims
    return True


def _alternation(alts: list[tuple[str, re.Pattern]], flags: int) -> re.Pattern:
    return re.compile("|".join(f"(?:{a.pattern})" for _, a in alts), flags)


def _mark_alternatives(alts: list[tuple[str, re.Pattern]], seen: set[int],
                       cells: list[str]) -> None:
    for i, (_, arx) in enumerate(alts):
        if i not in seen and any(arx.search(c) for c in cells):
            seen.add(i)


def _alternatives_field(alts: list[tuple[str, re.Pattern]], seen: set[int], *,
                        resolved: bool) -> dict:
    """Which alternatives of a search that stopped at its cap match a row of
    the file. Only an answer the scan established is listed: an alternative
    no row matched is named only when the whole file was read."""
    out: dict = {"matched": [src for i, (src, _) in enumerate(alts) if i in seen]}
    if resolved:
        out["unmatched"] = [src for i, (src, _) in enumerate(alts) if i not in seen]
        out["note"] = ("The rows shown stop at the cap. 'matched' lists the alternatives "
                       "of the pattern that match at least one row of this file, shown or "
                       "not; 'unmatched' those that match no row anywhere in it. Search a "
                       "matched alternative on its own to see its rows.")
    else:
        out["unresolved"] = len(alts) - len(seen)
        out["note"] = ("The rows shown stop at the cap, and the scan stopped at its row "
                       "bound before every alternative was seen: 'matched' lists those "
                       "found; nothing is said about the unresolved ones.")
    return out


# ── the grep guard reads a pattern token by token ──────────────────────────

_LINE_UNSAFE_ESCAPES = frozenset("AZsWDnrvfxuUN01234567")


def _line_unsafe(pattern: str) -> bool:
    """Whether grep would read ``pattern`` over a line differently from the
    row loop over a cell (ATLAS_GREP_GUARD_TOKENS; off: the regex test).
    Read token by token: a backslash and the next character are one token,
    so the escaped backslash of a Windows path is a literal and not the
    class it would look like to a regex over the pattern text. Refused: an
    escape that reaches a line break, a byte or a class (the letters above),
    an anchor outside a class, a negated class, the dot-all flag."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_GREP_GUARD_TOKENS"):
        return bool(_GREP_LINE_UNSAFE.search(pattern))
    i, in_class = 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            if pattern[i + 1:i + 2] in _LINE_UNSAFE_ESCAPES:
                return True
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            if pattern[i + 1:i + 2] == "^":
                return True
            j = i + 1 + (pattern[i + 1:i + 2] == "]")
            i, in_class = j, True
            continue
        elif ch in "^$":
            return True
        elif ch == "(" and pattern[i + 1:i + 2] == "?":
            flags = re.match(r"[a-zA-Z-]*", pattern[i + 2:]).group(0)
            if "s" in flags.split("-", 1)[0]:
                return True
        i += 1
    return False


# ── the count pass (ATLAS_TABLE_SURVEY) ────────────────────────────────────
#
# A search counts every match of the file: per term its rows, first and last
# time, per source group its rows, the distribution over time, and returns a
# survey of the whole match set when more rows match than the page holds.
# One small record per match; the rows returned are parsed per cell. The
# behaviour guard ATLAS_TABLE_FULL_PARSE_LINES chooses how a delimited text
# file is counted (every matching line parsed, or above the bound one
# streamed pass reading each line's time and source from its prefix); it is
# never a cap: every call reads to the end and names the path it took.

def _survey_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_TABLE_SURVEY")


def _full_parse_lines() -> int:
    return max(0, env_int("ATLAS_TABLE_FULL_PARSE_LINES", 20_000))


def _csv_dialect(sample: str):
    return csv_dialect(sample)


class _Count:
    """Every match of one search: its row number, time, source group and
    term bits, and the clipped row while the rows are held."""

    def __init__(self, alts: list[tuple[str, re.Pattern]]):
        self.alts = alts
        self.rownos: list[int] = []
        self.times: list[str | None] = []
        self.groups: list[str] = []
        self.bits: list[int] = []
        self.offsets: list[int] = []
        self.rows: list[dict] | None = []
        self.sheet: list[str] = []
        self.count_path = "rows"
        self.count_basis = "rows"
        self.row_numbering = "rows"
        self.unparsed = 0
        self.scanned = 0
        self.widths: dict = {}          # rows bound and ragged ones (_ragged_fields)
        self.scan_capped = False
        self.file_order = False
        self.has_time = False
        self.has_source = False
        self.ready = None

    def bits_of(self, cells: Iterable[str]) -> int:
        if len(self.alts) < 2:
            return 1
        cells = [c for c in cells if c]
        return sum(1 << a for a, (_s, arx) in enumerate(self.alts) if any(arx.search(c) for c in cells))


def _roles(headers: list[str], sample: list[list[str]]) -> tuple[list[str], list[str]]:
    from core import table_rows as T
    return T.time_column_names(headers, sample), T.source_columns(headers)


def _moment(row: dict, tcols: list[str]) -> str | None:
    from core import table_rows as T
    return (T.row_moment(row, tcols) or None) if tcols else None


def _count_rows(path: str, sheet: Optional[str], test, clip, cnt: _Count) -> None:
    """The row loop: every row, the test per cell (``test(row)`` gives the
    matched columns or nothing); rows are held while the matches stay within
    the parse bound and fetched again by number otherwise."""
    bound = _full_parse_lines()
    tcols = scols = None
    roles_of = None
    try:
        for sheet_name, row in _iter_rows(path, sheet, cnt.widths):
            cnt.scanned += 1
            if tcols is None or sheet_name != roles_of:
                # Per table: each sheet of a workbook and each table of a
                # database has its own time and source columns, and the
                # first one's bound to every row would leave the others'
                # rows without a time (dropped by a window) or a source.
                roles_of = sheet_name
                headers = list(row)
                tcols, scols = _roles(headers, [[row.get(h) or "" for h in headers]])
                cnt.has_time, cnt.has_source = cnt.has_time or bool(tcols), cnt.has_source or bool(scols)
            hit_cols = test(row)
            if hit_cols is None:
                continue
            cnt.rownos.append(cnt.scanned)
            cnt.sheet.append(sheet_name)
            cnt.times.append(_moment(row, tcols))
            cnt.groups.append("/".join(str(row.get(c) or "") for c in scols))
            cnt.bits.append(cnt.bits_of(row[k] for k in hit_cols))
            if cnt.rows is not None:
                if len(cnt.rows) < max(bound, 1):
                    cnt.rows.append({"_sheet": sheet_name, "_row": cnt.scanned, "_matched_columns": hit_cols,
                                     **clip(row, hit_cols)})
                else:
                    cnt.rows = None
    except _ScanCapReached:
        cnt.scan_capped = True


def _rows_by_number(path: str, sheet: Optional[str], wanted: set[int], test, clip) -> dict[int, dict]:
    """The rows numbered ``wanted``, read again (the row loop's numbering)."""
    out: dict[int, dict] = {}
    n = 0
    try:
        for sheet_name, row in _iter_rows(path, sheet):
            n += 1
            if n in wanted:
                hit_cols = test(row) or []
                out[n] = {"_sheet": sheet_name, "_row": n, "_matched_columns": hit_cols, **clip(row, hit_cols)}
                if len(out) == len(wanted):
                    break
    except _ScanCapReached:
        pass
    return out


def _grep_ready(path: str, alts: list[tuple[str, re.Pattern]]):
    """``(grep, encoding, dialect, headers, header_text)`` when GNU grep can
    stand in for the row loop on this file and pattern (_grep_settle's
    conditions), else None."""
    if MAX_SCAN_ROWS or _kind(path) != "csv":
        return None
    encoding = text_encoding(path)
    grep = shutil.which("grep")
    if encoding not in _GREP_ENCODINGS or not grep:
        return None
    if any(not src.isascii() or '"' in src or "'" in src or _line_unsafe(arx.pattern) for src, arx in alts):
        return None
    try:
        with open_text(path, newline="") as f:
            sample = f.read(65536)
    except OSError:
        return None
    if _unterminated(sample):
        return None            # records without terminators: the row loop splits them
    if directive_fields(sample):
        # A directive log's lines are not its records (directive
        # blocks before and between them, the header in a directive), so a
        # grep line number is no record ordinal and a directive line would
        # match as a row: the row loop reads it, exact and several times
        # slower per call. Upgrade: map grep's line numbers to ordinals
        # through the file's directive line numbers (one grep pass for "^#").
        return None
    dialect = _csv_dialect(sample)
    first = sample.splitlines()[0] if sample else ""
    try:
        head = next(csv.reader([first], dialect))
    except (csv.Error, StopIteration):
        return None
    headers = [(c or "").strip().lstrip("\ufeff") or f"col{i+1}" for i, c in enumerate(head)]
    if not _lines_are_records(path, dialect):
        return None            # grep's line numbers are not the records' ordinals here: the row loop
    return grep, encoding, dialect, headers, first


# Per file version (path, size, modification time): whether every record is
# one line. Bounded by clearing; an entry is a few dozen bytes.
_ONE_LINE_RECORDS: dict[tuple, bool] = {}


def _lines_are_records(path: str, dialect) -> bool:
    """Whether every record of the file is one line, so that a grep line
    number minus one is the record ordinal the row loop gives (``_row``,
    which a table view's reader maps back to the row's source): a cell
    holding a quoted line break makes its record two lines and shifts every
    later line number by one. One reader pass per file version."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    key = (os.path.abspath(path), st.st_size, st.st_mtime_ns)
    hit = _ONE_LINE_RECORDS.get(key)
    if hit is None:
        records, hit = 0, True
        try:
            with open_text(path, newline="") as f:
                reader = csv.reader(f, dialect)
                for records, _row in enumerate(reader, 1):
                    if reader.line_num != records:
                        hit = False
                        break
        except (csv.Error, OSError):
            hit = False
        # The reader also ends a line at a lone "\r", grep at "\n" only.
        hit = hit and _line_count(path) in (records, records - 1)
        if len(_ONE_LINE_RECORDS) >= 256:
            _ONE_LINE_RECORDS.clear()
        _ONE_LINE_RECORDS[key] = hit
    return hit


def _grep_proc(grep: str, pattern: str, path: str, flags: int, *opts: str):
    case = ["-i"] if flags & re.IGNORECASE else []
    return subprocess.Popen([grep, "-a", *opts, "-P", *case, "-e", pattern, "--", path],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={**os.environ, "LC_ALL": "C"})


def _grep_count_lines(grep: str, pattern: str, path: str, flags: int) -> int | None:
    proc = _grep_proc(grep, pattern, path, flags, "-c")
    out, _ = proc.communicate()
    if proc.returncode not in (0, 1):
        return None
    try:
        return int(out.decode().strip() or 0)
    except ValueError:
        return None


def _line_count(path: str) -> int:
    n = 0
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            n += block.count(b"\n")
    return n


def _count_grep_parsed(path: str, ready, rx: re.Pattern, flags: int, pattern: str, clip,
                       cnt: _Count) -> bool:
    """Path 2: every matching line parsed with the file's dialect and kept
    only when a cell matches (the row loop's own test). False when a line
    does not parse to the header's columns (a cell holding a line break, a
    shifted export): the caller takes the row loop."""
    grep, encoding, dialect, headers, _first = ready
    tcols, scols = _roles(headers, [])
    cnt.has_time, cnt.has_source = bool(tcols), bool(scols)
    proc = _grep_proc(grep, pattern, path, flags, "-n")
    ok = True
    try:
        for raw in proc.stdout:
            num, _, text = raw.partition(b":")
            if num == b"1":
                continue
            line = text.decode(encoding, "replace").rstrip("\r\n")
            try:
                cells = next(csv.reader([line], dialect))
            except (csv.Error, StopIteration):
                ok = False
                break
            if len(cells) != len(headers):
                ok = False
                break
            row = dict(zip(headers, cells))
            hit_cols = [k for k, v in row.items() if v and rx.search(v)]
            if not hit_cols:
                continue                 # matched across two cells only
            rowno = int(num) - 1
            cnt.rownos.append(rowno)
            cnt.sheet.append("-")
            cnt.times.append(_moment(row, tcols))
            cnt.groups.append("/".join(str(row.get(c) or "") for c in scols))
            cnt.bits.append(cnt.bits_of(row[k] for k in hit_cols))
            cnt.rows.append({"_sheet": "-", "_row": rowno, "_matched_columns": hit_cols, **clip(row, hit_cols)})
    finally:
        if not ok and proc.poll() is None:
            proc.kill()
        code = proc.wait()
        proc.stdout.close()
    if not ok or code not in (0, 1):
        return False
    cnt.count_path, cnt.count_basis, cnt.row_numbering = "grep-parsed", "rows", "lines"
    return True


def _count_grep_lines(path: str, ready, flags: int, pattern: str, cnt: _Count) -> bool:
    """Path 3, above the parse bound: one streamed pass; every matching line
    gets its number, byte offset, term bits (each term's regex on the raw
    line) and its time and source cells read from the line's prefix (the
    CSV reader only when a quote lies in the prefix). Exact by line. False
    when a line's prefix does not parse or its time cell does not read
    where the header names a time column (a continuation line of a cell
    holding a line break): the caller takes path 2."""
    from core import table_rows as T
    grep, encoding, dialect, headers, _first = ready
    tcols, scols = _roles(headers, [])
    cnt.has_time, cnt.has_source = bool(tcols), bool(scols)
    tidx = [headers.index(c) for c in tcols]
    sidx = [headers.index(c) for c in scols]
    need = max(tidx + sidx) + 1 if (tidx or sidx) else 0
    delim = str(getattr(dialect, "delimiter", ",")).encode(encoding)
    quote = str(getattr(dialect, "quotechar", '"') or '"').encode(encoding)
    proc = _grep_proc(grep, pattern, path, flags, "-b", "-n")
    try:
        for raw in proc.stdout:
            parts = raw.split(b":", 2)
            if len(parts) < 3 or parts[0] == b"1":
                continue
            num, off, text = parts
            text = text.rstrip(b"\r\n")
            cells: list[str] | None = None
            if need:
                cut = text.split(delim, need)
                head = text[: len(text) - len(cut[-1])] if len(cut) > need else text
                if len(cut) > need and quote not in head:
                    cells = [c.decode(encoding, "replace") for c in cut[:need]]
                else:
                    try:
                        full = next(csv.reader([text.decode(encoding, "replace")], dialect))
                    except (csv.Error, StopIteration):
                        full = []
                    cells = full[:need] if len(full) == len(headers) else None
            when = None
            if tidx and cells is not None:
                iso = T.row_time(cells, tidx)
                when = iso.replace("T", " ") if iso else None
            if need and (cells is None or (tidx and when is None)):
                cnt.unparsed += 1
            cnt.rownos.append(int(num) - 1)
            cnt.offsets.append(int(off))
            cnt.sheet.append("-")
            cnt.times.append(when)
            cnt.groups.append("/".join(cells[i] for i in sidx) if (cells is not None and sidx) else "")
            cnt.bits.append(cnt.bits_of([text.decode(encoding, "replace")]))
    finally:
        code = proc.wait()
        proc.stdout.close()
    if code not in (0, 1) or cnt.unparsed:
        return False
    cnt.rows = None
    cnt.count_path, cnt.count_basis, cnt.row_numbering = "grep-lines", "lines", "lines"
    timed = [t for t in cnt.times if t]
    cnt.file_order = any(b < a for a, b in zip(timed, timed[1:]))
    return True


def _rows_at_offsets(path: str, ready, offsets: dict[int, int], rx: re.Pattern, clip) -> dict[int, dict] | None:
    """The lines starting at the given byte offsets, parsed per cell (index
    -> row); None when one does not parse to the header's columns."""
    _grep, encoding, dialect, headers, _first = ready
    out: dict[int, dict] = {}
    with open(path, "rb") as fh:
        for i, (off, rowno) in offsets.items():
            fh.seek(off)
            line = fh.readline().decode(encoding, "replace").rstrip("\r\n")
            try:
                cells = next(csv.reader([line], dialect))
            except (csv.Error, StopIteration):
                return None
            if len(cells) != len(headers):
                return None
            row = dict(zip(headers, cells))
            hit_cols = [k for k, v in row.items() if v and rx.search(v)]
            out[i] = {"_sheet": "-", "_row": rowno, "_matched_columns": hit_cols, **clip(row, hit_cols)}
    return out


def _count_pass(path: str, sheet: Optional[str], pattern: str, rx: re.Pattern, flags: int,
                alts: list[tuple[str, re.Pattern]], clip) -> _Count:
    """Count every match of ``pattern`` in the file: the grep paths when
    the guard admits the file and pattern, else the row loop. A fallback
    keeps the number of lines the streamed path could not read."""
    def test(row: dict) -> list[str] | None:
        return [k for k, v in row.items() if v and rx.search(v)] or None

    unparsed = 0
    ready = _grep_ready(path, alts)
    if ready is not None:
        lines = _grep_count_lines(ready[0], pattern, path, flags)
        if lines is not None:
            if rx.search(ready[4]):
                lines -= 1               # the header line
            if lines > _full_parse_lines():
                cnt = _Count(alts)
                if _count_grep_lines(path, ready, flags, pattern, cnt):
                    cnt.scanned = max(0, _line_count(path) - 1)
                    cnt.ready = ready
                    return cnt
                # A matching line whose prefix or time cell did not read (a
                # continuation line, but also a row with an empty time cell)
                # sends the count to path 2: exact per cell, slower.
                unparsed = cnt.unparsed
            cnt = _Count(alts)
            cnt.unparsed = unparsed
            if _count_grep_parsed(path, ready, rx, flags, pattern, clip, cnt):
                cnt.scanned = max(0, _line_count(path) - 1)
                return cnt
    cnt = _Count(alts)
    cnt.unparsed = unparsed
    _count_rows(path, sheet, test, clip, cnt)
    return cnt


def _ranked(cnt: _Count) -> list[int]:
    """Match indices in the order ``_n`` counts: time order (file order
    among equal or missing times), or file order when the streamed path
    found the file out of time order."""
    n = len(cnt.rownos)
    if cnt.file_order:
        return list(range(n))
    return sorted(range(n), key=lambda i: (cnt.times[i] is None, cnt.times[i] or "", i))


def _term_sets(cnt: _Count) -> list[frozenset[int]]:
    cache: dict[int, frozenset[int]] = {}
    out = []
    for b in cnt.bits:
        s = cache.get(b)
        if s is None:
            s = cache[b] = frozenset(a for a in range(max(1, len(cnt.alts))) if b >> a & 1)
        out.append(s)
    return out


def _choose(cnt: _Count, k: int) -> tuple[list[tuple[int | None, int]], list[frozenset[int]]]:
    """The matches to return: every one when they fit, else the survey
    (core.table_rows.select) of the whole match set."""
    from core import table_rows as T
    n = len(cnt.rownos)
    tsets = _term_sets(cnt)
    if n <= k:
        return [(None, i) for i in range(n)], tsets
    times = [None] * n if cnt.file_order else cnt.times
    return T.select(n, times, tsets, cnt.groups, k, max(1, len(cnt.alts))), tsets


def _fetch_rows(path: str, sheet: Optional[str], cnt: _Count, idx: list[int], rx: re.Pattern, test,
                clip, whole: bool = False) -> dict[int, dict] | None:
    """The rows at the count's indices; ``whole`` reads them again from the
    file instead of taking the count pass's clipped copies."""
    if not whole and cnt.rows is not None and len(cnt.rows) == len(cnt.rownos):
        return {i: cnt.rows[i] for i in idx}
    if cnt.offsets:
        return _rows_at_offsets(path, cnt.ready, {i: (cnt.offsets[i], cnt.rownos[i]) for i in idx},
                                rx, clip)
    by_no = _rows_by_number(path, sheet, {cnt.rownos[i] for i in idx}, test, clip)
    return {i: by_no[cnt.rownos[i]] for i in idx if cnt.rownos[i] in by_no}


def _count_fields(cnt: _Count, tsets: list[frozenset[int]], *, with_terms: bool) -> tuple[dict, dict]:
    """The counts before the rows (match span, path, terms) and after them
    (sources, distribution), in the dict's key order."""
    import collections
    from core import table_rows as T
    n = len(cnt.rownos)
    timed = sorted(t for t in cnt.times if t)
    before: dict = {}
    if timed:
        before["match_span"] = {"first": timed[0], "last": timed[-1]}
    before["untimed_rows"] = n - len(timed)
    before["count_path"] = cnt.count_path
    before["count_basis"] = cnt.count_basis
    before["unparsed_lines"] = cnt.unparsed
    before["row_numbering"] = cnt.row_numbering
    if with_terms and len(cnt.alts) > 1:
        terms, empty = [], []
        for a, (src, _rx) in enumerate(cnt.alts):
            mine = [cnt.times[i] for i in range(n) if a in tsets[i]]
            if not mine:
                empty.append(src)
                continue
            ts = sorted(t for t in mine if t)
            terms.append({"term": src, "rows": len(mine), "first": ts[0] if ts else "",
                          "last": ts[-1] if ts else ""})
        before["terms"] = terms
        if not cnt.scan_capped:
            before["terms_with_no_row"] = empty
    after: dict = {}
    if cnt.has_source and n:
        after["sources"] = dict(collections.Counter(cnt.groups).most_common(8))
    basis = "all matching lines" if cnt.count_basis == "lines" else "all matching rows"
    if cnt.scan_capped:
        basis = "the matching rows of the rows scanned"
    dist = T.distribution(range(n), cnt.times, cnt.groups, tsets, cnt.alts, basis) if n else None
    if dist:
        after["distribution"] = dist
    return before, after


def _time_args_on() -> bool:
    """ATLAS_TABLE_TIME_ARGS: time windows, order and paging."""
    from core.envfile import env_flag
    return env_flag("ATLAS_TABLE_TIME_ARGS", True)


def _window(time_start: Optional[str], time_end: Optional[str]) -> tuple[str, str] | None:
    """(start, end) as "YYYY-MM-DD HH:MM:SS" strings for a comparison with
    the rows' moments, read by the reader the rows' moments come from (a
    Unix time count is its moment); a date alone as the end covers that
    whole day, a count never (ten digits are a second, not a date)."""
    if not time_start and not time_end:
        return None
    from core.table_rows import epoch_moment, row_time

    def norm(value: Optional[str], end: bool) -> str:
        v = str(value or "").strip()
        if not v:
            return "9999" if end else ""
        iso = (row_time([v], [0]) or v).replace("T", " ")
        if end and len(v) <= 10 and not epoch_moment(v):
            iso = iso[:10] + " 23:59:59.999999"
        return iso
    return norm(time_start, False), norm(time_end, True)


def _subset(cnt: _Count, keep: list[int]) -> _Count:
    """A count of only the matches ``keep`` (a window of them)."""
    out = _Count(cnt.alts)
    for attr in ("rownos", "times", "groups", "bits", "sheet"):
        src = getattr(cnt, attr)
        setattr(out, attr, [src[i] for i in keep] if len(src) == len(cnt.rownos) else list(src))
    out.offsets = [cnt.offsets[i] for i in keep] if cnt.offsets else []
    out.rows = ([cnt.rows[i] for i in keep] if cnt.rows is not None and len(cnt.rows) == len(cnt.rownos)
                else None)
    # The file's facts, not the window's: what was scanned and how its rows
    # were bound (widths) hold for any subset of the matches.
    for attr in ("count_path", "count_basis", "row_numbering", "unparsed", "scanned", "widths", "scan_capped",
                 "file_order", "has_time", "has_source", "ready"):
        setattr(out, attr, getattr(cnt, attr))
    return out


def _grep_counted(path: str, pattern: str, sheet: Optional[str], max_hits: int, rx: re.Pattern,
                  flags: int, *, window: tuple[str, str] | None = None, order: str = "asc",
                  offset: Optional[int] = None, output_csv: Optional[str] = None) -> dict:
    """table_grep with ATLAS_TABLE_SURVEY on: the count pass, then every
    match or the survey of the match set; with the time arguments a window first, then a
    page in time order (oldest or newest first) or every row to a file."""
    alts = _alternatives(pattern, flags) or [(pattern, rx)]

    def test(row: dict) -> list[str] | None:
        return [k for k, v in row.items() if v and rx.search(v)] or None

    def clip(row: dict, hit_cols: list[str]) -> dict:
        return _clip_row(row, None, rx, hit_cols)

    order = "desc" if str(order or "").lower() == "desc" else "asc"
    page = offset is not None or order == "desc"

    def select(cnt: _Count):
        """A count narrowed to what the call asked for, the window and then
        the page or the survey: (count, chosen, term sets, the matches
        before the window, those of them the window could not place)."""
        matched_all, untimed = None, 0
        if window is not None:
            lo, hi = window
            matched_all = len(cnt.rownos)
            untimed = sum(1 for t in cnt.times if not t)       # not placed: counted apart
            cnt = _subset(cnt, [i for i, t in enumerate(cnt.times) if t and lo <= t <= hi])
        if page:
            ranked = _ranked(cnt)
            if order == "desc":
                ranked = ranked[::-1]
            start = max(0, int(offset or 0))
            return cnt, [(None, i) for i in ranked[start:start + max_hits]], _term_sets(cnt), matched_all, untimed
        return (cnt, *_choose(cnt, max_hits), matched_all, untimed)

    try:
        cnt, chosen, tsets, matched_all, untimed = select(_count_pass(path, sheet, pattern, rx, flags, alts, clip))
        rows = _fetch_rows(path, sheet, cnt, [i for _t, i in chosen], rx, test, clip)
        if rows is None:
            # A read-back line did not parse: every line is parsed instead,
            # and the recount is narrowed like the first count, so the counts
            # and rows stay those of the window and page the result names.
            ready = cnt.ready
            cnt = _Count(alts)
            if not _count_grep_parsed(path, ready, rx, flags, pattern, clip, cnt):
                cnt = _Count(alts)
                _count_rows(path, sheet, test, clip, cnt)
            else:
                cnt.scanned = max(0, _line_count(path) - 1)
            cnt, chosen, tsets, matched_all, untimed = select(cnt)
            rows = _fetch_rows(path, sheet, cnt, [i for _t, i in chosen], rx, test, clip) or {}
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    rank = {i: r + 1 for r, i in enumerate(_ranked(cnt))}
    tier = {i: t for t, i in chosen}
    hits = []
    written = None
    if output_csv:
        # The file holds the rows whole: clipping is a property of the view.
        every = _fetch_rows(path, sheet, cnt, _ranked(cnt), rx, test, lambda row, _cols: dict(row),
                            whole=True) or {}
        written = _spill_csv([every[i] for i in _ranked(cnt) if i in every], output_csv)
    for i in sorted((i for _t, i in chosen if i in rows), key=lambda i: rank[i], reverse=order == "desc"):
        h = dict(rows[i])
        extra = {"_n": rank[i]}
        if tier[i] is not None:
            extra["_tier"] = tier[i]
        hits.append({**{k: h.pop(k) for k in ("_sheet", "_row", "_matched_columns") if k in h}, **extra, **h})
    shown, _ = _payload_capped(hits)
    payload_capped = len(shown) < len(hits)
    n = len(cnt.rownos)
    before, after = _count_fields(cnt, tsets, with_terms=True)
    out = {"success": True, "path": path, "pattern": pattern,
           "selection": "page" if page else ("survey" if n > max_hits else "all"),
           "matched_rows": n}
    if matched_all is not None:
        out["matched_rows_all"] = matched_all
    out.update({"returned_rows": len(shown),
                "hit_count": len(shown), "max_hits": max_hits,
                "hit_cap_reached": len(shown) < n, "payload_capped": payload_capped})
    if _time_args_on():
        out.update({"offset": offset, "order": "file" if cnt.file_order else order,
                    "time_start": window[0] if window and window[0] else None,
                    "time_end": window[1] if window and window[1] != "9999" else None})
    else:
        out["order"] = "file" if cnt.file_order else "asc"
    # How the file's rows are bound, from the row loop's widths. The grep
    # routes read matching lines only and fall to the row loop when a
    # matching line (grep-parsed) or a shown one (grep-lines) is ragged, so
    # a ragged row among the shown ones is always counted. Ceiling: a match
    # set counted on grep-parsed or grep-lines says nothing about the rows
    # that did not match, and grep-lines leaves a ragged match that is not
    # shown unflagged.
    out.update({**before, "hits": shown, **after, **_scan_fields(cnt.scanned, cnt.scan_capped, n),
                **_ragged_fields(cnt.widths)})
    if matched_all is not None:
        # Under a window the count's own untimed_rows is of the rows inside
        # it (none): the file's matches the window could not place replace it.
        out.update(_untimed_fields(untimed))
    if output_csv:
        out["output_csv"] = written
    return out


def count_matches(path: str, pattern: str, ignore_case: bool = True) -> dict:
    """The per-file count of a search, without rows: per term its rows and
    first and last time, the match span and the path the count took. The
    primitive of the on-demand count (table_grep's ``sources``) and of the
    loop's estate count."""
    bad = _refuse_nontabular(path)
    if bad:
        return {"path": path, "error": bad.get("error") or "not a table"}
    if not os.path.isfile(path):
        return {"path": path, "error": "file not found"}
    flags = re.IGNORECASE if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        return {"path": path, "error": f"bad regex: {e}"}
    alts = _alternatives(pattern, flags) or [(pattern, rx)]
    try:
        cnt = _count_pass(path, None, pattern, rx, flags, alts, lambda row, _h: {})
    except Exception as e:  # noqa: BLE001
        return {"path": path, "error": f"{type(e).__name__}: {e}"}
    tsets = _term_sets(cnt)
    n = len(cnt.rownos)
    terms = []
    for a, (src, _rx) in enumerate(alts):
        mine = sorted(t for i, t in enumerate(cnt.times) if a in tsets[i] and t)
        rows = sum(1 for s in tsets if a in s)
        terms.append({"term": src, "rows": rows, "first": mine[0] if mine else "",
                      "last": mine[-1] if mine else ""})
    timed = sorted(t for t in cnt.times if t)
    out = {"path": path, "matched_rows": n, "count_basis": cnt.count_basis, "count_path": cnt.count_path}
    if timed:
        out["match_span"] = {"first": timed[0], "last": timed[-1]}
    out["terms"] = terms
    if cnt.scan_capped:
        out["scan_capped"] = True
    return out


# Per file state: other_time_columns' answer and term_moments' per term.
# Unbounded per process, one small entry per file and term asked.
_OTHER_TIMES: dict[tuple, list[str]] = {}
_TERM_MOMENTS: dict[tuple, tuple[list[str], int]] = {}


def _file_state(path: str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return os.path.realpath(path), st.st_size, st.st_mtime_ns


def other_time_columns(path: str, sheet: str | None = None) -> list[str] | None:
    """The columns of a table, other than the ones a window places its rows
    by (time_column_names over table_query's 20-row sample), whose sampled
    cells (the first 200 rows) all read as a moment, at least one: the rule
    of time_columns' fallback without its name test, since an MFT export's
    Created0x10 or LastAccess0x10 carries no "time" in its name. A row is
    placed by one of its times, so a statement about a period over such a
    table is not shown by its window. None when the table cannot be read."""
    state = _file_state(path)
    if state is None:
        return None
    key = (*state, sheet)
    if key in _OTHER_TIMES:
        return _OTHER_TIMES[key]
    from core import table_rows as T
    from core.evidence_index import _parse_timestamp
    try:
        headers = _peek_headers(path, sheet)
        sample: list[list[str]] = []
        for _sn, r in _iter_rows(path, sheet):
            sample.append([str(r.get(h) or "") for h in headers])
            if len(sample) >= 200:
                break
    except Exception:  # noqa: BLE001 - a table that does not read places nothing
        return None
    placed = set(T.time_columns(headers, sample[:20]))
    out = []
    for i, h in enumerate(headers):
        cells = [row[i].strip() for row in sample if i < len(row)] if i not in placed else []
        cells = [c for c in cells if c not in T.EMPTY_CELLS]
        if cells and all(_parse_timestamp(c) for c in cells):
            out.append(h)
    _OTHER_TIMES[key] = out
    return out


def term_moments(path: str, terms: list[str]) -> dict[str, tuple[list[str], int]]:
    """{term: (the moments of the rows a cell of which holds the term,
    sorted; how many such rows carry no time)} over every cell of the file,
    unclipped: the count pass (_count_pass) with each term bounded as the
    pivot ledger bounds it (core.ioc_pivots._EDGE: 10.0.0.5 is not in
    10.0.0.50), case-insensitive. Prefiltered by core.indicators.file_holds
    (a term the file's bytes do not hold has no row) and memoized per file
    state and term; one pass per call for the terms not yet known. A table
    that does not read gives no rows."""
    state = _file_state(path)
    if state is None:
        return {}
    from core.indicators import file_holds
    from core.ioc_pivots import _EDGE
    terms = [t for t in dict.fromkeys(str(t) for t in terms) if t]
    todo = [t for t in terms if (*state, t.casefold()) not in _TERM_MOMENTS]
    held = file_holds(path, todo) if todo else set()
    for t in todo:
        if t not in held:
            _TERM_MOMENTS[(*state, t.casefold())] = ([], 0)
    todo = [t for t in todo if t in held]
    if todo and not _refuse_nontabular(path):
        flags = re.IGNORECASE
        alts = [(t, re.compile(f"(?<!{_EDGE}){re.escape(t)}(?!{_EDGE})", flags)) for t in todo]
        rx = _alternation(alts, flags)
        try:
            cnt = _count_pass(path, None, rx.pattern, rx, flags, alts, lambda row, _h: {})
            tsets = _term_sets(cnt)
        except Exception:  # noqa: BLE001 - a table that does not read holds no rows
            cnt, tsets = None, []
        for a, t in enumerate(todo):
            mine = [cnt.times[i] for i, s in enumerate(tsets) if a in s] if cnt else []
            _TERM_MOMENTS[(*state, t.casefold())] = (sorted(m for m in mine if m), sum(1 for m in mine if not m))
    return {t: _TERM_MOMENTS.get((*state, t.casefold()), ([], 0)) for t in terms}


def _query_counted(path: str, sheet: Optional[str], preds, columns: Optional[list[str]], limit: int) -> dict:
    """table_query's filter with ATLAS_TABLE_SURVEY on and no offset,
    sort_by or output_csv: every match counted (the row loop, the predicates
    are Python), every one returned when they fit, else the survey."""
    pred_cols = list(dict.fromkeys(c for c, _op, _v in preds))

    def test(row: dict) -> list[str] | None:
        return [c for c in pred_cols if c in row] if _matches(row, preds) else None

    def clip(row: dict, _hit_cols: list[str]) -> dict:
        return _clip_row(row, columns)

    cnt = _Count([])
    _count_rows(path, sheet, test, clip, cnt)
    chosen, tsets = _choose(cnt, limit)
    rows = _fetch_rows(path, sheet, cnt, [i for _t, i in chosen], None, test, clip) or {}
    rank = {i: r + 1 for r, i in enumerate(_ranked(cnt))}
    tier = {i: t for t, i in chosen}
    out_rows = []
    for i in sorted((i for _t, i in chosen if i in rows), key=lambda i: rank[i]):
        r = dict(rows[i])
        r.pop("_matched_columns", None)
        out_rows.append({"_sheet": r.pop("_sheet", "-"), "_row": r.pop("_row", cnt.rownos[i]), "_n": rank[i],
                         **({"_tier": tier[i]} if tier[i] is not None else {}), **r})
    window, _ = _payload_capped(out_rows)
    n = len(cnt.rownos)
    before, after = _count_fields(cnt, tsets, with_terms=False)
    return {"success": True, "path": path, "sheet": sheet,
            "selection": "survey" if n > limit else "all",
            "matched_rows": n, "returned_rows": len(window), "offset": 0,
            "order": "file" if cnt.file_order else "asc", **before,
            "rows": window, **after,
            **_scan_fields(cnt.scanned, cnt.scan_capped, n), **_ragged_fields(cnt.widths),
            "payload_capped": len(window) < len(out_rows), "output_csv": None,
            "valid_zero": n == 0 and not cnt.scan_capped}


def _indicator_terms(ioc: str) -> list[tuple[str, str]]:
    """``(label, regex)`` of the fixed strings an indicator is counted by:
    its value as written; for a path or a registry key the full value with
    either separator and, labelled ``name``, its last component."""
    kind, _, value = str(ioc or "").partition(":")
    if not value:
        return []
    if kind in ("path", "reg"):
        parts = [p for p in re.split(r"[\\/]+", value.rstrip("\\/")) if p]
        full = r"[\\/]+".join(re.escape(p) for p in parts)
        out = [("full", full)]
        if len(parts) > 1:
            out.append(("name", re.escape(parts[-1])))
        return out
    return [("full", re.escape(value))]


def _indicator_strings(ioc: str) -> list[tuple[str, list[str]]]:
    """``(label, fixed strings)`` an indicator is counted by, the literal
    forms of ``_indicator_terms``: a path's full value with each separator
    spelling (one, the other, a doubled backslash as an escaped export
    writes it), and its last component."""
    kind, _, value = str(ioc or "").partition(":")
    if not value:
        return []
    if kind in ("path", "reg"):
        parts = [p for p in re.split(r"[\\/]+", value.rstrip("\\/")) if p]
        out = [("full", list(dict.fromkeys(sep.join(parts) for sep in ("\\", "/", "\\\\"))))]
        if len(parts) > 1:
            out.append(("name", [parts[-1]]))
        return out
    return [("full", [value])]


def estate_native_on() -> bool:
    """The estate count's one native pass per table (ATLAS_ESTATE_COUNT_NATIVE)."""
    from core.envfile import env_flag
    return env_flag("ATLAS_ESTATE_COUNT_NATIVE", True)


def _count_native(path: str, plan: list[tuple[str, str, list[str]]]) -> list[dict] | None:
    """One pass of GNU grep over a delimited text table for every fixed
    string of the plan at once (``-F -i -f``); Python then reads only the
    matching lines: which strings each holds and its time, for each plan
    entry's rows and first and last time. None when grep cannot stand in
    (no grep, an encoding or a layout it cannot read): the caller counts
    with the row loop.

    Counted by line, as the streamed count path is; a matching
    line that continues a cell holding a line break counts as a row without
    a time. A log whose columns a fields directive names is read with the
    directive's names and separator, and its ``#`` lines are never counted;
    after a directive that renames the columns the time cells are still read
    at the first directive's positions (the counts are by line either way).
    """
    import tempfile
    from core import table_rows as T
    if MAX_SCAN_ROWS or _kind(path) != "csv" or not os.path.isfile(path):
        return None
    encoding = text_encoding(path)
    grep = shutil.which("grep")
    if encoding not in _GREP_ENCODINGS or not grep:
        return None
    try:
        with open_text(path, newline="") as f:
            sample = f.read(65536)
    except OSError:
        return None
    if _unterminated(sample):
        return None
    dialect = _csv_dialect(sample)
    named = directive_fields(sample)
    if named:
        # The time columns as the row loop chooses them: the first record is
        # the sample, so a time column no list names is found by its values.
        headers = named[0]
        first = next((ln for ln in sample.splitlines() if ln.strip() and not ln.startswith("#")), "")
        tidx = T.time_columns(headers, [_split_record(first, named[1], len(headers))] if first else [])
    else:
        try:
            head = next(csv.reader([sample.splitlines()[0]], dialect))
        except (csv.Error, StopIteration, IndexError):
            return None
        headers = [(c or "").strip().lstrip("\ufeff") or f"col{i+1}" for i, c in enumerate(head)]
        tidx = [headers.index(c) for c in _roles(headers, [])[0]]
    need = max(tidx) + 1 if tidx else 0
    forms: dict[str, list[int]] = {}
    for i, (_ioc, _label, strings) in enumerate(plan):
        for s in strings:
            forms.setdefault(s.lower(), []).append(i)
    if not forms:
        return None
    ascii_only = all(f.isascii() for f in forms)
    if not ascii_only and encoding not in ("utf-8", "utf-8-sig"):
        return None              # grep folds non-ASCII case only in UTF-8: the row loop counts
    delim = named[1] if named else str(getattr(dialect, "delimiter", ","))
    quote = str(getattr(dialect, "quotechar", '"') or '"')
    stats = [{"rows": 0, "first": "", "last": ""} for _ in plan]
    times: dict[tuple, str] = {}
    with tempfile.NamedTemporaryFile("w", encoding=encoding if encoding != "utf-8-sig" else "utf-8",
                                     suffix=".terms", delete=False) as tf:
        tf.write("\n".join(forms) + "\n")
    try:
        env = {**os.environ, "LC_ALL": "C" if ascii_only else "C.UTF-8"}
        proc = subprocess.Popen([grep, "-a", "-F", "-i", "-n", "-f", tf.name, "--", path],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        try:
            for raw in proc.stdout:
                num, _, body = raw.partition(b":")
                if num == b"1":
                    continue                 # the header line (a directive log's first directive, behind any BOM)
                text = body.decode(encoding, "replace").rstrip("\r\n")
                if named and text.startswith("#"):
                    continue                 # a directive line is no record
                low = text.lower()
                hit = {i for f, idx in forms.items() if f in low for i in idx}
                if not hit:
                    continue                 # grep folded a case Python does not
                when = ""
                if need:
                    cut = text.split(None if delim == " " else delim, need)    # " ": any run of blanks
                    if len(cut) > need and quote not in text[: len(text) - len(cut[-1])]:
                        cells = cut[:need]
                    else:
                        try:
                            cells = (_split_record(text, delim, len(headers)) if named
                                     else next(csv.reader([text], dialect)))[:need]
                        except (csv.Error, StopIteration):
                            cells = []
                    key = tuple(cells[i] for i in tidx if i < len(cells))
                    when = times.get(key)
                    if when is None:
                        iso = T.row_time(cells, tidx) if cells else ""
                        when = times[key] = iso.replace("T", " ") if iso else ""
                for i in hit:
                    s = stats[i]
                    s["rows"] += 1
                    if when:
                        if not s["first"] or when < s["first"]:
                            s["first"] = when
                        if when > s["last"]:
                            s["last"] = when
        finally:
            code = proc.wait()
            proc.stdout.close()
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass
    return stats if code in (0, 1) else None


def count_values(case_dir: str, values: list[str], sources: list[str], kinds: dict[str, str] | None = None) -> dict:
    """``count_indicators`` for bare values, keyed back by the value. The
    count reads ``kind:value`` indicators and counts nothing for a bare
    one, so each value is given its form here: a value whose kind is a file
    (or not given) and that carries a path separator, never a URL, counts as
    a path (its full value and its last component); any other value counts
    as written. ``kinds`` maps a value to its kind (``account``, ``file``,
    ...)."""
    kinds = kinds or {}
    keyed: dict[str, str] = {}
    for v in values:
        kind = str(kinds.get(v) or "")
        is_path = kind in ("", "file", "path") and ("\\" in v or "/" in v) and "://" not in v
        keyed[f"path:{v}" if is_path else f"{kind or 'value'}:{v}"] = v
    res = count_indicators(case_dir, list(keyed), sources)
    return {"counts": {keyed[k]: per for k, per in (res.get("counts") or {}).items()},
            "errors": res.get("errors") or {}}


def count_indicators(case_dir: str, indicators: list[str], sources: list[str]) -> dict:
    """The estate count: per indicator and per table, the rows that contain
    it (case-insensitive, fixed strings), with first and last time; a path
    or registry indicator also by its last component. One count pass per
    table (count_matches); no rows. ``{"counts": {ioc: {source: {"full",
    "name", "first", "last"}}}, "errors": {source: text}}``."""
    import os as _os
    plan: list[tuple[str, str, str]] = []           # (ioc, label, regex)
    for ioc in indicators:
        plan += [(ioc, label, rx) for label, rx in _indicator_terms(ioc)]
    out: dict = {"counts": {ioc: {} for ioc in indicators}, "errors": {}}
    if not plan:
        return out
    pattern = "|".join(rx for _i, _l, rx in plan)
    fixed = [(ioc, label, strings) for ioc in indicators for label, strings in _indicator_strings(ioc)]
    for src in sources:
        path = src if _os.path.isabs(src) else _os.path.join(str(case_dir), src)
        native = _count_native(path, fixed) if estate_native_on() else None
        if native is not None:
            for (ioc, label, _strings), term in zip(fixed, native):
                if not term["rows"]:
                    continue
                slot = out["counts"][ioc].setdefault(src, {"full": 0, "name": 0, "first": "", "last": ""})
                slot[label] = int(term["rows"])
                if term["first"] and (not slot["first"] or term["first"] < slot["first"]):
                    slot["first"] = term["first"]
                if term["last"] and term["last"] > slot["last"]:
                    slot["last"] = term["last"]
            continue
        res = count_matches(path, pattern, ignore_case=True)
        if res.get("error"):
            out["errors"][src] = res["error"]
            continue
        for (ioc, label, _rx), term in zip(plan, res.get("terms") or []):
            if not term.get("rows"):
                continue
            slot = out["counts"][ioc].setdefault(src, {"full": 0, "name": 0, "first": "", "last": ""})
            slot[label] = int(term["rows"])
            if term.get("first") and (not slot["first"] or term["first"] < slot["first"]):
                slot["first"] = term["first"]
            if term.get("last") and term["last"] > slot["last"]:
                slot["last"] = term["last"]
    try:
        names = _address_names(case_dir, out["counts"])
    except Exception as e:  # noqa: BLE001 - the counts stand without the names
        names, out["errors"]["(address names)"] = {}, f"{type(e).__name__}: {e}"[:200]
    if names:
        out["names"] = names
    return out


def _address_names(case_dir: str, counts: dict) -> dict:
    """``{ioc: {source: core.auth_tabular.address_names entry}}`` for each
    private address (core.indicators.is_private_ip) no own-asset source
    binds to a host, over the authentication tables the count found it in:
    the names its rows give beside it, candidates for the count line."""
    import os as _os
    from core.indicators import is_private_ip
    from core.ioc_pivots import ioc_type, ioc_value
    want = {ioc: ioc_value(ioc) for ioc in counts if ioc_type(ioc) == "ip" and is_private_ip(ioc_value(ioc))}
    if not want:
        return {}
    from core.own_assets import lookup, own_assets
    assets = own_assets(case_dir)
    want = {i: v for i, v in want.items() if not (lookup(assets, v, "ip") or {}).get("host")}
    by_src: dict[str, list[str]] = {}
    for ioc in want:
        for src, c in counts[ioc].items():
            if c.get("full") and _kind(src) == "csv":
                by_src.setdefault(src, []).append(ioc)
    if not by_src:
        return {}
    from core.auth_tabular import address_names, looks_like_auth_tabular
    from core.forensic_citation import host_mentioned, known_case_hosts
    hosts = known_case_hosts(case_dir)
    out: dict = {}
    for src, iocs in by_src.items():
        path = src if _os.path.isabs(src) else _os.path.join(str(case_dir), src)
        if not looks_like_auth_tabular(path):
            continue
        got = address_names(path, [want[i] for i in iocs],
                            table_host=next((h for h in hosts if host_mentioned(h, src)), ""))
        for ioc in iocs:
            if got.get(want[ioc]):
                out.setdefault(ioc, {})[src] = got[want[ioc]]
    return out

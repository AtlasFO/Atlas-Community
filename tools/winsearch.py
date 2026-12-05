"""The Windows search index as Windows 11 keeps it: Windows.db, a SQLite
store under ProgramData/Microsoft/Search/Data/Applications/Windows. Each
SystemIndex_<n>_PropertyStore holds one (WorkId, ColumnId, Value) row per
property of an indexed item; its _Metadata sibling names every ColumnId
(the Windows property name, its VariantType and StorageType). index_export
joins them to one row per item with the values decoded. Windows.edb, the
ESE store of the same index before Windows 11, is ese.esedb_export's.

thumbnail_id_map is the one builder of the thumbnail-id lookup
thumbcache.extract matches cache entries against, from either store.
"""
from __future__ import annotations

import csv
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from core import output_safe
from core.input_kind import refuse_non_search_index, search_index_stores
from core.paths import assert_output_safe, unique_output_stem
from core.tool_server import ToolServer
from tools.tabular import _sqlite_cell, _sqlite_open

mcp = ToolServer("winsearch")

# Windows property types (the PROPVARIANT VariantType the metadata gives).
_VT_UI8, _VT_FILETIME, _VT_BLOB, _VT_CLSID, _VT_VECTOR = 21, 64, 65, 72, 0x1000
_ST_BLOB8 = 12          # StorageType of an 8-byte value stored as a blob
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_TIME_FLOOR = datetime(1980, 1, 1, tzinfo=timezone.utc)
# An 8-byte unsigned count is a FILETIME only when its property names a
# date or time (System.DateModified, System.ActivityHistory.StartTime) and
# it falls after 1980; TotalEditingTime (a duration) stays a number.
_TIMED_NAME_RE = re.compile(r"Date|Time")
# A time property whose last name part starts with Local
# (System.ActivityHistory.LocalStartTime) holds the device's own clock: the
# index keeps no zone for it, so it is written without a zone marker.
_LOCAL_NAME_RE = re.compile(r"(?:^|\.)Local[A-Z][^.]*$")
_COLUMNS_SHOWN = 60     # property names listed in the result; the file's header has all


def _hex(raw: bytes) -> str:
    return "0x" + raw.hex()


def _filetime(n: int) -> datetime | None:
    try:
        return _EPOCH + timedelta(microseconds=n // 10)
    except OverflowError:
        return None


def _iso(t: datetime, name: str = "") -> str:
    if _LOCAL_NAME_RE.search(name or ""):
        return t.replace(tzinfo=None).isoformat()
    return t.isoformat().replace("+00:00", "Z")


def decode_value(value, vt: int | None, st: int | None, name: str):
    """A PropertyStore value as the export writes it: SQLite numbers as they
    are, text escaped as the table tools escape it, a FILETIME as an ISO UTC
    time ("" for 0, the integer past datetime's range), an 8-byte count as
    the integer (a time when its name says date or time and it lies after
    1980), a time named Local... without a zone marker (the device's clock),
    a CLSID as {GUID}, a VT_BLOB of UTF-16 Latin-1 text with at least one
    character as that text (several values NUL-separated, written
    "; "-joined: the layout of System.Kind and the activity lists); every
    other blob (a vector, text stored as a blob, a wrong width, only NUL
    bytes, other bytes) as 0x-hex."""
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return _sqlite_cell(value)
    raw = bytes(value)
    if vt is not None and vt & _VT_VECTOR:
        return _hex(raw)
    if vt in (_VT_FILETIME, _VT_UI8) or (vt is None and st == _ST_BLOB8):
        if len(raw) != 8:
            return _hex(raw)
        n = int.from_bytes(raw, "little")
        if vt == _VT_FILETIME:
            if n == 0:
                return ""
            t = _filetime(n)
            return _iso(t, name) if t else n
        if _TIMED_NAME_RE.search(name or ""):
            t = _filetime(n)
            if t and t >= _TIME_FLOOR:
                return _iso(t, name)
        return n
    if vt == _VT_CLSID and len(raw) == 16:
        return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"
    if (vt == _VT_BLOB and len(raw) % 2 == 0 and any(raw) and not any(raw[1::2])
            and all(0x20 <= b < 0x7f or b >= 0xa0 or b == 0 for b in raw[0::2])):
        return "; ".join(p for p in raw.decode("utf-16-le").split("\x00") if p)
    return _hex(raw)


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _store_metadata(con, tables: list[str], store: str) -> dict[int, tuple[str, int | None, int | None]]:
    """{ColumnId: (property name, VariantType, StorageType)} of a store; a
    metadata table without a VariantType or StorageType column gives None."""
    meta = next(t for t in tables if t.casefold() == (store + "_Metadata").casefold())
    cols = {d[0].casefold(): d[0] for d in con.execute(f"SELECT * FROM {_ident(meta)} LIMIT 0").description}
    pick = [_ident(cols[c]) if c in cols else "NULL" for c in ("id", "name", "varianttype", "storagetype")]
    return {int(i): (str(n), vt, st) for i, n, vt, st in
            con.execute(f"SELECT {', '.join(pick)} FROM {_ident(meta)}") if i is not None}


def _export_store(con, tables: list[str], store: str, out_path: str) -> dict:
    meta = _store_metadata(con, tables, store)
    used = sorted(cid for (cid,) in con.execute(f"SELECT DISTINCT ColumnId FROM {_ident(store)}"))
    names: dict[int, str] = {}
    seen: set[str] = set()
    for cid in used:
        name = meta.get(cid, (f"ColumnId_{cid}", None, None))[0]
        if name.casefold() in seen:
            name = f"{name}#{cid}"
        seen.add(name.casefold())
        names[cid] = name
    position = {cid: k + 1 for k, cid in enumerate(used)}
    items = 0
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        out = csv.writer(fh, delimiter="\t", lineterminator="\n")
        out.writerow(["WorkId", *names.values()])
        row: list = []
        current = None
        error = ""
        try:
            # The store's primary key is (WorkId, ColumnId): this order is
            # its own, read without a sort.
            for work_id, cid, value in con.execute(
                    f"SELECT WorkId, ColumnId, Value FROM {_ident(store)} ORDER BY WorkId, ColumnId"):
                if work_id != current:
                    if row:
                        out.writerow(row)
                        items += 1
                    current = work_id
                    row = [work_id] + [""] * len(used)
                name, vt, st = meta.get(cid, (names[cid], None, None))
                row[position[cid]] = decode_value(value, vt, st, name)
        except sqlite3.Error as e:
            # A damaged page ends the scan: the rows read before it stand,
            # the item being read keeps the values it had.
            error = f"{type(e).__name__}: {e}"[:300]
        if row:
            out.writerow(row)
            items += 1
    done = {"store": store, "items": items, "properties": len(used), "path": out_path,
            "columns": list(names.values())[:_COLUMNS_SHOWN]}
    if error:
        done.update(error=error, partial=True)
    return done


@mcp.tool(meta={"input_names": ["Windows.db"]})
@output_safe
def index_export(search_index_path: str, output_dir: str) -> dict:
    """
    Export the Windows search index of Windows 11 (Windows.db, SQLite, under
    ProgramData/Microsoft/Search/Data/Applications/Windows) to one
    tab-separated file per property store under
    output_dir/<name>_<8 hex of the path>.export/ (export_dir in the
    result, so two hosts' indexes never share a folder): a row per indexed
    item (WorkId), a column per Windows property it holds
    (System.ItemPathDisplay, System.DateModified, System.Search.AutoSummary,
    ...), dates as UTC times. table.table_query reads the file. Windows.edb
    (before Windows 11) is ese.esedb_export's.
    """
    bad = refuse_non_search_index(search_index_path)
    if bad:
        return bad
    assert_output_safe(output_dir)
    export_dir = os.path.join(output_dir, unique_output_stem(search_index_path, "index") + ".export")
    os.makedirs(export_dir, exist_ok=True)
    stores: list[dict] = []
    error = ""
    try:
        with _sqlite_open(search_index_path, copy_dir=export_dir) as con:
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
            for s in search_index_stores(tables):
                try:
                    stores.append(_export_store(con, tables, s, os.path.join(export_dir, s + ".tsv")))
                except Exception as e:  # noqa: BLE001 - a store that fails before its rows leaves the others
                    stores.append({"store": s, "items": 0, "error": f"{type(e).__name__}: {e}"[:300]})
    except Exception as e:  # noqa: BLE001 - a damaged index is the result, never a crash
        error = f"{type(e).__name__}: {e}"[:400]
    if not any(s["items"] or "error" not in s for s in stores) and (error or stores):
        return {"success": False, "error": error or "every store failed: " + stores[0]["error"],
                "stores": stores,
                "next_step": "a damaged index can still be read in part with table.table_query on its tables"}
    out = {
        "success": True,
        "export_dir": export_dir,
        "stores": stores,
        "artifact_paths": [s["path"] for s in stores if "path" in s],
        "note": ("each file is tab-separated with a header line, one row per indexed item; table.table_query "
                 "reads it (where=['System.ItemPathDisplay~<pattern>']). Times are UTC, except a property "
                 "named Local... (System.ActivityHistory.LocalStartTime): the device's local clock, written "
                 "without a zone marker, its zone not recorded. An 8-byte count that is no time (System.Size, "
                 "TotalEditingTime) is a number; a value with no decoding is 0x-hex. A store with "
                 "\"partial\": true ended at a damaged page: its file holds the rows read before it."),
    }
    if error:
        out["error"] = error
    return out


def thumbnail_id_map(store_path: str, copy_dir: str | None = None) -> tuple[dict[bytes, tuple[str, str]], str]:
    """({8 thumbnail-id bytes: (System.ItemPathDisplay, System.DateModified)},
    error) from a search index: the SQLite Windows.db (every store) or the
    ESE Windows.edb (SystemIndex_PropertyStore, or SystemIndex_0A of older
    Windows, through pyesedb; columns found by their System_* name suffix).
    Every item that carries a thumbnail id is kept, whatever its kind."""
    from core.input_kind import _ESE_MAGIC, _head8, is_sqlite
    try:
        if _head8(store_path)[4:8] == _ESE_MAGIC:
            return _ese_id_map(store_path)
        if is_sqlite(store_path):
            return _sqlite_id_map(store_path, copy_dir)
    except Exception as e:  # noqa: BLE001 - the map is an addition to the pictures, never their precondition
        return {}, f"the search index could not be read: {type(e).__name__}: {e}"[:300]
    return {}, f"{store_path!r} is neither an ESE nor a SQLite search index"


_ID_NAMES = ("system.thumbnailcacheid", "system.itempathdisplay", "system.datemodified")


def _sqlite_id_map(path: str, copy_dir: str | None) -> tuple[dict, str]:
    found: dict[bytes, tuple[str, str]] = {}
    with _sqlite_open(path, copy_dir=copy_dir) as con:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        stores = search_index_stores(tables)
        errors = []
        for store in stores:
            try:
                meta = _store_metadata(con, tables, store)
                ids = {n.casefold(): (cid, vt, st, n) for cid, (n, vt, st) in meta.items()}
                if _ID_NAMES[0] not in ids:
                    continue
                tc, ip, dm = (ids.get(n, (-1, None, None, n)) for n in _ID_NAMES)
                s = _ident(store)
                for key, item, moment in con.execute(
                        f"SELECT t.Value, p.Value, d.Value FROM {s} t "
                        f"LEFT JOIN {s} p ON p.WorkId = t.WorkId AND p.ColumnId = ? "
                        f"LEFT JOIN {s} d ON d.WorkId = t.WorkId AND d.ColumnId = ? "
                        "WHERE t.ColumnId = ?", (ip[0], dm[0], tc[0])):
                    if isinstance(key, bytes) and len(key) == 8:
                        found[key] = (str(_sqlite_cell(item) or ""),
                                      str(decode_value(moment, dm[1], dm[2], dm[3])))
            except sqlite3.Error as e:
                # A damaged page ends this store's scan: the ids read so far
                # and the other stores still map.
                errors.append(f"{store}: {type(e).__name__}: {e}"[:200])
    if not stores:
        return {}, "the SQLite file holds no search-index property store"
    return found, ("the index was read in part (" + "; ".join(errors) + ")" if errors else "")


def _ese_id_map(path: str) -> tuple[dict, str]:
    try:
        import pyesedb
    except ImportError:
        return {}, ("pyesedb is not installed (pip install libesedb-python, or re-run ./install.sh): a "
                    "Windows.edb cannot be read for the map")
    db = pyesedb.file()
    db.open(path)
    try:
        table = db.get_table_by_name("SystemIndex_PropertyStore") or db.get_table_by_name("SystemIndex_0A")
        if table is None:
            return {}, "the ESE file holds no SystemIndex_PropertyStore (nor SystemIndex_0A) table"
        col = {}
        for i in range(table.get_number_of_columns()):
            name = table.get_column(i).get_name() or ""
            for suffix in ("System_ThumbnailCacheId", "System_ItemPathDisplay", "System_DateModified"):
                if name.endswith(suffix):
                    col[suffix] = i
        if "System_ThumbnailCacheId" not in col:
            return {}, "the index table has no System_ThumbnailCacheId column"
        found: dict[bytes, tuple[str, str]] = {}
        skipped = 0
        for r in range(table.get_number_of_records()):
            try:
                record = table.get_record(r)
                key = record.get_value_data(col["System_ThumbnailCacheId"])
            except (OSError, ValueError):
                skipped += 1        # a damaged record: the other records still map
                continue
            if not key or len(key) != 8:
                continue
            item = moment = ""
            try:
                if "System_ItemPathDisplay" in col:
                    item = record.get_value_data_as_string(col["System_ItemPathDisplay"]) or ""
                if "System_DateModified" in col:
                    moment = decode_value(record.get_value_data(col["System_DateModified"]), _VT_FILETIME,
                                          _ST_BLOB8, "System.DateModified")
            except (OSError, ValueError):
                pass        # an unreadable value leaves the id mapped without it
            found[bytes(key)] = (str(item), str(moment))
        return found, (f"{skipped} index records could not be read; their entries are not mapped" if skipped
                       else "")
    finally:
        db.close()

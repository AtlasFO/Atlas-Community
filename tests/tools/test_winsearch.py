"""tools.winsearch: the SQLite Windows search index read as one row per
item with its values decoded, and the gates that send a search index to it.
Every store here is written from scratch (CORP-WS01, jane.doe, 2031)."""
from __future__ import annotations

import contextlib
import csv
import os
import shutil
import sqlite3
import struct
import uuid
from datetime import datetime, timezone

import pytest

from core.input_kind import is_search_index, refuse_non_ese, refuse_non_search_index
from tools import tabular, winsearch
from tools.winsearch import decode_value, index_export, thumbnail_id_map

EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def ft(*when) -> int:
    return int((datetime(*when, tzinfo=timezone.utc) - EPOCH).total_seconds()) * 10_000_000


def u8(n: int) -> bytes:
    return struct.pack("<Q", n)


PROPS = [(1, "System.ItemPathDisplay", 31, 11), (2, "System.DateModified", 64, 12),
         (3, "System.Document.TotalEditingTime", 21, 12), (4, "System.ThumbnailCacheId", 21, 12),
         (5, "System.Activity.ActivityId", 72, 9), (6, "System.Size", 21, 12),
         (7, "System.Search.GatherTime", 64, 12), (8, "System.Kind", 65, 13),
         (9, "System.Image.HorizontalSize", 19, 4)]
GUID = uuid.UUID("0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9")


def write_index(path, items, store="SystemIndex_1_PropertyStore", props=PROPS, con=None):
    """A Windows.db as Windows 11 lays it out (the public table definitions)."""
    own = con is None
    con = con or sqlite3.connect(path)
    con.execute(f"CREATE TABLE {store}_Metadata (Id INTEGER PRIMARY KEY, UniqueKey TEXT NOT NULL UNIQUE, "
                "Name TEXT NOT NULL, PropertyId INTEGER NOT NULL, VariantType INTEGER NOT NULL, "
                "StorageType INTEGER NOT NULL, MaxSize INTEGER, Flags INTEGER NOT NULL)")
    con.execute(f"CREATE TABLE {store} (WorkId INTEGER NOT NULL, ColumnId INTEGER NOT NULL, Value BLOB NOT NULL, "
                "PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID")
    con.executemany(f"INSERT INTO {store}_Metadata VALUES (?, ?, ?, ?, ?, ?, 0, 0)",
                    [(i, f"k{i}", n, i, vt, st) for i, n, vt, st in props])
    con.executemany(f"INSERT INTO {store} VALUES (?, ?, ?)",
                    [(w, c, v) for w, values in items.items() for c, v in values.items()])
    con.commit()
    if own:
        con.close()
    return str(path)


ITEMS = {
    101: {1: r"C:\Users\jane.doe\Pictures\plan.png", 2: u8(ft(2031, 3, 1, 8, 0, 0)), 3: u8(600 * 10_000_000),
          4: bytes.fromhex("a1b2c3d4e5f60718"), 5: GUID.bytes_le, 6: u8(4096), 7: u8(ft(2031, 3, 2)),
          8: "picture".encode("utf-16-le"), 9: 640},
    102: {1: r"C:\Users\jane.doe\Documents\notes.txt", 2: u8(0)},
}


# -- decoding ------------------------------------------------------------------

def test_a_filetime_is_an_iso_utc_time_zero_is_empty_and_out_of_range_is_the_integer():
    assert decode_value(u8(ft(2031, 3, 1, 8, 0, 0)), 64, 12, "System.DateModified") == "2031-03-01T08:00:00Z"
    assert decode_value(u8(0), 64, 12, "System.DateModified") == ""
    assert decode_value(u8(2 ** 64 - 1), 64, 12, "System.DateModified") == 2 ** 64 - 1


def test_an_eight_byte_count_is_a_time_only_when_named_so_and_after_1980():
    assert decode_value(u8(600 * 10_000_000), 21, 12, "System.Document.TotalEditingTime") == 6_000_000_000
    assert decode_value(u8(4096), 21, 12, "System.Size") == 4096
    assert decode_value(u8(ft(2031, 3, 1)), 21, 12, "System.ActivityHistory.StartTime") == "2031-03-01T00:00:00Z"
    assert decode_value(u8(ft(1980, 1, 1)), 21, 12, "System.DateImported") == "1980-01-01T00:00:00Z"
    before = ft(1979, 12, 31, 23, 59, 59)
    assert decode_value(u8(before), 21, 12, "System.DateImported") == before
    assert decode_value(u8(ft(2031, 3, 1)), None, 12, "System.DateAccessed") == "2031-03-01T00:00:00Z"  # no VT column


def test_a_guid_text_numbers_and_everything_else():
    assert decode_value(GUID.bytes_le, 72, 9, "System.Activity.ActivityId") == "{" + str(GUID).upper() + "}"
    assert decode_value(GUID.bytes_le[:15], 72, 9, "x") == "0x" + GUID.bytes_le[:15].hex()
    assert decode_value(b"\x01\x02\x03", 21, 12, "System.Size") == "0x010203"          # an 8-byte type, 3 bytes
    assert decode_value("C:\\a\x01b", 31, 11, "System.ItemPathDisplay") == "C:\\a\\x01b"
    assert decode_value("plan".encode("utf-16-le"), 31, 11, "System.ItemName") == "0x" + "plan".encode(
        "utf-16-le").hex()                                                                  # text kept as a blob
    assert decode_value(b"\x02\x00\x00\x00ab", 0x101F, 13, "System.Keywords") == "0x0200000061" + "62"  # a vector
    assert decode_value(640, 19, 4, "System.Image.HorizontalSize") == 640
    assert decode_value(0.5, 5, 7, "x") == 0.5
    assert decode_value(None, 31, 11, "x") == ""
    assert decode_value("link\x00program".encode("utf-16-le"), 65, 13, "System.Kind") == "link; program"
    digest = bytes.fromhex("1434983b2942883883d50abe47ed5d19")
    assert decode_value(digest, 65, 13, "InvertedOnlyMD5") == "0x" + digest.hex()


# -- the export ----------------------------------------------------------------

def _rows(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def test_one_row_per_item_with_its_properties_named_and_decoded(tmp_path):
    db = write_index(tmp_path / "Windows.db", ITEMS)
    out = index_export(db, str(tmp_path / "out"))
    assert out["success"] and len(out["stores"]) == 1
    store = out["stores"][0]
    assert store["items"] == 2 and store["properties"] == 9 and out["artifact_paths"] == [store["path"]]
    rows = {r["WorkId"]: r for r in _rows(store["path"])}
    a, b = rows["101"], rows["102"]
    assert a["System.ItemPathDisplay"] == r"C:\Users\jane.doe\Pictures\plan.png"
    assert a["System.DateModified"] == "2031-03-01T08:00:00Z" and b["System.DateModified"] == ""
    assert a["System.Document.TotalEditingTime"] == "6000000000"
    assert a["System.Activity.ActivityId"] == "{" + str(GUID).upper() + "}"
    assert a["System.Kind"] == "picture" and a["System.Image.HorizontalSize"] == "640"
    assert b["System.Size"] == ""


def test_every_store_with_its_metadata_gets_its_own_file(tmp_path):
    db = tmp_path / "Windows.db"
    con = sqlite3.connect(db)
    write_index(db, ITEMS, con=con)
    write_index(db, {7: {1: r"C:\Users\jane.doe\Desktop\b.txt"}}, store="SystemIndex_2_PropertyStore", con=con)
    con.execute("CREATE TABLE SystemIndex_3_PropertyStore (WorkId, ColumnId, Value)")      # no _Metadata: no store
    con.commit()
    con.close()
    out = index_export(str(db), str(tmp_path / "out"))
    assert [s["store"] for s in out["stores"]] == ["SystemIndex_1_PropertyStore", "SystemIndex_2_PropertyStore"]
    assert _rows(out["stores"][1]["path"])[0]["System.ItemPathDisplay"].endswith("b.txt")


def _live_copy(tmp_path, build) -> str:
    """A store and its non-empty -wal, copied while the writer still holds
    them (the state a live collection takes)."""
    src = tmp_path / "live" / "Windows.db"
    src.parent.mkdir()
    con = sqlite3.connect(src)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    build(con)
    dst = tmp_path / "collected"
    dst.mkdir()
    shutil.copyfile(src, dst / "Windows.db")
    shutil.copyfile(str(src) + "-wal", dst / "Windows.db-wal")
    con.close()
    return str(dst / "Windows.db")


def test_rows_in_the_write_ahead_log_are_read_and_the_copy_lands_under_output_dir(tmp_path, monkeypatch):
    def build(con):
        write_index(None, {101: ITEMS[101]}, con=con)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")             # the schema and item 101 in the main file
        con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (103, 1, 'C:\\Users\\jane.doe\\late.txt')")
        con.commit()                                                 # item 103 only in the -wal
    db = _live_copy(tmp_path, build)
    parents = []
    real = tabular._wal_copy
    monkeypatch.setattr(tabular, "_wal_copy", lambda path, parent=None: parents.append(parent) or real(path, parent))
    out_dir = tmp_path / "out"
    out = index_export(db, str(out_dir))
    assert {r["WorkId"] for r in _rows(out["stores"][0]["path"])} == {"101", "103"}
    assert parents == [out["export_dir"]] and str(out_dir) in parents[0]
    assert not [p for p in os.listdir(out["export_dir"]) if p.startswith("atlas-sqlite-")]


def test_a_shared_reader_keeps_the_cached_copy_under_the_temp_folder(tmp_path, monkeypatch):
    def build(con):
        con.execute("CREATE TABLE t (a)")
        con.execute("INSERT INTO t VALUES (1)")
        con.commit()
    db = _live_copy(tmp_path, build)
    parents = []
    real = tabular._wal_copy
    monkeypatch.setattr(tabular, "_wal_copy", lambda path, parent=None: parents.append(parent) or real(path, parent))
    tabular._sqlite_wal_view.cache_clear()
    with tabular._sqlite_open(db) as con:
        assert con.execute("SELECT a FROM t").fetchall() == [(1,)]
    assert parents == [None]


def test_the_main_file_alone_decides_whether_it_is_a_search_index(tmp_path):
    db = _live_copy(tmp_path, lambda con: write_index(None, ITEMS, con=con))
    assert not is_search_index(db)                        # its tables exist only in the -wal
    assert refuse_non_search_index(db)["use_instead"] == "table.table_schema"
    assert is_search_index(write_index(tmp_path / "Windows.db", ITEMS))


# -- the gates -----------------------------------------------------------------

def test_the_reader_refuses_what_is_no_sqlite_search_index(tmp_path):
    ese = tmp_path / "Windows.edb"
    ese.write_bytes(b"\x00" * 4 + b"\xef\xcd\xab\x89" + b"\x00" * 64)
    assert refuse_non_search_index(str(ese))["use_instead"] == "ese.esedb_export"
    other = tmp_path / "app.db"
    con = sqlite3.connect(other)
    con.execute("CREATE TABLE accounts (name)")
    con.commit()
    con.close()
    refusal = index_export(str(other), str(tmp_path / "out"))
    assert refusal["success"] is False and "accounts" in refusal["error"]
    assert refusal["use_instead"] == "table.table_schema"
    assert refuse_non_search_index(str(tmp_path / "nowhere.db"))["failure_class"] == "missing_input"


def test_the_ese_reader_and_the_table_schema_send_a_search_index_here(tmp_path):
    db = write_index(tmp_path / "Windows.db", ITEMS)
    refusal = refuse_non_ese(db)
    assert refusal["use_instead"] == "winsearch.index_export" and "winsearch.index_export" in refusal["error"]
    schema = tabular.table_schema(db)
    assert schema["success"] and schema["use_instead"] == "winsearch.index_export"
    assert "winsearch.index_export" in schema["hint"] and "table_query(path" not in schema["hint"]
    plain = tmp_path / "app.db"
    con = sqlite3.connect(plain)
    con.execute("CREATE TABLE accounts (name)")
    con.commit()
    con.close()
    assert "use_instead" not in tabular.table_schema(str(plain))
    assert refuse_non_ese(str(plain))["use_instead"] == "table.table_schema"


# -- the thumbnail-id map ------------------------------------------------------

def test_the_map_holds_every_item_with_a_thumbnail_id(tmp_path):
    db = write_index(tmp_path / "Windows.db", {**ITEMS, 104: {4: bytes.fromhex("0102030405060708"), 8: "folder".encode(
        "utf-16-le")}})
    found, error = thumbnail_id_map(db)
    assert error == ""
    assert found[bytes.fromhex("a1b2c3d4e5f60718")] == (r"C:\Users\jane.doe\Pictures\plan.png",
                                                        "2031-03-01T08:00:00Z")
    assert found[bytes.fromhex("0102030405060708")] == ("", "")            # no kind filter, no path stored
    assert thumbnail_id_map(str(tmp_path / "Windows.db"))[0] == found
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"\x00" * 64)
    assert thumbnail_id_map(str(plain))[1]


class _Record:
    def __init__(self, values):
        self.values = values

    def get_value_data(self, i):
        return self.values.get(i)

    def get_value_data_as_string(self, i):
        return self.values.get(i)


class _Table:
    NAMES = ("WorkID", "4678-System_ThumbnailCacheId", "4447-System_ItemPathDisplay", "15F-System_DateModified")

    def __init__(self, records):
        self.records = records

    def get_number_of_columns(self):
        return len(self.NAMES)

    def get_column(self, i):
        return type("C", (), {"get_name": lambda _s, n=self.NAMES[i]: n})()

    def get_number_of_records(self):
        return len(self.records)

    def get_record(self, i):
        return _Record(self.records[i])


def test_an_ese_index_is_read_through_pyesedb_by_the_column_suffixes(tmp_path, monkeypatch):
    import sys
    import types
    table = _Table([{1: bytes.fromhex("a1b2c3d4e5f60718"), 2: r"C:\Users\jane.doe\Pictures\plan.png",
                     3: u8(ft(2031, 3, 1, 8, 0, 0))}, {1: None, 2: r"C:\Users"}, {1: b"\x01\x02"}])

    class _File:
        def open(self, path):
            self.path = path

        def get_table_by_name(self, name):
            return table if name == "SystemIndex_PropertyStore" else None

        def close(self):
            pass
    monkeypatch.setitem(sys.modules, "pyesedb", types.SimpleNamespace(file=_File))
    edb = tmp_path / "Windows.edb"
    edb.write_bytes(b"\x00" * 4 + b"\xef\xcd\xab\x89" + b"\x00" * 64)
    found, error = thumbnail_id_map(str(edb))
    assert error == "" and found == {bytes.fromhex("a1b2c3d4e5f60718"): (r"C:\Users\jane.doe\Pictures\plan.png",
                                                                         "2031-03-01T08:00:00Z")}
    monkeypatch.setitem(sys.modules, "pyesedb", None)                     # not installed
    found, error = thumbnail_id_map(str(edb))
    assert found == {} and "libesedb-python" in error


@pytest.mark.parametrize("name", ["Windows.db", "windows.db"])
def test_the_reader_declares_the_index_name(name):
    from tools.tool_capabilities import readers_by_input_name
    assert "winsearch.index_export" in readers_by_input_name(name)


def test_the_schema_names_the_reader_before_its_sheets(tmp_path):
    keys = list(tabular.table_schema(write_index(tmp_path / "Windows.db", ITEMS)))
    assert keys.index("use_instead") < keys.index("sheets") and keys.index("hint") < keys.index("sheets")


def test_a_local_clock_has_no_zone_marker_and_an_all_nul_blob_is_present_as_hex(tmp_path):
    t = u8(ft(2031, 3, 1, 8, 0, 0))
    assert decode_value(t, 21, 12, "System.ActivityHistory.LocalStartTime") == "2031-03-01T08:00:00"
    assert decode_value(t, 64, 12, "System.ActivityHistory.LocalEndTime") == "2031-03-01T08:00:00"
    assert decode_value(t, 21, 12, "System.ActivityHistory.StartTime") == "2031-03-01T08:00:00Z"
    assert decode_value(t, 64, 12, "System.LocalizedDate") == "2031-03-01T08:00:00Z"
    assert decode_value(b"\x00" * 8, 65, 13, "System.Kind") == "0x" + "00" * 8
    assert decode_value("a".encode("utf-16-le") + b"\x00\x00", 65, 13, "System.Kind") == "a"
    note = index_export(write_index(tmp_path / "Windows.db", ITEMS), str(tmp_path / "out"))["note"]
    assert "Local" in note and "without a zone marker" in note


def test_two_hosts_indexes_into_one_output_dir_keep_their_own_files(tmp_path):
    hosts = ("CORP-WS01", "CORP-WS02")
    for host in hosts:
        (tmp_path / host).mkdir()
    dbs = [write_index(tmp_path / host / "Windows.db", {1: {1: rf"C:\Users\jane.doe\{host}.txt"}}) for host in hosts]
    outs = [index_export(db, str(tmp_path / "out")) for db in dbs]
    assert outs[0]["export_dir"] != outs[1]["export_dir"]
    for out, host in zip(outs, hosts):
        assert _rows(out["stores"][0]["path"])[0]["System.ItemPathDisplay"].endswith(f"{host}.txt")


class _DamagedCon:
    """A connection whose queries fail as a damaged page fails them: a query
    containing a rule's two texts raises after that many rows."""

    def __init__(self, con, rules):
        self.con, self.rules = con, rules

    def execute(self, sql, *args):
        for (table, marker), after in self.rules.items():
            if f'"{table}"' in sql and marker in sql:
                if not after:
                    raise sqlite3.DatabaseError("database disk image is malformed")
                rows = self.con.execute(sql, *args)

                def failing(rows=rows, after=after):
                    for _ in range(after):
                        yield next(rows)
                    raise sqlite3.DatabaseError("database disk image is malformed")
                return failing()
        return self.con.execute(sql, *args)


def _damaged(monkeypatch, rules):
    real = winsearch._sqlite_open

    @contextlib.contextmanager
    def opened(path, **kw):
        with real(path, **kw) as con:
            yield _DamagedCon(con, rules)
    monkeypatch.setattr(winsearch, "_sqlite_open", opened)


def test_a_damaged_store_keeps_its_rows_and_the_other_stores_still_export(tmp_path, monkeypatch):
    db = tmp_path / "Windows.db"
    con = sqlite3.connect(db)
    for n in (1, 2, 3):
        write_index(db, ITEMS, store=f"SystemIndex_{n}_PropertyStore", con=con)
    con.close()
    _damaged(monkeypatch, {("SystemIndex_1_PropertyStore", "ORDER BY"): 3,
                           ("SystemIndex_3_PropertyStore_Metadata", "LIMIT 0"): 0})
    out = index_export(str(db), str(tmp_path / "out"))
    one, two, three = out["stores"]
    assert out["success"] and one["partial"] and "malformed" in one["error"] and one["items"] == 1
    assert _rows(one["path"])[0]["System.ItemPathDisplay"].endswith("plan.png")
    assert two["items"] == 2 and "error" not in two
    assert three["items"] == 0 and "malformed" in three["error"] and "path" not in three
    assert out["artifact_paths"] == [one["path"], two["path"]]
    _damaged(monkeypatch, {(f"SystemIndex_{n}_PropertyStore_Metadata", "LIMIT 0"): 0 for n in (1, 2, 3)})
    out = index_export(str(db), str(tmp_path / "out"))
    assert not out["success"] and "every store failed" in out["error"]


def test_a_damaged_page_keeps_the_ids_the_map_read_before_it(tmp_path, monkeypatch):
    db = write_index(tmp_path / "Windows.db", {**ITEMS, 104: {4: bytes.fromhex("0102030405060708")}})
    _damaged(monkeypatch, {("SystemIndex_1_PropertyStore", "WHERE t.ColumnId"): 1})
    found, error = thumbnail_id_map(db)
    assert len(found) == 1 and "read in part" in error and "malformed" in error


def test_a_damaged_ese_record_is_skipped_and_counted(tmp_path, monkeypatch):
    import sys
    import types

    class _Damaged(_Table):
        def get_record(self, i):
            if i == 0:
                raise OSError("pyesedb_record: unable to retrieve record: 0")
            return super().get_record(i)
    table = _Damaged([{}, {1: bytes.fromhex("a1b2c3d4e5f60718"), 2: r"C:\Users\jane.doe\Pictures\plan.png"}])

    class _File:
        def open(self, path):
            pass

        def get_table_by_name(self, name):
            return table if name == "SystemIndex_PropertyStore" else None

        def close(self):
            pass
    monkeypatch.setitem(sys.modules, "pyesedb", types.SimpleNamespace(file=_File))
    edb = tmp_path / "Windows.edb"
    edb.write_bytes(b"\x00" * 4 + b"\xef\xcd\xab\x89" + b"\x00" * 64)
    found, error = thumbnail_id_map(str(edb))
    assert list(found) == [bytes.fromhex("a1b2c3d4e5f60718")] and error.startswith("1 index records")

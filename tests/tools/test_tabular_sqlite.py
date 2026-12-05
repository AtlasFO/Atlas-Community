"""The table tools read a SQLite database as they read a workbook: its
tables are its sheets. Read-only (a store in a read-only folder, its
write-ahead log beside it), by the file's header whatever it is named.
Invented fixtures only (CORP-WS01, jane.doe, example.com, 203.0.113.x,
dates in 2031); every store is built here with the stdlib."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3

import pytest

from tools.tabular import table_grep, table_pivot, table_query, table_schema


def _fn(tool):
    return getattr(tool, "fn", tool)


schema, query, grep, pivot = _fn(table_schema), _fn(table_query), _fn(table_grep), _fn(table_pivot)

ACCOUNTS = [("jane.doe", "CORP-WS01"), ("svc.backup", "CORP-DC01")]
# (account, timestamp, src): one row inside 2031, one with an empty time
# cell, one whose time is a number no reader converts (an 18-digit FILETIME
# tick count; a Unix time count is read, see the window test below).
EVENTS = [("jane.doe", "2031-03-04 10:00:00", "203.0.113.5"),
          ("jane.doe", "", "203.0.113.6"),
          ("svc.backup", "136000000000000000", "203.0.113.5")]


def _store(path, accounts=ACCOUNTS, events=EVENTS):
    """accounts (no time column), events (a time column) and an empty notes."""
    con = sqlite3.connect(path)
    con.execute("create table accounts(id integer primary key, name text, host text)")
    con.execute("create table events(id integer primary key, account text, timestamp text, src text)")
    con.execute("create table notes(title text, body text)")
    con.executemany("insert into accounts(name, host) values (?, ?)", accounts)
    con.executemany("insert into events(account, timestamp, src) values (?, ?, ?)", events)
    con.commit()
    con.close()
    return str(path)


@pytest.fixture
def store(tmp_path):
    return _store(tmp_path / "Store")           # no extension: the header says what it is


# ── the reader ───────────────────────────────────────────────────────────────

def test_a_store_is_read_like_a_workbook_its_tables_are_its_sheets(store):
    s = schema(store)
    assert s["success"] is True and s["format"] == "sqlite" and list(s["sheets"]) == ["accounts", "events", "notes"]
    assert s["sheets"]["notes"] == {"columns": ["title", "body"], "rows": 0, "examples": {}}   # an empty table
    assert s["sheets"]["events"]["rows"] == 3 and s["sheets"]["accounts"]["examples"]["name"] == "jane.doe"
    r = query(store, sheet="accounts", where=["name=jane.doe"])
    assert r["matched_rows"] == 1 and r["rows"][0]["_sheet"] == "accounts" and r["rows"][0]["host"] == "CORP-WS01"
    assert query(store, sheet="ACCOUNTS", where=["name=jane.doe"])["matched_rows"] == 1    # SQLite's own name rule
    g = grep(store, r"jane\.doe")                                     # no sheet: every table
    assert g["matched_rows"] == 3 and {h["_sheet"] for h in g["hits"]} == {"accounts", "events"}
    p = pivot(store, ["src"], sheet="events")
    assert p["groups"][0] == {"src": "203.0.113.5", "count": 2} and p["distinct_groups"] == 2
    every = query(store)                                              # no column named: every table, each row placed
    assert every["matched_rows"] == 5 and {r["_sheet"] for r in every["rows"]} == {"accounts", "events"}


def test_a_column_one_table_holds_binds_the_call_to_it_and_the_result_says_so(store):
    r = query(store, where=["name=jane.doe"])
    assert r["success"] is True and r["matched_rows"] == 1 and r["sheet"] == "accounts"
    assert "'accounts' is the one table" in r["sheet_bound"] and r["rows"][0]["_sheet"] == "accounts"
    p = pivot(store, ["src"])                                         # src: events alone
    assert p["sheet"] == "events" and p["groups"][0] == {"src": "203.0.113.5", "count": 2}
    assert "sheet_bound" not in query(store, sheet="accounts", where=["name=jane.doe"])
    empty = query(store, sheet="", where=["name=jane.doe"])           # an empty sheet names none
    assert empty["sheet"] == "accounts" and "sheet_bound" in empty
    assert "sheet_bound" in pivot(store, ["src"], sheet="")


def test_a_column_of_several_tables_needs_the_table_and_the_refusal_names_them(store):
    from tools.tabular import _pending_schema_bind
    r = query(store, where=["id=1"])                                  # accounts.id and events.id
    assert r["success"] is False and r["gate"] == "table_required"
    assert r["tables_with_columns"] == {"id": ["accounts", "events"]} and "['accounts', 'events']" in r["error"]
    assert "sheet=" in r["error"] and "table.table_schema" in r["error"]
    assert _pending_schema_bind(store) is None                        # no latch
    assert query(store, sheet="accounts", where=["id=1"])["matched_rows"] == 1
    # columns no one table holds together: each with its tables
    split = query(store, where=["name=jane.doe"], columns=["src"])
    assert split["gate"] == "table_required" and "No one table holds all" in split["error"]
    assert split["tables_with_columns"] == {"name": ["accounts"], "src": ["events"]}


def test_sqlites_own_tables_neither_bind_nor_make_a_store_of_several(tmp_path):
    p = tmp_path / "app.db"
    con = sqlite3.connect(p)
    con.execute("create table logins(id integer primary key autoincrement, name text, ts text)")
    con.executemany("insert into logins(name, ts) values (?, ?)", [("jane.doe", "2031-03-04 10:00:00"),
                                                                   ("svc.backup", "2031-03-04 11:00:00")])
    con.commit()
    con.close()
    assert list(schema(str(p))["sheets"]) == ["logins", "sqlite_sequence"]   # listed, readable by sheet
    r = query(str(p), where=["name=jane.doe"])                        # sqlite_sequence has a name column too
    assert r["success"] is True and r["matched_rows"] == 1 and r["sheet"] == "logins"
    assert query(str(p), sheet="sqlite_sequence", where=["name=logins"])["matched_rows"] == 1
    con = sqlite3.connect(p)                                          # an application's metadata table
    con.execute("create table meta(key text, value text)")
    con.execute("insert into meta values ('locale', 'en_US')")
    con.commit()
    con.close()
    bound = query(str(p), where=["name=jane.doe"], columns=["ts"])
    assert bound["matched_rows"] == 1 and bound["sheet"] == "logins" and "sheet_bound" in bound


def test_a_sheet_the_file_does_not_hold_is_a_gate_refusal_and_no_failed_read(store, tmp_path):
    from core.coverage_ledger import failed_read_attempt
    from core.middleware import _app_level_failure
    unknown = query(store, sheet="logons", where=["name=jane.doe"])
    assert unknown["success"] is False and unknown["gate"] == "unknown_sheet"
    assert unknown["sheets"] == ["accounts", "events", "notes"] and "table.table_schema" in unknown["error"]
    for other in (pivot(store, ["src"], sheet="logons"), grep(store, "jane", sheet="logons")):
        assert other["gate"] == "unknown_sheet"
    msg, failure_class = _app_level_failure(unknown)
    assert failure_class == "gate_refusal"
    assert failed_read_attempt({"success": False, "failure_class": failure_class, "stderr": msg}) is False
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.Workbook()
    wb.active.title = "Logons"
    wb.active.append(["account", "host"])
    wb.active.append(["jane.doe", "CORP-WS01"])
    book = tmp_path / "report.xlsx"
    wb.save(book)
    r = query(str(book), sheet="Logins")
    assert r["gate"] == "unknown_sheet" and r["sheets"] == ["Logons"] and "no sheet named" in r["error"]
    assert query(str(book), sheet="logons", where=["account=jane.doe"])["matched_rows"] == 1


def test_a_store_of_one_table_needs_no_sheet(tmp_path):
    p = tmp_path / "one.sqlite"
    con = sqlite3.connect(p)
    con.execute("create table accounts(name text, host text)")
    con.executemany("insert into accounts values (?, ?)", ACCOUNTS)
    con.commit()
    con.close()
    r = query(str(p), where=["host=CORP-DC01"])
    assert r["success"] is True and r["matched_rows"] == 1 and r["rows"][0]["name"] == "svc.backup"


def test_a_column_the_named_table_lacks_is_answered_with_the_tables_that_hold_it(store):
    r = query(store, sheet="accounts", where=["timestamp~2031"])
    assert r["gate"] == "schema_columns_absent" and r["tables_with_columns"] == {"timestamp": ["events"]}
    assert "timestamp is in ['events']" in r["error"] and "as sheet" in r["error"]
    assert "different file" not in r["error"] and r["schema_columns"] == ["id", "name", "host"]
    # The holder's columns are in the refusal, so the next call needs no schema read.
    assert r["holder_columns"] == {"events": ["id", "account", "timestamp", "src"]}
    assert "events holds ['id', 'account', 'timestamp', 'src']" in r["error"]
    assert "table_schema" not in r["error"] + r["hint"]
    nowhere = query(store, sheet="accounts", where=["logon_type=3"])
    assert nowhere["tables_with_columns"] == {"logon_type": []} and "No other table" in nowhere["error"]
    assert "holder_columns" not in nowhere
    assert query(store, sheet="events", where=["timestamp~2031"])["matched_rows"] == 1


def test_a_column_many_tables_hold_lists_three_and_names_the_rest(tmp_path):
    p = tmp_path / "wide.sqlite"
    con = sqlite3.connect(p)
    con.execute("create table hosts(name text)")
    for t in ("t1", "t2", "t3", "t4"):
        con.execute(f"create table {t}(host text, seen text)")
    con.commit()
    con.close()
    r = pivot(str(p), sheet="hosts", group_by=["seen"])
    assert r["tables_with_columns"] == {"seen": ["t1", "t2", "t3", "t4"]}
    assert list(r["holder_columns"]) == ["t1", "t2", "t3"] and r["holder_columns"]["t1"] == ["host", "seen"]
    assert "table.table_schema lists the columns of the others" in r["error"]
    assert "table.table_schema lists every table" in r["hint"]


def test_a_holder_wider_than_the_list_says_it_is_cut_and_points_at_the_schema(tmp_path):
    p = tmp_path / "msgs.sqlite"
    con = sqlite3.connect(p)
    con.execute("create table chats(name text)")
    con.execute("create table messages({})".format(", ".join([f"c{i} text" for i in range(1, 45)] + ["sent text"])))
    con.commit()
    con.close()
    r = query(str(p), sheet="chats", where=["sent~2031"])
    assert r["tables_with_columns"] == {"sent": ["messages"]} and len(r["holder_columns"]["messages"]) == 40
    assert "sent" not in r["holder_columns"]["messages"]
    assert "(first 40 of 45); table.table_schema lists every column." in r["error"]
    assert "table.table_schema lists every table" in r["hint"] and "holder_columns" not in r["hint"]


def test_the_header_decides_not_the_name(tmp_path):
    named = _store(tmp_path / "x.dat")                                # an extension the table tools refuse
    assert schema(named)["format"] == "sqlite" and query(named, sheet="events")["matched_rows"] == 3
    stub = tmp_path / "Stub"
    stub.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)          # the header and nothing behind it
    r = schema(str(stub))
    assert r["success"] is False and r.get("gate") != "wrong_input_kind" and "database" in r["error"].lower()
    hive = tmp_path / "SYSTEM.dat"
    hive.write_bytes(b"regf" + b"\x00" * 200)
    refused = schema(str(hive))                                       # no table of any kind: still refused
    assert refused["gate"] == "wrong_input_kind" and "tabular export" in refused["error"]
    assert "SQLite database" in refused["error"] and "ez.sqlecmd" not in refused["error"]


# ── the write-ahead log, and nothing written beside the evidence ────────────

def _wal_store(folder):
    """A store whose main file holds two rows and whose -wal holds five more
    (committed, never checkpointed), copied while the writer still has it."""
    src = folder.parent / "writer.db"
    con = sqlite3.connect(src)
    con.execute("pragma journal_mode=wal")
    con.execute("pragma wal_autocheckpoint=0")
    con.execute("create table accounts(name text)")
    con.executemany("insert into accounts values (?)", [("jane.doe",), ("svc.backup",)])
    con.commit()
    con.execute("pragma wal_checkpoint(TRUNCATE)")
    con.executemany("insert into accounts values (?)", [(f"user{i}",) for i in range(5)])
    con.commit()
    folder.mkdir()
    shutil.copyfile(src, folder / "Store")
    shutil.copyfile(str(src) + "-wal", folder / "Store-wal")
    con.close()
    return folder / "Store"


def test_rows_only_in_the_wal_are_read_and_a_read_only_folder_is_left_as_it_was(tmp_path):
    folder = tmp_path / "evidence"
    store = _wal_store(folder)
    assert os.path.getsize(str(store) + "-wal") > 0
    try:
        for name in os.listdir(folder):
            os.chmod(folder / name, 0o444)
        os.chmod(folder, 0o555)
        before = {name: os.stat(folder / name).st_mtime_ns for name in os.listdir(folder)}
        r = query(str(store), limit=50)
        assert r["success"] is True and r["matched_rows"] == 7, r
        assert {row["name"] for row in r["rows"]} >= {"jane.doe", "user0", "user4"}
        assert schema(str(store))["sheets"]["accounts"]["rows"] == 7
        # nothing created, nothing touched: the same names with the same times (also as root)
        assert {name: os.stat(folder / name).st_mtime_ns for name in os.listdir(folder)} == before
        assert sorted(before) == ["Store", "Store-wal"]
    finally:
        os.chmod(folder, 0o755)
        for name in os.listdir(folder):
            os.chmod(folder / name, 0o644)
    os.remove(str(store) + "-wal")                                    # the main file alone: its own rows
    alone = query(str(store), limit=50)
    assert alone["matched_rows"] == 2 and sorted(os.listdir(folder)) == ["Store"]


# ── cells ────────────────────────────────────────────────────────────────────

@pytest.fixture
def blobs(tmp_path):
    p = tmp_path / "analysis" / "cells.db"
    p.parent.mkdir()
    con = sqlite3.connect(p)
    con.execute("create table cells(label text, body blob)")
    con.execute("insert into cells values ('json', ?)", ('{"u": "https://example.com/a"}'.encode(),))
    con.execute("insert into cells values ('binary', ?)", (b"\x00\xff\x10ab",))
    con.execute("insert into cells values (cast(x'ff41' as text), ?)", (b"plain",))
    con.commit()
    con.close()
    return str(p)


def test_a_text_blob_reads_as_text_and_a_binary_one_escaped(blobs):
    rows = {r["label"]: r["body"] for r in query(blobs)["rows"]}
    assert rows["json"] == '{"u": "https://example.com/a"}'
    assert rows["binary"] == "\\x00\\xff\\x10ab"                      # no raw control byte, no undecodable byte
    assert rows["\\xffA"] == "plain"                                  # TEXT that is not UTF-8 does not raise
    assert grep(blobs, r"example\.com")["matched_rows"] == 1


def test_a_spill_of_binary_cells_is_a_table_the_tools_read_back(blobs, tmp_path):
    out = tmp_path / "analysis" / "cells.csv"
    r = query(blobs, output_csv=str(out))
    assert r["output_csv"] == str(out) and b"\x00" not in out.read_bytes()
    back = schema(str(out))
    assert back["success"] is True and back["sheets"]["-"]["rows"] == 3, back


def test_a_virtual_table_is_left_out_and_its_content_table_stays(tmp_path):
    p = tmp_path / "search.db"
    con = sqlite3.connect(p)
    try:
        con.execute("create virtual table ft using fts5(body)")
    except sqlite3.OperationalError:
        pytest.skip("this SQLite build has no fts5")
    con.execute("insert into ft values ('logon from 203.0.113.5')")
    con.commit()
    con.close()
    sheets = schema(str(p))["sheets"]
    assert "ft" not in sheets and sheets["ft_content"]["rows"] == 1
    assert grep(str(p), r"203\.0\.113\.5")["matched_rows"] == 1


# ── a time window never drops a row it cannot place ──────────────────────────

def test_a_window_counts_the_rows_it_cannot_place_apart_and_a_zero_is_no_negative(store):
    r = query(store, sheet="events", where=["account~."], time_start="2031-01-01", time_end="2031-12-31")
    assert (r["matched_rows"], r["matched_rows_all"], r["untimed_rows"]) == (1, 3, 2)
    assert "neither inside it nor outside it" in r["untimed_note"]
    zero = query(store, sheet="events", where=["account~."], time_start="2032-01-01", time_end="2032-12-31")
    assert zero["matched_rows"] == 0 and zero["untimed_rows"] == 2 and zero["valid_zero"] is False
    # a table with no time column at all: every match is unplaced, never "none in the window"
    none = query(store, sheet="accounts", where=["name~."], time_start="2031-01-01")
    assert none["matched_rows"] == 0 and none["untimed_rows"] == 2 and none["valid_zero"] is False


def test_a_zero_window_over_rows_that_all_carry_a_time_is_a_negative(tmp_path):
    p = _store(tmp_path / "Timed", events=[("jane.doe", "2031-03-04 10:00:00", "203.0.113.5")])
    r = query(p, sheet="events", where=["account~."], time_start="2032-01-01")
    assert r["matched_rows"] == 0 and r["untimed_rows"] == 0 and r["valid_zero"] is True
    assert "untimed_note" not in r


def test_a_stores_unix_time_count_is_placed_by_the_window(tmp_path):
    # 1930000000 is 2031-02-27 23:06:40 UTC, 1930000000123 the same second in milliseconds.
    p = _store(tmp_path / "Epoch", events=[("jane.doe", "1930000000", "203.0.113.5"),
                                           ("svc.backup", "1930000000123", "203.0.113.6")])
    inside = query(p, sheet="events", where=["account~."], time_start="2031-02-27", time_end="2031-02-27")
    assert inside["matched_rows"] == 2 and inside["untimed_rows"] == 0
    outside = query(p, sheet="events", where=["account~."], time_start="2031-03-01")
    assert outside["matched_rows"] == 0 and outside["untimed_rows"] == 0 and outside["valid_zero"] is True


def test_a_windowed_grep_reads_each_tables_own_time_column_and_counts_the_unplaced(store):
    # accounts comes first and has no time column; events alone has one
    r = grep(store, r"jane|svc", time_start="2031-01-01", time_end="2031-12-31")
    assert r["matched_rows"] == 1 and r["hits"][0]["_sheet"] == "events" and r["hits"][0]["src"] == "203.0.113.5"
    assert r["matched_rows_all"] == 5 and r["untimed_rows"] == 4      # two accounts, an empty cell, a number


def test_a_windowed_query_of_every_table_reads_each_tables_own_time_columns(tmp_path):
    p = tmp_path / "Two"
    con = sqlite3.connect(p)
    con.execute("create table first(date text, time text, msg text)")
    con.execute("create table second(timestamp text, msg text)")
    con.execute("insert into first values ('2031-03-04', '10:00:00', 'logon jane.doe')")
    con.execute("insert into second values ('2031-03-05 11:00:00', 'logoff jane.doe')")
    con.commit()
    con.close()
    r = query(str(p), time_start="2031-03-01", time_end="2031-03-31")
    assert r["matched_rows"] == 2 and r["untimed_rows"] == 0 and {x["_sheet"] for x in r["rows"]} == {"first", "second"}


def test_the_gate_and_the_view_name_unplaced_rows_apart_from_rows_outside_the_window():
    from core.tool_result_view import _window_text
    from tools._gates.universal_from_truncated import _outside_window
    meta = {"matched_rows": 1, "matched_rows_all": 6, "untimed_rows": 3, "time_start": "2031-01-01",
            "time_end": "2031-12-31"}
    said = _outside_window(meta)
    assert "3 carry no time" in said and "2 lie outside it" in said and "5 of the file" not in said
    only = _outside_window({**meta, "matched_rows_all": 4})
    assert "3 carry no time" in only and "outside it" not in only
    assert _outside_window({**meta, "untimed_rows": 0}).endswith("5 of the file's 6 matching rows lie outside it")
    assert _outside_window({k: v for k, v in meta.items() if k != "untimed_rows"}).endswith("lie outside it")
    view = _window_text(meta)
    assert "(2 matching rows outside it; 3 matching rows with no time this tool reads, not placed)" in view
    assert _window_text({**meta, "untimed_rows": 0}).endswith("(5 matching rows outside it)")
    from core.middleware import _RESULT_META_KEYS
    assert "untimed_rows" in _RESULT_META_KEYS                         # the gate reads it from the trace


# ── the stack forms of table_pivot read the named table ──────────────────────

@pytest.fixture
def case(tmp_path):
    (tmp_path / ".atlas").mkdir()
    for host, src in (("CORP-WS01", "203.0.113.5"), ("CORP-WS02", "203.0.113.9")):
        (tmp_path / "evidence" / host).mkdir(parents=True)
        p = tmp_path / "evidence" / host / "Store"
        _store(p, events=[("jane.doe", "2031-03-04 10:00:00", src), ("jane.doe", "2031-03-05 11:00:00", src),
                          ("svc.backup", "", src)])
        con = sqlite3.connect(p)                                      # a second table with the same column name
        con.execute("create table sessions(account text, timestamp text)")
        con.execute("insert into sessions values ('guest', '2031-03-04 12:00:00')")
        con.commit()
        con.close()
    return tmp_path


def test_a_windowed_pivot_counts_the_named_table_only(case):
    from core.stack import stack
    r = stack(str(case), "evidence/CORP-WS01/Store", ["account"], None, "common", None, 25, 0,
              "2031-01-01", "2031-12-31", "events")
    assert r["success"] is True and r["groups"] == [
        {"account": "jane.doe", "units": 1, "unit_names": r["groups"][0]["unit_names"], "rows": 2,
         "first": "2031-03-04 10:00:00", "last": "2031-03-05 11:00:00"}]          # no row of sessions
    assert r["untimed_rows"] == 1 and r["sources"][0]["untimed_rows"] == 1 and "untimed_note" in r
    refused = stack(str(case), "evidence/CORP-WS01/Store", ["account"], None, "common", None, 25, 0,
                    "2031-01-01", "2031-12-31")
    assert refused["success"] is False and "['events', 'sessions']" in refused["error"]
    assert "sheet=" in refused["error"] and refused["groups"] == [] and refused["gate"] == "table_required"
    absent = stack(str(case), "evidence/CORP-WS01/Store", ["account"], None, "common", None, 25, 0,
                   None, None, "logons")
    assert absent["gate"] == "unknown_sheet" and "'logons'" in absent["error"]


def test_a_glob_over_stores_counts_the_named_table_of_each_and_refuses_each_without_one(case, monkeypatch):
    from core.stack import stack
    real = shutil.which
    monkeypatch.setattr("core.stack.shutil.which", lambda n: None if n == "gawk" else real(n))   # a store needs none
    r = stack(str(case), "evidence/*/Store", ["src"], None, "common", None, 25, 0, None, None, "events")
    assert r["success"] is True and [(s["rows"], s["counted"]) for s in r["sources"]] == [(3, "rows"), (3, "rows")]
    assert {g["src"]: g["rows"] for g in r["groups"]} == {"203.0.113.5": 3, "203.0.113.9": 3}
    (case / "analysis").mkdir()
    (case / "analysis" / "events.csv").write_text("src,account\n203.0.113.5,jane.doe\n")
    # src and account: events alone holds both (sessions has account only), so each store binds to it
    mixed = stack(str(case), ["evidence/*/Store", "analysis/events.csv"], ["src"], ["account=jane.doe"], "common",
                  None, 25, 0)
    assert "errors" not in mixed and [s.get("sheet") for s in mixed["sources"]] == ["events", "events", None]
    assert {g["src"]: g["rows"] for g in mixed["groups"]} == {"203.0.113.5": 3, "203.0.113.9": 2}
    ambiguous = stack(str(case), ["evidence/*/Store", "analysis/events.csv"], ["account"], ["account=jane.doe"],
                      "common", None, 25, 0)
    assert len(ambiguous["errors"]) == 2 and all("table.table_schema" in e for e in ambiguous["errors"])
    assert [s["source"] for s in ambiguous["sources"]] == ["analysis/events.csv"]   # the rest is counted
    assert "gate" not in ambiguous


def test_table_pivot_hands_its_sheet_to_the_stack_forms(case, monkeypatch):
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    r = pivot("evidence/CORP-WS01/Store", ["account"], sheet="sessions", time_start="2031-01-01")
    assert r["success"] is True and [g["account"] for g in r["groups"]] == ["guest"]


# ── the gates beside the reader ──────────────────────────────────────────────

def _profile(*present):
    return {"files": [], "file_count": len(present), "counts": {c: 1 for c in present},
            "absent_classes": [], "present_classes": list(present), "samples": {}}


def test_a_case_of_stores_alone_lets_the_table_tools_read_them(tmp_path):
    from tools.evidence_compat import check_tool_against_profile
    (tmp_path / "evidence").mkdir()
    store = _store(tmp_path / "evidence" / "Store")
    hive = tmp_path / "evidence" / "SYSTEM"
    hive.write_bytes(b"regf" + b"\x00" * 4096)
    profile = _profile("file")                                        # no tabular class in the case
    for tool in ("table_table_schema", "table_table_query", "table_table_grep", "table_table_pivot"):
        assert check_tool_against_profile(tool, profile, args={"path": store}, case_dir=str(tmp_path)) is None
        assert check_tool_against_profile(tool, profile, args={"path": "evidence/Store"},
                                          case_dir=str(tmp_path)) is None
    refused = check_tool_against_profile("table_table_query", profile, args={"path": str(hive)},
                                         case_dir=str(tmp_path))
    assert refused and refused["gate"] == "evidence_compat" and "tabular" not in refused["named_input_classes"]


def test_the_ese_exporter_sends_a_sqlite_file_to_the_table_tools(store, tmp_path):
    from core.input_kind import is_sqlite, refuse_non_ese
    db = tmp_path / "app.db"
    shutil.copyfile(store, db)
    r = refuse_non_ese(str(db))
    assert r["gate"] == "wrong_input_kind" and "SQLite database" in r["error"]
    assert "table.table_schema" in r["error"] and "table.table_query" in r["error"]
    assert r["use_instead"] == "table.table_schema"
    other = tmp_path / "notes.db"
    other.write_bytes(b"\x00" * 64)
    assert "SQLite" not in refuse_non_ese(str(other))["error"]
    assert is_sqlite(str(db)) and not is_sqlite(str(other)) and not is_sqlite(str(tmp_path / "absent"))


def test_a_survey_of_a_table_is_no_whole_output_for_the_sweep(tmp_path, monkeypatch):
    import core.coverage_path as CP
    (tmp_path / "analysis").mkdir()
    full = tmp_path / "analysis" / "all.csv"
    full.write_text("name\njane.doe\n")
    row = {"success": True, "rows": [{"name": "jane.doe"}], "matched_rows": 900, "returned_rows": 1}
    entries = {
        1: {"call_id": 1, "stdout_excerpt": json.dumps({**row, "hit_cap_reached": True}), "args": "{}"},
        2: {"call_id": 2, "stdout_excerpt": json.dumps({**row, "matched_rows": 1, "hit_cap_reached": False}),
            "args": "{}"},
        # every match written to a file: the file is searched, the view's cut does not matter
        3: {"call_id": 3, "stdout_excerpt": json.dumps({**row, "hit_cap_reached": True, "output_csv": str(full)}),
            "args": "{}"},
    }
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(tmp_path))
    monkeypatch.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())
    assert CP.sweep_calls(["jane.doe"], [1]) == (["jane.doe"], False)
    assert CP.sweep_calls(["jane.doe"], [2]) == (["jane.doe"], True)
    assert CP.sweep_calls(["jane.doe"], [3]) == (["jane.doe"], True)


def test_no_name_of_a_case_is_baked_into_the_reader():
    """The store names the reader declares are the public ones the SQLite
    parsers beside it declare; nothing else names a file."""
    import inspect

    import tools.tabular as TB
    from tools.tool_capabilities import registered_tool_schemas
    meta = {name: m for name, _s, _d, m in registered_tool_schemas()}
    declared = {n for tool in ("ez_ez_sqlecmd", "ez_ez_wxtcmd") for n in meta[tool].get("input_names") or []}
    assert declared and set(TB._SQLITE_INPUT_NAMES) == declared
    assert meta["table_table_query"]["input_names"] == TB._SQLITE_INPUT_NAMES   # what the registry routes by
    src = inspect.getsource(TB._iter_sqlite) + inspect.getsource(TB._sqlite_tables) + inspect.getsource(
        TB._table_for_call)
    assert not any(name.lower() in src.lower() for name in TB._SQLITE_INPUT_NAMES if "*" not in name)

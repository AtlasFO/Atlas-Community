"""The timeline store's one producer (plugins.timeline_builder.seed): which
tables it reads, which of their events it keeps, when it reads a table
again, and how a row a call returned becomes its table's record.

Every fixture is written here from scratch: hosts CORP-WS01 / CORP-FS01,
account jane.doe, dates in 2031."""
from __future__ import annotations

import csv
import json
import os
from collections import Counter
from itertools import zip_longest
from pathlib import Path

import pytest

from plugins.timeline_builder import seed as S
from plugins.timeline_builder.builder import TimelineBuilder

EVTX = ["TimeCreated", "EventId", "Computer", "UserName", "Channel"]
USN = ["Name", "Extension", "EntryNumber", "ParentPath", "UpdateTimestamp", "UpdateReasons", "SourceFile"]


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    for sub in ("analysis", "reports", "exports", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID**: CASE-A\n", encoding="utf-8")
    from core import provenance
    provenance.reset_cache()
    monkeypatch.setattr(S._Seed, "window", lambda self: {"hosts": {}, "estate": None})
    return root


def _window(monkeypatch, **starts):
    hosts = {h.replace("_", "-"): [(t, "C0001")] for h, t in starts.items()}
    monkeypatch.setattr(S._Seed, "window", lambda self: {
        "hosts": hosts, "estate": min((s[0] for s in hosts.values()), default=None)})


def _table(path: Path, header, rows, delimiter=",", encoding="utf-8", lead=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding=encoding) as fh:
        fh.write(lead)
        w = csv.writer(fh, delimiter=delimiter)
        if not lead:
            w.writerow(header)
        w.writerows(rows)
    return path


def _logons(n, host="CORP-WS01", day="2031-05-17", hour=8):
    return [[f"{day} {hour + i // 60:02d}:{i % 60:02d}:00", "4624", host, "jane.doe", "Security"] for i in range(n)]


def _call(cid, tool, args, payload):
    return {"call_id": cid, "type": "tool_call", "cmd": f"<py>:{tool}", "mcp_tool": tool, "success": True,
            "args": json.dumps(args), "stdout_excerpt": json.dumps({"success": True, **payload})}


def _trace(case: Path, *entries):
    (case / "analysis" / "CASE-A_trace.json").write_text(json.dumps({"entries": list(entries)}), encoding="utf-8")


def _events(case):
    return TimelineBuilder.for_case(case).all_events()


def _coverage(case):
    with open(case / "reports" / "master_timeline.coverage.tsv", encoding="utf-8") as fh:
        return {r["Table"]: r for r in csv.DictReader(fh, delimiter="\t")}


def _bound(case, n):
    (case / "timeline_config.yaml").write_text(f"max_store_events: {n}\n", encoding="utf-8")


@pytest.fixture
def reads(monkeypatch):
    """The tables the seed opened to read rows, in order."""
    opened: list[str] = []
    real = S._Seed.read

    def read(self, name, *a, **k):
        opened.append(name)
        return real(self, name, *a, **k)
    monkeypatch.setattr(S._Seed, "read", read)
    return opened


# -- one producer, one read ---------------------------------------------

def test_a_table_named_by_ten_calls_is_read_once_over_three_seeds(case, reads):
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(4))
    _trace(case, *[_call(i, "table_table_query", {"path": str(table)},
                         {"rows": [{"_sheet": "-", "_row": 2, **dict(zip(EVTX, _logons(4)[1]))}]})
                   for i in range(1, 11)])
    for _ in range(3):
        S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"]
    events = _events(case)
    assert len(events) == 4                                    # the returned row is its table's record, once
    pinned = [e for e in events if e.facts.get("pinned")]
    assert [(e.facts["row"], e.facts["calls"]) for e in pinned] == [(2, list(range(1, 11)))]
    assert all(not os.path.isabs(e.record_ref) and e.record_ref.startswith("analysis/sec_evtx.csv:") for e in events)


def test_the_after_tool_hook_opens_no_table(case, monkeypatch):
    from plugins.timeline_builder.plugin import TimelineBuilderAddon
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    monkeypatch.setattr("tools.tabular._iter_rows", lambda *a, **k: pytest.fail("the hook read a table"))
    TimelineBuilderAddon().capture("table_table_query", {"path": str(table)}, {"success": True, "rows": []})
    assert not TimelineBuilder.for_case(case).events_path.exists()


@pytest.mark.parametrize("name, kw", [
    ("zeek_evtx.tsv", {"delimiter": "\t", "lead": "#separator \\x09\n#fields\t" + "\t".join(EVTX) + "\n"}),
    ("semi_evtx.csv", {"delimiter": ";"}),
    ("wide_evtx.csv", {"encoding": "utf-16"}),
])
def test_a_returned_row_is_its_tables_record_however_the_table_is_written(case, name, kw):
    """The seed numbers rows as the table tools do (one row iterator), so
    row N a call returned is record N of a directive table, a semicolon
    table and a UTF-16 table alike."""
    from tools.tabular import _iter_rows
    table = _table(case / "analysis" / name, EVTX, _logons(5), **kw)
    third = list(_iter_rows(str(table), None))[2][1]
    _trace(case, _call(1, "table_table_query", {"path": str(table)}, {"rows": [{"_sheet": "-", "_row": 3, **third}]}))
    S.seed_case_timeline(case)
    events = _events(case)
    assert len(events) == 5 and len({e.store_key() for e in events}) == 5
    assert [e.facts["row"] for e in events if e.facts.get("pinned")] == [3]
    assert next(e for e in events if e.facts.get("pinned")).timestamp == "2031-05-17 08:02:00"


def test_a_row_of_a_rewritten_table_stays_the_row_the_call_showed(case):
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    shown = {"_sheet": "-", "_row": 2, **dict(zip(EVTX, ["2031-05-16 23:00:00", "4625", "CORP-WS01", "jane.doe", "Security"]))}
    _trace(case, _call(1, "table_table_query", {"path": str(table)}, {"rows": [shown]}))
    S.seed_case_timeline(case)
    events = _events(case)
    assert len(events) == 4 and not any(e.facts.get("pinned") for e in events)
    own = [e for e in events if e.facts.get("unjoined")]
    assert [(e.timestamp, e.event_type, e.facts["calls"]) for e in own] == [("2031-05-16 23:00:00", "failed_logon", [1])]
    assert _coverage(case)["analysis/sec_evtx.csv"]["ShownOnly"] == "1"


def test_a_search_hit_numbered_by_line_joins_only_the_record_it_equals():
    row = {"TimeCreated": "2031-05-17 08:01:00", "EventId": "4624", "Message": "x" * 600}
    assert S._joins(row, {"TimeCreated": "2031-05-17 08:01:00", "EventId": "4624", "Message": "x" * 512})
    assert S._joins(row, {"TimeCreated": "2031-05-17 08:01:00", "EventId": ""})      # a projected column decides nothing
    assert not S._joins(row, {"TimeCreated": "2031-05-17 08:02:00", "EventId": "4624"})
    assert not S._joins(row, {"Other": "1"})                                          # nothing in common binds nothing


def test_a_row_of_a_sheet_joins_through_the_sheets_own_numbering(case):
    """A call that names a sheet numbers its rows from 1 within it; a call
    that names none counts through the file."""
    import sqlite3
    db = case / "analysis" / "logons.sqlite"
    con = sqlite3.connect(db)
    for sheet, host in (("alpha", "CORP-WS01"), ("beta", "CORP-FS01")):
        con.execute(f"CREATE TABLE {sheet} (TimeCreated TEXT, EventId TEXT, Computer TEXT)")
        con.executemany(f"INSERT INTO {sheet} VALUES (?, ?, ?)", [(r[0], r[1], host) for r in _logons(3)])
    con.commit()
    con.close()
    second = {"_sheet": "beta", "_row": 2, "TimeCreated": "2031-05-17 08:01:00", "EventId": "4624", "Computer": "CORP-FS01"}
    _trace(case, _call(1, "table_table_query", {"path": str(db), "sheet": "beta"}, {"rows": [second]}),
           _call(2, "table_table_query", {"path": str(db)}, {"rows": [{**second, "_row": 5}]}))
    S.seed_case_timeline(case)
    pinned = [e for e in _events(case) if e.facts.get("pinned")]
    assert [(e.facts["sheet"], e.facts["row"], e.host, e.facts["calls"]) for e in pinned] == [
        ("beta", 5, "CORP-FS01", [1, 2])]
    assert len(_events(case)) == 6


def test_a_row_pinned_again_under_its_other_number_stays_one_event(case, reads):
    """Joined by reading only as far as the new pin: the row an earlier
    call pinned by its number in its sheet is one event with the row a
    later call pinned by its number in the file."""
    import sqlite3
    db = case / "analysis" / "logons.sqlite"
    con = sqlite3.connect(db)
    for sheet, host in (("alpha", "CORP-WS01"), ("beta", "CORP-FS01")):
        con.execute(f"CREATE TABLE {sheet} (TimeCreated TEXT, EventId TEXT, Computer TEXT)")
        con.executemany(f"INSERT INTO {sheet} VALUES (?, ?, ?)", [(r[0], r[1], host) for r in _logons(3)])
    con.commit()
    con.close()
    second = {"_sheet": "beta", "_row": 2, "TimeCreated": "2031-05-17 08:01:00", "EventId": "4624", "Computer": "CORP-FS01"}
    first = _call(1, "table_table_query", {"path": str(db), "sheet": "beta"}, {"rows": [second]})
    _trace(case, first)
    S.seed_case_timeline(case)
    _trace(case, first, _call(2, "table_table_query", {"path": str(db)}, {"rows": [{**second, "_row": 5}]}))
    S.seed_case_timeline(case)
    events = _events(case)
    assert len(events) == 6 and len({e.store_key() for e in events}) == 6
    assert [(e.facts["row"], e.facts["calls"]) for e in events if e.facts.get("pinned")] == [(5, [1, 2])]
    assert _coverage(case)["analysis/logons.sqlite"]["Pinned"] == "1" and len(reads) == 2


def test_a_table_in_the_evidence_tree_is_named_as_the_case_names_it(case, tmp_path):
    outside = _table(tmp_path / "mounted" / "siem_evtx.csv", EVTX, _logons(2))
    os.symlink(outside.parent, case / "evidence")
    _trace(case, _call(1, "table_table_query", {"path": "evidence/siem_evtx.csv"}, {"rows": []}))
    S.seed_case_timeline(case)
    events = _events(case)
    assert {e.facts["table"] for e in events} == {"evidence/siem_evtx.csv"}
    from core.evidence_resolver import _find_timeline_by_record_ref
    stored = [e.to_json() for e in events]
    assert _find_timeline_by_record_ref(stored, f"{case}/evidence/siem_evtx.csv:1:4624", case) is stored[0] or \
        _find_timeline_by_record_ref(stored, f"{case}/evidence/siem_evtx.csv:1:4624", case) in stored


def test_an_mft_row_gives_its_two_events_under_two_keys(case):
    _table(case / "analysis" / "ws01_mft.csv",
           ["EntryNumber", "ParentPath", "FileName", "Extension", "IsDirectory", "Created0x10", "LastModified0x10"],
           [["41", ".\\Users\\jane.doe", "tool.exe", ".exe", "False", "2031-05-17 09:00:00", "2031-05-17 09:30:00"]])
    S.seed_case_timeline(case)
    events = _events(case)
    assert sorted(e.event_type for e in events) == ["file_created", "file_modified"]
    assert len({e.store_key() for e in events}) == 2 and all(e.facts["bulk"] for e in events)


# -- selection by time, shared between the tables -------------------------

def test_rows_far_down_the_file_enter_around_the_moment(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T10:00:00")
    _bound(case, 20)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(300))        # 08:00 .. 12:59, the moment at row 121
    S.seed_case_timeline(case)
    times = sorted(e.timestamp[11:16] for e in _events(case))
    # Nearest first on both sides; of the two at ten minutes the earlier.
    assert times == [f"09:{m}" for m in range(50, 60)] + [f"10:{m:02d}" for m in range(10)]
    row = _coverage(case)["analysis/sec_evtx.csv"]
    assert (row["RowsRead"], row["EventsHeld"], row["LeftOut"], row["HeldSpans"], row["Status"]) == (
        "300", "20", "280", "2031-05-17 09:50:01/2031-05-17 10:09:59", "read")


def test_a_moment_keeps_its_nearest_events_on_both_sides(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:57:00")
    _bound(case, 10)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(60))         # 08:00 .. 08:59
    S.seed_case_timeline(case)
    times = sorted(e.timestamp[11:16] for e in _events(case))
    assert times == ["08:50", "08:51", "08:52", "08:53", "08:54", "08:55", "08:56", "08:57", "08:58", "08:59"]


def test_a_dense_table_does_not_crowd_out_a_sparse_one(case, monkeypatch):
    """The bound is shared max-min: the small log three hours after the
    start keeps every row, the journal beside it takes the rest."""
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    _bound(case, 300)
    _table(case / "analysis" / "ws01_usn.csv", USN,
           [[f"f{i}.tmp", ".tmp", str(i), ".\\Temp", f"2031-05-17 08:{i // 60 % 60:02d}:{i % 60:02d}", "DataExtend",
             "$J"] for i in range(3000)])
    _table(case / "analysis" / "ws01_evtx.csv", EVTX, _logons(40, hour=11))
    S.seed_case_timeline(case)
    cov = _coverage(case)
    assert cov["analysis/ws01_evtx.csv"]["EventsHeld"] == "40" and cov["analysis/ws01_evtx.csv"]["LeftOut"] == "0"
    assert cov["analysis/ws01_usn.csv"]["EventsHeld"] == "260" and cov["analysis/ws01_usn.csv"]["LeftOut"] == "2740"


def _dated(path: Path, when: str) -> None:
    stamp = S._secs(when)
    os.utime(path, (stamp, stamp))


def test_with_no_finding_time_a_table_keeps_its_newest_events_and_says_so(case):
    """The file's own time is the one anchor: nearest is newest, a row
    dated far after the file (the calendar's edge) comes last."""
    from plugins.timeline_builder.export import report_snippet_markdown
    _bound(case, 5)
    rows = _logons(30)
    rows[29][0] = "9999-12-31T23:59:59-05:00"
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, rows)
    _dated(table, "2031-05-18 00:00:00")
    S.seed_case_timeline(case)
    assert sorted(e.facts["row"] for e in _events(case)) == [25, 26, 27, 28, 29]
    assert _coverage(case)["analysis/sec_evtx.csv"]["Status"] == "no finding time"
    state = json.loads((case / "reports" / ".timeline_build" / "seeded.json").read_text())["tables"]
    assert state["analysis/sec_evtx.csv"]["anchors"] == {"CORP-WS01": [S._secs("2031-05-18 00:00:00")]}
    totals = S.coverage_totals(case)
    assert totals["no_finding_time"] == 1
    assert "1 tables were ranked with no finding time in the case" in report_snippet_markdown(
        {"coverage": totals, "event_count": 5})


def test_a_log_naming_its_host_in_full_takes_that_hosts_moments(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:50:00", CORP_FS01="2031-05-17T08:05:00")
    _bound(case, 4)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(60, host="corp-ws01.example.com"))
    S.seed_case_timeline(case)
    assert sorted(e.timestamp[11:16] for e in _events(case)) == ["08:48", "08:49", "08:50", "08:51"]


# -- when a table is read again -------------------------------------------

def _two_cut_tables(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00", CORP_FS01="2031-05-17T08:00:00")
    _bound(case, 40)
    a = _table(case / "analysis" / "ws01_evtx.csv", EVTX, _logons(50))
    b = _table(case / "analysis" / "fs01_evtx.csv", EVTX, _logons(60, host="CORP-FS01"))
    S.seed_case_timeline(case)
    return a, b


def test_a_new_table_opens_no_other_table(case, monkeypatch, reads):
    _two_cut_tables(case, monkeypatch)
    del reads[:]
    _table(case / "analysis" / "new_evtx.csv", EVTX, _logons(5))
    S.seed_case_timeline(case)
    assert reads == ["analysis/new_evtx.csv"]
    cov = _coverage(case)
    # Two cut tables get one equal share (_level): the one event it leaves
    # over stays unused rather than go to whichever is read last.
    assert [cov[f"analysis/{n}_evtx.csv"]["EventsHeld"] for n in ("new", "ws01", "fs01")] == ["5", "17", "17"]
    assert len(_events(case)) == 39


def test_a_shrunk_table_gives_a_cut_one_more_rows(case, monkeypatch, reads):
    a, _b = _two_cut_tables(case, monkeypatch)
    del reads[:]
    _table(a, EVTX, _logons(3))
    S.seed_case_timeline(case)
    assert sorted(reads) == ["analysis/fs01_evtx.csv", "analysis/ws01_evtx.csv"]
    assert _coverage(case)["analysis/fs01_evtx.csv"]["EventsHeld"] == "37"


def test_a_moved_moment_opens_only_that_hosts_cut_tables(case, monkeypatch, reads):
    _two_cut_tables(case, monkeypatch)
    del reads[:]
    _window(monkeypatch, CORP_WS01="2031-05-17T08:30:00", CORP_FS01="2031-05-17T08:00:00")
    S.seed_case_timeline(case)
    assert reads == ["analysis/ws01_evtx.csv"]
    assert sorted(e.timestamp[11:16] for e in _events(case) if e.host == "CORP-WS01") == [
        f"08:{m}" for m in range(20, 40)]


def test_a_moved_moment_reads_nothing_of_a_table_held_whole(case, monkeypatch, reads):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(10))
    S.seed_case_timeline(case)
    _window(monkeypatch, CORP_WS01="2031-05-17T08:05:00")
    S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"]


def test_a_changed_table_is_read_again(case, reads):
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    S.seed_case_timeline(case)
    _table(table, EVTX, _logons(6))
    S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"] * 2 and len(_events(case)) == 6


# -- what the store never loses, what never enters ------------------------

def test_a_table_that_cannot_be_opened_keeps_its_events(case, reads):
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    S.seed_case_timeline(case)
    table.unlink()
    _table(case / "analysis" / "other_evtx.csv", EVTX, _logons(2, host="CORP-FS01"))
    S.seed_case_timeline(case)
    assert sorted(e.host for e in _events(case)) == ["CORP-FS01"] * 2 + ["CORP-WS01"] * 3
    assert _coverage(case)["analysis/sec_evtx.csv"]["Status"] == "kept, source unreadable"


def test_a_table_that_cannot_be_opened_keeps_its_share_and_its_pinned_rows(case):
    """The bound shares the store among all tables, one that cannot be
    opened too: it is trimmed by its order of keeping to its share (the
    seed cannot tell an unmounted source from one removed for good), and
    the rows a call returned of it stay beside the bound."""
    _bound(case, 4)
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(4))
    fourth = {"_sheet": "-", "_row": 4, **dict(zip(EVTX, _logons(4)[3]))}
    _trace(case, _call(1, "table_table_query", {"path": str(table)}, {"rows": [fourth]}))
    S.seed_case_timeline(case)
    assert _coverage(case)["analysis/sec_evtx.csv"]["EventsHeld"] == "3"
    table.unlink()
    _table(case / "analysis" / "other_evtx.csv", EVTX, _logons(3, host="CORP-FS01"))
    S.seed_case_timeline(case)
    gone = [e for e in _events(case) if e.facts["table"] == "analysis/sec_evtx.csv"]
    assert sorted((e.facts["row"], bool(e.facts.get("pinned"))) for e in gone) == [(1, False), (2, False), (4, True)]
    cov = _coverage(case)
    assert (cov["analysis/sec_evtx.csv"]["EventsHeld"], cov["analysis/sec_evtx.csv"]["LeftOut"],
            cov["analysis/sec_evtx.csv"]["Pinned"], cov["analysis/sec_evtx.csv"]["Status"]) == (
        "2", "1", "1", "kept, source unreadable")
    assert (cov["analysis/other_evtx.csv"]["EventsHeld"], cov["analysis/other_evtx.csv"]["LeftOut"]) == ("2", "1")


def test_events_taken_from_the_trace_outlive_the_trace(case):
    row = dict(zip(EVTX, ["2031-05-17 09:00:00", "4624", "CORP-WS01", "jane.doe", "Security"]))
    _trace(case, _call(1, "velo_query", {"vql": "x"}, {"rows": [row]}))
    S.seed_case_timeline(case)
    assert [e.facts["calls"] for e in _events(case)] == [[1]]
    (case / "analysis" / "CASE-A_trace.json").unlink()
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(1, hour=10))
    S.seed_case_timeline(case)
    assert sorted(e.timestamp for e in _events(case)) == ["2031-05-17 09:00:00", "2031-05-17 10:00:00"]


def test_a_store_without_the_seeds_record_is_not_built_on(case):
    """A store the per-call hook left (no seeded.json), or one of another
    format: the seed runs in full and its events replace what was there."""
    builder = TimelineBuilder.for_case(case)
    builder.build_dir.mkdir(parents=True)
    builder.events_path.write_text(json.dumps({"timestamp": "2031-01-01 00:00:00", "host": "CORP-OLD01",
                                               "event_type": "successful_logon", "title": "old"}) + "\n")
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(2))
    S.seed_case_timeline(case)
    assert {e.host for e in _events(case)} == {"CORP-WS01"}
    state = json.loads((builder.build_dir / "seeded.json").read_text())
    (builder.build_dir / "seeded.json").write_text(json.dumps({**state, "format": 1}))
    builder.events_path.write_text(builder.events_path.read_text() + json.dumps({"host": "CORP-OLD01"}) + "\n")
    S.seed_case_timeline(case)
    assert {e.host for e in _events(case)} == {"CORP-WS01"}


def test_an_own_table_and_a_querys_saved_rows_add_nothing(case):
    """A table a model's script wrote (the ledger's class own) is no
    evidence table, also not through a call over it; a table whose
    producing call read another listed table is that table's rows again."""
    src = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    own = _table(case / "analysis" / "picked_evtx.csv", EVTX, _logons(2, hour=20))
    spill = _table(case / "exports" / "query_evtx.csv", EVTX, _logons(3))
    (case / ".atlas" / "output_ledger.json").write_text(json.dumps({"files": {
        "analysis/picked_evtx.csv": {"call": 5, "class": "own"},
        "exports/query_evtx.csv": {"call": 6, "class": "derived"}}}))
    _trace(case, {**_call(6, "table_table_query", {"path": str(src), "output_path": str(spill)}, {"rows": []}),
                  "evidence_ref": str(src)},
           _call(7, "table_table_query", {"path": str(own)},
                 {"rows": [{"_sheet": "-", "_row": 1, **dict(zip(EVTX, _logons(2, hour=20)[0]))}]}))
    from core import provenance
    if Path(provenance.LEDGER_FILE).name != "output_ledger.json":
        (case / provenance.LEDGER_FILE).parent.mkdir(parents=True, exist_ok=True)
        (case / provenance.LEDGER_FILE).write_text((case / ".atlas" / "output_ledger.json").read_text())
    S.seed_case_timeline(case)
    cov = _coverage(case)
    assert cov["analysis/picked_evtx.csv"]["Status"] == "own" and cov["exports/query_evtx.csv"]["Status"] == "spill"
    assert {e.facts.get("table") for e in _events(case)} == {"analysis/sec_evtx.csv"} and len(_events(case)) == 3


def test_a_parser_output_deep_in_the_tree_enters_through_the_ledger(case):
    from core import provenance
    _table(case / "analysis" / "exports" / "CORP-WS01" / "deep" / "x_evtx.csv", EVTX, _logons(2))
    ledger = case / provenance.LEDGER_FILE
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(json.dumps({"files": {"analysis/exports/CORP-WS01/deep/x_evtx.csv": {"call": 3, "class": "derived"}}}))
    S.seed_case_timeline(case)
    assert len(_events(case)) == 2


def test_a_wrappers_own_rows_reach_the_seed_through_its_result_record(case):
    """A tool that ran a program and returned rows of its own leaves the
    program's output in one trace entry and its own result in a second
    (the result record): the seed reads the rows there. The table it wrote
    is read itself, so its preview of that table adds no second event."""
    out = _table(case / "analysis" / "evtx_out" / "sec_evtx.csv", EVTX, _logons(3))
    from core import provenance
    ledger = case / provenance.LEDGER_FILE
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(json.dumps({"files": {"analysis/evtx_out/sec_evtx.csv": {"call": 2, "class": "derived"}}}))
    preview = [dict(zip(EVTX, r)) for r in _logons(3)[:2]]
    other = dict(zip(EVTX, ["2031-05-17 11:00:00", "4625", "CORP-FS01", "jane.doe", "Security"]))
    _trace(case, {"call_id": 1, "type": "tool_call", "cmd": "EvtxECmd -f Security.evtx --csv analysis/evtx_out",
                  "success": True, "stdout_excerpt": "Processed 3 records"},
           {**_call(2, "ez_ez_evtxecmd", {"evtx_path": "evidence/Security.evtx"},
                    {"output_paths": [str(out)], "rows": preview}), "result_record": True, "input_call_ids": [1]},
           {"call_id": 3, "type": "tool_call", "cmd": "velociraptor query", "success": True, "stdout_excerpt": "ok"},
           {**_call(4, "velo_query", {"vql": "x"}, {"rows": [other]}), "result_record": True, "input_call_ids": [3]})
    S.seed_case_timeline(case)
    events = _events(case)
    assert len(events) == 4 and sorted(e.host for e in events) == ["CORP-FS01"] + ["CORP-WS01"] * 3
    assert [e.facts["calls"] for e in events if e.host == "CORP-FS01"] == [[4]]


def test_two_seeds_at_once_leave_one_seeds_store(case):
    import threading
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(200))
    threads = [threading.Thread(target=S.seed_case_timeline, args=(case,)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    events = _events(case)
    assert len(events) == 200 and len({e.store_key() for e in events}) == 200


# -- hosts, the journal, tables no reader binds ---------------------------

def test_a_hostless_table_takes_the_host_its_evidence_belongs_to(case):
    """The folder a parser wrote into may be called anything: the host is
    the one behind the evidence its producing call read."""
    (case / "evidence" / "ws01").mkdir(parents=True)
    (case / "evidence" / "ws01" / "$J").write_text("x")
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-FS01", "path": "evidence/ws01", "kind": "folder"}], "hosts": ["CORP-FS01"]}))
    _table(case / "analysis" / "run7" / "journal.csv", USN,
           [["a.docx", ".docx", "9", ".\\Share", "2031-05-17 09:00:00", "FileCreate", "$J"],
            ["a.docx", ".docx", "9", ".\\Share", "2031-05-17 09:01:00", "DataExtend|Close", "$J"],
            ["a.docx", ".docx", "9", ".\\Share", "2031-05-17 09:02:00", "RenameOldName", "$J"],
            ["b.docx", ".docx", "9", ".\\Share", "2031-05-17 09:02:00", "RenameNewName|Close", "$J"],
            ["b.docx", ".docx", "9", ".\\Share", "2031-05-17 09:03:00", "FileDelete|Close", "$J"]])
    from core import provenance
    ledger = case / provenance.LEDGER_FILE
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(json.dumps({"files": {"analysis/run7/journal.csv": {"call": 1, "class": "derived"}}}))
    _trace(case, {"call_id": 1, "type": "tool_call", "cmd": "MFTECmd -f evidence/ws01/$J --csv analysis/run7",
                  "success": True, "stdout_excerpt": "ok", "evidence_ref": "evidence/ws01/$J"})
    S.seed_case_timeline(case)
    events = sorted(_events(case), key=lambda e: e.facts["row"])
    assert [e.event_type for e in events] == ["file_created", "file_modified", "file_renamed", "file_renamed",
                                              "file_deleted"]
    assert {e.host for e in events} == {"CORP-FS01"}
    assert "Reasons: FileDelete|Close" in events[-1].description and events[-1].title == "File deleted: b.docx"


def test_a_timed_table_no_reader_binds_is_named_not_ingested(case):
    _table(case / "analysis" / "lnk_out.csv", ["SourceFile", "SourceCreated", "TargetCreated", "LocalPath"],
           [["a.lnk", "2031-05-17 09:00:00", "2031-05-17 08:00:00", "C:\\Users\\jane.doe\\a.docx"]])
    S.seed_case_timeline(case)
    assert _events(case) == [] and _coverage(case)["analysis/lnk_out.csv"]["Status"] == "not ingested"


def test_journal_churn_is_folded_and_kept_from_the_hosts_start_on():
    """Ten thousand journal rows of one host in one ten-minute bucket after
    its start: five summaries per kind of change, whoever they name."""
    from plugins.timeline_builder.curate import curate_relevant_events
    from plugins.timeline_builder.models import NormalizedTimelineEvent as E
    events = [E(timestamp=f"2031-05-17 09:0{i % 10}:{i % 60:02d}", host="CORP-FS01", user="",
                event_type="file_modified" if i % 2 else "file_created", title=f"File: f{i}.tmp",
                description="Path: f.tmp", source_artifact="NTFS USN Journal", source_identifier="USN-UpdateTimestamp",
                record_ref=f"analysis/j.csv:{i}:UpdateTimestamp", facts={"bulk": True}) for i in range(10000)]
    events.append(E(timestamp="2031-05-17 07:00:00", host="CORP-FS01", user="", event_type="file_created",
                    title="File: early.tmp", description="", source_artifact="NTFS USN Journal",
                    source_identifier="USN-UpdateTimestamp"))
    kept, _stats = curate_relevant_events(events, focus_hosts={"corp-dc01"}, asserted_classes=set(),
                                          host_starts={"CORP-FS01": "2031-05-17 08:00:00"})
    assert len(kept) == 10 and all(e.facts.get("aggregated") for e in kept)
    assert sum(e.facts["aggregated_count"] for e in kept) == 10000


def test_bulk_events_are_no_correlation_candidates(case):
    """The resolver's last resort matches a host and a component word; a
    host's journal rows would all match. A producer's bulk mark keeps them
    out, and a logon of the host still correlates."""
    from core.evidence_resolver import _controlled_correlation
    builder = TimelineBuilder.for_case(case)
    builder.build_dir.mkdir(parents=True, exist_ok=True)
    rows = [{"timestamp": f"2031-05-17 09:00:{i:02d}", "host": "CORP-FS01", "event_type": "file_modified",
             "title": "File modified: powershell.exe", "description": "Path: powershell.exe",
             "facts": {"bulk": True}} for i in range(30)]
    rows.append({"timestamp": "2031-05-17 09:30:00", "host": "CORP-FS01", "event_type": "process_execution",
                 "title": "Process executed", "description": "powershell.exe -enc", "facts": {}})
    builder.events_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    node = {"id": "C1", "host": "CORP-FS01", "statement": "PowerShell ran an encoded command on CORP-FS01"}
    found = _controlled_correlation(case, node, components=["powershell"])
    assert [e.timestamp for e in found] == ["2031-05-17 09:30:00"]


def test_the_report_note_replaces_its_own_section(tmp_path):
    from plugins.timeline_builder.export import put_snippet_in_report, report_snippet_markdown
    report = tmp_path / "r.md"
    report.write_text("# Report\n\n## Findings\n\nx\n")
    first = report_snippet_markdown({"event_count": 3, "path": "reports/master_timeline.tsv"})
    assert put_snippet_in_report(report, first)
    report.write_text(report.read_text() + "\n## Appendix\n\ny\n")
    cov = {"tables": 4, "held": 90, "left_out": 12, "cut_tables": 1, "no_finding_time": 1, "not_ingested": 1, "unreadable": 0}
    assert put_snippet_in_report(report, report_snippet_markdown({
        "event_count": 7, "path": "reports/master_timeline.tsv", "coverage": cov,
        "coverage_path": "reports/master_timeline.coverage.tsv"}))
    text = report.read_text()
    assert text.count("## Master Timeline") == 1 and "(7 relevant rows" in text and "(3 relevant rows" not in text
    assert "left out 12 events of 1 tables" in text and "`master_timeline.coverage.tsv`" in text
    assert "no event of the mapped types was left out" in text and "(NotAdmitted)" in text
    # The note says the order of keeping as it is: kinds' nearest events and
    # each time's nearest in turns; NotAdmitted also counts rows with no time.
    assert ("taken in turns by each kind of record's nearest event (the kinds nearest the times the findings "
            "state first) and by the events nearest those times (each time in turn)") in text
    assert "rows the include rules refused or that state no time are counted apart (NotAdmitted)" in text
    assert "furthest from the times" not in text
    assert text.index("## Master Timeline") < text.index("## Appendix") and text.rstrip().endswith("y")


# -- shares the reads make known, pins, a read that fails part way ---------

def _dense_and_sparse(case, monkeypatch):
    """A journal of short rows, read first (the smaller file), and a log
    whose few wanted rows sit among many long rows that state no event
    id (the exporter's placeholder 0), which no reader maps."""
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    _bound(case, 300)
    _table(case / "analysis" / "ws01_usn.csv", USN,
           [[f"f{i}.tmp", ".tmp", str(i), ".", f"2031-05-17 08:{i // 60 % 60:02d}:{i % 60:02d}", "DataExtend", "$J"]
            for i in range(3000)])
    _table(case / "analysis" / "ws01_evtx.csv", EVTX,
           _logons(40, hour=11) + [["2031-05-17 12:00:00", "0", "CORP-WS01", "x" * 300, "Security"]] * 2000)


def test_what_a_table_read_late_leaves_reaches_a_table_read_before_it(case, monkeypatch, reads):
    """What a table wants is known once it was read: the journal read
    first under half the bound is read again in the same pass under what
    the log left, and the next pass opens nothing."""
    _dense_and_sparse(case, monkeypatch)
    S.seed_case_timeline(case)
    assert reads == ["analysis/ws01_usn.csv", "analysis/ws01_evtx.csv", "analysis/ws01_usn.csv"]
    cov = _coverage(case)
    assert (cov["analysis/ws01_usn.csv"]["EventsHeld"], cov["analysis/ws01_usn.csv"]["LeftOut"]) == ("260", "2740")
    assert cov["analysis/ws01_evtx.csv"]["EventsHeld"] == "40" and len(_events(case)) == 300
    del reads[:]
    S.seed_case_timeline(case)
    assert reads == [] and _coverage(case) == cov


def test_a_store_selected_under_a_smaller_share_than_its_due_is_read_again(case, monkeypatch, reads):
    _dense_and_sparse(case, monkeypatch)
    S.seed_case_timeline(case)
    state_path = case / "reports" / ".timeline_build" / "seeded.json"
    state = json.loads(state_path.read_text())
    state["tables"]["analysis/ws01_usn.csv"]["share"] = 150
    state_path.write_text(json.dumps(state))
    del reads[:]
    S.seed_case_timeline(case)
    assert reads == ["analysis/ws01_usn.csv"] and _coverage(case)["analysis/ws01_usn.csv"]["EventsHeld"] == "260"


def test_a_table_given_more_than_its_due_is_trimmed_without_a_read(case, monkeypatch, reads):
    """Tables that want alike get alike, whatever order they were read in:
    the one read last, which the first shares gave the most, is trimmed
    without a read; the one read first under less is read again."""
    _dense_and_sparse(case, monkeypatch)
    _table(case / "analysis" / "ws01b_evtx.csv", EVTX,
           _logons(400, hour=9) + [["2031-05-17 12:00:00", "0", "CORP-WS01", "x" * 400, "Security"]] * 2000)
    S.seed_case_timeline(case)
    assert reads == ["analysis/ws01_usn.csv", "analysis/ws01_evtx.csv", "analysis/ws01b_evtx.csv",
                     "analysis/ws01_usn.csv"]
    cov = _coverage(case)
    assert [cov[f"analysis/ws01{n}.csv"]["EventsHeld"] for n in ("_usn", "_evtx", "b_evtx")] == ["130", "40", "130"]
    assert cov["analysis/ws01b_evtx.csv"]["LeftOut"] == "270"


def test_a_moment_moving_onto_rows_of_a_host_the_bound_cut_reads_the_table(case, monkeypatch, reads):
    """The hosts of one table share it max-min, so a host far from its
    moment still keeps its part; a moment moving onto its rows reads the
    table again."""
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00", CORP_FS01="2031-05-17T14:00:00")
    _bound(case, 10)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(30) + _logons(30, host="CORP-FS01", hour=9))
    S.seed_case_timeline(case)

    def held(host):
        return sorted(e.timestamp[11:16] for e in _events(case) if e.host == host)
    assert held("CORP-WS01") == ["08:00", "08:01", "08:02", "08:03", "08:04"]
    assert held("CORP-FS01") == ["09:25", "09:26", "09:27", "09:28", "09:29"]
    del reads[:]
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00", CORP_FS01="2031-05-17T09:00:00")
    S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"]
    assert held("CORP-FS01") == ["09:00", "09:01", "09:02", "09:03", "09:04"]


def test_a_read_that_fails_part_way_says_where_it_stopped(case, monkeypatch):
    from plugins.timeline_builder.export import report_snippet_markdown
    from tools import tabular
    real = tabular._iter_rows

    def failing(path, *a, **k):
        for i, item in enumerate(real(path, *a, **k)):
            if i == 3:
                raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
            yield item
    monkeypatch.setattr(tabular, "_iter_rows", failing)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(6))
    S.seed_case_timeline(case)
    row = _coverage(case)["analysis/sec_evtx.csv"]
    assert (row["RowsRead"], row["EventsHeld"]) == ("3", "3")
    assert row["Status"] == "no finding time; read in part at row 4 (UnicodeDecodeError)"
    totals = S.coverage_totals(case)
    assert totals["partial"] == 1 and totals["no_finding_time"] == 1
    note = report_snippet_markdown({"coverage": totals, "event_count": 3})
    assert "1 tables could be read only in part" in note


@pytest.mark.parametrize("bound", [4, 50])
def test_a_time_at_the_calendars_edge_ranks_its_row_and_ends_no_read(case, monkeypatch, bound):
    """Year 1 east of UTC and year 9999 west of it have no UTC datetime;
    their rows still rank by their seconds (far from any start)."""
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    _bound(case, bound)
    rows = _logons(6)
    rows[1][0], rows[2][0] = "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-05:00"
    _table(case / "analysis" / "sec_evtx.csv", EVTX, rows)
    S.seed_case_timeline(case)
    row = _coverage(case)["analysis/sec_evtx.csv"]
    assert (row["RowsRead"], row["Status"]) == ("6", "read")
    held = sorted(e.facts["row"] for e in _events(case))
    assert held == ([1, 4, 5, 6] if bound == 4 else [1, 2, 3, 4, 5, 6])
    assert S._secs("0001-01-01T00:00:00+01:00") == S._secs("0001-01-01T00:00:00") - 3600


def test_rows_a_call_returned_since_are_joined_by_reading_only_as_far_as_them(case, monkeypatch, reads):
    from tools import tabular
    real, seen = tabular._iter_rows, []

    def counted(path, *a, **k):
        for item in real(path, *a, **k):
            seen.append(item)
            yield item
    _bound(case, 50)
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(400))
    S.seed_case_timeline(case)
    before = {e.store_key() for e in _events(case)}
    monkeypatch.setattr(tabular, "_iter_rows", counted)
    _trace(case, _call(1, "table_table_query", {"path": str(table)},
                       {"rows": [{"_sheet": "-", "_row": 7, **dict(zip(EVTX, _logons(400)[6]))}]}))
    S.seed_case_timeline(case)
    assert len(seen) == 7 and reads == ["analysis/sec_evtx.csv"] * 2
    events = _events(case)
    assert {e.store_key() for e in events} == before and len(events) == 50
    assert [(e.facts["row"], e.facts["calls"]) for e in events if e.facts.get("pinned")] == [(7, [1])]
    assert _coverage(case)["analysis/sec_evtx.csv"]["Pinned"] == "1"


def test_a_pinned_row_the_table_does_not_reach_is_the_calls_own_event(case):
    table = _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(3))
    shown = {"_sheet": "-", "_row": 9, **dict(zip(EVTX, ["2031-05-16 23:00:00", "4625", "CORP-WS01", "jane.doe", "Security"]))}
    _trace(case, _call(1, "table_table_query", {"path": str(table)}, {"rows": [shown]}))
    S.seed_case_timeline(case)
    own = [e for e in _events(case) if e.facts.get("unjoined")]
    assert [(e.timestamp, e.facts["calls"]) for e in own] == [("2031-05-16 23:00:00", [1])]


def test_an_executor_entry_of_an_action_with_no_result_record_gives_its_rows(case):
    """A wrapper whose input was cut gets no result record: its rows are in
    the executor entry's saved result. An action that has one gives its
    rows once, through the record."""
    rows = [dict(zip(EVTX, ["2031-05-17 11:00:00", "4625", "CORP-FS01", "jane.doe", "Security"])),
            dict(zip(EVTX, ["2031-05-17 11:05:00", "4624", "CORP-FS01", "jane.doe", "Security"]))]
    spill = case / "analysis" / "tool-output" / "c1.stdout"
    spill.parent.mkdir(parents=True, exist_ok=True)
    spill.write_text(json.dumps(rows), encoding="utf-8")
    cut = {"call_id": 1, "type": "tool_call", "cmd": "velociraptor query x", "mcp_tool": "velo_query",
           "action_id": 5, "success": True, "truncated": True, "stdout_file": str(spill),
           "stdout_excerpt": json.dumps(rows)[:60]}
    other = dict(zip(EVTX, ["2031-05-17 12:00:00", "4624", "CORP-WS01", "jane.doe", "Security"]))
    recorded = {"call_id": 2, "type": "tool_call", "cmd": "velociraptor query y", "mcp_tool": "velo_query",
                "action_id": 6, "success": True, "stdout_excerpt": json.dumps([other])}
    _trace(case, cut, recorded,
           {**_call(3, "velo_query", {"vql": "y"}, {"rows": [other]}), "action_id": 6, "result_record": True,
            "input_call_ids": [2]})
    S.seed_case_timeline(case)
    got = sorted((e.timestamp, e.facts["calls"]) for e in _events(case))
    assert got == [("2031-05-17 11:00:00", [1]), ("2031-05-17 11:05:00", [1]), ("2031-05-17 12:00:00", [3])]


# -- the order of keeping: lanes of the findings' moments -----------------

_REAL_WINDOW = S._Seed.window
MFT = ["EntryNumber", "ParentPath", "FileName", "Extension", "IsDirectory", "FileSize", "Created0x10",
       "LastModified0x10", "LastAccess0x10"]


def _spec(items, bound):
    """The order of keeping restated from its words: per host, the kinds'
    part (each group's least key, least first) and the moments' part (the
    rest, by place among its moment's, then key) take turns, kinds first,
    the longer going on alone; hosts take turns by place, by name at one
    place; the first ``bound``."""
    least: dict = {}
    for key, lane, _p in items:
        least[lane[:2]] = min(least.get(lane[:2], key), key)
    turns = []
    for host in {lane[0] for _k, lane, _p in items}:
        kinds = sorted(it for it in items if it[1][0] == host and least[it[1][:2]] == it[0])
        by_moment: dict = {}
        for it in items:
            if it[1][0] == host and least[it[1][:2]] != it[0]:
                by_moment.setdefault(it[1][2], []).append(it)
        moments = [it for _r, _k, it in sorted((r, it[0], it) for its in by_moment.values()
                                               for r, it in enumerate(sorted(its)))]
        seq = [it for pair in zip_longest(kinds, moments) for it in pair if it is not None]
        turns += [(place, host, it) for place, it in enumerate(seq)]
    return {it[2] for *_x, it in sorted(turns, key=lambda x: x[:2])[:bound]}


def test_the_keeper_holds_the_first_of_the_order_whatever_order_the_events_come_in():
    import random
    rnd = random.Random(11)
    for _ in range(400):
        hosts, groups, moments = rnd.randint(1, 4), rnd.randint(1, 6), rnd.randint(1, 5)
        n, bound = rnd.randint(0, 160), rnd.randint(0, 90)
        # Few distances and times: ties at every cut, decided by the content number.
        items = [((rnd.randrange(4), rnd.randrange(3), i * 7919 % 1009, i, 0),
                  (f"h{rnd.randrange(hosts)}", f"g{rnd.randrange(groups)}", rnd.randrange(moments)), i)
                 for i in range(n)]
        want = _spec(items, bound)
        for _order in range(3):
            rnd.shuffle(items)
            k = S._Keeper(bound)
            k._room = bound + 1 + rnd.randrange(4)       # cut every few events, not once at the end
            for key, lane, p in items:
                k.offer(lane, key, p)
            held = k.held()
            assert {p for *_x, p in held} == want and len(held) == min(n, bound) and k.left == n - len(held)
            assert {p for *_x, p in S._ordered(items)[:bound]} == want
            least = S._least(items)
            assert k.mins == least and k.seen == Counter(lane[0] for _k, lane, _p in items)
            # Per (host, moment): its moments' part is held from the nearest
            # on, the mark is the nearest it gave up, and ``gone`` the nearest
            # distance either part gave up there.
            for at in {(lane[0], lane[2]) for _k, lane, _p in items}:
                here = [(key, lane) for key, lane, _p in items if (lane[0], lane[2]) == at]
                mine = sorted(key for key, lane in here if least[lane[:2]] != key)
                have = sorted(key for key, lane, _p in held if (lane[0], lane[2]) == at and least[lane[:2]] != key)
                assert have == mine[:len(have)]
                assert k.marks.get(at) == (mine[len(have)] if len(have) < len(mine) else None)
                out = [key[0] for key, lane in here if key not in {h[0] for h in held}]
                assert k.gone.get(at) == (min(out) if out else None)
            # A trim of what is held, told which held events are their
            # group's nearest, is a read under the smaller bound; the marks
            # refuse nothing that was held.
            named = {lane[:2]: key for key, lane, _p in held if least[lane[:2]] == key}
            assert {p for *_x, p in S._ordered(held, named)[:bound // 2]} == _spec(items, bound // 2)
            again = S._Keeper(bound, k.marks, k.mins, k.seen)
            for key, lane, p in held:
                again.offer(lane, key, p, new=False)
            assert {p for *_x, p in again.held()} == want and again.left == 0


def test_more_moments_than_places_fill_every_place_with_a_moments_nearest():
    k = S._Keeper(500)
    for m in range(600):
        for d in range(10):
            k.offer(("CORP-WS01", "|", m), (d, m + d, m, m * 10 + d, 0), (m, d))
    held = [p for *_x, p in k.held()]
    assert len(held) == 500 and {d for _m, d in held} == {0} and len({m for m, _d in held}) == 500


def _new_case(root):
    for sub in ("analysis", "reports", "exports", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID**: CASE-A\n", encoding="utf-8")
    return root


def _graph(case, nodes):
    (case / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes}), encoding="utf-8")


def _finding(statement, host="CORP-WS01", kind="claim", rows=(), status="new"):
    return {"kind": kind, "status": status, "host": host, "confidence": "LIKELY", "statement": statement,
            "indicators": list(rows)}


def _every(start, count, step=60, host="CORP-WS01", eid="4624", user="jane.doe"):
    from datetime import datetime, timedelta
    t0 = datetime.fromisoformat(start)
    return [[(t0 + timedelta(seconds=i * step)).strftime("%Y-%m-%d %H:%M:%S"), eid, host, user, "Security"]
            for i in range(count)]


def _state(case, name):
    return json.loads((case / "reports" / ".timeline_build" / "seeded.json").read_text())["tables"][name]


def _truthful(case, name):
    """Every event of the whole table inside a held span is in the store."""
    state = _state(case, name)
    seed = S._Seed(case.resolve(), TimelineBuilder.for_case(case))
    whole = seed.read(name, str(case / name), 10 ** 9, state.get("host") or "", {})["kept"]
    stored = {e.store_key() for e in _events(case)}
    inside = [e for e in whole for lo, hi in state["spans"].get(e.facts["tie"][2], [])
              if lo <= S._secs(e.timestamp) <= hi]
    assert inside and all(e.store_key() in stored for e in inside)
    return inside


def test_a_cut_table_holds_the_events_around_the_times_the_findings_state(case, monkeypatch):
    """No attacker_from anywhere, the real window path: the statement's two
    times anchor the table, none of the file's first rows is held. One kind
    of record: its nearest event (14:00, the earlier of two at no distance)
    is the kinds' part, the other 39 the two moments' turns."""
    monkeypatch.setattr(S._Seed, "window", _REAL_WINDOW)
    _graph(case, {"C0001": _finding(
        "jane.doe logged on to CORP-WS01 at 2031-05-19 14:00:00 and ran a tool at 2031-05-19 16:30:00.")})
    _bound(case, 40)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _every("2031-05-17 00:00:00", 3 * 1440))
    S.seed_case_timeline(case)
    assert sorted(e.timestamp for e in _events(case)) == (
        [f"2031-05-19 13:{m}:00" for m in range(50, 60)] + [f"2031-05-19 14:{m:02d}:00" for m in range(11)]
        + [f"2031-05-19 16:{m}:00" for m in range(21, 40)])
    row = _coverage(case)["analysis/sec_evtx.csv"]
    assert (row["RowsRead"], row["EventsHeld"], row["LeftOut"], row["Status"]) == ("4320", "40", "4280", "read")
    assert row["HeldSpans"] == "2031-05-19 13:49:01/2031-05-19 14:10:59; 2031-05-19 16:20:01/2031-05-19 16:39:59"
    assert len(_truthful(case, "analysis/sec_evtx.csv")) == 40


def test_the_same_rows_are_held_whatever_the_files_order_with_ties_at_the_cut(case, monkeypatch):
    import random
    _window(monkeypatch, CORP_WS01="2031-05-19T14:00:00")
    _bound(case, 21)
    rows = _every("2031-05-19 13:00:00", 120)
    rows += [["2031-05-19 13:50:00", "4624", "CORP-WS01", u, "Security"] for u in ("svc_a", "svc_b")]
    rows += [["2031-05-19 14:10:00", "4624", "CORP-WS01", u, "Security"] for u in ("svc_c", "svc_d")]
    seen = []
    for order in ("file", "reversed", "shuffled"):
        table = list(rows) if order == "file" else list(reversed(rows)) if order == "reversed" else \
            random.Random(5).sample(rows, len(rows))
        _table(case / "analysis" / "sec_evtx.csv", EVTX, table)
        S.seed_case_timeline(case)
        seen.append({(e.timestamp, e.user) for e in _events(case)})
    assert seen[0] == seen[1] == seen[2] and len(seen[0]) == 21
    assert sum(1 for t, _u in seen[0] if t.endswith("13:50:00")) == 2
    assert not any(t.endswith("14:10:00") for t, _u in seen[0])


def test_a_sparse_moment_keeps_its_few_events_beside_a_burst(case, monkeypatch):
    monkeypatch.setattr(S._Seed, "window", lambda self: {
        "hosts": {}, "estate": None, "moments": {"corp-ws01": ["2031-05-17 09:00:00", "2031-05-17 15:00:00"]}})
    _bound(case, 30)
    rows = _every("2031-05-17 09:00:00", 500, step=1) + _every("2031-05-17 15:00:00", 3)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, rows)
    S.seed_case_timeline(case)
    assert sorted(e.timestamp for e in _events(case)) == (
        [f"2031-05-17 09:00:{s:02d}" for s in range(27)] + ["2031-05-17 15:00:00", "2031-05-17 15:01:00",
                                                             "2031-05-17 15:02:00"])
    assert _coverage(case)["analysis/sec_evtx.csv"]["LeftOut"] == "473"


def test_a_file_tables_share_counts_events_and_keeps_a_creation_without_its_far_access(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T10:00:00")
    (case / "timeline_config.yaml").write_text(
        "max_store_events: 3\nmft_timestamp_fields: [Created0x10, LastModified0x10, LastAccess0x10]\n",
        encoding="utf-8")
    _table(case / "analysis" / "ws01_mft.csv", MFT, [
        [str(40 + i), ".\\Users\\jane.doe", f"f{i}.exe", ".exe", "False", "10", f"2031-05-17 10:00:{i * 20:02d}",
         "", "2034-01-01 00:00:00"] for i in range(3)])
    S.seed_case_timeline(case)
    held = _events(case)
    assert sorted((e.event_type, e.timestamp) for e in held) == [
        ("file_created", "2031-05-17 10:00:00"), ("file_created", "2031-05-17 10:00:20"),
        ("file_created", "2031-05-17 10:00:40")]
    row = _coverage(case)["analysis/ws01_mft.csv"]
    assert (row["EventsHeld"], row["LeftOut"]) == ("3", "3")
    _truthful(case, "analysis/ws01_mft.csv")


def test_a_file_row_with_two_equal_times_at_the_cut_is_held_alike_in_every_order(case, monkeypatch):
    """A file never changed states one time twice: its two events differ
    by their place in the row, never by the order rows were read."""
    import random
    _window(monkeypatch, CORP_WS01="2031-05-17T10:00:00")
    _bound(case, 3)
    rows = [[str(40 + i), ".", f"f{i}.dll", ".dll", "False", "10", t, t, ""]
            for i, t in enumerate(["2031-05-17 10:00:00", "2031-05-17 10:00:05", "2031-05-17 10:00:05"])]
    seen = []
    for table in (rows, list(reversed(rows)), random.Random(3).sample(rows, 3)):
        _table(case / "analysis" / "ws01_mft.csv", MFT, table)
        S.seed_case_timeline(case)
        seen.append(sorted((e.facts["fields"]["Path"], e.event_type) for e in _events(case)))
    assert seen[0] == seen[1] == seen[2] and len(seen[0]) == 3
    assert ("f0.dll", "file_created") in seen[0] and ("f0.dll", "file_modified") in seen[0]


def test_a_held_row_the_mapper_gives_no_event_leaves_its_place_empty(case, monkeypatch):
    """A row the reader lets through and the mapper drops, held at the cut:
    no farther event takes its place, it is counted apart, and every span
    stays true."""
    _window(monkeypatch, CORP_WS01="2031-05-17T08:30:00")
    _bound(case, 10)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(60))
    real = S.map_record
    monkeypatch.setattr(S, "map_record", lambda rec, ctx, cfg: None if rec.line_number == 31 else real(rec, ctx, cfg))
    S.seed_case_timeline(case)
    assert sorted(e.timestamp[11:16] for e in _events(case)) == [
        "08:25", "08:26", "08:27", "08:28", "08:29", "08:31", "08:32", "08:33", "08:34"]
    row = _coverage(case)["analysis/sec_evtx.csv"]
    assert (row["EventsHeld"], row["LeftOut"], row["Unmapped"]) == ("9", "50", "1")
    _truthful(case, "analysis/sec_evtx.csv")


def test_hosts_share_a_table_whatever_moments_the_others_borrow(case, monkeypatch, tmp_path):
    """One host with moments of its own, three that take all the case's:
    each keeps an equal part, and the first one's part is split between its
    own two moments as a table of that host alone would split it (its one
    kind's nearest, 10:00, beside nine turns of the two moments)."""
    monkeypatch.setattr(S._Seed, "window", lambda self: {
        "hosts": {}, "estate": None, "moments": {"corp-ws01": ["2031-05-17 10:00:00", "2031-05-17 13:00:00"]}})
    _bound(case, 40)
    rows = _every("2031-05-17 09:00:00", 200)
    for other in ("CORP-FS01", "CORP-DC01", "CORP-DB01"):
        rows += _every("2031-05-17 12:00:00", 30, host=other)
    _table(case / "analysis" / "all_evtx.csv", EVTX, rows)
    S.seed_case_timeline(case)

    def held(host):
        return sorted(e.timestamp[11:16] for e in _events(case) if e.host == host)
    ws01 = ["09:57", "09:58", "09:59", "10:00", "10:01", "10:02", "12:16", "12:17", "12:18", "12:19"]
    assert held("CORP-WS01") == ws01
    assert all(held(h) == [f"12:{m}" for m in range(20, 30)] for h in ("CORP-FS01", "CORP-DC01", "CORP-DB01"))
    assert _coverage(case)["analysis/all_evtx.csv"]["HeldSpans"].startswith("CORP-DB01 ")
    _truthful(case, "analysis/all_evtx.csv")
    # The host alone in its own table, under its part: the same events.
    alone = _new_case(tmp_path / "alone")
    _bound(alone, 10)
    _table(alone / "analysis" / "ws01_evtx.csv", EVTX, _every("2031-05-17 09:00:00", 200))
    S.seed_case_timeline(alone)
    assert sorted(e.timestamp[11:16] for e in _events(alone)) == ws01


def _kinds_over_years(root, bound):
    """A file table: two dense kinds seconds after the two moments (.dll at
    10:00, .tmp at 14:00, 30 files each) beside twelve small kinds of three
    files each spread over the two years before them, and one file that
    states no time."""
    (root / "timeline_config.yaml").write_text(
        f"max_store_events: {bound}\nmft_timestamp_fields: [Created0x10]\n", encoding="utf-8")
    rows = [[str(n), ".", f"{ext[1:]}{s}{ext}", ext, "False", "10", f"2031-05-17 {hour}:00:{s:02d}", "", ""]
            for n, (ext, hour) in enumerate(((".dll", 10), (".tmp", 14))) for s in range(1, 31)]
    rows += [[str(100 + i), ".", f"k{i}_{d}.k{i:02d}", f".k{i:02d}", "False", "10", f"{d}-{i + 1:02d} 00:00:00", "", ""]
             for i in range(12) for d in ("2029-03", "2029-09", "2030-03")]
    rows.append(["99", ".", "undated.dll", ".dll", "False", "10", "", "", ""])     # states no time: NotAdmitted
    _table(root / "analysis" / "ws01_mft.csv", MFT, rows)


def _held_kinds(root):
    out: dict = {}
    for e in _events(root):
        name = e.facts["fields"]["Path"]
        out.setdefault(name.rsplit(".", 1)[1], []).append(e.timestamp)
    return {k: sorted(v) for k, v in out.items()}


def test_every_kind_keeps_its_nearest_and_the_moments_take_the_rest_before_far_seconds(
        case, monkeypatch, reads, tmp_path):
    """Kinds and moments take turns: the fourteen kinds' nearest events
    first, then the moments' next nearest; no small kind's farther file
    comes before a dense kind's file seconds from a moment. Under a share
    below twice the kinds, the kinds nearest the moments keep theirs and
    the moments still take half; a trim equals a fresh read."""
    window = {"hosts": {}, "estate": None, "moments": {"corp-ws01": ["2031-05-17 10:00:00", "2031-05-17 14:00:00"]}}
    monkeypatch.setattr(S._Seed, "window", lambda self: window)
    _kinds_over_years(case, 40)
    S.seed_case_timeline(case)
    held = _held_kinds(case)
    assert held["dll"] == [f"2031-05-17 10:00:{s:02d}" for s in range(1, 15)]
    assert held["tmp"] == [f"2031-05-17 14:00:{s:02d}" for s in range(1, 15)]
    assert all(held[f"k{i:02d}"] == [f"2030-03-{i + 1:02d} 00:00:00"] for i in range(12)) and len(held) == 14
    row = _coverage(case)["analysis/ws01_mft.csv"]
    assert (row["RowsRead"], row["EventsHeld"], row["LeftOut"], row["NotAdmitted"]) == ("97", "40", "56", "1")
    assert row["HeldSpans"] == "2031-05-17 09:59:46/2031-05-17 10:00:14; 2031-05-17 13:59:46/2031-05-17 14:00:14"
    _truthful(case, "analysis/ws01_mft.csv")
    # Fourteen kinds, a share of 16: the kinds take eight places (the two
    # dense ones and the six small ones nearest), the moments eight.
    del reads[:]
    (case / "timeline_config.yaml").write_text("max_store_events: 16\nmft_timestamp_fields: [Created0x10]\n",
                                               encoding="utf-8")
    S.seed_case_timeline(case)
    assert reads == []
    held = _held_kinds(case)
    assert held["dll"] == [f"2031-05-17 10:00:{s:02d}" for s in range(1, 6)]
    assert held["tmp"] == [f"2031-05-17 14:00:{s:02d}" for s in range(1, 6)]
    assert sorted(held) == ["dll", "k06", "k07", "k08", "k09", "k10", "k11", "tmp"]
    assert all(held[f"k{i:02d}"] == [f"2030-03-{i + 1:02d} 00:00:00"] for i in range(6, 12))
    trimmed = _coverage(case)["analysis/ws01_mft.csv"]
    assert trimmed["HeldSpans"] == "2031-05-17 09:59:55/2031-05-17 10:00:05; 2031-05-17 13:59:55/2031-05-17 14:00:05"
    _truthful(case, "analysis/ws01_mft.csv")
    fresh = _new_case(tmp_path / "fresh")
    _kinds_over_years(fresh, 16)
    S.seed_case_timeline(fresh)
    assert _held_kinds(fresh) == held and _coverage(fresh)["analysis/ws01_mft.csv"]["HeldSpans"] == trimmed["HeldSpans"]


def test_a_burst_on_one_host_takes_no_event_of_the_other(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00", CORP_FS01="2031-05-17T08:00:00")
    _bound(case, 20)
    _table(case / "analysis" / "all_evtx.csv", EVTX,
           _every("2031-05-17 08:00:00", 1000, step=1, host="CORP-FS01") + _every("2031-05-17 08:00:00", 5))
    S.seed_case_timeline(case)
    assert sum(1 for e in _events(case) if e.host == "CORP-WS01") == 5
    assert sum(1 for e in _events(case) if e.host == "CORP-FS01") == 15


def test_a_table_trimmed_without_a_read_holds_what_a_fresh_read_under_that_share_holds(
        case, monkeypatch, reads, tmp_path):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:30:00", CORP_FS01="2031-05-17T08:30:00")
    _bound(case, 40)
    rows = _logons(60) + _logons(45, host="CORP-FS01")
    _table(case / "analysis" / "ws01_evtx.csv", EVTX, rows)
    S.seed_case_timeline(case)
    before = _state(case, "analysis/ws01_evtx.csv")["spans"]
    del reads[:]
    _table(case / "analysis" / "new_evtx.csv", EVTX, _logons(10, hour=10))
    S.seed_case_timeline(case)
    assert reads == ["analysis/new_evtx.csv"]
    trimmed = _coverage(case)["analysis/ws01_evtx.csv"]
    assert trimmed["EventsHeld"] == "30" and trimmed["LeftOut"] == "75"
    after = _state(case, "analysis/ws01_evtx.csv")["spans"]
    assert all(any(a[0] <= lo and hi <= a[1] for a in before[h]) for h, spans in after.items() for lo, hi in spans)
    _truthful(case, "analysis/ws01_evtx.csv")
    kept = {e.store_key() for e in _events(case) if e.facts["table"] == "analysis/ws01_evtx.csv"}
    fresh = _new_case(tmp_path / "fresh")
    _bound(fresh, 30)
    _table(fresh / "analysis" / "ws01_evtx.csv", EVTX, rows)
    S.seed_case_timeline(fresh)
    assert {e.store_key() for e in _events(fresh)} == kept
    assert _coverage(fresh)["analysis/ws01_evtx.csv"]["HeldSpans"] == trimmed["HeldSpans"]


def test_a_kept_table_trimmed_under_changed_moments_only_narrows_its_spans(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:30:00")
    _bound(case, 20)
    table = _table(case / "analysis" / "ws01_evtx.csv", EVTX, _logons(60))
    S.seed_case_timeline(case)
    before = _state(case, "analysis/ws01_evtx.csv")["spans"]["CORP-WS01"]
    table.unlink()
    _window(monkeypatch, CORP_WS01="2031-05-17T08:22:00")
    _bound(case, 8)
    S.seed_case_timeline(case)
    t = _state(case, "analysis/ws01_evtx.csv")
    assert t["status"] == "kept, source unreadable" and t["held"] == 8
    assert sorted(e.timestamp[11:16] for e in _events(case)) == [f"08:{m}" for m in range(20, 28)]
    # The read was about 08:30, the trim about 08:22 (it gave up 08:28):
    # the read's span cut to what the trim still claims.
    assert before == [[S._secs("2031-05-17 08:20:01"), S._secs("2031-05-17 08:39:59")]]
    assert t["spans"]["CORP-WS01"] == [[S._secs("2031-05-17 08:20:01"), S._secs("2031-05-17 08:27:59")]]


def test_a_moment_that_did_not_move_opens_nothing_and_an_older_store_is_rebuilt(case, monkeypatch, reads):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:30:00")
    _bound(case, 10)
    _table(case / "analysis" / "sec_evtx.csv", EVTX, _logons(60))
    S.seed_case_timeline(case)
    S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"]
    path = case / "reports" / ".timeline_build" / "seeded.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "format": 3}))
    S.seed_case_timeline(case)
    assert reads == ["analysis/sec_evtx.csv"] * 2 and json.loads(path.read_text())["format"] == S.FORMAT


def test_the_moments_of_a_host_are_its_own_and_those_of_findings_about_no_host(case, monkeypatch):
    window = {"hosts": {"CORP-WS01": [("2031-05-17 07:00:00", "C0003")]}, "estate": ("2031-05-17 07:00:00", "C0003"),
              "moments": {"corp-ws01": ["2031-05-17 09:00:00"], "corp-fs01": ["2031-05-17 11:00:00"],
                          "": ["2031-05-17 12:00:00"]}}
    monkeypatch.setattr(S._Seed, "window", lambda self: window)
    seed = S._Seed(case.resolve(), TimelineBuilder.for_case(case))
    at = [S._secs(f"2031-05-17 {h}:00:00") for h in ("07", "09", "11", "12")]
    assert seed.moments_of("corp-ws01.corp.example") == [at[0], at[1], at[3]]
    assert seed.moments_of("CORP-FS01") == [at[2], at[3]]
    assert seed.moments_of("CORP-DC01") == at and seed.moments_of("") == at


def _mapped_times(reader, row, cfg, path):
    from plugins.timeline_builder.mapper.forensic import MapContext, map_record
    rec = reader.record(row, 1, path)
    events = map_record(rec, MapContext(original_tool="t"), cfg) if rec is not None else None
    return [e.timestamp for e in (events if isinstance(events, list) else [events] if events else [])]


_READER_ROWS = {
    "EvtxCsvReader": ("ws01_evtx.csv", [
        {"TimeCreated": "2031-05-17 08:00:00.1234567", "EventId": "4624", "Computer": "CORP-WS01",
         "UserName": "jane.doe", "Channel": "Security"},
        {"TimeCreated": "2031-05-17T08:00:00+02:00", "EventId": "4688", "Computer": "CORP-WS01",
         "UserName": "SYSTEM", "Channel": "Security"},
        {"TimeCreated": "05/17/2031 08:00:00", "EventId": "4720", "Computer": "", "UserName": "", "Channel": ""},
        {"TimeCreated": "garbled", "EventId": "4624", "Computer": "CORP-WS01", "UserName": "", "Channel": ""},
        {"TimeCreated": "", "EventId": "4624", "Computer": "CORP-WS01", "UserName": "", "Channel": ""}]),
    "GenericCsvReader": ("siem_out.csv", [
        {"date": "2031-05-17", "time": "08:00:00", "EventID": "4625", "host": "CORP-WS01"},
        {"date": "2031-05-17", "time": "", "EventID": "4625", "host": "CORP-WS01"}]),
    "MftCsvReader": ("ws01_mft.csv", [
        {"EntryNumber": "41", "ParentPath": ".\\Users\\jane.doe", "FileName": "tool.exe", "Extension": ".exe",
         "IsDirectory": "False", "FileSize": "10", "Created0x10": "2031-05-17 08:00:00.1000000",
         "LastModified0x10": "2031-05-17 08:00:00.1000000", "LastAccess0x10": "2031-05-18 09:00:00"},
        {"EntryNumber": "42", "ParentPath": ".", "FileName": "note.txt", "Extension": ".txt",
         "IsDirectory": "False", "FileSize": "10", "Created0x10": "", "LastModified0x10": "2031-05-17 08:05:00",
         "LastAccess0x10": ""}]),
    "UsnCsvReader": ("ws01_j.csv", [
        {"Name": "a.txt", "Extension": ".txt", "EntryNumber": "7", "ParentPath": ".",
         "UpdateTimestamp": "2031-05-17 08:00:00.5", "UpdateReasons": "FileDelete|Close", "SourceFile": "$J"},
        {"Name": "b.txt", "Extension": ".txt", "EntryNumber": "8", "ParentPath": ".",
         "UpdateTimestamp": "2031-05-17 08:01:00", "UpdateReasons": "DataExtend", "SourceFile": "$J"},
        {"Name": "", "Extension": "", "EntryNumber": "9", "ParentPath": ".",
         "UpdateTimestamp": "2031-05-17 08:02:00", "UpdateReasons": "DataExtend", "SourceFile": "$J"}]),
    "PrefetchCsvReader": ("ws01_prefetch.csv", [
        {"ExecutableName": "TOOL.EXE", "LastRun": "2031-05-17 08:00:00", "RunCount": "2",
         "SourceFilename": "TOOL.EXE-1A2B3C4D.pf"},
        {"ExecutableName": "", "LastRun": "2031-05-17 08:00:00", "RunCount": "1", "SourceFilename": "x.pf"}]),
    "RegistryCsvReader": ("ws01_registry.csv", [
        {"BatchKeyPath": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "BatchValueName": "upd",
         "ProgramName": "C:\\Users\\jane.doe\\upd.exe", "Timestamp": "", "NameKeyLastWrite": "",
         "ParametersKeyLastWrite": "2031-05-17 08:00:00"},
        {"BatchKeyPath": "", "BatchValueName": "x", "ProgramName": "", "Timestamp": "2031-05-17 08:00:00",
         "NameKeyLastWrite": "", "ParametersKeyLastWrite": ""}]),
    "TimestampedCsvReader": ("sessions.csv", [
        {"StartDate": "2031-05-17 08:00:00", "UserName": "jane.doe", "ClientName": "CORP-WS01",
         "ClientAddress": "10.0.0.5"},
        {"StartDate": "", "UserName": "jane.doe", "ClientName": "CORP-WS01", "ClientAddress": "10.0.0.5"}]),
}


@pytest.mark.parametrize("case_list", ["", ("mft_timestamp_fields: [Created0x10, LastAccess0x10]\n"
                                            "include_event_types: [file_deleted, file_created, file_accessed]\n")])
def test_every_readers_moments_are_the_times_its_mapper_gives(tmp_path, case_list):
    from plugins.timeline_builder.config import TimelineConfig
    from plugins.timeline_builder.mapper import readers as R
    (tmp_path / "timeline_config.yaml").write_text(case_list, encoding="utf-8")
    cfg = TimelineConfig.load(tmp_path)
    for name, (path, rows) in _READER_ROWS.items():
        reader = getattr(R, name)
        # What the seed asks of a row: the reader's test, then its times.
        wanted, times = reader.wanted(rows[0], cfg), reader.moments(rows[0], cfg)
        for row in rows:
            assert (times(row) if wanted(row) else []) == _mapped_times(reader, row, cfg, path), (name, row)
    # Each list drops something somewhere, so the check is not vacuous.
    dropped = sum(not _mapped_times(getattr(R, n), r, cfg, p) for n, (p, rows) in _READER_ROWS.items() for r in rows)
    assert dropped >= (5 if case_list else 4)


def test_the_curated_window_opens_at_a_hosts_own_start_else_the_earliest_lead_it_is_given():
    w = {"hosts": {"CORP-FS01": [("2031-05-19 14:30:00", "C0009")]}, "estate": ("2031-05-19 14:30:00", "C0009"),
         "finding_starts": {"corp-fs01": "2031-05-19 14:00:00", "corp-ws01": "2031-05-19 14:00:00",
                            "": "2031-05-19 15:00:00", "corp-db01": "2031-05-19 16:00:00"}}
    assert S.window_start(w, "CORP-FS01") == "2031-05-19 14:30:00"          # a typed start wins
    assert S.window_start(w, "corp-ws01.corp.example") == "2031-05-19 14:00:00"
    assert S.window_start(w, "CORP-DB01") == S.window_start(w, "CORP-DC01") == "2031-05-19 14:30:00"
    lone = {"hosts": {}, "estate": None, "finding_starts": {"corp-ws01": "2031-05-19 14:00:00"}}
    assert S.window_start(lone, "CORP-DC01") == "2031-05-19 14:00:00"
    assert S.window_start({"hosts": {}, "estate": None}, "CORP-WS01") is None


def _tsv(case):
    with open(case / "reports" / "master_timeline.tsv", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def test_the_timeline_shows_the_rows_at_the_findings_times_with_no_typed_start(case, monkeypatch):
    """End to end, the real window path, no attacker_from: a logon of the
    account the statement writes as domain\\user, a process run as SYSTEM
    and a file created at the findings' times are in the timeline; a file
    two minutes before the earliest moment that holds no finding value is
    not (the window is one-sided); a finding about no host opens every
    host's window; a typed first_seen moves the store, never the window."""
    from plugins.timeline_builder.finalize import finalize_timeline
    monkeypatch.setattr(S._Seed, "window", _REAL_WINDOW)
    _graph(case, {
        "C0001": _finding("CORP\\jane.doe logged on to CORP-WS01 at 2031-05-19 14:00:00; a tool ran as SYSTEM at "
                          "2031-05-19 14:05:00.", rows=[{"type": "account", "value": "CORP\\jane.doe",
                                                         "first_seen": "2031-05-18 09:00:00",
                                                         "seen_basis": "stated"}]),
        "N0001": _finding("Files were encrypted across the estate from 2031-05-19 15:00:00.", host="",
                          kind="conclusion")})
    _bound(case, 60)
    ws01 = _every("2031-05-17 00:00:00", 432, step=600, user="svc_backup")
    ws01 += [["2031-05-19 14:00:00", "4624", "CORP-WS01", "CORP\\jane.doe", "Security"],
             ["2031-05-19 14:05:00", "4688", "CORP-WS01", "SYSTEM", "Security"],
             ["2031-05-18 09:00:00", "4720", "CORP-WS01", "SYSTEM", "Security"]]
    _table(case / "analysis" / "ws01_evtx.csv", EVTX, ws01)
    _table(case / "analysis" / "dc01_evtx.csv", EVTX, [
        ["2031-05-19 13:00:00", "4688", "CORP-DC01", "SYSTEM", "Security"],
        ["2031-05-19 15:10:00", "4688", "CORP-DC01", "SYSTEM", "Security"]])
    _table(case / "analysis" / "ws01_mft.csv", MFT, [
        ["41", ".\\Users\\Public", "early.exe", ".exe", "False", "10", "2031-05-19 13:58:00", "", ""],
        ["42", ".\\Users\\Public", "late.exe", ".exe", "False", "10", "2031-05-19 14:06:00", "", ""]])
    finalize_timeline(case_dir=case)
    window = S.case_window(case)
    assert S.window_start(window, "CORP-WS01") == "2031-05-19 14:00:00"
    assert S.window_start(window, "CORP-DC01") == "2031-05-19 15:00:00"
    assert _coverage(case)["analysis/ws01_evtx.csv"]["LeftOut"] != "0"
    assert "2031-05-18 09:00:00" in {e.timestamp for e in _events(case)}
    # (The file table names no host: its rows take the one its name gives.)
    rows = {(r["Timestamp"], r["Machine"]) for r in _tsv(case)}
    assert {("2031-05-19 14:00:00", "CORP-WS01"), ("2031-05-19 14:05:00", "CORP-WS01"),
            ("2031-05-19 14:06:00", "WS01"), ("2031-05-19 15:10:00", "CORP-DC01")} <= rows
    assert not rows & {("2031-05-19 13:58:00", "WS01"), ("2031-05-19 13:00:00", "CORP-DC01")}

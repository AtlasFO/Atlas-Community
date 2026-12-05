"""C2 item 3 (ATLAS_STACK): table_pivot stacks a column across hosts and
reads the values few hosts hold, over tables, the contents index or a prior
call's output. Invented fixtures only (CORP-WS01..03, svc_kit.exe,
jane.doe)."""
from __future__ import annotations

import json
import shutil

import pytest

from core.stack import stack

PROCS = {
    "CORP-WS01": [("explorer.exe", "running"), ("svchost.exe", "running"), ("notepad.exe", "stopped")],
    "CORP-WS02": [("explorer.exe", "running"), ("svchost.exe", "running"), ("svc_kit.exe", "running")],
    "CORP-WS03": [("explorer.exe", "running"), ("svchost.exe", "running")],
}


@pytest.fixture
def case(tmp_path):
    (tmp_path / ".atlas").mkdir()
    (tmp_path / "analysis").mkdir()
    links = []
    for host, rows in PROCS.items():
        name = f"analysis/{host.lower()}-pslist.csv"
        (tmp_path / name).write_text("Name,Status,StartTime\n" + "".join(
            f"{n},{st},2031-01-0{i + 1} 10:00:00\n" for i, (n, st) in enumerate(rows)))
        links.append({"label": host, "path": name})
    (tmp_path / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": links}))
    return tmp_path


def test_rare_order_lists_the_one_host_value_first(case):
    r = stack(str(case), "analysis/*-pslist.csv", ["Name"], ["Status=running"], "rare", None, 25, 0)
    first = r["groups"][0]
    assert first["Name"] == "svc_kit.exe" and first["units"] == 1 and first["unit_names"] == ["CORP-WS02"]
    assert r["tail_1"] == 1 and r["distinct_groups"] == 3 and first["first"] == "2031-01-03 10:00:00"
    common = stack(str(case), "analysis/*-pslist.csv", ["Name"], ["Status=running"], "common", None, 25, 0)
    assert [g["Name"] for g in common["groups"]][:2] == ["explorer.exe", "svchost.exe"]


def test_several_tables_without_gawk_are_counted_by_the_row_loop(case, monkeypatch):
    # The native pass is a speed-up: with no gawk each table is counted as
    # it is alone, never refused for the split.
    real = shutil.which
    monkeypatch.setattr("core.stack.shutil.which", lambda n: None if n == "gawk" else real(n))
    r = stack(str(case), "analysis/*-pslist.csv", ["Name"], None, "rare", None, 25, 0)
    assert r["success"] and "errors" not in r and "gate" not in r, r
    assert [(s["source"], s["rows"], s["counted"]) for s in r["sources"]] == [
        (f"analysis/{h.lower()}-pslist.csv", len(rows), "rows") for h, rows in PROCS.items()]
    assert [(g["Name"], g["units"]) for g in r["groups"][:2]] == [("notepad.exe", 1), ("svc_kit.exe", 1)]
    ok = stack(str(case), "analysis/*-pslist.csv", ["Name"], ["Status=running"], "rare", None, 25, 0)
    assert ok["groups"][0]["Name"] == "svc_kit.exe" and {s["counted"] for s in ok["sources"]} == {"grep"}


def _two_tables(tmp_path, first: str, first_body: str):
    (tmp_path / ".atlas").mkdir()
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / first).write_text(first_body)
    (tmp_path / "analysis" / "b.csv").write_text("Name,Status\n" + "kit.exe,running\n" * 2)
    return [f"analysis/{first}", "analysis/b.csv"]


def test_a_table_the_scan_bound_ends_is_a_capped_source_of_the_row_loop(tmp_path, monkeypatch):
    # Its first rows stand in the groups with their source, marked capped at
    # the source and the head, as one table alone reports it.
    monkeypatch.setattr("core.stack._gawk", lambda: "")
    monkeypatch.setattr("tools.tabular.MAX_SCAN_ROWS", 3)
    paths = _two_tables(tmp_path, "a.csv", "Name,Status\n" + "kit.exe,running\n" * 6)
    r = stack(str(tmp_path), paths, ["Name"], None, "common", None, 25, 0)
    assert r["success"] and "errors" not in r, r
    assert [(s["source"], s["rows"], s.get("scan_capped"), s.get("rows_scanned")) for s in r["sources"]] == [
        ("analysis/a.csv", 3, True, 3), ("analysis/b.csv", 2, None, None)]
    assert r["scan_capped"] is True and r["scan_capped_at"] == 3 and list(r)[1] == "scan_capped"
    assert [(g["Name"], g["rows"], g["units"]) for g in r["groups"]] == [("kit.exe", 5, 2)]
    from core.middleware import _result_meta
    assert _result_meta(r, "table_pivot")["scan_capped"] is True      # counts_whole credits nothing


def test_a_table_whose_read_fails_mid_file_adds_none_of_its_rows(tmp_path, monkeypatch):
    monkeypatch.setattr("core.stack._gawk", lambda: "")
    paths = _two_tables(tmp_path, "a.jsonl", '{"Name": "kit.exe"}\n' * 2 + "not a record\n")
    r = stack(str(tmp_path), paths, ["Name"], None, "common", None, 25, 0)
    assert [s["source"] for s in r["sources"]] == ["analysis/b.csv"] and "scan_capped" not in r, r
    assert [(g["Name"], g["rows"], g["units"]) for g in r["groups"]] == [("kit.exe", 2, 1)]
    assert len(r["errors"]) == 1 and r["errors"][0].startswith("analysis/a.jsonl: JSONDecodeError"), r["errors"]



@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_counts_without_a_filter(case):
    r = stack(str(case), "analysis/*-pslist.csv", ["Name"], None, "rare", None, 25, 0)
    assert {s["counted"] for s in r["sources"]} == {"native"}
    assert [(g["Name"], g["units"]) for g in r["groups"][:2]] == [("notepad.exe", 1), ("svc_kit.exe", 1)]


def test_a_missing_table_is_reported_and_the_rest_counted(case):
    r = stack(str(case), ["analysis/corp-ws01-pslist.csv", "analysis/nope.csv"], ["Name"], ["Status=running"],
              "rare", None, 25, 0)
    assert r["errors"] == ["analysis/nope.csv: no such table in the case"] and r["distinct_groups"] == 2


def test_the_index_is_a_population(tmp_path, monkeypatch):
    from tests.core.test_contents_index import _body, _build, _image, _links, _plan
    root = tmp_path / "case"
    for d in ("evidence/disk", ".atlas", "analysis", "exports"):
        (root / d).mkdir(parents=True)
    import core.execution_log as elog
    elog.log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    std = [_body("Windows/System32/cmd.exe", "200-128-1"), _body("Windows/System32/kernel32.dll", "201-128-1")]
    _links(root, [("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-WS02", "evidence/disk/corp-ws02.raw")])
    _plan(root, [_image(root, "corp-ws01.raw"), _image(root, "corp-ws02.raw")])
    _build(root, monkeypatch, {"corp-ws01.raw": std,
                               "corp-ws02.raw": std + [_body("Users/jane.doe/kit.exe", "300-128-1"),
                                                       _body("Users/jane.doe/notes.txt", "301-128-1")]})
    r = stack(str(root), "index", ["name"], ["extension~^(exe|dll)$"], "rare", None, 25, 0)
    assert r["groups"][0]["name"] == "kit.exe" and r["groups"][0]["unit_names"] == ["CORP-WS02"]
    assert r["tail_1"] == 1 and r["distinct_groups"] == 3
    bad = stack(str(root), "index", ["owner"], None, "rare", None, 25, 0)
    assert bad["success"] is False and "owner" in bad["error"]


def test_a_prior_calls_tree_output_is_flattened(tmp_path, monkeypatch):
    from core.execution_log import ExecutionLog
    (tmp_path / "analysis").mkdir()
    log = ExecutionLog()
    log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    tree = [{"ImageFileName": "System", "__children": [
        {"ImageFileName": "smss.exe", "__children": [{"ImageFileName": "svc_kit.exe", "__children": []}]}]}]
    spill = tmp_path / "analysis" / "pstree.json"
    spill.write_text(json.dumps(tree))
    cid = log.record_tool_call(cmd="vol windows.pstree", success=True, truncated=True, retries=0, exit_code=0,
                               stderr="", stdout_excerpt="[", stdout_file=str(spill))
    r = stack(str(tmp_path), f"call:{cid}", ["ImageFileName"], None, "common", None, 25, 0)
    assert sorted(g["ImageFileName"] for g in r["groups"]) == ["System", "smss.exe", "svc_kit.exe"]
    assert r["source_call_ids"] == [cid]


# Records that leave fields out or append some: no count of ";" they agree on.
_RAGGED = ("num;date;time;action;src;dst\n"
           "1;2031-03-10;10:00:00;accept;10.0.0.5;203.0.113.9\n"
           "2;2031-03-10;10:00:01;accept\n"
           "3;2031-03-10;10:00:02;drop;rule7;inzone;10.0.0.6;203.0.113.9\n"
           "4;2031-03-10;10:00:03;accept;10.0.0.7;203.0.113.9\n")


def test_a_prior_calls_ragged_table_output_is_stacked_by_its_columns(tmp_path, monkeypatch):
    from core.execution_log import ExecutionLog
    (tmp_path / "analysis").mkdir()
    log = ExecutionLog()
    log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    spill = tmp_path / "analysis" / "connections.txt"
    spill.write_text(_RAGGED)
    cid = log.record_tool_call(cmd="fwlog export", success=True, truncated=True, retries=0, exit_code=0,
                               stderr="", stdout_excerpt="num;", stdout_file=str(spill))
    r = stack(str(tmp_path), f"call:{cid}", ["action"], None, "common", None, 25, 0)
    assert [(g["action"], g["rows"]) for g in r["groups"]] == [("accept", 3), ("drop", 1)]
    # A cell a short row does not have is empty, as in the row loop: never a group named "None".
    by_src = stack(str(tmp_path), f"call:{cid}", ["src"], None, "common", None, 25, 0)
    assert sorted(g["src"] for g in by_src["groups"]) == ["", "10.0.0.5", "10.0.0.7", "rule7"]
    # A predicate on that cell excludes the short row on both paths: call output and table file agree.
    (tmp_path / "analysis" / "connections.csv").write_text(_RAGGED)
    pred = ["src!=10.0.0.5"]
    via_call = stack(str(tmp_path), f"call:{cid}", ["action"], pred, "common", None, 25, 0)
    via_table = stack(str(tmp_path), "analysis/connections.csv", ["action"], pred, "common", None, 25, 0)
    assert [(g["action"], g["rows"]) for g in via_call["groups"]] == [("accept", 1), ("drop", 1)]
    assert [(g["action"], g["rows"]) for g in via_table["groups"]] == [("accept", 1), ("drop", 1)]


@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_splits_a_ragged_table_as_the_row_loop_does(tmp_path):
    from tools.tabular import table_pivot
    (tmp_path / "analysis").mkdir()
    for name in ("a", "b"):
        (tmp_path / "analysis" / f"{name}.csv").write_text(_RAGGED)
    r = stack(str(tmp_path), "analysis/*.csv", ["action"], None, "common", None, 25, 0)
    assert {s["counted"] for s in r["sources"]} == {"native"}
    one = table_pivot(str(tmp_path / "analysis" / "a.csv"), ["action"])["groups"]
    assert [(g["action"], g["rows"]) for g in r["groups"]] == [(g["action"], 2 * g["count"]) for g in one]


def test_one_table_in_common_order_is_todays_pivot(case, monkeypatch):
    from tools.tabular import table_pivot
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    r = table_pivot(str(case / "analysis/corp-ws02-pslist.csv"), ["Status"])
    assert r["groups"] == [{"Status": "running", "count": 3}] and "units" not in r["groups"][0]


@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_reads_crlf_and_takes_the_earliest_and_latest_time(tmp_path):
    (tmp_path / "analysis").mkdir()
    rows = [("explorer.exe", "2031-01-05 10:00:00"), ("kit.exe", "2031-01-09 10:00:00"),
            ("explorer.exe", "2031-01-01 10:00:00"), ("explorer.exe", "2031-01-03 10:00:00")]
    for host in ("a", "b"):
        (tmp_path / "analysis" / f"{host}.csv").write_bytes(
            ("Name,Time\r\n" + "".join(f"{n},{t}\r\n" for n, t in rows)).encode())
    r = stack(str(tmp_path), "analysis/*.csv", ["Name"], None, "common", None, 25, 0)
    first = r["groups"][0]
    assert first["Name"] == "explorer.exe" and first["rows"] == 6          # no "\r" kept on the last column
    assert (first["first"], first["last"]) == ("2031-01-01 10:00:00", "2031-01-05 10:00:00")


@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_counts_the_rows_a_window_cannot_place(tmp_path):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "a.csv").write_text("Name,Status,Time\nkit.exe,running,2031-01-05 10:00:00\n"
                                                 "kit.exe,running,\nexplorer.exe,stopped,\"\"\n")
    (tmp_path / "analysis" / "b.csv").write_text("Name,Status,Time\nkit.exe,running,2031-01-06 10:00:00\n")
    for where in (None, ["Status=running"]):                                # the plain pass and the grep-fed one
        r = stack(str(tmp_path), "analysis/*.csv", ["Name"], where, "common", None, 25, 0, "2031-01-01", "2031-12-31")
        assert {s["counted"] for s in r["sources"]} == {"native"}
        assert [(g["Name"], g["rows"]) for g in r["groups"]] == [("kit.exe", 2)]
        assert r["untimed_rows"] == (2 if where is None else 1) and "untimed_note" in r
        assert [s.get("untimed_rows") for s in r["sources"]] == [r["untimed_rows"], None]
    none = stack(str(tmp_path), "analysis/*.csv", ["Name"], ["Name=explorer.exe"], "common", None, 25, 0,
                 "2031-01-01", "2031-12-31")
    assert none["groups"] == [] and none["untimed_rows"] == 1               # no zero the pass did not count
    plain = stack(str(tmp_path), "analysis/*.csv", ["Name"], None, "common", None, 25, 0)
    assert "untimed_rows" not in plain and {g["Name"]: g["rows"] for g in plain["groups"]} == {
        "kit.exe": 3, "explorer.exe": 1}


def test_too_many_distinct_values_refuse_the_call(case, monkeypatch):
    monkeypatch.setattr("core.stack.MAX_STACK_KEYS", 2)
    r = stack(str(case), "analysis/corp-ws01-pslist.csv", ["Name"], None, "rare", None, 25, 0)
    assert r["success"] is False and r["gate"] == "stack_too_many_values" and "Name" in r["error"]
    assert 'where=["<column>=<value>"]' in r["error"] and "path=<glob>" in r["error"]
    assert "time_start=<date>" in r["error"] and len(r["narrow_with"]) == 4


def test_a_month_first_time_column_is_labelled_file_order(tmp_path):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "t.csv").write_text(
        "Name,Date\nkit.exe,03/01/2031 10:00:00\nkit.exe,01/15/2032 10:00:00\nkit.exe,12/31/2030 10:00:00\n")
    r = stack(str(tmp_path), "analysis/t.csv", ["Name"], None, "rare", None, 25, 0)
    g = r["groups"][0]
    assert r["time_order"].startswith("file order")
    assert (g["first"], g["last"]) == ("2031-03-01 10:00:00", "2030-12-31 10:00:00")
    iso = tmp_path / "analysis" / "i.csv"
    iso.write_text("Name,Date\nkit.exe,2031-03-01 10:00:00\nkit.exe,2030-12-31 10:00:00\n")
    r2 = stack(str(tmp_path), "analysis/i.csv", ["Name"], None, "rare", None, 25, 0)
    assert "time_order" not in r2 and r2["groups"][0]["first"] == "2030-12-31 10:00:00"


@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_labels_a_month_first_column_file_order(tmp_path):
    (tmp_path / "analysis").mkdir()
    for name in ("a", "b"):
        (tmp_path / "analysis" / f"{name}.csv").write_text(
            "Name,Date\nkit.exe,03/01/2031 10:00:00\nkit.exe,12/31/2030 10:00:00\n")
    r = stack(str(tmp_path), "analysis/*.csv", ["Name"], None, "rare", None, 25, 0)
    assert r["time_order"].startswith("file order") and {s["counted"] for s in r["sources"]} == {"native"}
    assert (r["groups"][0]["first"], r["groups"][0]["last"]) == ("2031-03-01 10:00:00", "2030-12-31 10:00:00")


def test_time_order_is_decided_once_per_table(tmp_path):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "t.csv").write_text(
        "Name,Date\nkit.exe,03/01/2031 10:00:00\nzz.exe,2031-05-01 10:00:00\nzz.exe,2031-04-01 10:00:00\n")
    r = stack(str(tmp_path), "analysis/t.csv", ["Name"], None, "common", None, 25, 0)
    zz = next(g for g in r["groups"] if g["Name"] == "zz.exe")
    assert r["time_order"].startswith("file order") and (zz["first"], zz["last"]) == (
        "2031-05-01 10:00:00", "2031-04-01 10:00:00")


def test_epoch_columns_of_mixed_lengths_are_file_order(tmp_path):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "m.csv").write_text("Name,Timestamp\nkit.exe,999999999\nkit.exe,1000000000\n")
    (tmp_path / "analysis" / "s.csv").write_text("Name,Timestamp\nkit.exe,1900000000\nkit.exe,1000000000\n")
    assert "time_order" in stack(str(tmp_path), "analysis/m.csv", ["Name"], None, "common", None, 25, 0)
    assert "time_order" not in stack(str(tmp_path), "analysis/s.csv", ["Name"], None, "common", None, 25, 0)


# Unix time counts: 1931000000 is 2031-03-11 12:53:20 UTC, 1931040000 the
# next midnight, 1931126399 that day's last second.
EPOCH_ROWS = (("x.exe", 1931000000), ("y.exe", 1931086400), ("y.exe", 1931090000), ("z.exe", 1931172800))


@pytest.mark.parametrize("scale", [1, 1000])
def test_an_epoch_time_column_gives_first_and_last_and_takes_a_window(tmp_path, scale):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "e.csv").write_text(
        "Name,Timestamp\n" + "".join(f"{n},{t * scale}\n" for n, t in EPOCH_ROWS))
    r = stack(str(tmp_path), "analysis/e.csv", ["Name"], None, "rare", None, 25, 0)
    y = next(g for g in r["groups"] if g["Name"] == "y.exe")
    assert (y["first"], y["last"]) == ("2031-03-12 12:53:20", "2031-03-12 13:53:20")
    iso = stack(str(tmp_path), "analysis/e.csv", ["Name"], None, "common", None, 25, 0,
                time_start="2031-03-12 00:00:00", time_end="2031-03-12 23:59:59")
    counts = stack(str(tmp_path), "analysis/e.csv", ["Name"], None, "common", None, 25, 0,
                   time_start=str(1931040000 * scale), time_end=str(1931126399 * scale))
    assert [(g["Name"], g["rows"]) for g in iso["groups"]] == [("y.exe", 2)]
    assert [(g["Name"], g["rows"]) for g in counts["groups"]] == [("y.exe", 2)]


def _timed(tmp_path, fmt=lambda d: f"2031-01-0{d} 10:00:00"):
    (tmp_path / "analysis").mkdir(exist_ok=True)
    for host in ("a", "b"):
        (tmp_path / "analysis" / f"{host}.csv").write_text(
            "Name,Time\n" + "".join(f"{n},{fmt(d)}\n" for n, d in (("x.exe", 1), ("y.exe", 5), ("z.exe", 9))))


def test_a_time_window_bounds_the_rows_a_stack_counts(tmp_path):
    _timed(tmp_path)
    r = stack(str(tmp_path), "analysis/a.csv", ["Name"], None, "common", None, 25, 0,
              time_start="2031-01-04", time_end="2031-01-06")
    assert [g["Name"] for g in r["groups"]] == ["y.exe"]


@pytest.mark.skipif(not shutil.which("gawk"), reason="the native pass needs gawk")
def test_the_native_pass_applies_the_window(tmp_path):
    _timed(tmp_path)
    r = stack(str(tmp_path), "analysis/*.csv", ["Name"], None, "common", None, 25, 0,
              time_start="2031-01-04", time_end="2031-01-09")
    assert {s["counted"] for s in r["sources"]} == {"native"}
    assert sorted(g["Name"] for g in r["groups"]) == ["y.exe", "z.exe"] and r["groups"][0]["rows"] == 2


def test_a_window_over_several_non_iso_tables_is_counted_by_the_row_loop(tmp_path, monkeypatch):
    # The native pass bounds a window by ISO text only (it is never started
    # for these tables, the gawk named here does not exist); the row loop
    # places each moment itself, among several tables as for one.
    monkeypatch.setattr("core.stack._gawk", lambda: "/no/such/gawk")
    _timed(tmp_path, fmt=lambda d: f"01/0{d}/2031 10:00:00")
    for where, want in ((["Name=y.exe"], [("y.exe", 2)]), (None, [("y.exe", 2), ("z.exe", 2)])):
        r = stack(str(tmp_path), "analysis/*.csv", ["Name"], where, "common", None, 25, 0, time_start="2031-01-04")
        assert r["success"] and "errors" not in r, r
        assert sorted((g["Name"], g["rows"]) for g in r["groups"]) == want
        assert [s["source"] for s in r["sources"]] == ["analysis/a.csv", "analysis/b.csv"]
    one = stack(str(tmp_path), "analysis/a.csv", ["Name"], None, "common", None, 25, 0, time_start="2031-01-04")
    assert sorted(g["Name"] for g in one["groups"]) == ["y.exe", "z.exe"]          # one table: the row loop


# A W3C extended log names its columns in a fields directive and separates
# its records by spaces: the native passes bind columns from line 1 and
# leave such a table to the row loop.
def _web_log(path, clients):
    path.write_text("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n"
                    "#Fields: date time cs-method cs-uri-stem c-ip sc-status\n"
                    + "".join(f"2031-01-01 00:00:0{i} GET /index.htm {ip} 200\n" for i, ip in enumerate(clients)))


def test_one_directive_log_is_stacked_by_the_row_loop(tmp_path):
    (tmp_path / ".atlas").mkdir()
    _web_log(tmp_path / "u_ex310101.log", ["203.0.113.7", "203.0.113.9", "203.0.113.7"])
    for where in (None, ["sc-status=200"]):                  # with a literal filter too: no grep narrowing
        r = stack(str(tmp_path), "u_ex310101.log", ["c-ip"], where, "common", None, 25, 0)
        assert r["success"] and [(g["c-ip"], g["rows"]) for g in r["groups"]] == [
            ("203.0.113.7", 2), ("203.0.113.9", 1)], r
        assert [s["counted"] for s in r["sources"]] == ["rows"] and "errors" not in r
        assert r["groups"][0]["first"] == "2031-01-01 00:00:00" and r["groups"][0]["last"] == "2031-01-01 00:00:02"


def test_several_directive_logs_are_each_counted_by_the_row_loop(tmp_path):
    (tmp_path / ".atlas").mkdir()
    for day in ("01", "02"):
        _web_log(tmp_path / f"u_ex3101{day}.log", ["203.0.113.7"])
    for where in (None, ["sc-status=200"]):
        r = stack(str(tmp_path), "u_ex3101*.log", ["c-ip"], where, "common", None, 25, 0)
        assert r["success"] and "errors" not in r, r
        assert [(g["c-ip"], g["rows"]) for g in r["groups"]] == [("203.0.113.7", 2)]
        assert [(s["source"], s["counted"]) for s in r["sources"]] == [
            (f"u_ex3101{day}.log", "rows") for day in ("01", "02")]


def test_a_column_only_a_later_fields_directive_names_is_stacked_with_no_schema_call(tmp_path):
    (tmp_path / ".atlas").mkdir()
    p = tmp_path / "u_ex310103.log"
    _web_log(p, ["203.0.113.7"])
    with open(p, "a", encoding="utf-8") as f:
        f.write("#Fields: date time cs-method cs-uri-stem c-ip sc-status cs-host\n"
                "2031-01-01 00:00:05 GET /index.htm 203.0.113.9 200 www.example.com\n")
    r = stack(str(tmp_path), "u_ex310103.log", ["cs-host"], None, "common", None, 25, 0)
    assert r["success"] and "www.example.com" in [g["cs-host"] for g in r["groups"]], r

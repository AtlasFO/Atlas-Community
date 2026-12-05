"""Series work items: one item per series and member set, settled against
the series check (core.source_sets.series_states) where the finish, the
label and the report read the order. A count that moves rewrites the item,
a whole series resolves it, a set that went makes a proposal moot, and the
check credits a member a call read as the work order's matcher reads one.
Invented fixtures only (CASE-A, CORP-WS01, dates in 2031)."""
from __future__ import annotations

import os

import pytest

from core import question_plan as Q
from core import source_sets as ss
from core import work_order as W
from core.execution_log import ExecutionLog, args_record

DIR = "evidence/firewall"
DAYS = [f"{DIR}/2031-02-{d:02d}.log" for d in range(1, 9)]
KEY = (DIR, "#-#-#.log")


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", DIR, ".atlas"):
        (root / sub).mkdir(parents=True)
    for rel in DAYS:
        (root / rel).write_text("row\n", encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    ss._SCAN_MEMO.clear()
    return root, log


def _call(log, tool, args, *, ok=True, **stamps):
    cid = log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool, **stamps)
    return log.index().by_call_id[cid]


def _read(log, rel):
    return _call(log, "strings_read_text", {"file_path": rel})


def _tick(root, log):
    return Q.proposal_items(log, str(root))


def _series(log, *statuses):
    return [e for e in log.work_items() if e["origin"] == "series" and (not statuses or e["status"] in statuses)]


def _lines(root, log):
    return [ln for ln in W.report_lines(log, str(root)) if "Planned reads" in ln]


def _state(root, key=KEY):
    return ss.series_states(root).series[key]


def _unmet(root):
    from core.investigation_obligations import list_obligations
    return {o["id"]: o["detail"] for o in list_obligations(root) if not o["met"]}


# ── one item per series: the count is no identity ─────────────────────────

def test_a_count_that_moves_rewrites_the_one_item(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    assert item["status"] == "proposed" and item["why"] == f"1 of 8 #-#-#.log under {DIR} read"
    assert log.dispose_work_item(item["call_id"], "keep", note="after the mail store")["ok"]
    digest, fp = W.order_digest(log), item["fingerprint"]
    _read(log, DAYS[1])
    _tick(root, log)
    assert _series(log) == [item] and item["why"] == f"2 of 8 #-#-#.log under {DIR} read"
    assert item["status"] == "proposed" and item["keep_note"] == "after the mail store"
    ref = item["source_ref"]
    assert (ref["directory"], ref["pattern"], ref["unread"], ref["unread_n"]) == (DIR, "#-#-#.log", DAYS[2:5], 6)
    # The same members: the same fingerprint; a count move alone changes no
    # digest of the order, so it asks no new assessment of the director.
    assert item["fingerprint"] == fp and W.order_digest(log) == digest
    assert f"- #{item['call_id']} series: 2 of 8 #-#-#.log under {DIR} read" in W.work_order_for_director(
        log, str(root))


def test_a_whole_series_resolves_its_item_and_prints_no_line(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    digest = W.order_digest(log)
    for rel in DAYS[1:]:
        _read(log, rel)
    _tick(root, log)
    assert _series(log) == [item] and item["status"] == "resolved"
    assert item["outcome"] == f"the series check finds every member examined, 8 of 8 #-#-#.log under {DIR}"
    assert _lines(root, log) == [] and W.order_digest(log) != digest
    assert "series" not in W.work_order_for_director(log, str(root))


def test_a_new_member_set_is_a_new_proposal_and_the_same_set_is_not(case):
    root, log = case
    for rel in DAYS:
        _read(log, rel)
    (root / DIR / "2031-02-09.log").write_text("row\n", encoding="utf-8")
    _tick(root, log)
    (first,) = _series(log)
    assert first["why"] == f"8 of 9 #-#-#.log under {DIR} read"
    _read(log, f"{DIR}/2031-02-09.log")
    _tick(root, log)
    assert first["status"] == "resolved"
    (root / DIR / "2031-02-10.log").write_text("row\n", encoding="utf-8")
    _read(log, "evidence/other.txt")
    _tick(root, log)
    second = _series(log, "proposed")
    assert len(second) == 1 and second[0] is not first and second[0]["why"] == f"9 of 10 #-#-#.log under {DIR} read"
    assert second[0]["fingerprint"] != first["fingerprint"]


def test_nine_partial_series_give_eight_items_at_every_tick(case):
    root, log = case
    for n in range(9):
        folder = root / "evidence" / f"sensor{n}"
        folder.mkdir()
        # Folder n has 4 + n members, so the list's order (most unread
        # first) is fixed and sensor0 is the one outside the eight. Each
        # folder's file names are its own: the check takes a file name in
        # a call's words as a read of every file of that name.
        for d in range(1, 5 + n):
            (folder / f"s{n}-2031-03-{d:02d}.log").write_text("row\n", encoding="utf-8")
        _read(log, f"evidence/sensor{n}/s{n}-2031-03-01.log")
    for _ in range(3):
        _tick(root, log)
        _read(log, "evidence/other.txt")
    items = _series(log)
    assert len(items) == 8 and "evidence/sensor0" not in {i["source_ref"]["directory"] for i in items}
    # An open item that falls outside the eight still settles.
    last = next(i for i in items if i["source_ref"]["directory"] == "evidence/sensor1")
    for d in range(2, 6):
        _read(log, f"evidence/sensor1/s1-2031-03-{d:02d}.log")
    _tick(root, log)
    assert last["status"] == "resolved"
    assert {i["source_ref"]["directory"] for i in _series(log, "proposed")} == {
        f"evidence/sensor{n}" for n in (0, 2, 3, 4, 5, 6, 7, 8)}


# ── the report's lines ────────────────────────────────────────────────────

def test_the_proposed_line_names_the_unread_members(case):
    root, log = case
    _read(log, DAYS[0])
    _read(log, DAYS[1])
    _tick(root, log)
    (item,) = _series(log)
    line = (f"- Planned reads not done: #{item['call_id']} - 2 of 8 #-#-#.log under {DIR} read; unread "
            f"{DAYS[2]}, {DAYS[3]}, {DAYS[4]} and 3 more: proposed by the series check, not adopted")
    assert _lines(root, log) == [line]
    log.dispose_work_item(item["call_id"], "keep", note="later")
    assert _lines(root, log) == [line + ": later"]
    for rel in DAYS[2:5]:
        _read(log, rel)
    # No tick: the report settles the item itself, and three unread members
    # are named with no "more".
    assert _lines(root, log) == [
        f"- Planned reads not done: #{item['call_id']} - 5 of 8 #-#-#.log under {DIR} read; unread "
        f"{DAYS[5]}, {DAYS[6]}, {DAYS[7]}: proposed by the series check, not adopted: later"]


def test_the_due_line_gives_the_series_count_in_place_of_the_attempts(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    for rel in DAYS[1:5]:
        e = _read(log, rel)
        log.close_items_for_call("strings_read_text", {"file_path": rel}, [e])
    assert item["status"] == "due"
    assert _lines(root, log) == [
        f"- Planned reads not done: #{item['call_id']} -  {item['args_summary']}: 5 of 8 #-#-#.log under {DIR} "
        f"read; unread {DAYS[5]}, {DAYS[6]}, {DAYS[7]} (shown 0 times)"]


def test_a_legacy_item_prints_its_reason_alone_and_a_fork_prints_one_line(case):
    root, log = case
    bare = log.add_work_item("series", [], "", None, "3 of 40 logs read", status="proposed")
    old = log.add_work_item("series", [], "", None, f"1 of 8 #-#-#.log under {DIR} read", status="proposed",
                            source_ref={"kind": "series", "directory": DIR})
    new = log.add_work_item("series", [], "", None, f"2 of 8 #-#-#.log under {DIR} read", status="proposed",
                            source_ref={"kind": "series", "directory": DIR})
    assert new is not old
    assert _lines(root, log) == [
        f"- Planned reads not done: #{bare['call_id']} - 3 of 40 logs read: proposed by the series check, "
        "not adopted",
        f"- Planned reads not done: #{new['call_id']} - 2 of 8 #-#-#.log under {DIR} read: proposed by the series "
        "check, not adopted"]


def test_one_scan_serves_every_report_of_a_build(case, monkeypatch):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    _read(log, DAYS[1])
    from core import evidence_catalog as ec
    walks = []
    real = ec.iter_case_files
    monkeypatch.setattr(ec, "iter_case_files", lambda *a, **k: walks.append(1) or real(*a, **k))
    for host in ("", "CORP-WS01", "CORP-DC01"):
        W.report_lines(log, str(root), host=host)
    assert len(walks) == 1


# ── the finish, the label and the report read one settled state ───────────

def _due_series(root, log):
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    assert item["status"] == "due" and [i["call_id"] for i in W.counted_due(log, str(root))] == [item["call_id"]]
    return item


def test_a_series_made_whole_between_ticks_holds_no_finish_and_sets_no_label(case):
    root, log = case
    item = _due_series(root, log)
    for rel in DAYS[1:]:
        e = _read(log, rel)
        log.close_items_for_call("strings_read_text", {"file_path": rel}, [e])
    assert item["status"] == "due"                       # no member read closes a folder target
    from core.investigation_exit import _due_reads
    assert W.open_work(log, str(root), derived=False)["due"] == []
    assert item["status"] == "resolved" and _due_reads(str(root)) == 0 and _lines(root, log) == []


def test_the_due_count_of_every_call_takes_no_walk(case, monkeypatch):
    root, log = case
    item = _due_series(root, log)
    monkeypatch.setattr(ss, "series_states", lambda *a, **k: pytest.fail("counted_due scanned the case"))
    assert [i["call_id"] for i in W.counted_due(log, str(root))] == [item["call_id"]]
    assert W.shortest_ready(log, str(root))[1] == item["call_id"]


def test_a_proposal_alone_costs_the_finish_readers_no_scan(case, monkeypatch):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    monkeypatch.setattr(ss, "series_states", lambda *a, **k: pytest.fail("scanned for a proposal"))
    assert W.open_work(log, str(root), derived=False)["due"] == []


def test_a_log_of_another_case_settles_nothing(case, tmp_path, monkeypatch):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    other = tmp_path / "CASE-B"
    (other / "analysis").mkdir(parents=True)
    monkeypatch.setattr(ss, "series_states", lambda *a, **k: pytest.fail("scanned for a log of another case"))
    assert W.settle_series(log, str(other)) == []
    monkeypatch.setattr(log, "_flush", lambda *a, **k: pytest.fail("wrote"))
    assert [ln for ln in W.report_lines(log, str(other)) if "series check" in ln]


# ── what the series check credits ─────────────────────────────────────────

def test_a_folder_wide_read_credits_every_member_and_a_selection_none(case):
    root, log = case
    _read(log, DAYS[0])
    _call(log, "fs_list_directory", {"path": DIR})
    _call(log, "tabular_table_query", {"directory": DIR, "where": "action = 'deny'"})
    _call(log, "fs_grep", {"path": DIR, "pattern": "203.0.113.7"})
    assert _state(root)["examined"] == 1 and "evidence_sets_complete" in _unmet(root)
    _tick(root, log)
    (item,) = _series(log)
    _call(log, "tabular_table_query", {"directory": DIR})
    assert _state(root)["examined"] == 8 and ss.partially_examined_series(root) == []
    assert "evidence_sets_complete" not in _unmet(root)
    _tick(root, log)
    assert item["status"] == "resolved" and _lines(root, log) == []


def test_a_cut_folder_expansion_credits_no_member(case, monkeypatch):
    root, log = case
    monkeypatch.setattr("core.evidence_identity.FOLDER_BOUND", 3)
    item = _due_series(root, log)
    e = _call(log, "tabular_table_query", {"directory": DIR})
    log.close_items_for_call("tabular_table_query", {"directory": DIR}, [e])
    # A folder whose expansion stopped at its bound was read in part: the
    # call is an attempt on the item's folder and closes nothing, so the
    # adopted series stays due with its members unread (closed, its member
    # set would stand for the series and block a second proposal).
    assert item["status"] == "due" and item["attempts"] == [e["call_id"]] and not item.get("basis_call_id")
    assert _state(root)["examined"] == 1
    _tick(root, log)
    assert _series(log) == [item] and item["status"] == "due"
    assert f"{DIR}/#-#-#.log (1/8)" in _unmet(root)["evidence_sets_complete"]


def test_an_adopted_item_its_folder_wide_read_closed_is_not_proposed_again(case):
    root, log = case
    item = _due_series(root, log)
    e = _call(log, "tabular_table_query", {"directory": DIR})
    log.close_items_for_call("tabular_table_query", {"directory": DIR}, [e])
    assert item["status"] == "resolved"
    _tick(root, log)
    assert _series(log) == [item] and _lines(root, log) == []


def test_a_parse_that_reports_every_member_makes_the_series_whole(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    _call(log, "ez_evtxecmd", {"directory": "evidence"},
          processed={"output": "", "filter": "", "files": [{"path": rel, "rows": 1} for rel in DAYS]})
    _tick(root, log)
    assert item["status"] == "resolved" and _lines(root, log) == []


def test_a_failed_or_paged_call_credits_nothing_beyond_its_words(case):
    root, log = case
    _read(log, DAYS[0])
    _call(log, "tabular_table_query", {"directory": DIR}, ok=False)
    assert _state(root)["examined"] == 1


def test_a_series_under_a_linked_folder_is_credited_by_identity(case, tmp_path):
    root, log = case
    store = tmp_path / "store"
    store.mkdir()
    for d in range(1, 6):
        (store / f"2031-04-{d:02d}.log").write_text("row\n", encoding="utf-8")
    os.symlink(store, root / "evidence" / "proxy", target_is_directory=True)
    key = ("evidence/proxy", "#-#-#.log")
    _read(log, "evidence/proxy/2031-04-01.log")
    assert _state(root, key)["examined"] == 1
    _call(log, "tabular_table_query", {"directory": "evidence/proxy"})
    assert _state(root, key)["examined"] == 5


def test_a_folder_of_registered_copies_is_credited_by_their_entries(tmp_path, monkeypatch):
    from core import contents_index as ci
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1")
    root = tmp_path / "CASE-A"
    out = "analysis/extracted/CORP-WS01/Logs"
    for sub in ("analysis", "evidence", ".atlas", out):
        (root / sub).mkdir(parents=True, exist_ok=True)
    (root / "evidence" / "corp-ws01.raw").write_bytes(b"\0" * 512)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    ss._SCAN_MEMO.clear()
    names = [f"app-{n}.log" for n in range(1, 5)]
    con = ci._connect(root, create=True)
    ci._insert_entries(con, "CORP-WS01", "evidence/corp-ws01.raw",
                       [{"path": f"Logs/{n}", "name": n, "inode": f"{200 + k}-128-1", "volume": 2048}
                        for k, n in enumerate(names)], "image")
    ci._meta_set(con, "image:evidence/corp-ws01.raw", {"listed": 1, "complete": 1, "host": "CORP-WS01",
                                                       "volumes": [2048]})
    con.commit()
    ids = {r[1]: r[0] for r in con.execute("SELECT id, name FROM entries")}
    con.close()
    for n in names:
        (root / out / n).write_text("row\n", encoding="utf-8")
        ci.record_copy(root, f"{out}/{n}", ids[n], None, 4)
    key = (out, "app-#.log")
    _read(log, f"{out}/{names[0]}")
    assert _state(root, key)["examined"] == 1
    # The folder's name resolves to its copies' entries, no case file: the
    # members are credited as the entries they are.
    e = _call(log, "tabular_table_query", {"directory": out})
    from core.evidence_identity import call_reads
    assert not any(k == "file" for k, _v in call_reads(root, e)["folder"])
    assert _state(root, key)["examined"] == 4


# ── a promote that names one member ───────────────────────────────────────

def test_an_item_closed_through_one_member_lets_the_series_be_proposed_again(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (first,) = _series(log)
    seen = [first]
    for rel in (DAYS[1], DAYS[2]):
        item = seen[-1]
        assert log.dispose_work_item(item["call_id"], "promote", target={"path": rel})["ok"]
        e = _read(log, rel)
        log.close_items_for_call("strings_read_text", {"file_path": rel}, [e])
        assert item["status"] == "resolved" and item["basis_call_id"] == e["call_id"]
        _tick(root, log)
        (again,) = _series(log, "proposed")
        assert all(again is not s for s in seen) and again["fingerprint"] not in {s["fingerprint"] for s in seen}
        seen.append(again)
    assert seen[-1]["why"] == f"3 of 8 #-#-#.log under {DIR} read" and len(_series(log)) == 3
    _tick(root, log)
    assert len(_series(log)) == 3


# ── items stored before the series was their identity ─────────────────────

def test_legacy_items_of_two_patterns_in_one_folder_settle_apart(case):
    root, log = case
    for d in range(1, 5):
        (root / DIR / f"dns-{d}.txt").write_text("row\n", encoding="utf-8")
    ref = {"kind": "series", "directory": DIR}
    logs = log.add_work_item("series", [], "", None, f"1 of 8 #-#-#.log under {DIR} read", status="proposed",
                             source_ref=dict(ref))
    dns = log.add_work_item("series", [], "", None, f"1 of 4 dns-#.txt under {DIR} read", status="proposed",
                            source_ref=dict(ref))
    odd = log.add_work_item("series", [], "", None, f"some of the rotated logs under {DIR}", status="proposed",
                            source_ref=dict(ref))
    for rel in DAYS:
        _read(log, rel)
    _read(log, f"{DIR}/dns-1.txt")
    _read(log, f"{DIR}/dns-2.txt")
    assert sorted(W.settle_series(log, str(root))) == [logs["call_id"], dns["call_id"]]
    assert logs["status"] == "resolved"
    assert dns["status"] == "proposed" and dns["why"] == f"2 of 4 dns-#.txt under {DIR} read"
    assert dns["source_ref"]["pattern"] == "dns-#.txt" and dns["source_ref"]["unread_n"] == 2
    assert odd["status"] == "proposed" and odd["why"] == f"some of the rotated logs under {DIR}"
    assert odd["source_ref"] == ref
    # The legacy item is the series' item now: the tick makes no second one.
    _tick(root, log)
    assert [i for i in _series(log, "proposed") if i is not odd] == [dns]


# ── a set that went, a walk that was cut, a scan that cannot say ──────────

def test_a_set_that_went_makes_a_proposal_moot_and_leaves_a_due_item(case):
    root, log = case
    for d in range(1, 5):
        (root / DIR / f"dns-{d}.txt").write_text("row\n", encoding="utf-8")
    _read(log, DAYS[0])
    _read(log, f"{DIR}/dns-1.txt")
    _tick(root, log)
    logs = next(i for i in _series(log) if i["source_ref"]["pattern"] == "#-#-#.log")
    dns = next(i for i in _series(log) if i["source_ref"]["pattern"] == "dns-#.txt")
    assert log.dispose_work_item(logs["call_id"], "promote", target={"path": DIR})["ok"]
    for rel in DAYS[2:] + [f"{DIR}/dns-3.txt", f"{DIR}/dns-4.txt"]:
        (root / rel).write_text("", encoding="utf-8")            # emptied: two members of each are left
    _read(log, "evidence/other.txt")
    assert W.settle_series(log, str(root)) == [dns["call_id"]]
    assert dns["status"] == "moot" and dns["moot_reason"] == (
        f"the series check no longer finds dns-#.txt under {DIR} (fewer than 3 non-empty members)")
    assert logs["status"] == "due" and logs["why"] == f"1 of 8 #-#-#.log under {DIR} read"
    # Never adopted and its set is gone: no line. The due item keeps its own.
    assert [ln.split(":")[1].split()[0] for ln in _lines(root, log)] == [f"#{logs['call_id']}"]
    for d in (3, 4):
        (root / DIR / f"dns-{d}.txt").write_text("row\n", encoding="utf-8")
    _read(log, "evidence/other.txt")
    _tick(root, log)
    (back,) = [i for i in _series(log, "proposed") if i["source_ref"]["pattern"] == "dns-#.txt"]
    assert back is not dns and back["why"] == f"1 of 4 dns-#.txt under {DIR} read"


def test_a_directory_the_walk_did_not_see_leaves_its_item(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    os.rename(root / DIR, root / "firewall.away")
    os.symlink(root / "evidence" / "no-such-store", root / DIR)   # a link that does not resolve
    _read(log, "evidence/other.txt")
    scan = ss.series_states(root)
    assert KEY not in scan.series and DIR not in scan.walked
    assert W.settle_series(log, str(root)) == [] and item["status"] == "proposed"


def test_a_walk_cut_at_its_bound_settles_nothing(case, monkeypatch):
    root, log = case
    (root / "evidence" / "dns").mkdir()
    for d in range(1, 5):
        (root / "evidence" / "dns" / f"dns-{d}.txt").write_text("row\n", encoding="utf-8")
    dns = ("evidence/dns", "dns-#.txt")
    _read(log, DAYS[0])
    _read(log, "evidence/dns/dns-1.txt")
    _tick(root, log)
    before = [(i["call_id"], i["status"], i["why"], i["fingerprint"]) for i in _series(log)]
    assert len(before) == 2
    for rel in DAYS[1:] + ["evidence/dns/dns-2.txt"]:
        _read(log, rel)
    # Whichever folder the walk takes first (8 or 4 files) it yields, and it
    # leaves the other out at the bound. The series it yielded has moved (a
    # whole one, a count), the other is absent: neither is settled.
    monkeypatch.setattr("core.evidence_catalog.MAX_CASE_FILES", 9)
    scan = ss.series_states(root)
    assert scan.cut and len({KEY, dns} & set(scan.series)) == 1
    assert W.settle_series(log, str(root)) == []
    assert [(i["call_id"], i["status"], i["why"], i["fingerprint"]) for i in _series(log)] == before
    monkeypatch.setattr("core.evidence_catalog.MAX_CASE_FILES", 250_000)
    _read(log, "evidence/other.txt")
    assert len(W.settle_series(log, str(root))) == 2
    assert sorted(i["status"] for i in _series(log)) == ["proposed", "resolved"]


def test_no_member_examined_and_no_verdict_leave_the_item(case):
    root, log = case
    _read(log, DAYS[0])
    _read(log, DAYS[1])
    _tick(root, log)
    (item,) = _series(log)
    members = list(DAYS)
    none = ss.SeriesScan({KEY: {"directory": DIR, "pattern": "#-#-#.log", "total": 8, "examined": 0,
                                "unexamined": members, "members": members}}, frozenset({DIR}), False)
    assert W.settle_series(log, str(root), none) == []
    assert item["status"] == "proposed" and item["why"] == f"2 of 8 #-#-#.log under {DIR} read"
    # A case with no series was still scanned; one with series and no word
    # of a call gives no verdict, and settles nothing.
    assert ss.series_states(root / "no-such-case") == ss.SeriesScan({}, frozenset(), False)
    bare = root.parent / "CASE-B"
    (bare / "analysis").mkdir(parents=True)
    for rel in DAYS:
        (bare / rel).parent.mkdir(parents=True, exist_ok=True)
        (bare / rel).write_text("row\n", encoding="utf-8")
    assert ss.series_states(bare) is None and ss.partially_examined_series(bare) == []


def test_the_scan_is_kept_per_trace_version_only_on_request(case, monkeypatch):
    root, log = case
    _read(log, DAYS[0])
    from core import evidence_catalog as ec
    walks = []
    real = ec.iter_case_files
    monkeypatch.setattr(ec, "iter_case_files", lambda *a, **k: walks.append(1) or real(*a, **k))
    ss.series_states(root, memo=True)
    ss.series_states(root, memo=True)
    assert len(walks) == 1
    _read(log, DAYS[1])
    assert ss.series_states(root, memo=True).series[KEY]["examined"] == 2 and len(walks) == 2
    ss.partially_examined_series(root)
    ss.partially_examined_series(root)
    assert len(walks) == 4


# ── words that are no read: the check's word and the read apart ───────────

def _due(root, log):
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    assert log.dispose_work_item(item["call_id"], "promote", target={"path": DIR})["ok"]
    return item


@pytest.mark.parametrize("arm", ["failed_reads", "plan_words", "director_words"])
def test_words_that_read_nothing_examine_nothing(case, arm):
    root, log = case
    item = _due(root, log)
    if arm == "failed_reads":
        for rel in DAYS[1:]:
            _call(log, "strings_read_text", {"file_path": rel}, ok=False)
    elif arm == "plan_words":
        _call(log, "reason_plan_reads", {"reads": [{"path": rel} for rel in DAYS[1:]]})
    else:
        _call(log, "dair_work_order_dispose", {"dispositions": [
            {"item_id": 99, "action": "keep", "note": " ".join(DAYS[1:])}]})
    assert (_state(root)["examined"], _state(root)["read"]) == (1, 1)
    assert W.settle_series(log, str(root)) == [] and item["status"] == "due"
    assert f"{DIR}/#-#-#.log (1/8)" in _unmet(root)["evidence_sets_complete"]


def test_a_term_search_over_each_member_draws_on_it_and_closes_no_adopted_item(case):
    """The obligation asks whether a conclusion drew on part of a set: a
    search of every member for a term drew on all of it. An adopted item is
    a read, and a search for a term reads no file whole."""
    root, log = case
    item = _due(root, log)
    for rel in DAYS[1:]:
        _call(log, "fs_grep", {"path": rel, "pattern": "203.0.113.7"})
    assert (_state(root)["examined"], _state(root)["read"]) == (8, 1)
    assert "evidence_sets_complete" not in _unmet(root)
    _tick(root, log)
    assert item["status"] == "due" and item["why"] == f"1 of 8 #-#-#.log under {DIR} read"
    assert item["source_ref"]["unread"] == DAYS[1:4] and item["source_ref"]["unread_n"] == 7


def test_a_name_two_folders_share_needs_its_path(case):
    root, log = case
    proxy = [rel.replace("firewall", "proxy") for rel in DAYS]
    (root / "evidence" / "proxy").mkdir()
    for rel in proxy:
        (root / rel).write_text("row\n", encoding="utf-8")
    _read(log, proxy[0])
    _tick(root, log)
    (px,) = _series(log)
    assert log.dispose_work_item(px["call_id"], "promote", target={"path": "evidence/proxy"})["ok"]
    for rel in DAYS:
        _read(log, rel)
    _call(log, "shell_run", {"command": "head -n 5 2031-02-02.log"})       # a bare name both folders hold
    pkey = ("evidence/proxy", "#-#-#.log")
    assert _state(root, pkey)["examined"] == 1 and _state(root)["examined"] == 8
    _tick(root, log)
    assert px["status"] == "due" and px["why"] == "1 of 8 #-#-#.log under evidence/proxy read"


def test_a_due_item_resolves_on_reads_and_a_disposition_of_the_rest(case):
    root, log = case
    item = _due(root, log)
    for rel in DAYS[1:4]:
        _read(log, rel)
    _tick(root, log)
    assert item["why"] == f"4 of 8 #-#-#.log under {DIR} read"
    rest = ", ".join(rel.rsplit("/", 1)[-1] for rel in DAYS[4:])
    _call(log, "misc_record_agent_message", {"content": f"{rest} start after the window asked about.",
                                             "disposition": True})
    _tick(root, log)
    assert item["status"] == "resolved" and item["outcome"] == (
        f"the series check finds every member read or left, 8 of 8 #-#-#.log under {DIR}")
    assert "evidence_sets_complete" not in _unmet(root) and _lines(root, log) == []


def test_a_plain_message_naming_members_is_no_leave(case):
    root, log = case
    item = _due(root, log)
    _call(log, "misc_record_agent_message", {"content": "next: " + " ".join(DAYS[1:])})
    assert _state(root)["read"] == 1 and W.settle_series(log, str(root)) == [] and item["status"] == "due"


def test_a_job_that_ends_with_no_new_call_is_seen_by_the_kept_scan(case):
    root, log = case
    import json
    _read(log, DAYS[0])
    job = root / "analysis" / "jobs" / "job-1"
    job.mkdir(parents=True)
    (job / "meta.json").write_text(json.dumps({"supervisor_pid": os.getpid()}), encoding="utf-8")
    cid = log.record_tool_call("[background job job-1] tabular_table_query", True, False, 0, 0, stdout_excerpt="x")
    log.annotate_tool_call(cid, args=args_record({"directory": DIR}), mcp_tool="tabular_table_query")
    assert ss.series_states(root, memo=True).series[KEY]["read"] == 1          # running: no outcome yet
    (job / "exit_code").write_text("0", encoding="utf-8")
    assert ss.series_states(root, memo=True).series[KEY]["read"] == 8


def test_a_series_folder_removed_under_a_walked_parent_makes_its_proposal_moot(case):
    root, log = case
    (root / "evidence" / "proxy").mkdir()
    (root / "evidence" / "proxy" / "a.txt").write_text("row\n", encoding="utf-8")
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    import shutil
    shutil.rmtree(root / DIR)
    _read(log, "evidence/proxy/a.txt")
    assert W.settle_series(log, str(root)) == [item["call_id"]] and item["status"] == "moot"


def test_a_series_folder_that_stands_empty_leaves_its_proposal(case):
    root, log = case
    _read(log, DAYS[0])
    _tick(root, log)
    (item,) = _series(log)
    for rel in DAYS:
        os.remove(root / rel)                    # an off-line mount looks the same: its point stands empty
    _read(log, "evidence/other.txt")
    assert W.settle_series(log, str(root)) == [] and item["status"] == "proposed"


def test_two_open_items_of_one_series_keep_the_due_one(case):
    root, log = case
    _read(log, DAYS[0])
    old = log.add_work_item("series", [], "", {"path": DIR}, f"1 of 8 #-#-#.log under {DIR} read", status="due",
                            source_ref={"kind": "series", "directory": DIR})
    new = log.add_work_item("series", [], "", None, f"1 of 8 #-#-#.log under {DIR} read", status="proposed",
                            source_ref={"kind": "series", "directory": DIR, "pattern": "#-#-#.log"})
    assert sorted(W.settle_series(log, str(root))) == sorted([new["call_id"], old["call_id"]])
    assert new["status"] == "moot" and new["moot_reason"] == f"the same series as #{old['call_id']}"
    assert old["status"] == "due" and old["source_ref"]["pattern"] == "#-#-#.log"
    assert [ln.split(":")[1].split()[0] for ln in _lines(root, log)] == [f"#{old['call_id']}"]

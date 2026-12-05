"""A promote's target is resolved against the item and the case (the door,
core.work_order._resolve_promote, and its backstop for stored items), and
the run's label counts the settled order, the owed review points and the
refused answers, with its reasons kept beside it and the report's part
read again after the final assembly. Invented fixtures only (CASE-A,
CORP-WS01, evidence/fw/2031-02-0N.log, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import investigation_exit as X
from core import work_order as W
from core.execution_log import ExecutionLog, args_record

HOST = "CORP-WS01"
IMG = "evidence/corp-ws01.raw"
CSV = "evidence/corp-ws01_timeline.csv"
DIR = "evidence/fw"
EVTX = "Windows/System32/winevt/Logs/Security.evtx"
DAYS = [f"{DIR}/2031-02-{d:02d}.log" for d in range(1, 9)]


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", DIR, ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / IMG).write_bytes(b"\0")
    (root / CSV).write_text("date,time,desc\n", encoding="utf-8")
    (root / "analysis" / "notes.txt").write_text("x\n", encoding="utf-8")
    for day in DAYS:
        (root / day).write_text("2031-02-01 00:00:00 allow\n", encoding="utf-8")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": HOST, "path": IMG}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    return root, log


def _listing(root, paths, *, complete=True, volumes_all=None, image=IMG, keep=False):
    """A listing of ``image``: whole (complete, over every volume the
    partition table names) unless told otherwise."""
    from core import contents_index as ci
    con = ci._connect(root, create=True)
    if not keep:
        con.execute("DELETE FROM entries")
    for p in paths:
        con.execute("INSERT INTO entries(host, image, volume, path, name, is_dir, deleted, origin) "
                    "VALUES (?,?,?,?,?,?,?,?)", (HOST, image, 2, p, p.rsplit("/", 1)[-1], 0, 0, "image"))
    con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                (f"image:{image}", json.dumps({"listed": True, "host": HOST, "entries": len(paths),
                                               "complete": complete,
                                               "volumes_all": complete if volumes_all is None else volumes_all})))
    con.commit()
    con.close()


def _series(log):
    return log.add_work_item("series", [], "", None, f"2 of 8 #-#-#.log under {DIR} read", status="proposed",
                             source_ref={"kind": "series", "directory": DIR, "pattern": "#-#-#.log"})


def _blocker(log):
    return log.add_work_item("blocker", [], "", None, "the review asks for the security log", status="proposed")


def _t(item):
    """An item's target, the fields it sets."""
    return {k: v for k, v in item["target"].items() if v}


def _call(log, tool, args):
    cid = log.record_tool_call(f"<py>:{tool}", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool)
    return log.index().by_call_id[cid]


# ── the door ──────────────────────────────────────────────────────────────

def test_a_series_adopted_by_id_takes_its_own_folder(case):
    root, log = case
    item = _series(log)
    r = log.dispose_work_item(item["call_id"], "promote")
    assert r["ok"] is True and "note" not in r
    assert item["status"] == "due" and _t(item) == {"path": DIR}
    assert item["source_ref"]["directory"] == DIR and W._own_folder(item)


def test_a_series_adopted_with_a_typed_host_and_inner_path_still_takes_its_folder(case):
    root, log = case
    _listing(root, [EVTX])
    item = _series(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": DIR})
    assert r["ok"] is True and _t(item) == {"path": DIR}
    assert r["note"] == f"adopted with its series' folder {DIR} as the target; inner_path and host ignored"


def test_an_item_with_its_own_path_keeps_it_and_the_next_review_is_told(case):
    root, log = case
    item = log.add_work_item("index", [], "strings_read_text", {"path": CSV}, "the timeline", status="proposed")
    from tools.dair import _apply_director_review, _review_block
    raw: dict = {}
    result: dict = {"deferred_intent_dispositions": [
        {"call_id": item["call_id"], "action": "promote", "host": HOST, "inner_path": "Users/jane.doe/NTUSER.DAT"}]}
    _apply_director_review(result, raw)
    assert item["status"] == "due" and _t(item) == {"path": CSV}
    (ruling,) = result["work_item_rulings"]
    assert ruling["ok"] is True and ruling["note"].startswith(f"kept its own target ({CSV}); inner_path and host ignored")
    assert "work_items_refused" not in raw and raw["work_item_notes"] == [f"promote #{item['call_id']}: {ruling['note']}"]
    log._entries.append({"type": "dair_call", "call_id": 9000, "directives": raw})
    assert f"APPLIED AT THE LAST REVIEW, WITH A NOTE (nothing to resend): promote #{item['call_id']}: kept its own" \
        in _review_block()


def test_an_inner_path_the_whole_listing_lacks_is_refused_and_names_the_listing(case):
    root, log = case
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": "Windows/Logs/gone.evtx"})
    assert r["ok"] is False and item["status"] == "proposed" and not item["target"].get("path")
    assert r["error"] == (f"promote of #{item['call_id']} refused: 'Windows/Logs/gone.evtx' is not in the listing of "
                          f"{HOST}; adopt by id an item that names its own target, give an inner_path the listing "
                          "holds, or keep")


def test_under_a_listing_in_part_the_promote_stands_and_the_backstop_asks_again_when_it_is_whole(case):
    root, log = case
    _listing(root, [EVTX], complete=False)
    item = _blocker(log)
    inner = "Windows/Logs/gone.evtx"
    assert log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": inner})["ok"] is True
    assert item["status"] == "due" and _t(item) == {"host": HOST, "inner_path": inner, "path": IMG}
    assert W.moot_items(log, str(root)) == [] and item["status"] == "due"
    _listing(root, [EVTX], complete=True)
    assert W.moot_items(log, str(root)) == [item["call_id"]]
    assert item["status"] == "moot" and item["unreachable"] is True
    assert item["moot_reason"] == f"its target {inner} in {IMG} is not in the case: no read can reach it"
    assert W.counted_due(log, str(root)) == []
    assert X.completion_disclosure(str(root))["unreachable_items"] == [item["call_id"]]


@pytest.mark.parametrize("typed", ["C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
                                   "C:/Windows/System32/winevt/Logs/Security.evtx", "/" + EVTX])
def test_a_path_the_listing_holds_is_reachable_however_it_is_written(case, typed):
    root, log = case
    _listing(root, [EVTX])
    from core.contents_index import holds_path
    assert holds_path(root, HOST, typed) is True
    item = _blocker(log)
    assert log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": typed})["ok"] is True
    assert item["status"] == "due" and item["target"]["path"] == IMG
    assert W.moot_items(log, str(root)) == [] and item["status"] == "due"
    args = {"image": IMG, "path": "/" + EVTX}
    log.close_items_for_call("tsk_icat", args, [_call(log, "tsk_icat", args)])
    assert item["status"] != "due" and W.counted_due(log, str(root)) == []


@pytest.mark.parametrize("typed", ["winevt/Logs/Security.evtx", "Security.evtx", "SECURITY.EVTX"])
def test_a_tail_of_one_listed_path_is_stored_as_that_path_and_a_read_of_it_closes_the_item(case, typed):
    root, log = case
    _listing(root, [EVTX, "Windows/System32/notepad.exe"])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": typed})
    assert r["ok"] is True and r["note"] == f"inner_path completed to {EVTX}"
    assert _t(item) == {"host": HOST, "path": IMG, "inner_path": EVTX}
    args = {"image": IMG, "path": "/" + EVTX}
    log.close_items_for_call("tsk_icat", args, [_call(log, "tsk_icat", args)])
    assert item["status"] != "due" and W.counted_due(log, str(root)) == []


def test_a_tail_of_several_listed_paths_is_refused_naming_them(case):
    root, log = case
    other = "Windows.old/Windows/System32/winevt/Logs/Security.evtx"
    _listing(root, [EVTX, other])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": "Logs/Security.evtx"})
    assert r["ok"] is False and item["status"] == "proposed"
    assert r["error"] == (f"promote of #{item['call_id']} refused: 'Logs/Security.evtx' matches 2 files in the "
                          f"listing of {HOST}; give inner_path as the full path, or keep: {other}; {EVTX}")
    # The whole path of one of them stands as typed, though the other ends in it.
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": EVTX})
    assert r["ok"] is True and "note" not in r and item["target"]["inner_path"] == EVTX


ASK = "give inner_path as the full path, or keep"
LOGS = [f"Users/{u}/AppData/Local/Temp/run.log" for u in ("ann.poe", "jane.doe", "john.roe")] + ["Windows/Temp/run.log"]


def test_a_listed_path_the_refusal_does_not_show_stands_on_the_resend(case):
    """The refusal shows three of the matching paths and asks for the full
    path, not for one of those shown: a fourth listed path is a target."""
    root, log = case
    _listing(root, LOGS)
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": "run.log"})
    assert r["ok"] is False and r["error"].endswith(f"; {ASK}: " + "; ".join(LOGS[:3])) and LOGS[3] not in r["error"]
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": LOGS[3]})
    assert r["ok"] is True and "note" not in r and _t(item) == {"host": HOST, "path": IMG, "inner_path": LOGS[3]}


def _deep(user, n, tail="History"):
    """An invented listed path of exactly ``n`` characters that ends in ``tail``."""
    head = f"Users/{user}/AppData/Local/Example/"
    return head + "p" * (n - len(head) - len(tail) - 1) + "/" + tail


def _refused_promote(root, log, ruling):
    """A promote ruling of a tool-less proposal with no target, as the
    review applies it (tools.dair: the host is checked first, then the
    door): the refusal, and the line the next review reads, cut at 300."""
    from tools.dair import _promote_target
    item = log.add_work_item("reason", [], "", None, "a log would name the account", status="proposed")
    target, why = _promote_target(str(root), item, {"call_id": item["call_id"], "action": "promote", **ruling})
    if not why:
        r = log.dispose_work_item(item["call_id"], "promote", target=target)
        assert r["ok"] is False
        why = r["error"]
    assert item["status"] == "proposed"
    return why, f"ruling promote #{item['call_id']}: {why}"[:300]


@pytest.mark.parametrize("ruling, listed, asks", [
    # A host the case does not hold: the value form is the case's own hosts.
    ({"host": "CORP-XX09", "inner_path": EVTX}, [EVTX], f"its hosts: {HOST}"),
    # No target a call can reach.
    ({"host": HOST}, [EVTX], "give inner_path (a path inside the host's image) and a case host that has one image"),
    # A path the whole listing lacks.
    ({"host": HOST, "inner_path": "Windows/Logs/gone.evtx"}, [EVTX], "give an inner_path the listing holds"),
    # The tail of two listed paths, and of more than the three that are shown.
    ({"host": HOST, "inner_path": "run.log"}, LOGS[2:], f"matches 2 files in the listing of {HOST}; {ASK}: "),
    ({"host": HOST, "inner_path": "run.log"}, LOGS, f"matches more than 3 files in the listing of {HOST}; {ASK}: "),
])
def test_a_promote_refusal_that_asks_for_a_field_names_the_field_and_its_value_form(case, ruling, listed, asks):
    root, log = case
    _listing(root, listed)
    why, line = _refused_promote(root, log, ruling)
    assert asks in why and asks in line
    if ASK in asks:
        # The paths come last and are all the ask's "; " separates: the ask holds none of its own.
        shown = why.split(f"{ASK}: ", 1)[1].split("; ")
        assert len(shown) == min(len(listed), 3) and set(shown) <= set(listed) and "; " not in ASK


def test_the_ruling_line_of_a_tail_of_two_profile_deep_paths_holds_the_ask_and_both_paths_whole(case):
    root, log = case
    twins = [_deep("jane.doe", 70), _deep("john.roe", 70)]
    assert [len(p) for p in twins] == [70, 70]
    _listing(root, twins)
    why, line = _refused_promote(root, log, {"host": HOST, "inner_path": "History"})
    assert line.endswith(why) and why.endswith(f"; {ASK}: {twins[0]}; {twins[1]}")


def test_the_ruling_line_of_a_tail_of_longer_paths_is_cut_inside_the_paths_and_keeps_the_ask(case):
    root, log = case
    twins = [_deep(u, 90) for u in ("ann.poe", "jane.doe", "john.roe")]
    _listing(root, twins)
    why, line = _refused_promote(root, log, {"host": HOST, "inner_path": "History"})
    assert len(why) > 300 and len(line) == 300
    assert f"; {ASK}: {twins[0]}; " in line and twins[1] not in line


def test_a_door_that_words_no_ask_of_its_own_asks_for_the_full_path(case):
    """The planned reads' check, the director's entries and the backstop
    resend no ruling field: their refusal names none."""
    root, _log = case
    _listing(root, LOGS[2:])
    assert W._complete_inner(str(root), HOST, IMG, "run.log") == (
        "run.log", f"'run.log' matches 2 files in the listing of {HOST}; give the full path: {LOGS[2]}; {LOGS[3]}", True)


def test_a_stored_tail_is_given_its_one_listed_path_and_one_of_several_is_left(case):
    root, log = case
    _listing(root, [EVTX])
    one = _stored(log.add_work_item("reason", [], "", None, "x", status="proposed"),
                  {"host": HOST, "path": IMG, "inner_path": "Security.evtx"})
    assert W.moot_items(log, str(root)) == [one["call_id"]] and one["status"] == "due"
    assert one["target"]["inner_path"] == EVTX and one["retargeted"] == f"Security.evtx completed to the listed path {EVTX}"
    _listing(root, [EVTX, "Windows.old/Windows/System32/winevt/Logs/Security.evtx"])
    two = _stored(log.add_work_item("reason", [], "", None, "y", status="proposed"),
                  {"host": HOST, "path": IMG, "inner_path": "Logs/Security.evtx"})
    W.moot_items(log, str(root))
    assert two["status"] == "due" and two["target"]["inner_path"] == "Logs/Security.evtx"


def test_a_listing_that_did_not_read_the_partition_table_cannot_say_a_path_is_absent(case):
    root, log = case
    _listing(root, [EVTX], volumes_all=False)
    from core.evidence_identity import listing_complete
    assert listing_complete(root, IMG) is False
    other = "Data/exports/ledger.xlsx"
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": other})
    assert r["ok"] is True and _t(item) == {"host": HOST, "path": IMG, "inner_path": other}
    stored = _stored(log.add_work_item("reason", [], "", None, "x", status="proposed"),
                     {"host": HOST, "path": IMG, "inner_path": other})
    assert W.moot_items(log, str(root)) == [] and stored["status"] == "due" and item["status"] == "due"


def test_a_target_on_one_image_is_asked_of_that_images_listing(case):
    root, log = case
    second = "evidence/corp-ws01-d.raw"
    (root / second).write_bytes(b"\0" * 512)
    _listing(root, [EVTX])
    _listing(root, ["Data/report.docx"], image=second, keep=True)
    wide = log.add_work_item("index", [], "", {"host": HOST, "path": IMG}, "the image", status="proposed")
    r = log.dispose_work_item(wide["call_id"], "promote", target={"inner_path": "Data/report.docx"})
    assert r["ok"] is False and "is not in the listing of" in r["error"] and _t(wide) == {"host": HOST, "path": IMG}
    assert W._in_listing(str(root), HOST, IMG, "Data/report.docx") is False
    assert W._in_listing(str(root), HOST, second, "Data/report.docx") is True


def test_a_typed_inner_path_that_is_a_case_path_becomes_the_path(case):
    root, log = case
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": "analysis/notes.txt"})
    assert r["ok"] is True and _t(item) == {"host": HOST, "path": "analysis/notes.txt"}


def test_a_path_that_leaves_the_case_is_no_case_path(case):
    root, log = case
    (root.parent / "x").write_text("outside\n", encoding="utf-8")
    (root / "analysis" / "out").symlink_to(root.parent / "x")
    assert W._case_path(str(root), "../x") == "" and W._case_path(str(root), str(root.parent / "x")) == ""
    assert W._case_path(str(root), "analysis/out") == ""
    assert W._case_path(str(root), "analysis/notes.txt") == "analysis/notes.txt" and W._case_path(str(root), DIR) == DIR
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": "../x"})
    assert r["ok"] is False and "is not in the listing of" in r["error"] and item["status"] == "proposed"


def test_an_image_wide_target_is_narrowed_by_an_inner_path_its_listing_holds(case):
    root, log = case
    _listing(root, [EVTX])
    wide = log.add_work_item("index", [], "", {"host": HOST, "path": IMG}, "the image", status="proposed")
    r = log.dispose_work_item(wide["call_id"], "promote", target={"inner_path": "Windows/Logs/gone.evtx"})
    assert r["ok"] is False and "is not in the listing of" in r["error"]
    assert wide["status"] == "proposed" and _t(wide) == {"host": HOST, "path": IMG}
    r = log.dispose_work_item(wide["call_id"], "promote", target={"inner_path": EVTX})
    assert r["ok"] is True and "note" not in r and _t(wide) == {"host": HOST, "path": IMG, "inner_path": EVTX}
    # Narrowed, it names one file: a further inner path is set aside.
    r = log.dispose_work_item(wide["call_id"], "promote", target={"inner_path": "Windows/notepad.exe"})
    assert r["ok"] is True and "inner_path ignored" in r["note"] and wide["target"]["inner_path"] == EVTX


def test_an_inner_path_typed_without_a_host_is_the_one_hosts_and_a_read_closes_it(case):
    root, log = case
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"inner_path": "Security.evtx"})
    assert r["ok"] is True and item["status"] == "due"
    assert _t(item) == {"host": HOST, "path": IMG, "inner_path": EVTX}
    _call(log, "ez_evtxecmd", {"host": HOST, "path": IMG, "inner_path": EVTX})
    assert W.counted_due(log, str(root)) == []


def test_with_several_hosts_an_inner_path_without_a_host_is_refused_asking_for_it(case):
    root, log = case
    (root / "evidence" / "corp-ws02.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": HOST, "path": IMG}, {"label": "CORP-WS02", "path": "evidence/corp-ws02.raw"}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"inner_path": EVTX})
    assert r["ok"] is False and item["status"] == "proposed" and r["error"].endswith(W.PROMOTE_NO_TARGET)
    assert "host" in W.PROMOTE_NO_TARGET and "path (the image)" not in W.PROMOTE_NO_TARGET
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": EVTX})
    assert r["ok"] is True and _t(item) == {"host": HOST, "path": IMG, "inner_path": EVTX}


def test_a_hint_item_keeps_its_hint_under_a_typed_host_and_only_a_read_of_that_file_closes_it(case):
    root, log = case
    hint = "Users/jane.doe/NTUSER.DAT"
    _listing(root, [hint, "Windows/System32/notepad.exe"])
    item = log.add_work_item("index", [], "", {"host": HOST, "source_hint": hint}, "the index lists it",
                             status="proposed")
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST})
    assert r["ok"] is True and item["status"] == "due" and _t(item) == {"host": HOST, "source_hint": hint}
    assert r["note"] == f"kept its own target ({HOST} {hint}); host ignored: add a work_item to read another file"
    args = {"image": IMG, "path": "/Windows/System32/notepad.exe"}
    log.close_items_for_call("tsk_icat", args, [_call(log, "tsk_icat", args)])
    assert item["status"] == "due" and [i["call_id"] for i in W.counted_due(log, str(root))] == [item["call_id"]]
    args = {"image": IMG, "path": "/" + hint}
    log.close_items_for_call("tsk_icat", args, [_call(log, "tsk_icat", args)])
    assert item["status"] != "due" and W.counted_due(log, str(root)) == []


def test_a_tool_less_item_with_no_target_is_not_adopted_image_wide_by_a_host_alone(case):
    root, log = case
    _listing(root, [EVTX, "Windows/System32/notepad.exe"])
    item = log.add_work_item("reason", [], "", None, "a process monitor log would name the account",
                             status="proposed")
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST})
    assert r["ok"] is False and item["status"] == "proposed" and r["error"].endswith(W.PROMOTE_NO_TARGET)
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST, "inner_path": EVTX})
    assert r["ok"] is True and item["status"] == "due" and _t(item) == {"host": HOST, "path": IMG, "inner_path": EVTX}


def test_an_item_with_a_tool_adopted_by_a_host_alone_is_image_wide_and_closed_by_its_own_tool_only(case):
    root, log = case
    _listing(root, [EVTX, "Windows/System32/notepad.exe"])
    item = log.add_work_item("plan", [], "ez_evtxecmd", None, "the event logs of the host", status="proposed")
    r = log.dispose_work_item(item["call_id"], "promote", target={"host": HOST})
    assert r["ok"] is True and item["status"] == "due" and _t(item) == {"host": HOST, "path": IMG}
    args = {"image": IMG, "path": "/Windows/System32/notepad.exe"}
    log.close_items_for_call("tsk_icat", args, [_call(log, "tsk_icat", args)])
    assert item["status"] == "due" and [i["call_id"] for i in W.counted_due(log, str(root))] == [item["call_id"]]
    args = {"host": HOST, "path": IMG, "inner_path": EVTX}
    log.close_items_for_call("ez_evtxecmd", args, [_call(log, "ez_evtxecmd", args)])
    assert item["status"] != "due" and W.counted_due(log, str(root)) == []


def test_a_case_path_typed_without_a_host_stores_no_host(case):
    root, log = case
    _listing(root, [EVTX])
    item = _blocker(log)
    r = log.dispose_work_item(item["call_id"], "promote", target={"inner_path": CSV})
    assert r["ok"] is True and item["status"] == "due" and _t(item) == {"path": CSV}


def test_the_director_sees_which_proposals_name_no_target(case):
    root, log = case
    blocker, series = _blocker(log), _series(log)
    hint = log.add_work_item("index", [], "", {"host": HOST, "source_hint": "NTUSER.DAT"}, "the index lists it",
                             status="proposed")
    block = W.work_order_for_director(log, str(root))
    assert f"- #{blocker['call_id']} blocker (no target): the review asks for the security log" in block
    assert f"- #{series['call_id']} series: 2 of 8" in block                    # adopts its own folder
    assert f"- #{hint['call_id']} index: " in block


def test_the_target_is_resolved_outside_the_lock_and_the_item_asked_again_under_it(case, monkeypatch):
    root, log = case
    item = _series(log)
    seen = []
    real = W._resolve_promote

    def resolve(case_dir, it, typed):
        seen.append(log._lock._is_owned())
        if len(seen) == 1:
            item["status"] = "resolved"            # closed by another writer meanwhile
        return real(case_dir, it, typed)
    monkeypatch.setattr(W, "_resolve_promote", resolve)
    r = log.dispose_work_item(item["call_id"], "promote")
    assert seen == [False] and r["ok"] is False and "closed items take no ruling" in r["error"]
    assert item["status"] == "resolved" and not item["target"].get("path")


# ── the backstop for stored items ─────────────────────────────────────────

def _stored(item, target):
    item.update(status="due", target=target)
    return item


def test_a_stored_series_item_on_an_image_and_its_folder_is_given_the_folder(case):
    root, log = case
    _listing(root, [EVTX])
    item = _stored(_series(log), {"host": HOST, "path": IMG, "inner_path": DIR})
    # No question file: the backstop runs whatever the questions say.
    assert not (root / ".atlas" / "investigation_tasks.json").exists()
    assert W.moot_items(log, str(root)) == [item["call_id"]]
    assert item["status"] == "due" and _t(item) == {"host": HOST, "path": DIR} and W._own_folder(item)
    assert item["retargeted"] == f"{DIR} is not a path inside {IMG}"
    assert W.moot_items(log, str(root)) == []


def test_a_stored_inner_path_that_is_a_case_path_becomes_the_path_and_an_absent_one_is_moot(case):
    root, log = case
    _listing(root, [EVTX])
    there = _stored(_blocker(log), {"host": HOST, "path": IMG, "inner_path": "analysis/notes.txt"})
    gone = _stored(log.add_work_item("reason", [], "", None, "a path the review made up", status="proposed"),
                   {"host": HOST, "path": IMG, "inner_path": "Windows/Logs/gone.evtx"})
    held = _stored(log.add_work_item("reason", [], "", None, "the security log", status="proposed"),
                   {"host": HOST, "path": IMG, "inner_path": EVTX})
    assert sorted(W.moot_items(log, str(root))) == [there["call_id"], gone["call_id"]]
    assert there["status"] == "due" and _t(there) == {"host": HOST, "path": "analysis/notes.txt"}
    assert gone["status"] == "moot" and gone["unreachable"] is True
    assert held["status"] == "due" and held["target"]["inner_path"] == EVTX
    assert [i["call_id"] for i in W.counted_due(log, str(root))] == [there["call_id"], held["call_id"]]


def test_a_stored_case_file_target_loses_the_inner_path_written_over_it(case):
    root, log = case
    item = _stored(log.add_work_item("index", [], "strings_read_text", {"path": CSV}, "the timeline",
                                     status="proposed"), {"path": CSV, "inner_path": "Users/jane.doe/NTUSER.DAT"})
    assert W.moot_items(log, str(root)) == [item["call_id"]]
    assert item["status"] == "due" and _t(item) == {"path": CSV}
    assert item["retargeted"] == f"{CSV} is a case file and no image: it holds no inner path"


def test_no_listing_a_listing_in_part_and_a_handle_are_left_alone(case):
    root, log = case
    a = _stored(_blocker(log), {"host": HOST, "path": IMG, "inner_path": "Windows/Logs/gone.evtx"})
    b = _stored(log.add_work_item("reason", [], "", None, "by handle", status="proposed"),
                {"host": HOST, "path": IMG, "inner_path": f"{IMG}::Windows/Logs/gone.evtx"})
    assert W.moot_items(log, str(root)) == []                       # no listing
    _listing(root, [EVTX], complete=False)
    assert W.moot_items(log, str(root)) == []                       # a listing in part
    assert (a["status"], b["status"]) == ("due", "due")
    _listing(root, [EVTX])
    assert W.moot_items(log, str(root)) == [a["call_id"]] and b["status"] == "due"


def test_the_backstop_asks_the_index_once_per_target_and_listing(case, monkeypatch):
    root, log = case
    _listing(root, [EVTX])
    _stored(_blocker(log), {"host": HOST, "path": IMG, "inner_path": EVTX})
    from core import contents_index as ci
    calls = []
    real = ci.listed_paths
    monkeypatch.setattr(ci, "listed_paths", lambda *a, **k: calls.append(a) or real(*a, **k))
    W._LISTING.clear()
    W._STORED_FIX.clear()
    for _ in range(3):
        assert W.moot_items(log, str(root)) == []
    assert len(calls) == 1
    _listing(root, [EVTX, "Windows/notepad.exe"])                   # the listing changed: asked again, once
    for _ in range(2):
        W.moot_items(log, str(root))
    assert len(calls) == 2


def test_a_read_of_a_folder_cut_at_its_bound_is_no_read_of_the_folder_for_the_recount(case, monkeypatch):
    root, log = case
    item = _series(log)
    assert log.dispose_work_item(item["call_id"], "promote")["ok"] is True
    monkeypatch.setattr("core.evidence_identity.FOLDER_BOUND", 3)
    _call(log, "tabular_table_query", {"directory": DIR})
    assert W.reads_of(log, str(root), [item]) == {}
    assert [i["call_id"] for i in W.counted_due(log, str(root))] == [item["call_id"]]
    monkeypatch.setattr("core.evidence_identity.FOLDER_BOUND", 5000)
    cid = _call(log, "tabular_table_query", {"directory": DIR + "/"})["call_id"]
    assert W.reads_of(log, str(root), [item])[item["call_id"]]["call"] == cid


# ── the label ─────────────────────────────────────────────────────────────

@pytest.fixture
def state(case, monkeypatch):
    root, log = case
    st = {"actionable": 0}
    monkeypatch.setattr("core.investigation_state.build_current_investigation_state",
                        lambda _c: {"has_beliefs": True, "counts": {"investigation_tasks_actionable": st["actionable"]}})
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "0")
    return root, log, st


def _verdict(root, **kw):
    return X.finish_verdict("finished", case_dir=str(root), **{
        "report_written": True, "synthesize_ok": True, "pre_report_ready": True, **kw})


def _record(root, **fields):
    from core.report_projection import projection_dir
    path = projection_dir(root) / "answers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assembled_at": "2031-03-01T10:00:00+00:00", **fields}), encoding="utf-8")


def test_the_label_counts_the_settled_order_not_the_raw_due_items(state, monkeypatch):
    root, log, st = state
    bundle = log.add_work_item("triage", [], "", {"host": HOST, "path": IMG}, "the host's classes",
                               source_ref={"kind": "triage", "classes": ["c1"]})
    assert bundle["status"] == "due" and X._due_reads(str(root)) == 1
    assert _verdict(root) == ("complete", {})
    owed = log.add_work_item("plan", [], "strings_read_text", {"path": DAYS[0]}, "the first day")
    assert _verdict(root) == ("incomplete_coverage", {"due_reads": [owed["call_id"]]})
    # A settled count that cannot be made is the raw count, never none.
    monkeypatch.setattr(W, "counted_due", lambda *_a: 1 / 0)
    assert _verdict(root) == ("incomplete_coverage", {"due_reads": 2})


def test_every_failed_predicate_is_a_reason(state):
    root, log, st = state
    st["actionable"] = 2
    label, why = _verdict(root, report_written=False, synthesize_ok=False, pre_report_ready=False)
    assert label == "incomplete_coverage"
    assert why == {"report_not_written": True, "synthesis_not_usable": True, "not_ready_to_report": True,
                   "questions_open": 2}
    assert X.classify_finish_status("wall_clock", case_dir=str(root), report_written=True, synthesize_ok=True,
                                    pre_report_ready=True) == "wall_clock"


def test_a_point_with_a_step_left_decides_and_a_stated_one_is_disclosed(state, monkeypatch):
    root, log, st = state
    rows = [{"id": 31, "kind": "evidence", "step": "query its parsed output"},
            {"id": 32, "kind": "evidence", "step": ""},
            {"id": 33, "kind": "gap", "step": W.GAP_STEP},
            {"id": 34, "kind": "statement", "step": W.STATEMENT_STEP}]
    monkeypatch.setattr(W, "open_points", lambda _log, _case, host="": rows)
    assert _verdict(root) == ("incomplete_coverage", {"review_points": [31]})
    del rows[0]
    assert _verdict(root) == ("complete", {})
    assert X.completion_disclosure(str(root))["review_points_stated"] == [32, 33, 34]


def test_a_real_point_no_class_carries_is_stated_only(state):
    root, log, st = state
    point = log.add_work_item("blocker", [], "", None, "the review found no process creation events",
                              status="proposed", source_ref={"point": "evidence", "host": HOST, "label": "",
                                                             "classes": [], "key": "evidence|corp-ws01|"})
    assert _verdict(root) == ("complete", {})
    assert X.completion_disclosure(str(root))["review_points_stated"] == [point["call_id"]]


def test_a_points_check_that_cannot_run_never_says_complete(state, monkeypatch):
    root, log, st = state
    monkeypatch.setattr(W, "open_points", lambda *_a, **_k: 1 / 0)
    assert _verdict(root) == ("incomplete_coverage", {"check_failed": ["review_points"]})


def test_a_refused_answer_decides_and_an_uncomposed_one_is_disclosed(state):
    root, log, st = state
    _record(root, fallback=1, fallback_tasks={"task-0001": "failed_after_repair"})
    assert _verdict(root) == ("incomplete_coverage", {"fallback_answers": {"task-0001": "failed_after_repair"}})
    _record(root, fallback=1, fallback_tasks={"task-0001": "empty_reply"}, fallback_uncomposed=["task-0001"])
    assert _verdict(root) == ("complete", {})
    assert X.completion_disclosure(str(root))["answers_uncomposed"] == {
        "tasks": {"task-0001": "empty_reply"}, "next_step": "atlas write-report composes them from the recorded findings"}
    # A fallback the composer did not mark is refused, whatever its reason says.
    _record(root, fallback=1, fallback_tasks={"task-0001": "no_provider"}, fallback_uncomposed=[])
    assert _verdict(root)[0] == "incomplete_coverage"


def _composed(tmp_path, monkeypatch):
    """compose_answer on the composer tests' scripted client and sheet."""
    from tests.core.test_answer_compose import GRAPH, LEX, _Client, _task
    from core import answer_synthesis as A
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "1")
    (tmp_path / "compose" / ".atlas").mkdir(parents=True)

    def run(*replies, breaker=None, tid="task-0001", client=True, **kw):
        monkeypatch.setattr(A, "_compose_client", lambda: _Client(*replies) if client else None)
        return A.compose_answer(tmp_path / "compose", _task(id=tid), GRAPH, [], breaker=breaker, lexicon=LEX, **kw)
    return run, A


def test_the_composer_marks_what_the_providers_side_ended_and_the_check_alone_decides(state, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from agent.llm import LLMError
    run, A = _composed(tmp_path, monkeypatch)
    cut = SimpleNamespace(content="jane.doe ran", finish_reason="length", cut_reason="",
                          input_tokens=0, output_tokens=0, reasoning_tokens=0)
    bad = "jane.doe ran tool.exe on CORP-WS02 [p1, C0001]. Not established [p2]."
    marks = {"length": run(cut), "empty_reply": run("   "), "no_call_allowed": run(allow_calls=False),
             "no_provider": run(client=False), "call": run(LLMError("HTTP 500 from hub")),
             "unparseable": run("- - -"), "failed_after_repair": run(bad, bad)}
    assert {k: (r["reason"].split(":")[0], r["uncomposed"]) for k, r in marks.items()} == {
        "length": ("length", True), "empty_reply": ("empty_reply", True), "no_call_allowed": ("no_call_allowed", True),
        "no_provider": ("no_provider", True), "call": ("call", True), "unparseable": ("unparseable", False),
        "failed_after_repair": ("failed_after_repair", False)}
    # One outage at the final assembly: two empty replies trip the breaker, the rest fall back on it.
    breaker = A.ComposeBreaker()
    outage = {f"task-000{i}": run("   ", breaker=breaker, tid=f"task-000{i}") for i in range(1, 5)}
    assert [r["reason"].split(":")[0] for r in outage.values()] == ["empty_reply", "empty_reply", "breaker", "breaker"]
    root = state[0]
    from core import report_assemble as RA
    monkeypatch.setattr("core.answer_synthesis.compose_on", lambda: True)
    monkeypatch.setattr(RA, "_compose_all", lambda *_a, **_k: outage)
    monkeypatch.setattr(RA, "_composed_answer_lines", lambda *_a, **_k: [])
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": t, "status": "answered", "text": "Which account ran it?", "related_claim_ids": []} for t in outage]}),
        encoding="utf-8")
    rec: dict = {}
    RA._answers_section(root, [], "en", answers_stats=rec)
    assert rec["fallback_uncomposed"] == sorted(outage)
    _record(root, **rec)
    assert _verdict(root) == ("complete", {})
    assert sorted(X.completion_disclosure(str(root))["answers_uncomposed"]["tasks"]) == sorted(outage)


def test_a_record_assembled_before_the_run_started_is_another_runs(state):
    root, log, st = state
    _record(root, fallback=1, fallback_tasks={"task-0001": "failed_after_repair"})
    assert _verdict(root, since="2031-03-01T10:00:00Z")[0] == "incomplete_coverage"
    assert _verdict(root, since="2031-03-01T10:00:01Z") == ("complete", {})
    assert X.fallback_answers(str(root), "2031-03-02T00:00:00Z") == ({}, {})


def test_the_assembly_records_which_question_fell_back_and_why(case, monkeypatch):
    root, log = case
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "status": "answered", "text": "Which account ran it?", "related_claim_ids": []},
        {"id": "task-0002", "status": "answered", "text": "When did it run?", "related_claim_ids": []}]}),
        encoding="utf-8")
    from core import report_assemble as A
    monkeypatch.setattr("core.answer_synthesis.compose_on", lambda: True)
    monkeypatch.setattr(A, "_compose_all", lambda *_a, **_k: {
        "task-0001": {"outcome": "fallback", "reason": "failed_after_repair"},
        "task-0002": {"outcome": "composed", "sentences": [], "text": "", "sheet": {}}})
    monkeypatch.setattr(A, "_composed_answer_lines", lambda *_a, **_k: [])
    stats: dict = {}
    A._answers_section(root, [], "en", answers_stats=stats)
    assert stats["fallback"] == 1 and stats["fallback_tasks"] == {"task-0001": "failed_after_repair"}


def test_narratives_the_report_role_did_not_write_are_disclosed_and_decide_nothing(state):
    root, log, st = state
    _record(root, narratives={"scope": "case", "host": "", "of": 3, "sections": {},
                              "unwritten": {"F-002": {"why": "declined", "detail": ""}}})
    assert _verdict(root) == ("complete", {})
    assert X.completion_disclosure(str(root))["narratives_unwritten"] == {
        "scope": "case", "host": "", "of": 3, "findings": ["F-002"], "sections": []}


def test_the_reports_part_of_the_label_is_read_again_after_the_final_assembly(state):
    root, log, st = state
    since = "2031-03-01T09:00:00Z"
    _record(root, fallback=1, fallback_tasks={"task-0001": "failed_after_repair", "task-0002": "no_provider"},
            fallback_uncomposed=["task-0002"])
    stats = {"finish_status": "complete", "finish_reasons": {}, "started_at": since, "coverage_disclosure": {"unseen_units": 2}}
    change = X.settle_after_report(str(root), stats)
    assert change == {"from": "complete", "to": "incomplete_coverage",
                      "reasons": {"fallback_answers": {"task-0001": "failed_after_repair"}}}
    assert stats["finish_status"] == "incomplete_coverage" and stats["finish_reasons"] == change["reasons"]
    assert stats["coverage_disclosure"]["unseen_units"] == 2
    assert stats["coverage_disclosure"]["answers_uncomposed"]["tasks"] == {"task-0002": "no_provider"}
    # The next assembly composed it: only the report's reason stood, so the label moves back.
    _record(root, composed=2, fallback=0, fallback_tasks={})
    assert X.settle_after_report(str(root), stats) == {"from": "incomplete_coverage", "to": "complete", "reasons": {}}
    assert stats["finish_status"] == "complete" and "answers_uncomposed" not in stats["coverage_disclosure"]
    # A run-state reason stands whatever the report says, and a label with no reason recorded is not lifted.
    for reasons in ({"due_reads": [7], "fallback_answers": {"task-0001": "length"}}, {}):
        stats = {"finish_status": "incomplete_coverage", "finish_reasons": dict(reasons), "started_at": since}
        assert X.settle_after_report(str(root), stats) is None and stats["finish_status"] == "incomplete_coverage"
        assert "fallback_answers" not in stats["finish_reasons"]
    # A report check that could not run at the run's end is read again; another failed check stands.
    _record(root, composed=2, fallback=0, fallback_tasks={})
    stats = {"finish_status": "incomplete_coverage", "finish_reasons": {"check_failed": ["fallback_answers"]},
             "started_at": since}
    assert X.settle_after_report(str(root), stats) == {"from": "incomplete_coverage", "to": "complete", "reasons": {}}
    stats = {"finish_status": "incomplete_coverage", "started_at": since,
             "finish_reasons": {"check_failed": ["review_points", "fallback_answers"]}}
    assert X.settle_after_report(str(root), stats) is None
    assert stats["finish_reasons"] == {"check_failed": ["review_points"]}
    # The exit report never lifts a report the run did not write.
    stats = {"finish_status": "incomplete_coverage", "finish_reasons": {"report_not_written": True}, "started_at": since}
    assert X.settle_after_report(str(root), stats) is None and stats["finish_reasons"] == {"report_not_written": True}
    for label in ("interrupted", "error", "stopped_undecided", "exited_degraded_incomplete", "wall_clock"):
        stats = {"finish_status": label, "started_at": since}
        _record(root, fallback=1, fallback_tasks={"task-0001": "failed_after_repair"})
        assert X.settle_after_report(str(root), stats) is None and stats == {"finish_status": label, "started_at": since}


# ── the run's record ──────────────────────────────────────────────────────

def _status(root):
    return json.loads((root / ".atlas" / "run_status.json").read_text(encoding="utf-8"))


def test_the_run_status_holds_the_reasons_and_the_disclosure_and_drops_reasons_that_are_not_its_labels(case):
    root, log = case
    from agent.cli import _persist_run_status
    _persist_run_status(root, {"finish_status": "incomplete_coverage", "stopped_reason": "finished", "turns": 3,
                               "finish_reasons": {"due_reads": [7]}, "coverage_disclosure": {"unreachable_items": [9]},
                               "activity": "writing the final report"})
    rec = _status(root)
    assert rec["finish_reasons"] == {"due_reads": [7]} and rec["coverage_disclosure"] == {"unreachable_items": [9]}
    _persist_run_status(root, {"finish_status": "interrupted", "stopped_reason": "keyboard_interrupt", "turns": 3})
    rec = _status(root)
    assert rec["finish_status"] == "interrupted" and "finish_reasons" not in rec
    assert rec["coverage_disclosure"] == {"unreachable_items": [9]}


class _UI:
    def __init__(self):
        self.lines = []

    def info(self, text):
        self.lines.append(text)


class _Agent:
    def __init__(self, stats):
        self._end, self.stats, self.events, self.ui = stats, {}, [], _UI()

    def run(self, _system, _user):
        self.stats = dict(self._end)

    def _log(self, record):
        self.events.append(record)


@pytest.fixture
def session(state, monkeypatch):
    root, log, st = state
    from agent import cli
    for name in ("_route_sigterm", "_arm_exit_signals", "_stop_tool_children"):
        monkeypatch.setattr(cli, name, lambda *_a: None)
    monkeypatch.setattr(cli, "_notify_run_finished", lambda *_a: None)
    return root, cli


def test_the_settled_label_is_what_the_record_the_caller_and_the_log_get(session, monkeypatch):
    root, cli = session
    agent = _Agent({"finish_status": "complete", "finish_reasons": {}, "stopped_reason": "finished", "turns": 4,
                    "started_at": "2031-03-01T09:00:00Z", "coverage_disclosure": {}})

    def final_assembly(case_dir, _agent, **_kw):
        _record(case_dir, fallback=1, fallback_tasks={"task-0001": "failed_after_repair"})
    monkeypatch.setattr(cli, "_ensure_report_on_exit", final_assembly)
    assert cli._run_agent_session(None, root, agent, "s", "u") is agent
    reasons = {"fallback_answers": {"task-0001": "failed_after_repair"}}
    assert agent.stats["finish_status"] == "incomplete_coverage" and agent.stats["finish_reasons"] == reasons
    assert agent.events == [{"event": "finish_status_settled", "from": "complete", "to": "incomplete_coverage",
                             "reasons": reasons}]
    assert agent.ui.lines == ["finish status after the final report: complete -> incomplete_coverage (fallback_answers)"]
    rec = _status(root)
    assert rec["finish_status"] == "incomplete_coverage" and rec["finish_reasons"] == reasons


def test_an_interrupt_in_the_final_assembly_leaves_no_reasons_of_the_clean_end(session, monkeypatch):
    root, cli = session
    agent = _Agent({"finish_status": "incomplete_coverage", "finish_reasons": {"due_reads": [7]},
                    "stopped_reason": "finished", "turns": 4})

    def final_assembly(case_dir, _agent, **_kw):
        cli._persist_run_status(case_dir, dict(_agent.stats, activity="writing the final report"))
        assert _status(case_dir)["finish_reasons"] == {"due_reads": [7]}
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_ensure_report_on_exit", final_assembly)
    with pytest.raises(KeyboardInterrupt):
        cli._run_agent_session(None, root, agent, "s", "u")
    rec = _status(root)
    assert rec["finish_status"] == "interrupted" and rec["stopped_reason"] == "keyboard_interrupt"
    assert "finish_reasons" not in rec and "finish_reasons" not in agent.stats


# ── every label says why it is not complete ───────────────────────────────

_LED = {"items": {"i1": {"id": "i1", "path": "evidence/disk/corp-ws01.raw", "host": "CORP-WS01", "state": "read"}},
        "classes": {"i1|evtx": {"id": "i1|evtx", "item": "i1", "label": "event log", "state": "pending"}}}
_CLASSLESS = {"items": {"i2": {"id": "i2", "path": "evidence/disk/usb-a.dd", "state": "pending"}}}


@pytest.fixture
def plain(state, monkeypatch):
    """The predicates each mode reads, held: the ledger floor met, no unseen
    unit, the obligations met (a test overrides one)."""
    root, log, st = state
    held = {"unseen": 0, "obligations": True, "floor": True}
    monkeypatch.setattr("core.coverage_ledger.ready_for_degraded_exit", lambda _c: held["floor"])
    monkeypatch.setattr("core.coverage_ledger.coverage_stats", lambda _l: {"unseen": held["unseen"]})

    def obligations(_c):
        if isinstance(held["obligations"], Exception):
            raise held["obligations"]
        return held["obligations"]
    monkeypatch.setattr("core.investigation_obligations.obligations_met_for_complete", obligations)
    return root, st, held


def _undecided(monkeypatch, ledger):
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "1")
    monkeypatch.setattr("core.coverage_ledger.load_ledger", lambda _c: ledger)


_PREDICATES = {"report_written": True, "synthesize_ok": True, "pre_report_ready": True}


@pytest.mark.parametrize("ending", ["finished", "closed_out", "report_stall", "finish_deferred", "wall_clock",
                                    "gate_deadlock"])
@pytest.mark.parametrize("order", ["1", "0"])
@pytest.mark.parametrize("fail", [None, "report_written", "synthesize_ok", "beliefs", "questions", "unseen",
                                  "obligations", "floor"])
def test_complete_is_the_label_exactly_when_no_reason_is_said(plain, monkeypatch, ending, order, fail):
    root, st, held = plain
    monkeypatch.setenv("ATLAS_WORK_ORDER", order)
    st["actionable"] = 2 if fail == "questions" else 0
    beliefs = fail != "beliefs"
    monkeypatch.setattr("core.investigation_state.build_current_investigation_state",
                        lambda _c: {"has_beliefs": beliefs,
                                    "counts": {"investigation_tasks_actionable": st["actionable"]}})
    held.update(unseen=3 if fail == "unseen" else 0, obligations=fail != "obligations", floor=fail != "floor")
    kw = {**_PREDICATES, **({fail: False} if fail in _PREDICATES else {})}
    label, why = X.finish_verdict(ending, case_dir=str(root), **kw)
    assert (label == "complete") == (why == {})
    ended = ending not in ("wall_clock", "gate_deadlock")
    if not ended:
        assert label == ending and why["run_stopped"] == ending
    # The work order discloses the floor, the unseen units and the
    # obligations beside the label; with it off they decide.
    decides = fail in _PREDICATES or fail in ("beliefs", "questions") or (order == "0" and fail is not None)
    assert bool(set(why) - {"run_stopped"}) is decides
    if ended:
        assert (label == "complete") is not decides
    if order == "0" and fail in ("unseen", "obligations", "floor"):
        assert {"unseen": {"unseen_units": 3}, "obligations": {"obligations_unmet": True},
                "floor": {"ledger_floor_not_met": True}}[fail].items() <= why.items()


@pytest.mark.parametrize("order", ["1", "0"])
def test_an_undecided_stop_says_its_units_and_every_other_reason(plain, monkeypatch, order):
    root, st, held = plain
    monkeypatch.setenv("ATLAS_WORK_ORDER", order)
    for ledger, count, ids, host in ((_LED, 1, ["i1|evtx"], "CORP-WS01"), (_CLASSLESS, 1, ["i2"], "usb-a.dd")):
        _undecided(monkeypatch, ledger)
        label, why = X.finish_verdict("finished", case_dir=str(root), **{**_PREDICATES, "report_written": False})
        assert label == X.STOPPED_UNDECIDED and why["report_not_written"] is True
        und = why["evidence_disposition"]
        assert isinstance(und, dict) and und["undecided_classes"] == count and und["undecided_ids"] == ids
        assert und["undecided_by_host"] == {host: 1}
        # A cut-off keeps its word and says the same.
        label, why = X.finish_verdict("wall_clock", case_dir=str(root), **_PREDICATES)
        assert label == "wall_clock" and why["run_stopped"] == "wall_clock"
        assert why["evidence_disposition"]["undecided_ids"] == ids


def test_a_check_that_cannot_run_is_said_and_keeps_what_was_decided(plain, monkeypatch):
    root, st, held = plain

    def broken(_c):
        raise OSError("state unreadable")
    monkeypatch.setattr("core.investigation_state.build_current_investigation_state", broken)
    # A loop ending is never echoed as the label.
    assert X.finish_verdict("closed_out", case_dir=str(root), **_PREDICATES) == (
        "incomplete_coverage", {"check_failed": ["label"]})
    assert X.finish_verdict("wall_clock", case_dir=str(root), **_PREDICATES) == (
        "wall_clock", {"run_stopped": "wall_clock", "check_failed": ["label"]})
    _undecided(monkeypatch, _LED)
    label, why = X.finish_verdict("finished", case_dir=str(root), **_PREDICATES)
    assert label == X.STOPPED_UNDECIDED and why["check_failed"] == ["label"]
    assert why["evidence_disposition"]["undecided_ids"] == ["i1|evtx"]


def test_with_the_work_order_off_a_raising_obligations_check_is_no_complete(plain, monkeypatch):
    root, st, held = plain
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    held["obligations"] = RuntimeError("obligations unreadable")
    assert X.finish_verdict("finished", case_dir=str(root), **_PREDICATES) == (
        "incomplete_coverage", {"check_failed": ["obligations"]})


def test_a_raising_disposition_check_is_a_failed_check_with_its_detail(plain, monkeypatch):
    root, st, held = plain
    _undecided(monkeypatch, {})

    def broken(_c):
        raise RuntimeError("ledger unreadable")
    monkeypatch.setattr("core.evidence_disposition.disposition_complete", broken)
    assert X.finish_verdict("finished", case_dir=str(root), **_PREDICATES) == (
        "incomplete_coverage", {"evidence_disposition": {"error": "RuntimeError: ledger unreadable"},
                                "check_failed": ["evidence_disposition"]})


def test_a_stopped_label_reads_the_reports_reasons_again_and_keeps_its_word(state):
    root, log, st = state
    since = "2031-03-01T09:00:00Z"
    und = {"undecided_classes": 2, "undecided_by_host": {HOST: 2}, "undecided_ids": ["a", "b"]}
    _record(root, composed=2, fallback=0, fallback_tasks={})
    for label, own in ((X.STOPPED_UNDECIDED, {"evidence_disposition": und}),
                       ("wall_clock", {"run_stopped": "wall_clock"})):
        stats = {"finish_status": label, "started_at": since,
                 "finish_reasons": {**own, "fallback_answers": {"task-0001": "length"}}}
        assert X.settle_after_report(str(root), stats) is None
        assert stats["finish_status"] == label and stats["finish_reasons"] == own
    _record(root, fallback=1, fallback_tasks={"task-0001": "failed_after_repair"})
    stats = {"finish_status": "wall_clock", "started_at": since, "finish_reasons": {"run_stopped": "wall_clock"}}
    assert X.settle_after_report(str(root), stats) is None and stats["finish_status"] == "wall_clock"
    assert stats["finish_reasons"] == {"run_stopped": "wall_clock",
                                       "fallback_answers": {"task-0001": "failed_after_repair"}}


def test_the_run_status_holds_a_cut_off_labels_reasons(case):
    root, log = case
    from agent.cli import _persist_run_status
    why = {"run_stopped": "wall_clock", "evidence_disposition": {"undecided_classes": 1}}
    _persist_run_status(root, {"finish_status": "wall_clock", "stopped_reason": "wall_clock", "turns": 3,
                               "finish_reasons": why})
    assert _status(root)["finish_reasons"] == why

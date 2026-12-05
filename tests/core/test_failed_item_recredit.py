"""A failed work item: what may fail it and what outdoes the failure. A
call pointed at a folder above the target fails no item below it; a
refusal of such a call closes none; a failed item is resolved by a later
read of its target by name or by a parser's report of it, never by a
sweep; an item born after a failure and a read is born resolved; a parse
of a folder above whose report names the files below a directory target
resolves it. Invented fixtures only (CASE-A, CORP-LT07, CORP-LT08, 2031)."""
from __future__ import annotations

import json

import pytest

from core import contents_index as ci
from core import evidence_identity as ei
from core import work_order as W
from core.execution_log import ExecutionLog, args_record

HOSTS = {"CORP-LT07": "evidence/disk/corp-lt07.raw", "CORP-LT08": "evidence/disk/corp-lt08.raw"}
TOP = "analysis/pulled"
PF = ("TOOLA.EXE-0A0B0C0D.pf", "TOOLB.EXE-1A1B1C1D.pf")


def _host_dir(host: str) -> str:
    return f"{TOP}/{host}/Windows/Prefetch"


@pytest.fixture
def case(tmp_path, monkeypatch):
    """Two hosts' images in the contents index, each Prefetch folder copied
    out through the producer path (the folder tied to its directory entry,
    each file to its own), and one item per host on the directory entry."""
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1")
    root = tmp_path / "CASE-A"
    for d in ("evidence/disk", ".atlas", "analysis", *(_host_dir(h) for h in HOSTS)):
        (root / d).mkdir(parents=True, exist_ok=True)
    for img in HOSTS.values():
        (root / img).write_bytes(b"\0" * 512)
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / img), "media_role": "disk", "action": "plan_only", "image_type": "raw_or_container"}
        for img in HOSTS.values()]}), encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    con = ci._connect(root, create=True)
    for host, img in HOSTS.items():
        rows = [{"path": f"Windows/Prefetch/{n}", "name": n, "inode": f"{410 + k}-128-1", "volume": 2048}
                for k, n in enumerate(PF)]
        rows.append({"path": "Windows/Prefetch", "name": "Prefetch", "inode": "409-144-1", "volume": 2048,
                     "is_dir": 1})
        ci._insert_entries(con, host, img, rows, "image")
        ci._meta_set(con, f"image:{img}", {"listed": 1, "complete": 1, "host": host, "volumes": [2048]})
    con.commit()
    con.close()
    for host, img in HOSTS.items():
        for n in PF:
            (root / _host_dir(host) / n).write_bytes(b"MAM\x04" + b"\0" * 16)
        with ci._connect(root) as c:
            eid = c.execute("SELECT id FROM entries WHERE image = ? AND path = 'Windows/Prefetch'", (img,)).fetchone()[0]
        assert ci.record_folder_copy(root, str(root / _host_dir(host)), eid, None, whole=True) == len(PF)
    ei.reset_cache()
    items = {h: log.add_work_item("plan", ["task-0001"], "ez_pecmd", {"host": h, "path": img,
                                                                      "inner_path": "Windows/Prefetch"}, f"pf {h}")
             for h, img in HOSTS.items()}
    assert all(i["status"] == "due" for i in items.values())
    return root, log, items


def _pecmd(log, path: str, ok: bool, *, files=(), close: bool = True):
    """A PECmd run on ``path`` as the trace holds it; a success stamps the
    files its report names."""
    cid = log.record_tool_call(f"dotnet PECmd.dll -d {path} --csv analysis/pf --csvf prefetch.csv", ok, False, 0,
                               0 if ok else 1, stderr="" if ok else "parsed 0 of 0 prefetch file(s)",
                               **({} if ok else {"failure_class": "tool_error"}))
    stamp = {"processed": {"output": "analysis/pf/prefetch.csv", "filter": "",
                           "files": [{"path": f, "rows": None} for f in files]}} if files else {}
    log.annotate_tool_call(cid, mcp_tool="ez_ez_pecmd", args=json.dumps({"prefetch_path": path}), **stamp)
    e = log.index().by_call_id[cid]
    if close:
        log.close_items_for_call("ez_ez_pecmd", {"prefetch_path": path}, [e])
    return e


def _refusal(path: str, call_id: int = 900) -> dict:
    return {"type": "call_abandoned", "call_id": call_id, "tool": "ez_ez_pecmd",
            "reason": W.CLOSING_REFUSALS[0] + " a folder of no prefetch file",
            "args": json.dumps({"prefetch_path": path})}


def _failed_rows(log, root) -> list[str]:
    """The director digest's FAILED rows."""
    text = W.work_order_for_director(log, str(root))
    rows, on = [], False
    for ln in text.splitlines():
        if ln == "FAILED:":
            on = True
        elif on and ln.startswith("- #"):
            rows.append(ln)
        elif on:
            break
    return rows


def test_a_failed_parse_of_the_folder_above_fails_no_item_below_it(case):
    root, log, items = case
    a, b = items["CORP-LT07"], items["CORP-LT08"]
    e = _pecmd(log, TOP, False)
    # The folder above names no file of either target and reports none.
    assert W._reach(a, W._call_view(e), str(root)) == "swept"
    assert (a["status"], b["status"]) == ("due", "due")
    assert a["attempts"] == [e["call_id"]] and b["attempts"] == [e["call_id"]]
    assert "0 failed" in W.work_order_block(log, str(root))[0].splitlines()[0]
    # A failure of a call that names the target still fails it.
    named = _pecmd(log, _host_dir("CORP-LT07"), False)
    assert a["status"] == "failed" and a["basis_call_id"] == named["call_id"] and b["status"] == "due"


def test_a_refusal_of_the_folder_above_closes_no_item_below_it(case):
    root, log, items = case
    a = items["CORP-LT07"]
    assert W._refused_ready_call(a, _refusal(TOP), str(root)) is False and a["status"] == "due"
    assert W._refused_ready_call(a, _refusal(_host_dir("CORP-LT07")), str(root)) is True
    assert a["status"] == "failed" and a["basis_call_id"] == 900


def test_a_resolved_read_outdoes_a_failure_and_nothing_else_does(case):
    root, log, items = case
    a, b = items["CORP-LT07"], items["CORP-LT08"]
    bad = _pecmd(log, _host_dir("CORP-LT07"), False)
    assert a["status"] == "failed" and any(f"#{a['call_id']} " in r for r in _failed_rows(log, root))
    # A second failure is an attempt, not a second outcome.
    again = _pecmd(log, _host_dir("CORP-LT07"), False)
    assert a["status"] == "failed" and a["basis_call_id"] == bad["call_id"] and again["call_id"] in a["attempts"]
    ok = _pecmd(log, _host_dir("CORP-LT07"), True,
                files=[f"{_host_dir('CORP-LT07')}/{n}" for n in PF])
    assert (a["status"], a["basis_call_id"], a["outcome"]) == ("resolved", ok["call_id"], "")
    assert bad["call_id"] in a["attempts"] and b["status"] == "due"
    head = W.work_order_block(log, str(root))[0].splitlines()[0]
    assert "1 of 2 planned reads done, 0 failed" in head
    assert not any(f"#{a['call_id']} " in r for r in _failed_rows(log, root))
    assert not any(f"#{a['call_id']} " in ln for ln in W.report_lines(log, str(root)))
    # Resolved stays resolved: a later failure on the target changes nothing.
    _pecmd(log, _host_dir("CORP-LT07"), False)
    assert a["status"] == "resolved" and a["basis_call_id"] == ok["call_id"]


def test_a_sweep_that_succeeds_leaves_a_named_failure_failed(case):
    root, log, items = case
    a = items["CORP-LT07"]
    bad = _pecmd(log, _host_dir("CORP-LT07"), False)
    sweep = _pecmd(log, TOP, True)           # no report of what it parsed
    assert W._reach(a, W._call_view(sweep), str(root)) == "swept"
    assert a["status"] == "failed" and a["basis_call_id"] == bad["call_id"] and sweep["call_id"] in a["attempts"]
    assert any(f"#{a['call_id']} " in r for r in _failed_rows(log, root))


def test_an_item_an_executor_failed_is_left_to_its_executor(case):
    root, log, _items = case
    ex = log.add_work_item("frontier", [], "ez_pecmd", {"host": "CORP-LT08", "path": HOSTS["CORP-LT08"],
                                                         "inner_path": "Windows/Prefetch"}, "host pass",
                           source_ref={"closed_by": W.EXECUTOR}, extra_key="pass")
    W.close_item(log, ex["call_id"], "failed", "the pass raised")
    _pecmd(log, _host_dir("CORP-LT08"), True, files=[f"{_host_dir('CORP-LT08')}/{n}" for n in PF])
    assert ex["status"] == "failed" and ex["basis_call_id"] is None and ex["attempts"] == []


def test_an_item_born_after_a_failure_and_a_read_is_born_resolved(case):
    root, log, _items = case
    target = {"host": "CORP-LT07", "path": HOSTS["CORP-LT07"], "inner_path": f"Windows/Prefetch/{PF[0]}"}
    bad = _pecmd(log, f"{_host_dir('CORP-LT07')}/{PF[0]}", False)
    ok = _pecmd(log, _host_dir("CORP-LT07"), True, files=[f"{_host_dir('CORP-LT07')}/{n}" for n in PF])
    late = log.add_work_item("director", ["task-0002"], "ez_pecmd", target, "one file")
    assert (late["status"], late["basis_call_id"]) == ("resolved", ok["call_id"]) and bad["call_id"] in late["attempts"]
    # The failure alone: born failed, as before.
    other = {"host": "CORP-LT08", "path": HOSTS["CORP-LT08"], "inner_path": f"Windows/Prefetch/{PF[0]}"}
    bad2 = _pecmd(log, f"{_host_dir('CORP-LT08')}/{PF[0]}", False)
    born = log.add_work_item("director", ["task-0003"], "ez_pecmd", other, "one file")
    assert (born["status"], born["basis_call_id"]) == ("failed", bad2["call_id"])


def test_an_item_born_after_a_refusal_and_a_read_is_born_resolved(case):
    root, log, _items = case
    target = {"host": "CORP-LT08", "path": HOSTS["CORP-LT08"], "inner_path": f"Windows/Prefetch/{PF[1]}"}
    log._entries.append({**_refusal(f"{_host_dir('CORP-LT08')}/{PF[1]}"), "ts": "2031-06-01T10:00:00Z"})
    ok = _pecmd(log, _host_dir("CORP-LT08"), True, files=[f"{_host_dir('CORP-LT08')}/{n}" for n in PF])
    late = log.add_work_item("director", ["task-0002"], "ez_pecmd", target, "one file")
    assert (late["status"], late["basis_call_id"]) == ("resolved", ok["call_id"]) and 900 in late["attempts"]
    # The refusal alone, with no read after it: born failed, as before.
    log._entries.append({**_refusal(f"{_host_dir('CORP-LT07')}/{PF[0]}", 901), "ts": "2031-06-01T10:01:00Z"})
    born = log.add_work_item("director", ["task-0003"], "ez_pecmd", {
        "host": "CORP-LT07", "path": HOSTS["CORP-LT07"], "inner_path": f"Windows/Prefetch/{PF[0]}"}, "other")
    assert born["status"] == "failed" and born["basis_call_id"] == 901


def test_one_parse_of_the_folder_above_resolves_every_directory_item_it_reports(case):
    root, log, items = case
    files = [f"{_host_dir(h)}/{n}" for h in HOSTS for n in PF]
    e = _pecmd(log, TOP, True, files=files)
    for item in items.values():
        assert W._reach(item, W._call_view(e), str(root)) == "processed"
        assert (item["status"], item["basis_call_id"], item["outcome"]) == ("resolved", e["call_id"], "")
    assert not [i for i in log.work_items() if i.get("status") == "parsed"]


def test_another_tools_report_of_a_file_below_is_no_read_of_the_folder(case):
    root, log, items = case
    cid = log.record_tool_call("<py>:strings_read_text", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, mcp_tool="strings_read_text",
                           args=args_record({"file_path": f"{_host_dir('CORP-LT07')}/{PF[0]}"}))
    e = log.index().by_call_id[cid]
    log.close_items_for_call("strings_read_text", {"file_path": f"{_host_dir('CORP-LT07')}/{PF[0]}"}, [e])
    assert W._reach(items["CORP-LT07"], W._call_view(e), str(root)) == ""
    assert items["CORP-LT07"]["status"] == "due"


def test_a_parse_of_one_copied_file_leaves_the_directory_item_due(case):
    root, log, items = case
    one = f"{_host_dir('CORP-LT07')}/{PF[0]}"
    cid = log.record_tool_call(f"dotnet PECmd.dll -f {one} --csv analysis/pf --csvf one.csv", True, False, 0, 0)
    log.annotate_tool_call(cid, mcp_tool="ez_ez_pecmd", args=json.dumps({"prefetch_path": one}),
                           processed={"output": "analysis/pf/one.csv", "filter": "",
                                      "files": [{"path": one, "rows": None}]})
    e = log.index().by_call_id[cid]
    log.close_items_for_call("ez_ez_pecmd", {"prefetch_path": one}, [e])
    assert W._reach(items["CORP-LT07"], W._call_view(e), str(root)) == ""
    assert items["CORP-LT07"]["status"] == "due"


def test_the_close_walk_opens_one_index_connection_whatever_the_items(case, monkeypatch):
    root, log, items = case
    for n in range(6):
        log.add_work_item("plan", ["task-0001"], "ez_pecmd", {"host": "CORP-LT07", "path": HOSTS["CORP-LT07"],
                                                              "inner_path": f"Windows/Prefetch/{PF[n % 2]}"},
                          f"pf {n}")
    opens = []
    real = ei.Resolver.__init__
    monkeypatch.setattr(ei.Resolver, "__init__", lambda self, *a, **k: (opens.append(1), real(self, *a, **k))[1])
    _pecmd(log, TOP, True, files=[f"{_host_dir(h)}/{n}" for h in HOSTS for n in PF])
    assert len(opens) <= 2, len(opens)


def test_a_failed_listing_item_is_resolved_by_a_listing_that_succeeds(case):
    root, log, _items = case
    # A listing of the copied folder names its directory entry, the target.
    item = log.add_work_item("plan", ["task-0001"], "files_list_dir",
                             {"host": "CORP-LT07", "path": HOSTS["CORP-LT07"], "inner_path": "Windows/Prefetch"},
                             "list pf")

    def listing(ok: bool):
        cid = log.record_tool_call("<py>:files_list_dir", ok, False, 0, 0 if ok else 1, stdout_excerpt="out",
                                   **({} if ok else {"failure_class": "tool_error", "stderr": "list failed"}))
        log.annotate_tool_call(cid, mcp_tool="files_list_dir", args=args_record({"path": _host_dir("CORP-LT07")}))
        e = log.index().by_call_id[cid]
        log.close_items_for_call("files_list_dir", {"path": _host_dir("CORP-LT07")}, [e])
        return e
    bad = listing(False)
    assert W._reach(item, W._call_view(bad), str(root)) == "listed" and item["status"] == "failed"
    good = listing(True)
    assert (item["status"], item["basis_call_id"]) == ("resolved", good["call_id"]) and bad["call_id"] in item["attempts"]

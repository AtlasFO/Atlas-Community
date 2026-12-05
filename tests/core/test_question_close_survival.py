"""An answered question never says a host is done: a planned read of a
closed question stays due until the class its target names on its host is
decided (read, parsed, or left with a same-host observation); a leave rests
on a read of the class it leaves, or names one of its files. Invented
fixtures only (CORP-WS01..03, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import core.execution_log as elog
from core import evidence_leave as L
from core import work_order as W
from core.coverage_ledger import build_coverage_ledger, load_ledger, save_ledger
from tests.core.test_contents_index import _build, _image, _links, _plan, case  # noqa: F401
from tests.core.test_evidence_leave import T_NEW, _b, _case
from tests.core.test_r13_coverage import _class, _evt, _read

IMG = "evidence/disk/corp-ws01.raw"


def _tasks(root, status):
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": "task-0001", "status": status, "text": "What did jane.doe open?"}]}), encoding="utf-8")


def test_a_planned_read_outlives_its_question_until_its_class_is_left(case, monkeypatch):
    led = _case(case, monkeypatch)
    log = elog.log
    _tasks(case, "open")
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text",
                             {"path": IMG, "inner_path": "Users/jane.doe/a.txt"}, "the note")
    _tasks(case, "answered")
    assert W.moot_items(log, str(case)) == [item["call_id"]]
    assert item["status"] == "due" and item["outlived_question"] is True
    assert W.counted(item, {"task-0001": "answered"})
    assert W.moot_items(log, str(case)) == []                         # nothing new: no churn
    cls = _class(led, "corp-ws01.raw", "text")
    ledger = load_ledger(case)
    ledger["classes"][cls["id"]].update(state="left", reason_kind="unlikely_to_help", proof_call_ids=[7])
    save_ledger(case, ledger)
    assert W.moot_items(log, str(case)) == [item["call_id"]]
    assert item["status"] == "moot" and "was left (proof calls 7)" in item["moot_reason"]
    line = next(x for x in W.report_lines(log, str(case)) if f"#{item['call_id']} " in x)
    assert "not read: its class" in line and "was left" in line


def test_an_item_naming_no_class_is_moot_with_its_question_and_says_why(case, monkeypatch):
    _case(case, monkeypatch)
    log = elog.log
    (case / "evidence" / "notes.csv").write_text("a,b\n", encoding="utf-8")
    _tasks(case, "open")
    item = log.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": "evidence/notes.csv"}, "x")
    _tasks(case, "answered")
    W.moot_items(log, str(case))
    assert item["status"] == "moot" and "no class of the evidence" in item["moot_reason"]


def test_a_leave_rests_on_a_read_of_the_class_it_leaves_or_names_one_of_its_files(case, monkeypatch):
    """A read of the host's security log shows what that log holds, never
    what its text files would: leaving the text class on it is refused,
    naming the class's files; a read of a text file, or a reason naming one
    of them that the read shows, leaves it."""
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws01.raw", "text")
    sec = _read(case, "corp-ws01.raw", text="4624 logon events: 0 interactive logons in the window")
    obs = "no interactive logons on this host in the window per its Security.evtx"
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", obs, [sec])
    assert not r["ok"] and "read no file of this class" in r["error"]
    assert "evidence/disk/corp-ws01.raw::Users/jane.doe/a.txt" in r["error"]
    assert L.check_leave(case, led, _evt(led, "corp-ws01.raw")["id"], "unlikely_to_help", obs, [sec])["ok"]
    note = elog.log.record_tool_call("<py>:strings_read_text evidence/disk/corp-ws01.raw::Users/jane.doe/a.txt",
                                     True, False, 0, 0, stdout_excerpt="a shopping list")
    elog.log.annotate_tool_call(note, mcp_tool="strings_read_text")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", "a.txt holds a shopping list only", [note])["ok"]
    grep = elog.log.record_tool_call("<py>:strings_strings_grep evidence/disk/corp-ws01.raw::Users", True, False, 0, 0,
                                     stdout_excerpt="Users/jane.doe/a.txt: groceries 2031-03-10")
    elog.log.annotate_tool_call(grep, mcp_tool="strings_strings_grep")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help",
                         "a.txt holds a groceries list dated 2031-03-10 only", [grep])["ok"]


def test_a_memory_structure_is_observed_by_a_run_of_one_of_its_plugins(tmp_path):
    item = {"path": "evidence/mem/corp-ws01.mem", "kind": "memory"}
    unit = {"label": "processes", "level": "class"}
    ps = {"cmd": "vol -f evidence/mem/corp-ws01.mem windows.pslist", "args": ""}
    net = {"cmd": "vol -f evidence/mem/corp-ws01.mem windows.netscan", "args": ""}
    assert L._observes_unit(str(tmp_path), "class", unit, item, [ps], "no unusual process") is True
    assert L._observes_unit(str(tmp_path), "class", unit, item, [net], "no unusual process") is False


def test_a_parse_of_the_class_folder_or_a_query_of_its_parser_output_observes_the_class(case, monkeypatch):
    """The observation may come from the class's own data as a parser gives
    it: a content read pointed at a folder that holds the class's files, or
    a query of an output a parse of those files wrote (its producing call
    in the output ledger, one level). A query of another class's output
    does not."""
    from core.provenance import LEDGER_FILE
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws01.raw", "text")
    log = elog.log
    grep = log.record_tool_call("<py>:strings_strings_grep evidence/disk/corp-ws01.raw::Users/jane.doe", True, False,
                                0, 0, stdout_excerpt="a.txt: groceries")
    log.annotate_tool_call(grep, mcp_tool="strings_strings_grep")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help",
                         "the files under Users/jane.doe hold groceries lists only", [grep])["ok"]
    parse = log.record_tool_call("<py>:strings_read_text evidence/disk/corp-ws01.raw::Users/jane.doe/a.txt", True,
                                 False, 0, 0, stdout_excerpt="wrote analysis/notes/a.csv")
    log.annotate_tool_call(parse, mcp_tool="strings_read_text")
    sec = _read(case, "corp-ws01.raw", text="4624 rows")
    (case / "analysis" / "notes").mkdir(parents=True, exist_ok=True)
    (case / "analysis" / "notes" / "a.csv").write_text("line\ngroceries\n", encoding="utf-8")
    (case / "analysis" / "notes" / "sec.csv").write_text("id\n4624\n", encoding="utf-8")
    (case / LEDGER_FILE).write_text(json.dumps({"files": {
        "analysis/notes/a.csv": {"call": parse, "class": "derived"},
        "analysis/notes/sec.csv": {"call": sec, "class": "derived"}}}), encoding="utf-8")

    def query(path):
        q = log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt="groceries")
        log.annotate_tool_call(q, args=json.dumps({"path": path}), mcp_tool="table_table_query")
        return q
    item = led["items"][txt["item"]]
    from core.coverage_ledger import resolved_entry
    own, other = query("analysis/notes/a.csv"), query("analysis/notes/sec.csv")
    by = log.index().by_call_id
    assert L._observes_unit(str(case), "class", txt, item, [resolved_entry(str(case), by[own])], "x") is True
    assert L._observes_unit(str(case), "class", txt, item, [resolved_entry(str(case), by[other])], "x") is False


# ── a many-file class is left on a read of every member ──────────────────

WS02 = "evidence/disk/corp-ws02.raw"


def _note(path: str, text: str, tool: str = "strings_read_text", **fields) -> int:
    cid = elog.log.record_tool_call(f"<py>:{tool} {path}", True, False, 0, 0, stdout_excerpt=text)
    elog.log.annotate_tool_call(cid, mcp_tool=tool, **fields)
    return cid


def _why(r: dict) -> str:
    """The checker's words as _set_group cuts them per host."""
    return r["error"].split(": ", 1)[-1][:300]


def test_a_leave_of_a_many_file_class_needs_a_read_of_every_member(case, monkeypatch):
    """ws02's text class holds b.txt and x.txt: a read of b.txt leaves
    nothing (the refusal counts the files, names the unread one and the
    folder holding it inside the cut); a read of x.txt beside it, a reader
    pointed at a folder holding both, or a reason naming both files as the
    rows show them, leaves the class."""
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws02.raw", "text")
    item = led["items"][txt["item"]]
    b = _note(f"{WS02}::Users/jane.doe/b.txt", "a shopping list")
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt holds a shopping list only", [b])
    why = _why(r)
    assert not r["ok"] and "cover 1 of 2 files of this class, not the other 1: read them" in why
    assert f"read them ({WS02}::Users/Public/x.txt)" in why                # the unread member, inside the cut
    by = elog.log.index().by_call_id
    assert L._observes_unit(str(case), "class", txt, item, [by[b]], "b.txt only") is False
    x = _note(f"{WS02}::Users/Public/x.txt", "an empty note")
    by = elog.log.index().by_call_id
    assert L._observes_unit(str(case), "class", txt, item, [by[b], by[x]], "x") is True
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt holds a shopping list only", [b, x])["ok"]
    grep = _note(f"{WS02}::Users", "Users/jane.doe/b.txt: groceries", tool="strings_strings_grep")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", "the files under Users hold groceries only",
                         [grep])["ok"]
    both = _note(f"{WS02}::Users/jane.doe/b.txt", "b.txt: groceries; x.txt is its copy")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt and x.txt hold groceries only", [both])["ok"]
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt holds groceries only", [both])
    assert not r["ok"] and "1 of 2 files" in r["error"]
    # No file of several read: the refusal asks for them all, never for one.
    sec = _read(case, "corp-ws02.raw", text="4624 logon events: 0 interactive logons in the window")
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help",
                      "no interactive logons on this host in the window per its Security.evtx", [sec])
    assert not r["ok"] and "read no file of this class" in r["error"] and "read its 2 files" in r["error"]
    assert "one of its files" not in r["error"]
    # A parser pointed at the folder reads its own format there, not these.
    evt = _note(f"{WS02}::Users", "0 files processed", tool="ez_ez_evtxecmd")
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", "the parse of Users found nothing of note", [evt])
    assert not r["ok"] and "read no file of this class" in r["error"]


def test_a_deleted_entry_is_no_member_of_the_class(case, monkeypatch):
    """The members are the live entries the class's file count and its read
    credit count: a deleted file of the label is not asked for."""
    img = "evidence/disk/corp-ws03.raw"
    led = _case(case, monkeypatch, ws03=[_b("Users/jane.doe/b.txt", "213-128-1", T_NEW),
                                          _b("Users/Public/x.txt", "214-128-1", T_NEW),
                                          _b("Users/Old/y.txt (deleted)", "215-128-1", T_NEW)])
    txt = _class(led, "corp-ws03.raw", "text")
    members = L._class_members(case, txt, led["items"][txt["item"]])
    assert txt["files"] == len(members["rows"]) == 2 and "y.txt" not in members["names"]
    b, x = _note(f"{img}::Users/jane.doe/b.txt", "groceries"), _note(f"{img}::Users/Public/x.txt", "groceries")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt and x.txt hold groceries only", [b, x])["ok"]


def test_a_name_in_the_reason_covers_a_member_only_where_the_reads_show_it(case, monkeypatch):
    """The reason selects, the reads prove. A name without an extension is
    a plain word in any prose: it covers its member only by the member's
    path in the reads' printed rows."""
    img = "evidence/disk/corp-ws03.raw"
    cfg = "Windows/System32/config"
    led = _case(case, monkeypatch, ws03=[_b(f"{cfg}/{n}", f"22{k}-128-1", T_NEW, 900000)
                                          for k, n in enumerate(("SYSTEM", "SOFTWARE", "SAM"))])
    hives = _class(led, "corp-ws03.raw", "hive")
    assert hives["files"] == 3
    reason = "SYSTEM, SOFTWARE and SAM show no service or account added in 2031"
    one = _note(f"{img}::{cfg}/SYSTEM", "ControlSet001 services: 212 keys, none added in 2031; the SOFTWARE and SAM "
                "hives were not opened", tool="ez_ez_recmd")
    r = L.check_leave(case, led, hives["id"], "unlikely_to_help", reason, [one])
    assert not r["ok"] and "cover 1 of 3 files of this class, not the other 2" in r["error"]
    assert f"({img}::{cfg}/SOFTWARE, {img}::{cfg}/SAM)" in r["error"]     # every unread member, inside the cut
    rows = _note(f"{img}::{cfg}/SYSTEM", f"{cfg}/SOFTWARE: 40 run keys, none added in 2031\n"
                 f"C:\\\\Windows\\\\System32\\\\config\\\\SAM: 3 accounts, none added in 2031", tool="ez_ez_recmd")
    assert L.check_leave(case, led, hives["id"], "unlikely_to_help", reason, [rows])["ok"]


def test_a_name_the_call_typed_covers_no_member(case, monkeypatch):
    """A call's command and arguments are typed by the model like the
    reason: a search of b.txt for the name x.txt shows x.txt in its request,
    never in its rows, and is no read of x.txt. The value stays grounded
    for the reason (a filter states what it looked for in its request)."""
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws02.raw", "text")
    reason = "b.txt never mentions x.txt; b.txt and x.txt hold nothing of the incident"
    g = _note(f"{WS02}::Users/jane.doe/b.txt", "no match", tool="strings_strings_grep",
              args=json.dumps({"path": f"{WS02}::Users/jane.doe/b.txt", "pattern": "x.txt"}))
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", reason, [g])
    assert not r["ok"] and "cover 1 of 2 files of this class, not the other 1" in r["error"]
    assert "do not show" not in r["error"]                     # x.txt is grounded, only not read
    shown = _note(f"{WS02}::Users/jane.doe/b.txt", "b.txt: 0 lines name x.txt", tool="strings_strings_grep")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help", reason, [shown])["ok"]   # the rows print it


def test_a_shared_member_name_covers_only_the_member_whose_path_is_shown(case, monkeypatch):
    """Two profiles' notes.txt: a read of one prints the name both carry;
    the name covers the other only with its path in the rows, never by a
    path the reason alone spells."""
    led = _case(case, monkeypatch, ws03=[_b("Users/jane.doe/notes.txt", "213-128-1", T_NEW),
                                          _b("Users/Public/notes.txt", "214-128-1", T_NEW)])
    txt = _class(led, "corp-ws03.raw", "text")
    img = "evidence/disk/corp-ws03.raw"
    one = _note(f"{img}::Users/jane.doe/notes.txt", "notes.txt: groceries")
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help", "notes.txt holds groceries only", [one])
    assert not r["ok"] and "1 of 2 files" in r["error"] and f"{img}::Users/Public/notes.txt" in r["error"]
    r = L.check_leave(case, led, txt["id"], "unlikely_to_help",
                      "notes.txt and Users/Public/notes.txt hold groceries only", [one])
    assert not r["ok"] and "1 of 2 files" in r["error"]
    shown = _note(f"{img}::Users/jane.doe/notes.txt", "notes.txt: groceries; same as Users/Public/notes.txt")
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help",
                         "notes.txt and Users/Public/notes.txt hold groceries only", [shown])["ok"]


def test_a_tree_class_is_covered_by_an_unstamped_reader_pointed_at_its_folder(case, monkeypatch):
    """A collected tree's members are case paths: a content reader pointed
    at the folder holding them read them all, stamp or no stamp."""
    folder = "evidence/corp-ws02-collection/C/Users/jane.doe"
    (case / folder).mkdir(parents=True)
    for n in ("notes.txt", "todo.txt"):
        (case / folder / n).write_text("groceries\n", encoding="utf-8")
    led = _case(case, monkeypatch)
    tree = next(i for i in led["items"].values() if i["kind"] in ("tree", "file"))
    cls = next(c for c in led["classes"].values() if c["item"] == tree["id"] and "text" in c["label"].lower())
    assert cls["files"] == 2
    one = _note(f"{folder}/notes.txt", "groceries", tool="strings_strings_grep")
    by = elog.log.index().by_call_id
    assert L._observes_unit(str(case), "class", cls, tree, [by[one]], "x") is False
    whole = _note(folder, "notes.txt: groceries", tool="strings_strings_grep")
    by = elog.log.index().by_call_id
    assert by[whole].get("processed") is None
    assert L._observes_unit(str(case), "class", cls, tree, [by[whole]], "x") is True
    assert L.check_leave(case, led, cls["id"], "unlikely_to_help",
                         "the files under jane.doe hold groceries only", [whole])["ok"]
    # A reader of another format pointed at the same folder read none of them.
    for tool in ("ez_ez_evtxecmd", "ez_ez_lecmd"):
        other = _note(folder, "0 files processed", tool=tool)
        by = elog.log.index().by_call_id
        assert L._observes_unit(str(case), "class", cls, tree, [by[other]], "x") is False
        r = L.check_leave(case, led, cls["id"], "unlikely_to_help", "the parse of jane.doe found nothing of note",
                          [other])
        assert not r["ok"] and "read no file of this class" in r["error"]


def test_an_export_of_a_filtered_parse_covers_with_its_producers_stamp(case, monkeypatch):
    """A query of an export whose indexed sources hold one of two members,
    while the parse that wrote it stamped both: the two sets are unioned,
    so the leave holds; without the producer, the sources alone leave one
    member unread."""
    from core import contents_index as ci
    from core.coverage_ledger import resolved_entry
    from core.provenance import LEDGER_FILE
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws02.raw", "text")
    item = led["items"][txt["item"]]
    log = elog.log
    export = "analysis/notes/corp-ws02-notes.csv"
    (case / "analysis" / "notes").mkdir(parents=True, exist_ok=True)
    (case / export).write_text("line\ngroceries\n", encoding="utf-8")
    con = ci._connect(case)
    with con:
        b_id = con.execute("SELECT id FROM entries WHERE image = ? AND name = 'b.txt'", (WS02,)).fetchone()[0]
        con.execute("INSERT INTO sources (export, host, source_path, entry_id, rows) VALUES (?, ?, ?, ?, 1)",
                    (export, "CORP-WS02", "Users/jane.doe/b.txt", b_id))
    con.close()
    parse = log.record_tool_call("<py>:strings_read_text", True, False, 0, 0, stdout_excerpt=f"wrote {export}")
    log.annotate_tool_call(parse, mcp_tool="strings_read_text", processed={"files": [
        {"path": f"{WS02}::Users/jane.doe/b.txt"}, {"path": f"{WS02}::Users/Public/x.txt"}]})
    q = log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt="groceries")
    log.annotate_tool_call(q, args=json.dumps({"path": export}), mcp_tool="table_table_query")
    by = log.index().by_call_id
    entry = resolved_entry(str(case), by[q])
    assert L._observes_unit(str(case), "class", txt, item, [entry], "x") is False      # sources alone: b.txt
    (case / LEDGER_FILE).write_text(json.dumps({"files": {export: {"call": parse, "class": "derived"}}}),
                                    encoding="utf-8")
    assert L._observes_unit(str(case), "class", txt, item, [entry], "x") is True
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help",
                         f"the parsed notes in {export.rsplit('/', 1)[-1]} hold groceries only", [q])["ok"]


def test_a_class_id_leave_of_a_partial_class_with_a_member_unread_is_refused(case, monkeypatch):
    """set_disposition by class id runs the check on a partial class too:
    the class stays partial, and the refusal names one reader list at most
    (the one-call parse when an installed reader takes the folder, else the
    unit's readers)."""
    from unittest.mock import patch
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws02.raw", "text")
    ledger = load_ledger(case)
    ledger["classes"][txt["id"]].update(state="partial", reason="1 of 2 files read")
    save_ledger(case, ledger)
    b = _note(f"{WS02}::Users/jane.doe/b.txt", "a shopping list")
    r = L.set_disposition(case, txt["id"], "left", "unlikely_to_help", "b.txt holds a shopping list only", [b])
    assert not r["success"] and "1 of 2 files" in r["error"] and L._ONE_CALL not in r["error"]
    assert r["error"].count("read it with") <= 1               # no text reader takes a folder: the unit's readers
    assert load_ledger(case)["classes"][txt["id"]]["state"] == "partial"
    with patch("core.evidence_depth.reader_takes_many", lambda *a, **k: True), \
            patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        reader = L._many_reader([(("entry", 1), "x.txt", "Users/Public/x.txt", f"{WS02}::Users/Public/x.txt")])
        r = L.set_disposition(case, txt["id"], "left", "unlikely_to_help", "b.txt holds a shopping list only", [b])
    assert reader and not r["success"]
    assert (f"parse {WS02}::Users/Public {L._ONE_CALL} {reader} and leave this class on what that shows, or read them "
            f"({WS02}::Users/Public/x.txt)") in r["error"] and "read it with" not in r["error"]


def test_a_class_the_reads_made_read_is_not_left(case, monkeypatch):
    """Read is the evidence's word: once every file of a class is read the
    credit calls it read, and a leave by its id is answered as decided, as
    a label leave answers it; the class stays read."""
    from core.evidence_disposition import credit_dispositions
    led = _case(case, monkeypatch)
    txt = _class(led, "corp-ws02.raw", "text")
    b = _note(f"{WS02}::Users/jane.doe/b.txt", "b.txt: a shopping list")
    x = _note(f"{WS02}::Users/Public/x.txt", "x.txt: an empty note")
    credit_dispositions(str(case))
    assert load_ledger(case)["classes"][txt["id"]]["state"] == "read"
    r = L.set_disposition(case, txt["id"], "left", "unlikely_to_help", "b.txt and x.txt hold groceries only", [b, x])
    assert not r["success"] and "is read already" in r["error"] and r["already_decided"]
    assert load_ledger(case)["classes"][txt["id"]]["state"] == "read"


def test_the_one_call_reader_is_a_reader_of_every_unread_file(case, monkeypatch):
    """The advice and the credit use one reader test (_folder_readers): the
    parse names a reader that takes a folder and reads every unread file
    whose format a reader declares, so the advised call leaves the class,
    on a collected tree as on an image; unread files of two formats with
    no such reader in common get no parse."""
    from unittest.mock import patch
    folder = "evidence/corp-ws02-collection/C/Windows/System32/winevt/Logs"
    (case / folder).mkdir(parents=True)
    names = [f"Microsoft-Windows-{n}%4Operational.evtx" for n in ("Bits-Client", "Kernel-PnP", "AppXDeploymentServer")]
    for n in names:
        (case / folder / n).write_bytes(b"ElfFile\0" + bytes(64))
    led = _case(case, monkeypatch)
    tree = next(i for i in led["items"].values() if i["kind"] in ("tree", "file"))
    cls = next(c for c in led["classes"].values() if c["item"] == tree["id"] and c["files"] == 3)
    one = _note(f"{folder}/{names[0]}", f"{names[0]}: 3 events, job transfers", tool="misc_evtx_filter")
    with patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        r = L.check_leave(case, led, cls["id"], "unlikely_to_help", f"{names[0]} holds job transfers only", [one])
    why = _why(r)
    assert not r["ok"] and "cover 1 of 3 files of this class, not the other 2: " in why
    advised = why.split("parse ", 1)[1].split(" and leave this class on what that shows", 1)[0]
    target, reader = advised.split(f" {L._ONE_CALL} ")
    assert target == folder and reader                         # the folder of the unread files, a registered reader
    from core.coverage_ledger import listed_tool_name
    call = _note(target, "0 detections", tool=listed_tool_name(reader))
    assert L.check_leave(case, led, cls["id"], "unlikely_to_help", "the hunt over Logs found no detections",
                         [call])["ok"]
    # Two formats: each has a folder reader, none reads both.
    table = {"a.evtx": ({"hunt": "misc.hunt", "evtx_one": "ez.evtx_one"}, True),
             "b.pf": ({"pf_dir": "ez.pf_dir"}, True), "c.bin": ({}, False)}
    rows = [(("entry", k), n, f"d/{n}", f"img::d/{n}") for k, n in enumerate(table)]
    with patch("core.evidence_depth.reader_takes_many", lambda r, *a, **k: r != "ez.evtx_one"), \
            patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        assert L._many_reader(rows, table.get) == ""
        assert L._many_reader([rows[0], rows[2]], table.get) == "misc.hunt"    # an undeclared format is read beside
        assert L._many_reader([rows[2]], table.get) == ""                      # no declared format: no reader to name
        with patch.object(L, "_folder_readers", lambda: table.get):
            assert "parse" not in L._part_read({"rows": tuple(rows)}, rows[:2])
            assert f"parse img::d {L._ONE_CALL} misc.hunt and leave this class" in L._part_read({"rows": tuple(rows)}, rows[:1])


def test_the_one_call_parse_names_folders_that_hold_the_unread_files_never_a_volume_root(case, monkeypatch):
    """Unread files under two top folders: the parse names each group's own
    folder, one call each, and those calls leave the class. A file in the
    volume's root has no folder a reader takes: no parse is offered."""
    from unittest.mock import patch
    img = "evidence/disk/corp-ws03.raw"
    led = _case(case, monkeypatch, ws03=[_b("Users/jane.doe/b.txt", "213-128-1", T_NEW),
                                          _b("Users/Public/x.txt", "214-128-1", T_NEW),
                                          _b("ProgramData/app/z.txt", "215-128-1", T_NEW)])
    txt = _class(led, "corp-ws03.raw", "text")
    b = _note(f"{img}::Users/jane.doe/b.txt", "b.txt: groceries")
    with patch.object(L, "_many_reader", lambda *a, **k: "strings_strings_grep"):
        r = L.check_leave(case, led, txt["id"], "unlikely_to_help", "b.txt holds groceries only", [b])
    assert not r["ok"] and (f"parse {img}::Users/Public, then {img}::ProgramData/app, each {L._ONE_CALL} "
                            "strings_strings_grep") in r["error"]
    assert f"parse {img} " not in r["error"] and f"{img}::," not in r["error"]
    calls = [_note(f"{img}::{folder}", "groceries", tool="strings_strings_grep")
             for folder in ("Users/Public", "ProgramData/app")]
    assert L.check_leave(case, led, txt["id"], "unlikely_to_help",
                         "b.txt and the notes under Public and app hold groceries only", [b, *calls])["ok"]
    members = L._class_members(case, txt, led["items"][txt["item"]])["rows"]
    assert L._folder_targets([(("entry", 9), "r.txt", "r.txt", f"{img}::r.txt"), *members]) == []
    spread = [(("entry", k), "n.txt", f"{top}/n.txt", f"{img}::{top}/n.txt") for k, top in enumerate("abc")]
    assert L._folder_targets(spread) == []                      # three folders: read them


def test_a_part_read_refusal_fits_the_per_host_cut_in_whole_pieces(case, monkeypatch):
    """A label leave keeps 300 characters per host: the refusal is composed
    to fit, the one-call parse before the example, and a piece that does
    not fit is left out whole, so no handle is cut short."""
    from unittest.mock import patch
    img = "evidence/disk/corp-ws03.raw"
    logs = "Windows/System32/winevt/Logs"
    names = [f"Microsoft-Windows-{n}%4Operational.evtx" for n in
             ("Bits-Client", "Kernel-PnP", "Application-Experience-Program-Telemetry-And-Inventory",
              "AppXDeploymentServer")]
    led = _case(case, monkeypatch, ws03=[_b(f"{logs}/{n}", f"30{k}-128-1", T_NEW, 70000)
                                          for k, n in enumerate(names)])
    cls = _class(led, "corp-ws03.raw", "event log channel")
    assert cls["files"] == 4
    reads = [_note(f"{img}::{logs}/{n}", f"{n}: 3 events, service starts", tool="misc_evtx_filter")
             for n in names[:2]]
    reason = f"{names[0]} and {names[1]} hold only service starts"
    with patch.object(L, "_many_reader", lambda *a, **k: "ez_ez_evtxecmd"):
        r = L.set_disposition(case, L.label_handle(cls["label"]), "left", "unlikely_to_help", reason, reads,
                              hosts=["CORP-WS03"])
        why = r["refused"]["CORP-WS03"]
        assert why == ("the cited reads cover 2 of 4 files of this class, not the other 2: "
                       f"parse {img}::{logs} {L._ONE_CALL} ez_ez_evtxecmd and leave this class on what that "
                       "shows")          # the long example left out whole, and with it the read route naming no file
        short = L._part_read({"rows": ((1,), (2,))},
                             [(("entry", 2), "x.evtx", f"{logs}/x.evtx", f"{img}::{logs}/x.evtx")])
    assert len(short) <= L._WHY_CUT and short.endswith(
        f"parse {img}::{logs} {L._ONE_CALL} ez_ez_evtxecmd and leave this class on what that shows, or read them "
        f"({img}::{logs}/x.evtx)")
    with patch.object(L, "_many_reader", lambda *a, **k: ""):      # no reader takes the folder: the example stays
        r = L.set_disposition(case, L.label_handle(cls["label"]), "left", "unlikely_to_help", reason, reads,
                              hosts=["CORP-WS03"])
    why = r["refused"]["CORP-WS03"]
    assert len(why) <= L._WHY_CUT and L._ONE_CALL not in why
    # Reads of every file make the class read: the read route names no leave.
    assert why.endswith(f"read them (for example {img}::{logs}/{names[2]})") and "leave this class" not in why


def test_a_part_read_refusal_names_every_unread_file_that_fits_else_one():
    """The unread files are named whole, every one when they fit the cut,
    so the next call reads them without listing the class first; when they
    do not, one stands as the example and none is cut short."""
    from unittest.mock import patch
    pf = "evidence/disk/corp-ws03.raw::Windows/Prefetch"
    rows = [(("entry", k), n, f"Windows/Prefetch/{n}", f"{pf}/{n}")
            for k, n in enumerate(("A.EXE-0A0A0A0A.pf", "B.EXE-0B0B0B0B.pf", "C.EXE-0C0C0C0C.pf"))]
    many = [(("entry", 9 + k), f"N{k}.EXE-0D0D0D0D.pf", f"Windows/Prefetch/N{k}.EXE-0D0D0D0D.pf",
             f"{pf}/N{k}.EXE-0D0D0D0D.pf") for k in range(9)]
    with patch.object(L, "_many_reader", lambda *a, **k: ""):
        two = L._part_read({"rows": tuple(rows)}, rows[1:])
        nine = L._part_read({"rows": tuple(rows[:1] + many)}, many)
    assert two.endswith(f"not the other 2: read them ({pf}/B.EXE-0B0B0B0B.pf, {pf}/C.EXE-0C0C0C0C.pf)")
    assert len(two) <= L._WHY_CUT and "for example" not in two
    assert len(nine) <= L._WHY_CUT and nine.endswith(f"not the other 9: read them (for example {many[0][3]})")


def test_a_reader_whose_parse_of_the_folder_failed_is_not_named_again(case, monkeypatch):
    """The one-call parse names no reader whose last call on the folder of
    the unread files failed (a timeout too), on a collected tree as on an
    image: the refusal then stands on the read route, so it never sends
    the next call into the failure it follows. A failed call of the reader
    on another folder or on one unread file of several, and a call a gate
    refused, change nothing; a later success of the reader on the folder
    names it again."""
    from unittest.mock import patch

    from core.coverage_ledger import listed_tool_name
    img, logs = "evidence/disk/corp-ws03.raw", "Windows/System32/winevt/Logs"
    root = "evidence/corp-ws02-collection/C/Windows"
    folder = f"{root}/System32/winevt/Logs"
    (case / folder).mkdir(parents=True)
    (case / root / "Temp").mkdir()
    (case / root / "Temp" / "note.txt").write_text("a shopping list", encoding="utf-8")
    names = [f"Microsoft-Windows-{n}%4Operational.evtx" for n in ("Bits-Client", "Kernel-PnP", "AppXDeploymentServer")]
    for n in names:
        (case / folder / n).write_bytes(b"ElfFile\0" + bytes(64))
    led = _case(case, monkeypatch, ws03=[_b(f"{logs}/{n}", f"30{k}-128-1", T_NEW, 70000)
                                          for k, n in enumerate(names)])
    tree = next(i for i in led["items"].values() if i["kind"] in ("tree", "file"))
    sites = ((next(c for c in led["classes"].values() if c["item"] == tree["id"] and c["files"] == 3),
              folder, f"{root}/Temp"),
             (_class(led, "corp-ws03.raw", "event log channel"), f"{img}::{logs}", f"{img}::Users"))
    for cls, target, other in sites:
        one = _note(f"{target}/{names[0]}", f"{names[0]}: 3 events, job transfers", tool="misc_evtx_filter")

        def why() -> str:
            with patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
                return _why(L.check_leave(case, led, cls["id"], "unlikely_to_help",  # noqa: B023
                                          f"{names[0]} holds job transfers only", [one]))  # noqa: B023
        def named(text: str) -> str:
            return listed_tool_name(text.split(f" {L._ONE_CALL} ", 1)[1].split(" and leave this class", 1)[0])

        first = why()
        assert f"parse {target} {L._ONE_CALL} " in first
        tool = named(first)

        def call(path: str, ok: bool = False, reader: str = "", **fields) -> None:
            r = reader or tool                                 # noqa: B023
            cid = elog.log.record_tool_call(f"<py>:{r} {path}", ok, False, 0, 0 if ok else 1,
                                            stderr="" if ok else "exit status 1", **fields)
            elog.log.annotate_tool_call(cid, mcp_tool=r)
        call(other)                                            # a folder holding none of the unread files
        call(f"{target}/{names[1]}")                           # one unread file of two: no word on the folder parse
        call(target, failure_class="gate_refusal")             # a refused call ran nothing
        assert why() == first
        # Each folder reader that failed there is passed over for the next
        # one (several take an event log folder), never named again.
        failed, text = [], first
        while f" {L._ONE_CALL} " in text:
            assert named(text) not in failed
            failed.append(named(text))
            call(target, reader=failed[-1])
            text = why()
        read_route = text                                      # no parse: the read route as built without one
        assert failed and "parse" not in read_route and len(read_route) <= L._WHY_CUT
        head = "the cited reads cover 1 of 3 files of this class, not the other 2: read them ("
        assert read_route.startswith(head) and f"{target}/Microsoft-Windows-" in read_route[len(head):]
        call(target, ok=True, reader=failed[-1])
        assert named(why()) == failed[-1]                      # the reader works there after all
        call(target, reader=failed[-1], timed_out=True)
        assert why() == read_route


# ── a class is found by its item's case path, whatever the item's id ──────

def _leave(root, cls, call=7):
    ledger = load_ledger(root)
    ledger["classes"][cls["id"]].update(state="left", reason_kind="unlikely_to_help", proof_call_ids=[call])
    save_ledger(root, ledger)


SPACED = "corp ws05.raw"          # a space: the unit-id sanitiser changes the path
ACCENT = "corp-w\u00e906.raw"         # a character outside ASCII: the same


def test_a_planned_read_outlives_its_question_on_an_image_whose_id_the_sanitiser_changed(case, monkeypatch):
    """A class names its item by the item's id, which is not the image's
    case path when the path holds a space or a character outside ASCII:
    the item's class is found by the item's path, so a planned read of a
    file in the image, by path or by handle, and an image-wide read
    outlive the question like on any image."""
    names = (SPACED, ACCENT)
    _links(case, [("CORP-WS05", f"evidence/disk/{SPACED}"), ("CORP-WS06", f"evidence/disk/{ACCENT}")])
    _plan(case, [_image(case, n) for n in names])
    std = [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_NEW, 70000),
           _b("Users/jane.doe/a.txt", "210-128-1", T_NEW)]
    _build(case, monkeypatch, {n: std for n in names})
    led = build_coverage_ledger(case)
    log = elog.log
    _tasks(case, "open")
    made = {}
    for n in names:
        img = f"evidence/disk/{n}"
        assert next(i["id"] for i in led["items"].values() if i["path"] == img) != img
        made[n] = (log.add_work_item("plan", ["task-0001"], "strings_read_text",
                                     {"path": img, "inner_path": "Users/jane.doe/a.txt"}, f"the note on {n}"),
                   log.add_work_item("plan", ["task-0001"], "strings_read_text",
                                     {"path": img, "inner_path": "Users/jane.doe/a.txt",
                                      "handle": f"{img}@0::Users/jane.doe/a.txt"}, f"the note by handle on {n}"),
                   log.add_work_item("plan", ["task-0001"], "tsk_mactime", {"path": img}, f"a timeline of {n}"))
    _tasks(case, "answered")
    W.moot_items(log, str(case))
    assert all(i["status"] == "due" and i["outlived_question"] for its in made.values() for i in its)
    _leave(case, _class(led, SPACED, "text"))
    W.moot_items(log, str(case))
    note, handle, whole = made[SPACED]
    assert note["status"] == handle["status"] == "moot" and "was left (proof calls 7)" in note["moot_reason"]
    assert whole["status"] == "due"                       # every class of its image decides it
    assert all(i["status"] == "due" for i in made[ACCENT])


def test_a_planned_read_of_a_collected_file_outlives_its_question_until_its_own_class_is_decided(case):
    """A collected tree's classes hold the files below its folder (the
    member rule the classes were built by): a read planned on one of them
    stays due after its question closes until that file's own class is
    decided, whatever the tree's id is, and another class of the tree
    decides nothing for it."""
    trees = ("evidence/corp-ws07-collection", "evidence/corp ws08 collection")
    for tree in trees:
        (case / tree / "C/Users/jane.doe").mkdir(parents=True)
        (case / tree / "C/Users/jane.doe/notes.txt").write_text("groceries\n", encoding="utf-8")
        (case / tree / "C/Windows/System32/winevt/Logs").mkdir(parents=True)
        (case / tree / "C/Windows/System32/winevt/Logs/Security.evtx").write_bytes(b"ElfFile\0" + b"\1" * 70000)
    led = build_coverage_ledger(case)
    log = elog.log
    _tasks(case, "open")
    made = [log.add_work_item("plan", ["task-0001"], "strings_read_text",
                              {"path": f"{t}/C/Users/jane.doe/notes.txt"}, f"the notes in {t}") for t in trees]
    _tasks(case, "answered")
    W.moot_items(log, str(case))
    assert all(i["status"] == "due" and i["outlived_question"] for i in made)
    item = next(i for i in led["items"].values() if i["path"] == f"{trees[1]}/C")
    assert item["kind"] == "tree" and item["id"] != item["path"]
    own = [c for c in led["classes"].values() if c["item"] == item["id"]]
    text = next(c for c in own if "text" in c["label"].lower())
    other = next(c for c in own if c is not text)
    _leave(case, other)
    W.moot_items(log, str(case))
    assert made[1]["status"] == "due"
    _leave(case, text, call=8)
    W.moot_items(log, str(case))
    assert made[1]["status"] == "moot" and "was left (proof calls 8)" in made[1]["moot_reason"]
    assert made[0]["status"] == "due"


def test_a_planned_read_of_a_memory_image_the_container_pattern_does_not_list_outlives_its_question(case):
    """A memory image whose suffix the container pattern does not list is a
    file target; as an item of its own its classes are structure classes,
    not member labels, and the item gets every one of them, whether or not
    the sanitiser changed its id."""
    dumps = ("evidence/mem/corp-ws08.dump", "evidence/mem/corp ws10.dump")
    for d in dumps:
        (case / d).parent.mkdir(parents=True, exist_ok=True)
        (case / d).write_bytes(b"\1" * 4096)
    led = build_coverage_ledger(case)
    assert all(any(i["path"] == d for i in led["items"].values()) for d in dumps)
    log = elog.log
    _tasks(case, "open")
    made = [log.add_work_item("plan", ["task-0001"], "vol_pslist", {"path": d}, f"processes of {d}") for d in dumps]
    _tasks(case, "answered")
    W.moot_items(log, str(case))
    assert all(i["status"] == "due" and i["outlived_question"] for i in made), made
    # The spaced dump is decided by its own classes alone: the leave of its
    # last one moots it, the plain dump's classes are untouched and it stays.
    iid = next(i["id"] for i in led["items"].values() if i["path"] == dumps[1])
    own = [c for c in led["classes"].values() if c["item"] == iid]
    assert len(own) > 1
    for c in own[:-1]:
        _leave(case, c)
    W.moot_items(log, str(case))
    assert made[1]["status"] == "due"
    _leave(case, own[-1])
    W.moot_items(log, str(case))
    assert made[1]["status"] == "moot" and "was left (proof calls 7)" in made[1]["moot_reason"], made[1]
    assert made[0]["status"] == "due"


# ── an index item serves no question: its class alone decides it ──────────

def _index_case(case, monkeypatch, users=("jane.doe", "john.roe"), extra=()):
    _links(case, [("CORP-WS01", IMG)])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": [
        _b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_NEW, 70000),
        *[_b(f"Users/{u}/NTUSER.DAT", f"{203 + k}-128-1", T_NEW, 2_097_152) for k, u in enumerate(users)],
        *extra]})
    return build_coverage_ledger(case)


def _user_class(root):
    return next(c for c in load_ledger(root)["classes"].values()
                if "ntuser.dat" in [n.casefold() for n in c.get("names") or []])


def _index_items(log) -> dict:
    """The index items by the file each names (its hint inside the image, or its case path)."""
    return {str((i.get("target") or {}).get("source_hint") or (i.get("target") or {}).get("path") or ""): i
            for i in log.work_items() if i["origin"] == "index"}


def _hive_read(path: str) -> int:
    cid = elog.log.record_tool_call(f"<py>:ez_recmd_hive {path}", True, False, 0, 0, stdout_excerpt="rows")
    elog.log.annotate_tool_call(cid, mcp_tool="ez_recmd_hive", args=json.dumps({"hive_path": path}))
    return cid


def test_an_index_item_is_decided_by_its_class_without_a_question(case, monkeypatch):
    """An adopted index read of one member stays due while its class is
    partial (a read of some members says nothing about the rest), goes moot
    with the leave's reason when the class is left, is not proposed again
    while it stays left, and is proposed as a new item once the class is
    reopened."""
    from core import investigation_exit as X
    from core import question_plan as Q
    from core.evidence_disposition import credit_dispositions, reopen
    _index_case(case, monkeypatch)
    log = elog.log
    _tasks(case, "open")
    Q.proposal_items(log, str(case))
    idx = _index_items(log)
    jane, john = idx["Users/jane.doe/NTUSER.DAT"], idx["Users/john.roe/NTUSER.DAT"]
    evtx = idx["Windows/System32/winevt/Logs/Security.evtx"]
    _hive_read(f"{IMG}::Users/jane.doe/NTUSER.DAT")                     # no closing hook here: jane's stays proposed
    credit_dispositions(case)
    cls = _user_class(case)
    assert cls["state"] == "partial"
    assert W.dispose_work_item(log, john["call_id"], "promote", target={"host": "CORP-WS01"}).get("ok")
    W.moot_items(log, str(case))
    assert john["status"] == "due" and X._due_reads(case) == 1          # partial decides nothing
    _leave(case, cls)
    assert W.moot_items(log, str(case)) == [jane["call_id"], john["call_id"]]   # the proposal in it too
    assert john["status"] == "moot" and john["moot_by_call_id"] is None
    assert john["moot_reason"] == f"its class {cls['label']} on CORP-WS01 was left (proof calls 7)"
    assert X._due_reads(case) == 0 and evtx["status"] == "proposed"
    assert W.moot_items(log, str(case)) == []
    n = len(log.work_items())
    Q.proposal_items(log, str(case))
    assert len(log.work_items()) == n                                     # a left class: not proposed again
    ledger = load_ledger(case)
    reopen(ledger["classes"][cls["id"]], "a later read asked for it")
    save_ledger(case, ledger)
    Q.proposal_items(log, str(case))
    again = [i for i in log.work_items() if (i.get("target") or {}).get("source_hint") == "Users/john.roe/NTUSER.DAT"]
    assert [i["status"] for i in again] == ["moot", "proposed"] and again[1]["call_id"] != john["call_id"]


def test_the_case_index_proposes_no_file_of_a_class_left_and_the_hosts_next_rows_instead(case, monkeypatch):
    """The filter runs before the per-host cut: the rows of a left class
    make room for the host's next open rows instead of emptying its share."""
    from core import question_plan as Q
    _index_case(case, monkeypatch, users=("jane.doe", "john.roe", "mary.poe"), extra=[
        _b("Windows/System32/config/SYSTEM", "301-128-1", T_NEW, 16_000_000),
        _b("Windows/System32/config/SOFTWARE", "302-128-1", T_NEW, 60_000_000),
        _b("Windows/System32/config/SAM", "303-128-1", T_NEW, 65536)])
    _leave(case, _user_class(case))
    log = elog.log
    Q.proposal_items(log, str(case))
    assert sorted(_index_items(log)) == ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM",
                                         "Windows/System32/winevt/Logs/Security.evtx"]


def test_a_parse_of_another_member_decides_no_index_item_and_a_leave_does_with_no_question_file(case, monkeypatch):
    """A class is parsed when a whole-image parse processed one member and
    no row was looked at: the other member was never parsed, so its index
    item is proposed, an adopted one stays due, and only a leave (or a read
    of the class) retires it; the case has no question file."""
    from core import investigation_exit as X
    from core import question_plan as Q
    from core.evidence_disposition import credit_dispositions
    _index_case(case, monkeypatch)
    log = elog.log
    cid = log.record_tool_call(f"<py>:plaso_log2timeline {IMG}", True, False, 0, 0, stdout_excerpt="ok")
    log.annotate_tool_call(cid, mcp_tool="plaso_log2timeline", args=json.dumps({"source_path": IMG}),
                           processed={"output": "analysis/recmd/out.csv", "filter": "",
                                      "files": [{"path": f"{IMG}::Users/jane.doe/NTUSER.DAT", "rows": 40}]})
    credit_dispositions(case)
    cls = _user_class(case)
    assert cls["state"] == "parsed"
    Q.proposal_items(log, str(case))
    john = _index_items(log)["Users/john.roe/NTUSER.DAT"]
    assert john["status"] == "proposed"
    assert W.dispose_work_item(log, john["call_id"], "promote", target={"host": "CORP-WS01"}).get("ok")
    assert W.moot_items(log, str(case)) == [] and john["status"] == "due" and X._due_reads(case) == 1
    _leave(case, cls)
    assert W.moot_items(log, str(case)) == [john["call_id"]] and john["status"] == "moot"
    assert "was left (proof calls 7)" in john["moot_reason"] and X._due_reads(case) == 0


def test_an_index_item_a_question_merged_into_outlives_the_question_until_its_class_is_read_or_left(case, monkeypatch):
    """A director entry on the target of an index proposal merges into it
    (one fingerprint, no origin in it): the item keeps origin index and
    gains the question. The question's close does not retire it, and a
    class parsed through another member does not either: it stays due as
    outlived, and the leave of its class moots it."""
    from core import investigation_exit as X
    from core import question_plan as Q
    from core.evidence_disposition import credit_dispositions
    _index_case(case, monkeypatch)
    log = elog.log
    _tasks(case, "open")
    cid = log.record_tool_call(f"<py>:plaso_log2timeline {IMG}", True, False, 0, 0, stdout_excerpt="ok")
    log.annotate_tool_call(cid, mcp_tool="plaso_log2timeline", args=json.dumps({"source_path": IMG}),
                           processed={"output": "analysis/recmd/out.csv", "filter": "",
                                      "files": [{"path": f"{IMG}::Users/jane.doe/NTUSER.DAT", "rows": 40}]})
    credit_dispositions(case)
    cls = _user_class(case)
    assert cls["state"] == "parsed"
    Q.proposal_items(log, str(case))
    john = _index_items(log)["Users/john.roe/NTUSER.DAT"]
    merged = log.add_work_item("director", ["task-0001"], "", dict(john["target"]), "read the hive", status="due")
    assert merged is john and john["origin"] == "index" and john["task_ids"] == ["task-0001"]
    _tasks(case, "answered")
    assert W.moot_items(log, str(case)) == [john["call_id"]]
    assert john["status"] == "due" and john["outlived_question"] is True and X._due_reads(case) == 1
    assert W.moot_items(log, str(case)) == []                              # the class parsed: nothing new
    _leave(case, cls)
    assert W.moot_items(log, str(case)) == [john["call_id"]] and john["status"] == "moot"
    assert john["moot_reason"] == f"its class {cls['label']} on CORP-WS01 was left (proof calls 7)"
    assert X._due_reads(case) == 0


def test_the_view_filters_a_hosts_rows_in_rank_order_until_three_and_visits_no_host_past_the_limit(case, monkeypatch):
    from core.contents_index import view_items
    _links(case, [("CORP-WS01", IMG), ("CORP-WS02", "evidence/disk/corp-ws02.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "corp-ws02.raw")])
    _build(case, monkeypatch, {
        "corp-ws01.raw": [_b(f"Users/user{k}/NTUSER.DAT", f"{210 + k}-128-1", T_NEW, 2_097_152) for k in range(5)],
        "corp-ws02.raw": [_b(f"Users/user{k}/NTUSER.DAT", f"{220 + k}-128-1", T_NEW, 2_097_152) for k in range(2)]})
    build_coverage_ledger(case)
    seen: list[dict] = []
    rows = view_items(case, limit=3, keep=lambda i: seen.append(i) or True)
    assert len(rows) == 3 and {r["host"] for r in rows} == {"CORP-WS01"} and len(seen) == 3   # host 2 never visited
    top = rows[0]["lpath"]
    seen.clear()
    rows = view_items(case, limit=3, keep=lambda i: seen.append(i) or i["lpath"] != top)
    assert len(rows) == 3 and top not in [r["lpath"] for r in rows] and len(seen) == 4        # the next row stands in
    seen.clear()
    assert len(view_items(case, limit=12, keep=lambda i: seen.append(i) or True)) == 5 and len(seen) == 5   # 3 kept, then host 2


def test_a_collected_tree_file_the_value_table_proposes_is_decided_by_its_class_in_the_tree(case, monkeypatch):
    """A file of a collected tree proposed from the value table's rows (a
    case path, no handle) is decided by its own class in the tree: due
    while that class is partial, moot when it is left."""
    from core import artifact_value as AV
    from core import investigation_exit as X
    from core import question_plan as Q
    from core.evidence_disposition import credit_dispositions
    tree = "evidence/corp-ws07-collection"
    for u in ("jane.doe", "john.roe"):
        (case / tree / "C/Users" / u).mkdir(parents=True)
        (case / tree / "C/Users" / u / "NTUSER.DAT").write_bytes(b"regf" + b"\0" * 4096)
    (case / tree / "C/Windows/System32/winevt/Logs").mkdir(parents=True)
    (case / tree / "C/Windows/System32/winevt/Logs/Security.evtx").write_bytes(b"ElfFile\0" + b"\1" * 70000)
    led = build_coverage_ledger(case)
    item = next(i for i in led["items"].values() if i["path"] == f"{tree}/C")
    cls = next(c for c in led["classes"].values() if c["item"] == item["id"] and "ntuser.dat" in c["label"].lower()
               or c["item"] == item["id"] and "user" in c["label"].lower())
    monkeypatch.setattr(AV, "_mounted_volumes", lambda c: [("corp-ws07-collection", case / tree / "C", "")])
    log = elog.log
    _tasks(case, "open")
    Q.proposal_items(log, str(case))
    idx = _index_items(log)
    jane, john = idx[f"{tree}/C/Users/jane.doe/NTUSER.DAT"], idx[f"{tree}/C/Users/john.roe/NTUSER.DAT"]
    assert john["status"] == "proposed" and not john["target"].get("handle")
    _hive_read(f"{tree}/C/Users/jane.doe/NTUSER.DAT")
    credit_dispositions(case)
    assert load_ledger(case)["classes"][cls["id"]]["state"] == "partial"
    assert W.dispose_work_item(log, john["call_id"], "promote", target={}).get("ok")
    W.moot_items(log, str(case))
    assert john["status"] == "due" and X._due_reads(case) == 1
    _leave(case, cls)
    assert W.moot_items(log, str(case)) == [jane["call_id"], john["call_id"]] and john["status"] == "moot"
    assert "was left (proof calls 7)" in john["moot_reason"] and X._due_reads(case) == 0

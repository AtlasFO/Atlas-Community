"""One identity for "this file of the evidence", whatever form a call wrote
it in (core.evidence_identity), and whole argument paths with spaces.
Invented fixtures only (CORP-WS01, jane.doe, 2031)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import core.execution_log as elog
from core import contents_index as ci
from core.evidence_identity import argument_paths, folder_files, identify

IMG = "evidence/disk/corp-ws01.raw"


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1")
    root = tmp_path / "case"
    for d in ("evidence/disk", ".atlas", "analysis/extracted/CORP-WS01/Logs", "mnt/CORP-WS01"):
        (root / d).mkdir(parents=True)
    (root / IMG).write_bytes(b"\0" * 512)
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / IMG), "media_role": "disk", "action": "plan_only",
         "image_type": "raw_or_container"}]}), encoding="utf-8")
    elog.log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    con = ci._connect(root, create=True)
    rows = [{"path": "Windows/System32/winevt/Logs/Security.evtx", "name": "Security.evtx", "inode": "200-128-1",
             "volume": 2048},
            {"path": "Windows/System32/winevt/Logs/Security.evtx", "name": "Security.evtx", "inode": "200-128-1",
             "volume": 206848},
            {"path": "Users/jane.doe/Root - Mailbox/Inbox.txt", "name": "Inbox.txt", "inode": "300-128-1",
             "volume": 206848}]
    ci._insert_entries(con, "CORP-WS01", IMG, rows, "image")
    ci._meta_set(con, f"image:{IMG}", {"listed": 1, "complete": 1, "host": "CORP-WS01",
                                       "volumes": [2048, 206848], "readable": "mnt/CORP-WS01/disk"})
    con.commit()
    ids = {(r[1], r[0]) for r in con.execute("SELECT id, volume FROM entries")}
    con.close()
    return root, {vol: eid for vol, eid in ids}


def _entry(root, vol, path):
    with ci._connect(root) as con:
        return con.execute("SELECT id FROM entries WHERE volume = ? AND path = ?", (vol, path)).fetchone()[0]


def test_a_handle_names_its_entry_and_without_an_offset_every_volume_or_none(case):
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    assert identify(root, f"{IMG}@206848::{sec}") == {("entry", b)}
    assert identify(root, f"{IMG}::{sec}") == {("entry", a), ("entry", b)}       # never the first alone
    assert identify(root, f"{IMG}::Windows/nothing.txt") == frozenset()


def test_a_copy_the_readable_form_and_an_icat_argument_list_name_the_entry(case):
    root, _ = case
    inbox = _entry(root, 206848, "Users/jane.doe/Root - Mailbox/Inbox.txt")
    copy = root / "analysis/extracted/CORP-WS01/Inbox.txt"
    copy.write_text("x", encoding="utf-8")
    ci.record_copy(root, str(copy), inbox, 7, 1)
    assert identify(root, "analysis/extracted/CORP-WS01/Inbox.txt") == {("entry", inbox),
                                                                         ("file", "analysis/extracted/CORP-WS01/Inbox.txt")}
    assert identify(root, "mnt/CORP-WS01/disk/Users/jane.doe/Root - Mailbox/Inbox.txt") == {("entry", inbox)}
    assert identify(root, f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1") == {("entry", inbox)}
    assert identify(root, f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300") == {("entry", inbox)}


def test_a_case_folder_names_its_copies_else_its_files_and_the_root_names_nothing(case):
    root, _ = case
    sec = _entry(root, 2048, "Windows/System32/winevt/Logs/Security.evtx")
    logs = root / "analysis/extracted/CORP-WS01/Logs"
    (logs / "Security.evtx").write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(logs / "Security.evtx"), sec, 8, 8)
    assert identify(root, "analysis/extracted/CORP-WS01/Logs") == {("entry", sec)}
    (root / "analysis/notes").mkdir()
    (root / "analysis/notes/a.txt").write_text("a", encoding="utf-8")
    assert identify(root, "analysis/notes") == {("file", "analysis/notes/a.txt")}
    assert identify(root, ".") == frozenset() and identify(root, str(root)) == frozenset()
    assert folder_files(root, "analysis/notes", bound=0) == ([], 1)


def test_an_argument_path_with_a_space_is_one_path():
    entry = {"cmd": "<py>:strings_read_text",
             "args": json.dumps({"file_path": "analysis/ost_export/Root - Mailbox/Inbox/Message00003/Outlook.txt",
                                 "grep": "From|To"})}
    assert argument_paths(entry) == ["analysis/ost_export/Root - Mailbox/Inbox/Message00003/Outlook.txt"]


def test_provenance_reads_the_whole_spaced_path(case, monkeypatch):
    from core import provenance
    root, _ = case
    f = root / "analysis/ost_export/Root - Mailbox/Inbox/Outlook.txt"
    f.parent.mkdir(parents=True)
    f.write_text("x", encoding="utf-8")
    entry = {"cmd": "<py>:strings_read_text", "args": json.dumps({"file_path": str(f.relative_to(root))})}
    toks = provenance.path_tokens(entry, root)
    assert "analysis/ost_export/Root - Mailbox/Inbox/Outlook.txt" in toks
    assert not any(t.endswith("/Root") for t in toks)


def test_the_command_lines_cut_copy_of_a_spaced_path_is_dropped(case):
    from core import provenance
    root, _ = case
    f = root / "analysis/extracted/CORP-WS01/Logs/Windows PowerShell.evtx"
    f.write_bytes(b"ElfFile\0")
    entry = {"cmd": f"dotnet EvtxECmd.dll -f {f} --csv {root}/analysis/out",
             "args": json.dumps({"evtx_path": str(f)})}
    toks = provenance.path_tokens(entry, root)
    assert str(f) in toks and not any(t.endswith("/Logs/Windows") for t in toks)


def test_an_unquoted_spaced_path_in_the_command_line_is_read_whole(case):
    """The argument was a handle the toolbox resolved to a copy; the command
    line holds the copy's path unquoted with its space."""
    from core import provenance
    root, _ = case
    f = root / "analysis/extracted/CORP-WS01/Logs/Windows PowerShell.evtx"
    f.write_bytes(b"ElfFile\0")
    entry = {"cmd": f"dotnet EvtxECmd.dll -f {f} --csv {root}/analysis/out",
             "args": json.dumps({"evtx_path": f"{IMG}::Windows/System32/winevt/Logs/Windows PowerShell.evtx"})}
    toks = provenance.path_tokens(entry, root)
    assert str(f) in toks and not any(t.endswith("/Logs/Windows") for t in toks)


# ── the resolver's cost and the one reader of a call ─────────────

def test_a_lookup_inside_an_image_uses_the_host_path_index(case):
    root, _ = case
    from core.evidence_identity import AT_SQL
    with ci._connect(root) as con:
        plan = " ".join(str(r[-1]) for r in con.execute("EXPLAIN QUERY PLAN " + AT_SQL + " AND volume IS ?",
                                                         ("CORP-WS01", "Windows/x", IMG, 2048)))
    assert "entries_host_path" in plan


def _call(cid, cmd, tool, args=None, **kw):
    return {"type": "tool_call", "call_id": cid, "cmd": cmd, "mcp_tool": tool, "success": True,
            "args": json.dumps(args) if args else None, **kw}


def test_call_reads_splits_content_listed_processed_and_names_the_images(case, monkeypatch):
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    inbox = _entry(root, 206848, "Users/jane.doe/Root - Mailbox/Inbox.txt")
    # icat's argument list on the readable form: the entry, and the image named in-image
    r = ei.call_reads(root, _call(1, f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat"))
    assert ("entry", inbox) in r["content"] and IMG in r["images"]
    # an offset-less handle on two volumes credits no content
    r = ei.call_reads(root, _call(2, "<py>:strings_read_text", "strings_read_text", {"path": f"{IMG}::{sec}"}))
    assert r["content"] == frozenset() and {("entry", a), ("entry", b)} <= r["listed"]
    # a copy is read by its entry and names no image; the call's output is no input
    copy = root / "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    copy.write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(copy), b, 8, 8)
    out = root / "analysis/out.csv"
    out.write_text("x", encoding="utf-8")
    r = ei.call_reads(root, _call(3, "<py>:strings_read_text", "strings_read_text",
                                  {"path": "analysis/extracted/CORP-WS01/Logs/Security.evtx",
                                   "output_file": "analysis/out.csv"}))
    assert r["content"] == {("entry", b), ("file", "analysis/extracted/CORP-WS01/Logs/Security.evtx")}
    assert r["images"] == frozenset()
    assert ("file", "analysis/out.csv") not in r["content"] | r["listed"]
    # a parser's own report: processed, never content
    r = ei.call_reads(root, _call(4, "<py>:ez_evtxecmd", "ez_evtxecmd",
                                  processed={"output": "analysis/out.csv", "filter": "", "files": [
                                      {"path": "analysis/extracted/CORP-WS01/Logs/Security.evtx", "rows": 3}]}))
    assert ("entry", b) in r["processed"] and r["content"] == frozenset()


def test_a_folder_the_bound_stops_is_listed_and_says_n_of_m(case, monkeypatch):
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ = case
    d = root / "analysis/notes"
    d.mkdir()
    for n in range(3):
        (d / f"{n}.txt").write_text("a", encoding="utf-8")
    monkeypatch.setattr(ei, "FOLDER_BOUND", 2)
    r = ei.call_reads(root, _call(5, "<py>:strings_read_text", "strings_read_text", {"path": "analysis/notes"}))
    assert r["content"] == frozenset() and len(r["listed"]) == 2
    assert r["cut"] == (("analysis/notes", 2, 3),)


def test_call_reads_answers_a_second_time_from_its_memo(case, monkeypatch):
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ = case
    e = _call(6, "<py>:strings_read_text", "strings_read_text", {"path": f"{IMG}@2048::Windows/System32/winevt/Logs/Security.evtx"})
    first = ei.call_reads(root, e)
    calls = []
    monkeypatch.setattr(ei, "_call_reads", lambda *a: calls.append(a) or {})
    assert ei.call_reads(root, e) == first and calls == []


def test_a_fresh_start_in_the_agent_process_invalidates_a_long_lived_readers_memos(case):
    """A fresh start empties ``copies`` and its implicit rowid restarts at
    one, so the copies' count and highest rowid can repeat; a resolver that
    outlives the run (the dashboard's) keys its memos on the mark the clear
    raises, never on the counters alone."""
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    inbox = _entry(root, 206848, "Users/jane.doe/Root - Mailbox/Inbox.txt")
    rel = "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    (root / rel).write_bytes(b"ElfFile\0")
    e = _call(7, "<py>:strings_read_text", "strings_read_text", {"path": rel})
    # run one: two copies, the log from the first volume
    ci.record_copy(root, str(root / rel), a, 8, 8)
    ci.record_copy(root, "analysis/extracted/CORP-WS01/Inbox.txt", inbox, 9, 1)
    with ei.Resolver(root) as r:
        first = r.generation
        assert ("entry", a) in r.name(rel).ids
        assert ("entry", a) in ei.call_reads(root, e, resolver=r)["content"]
        assert "analysis/extracted/corp-ws01/inbox.txt" in r.copies_at()[0]
    # the agent process starts afresh and registers as many copies again (the
    # same count, the same highest rowid) under other entries and paths
    ci.reset_run_scoped(root)
    ci.record_copy(root, str(root / rel), b, 8, 8)
    ci.record_copy(root, "analysis/extracted/CORP-WS01/Mail/Inbox.txt", inbox, 9, 1)
    with ei.Resolver(root) as r:
        assert r.generation != first
        assert r.name(rel).ids & {("entry", a), ("entry", b)} == {("entry", b)}
        counts, current = r.copies_at()
        assert current and "analysis/extracted/corp-ws01/mail/inbox.txt" in counts
        assert "analysis/extracted/corp-ws01/inbox.txt" not in counts
        reads = ei.call_reads(root, e, resolver=r)["content"]
        assert ("entry", b) in reads and ("entry", a) not in reads


def test_a_copy_re_registered_under_another_entry_within_a_run_moves_the_generation(case):
    """INSERT OR REPLACE hands the replacing row a new rowid, so the copies'
    (count, highest rowid) moves on every write but the fresh start's
    delete: that delete alone needs the mark."""
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    rel = "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    (root / rel).write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(root / rel), a, 8, 8)
    with ei.Resolver(root) as r:
        first = r.generation
        assert ("entry", a) in r.name(rel).ids
    ci.record_copy(root, str(root / rel), b, 8, 8)
    with ei.Resolver(root) as r:
        assert r.generation != first and r.generation[1][0] == first[1][0]      # one copy still, a higher rowid
        assert r.name(rel).ids & {("entry", a), ("entry", b)} == {("entry", b)}


# ── an artifact the case can name is read by its identity ───

def test_an_entry_read_only_through_icat_is_read_and_its_twin_on_another_volume_is_not(case):
    from core import evidence_identity as ei
    from core.artifact_value import examined_items
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    inbox = _entry(root, 206848, "Users/jane.doe/Root - Mailbox/Inbox.txt")
    elog.log.record_tool_call(cmd=f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", success=True,
                              truncated=False, retries=0, exit_code=0)
    elog.log.record_tool_call(cmd=f"icat -o 206848 {root}/mnt/CORP-WS01/disk 200-128-1", success=True,
                              truncated=False, retries=0, exit_code=0)
    items = [{"name": "Inbox.txt", "lpath": "Users/jane.doe/Root - Mailbox/Inbox.txt", "host": "CORP-WS01",
              "index_id": inbox, "kind": "file"},
             {"name": "Security.evtx", "lpath": sec, "host": "CORP-WS01", "index_id": b, "kind": "file"},
             {"name": "Security.evtx", "lpath": sec, "host": "CORP-WS01", "index_id": a, "kind": "file"}]
    assert examined_items(root, items) == [True, True, False]


def test_a_read_through_one_volumes_handle_does_not_read_the_same_path_on_another(case):
    """The text names the inner path both volumes hold; only the volume the
    handle names was read."""
    from core import evidence_identity as ei
    from core.artifact_value import examined_items
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    a, b = _entry(root, 2048, sec), _entry(root, 206848, sec)
    cid = elog.log.record_tool_call(cmd="<py>:strings_read_text", success=True, truncated=False, retries=0,
                                    exit_code=0)
    elog.log.annotate_tool_call(cid, mcp_tool="strings_read_text",
                                args=json.dumps({"path": f"{IMG}@206848::{sec}"}))
    items = [{"name": "Security.evtx", "lpath": sec, "host": "CORP-WS01", "index_id": i, "kind": "file"}
             for i in (b, a)]
    assert examined_items(root, items) == [True, False]


# ── the coverage ledger reaches a unit by what the call read ─

def test_an_icat_on_the_readable_form_reaches_the_image_and_a_copy_parse_does_not(case):
    from core import evidence_identity as ei
    from core.coverage_ledger import _calls_reaching, build_coverage_ledger, load_ledger, observe_tool_paths
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    build_coverage_ledger(root)
    copy = root / "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    copy.write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(copy), _entry(root, 206848, sec), 8, 8)
    parse = {"call_id": 21, "type": "tool_call", "success": True, "mcp_tool": "strings_read_text",
             "cmd": "<py>:strings_read_text",
             "args": json.dumps({"path": "analysis/extracted/CORP-WS01/Logs/Security.evtx"})}
    icat = {"call_id": 22, "type": "tool_call", "success": True, "mcp_tool": "tsk_icat",
            "cmd": f"icat -o 206848 {root}/mnt/CORP-WS01/disk 200-128-1"}
    assert [e["call_id"] for e in _calls_reaching(root, IMG, [parse, icat])] == [22]
    # live, from the typed arguments: the readable form reaches the image unit
    observe_tool_paths(root, tool_name="tsk_icat", success=True,
                       cmd_or_args=json.dumps({"image": f"{root}/mnt/CORP-WS01/disk", "inode": "200-128-1",
                                               "offset": 206848}))
    unit = next(u for u in load_ledger(root)["units"].values() if u.get("path") == IMG)
    assert unit["status"] == "probed"


# ── an evidence item is credited by what the call read ───────

def test_an_icat_on_the_readable_form_examines_the_image_item_and_a_copy_parse_does_not(case):
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger, load_ledger, observe_tool_paths
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    build_coverage_ledger(root)
    copy = root / "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    copy.write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(copy), _entry(root, 206848, sec), 8, 8)
    observe_tool_paths(root, tool_name="strings_read_text", success=True,
                       cmd_or_args=json.dumps({"path": "analysis/extracted/CORP-WS01/Logs/Security.evtx"}))
    assert load_ledger(root)["items"][IMG]["status"] == "unseen"
    observe_tool_paths(root, tool_name="tsk_icat", success=True,
                       cmd_or_args=json.dumps({"image": f"{root}/mnt/CORP-WS01/disk", "inode": "200-128-1",
                                               "offset": 206848}))
    item = load_ledger(root)["items"][IMG]
    assert item["status"] == "examined" and item["read_by"]["tool"] == "tsk_icat"


def test_a_search_over_a_folder_probes_no_unit_below_it(case):
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger, is_probe_tool, load_ledger, observe_tool_paths
    ei.reset_cache()
    root, _ = case
    (root / "evidence/logs").mkdir()
    (root / "evidence/logs/auth.csv").write_text("TimeCreated,EventId,UserName\n2031-01-01T00:00:00Z,4624,jane.doe\n",
                                                 encoding="utf-8")
    build_coverage_ledger(root)
    assert is_probe_tool("strings_grep")
    observe_tool_paths(root, tool_name="strings_grep", success=True,
                       cmd_or_args=json.dumps({"path": "evidence/logs", "pattern": "boot"}))
    unit = next(u for u in load_ledger(root)["units"].values() if u.get("path") == "evidence/logs/auth.csv")
    assert unit["status"] == "unseen"
    observe_tool_paths(root, tool_name="strings_grep", success=True,
                       cmd_or_args=json.dumps({"path": "evidence/logs/auth.csv", "pattern": "boot"}))
    unit = next(u for u in load_ledger(root)["units"].values() if u.get("path") == "evidence/logs/auth.csv")
    assert unit["status"] == "probed"


# ── the work order reaches a target by what the call read ────

def _traced(cmd, tool, args=None, **extra):
    cid = elog.log.record_tool_call(cmd=cmd, success=True, truncated=False, retries=0, exit_code=0)
    elog.log.annotate_tool_call(cid, mcp_tool=tool, **({"args": json.dumps(args)} if args else {}), **extra)
    return cid


def test_an_icat_on_the_readable_form_reads_a_planned_target_after_the_fact(case):
    """The trace's own record of an icat (no arguments kept) reads the item's
    target: the recount finds the same read the live close found."""
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, _ = case
    item = elog.log.add_work_item("director", ["task-0001"], "tsk_icat",
                                  {"path": IMG, "inner_path": "Users/jane.doe/Root - Mailbox/Inbox.txt"}, "x")
    cid = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    assert W.later_reads(elog.log, str(root), [item]) == {item["call_id"]: cid}
    assert W.counted_due(elog.log, str(root)) == []


def test_a_target_parsed_before_it_was_planned_says_so_with_the_parses_filter(case):
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, _ = case
    sec = "Windows/System32/winevt/Logs/Security.evtx"
    copy = root / "analysis/extracted/CORP-WS01/Logs/Security.evtx"
    copy.write_bytes(b"ElfFile\0")
    ci.record_copy(root, str(copy), _entry(root, 206848, sec), 8, 8)
    cid = _traced("dotnet EvtxECmd.dll -d analysis/extracted/CORP-WS01/Logs", "ez_evtxecmd",
                  {"directory": "analysis/extracted/CORP-WS01/Logs"},
                  processed={"output": "analysis/out.csv", "filter": "event ids 4624", "files": [
                      {"path": "analysis/extracted/CORP-WS01/Logs/Security.evtx", "rows": 3}]})
    item = elog.log.add_work_item("director", ["task-0001"], "ez_evtxecmd",
                                  {"path": IMG, "inner_path": sec, "handle": f"{IMG}@206848::{sec}"}, "x")
    # A new item is born closed by the earlier parse; one stored by a run
    # whose matcher missed the read says when it was read.
    assert item["status"] == "resolved" and item["basis_call_id"] == cid
    item.update(status="moot", basis_call_id=None, outcome="")
    assert W.counted_due(elog.log, str(root)) == []
    line = next(ln for ln in W.report_lines(elog.log, str(root)) if f"#{item['call_id']} " in ln)
    assert line.endswith(f"parsed with event ids 4624 by call {cid} before it was planned")


def test_a_failed_item_read_later_says_so(case):
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, _ = case
    item = elog.log.add_work_item("director", ["task-0001"], "tsk_icat",
                                  {"path": IMG, "inner_path": "Users/jane.doe/Root - Mailbox/Inbox.txt"}, "x")
    bad = elog.log.record_tool_call(cmd=f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", success=False,
                                    truncated=False, retries=0, exit_code=1, stderr="read error",
                                    failure_class="tool_error")
    elog.log.annotate_tool_call(bad, mcp_tool="tsk_icat")
    elog.log.close_items_for_call("tsk_icat", {}, [elog.log.index().by_call_id[bad]])
    assert item["status"] == "failed"
    good = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    line = next(ln for ln in W.report_lines(elog.log, str(root)) if f"#{item['call_id']} " in ln)
    assert line.endswith(f"read by call {good} after it failed")


def test_a_stored_target_whose_inner_path_is_a_handle_or_the_image_itself_is_read_as_such(case):
    """Targets stored before the director's entries were made true: an inner
    path written as a handle names that file; the image itself as the inner
    path names the image (no file in it), which a read of one file does not
    reach."""
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, _ = case
    inbox = "Users/jane.doe/Root - Mailbox/Inbox.txt"
    as_handle = {"call_id": 900, "status": "moot", "origin": "director", "tool": "tsk_icat", "attempts": [],
                 "target": {"path": IMG.upper().replace("EVIDENCE", "evidence"),
                            "inner_path": f"{IMG}@206848::{inner_lower(inbox)}"}}
    whole = {"call_id": 901, "status": "moot", "origin": "director", "tool": "tsk_mactime", "attempts": [],
             "target": {"path": IMG, "inner_path": IMG}}
    cid = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    view = W._call_view(elog.log.index().by_call_id[cid], case_dir=str(root))
    assert W._reach(as_handle, view, str(root)) == "read"
    assert W._reach(whole, view, str(root)) == ""


def inner_lower(p):
    return p.lower()


def test_a_file_below_a_folder_target_closes_it_only_for_the_items_own_tool(case):
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, _ = case
    item = {"call_id": 902, "status": "due", "origin": "director", "tool": "misc_parse_mailbox", "attempts": [],
            "target": {"path": IMG, "inner_path": "Users/jane.doe"}}
    other = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    view = W._call_view(elog.log.index().by_call_id[other], case_dir=str(root))
    assert W._reach(item, view, str(root)) == ""
    own = _traced("<py>:misc_parse_mailbox", "misc_parse_mailbox",
                  {"path": f"{IMG}@206848::Users/jane.doe/Root - Mailbox/Inbox.txt"})
    view = W._call_view(elog.log.index().by_call_id[own], case_dir=str(root))
    assert W._reach(item, view, str(root)) == "read"


# ── icat without an offset, and the copy it writes ───────────────────────

USB = "evidence/usb01.dd"
NOTE = "jane.doe notes 2031\n"


@pytest.fixture
def usb(case):
    """An image without a partition table (its one filesystem at sector 0)
    in the same index as a second image's volume at 2048 holding the same
    inode."""
    root, _ = case
    (root / USB).write_bytes(b"\0" * 512)
    con = ci._connect(root)
    ci._insert_entries(con, "CORP-USB01", USB, [
        {"path": "jane.doe.txt", "name": "jane.doe.txt", "inode": "4", "volume": 0, "size": len(NOTE)},
        {"path": "other.txt", "name": "other.txt", "inode": "4", "volume": 2048, "size": 3}], "image")
    con.commit()
    ci._meta_set(con, f"image:{USB}", {"listed": 1, "complete": 1, "host": "CORP-USB01", "volumes": [0, 2048]})
    ids = {r[1]: r[0] for r in con.execute("SELECT id, volume FROM entries WHERE image = ?", (USB,))}
    con.commit()
    con.close()
    plan = json.loads((root / ".atlas" / "mount_plan.json").read_text(encoding="utf-8"))
    plan["images"].append({"path": str(root / USB), "media_role": "disk", "action": "plan_only",
                           "image_type": "raw_or_container"})
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps(plan), encoding="utf-8")
    return root, ids


def test_icat_without_an_offset_names_the_entry_at_sector_zero(usb):
    from core import evidence_identity as ei
    ei.reset_cache()
    root, ids = usb
    for cmd in (f"icat {USB} 4", f"icat -r {USB} 4", f"icat -f fat {USB} 4", f"/usr/bin/icat {USB} 4"):
        assert identify(root, cmd) == {("entry", ids[0])}, cmd
    assert identify(root, f"icat -o 2048 {USB} 4") == {("entry", ids[2048])}
    assert identify(root, f"fls -l {USB}; sudo icat {USB} 4") == {("entry", ids[0])}
    for cmd in (f"grep icat {USB} 4", f"fls -r {USB} 4", f"istat {USB} 4", f"ricat {USB} 4"):
        assert ("entry", ids[0]) not in identify(root, cmd), cmd


def test_a_failed_offset_less_icat_reads_nothing_in_the_recount(usb):
    """The recount reads the trace's own record: a failed icat reads no
    target, a successful one reads the entry at sector 0 only."""
    from core import evidence_identity as ei
    from core import work_order as W
    ei.reset_cache()
    root, ids = usb
    item = elog.log.add_work_item("director", ["task-0001"], "tsk_icat", {"path": USB, "inner_path": "jane.doe.txt"}, "x")
    failed = elog.log.record_tool_call(cmd=f"icat {USB} 4", success=False, truncated=False, retries=0, exit_code=1)
    elog.log.annotate_tool_call(failed, mcp_tool="tsk_icat")
    assert W.later_reads(elog.log, str(root), [item]) == {}
    cid = _traced(f"icat {USB} 4", "tsk_icat")
    assert W.later_reads(elog.log, str(root), [item]) == {item["call_id"]: cid}
    reads = ei.call_reads(root, elog.log.index().by_call_id[cid])
    assert ("entry", ids[0]) in reads["content"] and ("entry", ids[2048]) not in reads["content"]


def _icat_live(root, out, data, *, cmd=None, inode="4"):
    from core import evidence_identity as ei
    from core.coverage_ledger import observe_tool_paths
    ei.reset_cache()
    p = root / out
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data, encoding="utf-8")
    args = {"image": f"{root}/{USB}", "inode": inode, "output_path": out}
    cid = _traced(cmd or f"icat {USB} {inode}", "tsk_icat", args)
    observe_tool_paths(root, tool_name="tsk_icat", success=True, cmd_or_args=json.dumps(args),
                       result_text=json.dumps({"_atlas_call_id": str(cid), "success": True}))
    return cid


def test_an_icat_output_of_the_entrys_size_is_registered_and_its_read_reads_the_entry(usb):
    import hashlib
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    cid = _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    src = ci.copy_source(root, "analysis/usb/jane.doe.txt")
    assert src["entry_id"] == ids[0] and src["call_id"] == cid
    assert src["sha256"] == hashlib.sha256(NOTE.encode()).hexdigest()
    read = _traced("<py>:strings_read_text", "strings_read_text", {"path": "analysis/usb/jane.doe.txt"})
    ei.reset_cache()
    assert ("entry", ids[0]) in ei.call_reads(root, elog.log.index().by_call_id[read])["content"]


def test_no_copy_of_another_size_or_from_a_call_that_is_no_icat(usb):
    """A slack read writes another size; a transform that reads a copy of
    the entry and writes the same size is no extraction of it."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger, observe_tool_paths
    root, ids = usb
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/slack.bin", "ab", cmd=f"icat -s {USB} 4")
    assert ci.copy_source(root, "analysis/usb/slack.bin") is None
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    assert ci.copy_source(root, "analysis/usb/jane.doe.txt")["entry_id"] == ids[0]
    ei.reset_cache()
    (root / "analysis/usb/decoded.txt").write_text(NOTE.swapcase(), encoding="utf-8")
    args = {"path": "analysis/usb/jane.doe.txt", "output_path": "analysis/usb/decoded.txt"}
    cid = _traced("<py>:deob_xor_decode", "deob_xor_decode", args)
    assert ("entry", ids[0]) in ei.call_reads(root, elog.log.index().by_call_id[cid], args)["content"]
    observe_tool_paths(root, tool_name="deob_xor_decode", success=True, cmd_or_args=json.dumps(args),
                       result_text=json.dumps({"_atlas_call_id": str(cid), "success": True}))
    assert ci.copy_source(root, "analysis/usb/decoded.txt") is None


def test_no_copy_of_an_entry_of_unknown_size_or_outside_the_case(usb, tmp_path):
    root, ids = usb
    from core.coverage_ledger import build_coverage_ledger
    with ci._connect(root) as con:
        con.execute("UPDATE entries SET size = NULL WHERE id = ?", (ids[0],))
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    assert ci.copy_source(root, "analysis/usb/jane.doe.txt") is None
    with ci._connect(root) as con:
        con.execute("UPDATE entries SET size = ? WHERE id = ?", (len(NOTE), ids[0]))
    outside = tmp_path / "elsewhere" / "jane.doe.txt"
    _icat_live(root, str(outside), NOTE)
    assert ci.copy_source(root, str(outside)) is None


def test_a_copy_rewritten_by_another_writer_is_no_copy_any_more(usb):
    from core import provenance as P
    root, ids = usb
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    assert P._registered_copy(str(root), "analysis/usb/jane.doe.txt")["entry_id"] == ids[0]
    (root / "analysis/usb/jane.doe.txt").write_text(NOTE.upper(), encoding="utf-8")    # same size, other bytes
    assert P._registered_copy(str(root), "analysis/usb/jane.doe.txt") is None
    (root / "analysis/usb/jane.doe.txt").write_text("x", encoding="utf-8")
    assert P._registered_copy(str(root), "analysis/usb/jane.doe.txt") is None


def test_a_copy_above_the_per_file_bound_is_registered_by_its_size_alone(usb, monkeypatch):
    """Hashing a multi-gigabyte extraction inside the tool call is too slow:
    above the per-file input bound the copy is registered by its size and
    the record says so."""
    from core import input_scale
    from core import provenance as P
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    monkeypatch.setattr(input_scale, "MAX_FILE_BYTES", 4)
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    src = ci.copy_source(root, "analysis/usb/jane.doe.txt")
    assert src["entry_id"] == ids[0] and src["sha256"] == ci.SIZE_ONLY
    (root / "analysis/usb/jane.doe.txt").write_text(NOTE.upper(), encoding="utf-8")   # same size: the size decides
    assert P._registered_copy(str(root), "analysis/usb/jane.doe.txt")["entry_id"] == ids[0]
    (root / "analysis/usb/jane.doe.txt").write_text("x", encoding="utf-8")
    assert P._registered_copy(str(root), "analysis/usb/jane.doe.txt") is None


def test_icat_flags_after_the_offset_name_the_entry_and_another_programs_object_does_not(usb):
    """icat takes its flags in any order before the image; the object form
    without a program head still names the entry (istat); a flag is never
    the image."""
    from core import evidence_identity as ei
    ei.reset_cache()
    root, ids = usb
    for cmd in (f"icat -o 2048 -f fat {USB} 4", f"icat -o 2048 -r {USB} 4", f"istat -o 2048 {USB} 4"):
        assert identify(root, cmd) == {("entry", ids[2048])}, cmd
    assert not {k for k, _i in identify(root, f"blkcat -o 2048 -h {USB} 4")} & {"entry"}
    # an offset that is no sector count names no volume (sector 0 only without -o)
    for cmd in (f"icat -o $OFF {USB} 4", f"icat -o 63@512 {USB} 4", f"icat -r -o x {USB} 4"):
        assert not {k for k, _i in identify(root, cmd)} & {"entry"}, cmd


DOCS = "Docs"
DOC_NOTE = "notes 2031\n"


@pytest.fixture
def usb_docs(usb):
    """The usb image's filesystem at sector 0 with a directory (inode 7)
    and a file under it, keyed by path."""
    root, ids = usb
    con = ci._connect(root)
    ci._insert_entries(con, "CORP-USB01", USB, [
        {"path": DOCS, "name": DOCS, "inode": "7", "volume": 0, "is_dir": 1},
        {"path": f"{DOCS}/notes-2031.txt", "name": "notes-2031.txt", "inode": "8", "volume": 0,
         "size": len(DOC_NOTE)}], "image")
    con.commit()
    by_path = {r[1]: r[0] for r in con.execute("SELECT id, path FROM entries WHERE image = ? AND inode IN ('7', '8')",
                                               (USB,))}
    con.close()
    return root, ids, by_path


def test_a_recover_line_names_its_directory_entry_and_without_d_nothing(usb_docs):
    from core import evidence_identity as ei
    ei.reset_cache()
    root, _ids, docs = usb_docs
    for cmd in (f"tsk_recover -a -o 0 -d 7 {USB} analysis/usb/Docs", f"tsk_recover -e -o 0 -d 7 {USB} analysis/usb/Docs",
                f"tsk_recover -a -d 7 {USB} analysis/usb/Docs"):
        assert identify(root, cmd) == {("entry", docs[DOCS])}, cmd
    for cmd in (f"tsk_recover -a -o 0 {USB} analysis/usb/Docs", f"tsk_recover -a -o x -d 7 {USB} analysis/usb/Docs"):
        assert not {k for k, _i in identify(root, cmd)} & {"entry"}, cmd
    assert identify(root, f"tsk_recover -a -o 0 -d 7 {USB} 5") == {("entry", docs[DOCS])}


def _recover_live(root, out, *, cmd=None, success=True, dir_inode=7, write=True):
    from core import evidence_identity as ei
    from core.coverage_ledger import observe_tool_paths
    ei.reset_cache()
    if write:
        (root / out).mkdir(parents=True, exist_ok=True)
        (root / out / "notes-2031.txt").write_text(DOC_NOTE, encoding="utf-8")
    args = {"image": f"{root}/{USB}", "dir_inode": dir_inode, "output_dir": out}
    cmd = cmd or f"tsk_recover -a -o 0 -d {dir_inode} {USB} {out}"
    cid = elog.log.record_tool_call(cmd=cmd, success=success, truncated=False, retries=0, exit_code=0 if success else 1)
    elog.log.annotate_tool_call(cid, mcp_tool="tsk_recover", args=json.dumps(args))
    observe_tool_paths(root, tool_name="tsk_recover", success=success, cmd_or_args=json.dumps(args),
                       result_text=json.dumps({"_atlas_call_id": str(cid), "success": success}))
    return cid


def test_a_recover_ties_its_files_and_not_the_folder_and_a_later_read_reads_the_file(usb_docs):
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, _ids, docs = usb_docs
    build_coverage_ledger(root)
    cid = _recover_live(root, "analysis/usb/Docs")
    assert ci.copy_source(root, "analysis/usb/Docs") is None
    assert ci.reusable_copy(root, docs[DOCS], None) is None
    note = ci.copy_source(root, "analysis/usb/Docs/notes-2031.txt")
    assert note["entry_id"] == docs[f"{DOCS}/notes-2031.txt"] and note["call_id"] == cid
    assert ("entry", docs[DOCS]) in ei.call_reads(root, elog.log.index().by_call_id[cid])["content"]
    read = _traced("<py>:strings_read_text", "strings_read_text", {"path": "analysis/usb/Docs/notes-2031.txt"})
    ei.reset_cache()
    assert ("entry", docs[f"{DOCS}/notes-2031.txt"]) in ei.call_reads(root, elog.log.index().by_call_id[read])["content"]
    # the folder names the files tied in it, never the directory entry
    named = ei.Resolver(root).name("analysis/usb/Docs", "strings_read_text")
    assert named.folder and named.ids == {("entry", docs[f"{DOCS}/notes-2031.txt"])}


def test_a_recover_folder_that_holds_other_files_is_no_copy_of_the_directory(usb_docs):
    """The output folder is the call's choice: a file it held before stays
    a case file, the folder serves no later read of the directory, and a
    later writer into it read nothing of the image."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, _ids, docs = usb_docs
    build_coverage_ledger(root)
    out = root / "analysis/recovered"
    out.mkdir(parents=True)
    (out / "elsewhere-2031.txt").write_text("other bytes", encoding="utf-8")
    _recover_live(root, "analysis/recovered")
    assert ci.copy_source(root, "analysis/recovered") is None
    assert ci.copy_source(root, "analysis/recovered/elsewhere-2031.txt") is None
    assert ci.reusable_copy(root, docs[DOCS], None) is None
    (root / "evidence/other.bin").write_bytes(b"x" * 10)
    foreign = _traced("<py>:strings_read_text", "strings_read_text",
                      {"path": "analysis/recovered/elsewhere-2031.txt"})
    tied = _traced("<py>:strings_read_text", "strings_read_text", {"path": "analysis/recovered/notes-2031.txt"})
    writer = _traced("<py>:strings_read_text", "strings_read_text",
                     {"path": "evidence/other.bin", "output_dir": "analysis/recovered"})
    ei.reset_cache()
    by_id = elog.log.index().by_call_id
    image_entries = {docs[DOCS], docs[f"{DOCS}/notes-2031.txt"]}

    def entries(call):
        return {i for k, i in ei.call_reads(root, by_id[call])["content"] if k == "entry"}
    assert not entries(foreign) & image_entries
    assert entries(tied) == {docs[f"{DOCS}/notes-2031.txt"]}
    assert not entries(writer) & image_entries


def test_a_recover_into_a_top_level_folder_or_the_case_directory(usb_docs):
    """A top-level output folder gets its files tied and names no
    directory entry; the case directory holds the evidence and the mounts
    and is no output, however the path spells it."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, _ids, docs = usb_docs
    build_coverage_ledger(root)
    (root / "analysis/unrelated.csv").write_text("a,b\n", encoding="utf-8")
    _recover_live(root, "analysis")
    assert ci.copy_source(root, "analysis") is None
    assert ci.copy_source(root, "analysis/unrelated.csv") is None
    assert ci.copy_source(root, "analysis/notes-2031.txt")["entry_id"] == docs[f"{DOCS}/notes-2031.txt"]
    assert ("entry", docs[DOCS]) not in ei.Resolver(root).name("analysis", "strings_read_text").ids
    (root / "analysis/notes-2031.txt").unlink()
    with ci._connect(root) as con:
        con.execute("DELETE FROM copies")
        con.commit()
    (root / "notes-2031.txt").write_text(DOC_NOTE, encoding="utf-8")
    (root / "analysis/all").symlink_to(root, target_is_directory=True)
    for out in (str(root), ".", "analysis/..", "analysis/../..", "analysis/all"):
        _recover_live(root, out, write=False, cmd=f"tsk_recover -a -o 0 -d 7 {USB} {out}")
        with ci._connect(root) as con:
            assert con.execute("SELECT count(*) FROM copies").fetchone()[0] == 0, out


def test_a_failed_recover_a_missing_folder_no_d_and_a_cross_of_kinds_register_nothing(usb_docs):
    from core.coverage_ledger import build_coverage_ledger
    root, _ids, docs = usb_docs
    build_coverage_ledger(root)
    _recover_live(root, "analysis/usb/failed", success=False)
    _recover_live(root, "analysis/usb/missing", write=False)
    _recover_live(root, "analysis/usb/nod", cmd=f"tsk_recover -a -o 0 {USB} analysis/usb/nod")
    # a directory entry whose output is a file, a file entry whose output is a folder
    (root / "analysis/usb").mkdir(parents=True, exist_ok=True)
    (root / "analysis/usb/asfile").write_text(DOC_NOTE, encoding="utf-8")
    _recover_live(root, "analysis/usb/asfile", write=False)
    _recover_live(root, "analysis/usb/asdir", dir_inode=8)
    assert ci.copy_source(root, "analysis/usb/asdir/notes-2031.txt") is None
    for out in ("analysis/usb/failed", "analysis/usb/missing", "analysis/usb/nod", "analysis/usb/asfile",
                "analysis/usb/asdir"):
        assert ci.copy_source(root, out) is None, out
    assert ci.reusable_copy(root, docs[DOCS], None) is None


def test_a_recover_that_writes_deleted_files_registers_nothing_and_still_reads_the_directory(usb_docs):
    """Without -a a recover writes deleted files, at the path a live file
    of the same name holds in the index: neither the folder nor a file in
    it is a copy of a live entry, and no later read of the directory is
    served from it."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, _ids, docs = usb_docs
    con = ci._connect(root)
    ci._insert_entries(con, "CORP-USB01", USB, [
        {"path": f"{DOCS}/notes-2031.txt", "name": "notes-2031.txt", "inode": "9", "volume": 0, "size": 4,
         "deleted": 1}], "image")
    con.commit()
    con.close()
    build_coverage_ledger(root)
    for n, flags in enumerate(("-e -o 0 -d 7", "-o 0 -d 7", "-a -e -o 0 -d 7", "-ae -d 7", "-v -i raw -d 7")):
        out = f"analysis/usb/gone{n}"
        (root / out).mkdir(parents=True)
        (root / out / "notes-2031.txt").write_text("gone", encoding="utf-8")       # the deleted file's bytes
        cid = _recover_live(root, out, cmd=f"tsk_recover {flags} {USB} {out}", write=False)
        assert ci.copy_source(root, out) is None, flags
        assert ci.copy_source(root, f"{out}/notes-2031.txt") is None, flags
        assert ("entry", docs[DOCS]) in ei.call_reads(root, elog.log.index().by_call_id[cid])["content"], flags
    assert ci.reusable_copy(root, docs[DOCS], None) is None
    _recover_live(root, "analysis/usb/live", cmd=f"tsk_recover -va -i raw -o 0 -d 7 {USB} analysis/usb/live")
    assert ci.copy_source(root, "analysis/usb/live/notes-2031.txt")["entry_id"] == docs[f"{DOCS}/notes-2031.txt"]
    assert ci.copy_source(root, "analysis/usb/live") is None
    assert ci.reusable_copy(root, docs[DOCS], None) is None


def test_a_free_text_argument_that_cannot_be_a_path_names_nothing_and_never_raises(case):
    """A string argument with a separator is a path token whatever its
    parameter's name; one with a segment past the file-name limit (a parts
    object or an evidence quote passed as text) or an absolute path past the
    path limit is no case path on disk: the probe says so instead of raising
    (pathlib re-raises ENAMETOOLONG), and the real path beside it still reads."""
    from core.evidence_identity import Resolver, call_reads
    root, _ids = case
    parts = json.dumps({"p1": {"claim_ids": ["C0020"]}, "p2": {"limitation": "x" * 600 + " see C:/Users/jane.doe"}})
    deep = "/" + "/".join(["d" * 200] * 25)
    r = Resolver(root)
    try:
        for token in (parts, deep):
            n = r.name(token)
            assert not n.folder and not any(k == "entry" for k, _i in n.ids)
    finally:
        r.close()
    entry = {"type": "tool_call", "call_id": 7, "cmd": "<py>:strings_read_text", "success": True,
             "args": json.dumps({"file": f"{IMG}::Users/jane.doe/Root - Mailbox/Inbox.txt", "note": parts})}
    reads = call_reads(root, entry)
    assert any(x[0] == "entry" for x in reads["content"])


def test_a_path_the_mount_hides_reads_through_its_image_entry(case, monkeypatch):
    """A named data stream or a metadata file the filesystem driver hides is
    no path on the mount; the index lists it as an entry of the mounted
    volume, so the path becomes that entry's handle (one entry or nothing),
    and the Toolbox notes the rewrite."""
    root, _ids = case
    con = ci._connect(root)
    ci._insert_entries(con, "CORP-WS01", IMG, [{"path": "$Extend/$UsnJrnl:$J", "name": "$UsnJrnl:$J",
                                                "inode": "90-128-3", "volume": 206848}], "image")
    con.commit()
    con.close()
    fs = root / "mnt" / "CORP-WS01" / "fs"
    fs.mkdir(parents=True)
    (fs / "visible.txt").write_text("x", encoding="utf-8")
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / IMG), "media_role": "disk", "mount_result": {
            "success": True, "mount_point": str(fs), "volume_offset_sectors": 206848}}]}), encoding="utf-8")
    from core.evidence_identity import reset_cache
    reset_cache()
    handle, inner = ci.hidden_mount_handle(root, "mnt/CORP-WS01/fs/$Extend/$UsnJrnl:$J")
    assert handle == f"{IMG}@206848::$Extend/$UsnJrnl:$J" and inner == "$Extend/$UsnJrnl:$J"
    assert ci.hidden_mount_handle(root, "mnt/CORP-WS01/fs/visible.txt") == ("", "")     # on disk: as written
    assert ci.hidden_mount_handle(root, "mnt/CORP-WS01/fs/$Extend/$J") == ("", "")      # no entry: as written
    from agent import toolbox
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    monkeypatch.setattr(ci, "image_handles_on", lambda: True)
    args, notes = toolbox._hidden_mount_paths({"j_path": "mnt/CORP-WS01/fs/$Extend/$UsnJrnl:$J", "output_dir": "x"})
    assert args["j_path"] == handle and args["output_dir"] == "x"
    assert notes and "the mount does not show $Extend/$UsnJrnl:$J" in notes[0]


def test_a_rewritten_copy_names_the_case_file_it_is_now(usb):
    """The copies table says a call once wrote the entry at the path; the
    file decides whether it still is that copy. Rewritten (same size, other
    bytes, or another size) it names the case file alone, and the folder
    it sits in names its files, not the entry."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    rel = "analysis/usb/jane.doe.txt"
    assert identify(root, rel) == {("entry", ids[0]), ("file", rel)}
    assert identify(root, "analysis/usb") == {("entry", ids[0])}
    (root / rel).write_text(NOTE.upper(), encoding="utf-8")          # same size, other bytes
    ei.reset_cache()
    assert identify(root, rel) == {("file", rel)}
    assert identify(root, "analysis/usb") == {("file", rel)}        # a folder of files, no entry
    (root / rel).write_text("x", encoding="utf-8")                   # another size
    ei.reset_cache()
    assert identify(root, rel) == {("file", rel)}


def test_a_folder_names_its_standing_copies_and_a_rewritten_one_as_the_file_it_is(usb):
    """One copy of two rewritten: the folder names the standing copy's
    entry and the rewritten copy as a case file, nothing dropped; the
    fully rewritten folder falls through to its files with the cut."""
    from core import evidence_identity as ei
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    _icat_live(root, "analysis/usb/jane.doe.txt", NOTE)
    _icat_live(root, "analysis/usb/other.txt", "abc", cmd=f"icat -o 2048 {USB} 4")
    assert identify(root, "analysis/usb") == {("entry", ids[0]), ("entry", ids[2048])}
    (root / "analysis/usb/other.txt").write_text("abd", encoding="utf-8")
    ei.reset_cache()
    assert identify(root, "analysis/usb") == {("entry", ids[0]), ("file", "analysis/usb/other.txt")}
    (root / "analysis/usb/jane.doe.txt").write_text(NOTE.upper(), encoding="utf-8")
    ei.reset_cache()
    assert ei.Resolver(root).name("analysis/usb").cut is None
    assert identify(root, "analysis/usb") == {("file", "analysis/usb/jane.doe.txt"), ("file", "analysis/usb/other.txt")}
    assert ei.Resolver(root).name("analysis/usb").cut is None and ei.Resolver(root).name("analysis/usb").folder


def test_a_copy_rewrite_the_output_hook_sees_resolves_the_memoised_names_and_targets_again(usb):
    """The copies table does not move on a rewrite, so the memos keyed on
    it (the names, the work-order targets) are told by the output hook
    when a changed path is a registered copy; a change to an unrelated
    output file leaves them standing. The reads of a call made before the
    rewrite stand through it (the call read the copy), so the hook costs
    the next recount no resolution of the trace again."""
    from core import evidence_identity as ei
    from core import provenance as P
    from core import work_order as W
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    rel = "analysis/usb/jane.doe.txt"
    _icat_live(root, rel, NOTE)
    read = _traced("<py>:strings_read_text", "strings_read_text", {"path": rel})
    entry = elog.log.index().by_call_id[read]
    item = {"target": {"path": rel}}
    ei.reset_cache()
    assert ("entry", ids[0]) in ei.call_reads(root, entry)["content"]
    assert ("entry", ids[0]) in W._target(item, str(root))["ids"]
    # Rewritten with no hook seeing it, then an unrelated output changes:
    # the memos answer as before.
    (root / rel).write_text(NOTE.upper(), encoding="utf-8")
    before = P.output_snapshot(root)
    (root / "analysis/usb/notes.txt").write_text("the analyst's words", encoding="utf-8")
    writer = _traced("<py>:misc_write_text", "misc_write_text", {"path": "analysis/usb/notes.txt"})
    P.record_outputs(root, elog.log.index().by_call_id[writer], before, P.output_snapshot(root))
    assert ("entry", ids[0]) in ei.call_reads(root, entry)["content"]
    assert ("entry", ids[0]) in W._target(item, str(root))["ids"]
    # The hook sees the copy's path change: the name and the target are
    # resolved again, and the copy is the case file it is now. The read made
    # before it keeps the entry; a read recorded after it reads the file.
    before = P.output_snapshot(root)
    (root / rel).write_text("x", encoding="utf-8")
    writer = _traced("<py>:misc_write_text", "misc_write_text", {"path": rel})
    P.record_outputs(root, elog.log.index().by_call_id[writer], before, P.output_snapshot(root))
    assert ("entry", ids[0]) in ei.call_reads(root, entry)["content"]
    later = _traced("<py>:strings_read_text", "strings_read_text", {"path": rel})
    reads = ei.call_reads(root, elog.log.index().by_call_id[later])["content"]
    assert ("entry", ids[0]) not in reads and ("file", rel) in reads
    assert W._target(item, str(root))["ids"] == {("file", rel)}


# A recorded call read what its path held when it began: the record's time
# (its end, to the second) against the time the disk last moved there.
T0 = 1930000000.0          # a moment in 2031


def _read_at(path, ended, **extra):
    """A content read of ``path`` whose record says it ended at ``ended``."""
    from datetime import datetime, timezone
    cid = _traced("<py>:strings_read_text", "strings_read_text", {"path": path})
    entry = elog.log.index().by_call_id[cid]
    entry.update(ts=datetime.fromtimestamp(ended, timezone.utc).isoformat(timespec="seconds"), **extra)
    return entry


def _reads(root, entry):
    from core import evidence_identity as ei
    ei.reset_cache()                    # another process, or a recount with no memo
    return ei.call_reads(root, entry)


def test_a_read_made_before_its_copy_was_written_again_keeps_the_entry(usb):
    """Written again in place after a read, the copy is another file for a
    call that began after the write and for the name itself; the earlier
    call read the entry. A write the record's time cannot place after the
    call's start (the same second, a record without a time) is not taken
    as later; one inside the call's own duration is."""
    import os
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    rel = "analysis/usb/jane.doe.txt"
    _icat_live(root, rel, NOTE)
    before = _read_at(rel, T0)
    (root / rel).write_text(NOTE.upper(), encoding="utf-8")          # same size, other bytes
    os.utime(root / rel, (T0 + 60, T0 + 60))
    after = _read_at(rel, T0 + 120)
    assert {("entry", ids[0]), ("file", rel)} <= _reads(root, before)["content"]
    got = _reads(root, after)["content"]
    assert ("entry", ids[0]) not in got and ("file", rel) in got
    assert identify(root, rel) == {("file", rel)}
    assert ("entry", ids[0]) not in _reads(root, dict(before, ts=""))["content"]
    os.utime(root / rel, (T0 + 0.5, T0 + 0.5))                       # within the second of the record
    assert ("entry", ids[0]) not in _reads(root, before)["content"]
    os.utime(root / rel, (T0 + 5, T0 + 5))                           # inside a call that ran from T0 - 10 to T0 + 20
    long = _read_at(rel, T0 + 20, elapsed_seconds=30.0)
    assert ("entry", ids[0]) in _reads(root, long)["content"]


def test_a_read_made_before_its_copy_was_removed_keeps_the_entry(usb):
    """A removed copy (deleted, moved to another folder) is absent, not
    another file: nothing at its path contradicts the row. A call that
    began before the removal (the folder's own time) read the entry, one
    after it did not; with the folder gone as well no disk fact says when,
    and the row stands, as for a case read without its copies."""
    import os
    import shutil
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    rel, other = "analysis/usb/jane.doe.txt", "analysis/usb/other.txt"
    _icat_live(root, rel, NOTE)
    _icat_live(root, other, "abc", cmd=f"icat -o 2048 {USB} 4")
    read, read_other = _read_at(rel, T0), _read_at(other, T0)
    os.remove(root / rel)
    (root / "analysis/kept").mkdir()
    shutil.move(str(root / other), str(root / "analysis/kept/other.txt"))
    os.utime(root / "analysis/usb", (T0 + 60, T0 + 60))
    assert ("entry", ids[0]) in _reads(root, read)["content"]
    assert ("entry", ids[2048]) in _reads(root, read_other)["content"]
    assert ("entry", ids[0]) not in _reads(root, _read_at(rel, T0 + 120))["content"]
    assert identify(root, rel) == {("file", rel)}
    assert identify(root, "analysis/kept/other.txt") == {("file", "analysis/kept/other.txt")}
    shutil.rmtree(root / "analysis/usb")
    assert ("entry", ids[0]) in _reads(root, read)["content"]
    assert identify(root, rel) == {("entry", ids[0]), ("file", rel)}


def test_a_folder_read_keeps_the_copies_it_held_when_the_call_began(usb):
    """A folder names its copies as the disk holds them now: one removed is
    no file of it, one written again is a case file. A call pointed at the
    folder reached each copy that was still one when the call began."""
    import os
    from core.coverage_ledger import build_coverage_ledger
    root, ids = usb
    build_coverage_ledger(root)
    rel, other = "analysis/usb/jane.doe.txt", "analysis/usb/other.txt"
    _icat_live(root, rel, NOTE)
    _icat_live(root, other, "abc", cmd=f"icat -o 2048 {USB} 4")
    first = _read_at("analysis/usb", T0)
    os.remove(root / other)
    os.utime(root / "analysis/usb", (T0 + 60, T0 + 60))
    assert _reads(root, first)["folder"] >= {("entry", ids[0]), ("entry", ids[2048])}
    assert identify(root, "analysis/usb") == {("entry", ids[0])}
    between = _read_at("analysis/usb", T0 + 70)
    (root / rel).write_text(NOTE.upper(), encoding="utf-8")
    os.utime(root / rel, (T0 + 90, T0 + 90))
    last = _read_at("analysis/usb", T0 + 120)
    both = {("entry", ids[0]), ("entry", ids[2048])}
    assert _reads(root, first)["folder"] & both == both
    assert _reads(root, between)["folder"] & both == {("entry", ids[0])}
    assert _reads(root, last)["folder"] == {("file", rel)}


# ── a quoted word of a recorded command line (core.executor.command_line) ──

@pytest.mark.parametrize("present", [True, False])
def test_a_quoted_spaced_path_in_the_command_line_is_read_whole(case, present):
    """The line writes the path's boundaries, so the path is one token
    whether or not it is on this disk at the read: no fragment cut at the
    space, no token of its tail."""
    from core import provenance
    from core.executor import command_line
    root, _ = case
    f = root / "mnt/CORP-WS01/C/Users/jane.doe/Root - Mailbox/sub/box.pst"
    if present:
        f.parent.mkdir(parents=True)
        f.write_bytes(b"!BDN")
    toks = provenance.path_tokens({"cmd": command_line(["pffexport", "-m", "all", str(f)])}, root)
    assert [t for t in toks if "box.pst" in t or t.endswith("/Root")] == [str(f)]
    rel = provenance.path_tokens({"cmd": command_line(["strings", str(f.relative_to(root))])}, root)
    assert [t for t in rel if "box.pst" in t or t.endswith("/Root")] == [str(f.relative_to(root))]


def test_a_quoted_spaced_word_outside_the_case_tree_is_no_path(case):
    from core import provenance
    from core.executor import command_line
    root, _ = case
    f = root / "analysis/extracted/CORP-WS01/Logs/Windows PowerShell.evtx"
    f.write_bytes(b"ElfFile\0")
    toks = provenance.path_tokens({"cmd": command_line(["grep", "-e", "jane doe", str(f)])}, root)
    assert str(f) in toks and "jane doe" not in toks
    assert not any(t.endswith("/Logs/Windows") for t in toks)


def _code_lines(root):
    x = root / "analysis/extracted/CORP-WS01/Logs/x.csv"
    rel = str(x.relative_to(root))
    run = root / "analysis/extracted/CORP-WS01/run.sh"
    return x, rel, {
        "sh_two_paths": ["sh", "-c", f"{run} {x}"],
        "command_string": ["watch", "-n", "5", f"{run} {x}"],
        "sh_relative": ["bash", "-lc", f"{run.relative_to(root)} {rel}"],
        "sh_one_path_and_flag": ["sh", "-c", f"{x} --all"],
        "python_slice": ["python3", "-c", f"print([l for l in open('{x}')][::-1])"],
        "perl_package": ["perl", "-e", f"use File::Spec; open(F, '{x}'); print <F>"],
        "grep_member": ["grep", "-c", "System.IO::File Read", str(x)],
        "grep_ipv6": ["grep", "-F", "fe80::1 dev", str(x)],
    }


@pytest.mark.parametrize("arm", ["sh_two_paths", "command_string", "sh_relative", "sh_one_path_and_flag", "python_slice",
                                 "perl_package", "grep_member", "grep_ipv6"])
def test_code_a_pattern_or_a_command_string_is_no_path_and_the_path_inside_it_is_read(case, arm):
    """An interpreter's inline code, a word naming the case root twice and a
    pattern holding ``::`` stay text: the tokenizer credits the file in them,
    and no token holds the word whole."""
    from core import provenance
    from core.executor import command_line
    root, _ = case
    x, rel, lines = _code_lines(root)
    x.write_text("a\n", encoding="utf-8")
    toks = provenance.path_tokens({"cmd": command_line(lines[arm])}, root)
    assert str(x) in toks or rel in toks
    assert not any(" " in t for t in toks)


def test_a_scripts_own_option_value_is_an_argument_not_inline_code(case):
    """Inline code is the word after the interpreter's own -c/-e flag, only
    options between the two. Behind the script operand the same flag is the
    script's, and its spaced value is one path whether or not it exists."""
    from core import provenance
    from core.executor import command_line
    root, _ = case
    absent = root / "analysis/extracted/CORP-WS01/Old exports/x.csv"
    for flag in ("-e", "-file"):
        toks = provenance.path_tokens({"cmd": command_line(["python3", "tool.py", flag, str(absent)])}, root)
        assert str(absent) in toks
    assert provenance.inline_code_at(["timeout", "600", "bash", "-l", "-c", "x y"], 5)
    assert provenance.inline_code_at(["perl", "-ne", "x y"], 2)
    assert not provenance.inline_code_at(["python3", "tool.py", "-file", "x y"], 3)
    assert not provenance.inline_code_at(["grep", "-c", "x y"], 2)


@pytest.mark.parametrize("present", [True, False])
def test_a_quoted_path_holding_a_quote_is_read_whole(case, present):
    """A word the tokenizer cuts at a quote, not a space: the whole file, no
    folder cut at the quote. An older bare line reads it whole only while it
    exists (its words were never quoted)."""
    from core import provenance
    from core.executor import command_line
    root, _ = case
    f = root / "mnt/CORP-WS01/C/Users/jane.o'doe/NTUSER.DAT"
    if present:
        f.parent.mkdir(parents=True)
        f.write_bytes(b"regf")
    argv = ["regripper", "-r", str(f), "-p", "userassist"]
    toks = provenance.path_tokens({"cmd": command_line(argv)}, root)
    assert str(f) in toks and not any(t.endswith("/jane.o") for t in toks)
    older = provenance.path_tokens({"cmd": " ".join(argv)}, root)
    assert (str(f) in older) is present


def test_an_older_bare_line_with_a_shell_character_after_a_path_reads_the_path(case):
    """Only a word the line writes quoted is taken whole without existing:
    an older line's ``<path>|head`` is the path the tokenizer reads."""
    from core import provenance
    root, _ = case
    x = root / "analysis/extracted/CORP-WS01/Logs/x.csv"
    x.write_text("a\n", encoding="utf-8")
    assert str(x) in provenance.path_tokens({"cmd": f"sh -c cat {x}|head"}, root)


@pytest.mark.parametrize("name", ["disk(1).E01", "CORP WS01.E01", "jane.o'doe.E01", "Übersicht.E01", "disk.E01"])
def test_a_quoted_image_operand_is_read_bare(name):
    """Before and after Resolver.name strips the quotes off the line's ends."""
    from core.evidence_identity import _tsk_object
    from core.executor import command_line
    img = f"/cases/CASE-A/evidence/{name}"
    for line in (command_line(["icat", "-o", "2048", img, "1234-128-1"]),
                 command_line(["sudo", "icat", "-f", "ntfs", img, "5"])):
        for text in (line, line.strip().strip("\"'")):
            assert _tsk_object(text)[1] == img


def test_a_tsk_recover_with_a_quoted_output_folder_keeps_its_object():
    from core.evidence_identity import _recovers_allocated_only, _tsk_object
    from core.executor import command_line
    img = "/cases/CASE-A/evidence/disk(1).E01"
    line = command_line(["tsk_recover", "-a", "-o", "2048", "-d", "77", img, "/cases/CASE-A/exports/Recovered Files"])
    for text in (line, line.strip().strip("\"'")):
        assert _tsk_object(text) == (2048, img, "77") and _recovers_allocated_only(text)


def test_an_unquoted_older_sleuth_kit_line_reads_as_written():
    from core.evidence_identity import _tsk_object
    assert _tsk_object("icat -o 2048 /cases/CASE-A/evidence/jane.o'doe.E01 1234") == (
        2048, "/cases/CASE-A/evidence/jane.o'doe.E01", "1234")
    assert _tsk_object("icat -o 2048 /cases/CASE-A/evidence/disk(1).E01 1234")[1] == "/cases/CASE-A/evidence/disk(1).E01"
    assert _tsk_object("tsk_recover -e -d 9 C:\\cases\\disk.E01 /cases/CASE-A/exports/r") == (
        0, "C:\\cases\\disk.E01", "9")

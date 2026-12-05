"""A disk or memory image counts as examined once a call reached a file in
it, never on a call that only identified it (its partition table, its
volume, its symbols). blocked records a read of a unit that failed: it is
refused for a unit a call has read, for one no call has tried, and on calls
a gate turned away or made with invalid arguments; a later successful read
replaces it."""
import json

import pytest

from core import coverage_ledger as cl
from core import evidence_items as ei

IMG = "evidence/images/CORP-DC01.dd"
OTHER = "evidence/images/CORP-WS02.dd"
TABLE = "evidence/vpn_auth.csv"


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "CASE-A"
    (d / "evidence" / "images").mkdir(parents=True)
    (d / ".atlas").mkdir()
    for rel in (IMG, OTHER):
        (d / rel).write_bytes(b"\0" * 4096)
    (d / TABLE).write_text("user,src\njane.doe,10.0.0.5\n", encoding="utf-8")
    (d / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    cl.build_coverage_ledger(d)
    return d


def _status(case, rel=IMG):
    led = cl.load_ledger(case)
    unit = next(u for u in led["units"].values() if u["path"] == rel)
    item = ei.find(led, rel)
    return unit["status"], (item or {}).get("status")


def _observe(case, tool, args, ok=True):
    cl.observe_tool_paths(case, tool_name=tool, cmd_or_args=json.dumps(args),
                          success=ok, result_text=json.dumps({"success": ok}))


def _tsk(cid, verb, rel, ok, *, offset=None, stderr="", failure_class=None, stdout=""):
    cmd = f"{verb} -o {offset} {rel}" if offset is not None else f"{verb} {rel}"
    entry = {"type": "tool_call", "call_id": cid, "cmd": cmd, "stdout_excerpt": stdout,
             "mcp_tool": f"tsk_tsk_{verb}", "success": ok, "stderr": stderr}
    if not ok:
        entry["failure_class"] = failure_class or "tool_error"
    return entry


def test_identification_calls_leave_an_image_unseen_and_a_filesystem_read_examines_it(case):
    for tool in ("tsk_mmls", "tsk_mmstat", "tsk_fsstat", "vol_symbol_check",
                 "ewf_info", "img_vmdk_chain_info"):
        _observe(case, tool, {"image": IMG})
        assert _status(case) == ("unseen", "unseen"), tool
    _observe(case, "tsk_fls", {"image": IMG})
    assert _status(case) == ("probed", "examined")
    assert _status(case, OTHER) == ("unseen", "unseen")
    _observe(case, "tsk_resolve_path", {"image": OTHER, "fs_path": "C/Windows"})
    assert _status(case, OTHER) == ("probed", "examined")


def test_blocked_is_refused_for_an_image_a_call_has_read(case):
    trace = [_tsk(5, "mmls", IMG, True), _tsk(7, "fls", IMG, True, offset=63)]
    r = cl.mark_unit_blocked(case, IMG, reason="filesystem does not open", trace_entries=trace)
    assert r["success"] is False and "was read by call 7" in r["error"]
    assert _status(case)[0] == "unseen"


def test_blocked_needs_a_failed_read_not_an_identification_or_a_refused_call(case):
    only_identified = [_tsk(5, "mmls", IMG, True)]
    refused = [_tsk(6, "fls", IMG, False, offset=63, failure_class="gate_refusal",
                    stderr="[access_disk_budget] stop filesystem enumeration")]
    bad_args = [_tsk(7, "fls", IMG, False, failure_class="analyst_error",
                     stderr="inode: not an integer")]
    for trace in (only_identified, refused, bad_args):
        r = cl.mark_unit_blocked(case, IMG, reason="filesystem does not open", trace_entries=trace)
        assert r["success"] is False and "no tool call in the trace is a failed attempt" in r["error"]
        assert "tsk.fls" in r["error"]
    failed_open = [_tsk(8, "fsstat", IMG, False, offset=63, stderr="Invalid magic value")]
    r = cl.mark_unit_blocked(case, IMG, reason="NTFS boot sector unreadable", trace_entries=failed_open)
    assert r["success"] is True and _status(case) == ("blocked", "blocked")


def test_a_later_read_replaces_blocked(case):
    trace = [_tsk(8, "fls", IMG, False, offset=63, stderr="Invalid sector address")]
    assert cl.mark_unit_blocked(case, IMG, reason="filesystem does not open", trace_entries=trace)["success"]
    _observe(case, "tsk_icat", {"image": IMG, "inode": "1292-128-4", "offset_sectors": 63})
    led = cl.load_ledger(case)
    unit = next(u for u in led["units"].values() if u["path"] == IMG)
    assert (unit["status"], unit["note"]) == ("probed", "")
    assert ei.find(led, IMG)["status"] == "examined"


def test_reads_at_the_first_sector_of_a_partitioned_image_do_not_unlock_blocked(case):
    no_offset = [_tsk(5, "mmls", IMG, True),
                 _tsk(6, "fls", IMG, False, stderr="Cannot determine file system type")]
    r = cl.mark_unit_blocked(case, IMG, reason="filesystem does not open", trace_entries=no_offset)
    assert r["success"] is False and "offset_sectors" in r["error"]
    at_offset = no_offset + [_tsk(7, "fls", IMG, False, offset=2048,
                                  stderr="Cannot determine file system type")]
    assert cl.mark_unit_blocked(case, IMG, reason="filesystem does not open",
                                trace_entries=at_offset)["success"] is True


def test_a_python_tools_offset_is_a_read_at_the_volume(case):
    """A Python tool's record carries its offset in its recorded arguments,
    not on a command line: that read asked the volume, so its failure may
    stand behind blocked; without an offset it asked the first sector."""
    def fls(cid, args):
        return {"type": "tool_call", "call_id": cid, "cmd": "<py>:tsk_tsk_fls",
                "args": json.dumps(args, sort_keys=True), "evidence_ref": IMG,
                "success": False, "failure_class": "tool_error",
                "stderr": "Cannot determine file system type"}
    mmls = _tsk(5, "mmls", IMG, True)
    r = cl.mark_unit_blocked(case, IMG, reason="filesystem does not open",
                             trace_entries=[mmls, fls(6, {"image": IMG})])
    assert r["success"] is False and "offset_sectors" in r["error"]
    r = cl.mark_unit_blocked(case, IMG, reason="filesystem does not open",
                             trace_entries=[mmls, fls(7, {"image": IMG, "offset_sectors": 2048})])
    assert r["success"] is True


def test_a_python_tools_offset_past_the_old_record_cut_is_read(tmp_path):
    """Keys-sorted, offset_sectors follows image: a long image path pushed the
    offset past the old 400-character record and the read looked like one at
    the first sector. The record is written by args_record and read whole."""
    from core.execution_log import args_record
    deep = "evidence/images/" + "/".join(["CORP-WS01-" + "a" * 60] * 6) + "/disk.dd"
    case = tmp_path / "CASE-B"
    (case / deep).parent.mkdir(parents=True)
    (case / ".atlas").mkdir()
    (case / deep).write_bytes(b"\0" * 4096)
    (case / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    cl.build_coverage_ledger(case)

    def fls(cid, args):
        return {"type": "tool_call", "call_id": cid, "cmd": "<py>:tsk_tsk_fls",
                "args": args_record(args), "evidence_ref": deep,
                "success": False, "failure_class": "tool_error", "stderr": NO_FS}
    mmls = _tsk(5, "mmls", deep, True)
    with_offset = fls(6, {"image": deep, "offset_sectors": 2048})
    assert len(with_offset["args"]) > 400 and with_offset["args"].index("offset_sectors") > 400
    assert _block(case, [mmls, with_offset], rel=deep)["success"] is True
    r = _block(case, [mmls, fls(7, {"image": deep})], rel=deep)
    assert r["success"] is False and "offset_sectors" in r["error"]


def test_the_recount_names_a_blocked_image_a_read_reached_unblocked(case):
    _identified_only_ledger(case)
    _trace(case, [_tsk(5, "mmls", IMG, True), _tsk(9, "fls", IMG, True, offset=63)])
    assert cl.rederive_container_coverage(case)["unblocked"] == [IMG]
    assert _status(case)[0] == "probed"


def test_an_empty_table_is_blockable_on_the_gate_that_reports_it(case):
    trace = [{"type": "tool_call", "call_id": 9, "cmd": "<py>:table_table_schema",
              "evidence_ref": TABLE, "success": False, "failure_class": "gate_refusal",
              "stderr": "[empty_tabular] the file is empty or has no header row"}]
    r = cl.mark_unit_blocked(case, TABLE, reason="the export holds no rows", trace_entries=trace)
    assert r["success"] is True


def test_a_finding_naming_an_unread_image_does_not_answer_it(case):
    _observe(case, "misc_record_finding", {"description": f"activity on {IMG}"})
    assert _status(case)[0] == "unseen"
    _observe(case, "tsk_fls", {"image": IMG})
    _observe(case, "misc_record_finding", {"description": f"activity on {IMG}"})
    assert _status(case)[0] == "answered"


@pytest.mark.parametrize("entry, tool", [
    ({"mcp_tool": "tsk_tsk_mmls", "cmd": "mmls x.dd"}, "tsk_mmls"),
    ({"cmd": "<py>:hash_hash_file"}, "hash_file"),
    ({"cmd": "ez_evtxecmd evidence/Security.evtx"}, "ez_evtxecmd"),
    ({"cmd": "ewfmount evidence/CORP-DC01.E01 mnt/CORP-DC01/ewf"}, ""),
    ({"cmd": "/usr/bin/mount -o ro,loop evidence/CORP-DC01.dd mnt/x"}, ""),
])
def test_the_tool_of_a_trace_entry(entry, tool):
    assert cl._entry_tool(entry) == tool


def _identified_only_ledger(case):
    """Statuses a partition-table read credited: both images counted as
    read, one of them then blocked on it."""
    led = cl.load_ledger(case)
    for u in led["units"].values():
        if u["path"] == IMG:
            u.update(status="blocked", note="blocked by the fixture")
        elif u["path"] == OTHER:
            u["status"] = "probed"
    for rel, cid in ((IMG, "5"), (OTHER, "6")):
        ei.find(led, rel).update(status="examined", calls=[cid],
                                 examined_by={"call_id": cid, "tool": "tsk_mmls"})
    cl.save_ledger(case, led)


def _trace(case, entries):
    (case / "analysis").mkdir(exist_ok=True)
    (case / "analysis" / "CASE-A_trace.json").write_text(
        json.dumps({"case_id": "CASE-A", "entries": entries}), encoding="utf-8")


def test_the_rerun_recounts_images_from_the_trace(case):
    _identified_only_ledger(case)
    _trace(case, [_tsk(5, "mmls", IMG, True), _tsk(6, "mmls", OTHER, True),
                  _tsk(12, "fls", OTHER, True, offset=63)])
    moved = cl.rederive_container_coverage(case)
    assert moved == {"unblocked": [IMG]}
    assert _status(case) == ("unseen", "unseen")
    led = cl.load_ledger(case)
    assert ei.find(led, OTHER)["examined_by"] == {"call_id": "12", "tool": "tsk_fls"}
    assert _status(case, OTHER) == ("probed", "examined")
    assert cl.rederive_container_coverage(case) == {}

    from core.incremental import summarize_work
    work = summarize_work({"case_dir": str(case), "coverage_rederived": moved}, open_tasks=[])
    assert work["pending"] and IMG in work["unexamined_items"]
    assert any("recounted from the trace" in r for r in work["reasons"])


def test_a_failed_read_keeps_an_image_blocked_and_a_case_without_trace_is_left_alone(case):
    _identified_only_ledger(case)
    assert cl.rederive_container_coverage(case) == {}
    assert _status(case)[0] == "blocked"
    _trace(case, [_tsk(5, "mmls", IMG, True),
                  _tsk(7, "fsstat", IMG, False, offset=63, stderr="Invalid magic value")])
    moved = cl.rederive_container_coverage(case)
    assert IMG not in moved.get("unblocked", []) and _status(case)[0] == "blocked"


def test_an_empty_or_unreadable_trace_recounts_nothing(case):
    """A trace with no call in it, or one that would not parse, says nothing
    about what was read; the ledger keeps its statuses."""
    _identified_only_ledger(case)
    before = cl.load_ledger(case)
    for write in (lambda: _trace(case, []),
                  lambda: (case / "analysis" / "CASE-A_trace.json").write_text(
                      "{not json", encoding="utf-8")):
        write()
        assert cl.rederive_container_coverage(case) == {}
        assert cl.load_ledger(case)["units"] == before["units"]
        assert _status(case) == ("blocked", "examined")


def test_plane_a_reports_the_recount(case, monkeypatch):
    from core.incremental import format_plane_a_report, plane_a_scan
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "off")
    _identified_only_ledger(case)
    _trace(case, [_tsk(5, "mmls", IMG, True), _tsk(6, "mmls", OTHER, True)])
    res = plane_a_scan(case, persist=True)
    assert res["coverage_rederived"] == {"demoted": [OTHER], "unblocked": [IMG]}
    assert res["work"]["pending"]
    assert "Coverage recounted from the trace" in format_plane_a_report(res)


# ── blocked is a verdict on the whole image: every listed volume must fail ──

NO_FS = "Cannot determine file system type"
GPT_HEAD = ("GUID Partition Table (EFI)\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "000:  Meta      0000000000   0000000000   0000000001   Safety Table\n"
            "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
            "002:  Meta      0000000001   0000000001   0000000001   GPT Header\n"
            "003:  Meta      0000000002   0000000033   0000000032   Partition Table\n")
# Two volumes: the reserved partition holds no filesystem by design.
GPT_TWO = (GPT_HEAD
           + "004:  000       0000002048   0000206847   0000204800   Microsoft reserved partition\n"
           + "005:  001       0000206848   0004194270   0003987423   Basic data partition\n")
GPT_THREE = (GPT_HEAD
             + "004:  000       0000002048   0000206847   0000204800   EFI system partition\n"
             + "005:  001       0000206848   0000239615   0000032768   Microsoft reserved partition\n"
             + "006:  002       0000239616   0004194270   0003954655   Basic data partition\n")
ONE_ROW = "DOS Partition Table\n002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)\n"


def _block(case, trace, rel=IMG):
    return cl.mark_unit_blocked(case, rel, reason="filesystem does not open", trace_entries=trace)


def test_a_failure_at_an_unlisted_offset_leaves_every_listed_volume_unasked(case):
    trace = [_tsk(5, "mmls", IMG, True, stdout=GPT_TWO), _tsk(6, "fls", IMG, False, offset=999, stderr=NO_FS)]
    r = _block(case, trace)
    assert r["success"] is False and "partition table" in r["error"]
    assert "no read failed at offset_sectors=2048" in r["error"]
    assert "no read failed at offset_sectors=206848" in r["error"]
    assert f"no read failed at offset_sectors=206848: tsk.fsstat image={IMG} offset_sectors=206848." in r["error"]
    # the failure's wording does not matter: the place does
    trace[1] = _tsk(6, "fls", IMG, False, offset=999, stderr="Invalid magic value")
    assert _block(case, trace)["success"] is False


def test_a_failure_at_one_listed_volume_leaves_the_others_unasked(case):
    trace = [_tsk(5, "mmls", IMG, True, stdout=GPT_TWO), _tsk(6, "fls", IMG, False, offset=2048, stderr=NO_FS)]
    r = _block(case, trace)
    assert r["success"] is False
    assert "no read failed at offset_sectors=206848" in r["error"]
    assert "no read failed at offset_sectors=2048" not in r["error"]
    assert "reads failed at offset_sectors=2048 only" in r["error"]
    trace.append(_tsk(7, "fsstat", IMG, False, offset=206848, stderr="Invalid magic value"))
    assert _block(case, trace)["success"] is True and _status(case) == ("blocked", "blocked")


def test_a_volume_that_opens_is_named_as_readable_not_as_unasked(case):
    trace = [_tsk(5, "mmls", IMG, True, stdout=GPT_TWO),
             _tsk(6, "fls", IMG, False, offset=2048, stderr=NO_FS),
             _tsk(9, "fsstat", IMG, True, offset=206848, stdout="FILE SYSTEM INFORMATION\nFile System Type: NTFS")]
    r = _block(case, trace)
    assert r["success"] is False
    assert "offset_sectors=206848 opens (call 9, tsk.fsstat)" in r["error"]
    assert f"tsk.fls image={IMG} offset_sectors=206848, or tsk.resolve_path with the same offset_sectors" in r["error"]
    assert "it counts as failed only when a read there fails" in r["error"]
    assert r["error"].endswith("when every listed volume fails, mark it blocked.")
    assert "no read failed at offset_sectors=206848" not in r["error"]
    # the rule the text states is the one applied: a read that fails there covers the volume
    trace.append(_tsk(10, "fls", IMG, False, offset=206848, stderr="Error opening directory"))
    assert _block(case, trace)["success"] is True


def test_the_intakes_partition_table_lists_the_volumes_too(case):
    """The contents index reads the table at intake through the executor:
    the record names no tool, its rows list the same volumes."""
    intake = {"type": "tool_call", "call_id": 2, "cmd": f"mmls {case / IMG}", "success": True,
              "exit_code": 0, "stdout_excerpt": GPT_TWO}
    trace = [intake, _tsk(6, "fls", IMG, False, offset=999, stderr=NO_FS)]
    r = _block(case, trace)
    assert r["success"] is False
    for start in (2048, 206848):
        assert f"no read failed at offset_sectors={start}" in r["error"]
    trace += [_tsk(7, "fsstat", IMG, False, offset=s, stderr="Invalid magic value") for s in (2048, 206848)]
    assert _block(case, trace)["success"] is True


def test_a_table_without_a_volume_row_applies_no_volume_test(case):
    trace = [_tsk(5, "mmls", IMG, True, stdout=GPT_HEAD), _tsk(6, "fls", IMG, False, stderr=NO_FS)]
    assert _block(case, trace)["success"] is True


def test_a_table_whose_rows_the_record_lost_keeps_the_first_sector_rule(case, tmp_path):
    from core.execution_log import TRACE_EXCERPT_CHARS
    cut = (GPT_HEAD + "x" * TRACE_EXCERPT_CHARS)[:TRACE_EXCERPT_CHARS]
    mmls = _tsk(5, "mmls", IMG, True, stdout=cut)
    at_zero = [mmls, _tsk(6, "fls", IMG, False, stderr=NO_FS)]
    r = _block(case, at_zero)
    assert r["success"] is False and "looked for a filesystem at the image's first sector" in r["error"]
    elsewhere = [mmls, _tsk(6, "fls", IMG, False, offset=999, stderr=NO_FS)]
    assert _block(case, elsewhere)["success"] is True
    spill = tmp_path / "mmls.txt"
    spill.write_text(GPT_TWO, encoding="utf-8")
    mmls["stdout_file"] = str(spill)
    r = _block(case, elsewhere)
    assert r["success"] is False and "no read failed at offset_sectors=206848" in r["error"]


def test_the_offset_the_plan_remembers_is_a_listed_volume(case):
    from core.mount_plan import note_volume_offset
    note_volume_offset(case, case / IMG, 206848)
    trace = [_tsk(5, "mmls", IMG, True, stdout=ONE_ROW), _tsk(6, "fls", IMG, False, offset=2048, stderr=NO_FS)]
    r = _block(case, trace)
    assert r["success"] is False and "no read failed at offset_sectors=206848" in r["error"]


def test_an_item_that_is_no_unit_gets_the_same_volume_test(case):
    led = cl.load_ledger(case)
    led["units"] = {k: u for k, u in led["units"].items() if u.get("path") != OTHER}
    cl.save_ledger(case, led)
    trace = [_tsk(5, "mmls", OTHER, True, stdout=GPT_THREE), _tsk(6, "fls", OTHER, False, offset=999, stderr=NO_FS)]
    r = _block(case, trace, rel=OTHER)
    assert r["success"] is False and "partition table" in r["error"]
    for start in (2048, 206848, 239616):
        assert f"no read failed at offset_sectors={start}" in r["error"]
    trace += [_tsk(7, "fsstat", OTHER, False, offset=s, stderr="Invalid magic value") for s in (2048, 206848, 239616)]
    r = _block(case, trace, rel=OTHER)
    assert r["success"] is True and ei.find(cl.load_ledger(case), OTHER)["status"] == "blocked"


def test_a_readers_own_retry_at_the_listed_volume_covers_it(case):
    """The reader's wrapper records its first try (no offset), the table it
    looked up and the retry at the one volume; the Python record carries
    the outer call's arguments. The program records decide the offsets."""
    outer = json.dumps({"image": IMG}, sort_keys=True)
    trace = [{"type": "tool_call", "call_id": 6, "cmd": "<py>:tsk_tsk_fls", "args": outer, "evidence_ref": IMG,
              "success": False, "failure_class": "tool_error", "stderr": NO_FS},
             {**_tsk(7, "fls", IMG, False, stderr=NO_FS), "args": outer},
             {**_tsk(8, "mmls", IMG, True, stdout=ONE_ROW), "args": outer},
             {**_tsk(9, "fls", IMG, False, offset=2048, stderr=NO_FS), "args": outer}]
    assert _block(case, trace)["success"] is True


@pytest.mark.parametrize("entry, offset", [
    ({"cmd": "fls -o 2048 evidence/images/CORP-WS01.vmdk"}, 2048),
    ({"cmd": "fls -o2048 evidence/images/CORP-WS01.vmdk"}, 2048),
    ({"cmd": "fls -r evidence/images/CORP-WS01-o2.raw"}, 0),
    # a program record without -o reads at the first sector whatever the outer call's arguments say
    ({"cmd": "fls evidence/images/CORP-WS01.vmdk", "args": '{"image": "x", "offset_sectors": 2048}'}, 0),
    ({"cmd": "<py>:tsk_tsk_fls", "args": '{"image": "x", "offset_sectors": 2048}'}, 2048),
    ({"cmd": "<py>:tsk_tsk_fls", "args": {"image": "x", "offset_sectors": 2048}}, 2048),
    # a bare offset pages a listing or counts bytes in every tool that takes one
    ({"cmd": "<py>:tsk_tsk_index_find", "args": '{"image": "x", "offset": 63}'}, 0),
    ({"cmd": "<py>:tsk_tsk_fls", "args": '{"image": "x", "offset_bytes": 5}'}, 0),
    ({"cmd": "<py>:tsk_tsk_fls", "args": '{"image": "x", "offset_sectors_used": 7}'}, 0),
    ({"cmd": "<py>:tsk_tsk_fls", "args": '{"image": "x", "offset_sectors": "0x1a"}'}, 0),
    ({"cmd": "<py>:tsk_tsk_fls"}, 0),
])
def test_the_offset_a_record_names(entry, offset):
    assert cl._offset_of({"type": "tool_call", **entry}) == offset

"""A read in part: an event-log page or a cut (the scan stamp a record loop
writes with its trace entry, core.coverage_ledger.read_extent) leaves its
file open with how far the read got in every lane that credits reads: the
high-value state and the texts built on it, the contents index's read
states, a case file's class, the ledger's read mark and the extracted
outputs. A whole read (no stamp) is credited as before. Invented fixtures
only (CORP-WS01, CORP-SRV02, CORP-WS02, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

import core.execution_log as elog
from core import contents_index as ci
from core.coverage_ledger import build_coverage_ledger, load_ledger, observe_tool_paths, save_ledger
from core.evidence_disposition import credit_dispositions, report_lines
from tests.core.test_contents_index import _two_hosts, case  # noqa: F401

HANDLE = "evidence/disk/corp-ws01.raw::Windows/System32/winevt/Logs/Security.evtx"
IMAGE = "evidence/disk/corp-ws01.raw"


@pytest.fixture(autouse=True)
def _no_parser(monkeypatch):
    """The format's parser is not installed here: the page is the next read
    (a test of the parser's turn installs it)."""
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})


def _scan(path, frm, to, *, end=False, done=11, total=30):
    q = {"event_ids": "4624"}
    return {"file": path, "tool": "misc.evtx_filter", "query": q, "args": {"evtx_path": path, **q, "max_results": 4},
            "from": list(frm), "to": list(to), "end": end, "done": done, "total": total, "step": done,
            "whole": "ez.evtxecmd"}


def _page(path, frm=(0, 0), to=(1, 1), *, end=False, ok=True, done=11, total=30):
    """A stamped page as tools.misc writes it: the in-process command, the
    stamp with the entry, the middleware's arguments after."""
    cid = elog.log.record_tool_call(f"<py>:evtx_filter {path} event_ids=[4624]", ok, True, 0, 0 if ok else 1,
                                    stdout_excerpt="rows", stderr="" if ok else "stopped at the per-call deadline",
                                    scan=_scan(path, frm, to, end=end, done=done, total=total))
    elog.log.annotate_tool_call(cid, args=json.dumps({"evtx_path": path, "event_ids": "4624"}))
    return cid


def _whole(path):
    cid = elog.log.record_tool_call(f"<py>:evtx_filter {path} event_ids=[4624]", True, False, 0, 0,
                                    stdout_excerpt="rows")
    elog.log.annotate_tool_call(cid, args=json.dumps({"evtx_path": path, "event_ids": "4624"}))
    return cid


def _ws01_log(state):
    return next(i for i in state["items"] if i["name"] == "Security.evtx" and i.get("host") == "CORP-WS01")


def test_an_index_entry_read_in_part_stays_open_with_how_far_in_every_index_view(case, monkeypatch):
    from core.artifact_value import gap_lines, high_value_state, unexamined_high_value
    _two_hosts(case, monkeypatch)
    cid = _page(HANDLE)
    state = high_value_state(case)
    item = _ws01_log(state)
    assert item["state"] == "open" and state["read"] == 0
    assert item["read_in_part"]["call_id"] == cid and item["read_in_part"]["to"] == [1, 1]
    assert any(u.get("read_in_part") for u in unexamined_high_value(case, limit=100))
    row = ci.find(case, name="Security.evtx", host="CORP-WS01")["rows"][0]
    assert row["state"] == "partial"
    label = str(row["class"]).removesuffix(" (appears empty)")
    counts = ci.read_state_by_class(case, [IMAGE])[IMAGE][label]
    assert (counts["read"], counts["partial"]) == (0, 1)
    inside = ci.inside_counts(case)
    assert inside["read"] == 0 and inside["partial"] >= 1 and inside["per_image"][IMAGE]["read"] == 0
    view = ci.host_view(case)
    assert f"Security.evtx 64 MB (read in part: 11 of about 30 records (call {cid}))" in view
    assert any(i.get("read_in_part") for i in ci.view_items(case))
    assert f"part:{item['key']}:1:1" in ci.view_digest(case)
    line = next(x for x in gap_lines(case) if "Not read whole" in x)
    assert f"read in part (call {cid}: 11 of about 30 records; resume_from=\"1:1\")" in line
    assert "CORP-WS01" in line
    _page(HANDLE, (0, 0), (2, 3), done=23)
    assert f"part:{item['key']}:2:3" in ci.view_digest(case)          # the cursor moved: the digest too
    end = _whole(HANDLE)
    after = high_value_state(case)
    assert after["read"] == 1 and not any(i["name"] == "Security.evtx" and i.get("host") == "CORP-WS01"
                                          for i in after["items"])
    assert ci.find(case, name="Security.evtx", host="CORP-WS01")["rows"][0]["state"] == "read" and end


def test_a_cut_page_alone_is_read_in_part_never_a_failed_read(case, monkeypatch):
    from core.artifact_value import gap_lines, high_value_state
    _two_hosts(case, monkeypatch)
    cid = _page(HANDLE, (0, 0), (0, 7), ok=False, done=7)
    item = _ws01_log(high_value_state(case))
    assert item["state"] == "open" and item["read_in_part"]["call_id"] == cid
    assert not any("the read failed" in x for x in gap_lines(case))


def test_the_report_gate_the_obligation_and_the_director_name_how_far(case, monkeypatch):
    from core.artifact_value import format_value_nudge, high_value_state, unexamined_high_value
    from core.investigation_obligations import _artifact_value_obligations
    from tools import dair
    from tools.reasoning import _hv_blocker
    _two_hosts(case, monkeypatch)
    cid = _page(HANDLE)
    state = high_value_state(case)
    item = _ws01_log(state)
    text = _hv_blocker([item], [], [])
    # Read in part is no "nobody has read, tried to read": its own head and count.
    assert text.startswith(
        "High-value artifacts the case lists that a call read only in part (1): Security.evtx at "
        f"Windows/System32/winevt/Logs/Security.evtx on CORP-WS01: read in part by call {cid} (misc.evtx_filter "
        "event_ids=4624): 11 of about 30 records; page on with resume_from=\"1:1\" and the same arguments. "
        "For each: read it ")
    assert "nobody has read" not in text and "ez.evtxecmd" not in text
    never = next(i for i in state["items"] if not i.get("read_in_part") and i["state"] == "open")
    both = _hv_blocker([never, item], [], [])
    head, _, rest = both.partition(". High-value artifacts a call read only in part (1): Security.evtx at ")
    assert head.startswith("High-value artifacts the case lists that nobody has read, tried to read or explained (1): ")
    assert f"read in part by call {cid}" in rest and "read in part" not in head
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    assert ("11 of about 30 records; parse it whole with ez.evtxecmd (one page passes about 11 records), or page on "
            "with resume_from=\"1:1\" and the same arguments. For each: ") in _hv_blocker([item], [], [])
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: {"ez.evtxecmd"})
    assert state["read"] == 0                              # hv_settled counts whole reads and settled items only
    nudge = format_value_nudge([item])
    assert f"(read in part: 11 of about 30 records (call {cid}))" in nudge
    monkeypatch.setenv("ATLAS_INDEX_HOST_VIEW", "0")
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    with patch.object(dair, "_case_root", return_value=str(case)):
        block = dair._gaps_block()
        digest = dair._gaps_digest()
    assert "UNREAD HIGH-VALUE ARTIFACTS (known to the case, never opened or not read whole):" in block
    assert (f": read in part by call {cid} (misc.evtx_filter event_ids=4624): 11 of about 30 records; page on "
            "with resume_from=\"1:1\" and the same arguments") in block
    assert "leave it" not in block
    assert any(k.endswith(":1:1") for k in digest["unread"])
    assert unexamined_high_value(case, limit=100)
    loose = {**item, "source": "file:evidence", "score": 9}
    with patch("core.artifact_value.high_value_state", return_value={"items": [loose]}):
        hv = next(o for o in _artifact_value_obligations(case) if o["id"] == "high_value_artifacts_examined")
    assert hv["met"] is False and "high-value artifact(s) not read whole (1 read in part): Security.evtx(9) read in part" \
        in hv["detail"]


def test_a_parser_that_failed_on_the_log_is_never_its_next_step(case, monkeypatch):
    from core.artifact_value import high_value_state
    from core.coverage_ledger import next_read, next_step
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    _two_hosts(case, monkeypatch)
    bad = elog.log.record_tool_call(f"EvtxECmd -f {HANDLE}", False, False, 0, 1, stderr="the parser stopped")
    elog.log.annotate_tool_call(bad, args=json.dumps({"evtx_path": HANDLE}), mcp_tool="ez_evtxecmd")
    cid = _page(HANDLE)
    mark = _ws01_log(high_value_state(case))["read_in_part"]
    assert mark["call_id"] == cid and [t.replace(".", "_") for t in mark["failed"]] == ["ez_evtxecmd"]
    assert next_read(mark) == ("page", "misc.evtx_filter")
    assert next_step(mark) == ("page on with resume_from=\"1:1\" and the same arguments "
                               "(ez.evtxecmd failed on this file)")
    assert next_read({k: v for k, v in mark.items() if k != "failed"}) == ("whole", "ez.evtxecmd")


# ── what the case cannot name: a listing row, a copy known by name ─────────

def _trace_file(case, *entries):
    (case / "analysis" / "CASE_trace.json").write_text(json.dumps(list(entries)), encoding="utf-8")


def _stamped(cid, path, **kw):
    return {"call_id": cid, "type": "tool_call", "cmd": f"<py>:evtx_filter {path} event_ids=[4624]",
            "success": True, "scan": _scan(path, (0, 0), (1, 1)), **kw}


def test_a_listing_row_known_by_name_is_read_in_part_by_a_page(tmp_path):
    from core import artifact_value as av
    from tests.core.test_artifact_value import TWO_HOSTS, _hosts_case
    case = _hosts_case(tmp_path, TWO_HOSTS)
    _trace_file(case, _stamped(5, "exports/CORP-WS01/Security.evtx"))
    items = {(a["host"], a["name"]): a for a in av.high_value_state(case)["items"]}
    ws01 = items[("CORP-WS01", "Security.evtx")]
    assert ws01["state"] == "open" and ws01["read_in_part"]["call_id"] == 5
    assert "read_in_part" not in items[("CORP-WS02", "Security.evtx")]
    row = {"name": "Security.evtx", "lpath": "Windows/System32/winevt/Logs/Security.evtx", "host": "CORP-WS01"}
    assert av.examined_items(case, [row]) == [False]
    assert av.examined_items(case, [row], states=True) == ["partial"]
    _trace_file(case, _stamped(5, "exports/CORP-WS01/Security.evtx"),
                {"call_id": 6, "type": "tool_call", "mcp_tool": "ez_evtxecmd", "success": True,
                 "cmd": "EvtxECmd -f exports/CORP-WS01/Security.evtx --csv analysis/out"})
    assert av.examined_items(case, [row], states=True) == ["read"]


def test_a_waiver_still_settles_a_log_read_in_part(tmp_path, todays_report_check):
    from core import artifact_value as av
    from tests.core.test_artifact_value import TWO_HOSTS, _hosts_case
    case = _hosts_case(tmp_path, TWO_HOSTS)
    _trace_file(case, _stamped(5, "exports/CORP-WS01/Security.evtx"), {
        "call_id": 11, "type": "reason_call", "tool": "reason_synthesize", "success": True,
        "conclusion": "BLOCKERS: None", "inputs": {"user_message": (
            "FINDINGS:\nUNRESOLVABLE: Security.evtx on CORP-WS01 — the host forwarded this channel to the "
            "collector whose export was searched in full")}})
    items = {(a["host"], a["name"]): a for a in av.high_value_state(case)["items"]}
    assert items[("CORP-WS01", "Security.evtx")]["state"] == "waived"


def test_a_copy_on_a_mounted_volume_known_by_name_is_read_in_part_by_a_page(tmp_path, monkeypatch):
    import os
    from core import artifact_value as av
    from core import mount_plan
    from tests.core.test_artifact_value import _mounted_case
    real = mount_plan._path_is_mounted
    monkeypatch.setattr(mount_plan, "_path_is_mounted",
                        lambda p: (os.path.isdir(p) and "/mnt/" in str(p).replace("\\", "/")) or real(p))
    case = _mounted_case(tmp_path)
    _trace_file(case, _stamped(6, "analysis/SYSTEM"))
    items = {a["name"].lower(): a for a in av.high_value_state(case)["items"]}
    assert items["system"]["state"] == "open" and items["system"]["read_in_part"]["call_id"] == 6
    _trace_file(case, _stamped(6, "analysis/SYSTEM"),
                {"call_id": 7, "type": "tool_call", "mcp_tool": "ez_recmd_hive", "success": True,
                 "cmd": "ez_recmd_hive -f analysis/SYSTEM --csv analysis/out"})
    assert "system" not in {a["name"].lower() for a in av.high_value_state(case)["items"]}


# ── a case file's class: counted partly read ───────────────────────────────

def test_a_member_read_in_part_leaves_its_class_partly_read(case):
    from tests.core.test_tree_class_credit import SYS, _built, _state
    _led, _tree, cls = _built(case)
    _page(SYS)
    credit_dispositions(case)
    c = _state(case, cls["id"])
    assert c["state"] == "partial" and c["credited"] == "0 of 2 files read, 1 partly"
    assert any("0 of 2 files read, 1 partly" in ln for ln in report_lines(case))
    _whole(SYS)
    credit_dispositions(case)
    assert _state(case, cls["id"])["credited"] == "1 of 2 files read"


# ── the ledger's read mark ─────────────────────────────────────────────────

LOOSE = "evidence/Security.evtx"


def _classless(case):
    (case / LOOSE).write_bytes(b"ElfFile\x00" + b"\0" * 64)
    led = build_coverage_ledger(case)
    led["classes"] = {}
    save_ledger(case, led)


def _observe(case, path, cid=None):
    observe_tool_paths(case, tool_name="misc_evtx_filter",
                       cmd_or_args=json.dumps({"evtx_path": path, "event_ids": "4624"}),
                       result_text=json.dumps({"success": True, **({"_atlas_call_id": cid} if cid else {})}))


def _ledger_rows(case, path):
    led = load_ledger(case)
    return (next(i for i in led["items"].values() if i["path"] == path),
            next(u for u in led["units"].values() if u.get("path") == path))


def test_a_loose_file_read_in_part_is_partial_with_its_count_until_a_whole_read(case, monkeypatch):
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "1")
    _classless(case)
    p1 = _page(LOOSE)
    _observe(case, LOOSE, p1)
    item, unit = _ledger_rows(case, LOOSE)
    assert item["read_by"] == {"call_id": str(p1), "tool": "misc_evtx_filter", "scanned": [[0, 0], [1, 1]],
                               "end": False, "done": 11, "total": 30}
    assert unit["read_by"]["scanned"] == [[0, 0], [1, 1]]
    credit_dispositions(case)
    item, _unit = _ledger_rows(case, LOOSE)
    assert item["state"] == "partial" and item["reason"] == "a call read 11 of about 30 records"
    from tools.coverage import ledger_status
    status = ledger_status()
    assert LOOSE in status["read_in_part"] and LOOSE not in status["read"]
    p2 = _page(LOOSE, (0, 0), (2, 3), done=23)
    _observe(case, LOOSE, p2)
    _observe(case, LOOSE, _page(LOOSE))                    # page 1 again: the farther mark stands
    item, _unit = _ledger_rows(case, LOOSE)
    assert item["read_by"]["call_id"] == str(p2)
    credit_dispositions(case)
    assert _ledger_rows(case, LOOSE)[0]["reason"] == "a call read 23 of about 30 records"
    whole = _whole(LOOSE)
    _observe(case, LOOSE, whole)
    item, unit = _ledger_rows(case, LOOSE)
    assert item["read_by"] == {"call_id": str(whole), "tool": "misc_evtx_filter"} == unit["read_by"]
    credit_dispositions(case)
    item, _unit = _ledger_rows(case, LOOSE)
    assert item["state"] == "read" and item["reason"] == "a call read its content"
    assert item["read_from"] in ("pending", "relevant") and item["proof_call_ids"] == [str(whole)]
    led = load_ledger(case)
    next(i for i in led["items"].values() if i["path"] == LOOSE)["read_by"] = None
    save_ledger(case, led)
    credit_dispositions(case)                               # the record gone: back where it stood
    assert _ledger_rows(case, LOOSE)[0]["state"] in ("pending", "relevant")


def test_no_call_id_and_a_tree_read_through_a_member_keep_the_plain_mark(case):
    from tests.core.test_tree_class_credit import SYS, _built
    _led, tree, _cls = _built(case)
    _observe(case, SYS, _page(SYS))
    led = load_ledger(case)
    assert "scanned" not in led["items"][tree["id"]]["read_by"]
    _classless(case)
    _observe(case, LOOSE)                                   # no entry to read a stamp from: as before
    assert "scanned" not in _ledger_rows(case, LOOSE)[0]["read_by"]

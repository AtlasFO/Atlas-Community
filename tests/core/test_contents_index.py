"""The contents index: the intake listing of every disk
image, its failures, the exports' sources joined to the files they came
from, the host-scoped absence lookups, the floor guard, the grouped evidence
gaps and the host-first view. Invented fixtures only (CORP-WS01, CORP-SRV02,
jane.doe, dates in 2031)."""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

import core.execution_log as elog
from core import contents_index as ci

T = "1924992000"   # 2031-01-01T00:00:00Z


def _body(path: str, inode: str = "100-128-1", size: int = 4096, mode: str = "r/rrwxrwxrwx") -> str:
    return f"0|/{path}|{inode}|{mode}|0|0|{size}|{T}|{T}|{T}|{T}"


WS01 = [
    _body("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", 67_108_864),
    _body("Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx", "201-128-1", 31_457_280),
    _body("Windows/System32/config/SYSTEM", "202-128-1", 12_582_912),
    _body("Users/jane.doe/NTUSER.DAT", "203-128-1", 2_097_152),
    _body("Users/jane.doe/Documents/notes.txt", "204-128-1", 120),
    _body("Windows/System32", "30-144-1", 0, "d/drwxrwxrwx"),
]
SRV02 = [
    _body("Windows/System32/winevt/Logs/Security.evtx", "300-128-1", 33_554_432),
    _body("inetpub/logs/LogFiles/W3SVC1/u_ex310101.log", "301-128-1", 9_000),
]


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "case"
    for d in ("evidence/disk", ".atlas", "analysis", "exports"):
        (root / d).mkdir(parents=True)
    elog.log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    return root


def _image(root: Path, name: str, data: bytes = b"\0" * 512) -> str:
    p = root / "evidence" / "disk" / name
    p.write_bytes(data)
    return str(p)


def _plan(root: Path, images: list[str]) -> None:
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": p, "media_role": "disk", "action": "plan_only", "image_type": "raw_or_container"}
        for p in images]}), encoding="utf-8")


def _links(root: Path, pairs: list[tuple[str, str]]) -> None:
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": label, "path": path} for label, path in pairs]}), encoding="utf-8")


def _fake_run(listings: dict[str, object], mmls: dict[str, str] | None = None, calls: list | None = None):
    """A stand-in for the executor: ``listings`` maps an image basename to
    its bodyfile lines or a result dict; each call is recorded in the
    trace as the executor would."""
    def run(cmd, timeout):
        if calls is not None:
            calls.append(cmd)
        base = Path(cmd[-1]).name
        if cmd[0] == "mmls":
            out = (mmls or {}).get(base)
            res = ({"success": True, "stdout": out} if out is not None
                   else {"success": False, "stdout": "", "stderr": "Cannot determine partition type"})
        else:
            got = listings.get(base)
            if isinstance(got, dict):
                res = dict(got)
            elif got is None:
                res = {"success": False, "stdout": "", "stderr": "Cannot determine file system type",
                       "exit_code": 1}
            else:
                res = {"success": True, "stdout": "\n".join(got)}
        cid = elog.log.record_tool_call(cmd=" ".join(cmd), success=bool(res.get("success")), truncated=False,
                                        retries=0, exit_code=0 if res.get("success") else 1)
        res["_atlas_call_id"] = cid
        return res
    return run


def _build(root, monkeypatch, listings, mmls=None, calls=None):
    monkeypatch.setattr(ci, "_run", _fake_run(listings, mmls, calls))
    return ci.build(root)


def _looked(root, *names):
    """The analyst's listing of each image of evidence/disk (tsk_fls over
    its root), as the toolbox records the call in the live trace."""
    for name in names:
        rel = f"evidence/disk/{name}"
        elog.log.record_tool_call("<py>:tsk_tsk_fls", True, False, 0, 0, evidence_ref=rel)
        elog.log._entries[-1]["args"] = json.dumps({"image": rel, "offset_sectors": 2048})


# ── 1, 2, 12, 13a-c: the builder ──────────────────────────────────────────

def test_each_failure_is_recorded_per_image_and_the_others_are_built(case, monkeypatch):
    imgs = [_image(case, n) for n in ("corp-ws01.raw", "volume.dd", "slow.raw", "corp-ws09.vhdx", "corp-ws11.E01")]
    imgs.append(str(case / "evidence" / "disk" / "gone.raw"))
    _plan(case, imgs)
    monkeypatch.setattr("tools.sleuthkit.tsk_image_types", lambda: frozenset({"raw"}))
    out = _build(case, monkeypatch, {
        "corp-ws01.raw": WS01,
        "volume.dd": SRV02,                       # no partition table: listed at offset 0
        "slow.raw": {"success": False, "timed_out": True, "stdout": ""},
    }, mmls={"corp-ws01.raw": "     002:  000:000   0000002048   0001026047   0001024000   NTFS / exFAT (0x07)"})
    assert sorted(out["listed"]) == ["evidence/disk/corp-ws01.raw", "evidence/disk/volume.dd"]
    reasons = dict(ci.failed_images(case))
    # A volume image's mmls finds no partition table; the listing at offset 0 says why it failed.
    assert reasons["evidence/disk/slow.raw"] == "mmls found no partition table; listing timed out"
    assert reasons["evidence/disk/corp-ws09.vhdx"].endswith("no filesystem The Sleuth Kit can open")
    assert reasons["evidence/disk/corp-ws11.E01"] == "EWF container not mounted"
    assert reasons["evidence/disk/gone.raw"] == "image file missing"
    rows = ci.find(case, pattern="security.evtx")["rows"]
    assert {r["image"] for r in rows} == {"evidence/disk/corp-ws01.raw", "evidence/disk/volume.dd"}
    assert {r["volume"] for r in rows} == {2048, 0}


def test_a_listing_that_timed_out_with_output_is_listed_but_incomplete(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": {"success": False, "timed_out": True,
                                                 "stdout": "\n".join(WS01[:2])}})
    img = ci.listed_images(case)[0]
    assert img["complete"] is False and img["entries"] == 2 and "timed out" in img["reason"]


def test_the_builder_reads_the_spill_file_not_the_capped_stdout(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    lines = [_body(f"Windows/Temp/f{n}.tmp", f"{1000 + n}-128-1") for n in range(151)]
    spill = case / "analysis" / "spill.txt"
    spill.write_text("\n".join(lines), encoding="utf-8")
    _build(case, monkeypatch, {"corp-ws01.raw": {"success": True, "stdout": "\n".join(lines[:150]),
                                                 "truncated": True, "stdout_file": str(spill)}})
    assert ci.find(case, under="Windows/Temp")["total"] == 151
    assert ci.listed_images(case)[0]["complete"] is True


def test_a_truncated_result_without_a_spill_file_is_incomplete(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": {"success": True, "stdout": "\n".join(WS01), "truncated": True}})
    img = ci.listed_images(case)[0]
    assert img["complete"] is False and img["reason"] == "spill failed"


def test_native_ewf_is_read_only_where_the_sleuth_kit_lists_it(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws11.E01")])
    from tools.sleuthkit import _tsk_readable
    with patch("core.paths.active_case_dir", return_value=str(case)):
        monkeypatch.setattr("tools.sleuthkit.tsk_image_types", lambda: frozenset({"raw"}))
        assert _tsk_readable(str(case / "evidence/disk/corp-ws11.E01"))[1] is not None
        _build(case, monkeypatch, {"corp-ws11.E01": WS01})
        assert ci.failed_images(case) == [("evidence/disk/corp-ws11.E01", "EWF container not mounted")]
        monkeypatch.setattr("tools.sleuthkit.tsk_image_types", lambda: frozenset({"raw", "ewf"}))
        assert _tsk_readable(str(case / "evidence/disk/corp-ws11.E01"))[1] is None
        _build(case, monkeypatch, {"corp-ws11.E01": WS01})
        assert ci.failed_images(case) == [] and ci.find(case, pattern="ntuser")["total"] == 1


def test_an_unchanged_image_is_kept_and_a_fresh_trace_relists_it(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    calls: list = []
    _build(case, monkeypatch, {"corp-ws01.raw": WS01}, calls=calls)
    n = len(calls)
    out = _build(case, monkeypatch, {"corp-ws01.raw": WS01}, calls=calls)
    assert out["kept"] == ["evidence/disk/corp-ws01.raw"] and len(calls) == n
    # A fresh start archives the trace: the listing call is no longer in it.
    elog.log.configure("CASE-A", str(case / "analysis" / "CASE-A_trace2.json"), save_session=False)
    with patch("core.contents_index._trace_call_ids", return_value=set()):
        out = _build(case, monkeypatch, {"corp-ws01.raw": WS01}, calls=calls)
    assert out["listed"] == ["evidence/disk/corp-ws01.raw"] and len(calls) > n


def test_bodyfile_parsing_keeps_streams_and_marks_deletions():
    rows = ci.parse_bodyfile([
        _body("Users/jane.doe/a.txt ($FILE_NAME)"),
        _body("Users/jane.doe/b.txt (deleted)"),
        _body("Users/jane.doe/c.txt:Zone.Identifier"),
        "0|/odd|name.txt|7-128-1|r/rrwxrwxrwx|0|0|5|0|0|0|0",
        "not a bodyfile line",
    ])
    assert [r["path"] for r in rows] == ["Users/jane.doe/b.txt", "Users/jane.doe/c.txt:Zone.Identifier",
                                         "odd|name.txt"]
    assert rows[0]["deleted"] == 1 and rows[0]["mtime"] == "2031-01-01T00:00:00Z"
    assert rows[2]["mtime"] == ""


def test_a_mirror_folds_and_a_partial_overlap_does_not():
    live = [{"path": f"C/Windows/f{n}", "is_dir": 0, "volume": 0} for n in range(10)]
    mirror = [{"path": f"vs1/Windows/f{n}", "is_dir": 0, "volume": 0} for n in range(6)]
    other = [{"path": f"Data/Windows/f{n}", "is_dir": 0, "volume": 0} for n in range(4)]
    rows = live + mirror + other
    ci.fold_versions(rows)
    assert all(r.get("_live") == n for n, r in enumerate(rows[10:16]))
    assert {r["version_folder"] for r in rows[10:16]} == {"vs1"}
    assert not any("_live" in r for r in rows[16:]) and not any("_live" in r for r in rows[:10])


def test_versions_are_counted_on_the_live_entry_and_named_by_folder(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    lines = [_body(f"C/{p}", f"{400 + n}-128-1") for n, p in enumerate(
        ["Windows/System32/winevt/Logs/Security.evtx", "Windows/System32/config/SYSTEM"])]
    lines += [_body(f"vs{k}/Windows/System32/winevt/Logs/Security.evtx", f"{500 + k}-128-1") for k in (1, 2)]
    _build(case, monkeypatch, {"corp-ws01.raw": lines})
    rows = {r["path"]: r for r in ci.scored_rows(case, 70)}
    sec = rows["C/Windows/System32/winevt/Logs/Security.evtx"]
    assert sec["versions"] == 2 and sec["version_folders"] == ["vs1", "vs2"]
    assert not any(p.startswith("vs") for p in rows)
    found = ci.find(case, pattern="security.evtx")["rows"]
    folded = [r for r in found if r.get("version_of")]
    assert len(folded) == 2 and all(r["version_of"].endswith("::C/Windows/System32/winevt/Logs/Security.evtx")
                                    for r in folded)


def test_an_l2tcsv_timeline_joins_its_sources_by_path_suffix(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    tl = case / "evidence" / "timeline.csv"
    tl.write_text(
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
        "01/02/2031,08:00:00,UTC,M...,EVT,WinEVTX,t,-,CORP-WS01,s,[4624 / 0x1210] logon,2,"
        "OS:/mnt/x/Windows/System32/winevt/Logs/Security.evtx,-,-,winevtx,-\n"
        "01/04/2031,10:00:00,UTC,M...,EVT,WinEVTX,t,-,CORP-WS01,s,[4625 / 0x1211] fail,2,"
        "OS:/mnt/x/Windows/System32/winevt/Logs/Security.evtx,-,-,winevtx,-\n", encoding="utf-8")
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    row = ci.find(case, pattern="Security.evtx")["rows"][0]
    assert row["export"] == {"in": "evidence/timeline.csv", "rows": 2, "first": "2031-01-02T08:00:00Z",
                             "last": "2031-01-04T10:00:00Z"}
    assert row["state"] == "unread" and row["host"] == "CORP-WS01"
    sysmon = ci.find(case, pattern="sysmon")["rows"][0]
    assert sysmon["state"] == "skipped"


def test_an_export_whose_host_cell_is_an_alias_is_indexed_under_the_label(case, monkeypatch):
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/disk/corp-ws01.raw"},
        {"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}],
        "aliases": {"WKS-A": "CORP-WS01"}}), encoding="utf-8")
    _plan(case, [_image(case, "corp-ws01.raw")])
    tl = case / "evidence" / "timeline.csv"
    tl.write_text(
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
        "01/02/2031,08:00:00,UTC,M...,EVT,WinEVTX,t,-,WKS-A,s,[4624 / 0x1210] logon,2,"
        "OS:/mnt/x/Windows/System32/winevt/Logs/Security.evtx,-,-,winevtx,-\n", encoding="utf-8")
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    with closing(ci._connect(case)) as con:
        hosts = [h for (h,) in con.execute("SELECT DISTINCT host FROM sources WHERE export = 'evidence/timeline.csv'")]
    assert hosts == ["CORP-WS01"]
    row = ci.find(case, pattern="Security.evtx")["rows"][0]
    assert row["export"]["rows"] == 1 and row["host"] == "CORP-WS01"


def test_an_export_whose_file_name_spells_an_alias_is_indexed_under_the_label(case, monkeypatch):
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/disk/corp-ws01.raw"},
        {"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}],
        "aliases": {"WKS-A": "CORP-WS01"}}), encoding="utf-8")
    _plan(case, [_image(case, "corp-ws01.raw")])
    tl = case / "evidence" / "wks-a-timeline.csv"
    tl.write_text(
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
        "01/02/2031,08:00:00,UTC,M...,EVT,WinEVTX,t,-,,s,[4624 / 0x1210] logon,2,"
        "OS:/mnt/x/Windows/System32/winevt/Logs/Security.evtx,-,-,winevtx,-\n", encoding="utf-8")
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    with closing(ci._connect(case)) as con:
        hosts = [h for (h,) in con.execute("SELECT DISTINCT host FROM sources WHERE export = 'evidence/wks-a-timeline.csv'")]
    assert hosts == ["CORP-WS01"]


# ── 3: the intake's listings are no analyst's enumeration ─────────────────

def test_pre_run_listings_do_not_count_as_enumeration(case):
    from core.access_workflow import _count_fls_in_trace
    for n in range(30):
        elog.log.record_tool_call(cmd=f"fls -r -m / -o 0 /x/corp-ws{n:02d}.raw", success=True, truncated=False,
                                  retries=0, exit_code=0)
    assert _count_fls_in_trace(case) == 0
    token = elog.current_mcp_tool.set("tsk_tsk_fls")
    try:
        elog.log.record_tool_call(cmd="fls -r /x/corp-ws01.raw", success=True, truncated=False, retries=0,
                                  exit_code=0)
    finally:
        elog.current_mcp_tool.reset(token)
    assert _count_fls_in_trace(case) == 1


# ── 4: the index is never a floor ─────────────────────────────────────────

def _index_items(n: int) -> list[dict]:
    return [{"state": "open", "name": "Security.evtx", "host": f"CORP-WS{k:03d}", "source": "index:image",
             "lpath": "Windows/System32/winevt/Logs/Security.evtx", "score": 98,
             "why": "authentication, logon sessions, privilege use, object access"} for k in range(n)]


def test_two_thousand_open_index_rows_are_no_obligation_and_no_report_issue(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    items = _index_items(2000) + [{"state": "failed", "name": "SYSTEM", "host": "CORP-SRV02",
                                   "source": "index:image", "lpath": "Windows/System32/config/SYSTEM",
                                   "score": 82, "why": "registry hives", "call_id": 7, "reason": "icat failed"}]
    state = {"items": items, "read": 0, "short_waivers": [], "unmatched_waivers": [], "read_hosts": []}
    from core.investigation_obligations import _artifact_value_obligations
    with patch("core.artifact_value.high_value_state", return_value=state), \
            patch("core.artifact_value.contradicted_absence_claims", return_value=[]):
        obl = _artifact_value_obligations(tmp_path)
    assert not any(o["id"] == "high_value_artifacts_examined" and not o["met"] for o in obl)
    from core.execution_log import ExecutionLog
    log = ExecutionLog()
    (tmp_path / "analysis").mkdir()
    log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"))
    log.record_reason_call("reason_synthesize", True, "ok", {})
    from tools.reasoning import reason_pre_report_check
    with patch("core.execution_log.log", log), patch("core.artifact_value.high_value_state", return_value=state), \
            patch("tools.reasoning.reason_audit_findings",
                  return_value={"summary": {"candidate_count": 0}, "candidates": []}):
        r = reason_pre_report_check()
    assert not any("high-value" in i.lower() for i in r["blocking_issues"])
    assert any("SYSTEM" in d for d in r.get("documented_limitations") or [])
    from core.artifact_value import gap_lines
    with patch("core.artifact_value.high_value_state", return_value=state):
        lines = gap_lines(tmp_path)
    assert len(lines) == 2
    assert any("2000 file(s)" in l and "2000 host(s)" in l for l in lines)
    assert any("SYSTEM" in l and "call 7" in l for l in lines)


# ── 5: host-scoped absence lookups ────────────────────────────────────────

def _two_hosts(case, monkeypatch, ws01=WS01):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-SRV02", "evidence/disk/corp-srv02.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "corp-srv02.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": ws01, "corp-srv02.raw": SRV02})


def _limit(case, reason, **part):
    from core.investigation_tasks import _limitation_refusal
    return _limitation_refusal(case, part, "source_absent", reason, [])


def test_a_source_absent_limitation_is_judged_on_its_host(case, monkeypatch):
    _two_hosts(case, monkeypatch)
    # The intake's listing is no look of the analyst's: the absence waits for one.
    unlooked = _limit(case, "the u_ex310101.log web log is not on this host", host="CORP-WS01")
    assert unlooked and unlooked.startswith("'evidence/disk/corp-ws01.raw' (CORP-WS01's evidence) is in this case")
    _looked(case, "corp-ws01.raw")   # the analyst's listing
    # Only CORP-SRV02's image lists the IIS log.
    assert _limit(case, "the u_ex310101.log web log is not on this host", host="CORP-WS01") is None
    assert _limit(case, "the u_ex310101.log web log is not on this host", host="CORP-SRV02")
    assert _limit(case, "no u_ex310101.log was collected from CORP-WS01") is None
    assert _limit(case, "no u_ex310101.log was collected", hosts=["CORP-WS01"]) is None
    hostless = _limit(case, "no u_ex310101.log was collected anywhere")
    assert hostless and "CORP-SRV02" in hostless and "which host" in hostless


def test_one_host_cases_look_up_every_entry_as_today(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "usb.dd")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01, "usb.dd": SRV02})
    refused = _limit(case, "no u_ex310101.log was collected anywhere")
    assert refused and "is present in this case" in refused


def _claim(case, statement, **extra):
    from core.claim_graph import load_graph
    graph = load_graph(case)
    graph.setdefault("nodes", {})["C0001"] = {"id": "C0001", "kind": "claim", "status": "active",
                                               "statement": statement, **extra}
    (case / ".atlas" / "claim_graph.json").write_text(json.dumps(graph), encoding="utf-8")


def test_an_absence_claim_is_contradicted_only_by_its_own_host(case, monkeypatch):
    from core.artifact_value import contradicted_absence_claims
    _two_hosts(case, monkeypatch)
    _claim(case, "u_ex310101.log is not present on the host", host="CORP-WS01")
    assert contradicted_absence_claims(case) == []
    _claim(case, "u_ex310101.log is not present on the host", host="CORP-SRV02")
    assert [c["artifact"] for c in contradicted_absence_claims(case)] == ["u_ex310101.log"]
    _claim(case, "u_ex310101.log is not present", hosts=["CORP-WS01"])
    assert contradicted_absence_claims(case) == []
    _claim(case, "u_ex310101.log is not present on CORP-WS01")
    assert contradicted_absence_claims(case) == []
    _claim(case, "u_ex310101.log is not present on CORP-SRV02")
    assert len(contradicted_absence_claims(case)) == 1
    _claim(case, "u_ex310101.log is not present")
    (hit,) = contradicted_absence_claims(case)
    assert hit["hostless"] and hit["hosts"] == ["CORP-SRV02"] and hit["claim_host"] == ""


def test_a_case_without_links_looks_up_every_entry(case, monkeypatch):
    from core.artifact_value import contradicted_absence_claims
    _plan(case, [_image(case, n) for n in ("a.dd", "b.dd", "c.dd", "d.dd")])
    _build(case, monkeypatch, {"a.dd": WS01, "b.dd": SRV02, "c.dd": WS01, "d.dd": WS01})
    _claim(case, "u_ex310101.log is not present")
    (hit,) = contradicted_absence_claims(case)
    assert not hit.get("hostless")


# ── 6: copies fold into their entries ─────────────────────────────────────

def test_a_registered_copy_is_its_entry(case, monkeypatch):
    from core.artifact_value import high_value_state, known_artifacts
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    entry = ci.find(case, name="NTUSER.DAT")["rows"][0]
    copy = case / "analysis" / "extracted" / "corp-ws01" / "NTUSER.DAT"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"regf" + b"\0" * 2000)
    ci.record_copy(case, str(copy), entry["id"], 9, copy.stat().st_size)
    assert ci.copy_source(case, str(copy))["host"] == "CORP-WS01"
    known = known_artifacts(case)
    assert not any(k.startswith("file:") or v["source"].startswith("file:") and v["name"] == "NTUSER.DAT"
                   for k, v in known.items())
    row = known["corp-ws01|users/jane.doe/ntuser.dat"]
    assert row["copy"] == ["analysis/extracted/corp-ws01/NTUSER.DAT"] and row["score_as"].endswith("NTUSER.DAT")
    before = [i["name"] for i in high_value_state(case)["items"]]
    assert "NTUSER.DAT" in before
    token = elog.current_mcp_tool.set("ez_ez_recmd_hive")
    try:
        elog.log.record_tool_call(cmd="RECmd -f analysis/extracted/corp-ws01/NTUSER.DAT", success=True,
                                  truncated=False, retries=0, exit_code=0)
    finally:
        elog.current_mcp_tool.reset(token)
    assert "NTUSER.DAT" not in [i["name"] for i in high_value_state(case)["items"]]


def test_a_copy_the_index_does_not_know_stays_a_file_entry(case, monkeypatch):
    from core.artifact_value import known_artifacts
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    out = case / "exports" / "recovered" / "SYSTEM"
    out.parent.mkdir(parents=True)
    out.write_bytes(b"regf" + b"\0" * 100)
    assert any(v["source"] == "file:exports" and v["name"] == "SYSTEM" for v in known_artifacts(case).values())


# ── 7: a fresh start keeps the listing, not the run's views ───────────────

def test_clear_empties_copies_and_partial_views(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    entry = ci.find(case, name="SYSTEM")["rows"][0]
    ci.record_copy(case, "analysis/extracted/SYSTEM", entry["id"], 3, 10)
    with ci._connect(case) as con:
        con.execute("INSERT INTO sources (export, host, source_path, entry_id, rows) VALUES ('x.csv','', 'a', ?, 1)",
                    (entry["id"],))
        con.execute("INSERT INTO partial VALUES (1, 4, 1)")
    assert ci.reset_run_scoped(case) == 2
    assert ci.find(case)["total"] == len(WS01)
    assert ci.copy_paths(case) == set() and not ci.scored_rows(case, 0)[0]["partial"]


def test_a_fresh_start_raises_the_copies_mark_once_per_call_also_on_an_empty_table(case, monkeypatch):
    # The delete restarts the copies' implicit rowid at one, so (count, max
    # rowid) can repeat across a fresh start; the mark it raises cannot.
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})

    def mark():
        with closing(ci._connect(case)) as con:
            return int(ci._meta_get(con, "copies_generation").get("n") or 0)
    assert mark() == 0
    assert ci.reset_run_scoped(case) == 0 and mark() == 1
    entry = ci.find(case, name="SYSTEM")["rows"][0]
    ci.record_copy(case, "analysis/extracted/SYSTEM", entry["id"], 3, 10)
    assert ci.reset_run_scoped(case) == 1 and mark() == 2


# ── 8: the host-first view ────────────────────────────────────────────────

def _brief(case, text):
    (case / "CASE.md").write_text(text, encoding="utf-8")


def _many_hosts(case, monkeypatch, n=16):
    names = [f"CORP-WS{k:02d}" for k in range(1, n + 1)]
    _links(case, [(h, f"evidence/disk/{h.lower()}.raw") for h in names])
    _plan(case, [_image(case, f"{h.lower()}.raw") for h in names])
    _build(case, monkeypatch, {f"{h.lower()}.raw": WS01 for h in names})
    return names


def test_the_view_seeds_hosts_from_the_brief_narrative_not_its_inventory(case, monkeypatch):
    names = _many_hosts(case, monkeypatch)
    rows = "\n".join(f"| {h} | evidence/disk/{h.lower()}.raw |" for h in names)
    _brief(case, "# Case\n\n## Background\n\nThe intruder moved from CORP-WS07 to CORP-WS03 on 2031-01-04; "
                 "CORP-WS03 then reached the file server.\n\n## Evidence\n\n| Host | Image |\n|---|---|\n" + rows
                 + "\n\n## Investigation Requests\n\n1. What did the account do on CORP-WS12?\n")
    from core.investigation_tasks import reconcile_case_md
    reconcile_case_md(case, persist=True)
    view = ci.host_view(case)
    hosts = re.findall(r"^- (CORP-WS\d\d)", view, re.M)
    assert hosts[:3] == ["CORP-WS12", "CORP-WS03", "CORP-WS07"]
    assert "[question" in view.splitlines()[2] and "[brief]" in view.splitlines()[3]
    assert len(hosts) == 12 and "Other images: 4 host(s)" in view
    assert "Security.evtx 64 MB" in view and "Read one: pass its handle" in view
    assert "; ready: evidence/disk/corp-ws12.raw::Windows/System32/winevt/Logs/Security.evtx" in view
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "0")
    view = ci.host_view(case)
    assert "Read one: tsk.index_find" in view and "ready:" not in view


def test_claim_named_hosts_take_the_reserved_slots(case, monkeypatch):
    names = _many_hosts(case, monkeypatch)
    _brief(case, "# Case\n\n## Background\n\n" + " ".join(f"{h} was seen." for h in names[:12]) + "\n")
    _claim(case, "jane.doe logged on interactively", host="CORP-WS15")
    view = ci.host_view(case)
    hosts = re.findall(r"^- (CORP-WS\d\d)", view, re.M)
    assert len(hosts) == 12 and hosts[-1] == "CORP-WS15" and "1 finding" in view
    assert "CORP-WS09" in hosts and "CORP-WS12" not in hosts


def test_a_host_with_nothing_unread_drops_and_failures_are_named(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "usb.dd"), _image(case, "corp-ws09.vhdx")])
    _build(case, monkeypatch, {"corp-ws01.raw": [WS01[4]], "usb.dd": WS01})
    view = ci.host_view(case)
    assert "CORP-WS01" not in view
    assert "- evidence/disk/usb.dd [no host in the links]:" in view
    assert re.search(r"not listed: evidence/disk/corp-ws09\.vhdx \([^)]*no filesystem The Sleuth Kit can open\)",
                     view)


def test_the_view_is_off_with_its_switch(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    monkeypatch.setenv("ATLAS_INDEX_HOST_VIEW", "0")
    from tools import dair
    with patch.object(dair, "_case_root", return_value=str(case)):
        block = dair._gaps_block()
    assert "CONTENTS OF THE IMAGES" not in block
    monkeypatch.setenv("ATLAS_INDEX_HOST_VIEW", "1")
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    with patch.object(dair, "_case_root", return_value=str(case)):
        block = dair._gaps_block()
    assert "CONTENTS OF THE IMAGES" in block and "UNREAD HIGH-VALUE" not in block


# ── 9: a handle is no inner path to the coverage ledger ───────────────────

def test_a_handle_credits_its_image_not_the_inner_path():
    from core.coverage_ledger import _paths_mentioned_in_blob
    found = _paths_mentioned_in_blob(
        '{"file": "evidence/disk/corp-ws01.raw::Windows/System32/winevt/Logs/Security.evtx"}')
    assert "evidence/disk/corp-ws01.raw" in found
    assert not any(p.startswith("windows/") for p in found)


# ── 11: partial views from the result dict ────────────────────────────────

def _timeline(case):
    tl = case / "evidence" / "timeline.csv"
    tl.write_text(
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
        "01/02/2031,08:00:00,UTC,M...,EVT,WinEVTX,t,-,CORP-WS01,s,[4624 / 0x1] a,2,"
        "OS:/Windows/System32/winevt/Logs/Security.evtx,-,-,winevtx,-\n"
        "01/02/2031,08:00:01,UTC,M...,REG,Registry,t,-,CORP-WS01,s,key,2,"
        "OS:/Windows/System32/config/SYSTEM,-,-,winreg,-\n", encoding="utf-8")
    return "evidence/timeline.csv"


def test_only_the_shown_rows_mark_their_sources_partial(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    rel = _timeline(case)
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    result = {"path": str(case / rel), "rows": [
        {"_row": 1, "filename": "OS:/Windows/System32/winevt/Logs/Security.evtx"},
        {"_row": 2, "filename": "OS:/Windows/System32/config/SYSTEM"}]}
    assert ci.observe_result(case, "table_table_query", result, [1], 21) == 1
    state = {r["name"]: r["state"] for r in ci.find(case)["rows"]}
    assert state["Security.evtx"] == "partial" and state["SYSTEM"] == "unread"
    assert ci.observe_result(case, "table_table_query", result, None, 22) == 2
    assert {r["name"]: r["state"] for r in ci.find(case)["rows"]}["SYSTEM"] == "partial"
    from core.artifact_value import high_value_state
    assert "SYSTEM" in [i["name"] for i in high_value_state(case)["items"]]


# ── 13: no case identifiers in the module and the tool ────────────────────

def test_no_case_identifiers_are_baked_into_the_module():
    root = Path(__file__).resolve().parents[2]
    text = (root / "core" / "contents_index.py").read_text(encoding="utf-8")
    tool = (root / "tools" / "sleuthkit.py").read_text(encoding="utf-8")
    tool = tool[tool.index("def tsk_index_find"):tool.index("# Directory listings read while")]
    for blob in (text, tool):
        assert not re.search(r"\b[A-Z]{2,}-[A-Z]*\d+\b", blob)          # host labels
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", blob)      # addresses
        assert not re.search(r"\b(?:19|20)\d\d-\d\d-\d\d\b", blob)      # dates


def test_the_switch_off_builds_nothing(case, monkeypatch):
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "0")
    _plan(case, [_image(case, "corp-ws01.raw")])
    assert _build(case, monkeypatch, {"corp-ws01.raw": WS01})["listed"] == []
    assert not ci.db_path(case).exists()


def test_a_relisted_image_keeps_its_export_coverage_without_a_rescan(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _timeline(case)
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    with patch("core.contents_index._trace_call_ids", return_value=set()), \
            patch("core.contents_index._scan_export", side_effect=AssertionError("rescanned")):
        out = _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    assert out["listed"] == ["evidence/disk/corp-ws01.raw"]
    row = ci.find(case, name="Security.evtx")["rows"][0]
    assert row["export"]["in"] == "evidence/timeline.csv" and row["origin"] == "image"
    assert ci.find(case, name="Security.evtx")["total"] == 1


def test_the_tool_answers_the_host_and_pattern_call(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    from tools.sleuthkit import tsk_index_find
    fn = getattr(tsk_index_find, "fn", tsk_index_find)
    with patch("core.paths.active_case_dir", return_value=str(case)):
        out = fn(host="CORP-WS01", pattern="sysmon")
        none = fn(host="CORP-SRV02", pattern="sysmon")
    assert out["success"] and out["total"] == 1
    row = out["rows"][0]
    assert row["handle"] == ("evidence/disk/corp-ws01.raw::Windows/System32/winevt/Logs/"
                             "Microsoft-Windows-Sysmon%4Operational.evtx")
    assert row["inode"] == "201-128-1" and row["modified"] == "2031-01-01T00:00:00Z" and row["state"] == "skipped"
    # A host the case does not know is refused with the known ones, never a silent "0 files".
    assert not none["success"] and none["gate"] == "unknown_host"
    assert "'CORP-SRV02' names no host or image" in none["error"] and "CORP-WS01" in none["error"]


def test_a_host_named_by_its_image_or_mount_folder_finds_the_images_files(case, monkeypatch):
    """The names a model writes for a machine (the image's file name or
    stem, its mount folder, a computer name) find that machine's files, on
    a case whose links name no host as on one whose do; ci.find and the
    summary path read one rule."""
    img = _image(case, "jane laptop.raw")
    _plan(case, [img])
    _build(case, monkeypatch, {"jane laptop.raw": WS01})
    from tools.sleuthkit import tsk_index_find
    fn = getattr(tsk_index_find, "fn", tsk_index_find)
    with patch("core.paths.active_case_dir", return_value=str(case)):
        for name in ("jane laptop", "jane laptop.raw", "Jane_Laptop", "evidence/disk/jane laptop.raw"):
            out = fn(host=name, pattern="sysmon")
            assert out["success"] and out["total"] == 1, name
        assert not fn(host="CORP-WS09")["success"]
    assert ci.find_summary(case, pattern="evtx", host="jane laptop")["total_files"] == 2
    assert ci.find_summary(case, pattern="evtx", host="CORP-WS09").get("unknown")


def test_under_the_work_order_the_view_is_the_map_in_proposed(case, monkeypatch):
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    from core.execution_log import ExecutionLog
    from core.work_order import work_order_for_director
    text = work_order_for_director(ExecutionLog(), str(case))
    assert text.startswith("PROPOSED") and "CONTENTS OF THE IMAGES" in text
    from tools import dair
    with patch.object(dair, "_case_root", return_value=str(case)):
        assert dair._gaps_block().count("CONTENTS OF THE IMAGES") == 1


def test_a_handle_in_the_search_arguments_is_refused_with_the_two_ways(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    from tools.sleuthkit import tsk_index_find
    fn = getattr(tsk_index_find, "fn", tsk_index_find)
    handle = "evidence/disk/corp-ws01.raw::Windows/System32/config/SYSTEM"
    with patch("core.paths.active_case_dir", return_value=str(case)):
        out = fn(host=handle)
        by_image = fn(image="evidence/disk/corp-ws01.raw", pattern="config/SYSTEM")
    assert not out["success"] and out["gate"] == "handle_in_search"
    assert "file argument of a parser" in out["error"] and 'image="evidence/disk/corp-ws01.raw"' in out["error"]
    assert by_image["success"] and by_image["total"] == 1


def test_the_format_routing_classes_every_input_form_of_one_entry(case, monkeypatch):
    """An image handle, an extracted copy's absolute and relative path and
    the inner path all reach the same entry's class."""
    import tools.tool_capabilities as T
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    entry = ci.find(case, name="NTUSER.DAT")["rows"][0]
    copy = case / "analysis" / "extracted" / "corp-ws01" / "NTUSER.DAT"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"regf" + b"\0" * 2000)
    ci.record_copy(case, str(copy), entry["id"], 9, copy.stat().st_size)
    want = entry["class"]
    assert want
    for form in (f"evidence/disk/corp-ws01.raw::{entry['path']}", str(copy),
                 "analysis/extracted/corp-ws01/NTUSER.DAT", entry["path"]):
        assert T._index_class(form) == want, form


# ── 14: folder sizes, volume handles and the score index ─────────────────

_LIKE_COUNT = ("SELECT COUNT(*) FROM entries WHERE image = ? AND volume = ? AND is_dir = 0 "
               "AND path LIKE ? ESCAPE '\\'")
_LIKE_SUM = ("SELECT COALESCE(SUM(size), 0) FROM entries WHERE image = ? AND volume IS ? AND origin = 'image' "
             "AND version_of IS NULL AND is_dir = 0 AND path LIKE ? ESCAPE '\\'")
WS01_RAW = "evidence/disk/corp-ws01.raw"


def _index(root: Path, images: dict) -> None:
    """An index of ``images``, {(host, image): {volume: [(path, is_dir, deleted)]}}, 10 bytes a file, each
    image's meta naming its volumes as the build writes them."""
    con = ci._connect(root, create=True)
    for (host, image), vols in images.items():
        rows = [{"path": p, "name": p.rstrip("/").rsplit("/", 1)[-1], "is_dir": d, "deleted": x, "size": 10,
                 "volume": v} for v, items in vols.items() for p, d, x in items]
        ci._insert_entries(con, host, image, rows, "image")
        ci._meta_set(con, f"image:{image}", {"listed": 1, "complete": 1, "host": host, "volumes": list(vols)})
    con.commit()
    con.close()


def _spy(fn, *args):
    """fn(*args) with each index connection watched: the statements it ran
    with their arguments, and SQLite's VM steps in units of 100."""
    ran, steps, real = [], [0], sqlite3.connect

    class Con(sqlite3.Connection):
        def execute(self, sql, params=()):
            ran.append((sql, tuple(params)))
            return super().execute(sql, params)

    def connect(*a, **k):
        con = real(*a, factory=Con, **k)
        con.set_progress_handler(lambda: steps.__setitem__(0, steps[0] + 1), 100)
        return con

    with patch.object(ci.sqlite3, "connect", connect):
        out = fn(*args)
    return out, ran, steps[0]


_FOLDERS = [
    ("Windows/Prefetch", 1, 0), ("WINDOWS/PREFETCH/A.pf", 0, 0), ("windows/prefetch/sub", 1, 0),
    ("windows/prefetch/sub/B.pf", 0, 0), ("Windows/Prefetch/C.pf", 0, 1), ("Windows/Prefetch2/x.pf", 0, 0),
    ("Windows/Prefetch.old/x.pf", 0, 0), ("Windows/Prefetch-x/y.pf", 0, 0),
    ("Windows/Prefetch/~$report.docx", 0, 0), ("Windows/Prefetch/\u00c4pfel.pf", 0, 0),
    ("Users/jane.doe/50%_done", 1, 0), ("Users/jane.doe/50%_done/a.txt", 0, 0),
    ("Users/jane.doe/50X_done/b.txt", 0, 0), ("Users/jane.doe/50%_doneZ/c.txt", 0, 0),
    ("Data_1", 1, 0), ("Data_1/x.txt", 0, 0), ("DataX1/y.txt", 0, 0),
    ("Users/J\u00e4ne", 1, 0), ("Users/J\u00e4ne/f.txt", 0, 0), ("Users/J\u00c4NE/g.txt", 0, 0),
    ("Users/j\u00e4ne/h.txt", 0, 0), ("tail/", 1, 0), ("tail//x.txt", 0, 0), ("tail/y.txt", 0, 0),
]


def test_a_folder_is_sized_by_the_rows_the_like_count_found(case):
    """Both folder sizes (scored_rows' file count, entries_matching's byte
    sum) equal the per-folder LIKE query they replaced, kept here as the
    oracle: ASCII case folded, % and _ literal, siblings that share the
    prefix left out, names that sort above "~" (an Office lock file, a
    non-ASCII first letter) kept in, non-ASCII never folded, a trailing
    slash, deleted files counted, and the same folder on a second volume,
    on a second image of the host at the same offset, on another host and on
    an image with no host kept apart."""
    one = [("Windows/Prefetch", 1, 0), ("windows/PREFETCH/D.pf", 0, 0)]
    _index(case, {("CORP-WS01", WS01_RAW): {2048: _FOLDERS, 1026048: one},
                  ("CORP-WS01", "evidence/disk/corp-ws01-data.raw"): {2048: one + [("Windows/Prefetch/E.pf", 0, 0)]},
                  ("CORP-WS02", "evidence/disk/corp-ws02.raw"): {2048: one},
                  ("", "evidence/disk/usb.dd"): {0: one}})
    with closing(ci._connect(case)) as con:
        folders = con.execute("SELECT * FROM entries WHERE is_dir = 1").fetchall()
        like = {f["id"]: (con.execute(_LIKE_COUNT, (f["image"], f["volume"], ci._like_escape(f["path"]) + "/%")
                                      ).fetchone()[0],
                          con.execute(_LIKE_SUM, (f["image"], f["volume"], ci._like_escape(f["path"]) + "/%")
                                      ).fetchone()[0]) for f in folders}
    sized = {r["id"]: r["size"] for r in ci.scored_rows(case, 0) if r["is_dir"]}
    assert sized == {k: v[0] for k, v in like.items()}
    by = {(f["image"], f["volume"], f["path"]): sized[f["id"]] for f in folders}
    assert by[(WS01_RAW, 2048, "Windows/Prefetch")] == 5 and by[(WS01_RAW, 1026048, "Windows/Prefetch")] == 1
    assert by[(WS01_RAW, 2048, "Users/J\u00e4ne")] == 2 and by[(WS01_RAW, 2048, "tail/")] == 1
    assert by[("evidence/disk/corp-ws01-data.raw", 2048, "Windows/Prefetch")] == 2
    assert by[(WS01_RAW, 2048, "Users/jane.doe/50%_done")] == by[(WS01_RAW, 2048, "Data_1")] == 1
    assert by[("evidence/disk/usb.dd", 0, "Windows/Prefetch")] == 1
    for f in folders:
        if f["path"].endswith("/"):
            continue                      # a pattern's trailing "/" asks for a folder
        got = {r["entry_id"]: r["size"] for r in ci.entries_matching(case, f["image"], f["path"] + "/")}
        assert got[f["id"]] == like[f["id"]][1], f["path"]


def test_a_folder_path_past_the_like_pattern_limit_is_sized(case):
    """LIKE refuses a pattern over 50,000 bytes; a path within NTFS's 32,767
    UTF-16 units passes that in UTF-8 (three bytes a CJK character). The
    range has no such limit, in either folder size."""
    deep = "/".join(["\u6587" * 200] * 90)
    _index(case, {("CORP-WS01", WS01_RAW): {2048: [(deep, 1, 0), (deep + "/a.txt", 0, 0), (deep + "/b.txt", 0, 0)]}})
    assert [r["size"] for r in ci.scored_rows(case, 0) if r["is_dir"]] == [2]
    assert [r["size"] for r in ci.entries_matching(case, WS01_RAW, deep + "/")] == [20]


def test_the_folder_sizes_search_a_path_range_and_the_rows_their_score(case):
    """The folder count and the folder sum search entries_host_path by host
    and a path range, never every row of the image, also where LIKE is
    overloaded (an ICU build) and its prefix optimization is gone; the
    high-value rows come from entries_score, never a scan of the table."""
    from core.artifact_value import HIGH_VALUE_THRESHOLD
    _index(case, {("CORP-WS01", WS01_RAW): {2048: _FOLDERS}})
    _, ran, _ = _spy(ci.scored_rows, case, HIGH_VALUE_THRESHOLD)
    _, ran_matching, _ = _spy(ci.entries_matching, case, WS01_RAW, "Windows/Prefetch/")
    sizes = [s for s in ran + ran_matching if "COUNT(*)" in s[0] or "SUM(size)" in s[0]]
    assert any("COUNT(*)" in s[0] for s in sizes) and any("SUM(size)" in s[0] for s in sizes)
    (main,) = [s for s in ran if "deleted = 0" in s[0]]
    with closing(sqlite3.connect(str(ci.db_path(case)))) as con:
        def plan(sql, args):
            return " ".join(r[3] for r in con.execute("EXPLAIN QUERY PLAN " + sql, args))
        assert "entries_score (score>?)" in plan(*main)
        for overloaded in (False, True):
            if overloaded:
                con.create_function("like", 2, lambda *a: 0)
                con.create_function("like", 3, lambda *a: 0)
            for sql, args in sizes:
                assert "entries_host_path (host=? AND path>? AND path<?)" in plan(sql, args), (overloaded, sql)


def test_the_count_of_vm_steps_does_not_grow_with_unrelated_rows(tmp_path):
    """scored_rows on two indexes that differ only in N against 10 N files
    of an unrelated folder: SQLite's VM steps (no clock, no cap) stay within
    a factor of 2. A pass over every row of an image (a per-folder count, a
    grouping of its volumes, a scan for the score) multiplies them by
    about 10."""
    from core.artifact_value import HIGH_VALUE_THRESHOLD

    def steps(n: int) -> int:
        root = tmp_path / str(n)
        prefetch = [(f"Windows/Prefetch/TOOL{i:03d}.EXE-0A1B2C3D.pf", 0, 0) for i in range(200)]
        filler = [(f"Program Files/App/lib{i:05d}.dll", 0, 0) for i in range(n)]
        _index(root, {("CORP-WS01", WS01_RAW): {2048: [("Windows/Prefetch", 1, 0)] + prefetch + filler}})
        out, _, count = _spy(ci.scored_rows, root, HIGH_VALUE_THRESHOLD)
        assert [r["size"] for r in out if r["is_dir"]] == [200]
        return count

    small, large = steps(2_000), steps(20_000)
    assert large / max(small, 1) < 2, (small, large)


def test_a_volume_listings_rows_are_looked_up_without_a_pass_over_the_image(tmp_path):
    """_store_volume_rows with its volume known (a listing registered at
    result time): one indexed probe per scored row, so SQLite's VM steps
    stay within a factor of 2 when the image holds 10 N unrelated files
    instead of N. Keyed by the image alone each row's lookup visits every
    row of the image (about 10 times the steps)."""
    def steps(n: int) -> int:
        root = tmp_path / str(n)
        prefetch = [(f"Windows/Prefetch/TOOL{i:03d}.EXE-0A1B2C3D.pf", 0, 0) for i in range(200)]
        filler = [(f"Program Files/App/lib{i:05d}.dll", 0, 0) for i in range(n)]
        _index(root, {("CORP-WS01", WS01_RAW): {2048: filler + prefetch}})      # listed after the filler
        rows = [{"host": "CORP-WS01", "path": p, "size": "1200", "is_dir": False} for p, _d, _x in prefetch]
        count = [0]
        with closing(ci._connect(root)) as con:
            con.set_progress_handler(lambda: count.__setitem__(0, count[0] + 1), 100)
            ci._store_volume_rows(con, "analysis/exports/mft.csv", rows, ci._SuffixJoin(con), (WS01_RAW, 2048))
            con.set_progress_handler(None, 100)
            assert con.execute("SELECT COUNT(*) FROM entries WHERE origin = 'volume'").fetchone()[0] == 0
        return count[0]

    small, large = steps(2_000), steps(20_000)
    assert large / max(small, 1) < 2, (small, large)


_MMLS_ONE = "     002:  000:000   0000002048   0001026047   0001024000   NTFS / exFAT (0x07)"
_MMLS_TWO = _MMLS_ONE + "\n     003:  000:001   0001026048   0002050047   0001024000   NTFS / exFAT (0x07)"


def test_a_handle_names_its_volume_only_on_an_image_of_several(case, monkeypatch):
    """The images of several filesystems come from the image meta the build
    writes: their handles carry @<offset>, a one-volume image's carry none,
    and so does an image whose partition table names one start twice (the
    volume is listed twice and is still one). A meta value that does not
    parse is skipped."""
    _plan(case, [_image(case, n) for n in ("corp-ws01.raw", "corp-srv02.raw", "corp-ws03.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01, "corp-srv02.raw": SRV02, "corp-ws03.raw": WS01},
           mmls={"corp-ws01.raw": _MMLS_TWO, "corp-srv02.raw": _MMLS_ONE,
                 "corp-ws03.raw": _MMLS_ONE + "\n" + _MMLS_ONE.replace("002:", "003:")})
    with closing(ci._connect(case)) as con:
        con.execute("INSERT INTO meta VALUES ('image:evidence/disk/broken.raw', '{not json')")
        con.execute("INSERT INTO meta VALUES ('image:evidence/disk/odd.raw', '[2048, 4096]')")
        con.commit()
    images = {r["handle"].split("::")[0] for r in ci.find(case, name="Security.evtx")["rows"]}
    assert images == {"evidence/disk/corp-ws01.raw@2048", "evidence/disk/corp-ws01.raw@1026048",
                      "evidence/disk/corp-srv02.raw", "evidence/disk/corp-ws03.raw"}


def test_an_index_built_before_the_score_index_gains_it_on_the_next_connect(case):
    with closing(sqlite3.connect(str(ci.db_path(case)))) as con:
        con.executescript("\n".join(line for line in ci._SCHEMA.splitlines() if "entries_score" not in line))
    with closing(ci._connect(case)) as con:
        assert con.execute("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'entries_score'").fetchone()


# ── a folder copy's files, tied by the index the schema has ───────────────

def _folder_copy(case, monkeypatch):
    """The System32 folder of the WS01 listing extracted to a copy: two of
    its listed files (one in another letter case than the listing), one
    file the listing does not hold."""
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    folder = ci.find(case, name="System32")["rows"][0]
    root = case / "analysis" / "extracted" / "corp-ws01" / "Windows" / "System32"
    for rel in ("winevt/Logs/SECURITY.EVTX", "config/SYSTEM", "winevt/Logs/notlisted.evtx"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(b"x" * 16)
    return folder, root


def test_a_folder_copy_is_registered_with_one_connection_and_one_commit(case, monkeypatch):
    folder, root = _folder_copy(case, monkeypatch)
    opened = []
    real = ci._connect
    monkeypatch.setattr(ci, "_connect", lambda *a, **k: opened.append(1) or real(*a, **k))
    assert ci.record_folder_copy(case, str(root), folder["id"], 9) == 2
    assert len(opened) == 1
    src = ci.copy_source(case, str(root / "winevt" / "Logs" / "SECURITY.EVTX"))
    assert src["inner_path"] == "Windows/System32/winevt/Logs/Security.evtx" and src["host"] == "CORP-WS01"
    assert src["call_id"] == 9 and src["size"] == 16
    assert ci.copy_source(case, str(root))["entry_id"] == folder["id"]
    assert ci.copy_source(case, str(root / "winevt" / "Logs" / "notlisted.evtx")) is None
    assert len(ci.copy_paths(case)) == 3


def test_the_folder_is_tied_when_its_entry_is_gone(case, monkeypatch):
    _, root = _folder_copy(case, monkeypatch)
    assert ci.record_folder_copy(case, str(root), 999_999, 9) == 0
    assert ci._rel(case, str(root)) in ci.copy_paths(case)


def test_the_entry_lookup_is_served_by_the_host_path_index(case, monkeypatch):
    folder, _ = _folder_copy(case, monkeypatch)
    with closing(ci._connect(case)) as con:
        plan = " ".join(r[3] for r in con.execute("EXPLAIN QUERY PLAN " + ci._LIVE_ENTRY_SQL,
                                                   (folder["host"], "x", folder["image"], folder["volume"])))
        assert "entries_host_path" in plan and "entries_image_inode" not in plan
        # A row another writer left without a host is found the same way.
        con.execute("INSERT INTO entries (id, host, image, volume, path, name, inode, size, deleted, is_dir, "
                    "mtime, atime, ctime, crtime, origin, version_of, version_folder, score, class) VALUES "
                    "(900001, NULL, 'evidence/disk/other.raw', 0, 'Logs/app.log', 'app.log', '7-128-1', 1, 0, 0, "
                    "'', '', '', '', 'image', NULL, '', 0, '')")
        con.commit()
    assert ci.entry_id_of(case, "evidence/disk/other.raw", 0, "logs/APP.LOG") == 900001
    assert ci.entry_id_of(case, "evidence/disk/other.raw", 0, "logs/APP.LOG", host=None) == 900001
    sec = ci.find(case, name="Security.evtx")["rows"][0]
    assert ci.entry_id_of(case, sec["image"], sec["volume"], sec["path"].upper(), host="CORP-WS01") == sec["id"]
    assert ci.entry_id_of(case, sec["image"], sec["volume"], sec["path"]) == sec["id"]
    assert ci.entry_id_of(case, sec["image"], sec["volume"], sec["path"], host="CORP-WS09") is None


def test_a_parsers_csv_is_joined_to_the_index_at_result_time(case, monkeypatch):
    """register_exports joins the rows of the one table a parser wrote, so a
    table view can mark them partly seen (observe_result) during the run."""
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    out = case / "analysis" / "evtx_csv"
    out.mkdir(parents=True)
    (out / "CORP-WS01.csv").write_text(
        "TimeCreated,EventId,Channel,Computer,SourceFile\n"
        "2031-01-01 00:00:01,4624,Security,CORP-WS01,C:\\Windows\\System32\\winevt\\Logs\\Security.evtx\n",
        encoding="utf-8")
    assert ci.register_exports(case, [str(out / "CORP-WS01.csv")]) == ["analysis/evtx_csv/CORP-WS01.csv"]
    with closing(ci._connect(case)) as con:
        assert con.execute("SELECT COUNT(*) FROM sources WHERE export = ?",
                           ("analysis/evtx_csv/CORP-WS01.csv",)).fetchone()[0] == 1
    assert ci.register_exports(case, [str(out / "CORP-WS01.csv")]) == []      # unchanged: not scanned again


# ── the parsers' own tables: each format's source and time column ──────────

# Public header rows of the parsers' CSVs, written from their documentation.
_HEADERS = {
    "l2tcsv": "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,"
              "format,extra",
    "dynamic": "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag",
    "evtxecmd": "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,"
                "UserId,MapDescription,ChunkNumber,UserName,RemoteHost,PayloadData1,PayloadData2,PayloadData3,"
                "PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,Keywords,"
                "ExtraDataOffset,Payload",
    "mftecmd": "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,"
               "Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,"
               "SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,"
               "LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,"
               "SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents",
    "mactime": "Date,Size,Type,Mode,UID,GID,Meta,File Name",
    "pecmd": "Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,Version,"
             "RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,"
             "PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,"
             "Directories,FilesLoaded,ParsingError",
    "lnk": "SourceFile,SourceCreated,SourceModified,SourceAccessed,TargetCreated,TargetModified,TargetAccessed,"
           "FileSize,RelativePath,WorkingDirectory,FileAttributes,HeaderFlags,DriveType,VolumeSerialNumber,"
           "VolumeLabel,LocalPath,NetworkPath,CommonPath,Arguments,TargetIDAbsolutePath,TargetMFTEntryNumber,"
           "TargetMFTSequenceNumber,MachineID,MachineMACAddress,MACVendor,TrackerCreatedOn,ExtraBlocksPresent",
    "jl_auto": "SourceFile,SourceCreated,SourceModified,SourceAccessed,AppId,AppIdDescription,DestListVersion,"
               "LastUsedEntryNumber,MRU,EntryNumber,CreationTime,LastModified,Hostname,MacAddress,Path,"
               "InteractionCount,PinStatus,FileBirthDroid,FileDroid,VolumeBirthDroid,VolumeDroid,TargetCreated,"
               "TargetModified,TargetAccessed,FileSize,RelativePath,WorkingDirectory,FileAttributes,HeaderFlags,"
               "DriveType,VolumeSerialNumber,VolumeLabel,LocalPath,CommonPath,TargetIDAbsolutePath,"
               "TargetMFTEntryNumber,TargetMFTSequenceNumber,MachineID,MachineMACAddress,TrackerCreatedOn,"
               "ExtraBlocksPresent,Arguments,Notes",
    "jl_custom": "SourceFile,SourceCreated,SourceModified,SourceAccessed,AppId,AppIdDescription,EntryName,"
                 "TargetCreated,TargetModified,TargetAccessed,FileSize,RelativePath,WorkingDirectory,FileAttributes,"
                 "HeaderFlags,DriveType,VolumeSerialNumber,VolumeLabel,LocalPath,CommonPath,TargetIDAbsolutePath,"
                 "TargetMFTEntryNumber,TargetMFTSequenceNumber,MachineID,MachineMACAddress,TrackerCreatedOn,"
                 "ExtraBlocksPresent,Arguments",
    "rbcmd": "SourceName,FileType,FileName,FileSize,DeletedOn",
    "recmd": "HivePath,HiveType,Description,Category,KeyPath,ValueName,ValueType,ValueData,ValueData2,ValueData3,"
             "Comment,Recursive,Deleted,LastWriteTimestamp,PluginDetailFile",
}
_SNIFFED = {"jl_auto": "lnk", "jl_custom": "lnk"}


@pytest.mark.parametrize("name", sorted(_HEADERS))
def test_each_parsers_header_is_sniffed_as_its_format(tmp_path, name):
    p = tmp_path / f"{name}.csv"
    p.write_text(_HEADERS[name] + "\n", encoding="utf-8")
    assert ci._sniff(p)[0] == _SNIFFED.get(name, name)


ARTEFACTS = [
    _body("Windows/Prefetch/TOOLX.EXE-1A2B3C4D.pf", "400-128-1", 20_000),
    _body("Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent/notes.txt.lnk", "401-128-1", 1_200),
    _body("$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABCDEF.txt", "402-128-1", 544),
    _body("Windows/System32/config/SYSTEM", "403-128-1", 12_582_912),
]
_RB_RECORD = "C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$IABCDEF.txt"
_DELETED = "C:\\Users\\jane.doe\\Documents\\notes.txt"


def _ez_table(case, name: str, fmt: str, *rows: dict) -> str:
    import csv as _csv
    out = case / "analysis" / "exports" / "CORP-WS01"
    out.mkdir(parents=True, exist_ok=True)
    header = _HEADERS[fmt].split(",")
    with (out / name).open("w", newline="", encoding="utf-8") as fh:
        w = _csv.DictWriter(fh, fieldnames=header)
        w.writeheader()
        for row in rows:
            w.writerow({**{c: "" for c in header}, **row})
    return f"analysis/exports/CORP-WS01/{name}"


def _ez_tables(case) -> dict[str, str]:
    return {
        "pecmd": _ez_table(case, "prefetch.csv", "pecmd", {
            "SourceFilename": "C:\\Windows\\Prefetch\\TOOLX.EXE-1A2B3C4D.pf", "ExecutableName": "TOOLX.EXE",
            "RunCount": "3", "LastRun": "2031-02-04 12:00:00"}),
        "lnk": _ez_table(case, "lnk.csv", "lnk", {
            "SourceFile": "C:\\Users\\jane.doe\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\notes.txt.lnk",
            "SourceModified": "2031-02-04 12:05:00", "TargetCreated": "2029-05-01 09:00:00",
            "TargetModified": "2029-05-01 09:00:00", "LocalPath": _DELETED}),
        "rbcmd": _ez_table(case, "recyclebin.csv", "rbcmd", {
            "SourceName": _RB_RECORD, "FileType": "File", "FileName": _DELETED, "FileSize": "120",
            "DeletedOn": "2031-02-04 12:10:00"}),
        "recmd": _ez_table(case, "registry.csv", "recmd", {
            "HivePath": "C:\\Windows\\System32\\config\\SYSTEM", "KeyPath": "ControlSet001\\Services\\svc",
            "ValueName": "ImagePath", "LastWriteTimestamp": "2031-02-04 12:15:00"}),
    }


def _export_of(case, name: str) -> dict:
    return ci.find(case, pattern=name)["rows"][0]["export"]


def test_the_parsers_tables_join_their_sources_with_the_formats_time_column(case, monkeypatch):
    """PECmd, LECmd, RBCmd and RECmd tables register sources joined to
    the image entries, each dated by its format's own time column; a
    shortcut table is undated: its Source* times are the shortcut's
    filesystem times as the parser saw the file (on a copy, the moment of
    the copy) and its Target* times the target's, so its span never shows a
    time the evidence does not hold, nor "ends before" a stated start."""
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": ARTEFACTS})
    rels = _ez_tables(case)
    assert sorted(ci.register_exports(case, [str(case / r) for r in rels.values()])) == sorted(rels.values())
    assert _export_of(case, "TOOLX.EXE-1A2B3C4D.pf") == {"in": rels["pecmd"], "rows": 1,
                                                          "first": "2031-02-04T12:00:00Z",
                                                          "last": "2031-02-04T12:00:00Z"}
    lnk = _export_of(case, "notes.txt.lnk")
    assert lnk["in"] == rels["lnk"] and lnk["rows"] == 1 and not lnk.get("first") and not lnk.get("last")
    assert _export_of(case, "IABCDEF")["in"] == rels["rbcmd"]
    assert _export_of(case, "SYSTEM") == {"in": rels["recmd"], "rows": 1, "first": "2031-02-04T12:15:00Z",
                                          "last": "2031-02-04T12:15:00Z"}
    with closing(ci._connect(case)) as con:
        kinds = {r["path"]: json.loads(r["kinds"]) for r in con.execute("SELECT path, kinds FROM exports")}
    assert kinds[rels["lnk"]] == {"lnk": 1} and kinds[rels["rbcmd"]] == {"rbcmd": 1}
    from core.question_plan import _fact
    facts = ci.export_facts(case)
    line = _fact(str(case), rels["lnk"], {"form": "table", **facts[rels["lnk"]]}, "2031-02-01")
    assert "2031-02-04" not in line and "2029" not in line and "ends before" not in line


def test_a_jump_lists_destlist_hostname_is_not_the_rows_host(case, monkeypatch):
    """A table of the lnk format is about the host of its file:
    JLECmd's Hostname, the machine a target was on, neither splits one jump
    list into a source per target machine nor adds a host to the table."""
    jl = ("Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/"
          "a1b2c3d4e5f60718.automaticDestinations-ms")
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": ARTEFACTS + [_body(jl, "405-128-1", 9_000)]})
    row = {"SourceFile": "C:\\" + jl.replace("/", "\\"), "LocalPath": "C:\\Users\\jane.doe\\notes.txt"}
    rel = _ez_table(case, "jl_AutomaticDestinations.csv", "jl_auto",
                    {**row, "Hostname": "CORP-WS01"}, {**row, "Hostname": "FILESRV01"})
    assert ci.register_exports(case, [str(case / rel)]) == [rel]
    with closing(ci._connect(case)) as con:
        srcs = [tuple(r) for r in con.execute("SELECT host, entry_id IS NOT NULL, rows FROM sources WHERE export = ?",
                                              (rel,))]
        hosts = json.loads(con.execute("SELECT hosts FROM exports WHERE path = ?", (rel,)).fetchone()[0])
        orphans = con.execute("SELECT COUNT(*) FROM entries WHERE image = ? AND origin = 'export'", (rel,)).fetchone()[0]
    assert srcs == [("CORP-WS01", 1, 2)] and hosts == ["CORP-WS01"] and orphans == 0


def test_a_table_view_credits_the_formats_source_column_not_a_same_named_other(case, monkeypatch):
    """RBCmd's FileName is the deleted file; the record read is
    SourceName. A view that left the source column out is credited through
    the table's own column at the row's ordinal."""
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": ARTEFACTS})
    rels = _ez_tables(case)
    ci.register_exports(case, [str(case / rels["rbcmd"])])
    shown = {"path": str(case / rels["rbcmd"]), "rows": [{"_row": 1, "SourceName": _RB_RECORD, "FileName": _DELETED}]}
    assert ci.observe_result(case, "table_table_query", shown, None, 31) == 1
    assert ci.find(case, pattern="IABCDEF")["rows"][0]["state"] == "partial"
    narrow = {"path": str(case / rels["rbcmd"]), "rows": [{"_row": 1, "FileSize": "120"}]}
    assert ci.observe_result(case, "table_table_query", narrow, None, 32) == 1


def test_a_reusable_copy_is_one_still_the_copy_by_its_stored_hash(case):
    """The extract tool serves a second request from a copy already made
    only while the file is that copy: a same-size rewrite of a copy with a
    stored sha256 is another file; a copy registered by its size alone is
    judged by its size."""
    import hashlib
    copy = case / "analysis" / "extracted" / "corp-ws01" / "notes.txt"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"abc")
    ci.record_copy(case, str(copy), 41, 1, 3, hashlib.sha256(b"abc").hexdigest())
    assert ci.reusable_copy(case, 41, 3)["copy_path"] == "analysis/extracted/corp-ws01/notes.txt"
    copy.write_bytes(b"abd")
    assert ci.reusable_copy(case, 41, 3) is None
    ci.record_copy(case, str(copy), 41, 1, 3, ci.SIZE_ONLY)
    assert ci.reusable_copy(case, 41, 3)["copy_path"] == "analysis/extracted/corp-ws01/notes.txt"
    copy.write_bytes(b"ab")
    assert ci.reusable_copy(case, 41, 3) is None


def test_a_copy_above_the_per_file_bound_is_judged_by_its_size_whatever_hash_it_stores(case, monkeypatch):
    """A job stores a sha256 for a copy of any size; a reader asking whether
    the copy stands must not hash a multi-gigabyte file: above the per-file
    input bound the size decides."""
    import hashlib
    from core import input_scale
    copy = case / "analysis" / "extracted" / "corp-ws01" / "big.bin"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"abcdef")
    record = {"size": 6, "sha256": hashlib.sha256(b"abcdef").hexdigest()}
    copy.write_bytes(b"abcdeg")
    assert ci.copy_unchanged(case, record, str(copy)) is False
    monkeypatch.setattr(input_scale, "MAX_FILE_BYTES", 4)
    assert ci.copy_unchanged(case, record, str(copy)) is True
    assert ci.copy_unchanged(case, {"size": 5, "sha256": record["sha256"]}, str(copy)) is False


def test_a_removed_copy_is_absent_and_a_rewritten_one_changed(case):
    copy = case / "analysis" / "extracted" / "corp-ws01" / "notes.txt"
    copy.parent.mkdir(parents=True)
    record = {"size": 3, "sha256": ""}
    assert ci.copy_state(case, record, str(copy)) == "absent"
    assert ci.copy_state(case, record, str(copy / "below")) == "absent"
    assert ci.copy_unchanged(case, record, str(copy)) is False
    copy.write_bytes(b"abc")
    assert ci.copy_state(case, record, str(copy)) == "same"
    assert ci.copy_state(case, record, str(copy / "below")) == "absent"          # under a file: no such path
    copy.write_bytes(b"abcd")
    assert ci.copy_state(case, record, str(copy)) == "changed"


def test_a_copy_still_at_its_registered_time_is_not_read_again(case, monkeypatch):
    """A file copy that comes without a sha256 is hashed where it is
    registered (one rule for every registrar). A reader that registered
    none of a case's copies pays one stat a copy: a file at the size and
    mtime its row was registered at is the copy unread; one written since
    is read once, and is the copy when its bytes are (a touch) and another
    file when they are not. A file written within a file-clock tick of its
    registration can be written again in that tick with its mtime
    unmoved: it gets no stamp and is read."""
    import hashlib
    import os
    import time
    from core import input_scale
    copy = case / "analysis" / "extracted" / "corp-ws01" / "notes.txt"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"abc")
    old = time.time() - 60
    os.utime(copy, (old, old))
    read: list[str] = []
    real = ci.file_sha256
    monkeypatch.setattr(ci, "file_sha256", lambda p: read.append(str(p)) or real(p))

    def stored():
        with ci._connect(case) as con:
            return tuple(con.execute("SELECT c.sha256, s.mtime_ns FROM copies c JOIN copy_stamps s "
                                     "ON s.copy_path = c.copy_path").fetchone())
    ci.record_copy(case, str(copy), 41, 1, 3)
    assert stored() == (hashlib.sha256(b"abc").hexdigest(), copy.stat().st_mtime_ns) and read == [str(copy)]
    read.clear()
    ci._COPY_SHA.clear()                                    # a process that registered nothing
    assert ci.reusable_copy(case, 41, 3) and read == []
    os.utime(copy, (old + 5, old + 5))                      # touched: read once, the same bytes
    assert ci.reusable_copy(case, 41, 3) and read == [str(copy)]
    copy.write_bytes(b"abd")
    os.utime(copy, (old + 9, old + 9))
    assert ci.reusable_copy(case, 41, 3) is None
    # Written at the moment of its registration (here: after it, by the file's own time): no stamp.
    soon = time.time() + 60
    os.utime(copy, (soon, soon))
    ci.record_copy(case, str(copy), 41, 1, 3)
    assert stored() == (hashlib.sha256(b"abd").hexdigest(), None)
    read.clear()
    ci._COPY_SHA.clear()
    assert ci.reusable_copy(case, 41, 3) and read == [str(copy)]
    # Above the per-file bound, and for a size that is not the file's: no hash.
    monkeypatch.setattr(input_scale, "MAX_FILE_BYTES", 2)
    ci.record_copy(case, str(copy), 41, 1, 3)
    assert stored() == (ci.SIZE_ONLY, None)
    ci.record_copy(case, str(copy), 41, 1, 7)
    assert stored() == ("", None)
    # A fresh start empties the stamps with the copies.
    ci.reset_run_scoped(case)
    with ci._connect(case) as con:
        assert con.execute("SELECT COUNT(*) FROM copy_stamps").fetchone()[0] == 0


def test_the_hash_memo_holds_one_row_per_path_and_follows_the_files_version(case):
    import hashlib
    p = case / "analysis" / "h.bin"
    p.write_bytes(b"one")
    ci._COPY_SHA.clear()
    assert ci.file_sha256(p) == hashlib.sha256(b"one").hexdigest()
    p.write_bytes(b"two!")
    assert ci.file_sha256(p) == hashlib.sha256(b"two!").hexdigest()
    assert list(ci._COPY_SHA) == [str(p)]


# ── optical media: a UDF volume is listed by 7-Zip ────────────────────────
# The technical listing below is written from scratch in the layout 7-Zip
# 23.01 prints for a UDF volume: the archive's own block (its "Path" is the
# image, its "Comment" a multi-line dump in braces) above the first dashed
# line, then one block per item with Packed Size, Metadata Changed and
# Links, six-digit fractions, and an empty Created where the volume's file
# entry holds no creation time. ``{errors}`` is where 7-Zip names an error
# of the volume as a whole.

SLT = """
7-Zip 23.01 (x64) : Copyright (c) 1999-2023 Igor Pavlov : 2023-06-20
 64-bit locale=C.utf8 Threads:2 OPEN_MAX:1024

Scanning the drive for archives:
1 file, 81920 bytes (80 KiB)

Listing archive: {image}

--
Path = {image}
Type = Udf
{errors}Physical Size = 81920
Version = 2.01
Cluster Size = 2048
Sector Size = 2048
Created = 2031-01-02 03:04:05.000000
Modified = 2031-01-02 03:04:05.000000
Comment = 
{{
Primary Volumes:
  VolumeId: CORP_DISC_A
  ImplementationId: *Invented Writer
Logical Volumes:
  Id: CORP_DISC_A
  BlockSize: 2048
  File Sets:
    FileSetNumber: 0
    Id: CORP_FILESET

}}

----------
Path = Reports
Folder = +
Size = 
Packed Size = 
Modified = 2031-01-02 03:04:05.123456
Accessed = 2031-01-02 03:04:05.123456
Created = 
Metadata Changed = 2031-01-02 03:04:06.000000
Links = 2

Path = Reports/Q1 summary = draft.docx
Folder = -
Size = 12345
Packed Size = 0
Modified = 2031-01-03 10:20:30.500000
Accessed = 2031-01-04 11:00:00.000000
Created = 2031-01-02 09:00:00.000000
Metadata Changed = 2031-01-05 12:00:00.250000
Links = 1

Path = autorun.inf
Folder = -
Size = 40
Packed Size = 0
Links = 1
"""
# A volume without its end anchor: 7-Zip names the error in the archive's
# block, lists every item and ends with exit code 2.
NO_END = "ERRORS:\nHeaders Error\n"
# No UDF volume 7-Zip opens: what it prints on the error stream, exit code 2.
NOT_UDF = "ERROR: {image} : {image}\nOpen ERROR: Cannot open the file as [Udf] archive\n\n\nERRORS:\nIs not archive\n"


def _optical_run(calls: list, slt: str = "", seven_zip: dict | None = None,
                 fls: dict[str, list[str]] | None = None):
    """The executor for an optical image: mmls finds no partition table,
    7-Zip answers ``slt`` (or ``seven_zip``), fls lists ``fls`` by image name."""
    def run(cmd, timeout, **kw):
        calls.append((list(cmd), kw))
        if cmd[0] == "mmls":
            res = {"success": False, "stdout": "", "stderr": "", "exit_code": 1}
        elif cmd[0] == "7z":
            res = dict(seven_zip) if seven_zip else {"success": True, "exit_code": 0,
                                                     "stdout": slt.format(image=cmd[-1], errors="")}
        else:
            lines = (fls or {}).get(Path(cmd[-1]).name)
            res = ({"success": True, "stdout": "\n".join(lines), "exit_code": 0} if lines else
                   {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1})
        res["_atlas_call_id"] = elog.log.record_tool_call(
            cmd=" ".join(cmd), success=bool(res.get("success")), truncated=False, retries=0,
            exit_code=0 if res.get("success") else 1)
        return res
    return run


def _entries(case, image: str) -> dict[str, dict]:
    with closing(sqlite3.connect(ci.db_path(case))) as con:
        con.row_factory = sqlite3.Row
        return {r["path"]: dict(r) for r in con.execute("SELECT * FROM entries WHERE image = ?", (image,))}


def _meta(case, image: str) -> dict:
    with closing(sqlite3.connect(ci.db_path(case))) as con:
        return json.loads(con.execute("SELECT value FROM meta WHERE key = ?", (f"image:{image}",)).fetchone()[0])


def test_a_udf_volume_is_listed_by_7zip_not_by_fls(case, monkeypatch):
    import os
    from core.evidence_access import is_tsk_open_tool
    from core.mount_plan import load_mount_plan
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    img = _image(case, "corp-disc01.iso", optical_volume((b"BEA01", b"NSR03", b"TEA01")))
    _plan(case, [img])
    calls: list = []
    monkeypatch.setattr(ci, "_run", _optical_run(calls, SLT))
    out = ci.build(case)
    rel = "evidence/disk/corp-disc01.iso"
    assert out["listed"] == [rel]
    assert [c[0][0] for c in calls] == ["mmls", "7z"]
    cmd, kw = calls[1]
    assert cmd == ["7z", "l", "-slt", "-bd", "-tUdf", "--", img]
    assert kw["env"]["TZ"] == "UTC" and kw["env"].get("PATH") == os.environ.get("PATH")
    rows = _entries(case, rel)
    assert sorted(rows) == ["Reports", "Reports/Q1 summary = draft.docx", "autorun.inf"]     # not the image
    doc = rows["Reports/Q1 summary = draft.docx"]
    assert (doc["inode"], doc["size"], doc["is_dir"], doc["volume"]) == ("", 12345, 0, 0)
    assert (doc["mtime"], doc["atime"], doc["crtime"]) == ("2031-01-03T10:20:30Z", "2031-01-04T11:00:00Z",
                                                           "2031-01-02T09:00:00Z")
    assert doc["ctime"] == "2031-01-05T12:00:00Z"                  # Metadata Changed
    assert rows["Reports"]["is_dir"] == 1 and rows["Reports"]["size"] is None
    assert (rows["Reports"]["crtime"], rows["Reports"]["ctime"]) == ("", "2031-01-02T03:04:06Z")
    assert rows["autorun.inf"]["mtime"] == "" and rows["autorun.inf"]["size"] == 40
    meta = _meta(case, rel)
    assert meta["listed"] == 1 and meta["complete"] == 1 and meta["readable"] == rel
    entry = load_mount_plan(case)["images"][0]
    assert entry["status"] == "opened" and is_tsk_open_tool(entry["opened_tool"])   # a plan rebuild keeps it
    r = ci.resolve(case, "corp-disc01::Reports/Q1 summary = draft.docx")
    assert not r.get("error") and r["inode"] == "" and r["entry_id"]


def test_a_failed_7zip_listing_falls_back_to_fls_and_is_listed_again(case, monkeypatch):
    """A bridge disc keeps the ISO 9660 side fls lists; a pure UDF volume
    keeps both reasons. Neither is settled: the next intake lists again."""
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    bridge = _image(case, "corp-disc02.iso", optical_volume((b"CD001", b"BEA01", b"NSR02", b"TEA01")))
    udf = _image(case, "corp-disc03.iso", optical_volume((b"BEA01", b"NSR03", b"TEA01")))
    _plan(case, [bridge, udf])
    calls: list = []
    failed = {"success": False, "stdout": "\nListing archive: /dev/corp\n\n\nErrors: 1\n", "exit_code": 2,
              "stderr": NOT_UDF.format(image="/dev/corp")}
    monkeypatch.setattr(ci, "_run", _optical_run(calls, seven_zip=failed,
                                                 fls={"corp-disc02.iso": [_body("README.TXT", "5", 10)]}))
    ci.build(case)
    b, u = _meta(case, "evidence/disk/corp-disc02.iso"), _meta(case, "evidence/disk/corp-disc03.iso")
    assert b["listed"] == 1 and b["complete"] == 0 and b["settled"] == 0
    assert b["reason"] == "7-Zip found no UDF file system it reads"
    assert sorted(_entries(case, "evidence/disk/corp-disc02.iso")) == ["README.TXT"]
    assert u["listed"] == 0 and u["settled"] == 0
    assert "7-Zip" in u["reason"] and "no filesystem The Sleuth Kit can open" in u["reason"]
    assert [c[0][0] for c in calls].count("7z") == 2 and [c[0][0] for c in calls].count("fls") == 2
    ci.build(case)
    assert [c[0][0] for c in calls].count("7z") == 4


def test_a_volume_7zip_names_an_error_of_keeps_its_listing_and_the_error_as_the_reason(case, monkeypatch):
    """A UDF volume without its end anchor is listed with exit code 2: the
    rows stand, the listing is not complete and not settled, and its reason
    is the error 7-Zip named, not the end of its output."""
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    img = _image(case, "corp-disc04.iso", optical_volume((b"BEA01", b"NSR02", b"TEA01")))
    _plan(case, [img])
    out = SLT.format(image=img, errors=NO_END) + "\nErrors: 1\n"
    calls: list = []
    monkeypatch.setattr(ci, "_run", _optical_run(calls, seven_zip={"success": False, "stdout": out, "stderr": "",
                                                                   "exit_code": 2}))
    ci.build(case)
    meta = _meta(case, "evidence/disk/corp-disc04.iso")
    assert (meta["listed"], meta["complete"], meta["settled"]) == (1, 0, 0)
    assert meta["reason"] == "7-Zip reported: Headers Error"
    assert sorted(_entries(case, "evidence/disk/corp-disc04.iso")) == ["Reports", "Reports/Q1 summary = draft.docx",
                                                                       "autorun.inf"]
    assert [c[0][0] for c in calls] == ["mmls", "7z"]                  # no fls beside a listing that has rows


def test_7zips_own_words_are_read_apart_as_volume_and_item():
    said = ci._7z_said
    assert said({"stdout": SLT.format(image="/dev/corp", errors=NO_END)}) == (["Headers Error"], [], [])
    assert said({"stdout": SLT.format(image="/dev/corp", errors="")}) == ([], [], [])
    assert said({"stderr": NOT_UDF.format(image="/dev/corp")}) == (
        ["Is not archive"], [], ["ERROR: /dev/corp : /dev/corp", "Open ERROR: Cannot open the file as [Udf] archive"])
    # An item's error on the error stream, the count on the output; a bare header takes its next line.
    assert said({"stderr": "ERROR: Data Error : Logs/App.evtx\n\nERRORS:\nHeaders Error\n",
                 "stdout": "Sub items Errors: 1\n"}) == (
        ["Headers Error"], [], ["ERROR: Data Error : Logs/App.evtx", "Sub items Errors: 1"])
    assert said({"stderr": "\nSystem ERROR:\nNo space left on device\n",
                 "stdout": "--\nPath = /dev/corp\nType = Udf\nWARNINGS:\nThere are data after the end of archive\n"
                           "Physical Size = 81920\n"}) == (
        [], ["There are data after the end of archive"], ["System ERROR: No space left on device"])
    # An item named like an error line is below the dashed line: never read as 7-Zip's word.
    assert said({"stdout": "----------\nPath = x\nERRORS:\nERROR: none\n"}) == ([], [], [])
    assert ci._7z_failure_reason({"exit_code": 2, "stdout": "a long tail of item blocks"}) == "7-Zip failed (exit 2)"


def test_a_name_with_a_parent_part_stays_listed_and_gets_no_copy_target(case):
    """7-Zip prints a UDF name as the volume wrote it. A name with a ".."
    part is an entry like any other in the listing; no copy target is built
    of it (joined to the extraction folder it names a place outside)."""
    listing = ["----------", "Path = a/../../../../CASE.md", "Folder = -", "Size = 9", "",
               "Path = ..", "Folder = +", "", "Path = Logs/..evtx", "Folder = -", "Size = 3"]
    rows = ci.parse_7z_listing(listing)
    assert [r["path"] for r in rows] == ["a/../../../../CASE.md", "..", "Logs/..evtx"]
    assert [ci.has_parent_part(r["path"]) for r in rows] == [True, True, False]
    assert ci.has_parent_part("a\\..\\b") and not ci.has_parent_part("a/b...c/.d")
    with pytest.raises(ValueError):
        ci.copy_target(case, {"image": "evidence/disk/corp-disc01.iso", "path": "a/../../../../CASE.md"})
    assert ci.copy_target(case, {"image": "evidence/disk/corp-disc01.iso", "path": "Logs/..evtx"}).endswith(
        "analysis/extracted/corp-disc01/Logs/..evtx")


def test_the_7zip_listing_parser_reads_each_item_after_the_archive_block():
    for errors in ("", NO_END):
        rows = ci.parse_7z_listing(SLT.format(image="/case/evidence/disk/corp-disc01.iso", errors=errors).splitlines())
        assert [r["path"] for r in rows] == ["Reports", "Reports/Q1 summary = draft.docx", "autorun.inf"]
    assert rows[0]["name"] == "Reports" and rows[1]["name"] == "Q1 summary = draft.docx"
    assert rows[1]["deleted"] == 0 and rows[2]["ctime"] == "" and rows[2]["mtime"] == ""
    # Attributes alone mark a folder; a listing without the dashed line holds no item.
    assert ci.parse_7z_listing(["----------", "Path = Tools", "Attributes = D", "Size = 0"])[0]["is_dir"] == 1
    assert ci.parse_7z_listing(["Path = /case/evidence/disk/corp-disc01.iso", "Type = Udf"]) == []


def test_a_volume_encrypted_by_its_signature_is_settled_and_keeps_the_programs_words(case, monkeypatch):
    """The scheme's name is the one cue to the route that opens the volume:
    the reason keeps the program's line, and the listing is not run again."""
    said = "Encryption detected (BitLocker)"
    head = "The Sleuth Kit found encryption at the volume"
    reason = ci._failure_reason({"success": False, "stderr": f"{said}\n", "exit_code": 1})
    assert reason == f"{head} ({said})" and ci._settled(reason)
    long = ci._failure_reason({"stderr": "Encryption detected (" + "x" * 300})
    assert len(long) == len(f"{head} ()") + 160 and ci._settled(long)
    # the other classes, as they were
    no_fs = "no filesystem The Sleuth Kit can open"
    assert ci._SETTLED_REASONS == (no_fs,) and ci._settled(no_fs) and not ci._settled(head)
    for res in ({"stderr": "Cannot determine file system type"}, {"error": "Unsupported image type"},
                {"stderr": "Possible encryption detected (High entropy (7.98))"}):
        assert ci._failure_reason(res) == no_fs
    assert ci._failure_reason({"stderr": "Encryption detected (LUKS)", "timed_out": True}) == "listing timed out"
    several = ci._failure_reason({"stderr": "Multiple file system types detected (NTFS or FAT)", "exit_code": 1})
    assert several == "fls failed: Multiple file system types detected (NTFS or FAT)" and not ci._settled(several)
    assert ci._failure_reason({"stderr": "", "exit_code": 2}) == "fls failed (exit 2)"
    # the image's reason carries the scheme, and a second intake does not list it again
    img = _image(case, "corp-ws07.raw")
    _plan(case, [img])
    calls: list = []
    listings = {"corp-ws07.raw": {"success": False, "stdout": "", "stderr": said, "exit_code": 1}}
    _build(case, monkeypatch, listings, calls=calls)
    assert dict(ci.failed_images(case))["evidence/disk/corp-ws07.raw"].endswith(f"{head} ({said})")
    ran = len(calls)
    _build(case, monkeypatch, listings, calls=calls)
    assert ran and len(calls) == ran

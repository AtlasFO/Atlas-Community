"""Evidence Access Stage facade + mount_plan merge / invalidation contracts."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from core.evidence_access import (
    absence_escape_blocked_by_access,
    is_tsk_open_tool,
    media_blocks_degraded_exit,
    media_entries,
    normalize_media_status,
    parse_tool_result_success,
    pending_media_open,
    record_open_from_tool,
    refuse_blocked_missing_evidence,
    refuse_diskish_answered,
    refuse_duplicate_access_limitation,
    stage_for_path,
)
from core.mount_plan import (
    build_mount_plan,
    invalidate_missing_media,
    load_mount_plan,
    mark_image_access_failed,
    mark_image_opened,
    register_exported_image,
)
from core.coverage_ledger import ready_for_degraded_exit, mark_paths, build_coverage_ledger
from tools._gates import GateContext
from tools._gates import negative_completeness as nc


def _case_with_disk(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (case / ".atlas").mkdir()
    vmdk = ev / "host.vmdk"
    vmdk.write_bytes(b"vmdk-bytes")
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps({
            "schema_version": "1.0",
            "files": [
                {"path": str(vmdk), "class": "disk", "size": 10},
            ],
            "file_count": 1,
            "counts": {"disk": 1},
            "present_classes": ["disk"],
            "absent_classes": ["tabular", "memory"],
            "samples": {},
        }),
        encoding="utf-8",
    )
    (case / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}),
        encoding="utf-8",
    )
    return case


def test_normalize_media_status_matrix():
    assert normalize_media_status("exported", file_exists=True) == "staged"
    assert normalize_media_status("exported", file_exists=False) == "absent"
    assert normalize_media_status("opened", file_exists=True) == "opened"
    assert normalize_media_status("mounted", file_exists=True) == "opened"
    assert normalize_media_status("mount_failed", file_exists=True) == "access_failed"
    assert normalize_media_status("", file_exists=True) == "planned"


def test_export_register_and_stage(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 100)
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))
    entries = media_entries(case)
    assert any(e.get("access_stage") == "staged" for e in entries)
    assert stage_for_path(case, str(raw)) == "staged"
    assert media_blocks_degraded_exit(case) is True


def test_mark_opened_clears_exit_block(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 100)
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))
    assert media_blocks_degraded_exit(case) is True
    mark_image_opened(case, raw, tool="tsk.mmls")
    assert any(e.get("access_stage") == "opened" for e in media_entries(case))
    assert media_blocks_degraded_exit(case) is False


def test_build_mount_plan_merges_export(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 50)
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))
    # Rebuild from profile — must keep export_raw handoff
    plan = build_mount_plan(case, persist=True, auto_mount=False)
    assert any(
        i.get("origin") == "export_raw" and Path(i["path"]).is_file()
        for i in plan.get("images") or []
    )


def test_invalidate_missing_export_after_wipe(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 50)
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))
    raw.unlink()
    inv = invalidate_missing_media(case, persist=True)
    assert inv["changed"] >= 1
    plan = load_mount_plan(case)
    assert not any(i.get("origin") == "export_raw" for i in plan.get("images") or [])


def test_coverage_exit_blocked_while_disk_staged(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    # Add a tabular unit so ledger is non-empty
    csv = case / "evidence" / "edr_lateral.csv"
    csv.write_text("a,b\n1,2\n", encoding="utf-8")
    profile = json.loads(
        (case / ".atlas" / "evidence_profile.json").read_text(encoding="utf-8")
    )
    profile["files"].append(
        {"path": str(csv), "class": "tabular", "size": 10}
    )
    profile["present_classes"] = ["disk", "tabular"]
    profile["counts"] = {"disk": 1, "tabular": 1}
    profile["file_count"] = 2
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps(profile), encoding="utf-8",
    )
    (case / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({
            "complete": True,
            "summary": {"high_value_parsed": ["evidence/edr_lateral.csv"]},
        }),
        encoding="utf-8",
    )
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"x" * 20)
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))

    ledger = build_coverage_ledger(case)
    paths = [u["path"] for u in ledger["units"].values()]
    if paths:
        mark_paths(case, paths, status="probed")
    # Tabular probed but disk only staged → exit floor blocked
    assert ready_for_degraded_exit(case) is False
    mark_image_opened(case, raw, tool="tsk.mmls")
    assert ready_for_degraded_exit(case) is True


def test_task_refuse_and_repair(tmp_path: Path):
    from core.investigation_tasks import (
        update_task, load_tasks, save_tasks, empty_tasks,
        repair_tasks_against_access,
    )
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw, source=str(case / "evidence" / "host.vmdk"))

    store = empty_tasks(case.name)
    store["tasks"] = [{
        "id": "task-0001",
        "text": "Open the VMDK disk image and enumerate the filesystem",
        "status": "blocked_missing_evidence",
        "updated_at": "2026-01-01T00:00:00Z",
        "related_claim_ids": [],
    }]
    save_tasks(case, store)
    # Refuse new blocked write
    r = update_task(case, "task-0001", status="blocked_missing_evidence")
    assert r.get("success") is False
    assert r.get("gate") == "task_status_contract"
    # Repair persisted contradiction
    fix = repair_tasks_against_access(case, persist=True)
    assert "task-0001" in fix["repaired"]
    assert load_tasks(case)["tasks"][0]["status"] == "in_progress"


def test_record_open_from_tool(tmp_path: Path):
    """The image is opened when its filesystem opens; reading its partition
    table opens nothing."""
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    record_open_from_tool(
        case,
        tool_name="tsk_mmls",
        cmd_or_args=json.dumps({"image": str(raw)}),
        success=True,
    )
    assert stage_for_path(case, str(raw)) != "opened"
    record_open_from_tool(
        case,
        tool_name="tsk_fsstat",
        cmd_or_args=json.dumps({"image": str(raw), "offset_sectors": 2048}),
        success=True,
    )
    assert stage_for_path(case, str(raw)) == "opened"


def test_mcp_double_prefix_tsk_name_and_json_failure(tmp_path: Path):
    """MCP exposes tsk_tsk_fsstat; JSON success:false must mark access_failed."""
    assert is_tsk_open_tool("tsk_tsk_fsstat")
    assert is_tsk_open_tool("tsk.fls")
    assert not is_tsk_open_tool("tsk_tsk_mmls")
    ok, err = parse_tool_result_success(
        json.dumps({
            "success": False,
            "failure_class": "sudo_auth",
            "stderr": "sudo: a password is required",
        })
    )
    assert ok is False
    assert "sudo" in err.lower() or "sudo_auth" in err

    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    vmdk = case / "evidence" / "host.vmdk"
    register_exported_image(case, raw, source=str(vmdk))
    # Source VMDK stays planned until export is terminal.
    build_mount_plan(case, persist=True, auto_mount=False)
    assert media_blocks_degraded_exit(case) is True

    record_open_from_tool(
        case,
        tool_name="tsk_tsk_fsstat",
        cmd_or_args=json.dumps({"image": str(raw)}),
        success=False,
        error="sudo_auth",
    )
    assert stage_for_path(case, str(raw)) == "access_failed"
    # access_failed on export satisfies source VMDK for pending-open.
    assert not any(
        e.get("path") and Path(e["path"]).name == "host.vmdk"
        for e in pending_media_open(case)
    )
    assert media_blocks_degraded_exit(case) is False


def test_refuse_diskish_answered_while_staged(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    text = "Open the VMDK disk image and reconstruct the fileserver filesystem"
    assert refuse_diskish_answered(case, text)
    mark_image_access_failed(case, raw, error="sudo_auth", tool="tsk.mmls")
    assert refuse_diskish_answered(case, text) is None


def test_vmdk_flat_sibling_settled_when_export_opened(tmp_path: Path):
    """Descriptor + -flat.vmdk both leave pending when raw is opened."""
    case = _case_with_disk(tmp_path)
    # Replace single vmdk with descriptor + flat chain.
    ev = case / "evidence"
    desc = ev / "host.vmdk"
    flat = ev / "host-flat.vmdk"
    flat.write_bytes(b"flat-extent" * 20)
    desc.write_text("# Extent description file\n", encoding="utf-8")
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps({
            "schema_version": "1.0",
            "files": [
                {"path": str(desc), "class": "disk", "size": 10},
                {"path": str(flat), "class": "disk", "size": 200},
            ],
            "file_count": 2,
            "counts": {"disk": 2},
            "present_classes": ["disk"],
            "absent_classes": [],
            "samples": {},
        }),
        encoding="utf-8",
    )
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 100)
    register_exported_image(case, raw, source=str(desc))
    build_mount_plan(case, persist=True, auto_mount=False)
    mark_image_opened(case, raw, tool="tsk.mmls")
    pending = pending_media_open(case)
    assert not any(
        Path(p.get("path") or "").name.endswith((".vmdk",))
        for p in pending
    ), pending
    assert media_blocks_degraded_exit(case) is False


def test_refuse_duplicate_access_limitation(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    mark_image_access_failed(case, raw, error="sudo_auth", tool="tsk.mmls")
    prior = [
        "Documented limitation: tsk.mmls blocked by non-interactive sudo",
    ]
    r = refuse_duplicate_access_limitation(
        case,
        "UNCONFIRMED: EVTX absent / TSK access_failed — investigation limitation",
        existing_finding_texts=prior,
    )
    assert r and "duplicate" in r.lower()


def test_absent_escape_blocked_when_disk_staged(tmp_path: Path):
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    assert absence_escape_blocked_by_access(case)

    log = MagicMock()
    log.case_dir = MagicMock(return_value=str(case))
    tool_calls = [{"type": "tool_call", "cmd": "EvtxECmd -f Security.evtx"}]
    ctx = GateContext(
        description=(
            "No RDP logon for svc_x — TerminalServices logs not present in evidence"
        ),
        confidence="Unconfirmed",
        tier="UNCONFIRMED",
        source="test",
        linked_call_id=0,
        tested_hypothesis_id="",
        log=log,
        idx=SimpleNamespace(by_call_id={}, by_type={"tool_call": tool_calls}),
        window=[],
        supporting_evidence=(
            "TerminalServices RemoteConnectionManager channel absent from evidence"
        ),
    )
    out = nc.check(ctx)
    assert out is not None
    assert out.get("detail_gate") == "access_not_opened" or "access_not_opened" in (
        out.get("error") or ""
    )


def test_absent_escape_ok_without_disk(tmp_path: Path):
    """No disk media → prose escape still works (tabular-only case)."""
    case = tmp_path / "tab"
    (case / "evidence").mkdir(parents=True)
    (case / ".atlas").mkdir()
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps({
            "present_classes": ["tabular"],
            "absent_classes": ["disk"],
            "files": [],
            "counts": {},
            "file_count": 0,
            "samples": {},
        }),
        encoding="utf-8",
    )
    assert absence_escape_blocked_by_access(case) is None
    assert refuse_blocked_missing_evidence(case, "parse CSV") is None


def test_absent_escape_blocked_when_disk_opened_but_winevt_unsearched(tmp_path: Path):
    """Opened disk + 'Security.evtx absent' without winevt search → refuse."""
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 20)
    register_exported_image(case, raw)
    mark_image_opened(case, raw, tool="tsk.mmls")

    log = MagicMock()
    log.case_dir = MagicMock(return_value=str(case))
    # Disk tools ran, but never winevt/Security.
    tool_calls = [
        {"type": "tool_call", "cmd": "mmls analysis/host.raw"},
        {"type": "tool_call", "cmd": "fls -r -o 2048 analysis/host.raw"},
    ]
    ctx = GateContext(
        description=(
            "Security.evtx and TerminalServices channels are not present in "
            "the case evidence bundle; EVTX session inventory cannot be performed."
        ),
        confidence="Unconfirmed",
        tier="UNCONFIRMED",
        source="test",
        linked_call_id=0,
        tested_hypothesis_id="",
        log=log,
        idx=SimpleNamespace(by_call_id={}, by_type={"tool_call": tool_calls}),
        window=[],
        supporting_evidence=(
            "Security.evtx absent from evidence; no TerminalServices channel"
        ),
    )
    out = nc.check(ctx)
    assert out is not None
    assert out.get("gate") == "negative_completeness"
    err = out.get("error") or ""
    assert "eventlog_not_searched" in err or out.get("detail_gate") == "eventlog_not_searched"
    # The claim names the EVTX layout, so that is the search demanded.
    assert "Security.evtx" in err and "ez.evtxecmd" in err


def test_clear_case_run_invalidates_export(tmp_path: Path):
    from tools.misc import clear_case_run
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw" * 10)
    register_exported_image(case, raw)
    assert any(e.get("origin") == "export_raw" for e in media_entries(case))
    clear_case_run(str(case), clear_memory=False)
    assert not raw.exists()
    assert not any(e.get("origin") == "export_raw" for e in media_entries(case))


def test_a_read_inside_the_image_opens_it_on_success_only(tmp_path: Path):
    """tsk_resolve_path and tsk_icat open an image when they succeed; a
    "path not found" inside the image is not a failed open, and a failed
    call never undoes an open."""
    case = _case_with_disk(tmp_path)
    analysis = case / "analysis"
    analysis.mkdir()
    raw = analysis / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    args = json.dumps({"image_path": str(raw), "path": "/Windows/System32/config/SAM"})
    assert record_open_from_tool(case, tool_name="tsk_tsk_resolve_path", cmd_or_args=args,
                                 success=False, error="path not found") is None
    assert stage_for_path(case, str(raw)) not in ("opened", "access_failed")
    record_open_from_tool(case, tool_name="tsk.icat", cmd_or_args=args, success=True)
    assert stage_for_path(case, str(raw)) == "opened"
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=args, success=False,
                          error="Cannot determine file system type")
    assert stage_for_path(case, str(raw)) == "opened"


def test_read_openers_switch_off(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ATLAS_ABSENCE_GATE_V2", "0")
    case = _case_with_disk(tmp_path)
    (case / "analysis").mkdir()
    raw = case / "analysis" / "host.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    assert record_open_from_tool(case, tool_name="tsk_resolve_path",
                                 cmd_or_args=json.dumps({"image_path": str(raw)}), success=True) is None
    assert stage_for_path(case, str(raw)) != "opened"


def test_pending_media_are_narrowed_to_the_hosts_a_statement_is_about(tmp_path: Path):
    """An unopened image holds the hosts the Evidence Links give it to (by
    its path, an export by its source, an alias as its host), a host-less
    one every host, and a row whose file and source are gone nobody."""
    from core.evidence_access import pending_media_for_hosts
    case = tmp_path / "case"
    files = {n: case / n for n in ("evidence/CORP-WS01/disk.raw", "evidence/CORP-SRV02/vm.vmdk",
                                   "exports/raw/vm.raw", "evidence/misc/stick7.dd")}
    for f in files.values():
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"\0" * 512)
    (case / ".atlas").mkdir()
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({
        "entries": [{"label": "CORP-WS01", "path": "evidence/CORP-WS01"},
                    {"label": "CORP-SRV02", "path": "evidence/CORP-SRV02"}],
        "aliases": {"WS1": "CORP-WS01"}}), encoding="utf-8")
    row = {"media_role": "disk", "action": "plan_only", "image_type": "raw_or_container"}
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {**row, "path": str(files["evidence/CORP-WS01/disk.raw"])},
        {**row, "path": str(files["exports/raw/vm.raw"]), "status": "exported",
         "source": str(files["evidence/CORP-SRV02/vm.vmdk"])},
        {**row, "path": str(files["evidence/misc/stick7.dd"])},
        {**row, "path": str(case / "evidence/CORP-WS01/gone.raw")},
    ]}), encoding="utf-8")

    def names(*hosts, text=""):
        return sorted(Path(e["path"]).name for e in pending_media_for_hosts(case, hosts, text))

    assert names() == ["disk.raw", "stick7.dd", "vm.raw"]
    assert names("WS1") == names("corp-ws01") == ["disk.raw", "stick7.dd"]
    assert names("CORP-SRV02") == ["stick7.dd", "vm.raw"]
    assert names(text="nothing of the kind is on stick7") == ["stick7.dd"]
    mark_image_opened(case, str(files["evidence/misc/stick7.dd"]), tool="tsk_fsstat")
    assert names("CORP-SRV02") == ["vm.raw"]
    # A statement that names only opened media rests on no pending one.
    assert names(text="nothing of the kind is on stick7") == []
    mark_image_access_failed(case, str(files["exports/raw/vm.raw"]), error="no filesystem", tool="tsk_fsstat")
    assert names("CORP-SRV02") == []

    # An image whose open failed is no pending one; the same scope names it apart.
    def failed(*hosts):
        return sorted(Path(e["path"]).name for e in pending_media_for_hosts(case, hosts, failed=True))

    assert failed("CORP-SRV02") == failed() == ["vm.raw"] and failed("CORP-WS01") == []
    # A source whose own open failed is read through its export once that opens.
    plan = case / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    doc["images"].append({**row, "path": str(files["evidence/CORP-SRV02/vm.vmdk"]), "status": "access_failed"})
    plan.write_text(json.dumps(doc), encoding="utf-8")
    assert failed("CORP-SRV02") == ["vm.raw", "vm.vmdk"]
    mark_image_opened(case, str(files["exports/raw/vm.raw"]), tool="tsk_fls")
    assert failed("CORP-SRV02") == []
    # An image of no host that does not open stands for a host with no image of its own.
    mark_image_access_failed(case, str(files["evidence/misc/stick7.dd"]), error="no filesystem", tool="tsk_fsstat")
    assert failed("CORP-WS01") == failed("CORP-SRV02") == []
    assert failed("CORP-WS09") == failed() == ["stick7.dd"]


def test_an_export_settles_its_own_source_never_a_same_named_image_of_another_host(tmp_path: Path):
    """An export's open settles the source at the source's path and the
    other file of that VMDK pair; a source a tool spelled another way is
    found by its file name only when one entry has that name."""
    case = tmp_path / "case"
    files = {n: case / n for n in (
        "evidence/CORP-WS01/disk.vmdk", "evidence/CORP-WS01/disk-flat.vmdk", "evidence/CORP-WS02/disk.vmdk",
        "evidence/CORP-SRV02/vm.vmdk", "exports/raw/ws01.raw", "exports/raw/ws02.raw", "exports/raw/vm.raw")}
    for f in files.values():
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"\0" * 512)
    (case / ".atlas").mkdir()
    row = {"media_role": "disk", "action": "plan_only", "image_type": "raw_or_container"}

    def export(name, source):
        return {**row, "path": str(files[name]), "status": "exported", "origin": "export_raw", "source": source}

    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        *({**row, "path": str(f)} for n, f in files.items() if n.startswith("evidence/")),
        export("exports/raw/ws01.raw", str(files["evidence/CORP-WS01/disk.vmdk"])),
        export("exports/raw/ws02.raw", "/elsewhere/disk.vmdk"),
        export("exports/raw/vm.raw", "/elsewhere/vm.vmdk"),
    ]}), encoding="utf-8")

    def pending():
        return sorted(Path(e["path"]).relative_to(case).as_posix() for e in pending_media_open(case))

    assert len(pending()) == 7
    mark_image_opened(case, files["exports/raw/ws01.raw"], tool="tsk_fls")
    assert pending() == ["evidence/CORP-SRV02/vm.vmdk", "evidence/CORP-WS02/disk.vmdk",
                         "exports/raw/vm.raw", "exports/raw/ws02.raw"]
    # Two entries are named disk.vmdk: a source known by that name alone settles neither.
    mark_image_opened(case, files["exports/raw/ws02.raw"], tool="tsk_fls")
    assert pending() == ["evidence/CORP-SRV02/vm.vmdk", "evidence/CORP-WS02/disk.vmdk", "exports/raw/vm.raw"]
    mark_image_access_failed(case, files["exports/raw/vm.raw"], error="no filesystem", tool="tsk_fsstat")
    assert pending() == ["evidence/CORP-WS02/disk.vmdk"]


MMLS_TWO = ("DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
            "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
            "002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)\n"
            "003:  000:001   0000206848   0041940991   0041734144   NTFS / exFAT (0x07)\n")
MMLS_ONE = MMLS_TWO.rsplit("\n", 2)[0] + "\n"


def _planned_case(tmp_path: Path, *images: str) -> Path:
    """CASE-A with ``images`` (case-relative or absolute) planned for tsk.mmls."""
    case = tmp_path / "CASE-A"
    for d in ("evidence", ".atlas", "analysis"):
        (case / d).mkdir(parents=True)
    rows = []
    for img in images:
        p = Path(img) if Path(img).is_absolute() else case / img
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"\0" * 512)
        rows.append({"path": str(p), "media_role": "disk", "action": "plan_only",
                     "image_type": "raw_or_container", "recommended_tool": "tsk.mmls"})
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": rows}), encoding="utf-8")
    (case / ".atlas" / "evidence_profile.json").write_text(json.dumps({
        "schema_version": "1.0", "files": [{"path": r["path"], "class": "disk", "size": 512} for r in rows],
        "file_count": len(rows), "counts": {"disk": len(rows)}, "present_classes": ["disk"],
        "absent_classes": [], "samples": {}}), encoding="utf-8")
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}),
                                                             encoding="utf-8")
    return case


def _mmls_trace(case: Path, call_id: int, image: str, text: str) -> None:
    (case / "analysis" / "CASE-A_trace.json").write_text(json.dumps({"case_id": "CASE-A", "entries": [
        {"type": "tool_call", "call_id": call_id, "cmd": "<py>:tsk_tsk_mmls", "args": json.dumps({"image": image}),
         "success": True, "exit_code": 0, "stdout_excerpt": text, "ts": "2031-03-05T09:00:00Z"}]}),
        encoding="utf-8")


def test_a_pending_image_names_the_call_that_records_its_open(tmp_path: Path):
    """Every text that reports a pending medium names the call that records
    its open, computed from the case: tsk_mmls first while no partition table
    was read; fsstat at the one listed start, or at a start of the cited
    answer when several are listed (never the starts as calls); fsstat at
    the stored offset once a filesystem call succeeded there."""
    from core.coverage_ledger import exit_block_reason
    from core.evidence_access import (
        open_call,
        pending_open_line,
        refuse_blocked_missing_evidence,
    )
    from core.mount_plan import note_volume_offset
    case = _planned_case(tmp_path, "evidence/CORP-WS01.raw")
    entry = pending_media_open(case)[0]
    mmls = 'tsk_mmls(image="evidence/CORP-WS01.raw") names its volumes'
    assert open_call(case, entry).startswith(mmls)
    task = "Open the disk image and reconstruct the filesystem"
    for text in (refuse_diskish_answered(case, task), refuse_blocked_missing_evidence(case, task),
                 absence_escape_blocked_by_access(case), pending_open_line(case), exit_block_reason(case)):
        assert mmls in text and "lists them" not in text and "recommended=" not in text, text
    assert pending_open_line(case).startswith("evidence/CORP-WS01.raw (planned): tsk_mmls(")
    # A partition-table read opens nothing, so after one the text moves on.
    _mmls_trace(case, 7, "evidence/CORP-WS01.raw", MMLS_TWO)
    two = open_call(case, entry)
    assert two.startswith('tsk_fsstat(image="evidence/CORP-WS01.raw", offset_sectors=<start of a filesystem volume')
    assert "call 7" in two and "tsk_mmls(" not in two and "offset_sectors=2048" not in two
    _mmls_trace(case, 8, "evidence/CORP-WS01.raw", MMLS_ONE)
    fsstat = 'tsk_fsstat(image="evidence/CORP-WS01.raw", offset_sectors=2048)'
    assert open_call(case, entry) == fsstat
    (case / "analysis" / "CASE-A_trace.json").unlink()
    note_volume_offset(case, str(case / "evidence" / "CORP-WS01.raw"), 2048)
    assert open_call(case, entry) == fsstat
    assert fsstat in refuse_diskish_answered(case, task) and fsstat in exit_block_reason(case)
    # The named call's own arguments record the open; the table read never does.
    record_open_from_tool(case, tool_name="tsk_mmls", cmd_or_args=json.dumps({"image": "evidence/CORP-WS01.raw"}),
                          success=True)
    assert pending_media_open(case)
    record_open_from_tool(case, tool_name="tsk_fsstat",
                          cmd_or_args=json.dumps({"image": "evidence/CORP-WS01.raw", "offset_sectors": 2048}),
                          success=True)
    assert not pending_media_open(case) and refuse_diskish_answered(case, task) is None


def test_the_open_call_is_rendered_from_the_medium_itself(tmp_path: Path):
    """A container's offset is stored under its raw view; a medium outside
    the case keeps its absolute path (a case-relative spelling names no
    file); a gone export names its source and the export step, no call; a
    first step that is no Sleuth Kit call is the tool and the path alone;
    no recommended tool is the Sleuth Kit way."""
    from core.evidence_access import open_call
    from core.mount_plan import note_volume_offset
    from core.raw_views import view_path
    outside = tmp_path / "elsewhere" / "CORP-WS03.raw"
    case = _planned_case(tmp_path, "evidence/CORP-WS02.vmdk", str(outside), "evidence/CORP-WS06.E01",
                         "evidence/CORP-WS07.raw")
    plan = case / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    vmdk, _outside_row, ewf, bare = doc["images"]
    vmdk["container"] = {"format": "vmdk", "chain": [{"path": vmdk["path"]}], "files": {}, "v": 3}
    ewf.update(image_type="ewf", recommended_tool="ewf.mount_full_image")
    bare["recommended_tool"] = None
    doc["images"].append({"path": str(case / "exports" / "raw" / "ws05.raw"), "media_role": "disk",
                          "image_type": "raw_or_container", "status": "exported", "origin": "export_raw",
                          "source": str(case / "evidence" / "CORP-WS05.vmdk"), "recommended_tool": "tsk.mmls"})
    plan.write_text(json.dumps(doc), encoding="utf-8")
    note_volume_offset(case, view_path(case, vmdk), 1_026_048)
    by_name = {Path(e["path"]).name: e for e in pending_media_open(case)}
    assert open_call(case, by_name["CORP-WS02.vmdk"]) == \
        'tsk_fsstat(image="evidence/CORP-WS02.vmdk", offset_sectors=1026048)'
    assert open_call(case, by_name["CORP-WS03.raw"]).startswith(f'tsk_mmls(image="{outside}")')
    assert by_name["ws05.raw"]["access_stage"] == "absent"
    gone = open_call(case, by_name["ws05.raw"])
    assert gone.startswith("exports/raw/ws05.raw is gone from disk")
    assert "evidence/CORP-WS05.vmdk" in gone and "img_vmdk_export_raw" in gone and "tsk_" not in gone
    with patch("tools.sleuthkit.tsk_image_types", return_value=frozenset({"raw"})):
        assert open_call(case, by_name["CORP-WS06.E01"]) == "ewf_mount_full_image on evidence/CORP-WS06.E01"
    assert open_call(case, by_name["CORP-WS07.raw"]).startswith('tsk_mmls(image="evidence/CORP-WS07.raw")')


def _trace(case: Path, *entries: dict) -> None:
    (case / "analysis" / "CASE-A_trace.json").write_text(
        json.dumps({"case_id": "CASE-A", "entries": list(entries)}), encoding="utf-8")


def _tsk(call_id: int, tool: str, args: dict, ok: bool = True, stdout: str = "", stderr: str = "") -> dict:
    return {"type": "tool_call", "call_id": call_id, "cmd": f"<py>:tsk_{tool}", "args": json.dumps(args),
            "success": ok, "exit_code": 0 if ok else 1, "stdout_excerpt": stdout, "stderr": stderr,
            "ts": "2031-03-05T09:00:00Z"}


def _no_fs(call_id: int, image: str, offset: int) -> dict:
    return _tsk(call_id, "tsk_fsstat", {"image": image, "offset_sectors": offset}, ok=False,
                stderr="Cannot determine file system type")


def test_the_open_first_refusal_names_the_read_image_never_a_same_named_one(tmp_path: Path):
    """The read's image is resolved over every planned medium: an opened one
    gets the plain refusal, whatever same-named medium of another host is
    still pending; a label finds a pending medium only for a read that
    resolved to no image."""
    from core.evidence_access import open_first
    lead = "is not opened yet; the open is the analyst's call, not a work item: tsk_mmls("
    for opened, pending in (("CORP-WS01", "CORP-WS02"), ("CORP-WS02", "CORP-WS01")):
        case = _planned_case(tmp_path / opened, "evidence/CORP-WS01/disk.raw", "evidence/CORP-WS02/disk.raw")
        mark_image_opened(case, f"evidence/{opened}/disk.raw", tool="tsk_fls")
        assert open_first(case, f"evidence/{opened}/disk.raw", f"{opened} disk.raw") == ""
        assert open_first(case, f"evidence/{pending}/disk.raw", "").startswith(f"evidence/{pending}/disk.raw {lead}")
        assert open_first(case, "", f"{pending} disk.raw").startswith(f"evidence/{pending}/disk.raw {lead}")


def test_a_failed_open_moves_the_text_past_the_start_that_failed(tmp_path: Path):
    """A listed start a filesystem read failed at is done with: the one
    other start is the call; with several left the cite form names the
    failed start as not to try; with none left there is no call, and the
    refusal limits the part citing the failed calls instead of asking for
    the call that failed."""
    from core.evidence_access import open_call, open_it, refuse_absent_from_unopened
    case = _planned_case(tmp_path, "evidence/CORP-WS03.raw")
    img = "evidence/CORP-WS03.raw"
    three = MMLS_TWO + "004:  000:002   0041940992   0083881983   0041940992   NTFS / exFAT (0x07)\n"
    entry = media_entries(case)[0]
    _trace(case, _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_TWO), _no_fs(4, img, 2048))
    assert open_call(case, entry) == 'tsk_fsstat(image="evidence/CORP-WS03.raw", offset_sectors=206848)'
    _trace(case, _tsk(3, "tsk_mmls", {"image": img}, stdout=three), _no_fs(4, img, 2048))
    assert open_call(case, entry).endswith("partition table read of call 3, not 2048 (a read there failed)>)")
    # A read that timed out says nothing about its start: the start stays.
    _trace(case, _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_TWO), {**_no_fs(4, img, 2048), "timed_out": True})
    assert open_call(case, entry).endswith("partition table read of call 3>)")
    _trace(case, _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_TWO), _no_fs(4, img, 2048), _no_fs(5, img, 206848))
    record_open_from_tool(case, tool_name="tsk_fsstat", success=False, error="Cannot determine file system type",
                          cmd_or_args=json.dumps({"image": img, "offset_sectors": 206848}))
    entry = media_entries(case)[0]
    assert entry["access_stage"] == "access_failed"
    none = open_call(case, entry)
    assert none.startswith("no volume of evidence/CORP-WS03.raw is left to open") and "(calls 4, 5)" in none
    assert "tsk_" not in none and open_it(case, entry) == none
    refused = refuse_absent_from_unopened(case, ("CORP-WS03",))
    assert refused.startswith("'evidence/CORP-WS03.raw' did not open (access_stage=access_failed: Cannot determine")
    assert "Open it" not in refused and "tsk_" not in refused and refused.endswith("(calls 4, 5); limit the part as "
                                                                                 "unreadable, naming the image and "
                                                                                 "citing those calls.")
    # One failed start of one listed: the same, with the one call.
    _trace(case, _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_ONE), _no_fs(4, img, 2048))
    assert "(call 4)" in open_call(case, entry)


def test_a_first_step_that_is_no_sleuth_kit_call_yields_to_the_state(tmp_path: Path):
    """An Expert Witness image the Sleuth Kit reads as it is (a mounted raw
    device, a build that lists ewf) takes the Sleuth Kit step, with the
    offset stored under its device; a disk container whose raw export is
    written is read through the export, never sent to its chain check
    again."""
    from core.evidence_access import open_call, pending_open_line
    from core.mount_plan import note_volume_offset
    case = _planned_case(tmp_path, "evidence/CORP-WS04.E01", "evidence/CORP-WS06.vmdk")
    plan = case / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    ewf, vmdk = doc["images"]
    ewf.update(image_type="ewf", recommended_tool="ewf.mount_full_image")
    vmdk.update(image_type="vmdk", recommended_tool="img.vmdk_chain_info")
    plan.write_text(json.dumps(doc), encoding="utf-8")

    def by(name):
        return next(e for e in pending_media_open(case) if Path(e["path"]).name == name)

    e01 = 'image="evidence/CORP-WS04.E01"'
    with patch("tools.sleuthkit.tsk_image_types", return_value=frozenset({"raw"})):
        assert open_call(case, by("CORP-WS04.E01")) == "ewf_mount_full_image on evidence/CORP-WS04.E01"
        dev = case / "mnt" / "CORP-WS04" / "ewf" / "ewf1"
        dev.parent.mkdir(parents=True)
        dev.write_bytes(b"\0" * 512)
        assert open_call(case, by("CORP-WS04.E01")).startswith(f"tsk_mmls({e01}) names its volumes")
        note_volume_offset(case, str(dev), 2048)
        assert open_call(case, by("CORP-WS04.E01")) == f"tsk_fsstat({e01}, offset_sectors=2048)"
        dev.unlink()
        assert open_call(case, by("CORP-WS04.E01")) == "ewf_mount_full_image on evidence/CORP-WS04.E01"
    with patch("tools.sleuthkit.tsk_image_types", return_value=frozenset({"raw", "ewf"})):
        assert open_call(case, by("CORP-WS04.E01")).startswith(f"tsk_mmls({e01}) names its volumes")
    assert open_call(case, by("CORP-WS06.vmdk")) == "img_vmdk_chain_info on evidence/CORP-WS06.vmdk"
    raw = case / "exports" / "raw" / "CORP-WS06.raw"
    raw.parent.mkdir(parents=True)
    raw.write_bytes(b"\0" * 512)
    doc["images"].append({"path": str(raw), "media_role": "disk", "image_type": "raw_or_container",
                          "status": "exported", "origin": "export_raw", "source": vmdk["path"],
                          "recommended_tool": "tsk.mmls"})
    plan.write_text(json.dumps(doc), encoding="utf-8")
    assert open_call(case, by("CORP-WS06.vmdk")).startswith(
        'read through its raw export exports/raw/CORP-WS06.raw: tsk_mmls(image="exports/raw/CORP-WS06.raw")')
    assert "img_vmdk_chain_info" not in pending_open_line(case)
    record_open_from_tool(case, tool_name="tsk_fsstat", success=True,
                          cmd_or_args=json.dumps({"image": "exports/raw/CORP-WS06.raw", "offset_sectors": 2048}))
    assert "CORP-WS06" not in pending_open_line(case)


def test_a_table_answer_without_rows_moves_the_text_on(tmp_path: Path):
    """A partition-table read that found no volume system: fsstat on the
    image, no offset; a listing cut before its rows: the cite form; a
    volume-system name alone: the table is still to be read; a table the
    intake alone read: tsk_mmls first, since the analyst never saw it."""
    from core.evidence_access import open_call
    from tools.sleuthkit import NO_VOLUME_SYSTEM
    case = _planned_case(tmp_path, "evidence/CORP-WS07-vol.dd")
    img = "evidence/CORP-WS07-vol.dd"
    entry = media_entries(case)[0]
    _trace(case, _tsk(5, "tsk_mmls", {"image": img},
                      stdout=f"{NO_VOLUME_SYSTEM}, and a NTFS filesystem opens at sector 0 (fsstat, call 6)."))
    assert open_call(case, entry) == 'tsk_fsstat(image="evidence/CORP-WS07-vol.dd")'
    _trace(case, _tsk(5, "tsk_mmls", {"image": img}, stdout=MMLS_TWO.split("\n\n")[0]))
    assert open_call(case, entry).endswith("listed by the partition table read of call 5>)")
    _trace(case, _tsk(5, "tsk_mmstat", {"image": img}, stdout="dos"))
    assert open_call(case, entry).startswith('tsk_mmls(image="evidence/CORP-WS07-vol.dd") names its volumes')
    _trace(case, {"type": "tool_call", "cmd": f"mmls {case / img}", "success": True, "exit_code": 0,
                  "stdout_excerpt": MMLS_TWO, "intake": True, "ts": "2031-03-05T08:00:00Z"})
    assert open_call(case, entry).startswith('tsk_mmls(image="evidence/CORP-WS07-vol.dd") names its volumes')



def test_a_table_that_lists_no_volume_sends_the_read_to_the_first_sector(tmp_path: Path):
    """A partition table whose rows list no filesystem volume (meta and
    unallocated rows alone) leaves the image's first sector: fsstat with no
    offset. After a failed read there no call is left, the text cites that
    read, and the refusal says once to limit the part. The limit it asks
    for is one the gate records: unreadable on the failed read (the table
    read succeeded and is a listing, so it backs neither unreadable nor
    examined)."""
    from core.evidence_access import open_call, open_it, refuse_absent_from_unopened
    from core.investigation_tasks import _limitation_refusal
    img = "evidence/CORP-USB01.raw"
    case = _planned_case(tmp_path, img)
    table = _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_TWO.split("002:")[0])
    _trace(case, table)
    entry = media_entries(case)[0]
    assert open_call(case, entry) == f'tsk_fsstat(image="{img}")'
    fail = _no_fs(4, img, 0)
    _trace(case, table, fail)
    none = open_call(case, entry)
    assert none == (f"no volume of {img} is left to open: its partition table lists no filesystem volume and a "
                    "filesystem read at its first sector failed (call 4); limit the part as unreadable, naming "
                    "the image and citing that call")
    assert open_it(case, entry) == none
    never = refuse_absent_from_unopened(case, ("CORP-USB01",))
    assert never.startswith(f"'{img}' was never opened") and never.endswith("citing that call.")
    assert never.count("limit the part") == 1 and "Open it" not in never and "tsk_" not in never
    record_open_from_tool(case, tool_name="tsk_fsstat", success=False, error="Cannot determine file system type",
                          cmd_or_args=json.dumps({"image": img}))
    failed = refuse_absent_from_unopened(case, ("CORP-USB01",))
    assert failed.startswith(f"'{img}' did not open") and failed.endswith("citing that call.")
    part, why = {"id": "p1", "host": "CORP-USB01"}, f"{img}: no filesystem volume opens on the image"
    by_call = {3: table, 4: fail}
    assert _limitation_refusal(case, part, "unreadable", why, [4], by_call=by_call) is None
    assert _limitation_refusal(case, part, "unreadable", why, [3], by_call=by_call)
    assert _limitation_refusal(case, part, "examined", why, [3], by_call=by_call)


def test_no_volume_system_and_a_failed_first_sector_open_leave_no_call(tmp_path: Path):
    """A table answer that found no volume system leaves the first sector,
    as a table that lists no volume does: after a failed filesystem open
    there no call is left and the text cites that open. A whole-image read
    that opens no filesystem (a scan) names no offset, so it neither fails
    nor reopens the first sector."""
    from core.evidence_access import open_call, refuse_absent_from_unopened
    from core.investigation_tasks import _limitation_refusal
    from tools.sleuthkit import NO_VOLUME_SYSTEM
    img = "evidence/CORP-USB02.raw"
    case = _planned_case(tmp_path, img)
    nvs = _tsk(3, "tsk_mmls", {"image": img}, stdout=NO_VOLUME_SYSTEM)
    empty = _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_TWO.split("002:")[0])
    fail = {**_no_fs(4, img, 0), "args": json.dumps({"image": img})}

    def scan(ok: bool) -> dict:
        return {**_tsk(5, "x", {"image": img}, ok=ok), "cmd": "<py>:yara_scan"}

    entry = media_entries(case)[0]
    for table in (nvs, empty):
        _trace(case, table, scan(False))
        assert open_call(case, entry) == f'tsk_fsstat(image="{img}")'
    _trace(case, empty, fail, scan(True))
    assert open_call(case, entry).startswith(f"no volume of {img} is left to open: its partition table lists no")
    for extra in ((), (scan(True),)):
        _trace(case, nvs, fail, *extra)
        assert open_call(case, entry) == (
            f"no volume of {img} is left to open: no volume system is found on it and a filesystem read at its "
            "first sector failed (call 4); limit the part as unreadable, naming the image and citing that call")
    never = refuse_absent_from_unopened(case, ("CORP-USB02",))
    assert never.endswith("citing that call.") and never.count("limit the part") == 1
    assert "Open it" not in never and "tsk_" not in never
    part, why = {"id": "p1", "host": "CORP-USB02"}, f"{img}: no filesystem opens on the image"
    assert _limitation_refusal(case, part, "unreadable", why, [4], by_call={3: nvs, 4: fail}) is None


def test_a_file_read_that_succeeded_at_a_start_keeps_the_start(tmp_path: Path, monkeypatch):
    """A start is done with only when a filesystem open failed there and no
    call through a filesystem succeeded there: a file read inside the image
    (icat, resolve_path) opens it, with the switch on or off (the switch
    decides what the plan records, not what the call did), so the step is
    the open at that start, never an unreadable limit. A failed file read
    is no failed open: the start stays."""
    from core.evidence_access import open_call
    img = "evidence/CORP-WS04.raw"
    case = _planned_case(tmp_path, img)
    entry = media_entries(case)[0]
    table = _tsk(3, "tsk_mmls", {"image": img}, stdout=MMLS_ONE)
    at = f'tsk_fsstat(image="{img}", offset_sectors=2048)'
    for switch in ("1", "0"):
        monkeypatch.setenv("ATLAS_ABSENCE_GATE_V2", switch)
        for tool in ("icat", "resolve_path"):
            _trace(case, table, _no_fs(4, img, 2048), _tsk(5, tool, {"image": img, "offset_sectors": 2048}))
            assert open_call(case, entry) == at, (switch, tool)
        _trace(case, table, _tsk(4, "icat", {"image": img, "offset_sectors": 2048}, ok=False, stderr="not found"))
        assert open_call(case, entry) == at, switch
        _trace(case, table, _no_fs(4, img, 2048))
        assert open_call(case, entry).startswith(f"no volume of {img} is left to open"), switch


def test_every_frame_reads_with_every_form(tmp_path: Path):
    """Each text that carries the open step reads with each form: "Open it:"
    stands only before a call, a Sleuth Kit call carries the namespace to
    load, no verb is doubled, and the open-first refusal states the step
    after its prefix."""
    from core.evidence_access import (
        media_hosts,
        open_first,
        pending_open_line,
        refuse_absent_from_unopened,
    )
    task = "Open the disk image and reconstruct the filesystem"
    case = _planned_case(tmp_path, "evidence/CORP-WS08.raw", "evidence/CORP-WS09.vmdk")
    plan = case / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    gone = str(case / "exports" / "raw" / "CORP-WS09.raw")
    doc["images"][1].update(image_type="vmdk", recommended_tool="img.vmdk_chain_info")
    doc["images"].append({"path": gone, "media_role": "disk", "image_type": "raw_or_container",
                          "status": "exported", "origin": "export_raw", "source": doc["images"][1]["path"],
                          "recommended_tool": "tsk.mmls"})
    plan.write_text(json.dumps(doc), encoding="utf-8")
    frames = {"blocked": refuse_blocked_missing_evidence(case, task), "answered": refuse_diskish_answered(case, task),
              "escape": absence_escape_blocked_by_access(case), "line": pending_open_line(case),
              "first": open_first(case, "evidence/CORP-WS08.raw", ""),
              "first_gone": open_first(case, "exports/raw/CORP-WS09.raw", ""),
              # the images are linked to no host, so each stands for any: the scope is the vmdk and its export
              "absent": refuse_absent_from_unopened(case, (), media=[m for m in media_hosts(case)
                                                                     if "CORP-WS09" in str(m.get("path"))])}
    for name, text in frames.items():
        assert text and "records the open records" not in text and "records its open" not in text, (name, text)
        assert "Open it: " not in text.split("gone from disk")[0] or "Open it: tsk_" in text, (name, text)
    assert frames["blocked"].count("Open it: ") == 1 and "(load the tsk namespace if it is not loaded) —" in frames["blocked"]
    assert frames["first"].startswith("evidence/CORP-WS08.raw is not opened yet; the open is the analyst's call, "
                                      'not a work item: tsk_mmls(image="evidence/CORP-WS08.raw")')
    assert frames["first_gone"].startswith("exports/raw/CORP-WS09.raw is not opened yet: exports/raw/CORP-WS09.raw "
                                           "is gone from disk (no call opens it); it was the raw export of "
                                           "evidence/CORP-WS09.vmdk: img_vmdk_export_raw on the source writes it again")
    assert frames["absent"].startswith("'evidence/CORP-WS09.vmdk' was never opened (access_stage=planned)")
    assert "Open it" not in frames["absent"] and "read through its raw export exports/raw/CORP-WS09.raw: " \
        "exports/raw/CORP-WS09.raw is gone from disk" in frames["absent"]
    assert frames["absent"].endswith("writes it again; until it is opened, limit the part as unreadable: name the "
                                     "image in the reason. A part about one host is limited there by naming the "
                                     "host in the reason.")


def test_held_image_clause_names_the_image_its_stage_and_the_rest(tmp_path: Path):
    """The clause a refusal of an absence states for the images it waits
    on: never opened with its stage, or a failed open with its error, then
    the rest by count and name; the limitation's refusal is built from it."""
    from core.evidence_access import held_image_clause, media_hosts, refuse_absent_from_unopened
    names = [f"evidence/CORP-WS0{i}.raw" for i in range(1, 7)]
    case = _planned_case(tmp_path, *names)
    held = media_hosts(case)
    assert held_image_clause(case, held[:1], never=True) == f"'{names[0]}' was never opened (access_stage=planned)"
    assert held_image_clause(case, held, never=True) == (
        f"'{names[0]}' was never opened (access_stage=planned) and 5 more ({', '.join(names[1:4])}, ...)")
    failed = [{**held[0], "access_stage": "access_failed", "access_error": "Cannot determine\nfile system type"}]
    assert held_image_clause(case, failed, never=False) == (
        f"'{names[0]}' did not open (access_stage=access_failed: Cannot determine file system type)")
    assert held_image_clause(case, failed, never=True) == f"'{names[0]}' was never opened (access_stage=access_failed)"
    assert refuse_absent_from_unopened(case, ()).startswith(held_image_clause(case, held, never=True)
                                                            + ", so what it holds is unknown and no source")


def test_held_image_clause_carries_the_failed_intake_listing(tmp_path: Path, monkeypatch):
    from core.evidence_access import held_image_clause, media_hosts
    case = _planned_case(tmp_path, "evidence/CORP-WS01.raw")
    monkeypatch.setattr("core.contents_index.failed_images",
                        lambda root: [("evidence/CORP-WS01.raw", "mmls found no  partition table; " + "x" * 300)])
    clause = held_image_clause(case, media_hosts(case), never=True)
    assert clause.startswith("'evidence/CORP-WS01.raw' was never opened (access_stage=planned; the intake listing "
                             "failed: mmls found no partition table; x")
    assert clause.endswith("; " + "x" * 169 + ")")

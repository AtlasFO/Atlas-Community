"""A raw image is judged by its first sectors and by the kind the analyst
declared, not by its name: a memory format is memory wherever it lies, a
user-mode minidump is a file, a partition table or a boot block is a disk,
and a raw image with no signature at all may be either, so both tool
families stay open on it. A raw-suffixed file inside a collected file system
(a volume root or a top-level OS folder below evidence/) is a file."""
import json
import os
import time

import pytest

from core.artifact_kind import head_signature
from core.evidence_profile import (
    _profile_is_stale, build_evidence_profile, classify_path, ensure_evidence_profile,
    path_classes,
)


def _mbr() -> bytes:
    head = bytearray(4096)
    head[446] = 0x80          # bootable
    head[446 + 4] = 0x07      # NTFS / exFAT partition type
    head[510:512] = b"\x55\xaa"
    return bytes(head)


def _ntfs_vbr() -> bytes:
    head = bytearray(4096)
    head[0:3] = b"\xeb\x52\x90"
    head[3:11] = b"NTFS    "
    head[11:13] = (512).to_bytes(2, "little")     # bytes per sector
    head[13] = 8                                  # sectors per cluster
    head[40:48] = (409600).to_bytes(8, "little")  # total sectors
    head[510:512] = b"\x55\xaa"
    return bytes(head)


def _with(prefix: bytes, size: int = 4096) -> bytes:
    return prefix + b"\x00" * (size - len(prefix))


def _elf(e_type: int) -> bytes:
    head = bytearray(64)
    head[:4] = b"\x7fELF"
    head[4], head[5] = 2, 1   # 64-bit, little-endian
    head[16:18] = e_type.to_bytes(2, "little")
    return _with(bytes(head))


def _ext(block_exponent: int) -> bytes:
    head = bytearray(4096)
    head[1048:1052] = block_exponent.to_bytes(4, "little")
    head[1080:1082] = b"\x53\xef"
    return bytes(head)


@pytest.mark.parametrize("data, expect", [
    (_mbr(), "disk"),
    (_with(b"PAGEDU64"), "memory"),
    (_with(b"PAGEDUMP"), "memory"),
    (_with(b"EMiL"), "memory"),
    (_with(b"hibr"), "memory"),
    (_elf(4), "memory"),
    (_elf(2), ""),
    (_with(b"MDMP"), "minidump"),
    (_ext(2), "disk"),
    (_ext(40), ""),
    (_with(b"vhdxfile"), "disk"),
    (b"\x00" * 4096, ""),
])
def test_the_head_of_a_file_says_what_it_holds(tmp_path, data, expect):
    p = tmp_path / "CORP-WS01.raw"
    p.write_bytes(data)
    assert head_signature(p) == expect


def test_a_fixed_vhd_is_known_by_its_footer(tmp_path):
    p = tmp_path / "CORP-DC01.img"
    p.write_bytes(b"\x00" * 8192 + b"conectix" + b"\x00" * 504)
    assert head_signature(p) == "disk"


def _case(tmp_path, files: dict[str, bytes], links: str = ""):
    case = tmp_path / "CASE-A"
    for rel, data in files.items():
        p = case / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (case / ".atlas").mkdir(parents=True, exist_ok=True)
    if links:
        (case / "CASE.md").write_text("# CASE-A\n\n## Evidence Links\n\n"
                                      "| Label | Kind | Path | Notes |\n"
                                      "|-------|------|------|-------|\n" + links,
                                      encoding="utf-8")
    return case


def test_a_raw_image_with_no_signature_opens_both_tool_families(tmp_path):
    from core.evidence_inventory_gate import build_processing_assessment
    from tools.evidence_compat import check_tool_against_profile
    case = _case(tmp_path, {"evidence/CORP-WS01-memory.img": b"\x00" * 8192})
    p = case / "evidence" / "CORP-WS01-memory.img"
    assert path_classes(p) == ("disk", "memory") and classify_path(p) == "disk"
    profile = build_evidence_profile(case)
    assert {"disk", "memory"} <= set(profile["present_classes"])
    assert profile["ambiguous"] == ["evidence/CORP-WS01-memory.img"]
    assert check_tool_against_profile("vol_windows_pslist", profile) is None
    assert check_tool_against_profile("tsk_fls", profile) is None
    a = build_processing_assessment(
        present=profile["present_classes"], absent=profile["absent_classes"],
        counts=profile["counts"], high_value_parsed=[], samples_by_class=profile["samples"],
        ambiguous=profile["ambiguous"])
    assert not any(x["class"] == "memory" for x in a["skip"])
    memory = next(x for x in a["needs_processing"] if x["class"] == "memory")
    assert "no recognised disk or memory signature" in memory["reason"]
    assert "CORP-WS01-memory.img" in memory["reason"]


def test_signatures_settle_disk_memory_and_minidump(tmp_path):
    case = _case(tmp_path, {
        "evidence/CORP-DC01.img": _mbr(),
        "evidence/CORP-WS02/memory/ram.raw": _with(b"PAGEDU64"),
        "evidence/CORP-WS03/C/Windows/MEMORY.DMP": _with(b"PAGEDU64"),
        "evidence/CORP-WS04/C/Windows/MEMORY.DMP": b"x" * 64,
        "evidence/CORP-WS05/C/hiberfil.sys": _with(b"hibr"),
        "evidence/CORP-WS06/C/ProgramData/Microsoft/Windows/WER/app.dmp": _with(b"MDMP"),
        "evidence/CORP-WS07/C/ProgramData/Microsoft/Windows Defender/Support/a.bin": _with(b"PAGEDU64"),
    })
    ev = case / "evidence"
    assert path_classes(ev / "CORP-DC01.img") == ("disk",)
    assert classify_path(ev / "CORP-WS02/memory/ram.raw") == "memory"
    assert classify_path(ev / "CORP-WS03/C/Windows/MEMORY.DMP") == "memory"
    assert classify_path(ev / "CORP-WS04/C/Windows/MEMORY.DMP") == "file"
    assert classify_path(ev / "CORP-WS05/C/hiberfil.sys") == "memory"
    assert classify_path(ev / "CORP-WS06/C/ProgramData/Microsoft/Windows/WER/app.dmp") == "file"
    # Program data in a collected tree is never read as an image.
    assert classify_path(ev / "CORP-WS07/C/ProgramData/Microsoft/Windows Defender/Support/a.bin") == "file"


def test_a_header_less_capture_is_an_image_at_any_depth_outside_a_collected_tree(tmp_path):
    from tools.evidence_compat import check_tool_against_profile
    case = _case(tmp_path / "home" / "tmp", {   # the case's own location is not read
        "evidence/CORP-WS01/memory/capture.raw": b"\x00" * 8192,
        "evidence/CASE-A/CORP-WS02/ram/capture.img": b"\x00" * 8192,
    })
    ev = case / "evidence"
    assert path_classes(ev / "CORP-WS01/memory/capture.raw") == ("disk", "memory")
    assert path_classes(ev / "CASE-A/CORP-WS02/ram/capture.img") == ("disk", "memory")
    profile = build_evidence_profile(case)
    assert "memory" in profile["present_classes"]
    assert check_tool_against_profile("vol_windows_pslist", profile) is None


@pytest.mark.parametrize("rel", [
    "evidence/CORP-WS03/C/Users/jane.doe/AppData/Local/cache/data.bin",
    "evidence/CORP-WS04/usr/lib/firmware/blob.bin",
    "evidence/CORP-WS05/boot/initrd.img",
    "evidence/CORP-WS03/root/tmp/x.bin",
    "evidence/CORP-WS03/C/PerfLogs/x.bin",
    "evidence/CORP-WS03/D/share/x.bin",
    "evidence/CORP-WS03/C%3A/Temp/x.bin",
    "evidence/CORP-WS03/[root]/tmp/x.bin",
    "evidence/CORP-WS01/uploads/ntfs/%5C%5C.%5CC%3A/Temp/x.bin",
    "evidence/CORP-WS06/WINNT/Temp/x.bin",
])
def test_a_header_less_raw_file_inside_a_collected_tree_is_a_file(tmp_path, rel):
    case = _case(tmp_path, {rel: b"\x00" * 8192})
    assert path_classes(case / rel) == ("file",)


def test_a_disk_signature_outranks_a_folder_named_like_an_os_root(tmp_path):
    from core.mount_plan import build_mount_plan
    from tools.evidence_compat import check_tool_against_profile
    images = {
        "evidence/media/usb01.img": _mbr(),
        "evidence/volumes/CORP-FS01-vol1.raw": _ntfs_vbr(),
        "evidence/CORP-WS01/media/usb02.img": _mbr(),
        "evidence/CORP-WS04/var/lib/guests/guest01.img": _mbr(),
    }
    case = _case(tmp_path, images)
    for rel in images:
        assert path_classes(case / rel) == ("disk",), rel
    profile = build_evidence_profile(case)
    assert profile["present_classes"] == ["disk"]
    assert check_tool_against_profile(
        "tsk_fls", profile, args={"image_path": "evidence/media/usb01.img"}, case_dir=case) is None
    plan = build_mount_plan(case, persist=False, auto_mount=False)
    assert {"usb01.img", "CORP-FS01-vol1.raw", "usb02.img"} <= {i["basename"] for i in plan["images"]}


@pytest.mark.parametrize("rel", [
    "evidence/tmp/ram.raw",
    "evidence/users/jane.doe-laptop.raw",
    "evidence/media/card01.img",
    "evidence/a/capture.raw",
])
def test_the_one_folder_below_evidence_holding_a_capture_is_not_read_as_a_tree(tmp_path, rel):
    case = _case(tmp_path, {rel: b"\x00" * 8192})
    assert path_classes(case / rel) == ("disk", "memory")


def test_a_bare_letter_is_a_volume_part_only_below_the_intake_folder(tmp_path):
    from core.mount_plan import build_mount_plan
    from tools.evidence_compat import check_tool_against_profile
    case = _case(tmp_path, {"evidence/E/E.raw": _mbr()})
    assert path_classes(case / "evidence/E/E.raw") == ("disk",)
    profile = build_evidence_profile(case)
    assert profile["present_classes"] == ["disk"]
    assert check_tool_against_profile(
        "tsk_fls", profile, args={"image_path": "evidence/E/E.raw"}, case_dir=case) is None
    plan = build_mount_plan(case, persist=False, auto_mount=False)
    assert "E.raw" in {i["basename"] for i in plan["images"]}
    # Below the intake folder the letter is a volume root, and a shaped part
    # is one wherever it lies: there a disk header does not make an image.
    tree = _case(tmp_path / "tree", {
        "evidence/CORP-WS01/E/usb.img": _mbr(),
        "evidence/C%3A/x.img": _mbr(),
        "evidence/[root]/swap.img": b"\x00" * 8192,
    })
    for rel in ("CORP-WS01/E/usb.img", "C%3A/x.img", "[root]/swap.img"):
        assert path_classes(tree / "evidence" / rel) == ("file",), rel


def test_the_noise_folders_are_read_below_evidence_only(tmp_path):
    case = _case(tmp_path / "home" / "support" / "cases", {
        "evidence/CORP-WS02.raw": _with(b"PAGEDU64"),
        "evidence/CORP-WS01/memory/capture.raw": b"\x00" * 8192,
        "evidence/CORP-WS07/C/ProgramData/Microsoft/Windows Defender/Support/a.bin": _with(b"PAGEDU64"),
    })
    ev = case / "evidence"
    assert path_classes(ev / "CORP-WS02.raw") == ("memory",)
    assert path_classes(ev / "CORP-WS01/memory/capture.raw") == ("disk", "memory")
    assert path_classes(ev / "CORP-WS07/C/ProgramData/Microsoft/Windows Defender/Support/a.bin") == ("file",)


def test_inside_a_tree_a_memory_header_wins_and_a_disk_header_does_not(tmp_path):
    case = _case(tmp_path, {
        "evidence/CORP-WS06/C/Users/jane.doe/Desktop/ram.raw": _with(b"PAGEDU64"),
        "evidence/CORP-WS06/C/Users/jane.doe/Downloads/disk.img": _mbr(),
    })
    ev = case / "evidence"
    assert path_classes(ev / "CORP-WS06/C/Users/jane.doe/Desktop/ram.raw") == ("memory",)
    assert path_classes(ev / "CORP-WS06/C/Users/jane.doe/Downloads/disk.img") == ("file",)


def test_a_raw_file_with_no_evidence_part_is_a_file(tmp_path):
    p = tmp_path / "CASE-A" / "mnt" / "corp-ws01" / "fs" / "x.raw"
    p.parent.mkdir(parents=True)
    p.write_bytes(b"\x00" * 8192)
    assert path_classes(p) == ("file",)


def test_a_bare_file_name_in_a_links_row_declares_its_kind(tmp_path):
    from core.evidence_profile import declared_kinds
    case = _case(tmp_path, {"evidence/CORP-WS01.img": b"\x00" * 8192},
                 links="| CORP-WS01 | memory | CORP-WS01.img | RAM capture |\n")
    assert declared_kinds(case) == {"evidence/CORP-WS01.img": "memory"}
    profile = build_evidence_profile(case)
    assert {f["path"]: f["class"] for f in profile["files"]} == {"evidence/CORP-WS01.img": "memory"}
    assert profile["ambiguous"] == []


def test_a_declared_kind_wins_and_a_folder_row_declares_nothing(tmp_path):
    case = _case(tmp_path, {"evidence/CORP-WS01.img": _mbr(),
                            "evidence/CORP-WS02.img": _mbr()},
                 links="| CORP-WS01 | memory | evidence/CORP-WS01.img | RAM capture |\n"
                       "| exports | tabular | evidence/ | case-root exports |\n")
    profile = build_evidence_profile(case)
    classes = {f["path"]: f["class"] for f in profile["files"]}
    assert classes == {"evidence/CORP-WS01.img": "memory", "evidence/CORP-WS02.img": "disk"}


def test_an_edit_of_the_brief_makes_the_profile_stale(tmp_path):
    case = _case(tmp_path, {"evidence/CORP-WS01.img": _mbr()},
                 links="| CORP-WS01 | disk | evidence/CORP-WS01.img | |\n")
    profile = ensure_evidence_profile(case, refresh=True)
    assert not _profile_is_stale(case, profile)
    later = time.time() + 5
    os.utime(case / "CASE.md", (later, later))
    assert _profile_is_stale(case, profile)
    old = dict(profile, schema_version="1.0")
    os.utime(case / "CASE.md", (0, 0))
    assert _profile_is_stale(case, old)


def test_a_memory_image_stays_out_of_the_disk_access_plan(tmp_path):
    from core.mount_plan import build_mount_plan
    case = _case(tmp_path, {"evidence/CORP-WS01.raw": _with(b"PAGEDU64")})
    ensure_evidence_profile(case, refresh=True)
    assert build_mount_plan(case, persist=True, auto_mount=False)["images"] == []
    unread = _case(tmp_path / "other", {"evidence/CORP-WS02.raw": b"\x00" * 4096})
    ensure_evidence_profile(unread, refresh=True)
    plan = build_mount_plan(unread, persist=True, auto_mount=False)
    assert [i["basename"] for i in plan["images"]] == ["CORP-WS02.raw"]
    assert json.loads(json.dumps(plan))  # the plan stays serialisable


# ── a tool's reading settles the kind ────────────────────────────────────

def _ambiguous_case(tmp_path, links: str = "", name: str = "CORP-WS01.img"):
    """A header-less raw file under evidence/, its profile memoised and its
    access-plan entry written (both tool families open on it)."""
    from core.mount_plan import build_mount_plan
    case = _case(tmp_path, {f"evidence/{name}": b"\x00" * 8192}, links=links)
    ensure_evidence_profile(case, refresh=True)
    build_mount_plan(case, persist=True, auto_mount=False)
    return case


def _plan_names(case) -> list[str]:
    from core.mount_plan import load_mount_plan
    return [i["basename"] for i in load_mount_plan(case)["images"]]


def _vol_ok() -> str:
    """A plugin's JSON rendering with one row."""
    rows = '\n[\n  {\n    "PID": 4,\n    "ImageFileName": "System"\n  }\n]\n'
    return json.dumps({"success": True, "stdout": rows, "_atlas_call_id": 7})


def test_a_memory_tool_reading_settles_the_file_as_memory_and_the_plan_lets_it_go(tmp_path):
    from core.evidence_profile import settle_kind_from_tool, settled_kinds
    from core.mount_plan import mark_image_access_failed
    case = _ambiguous_case(tmp_path)
    assert _plan_names(case) == ["CORP-WS01.img"]
    # The disk tool failed first: access_failed stands on the plan.
    mark_image_access_failed(case, case / "evidence" / "CORP-WS01.img", error="no filesystem", tool="tsk_fls")
    assert settle_kind_from_tool(case, "vol_pslist", json.dumps({"image": "evidence/CORP-WS01.img"}), _vol_ok())
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "memory"}
    # The memo hands back the rebuilt profile: one class, nothing ambiguous.
    profile = ensure_evidence_profile(case)
    assert {f["path"]: f["class"] for f in profile["files"]} == {"evidence/CORP-WS01.img": "memory"}
    assert profile["ambiguous"] == [] and "disk" not in profile["present_classes"]
    assert _plan_names(case) == []
    # A rebuild of the plan does not bring the entry back.
    from core.mount_plan import build_mount_plan
    assert build_mount_plan(case, persist=True, auto_mount=False)["images"] == []
    # The first proof wins: a disk open after it changes nothing.
    from core.evidence_profile import settle_kind
    assert settle_kind(case, "evidence/CORP-WS01.img", "disk", tool="tsk_fls") is False
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "memory"}
    # The reading that disagreed is kept on the row, the first one only.
    from core.evidence_profile import kinds_path
    settle_kind(case, "evidence/CORP-WS01.img", "disk", tool="tsk_fsstat")
    row = json.loads(kinds_path(case).read_text(encoding="utf-8"))["evidence/CORP-WS01.img"]
    assert (row["class"], row["tool"]) == ("memory", "vol_pslist")
    assert (row["contradicted_by"]["class"], row["contradicted_by"]["tool"]) == ("disk", "tsk_fls")
    # A second reading of the settled class is no contradiction.
    assert settle_kind(case, "evidence/CORP-WS01.img", "memory", tool="vol_psscan") is False
    assert json.loads(kinds_path(case).read_text(encoding="utf-8"))["evidence/CORP-WS01.img"] == row


@pytest.mark.parametrize("tool, result", [
    ("vol_pslist", json.dumps({"success": True, "deferred": True, "job_id": "J1"})),
    ("vol_pslist", json.dumps({"success": True, "deferred": True, "still_queued": True})),
    ("vol_pslist", json.dumps({"success": False, "stderr": "no layer"})),
    # Exit 0 with no row: a plugin with no layer requirement of its own
    # (it runs other plugins and skips each whose requirements fail) ends
    # this way on any file, a disk image included.
    ("vol_timeliner", json.dumps({"success": True, "stdout": "\n[]\n"})),
    ("vol_pslist", json.dumps({"success": True, "stdout": ""})),
    ("vol_symbol_check", json.dumps({"success": True, "symbols": "present"})),
    ("tsk_fls", json.dumps({"success": True, "stdout": "r/r 5-128-1: x"})),
])
def test_a_deferred_a_failed_or_a_non_probe_result_settles_nothing(tmp_path, tool, result):
    from core.evidence_profile import settle_kind_from_tool, settled_kinds
    case = _ambiguous_case(tmp_path)
    assert settle_kind_from_tool(case, tool, json.dumps({"image": "evidence/CORP-WS01.img"}), result) is False
    assert settled_kinds(case) == {} and ensure_evidence_profile(case)["ambiguous"] == ["evidence/CORP-WS01.img"]
    assert _plan_names(case) == ["CORP-WS01.img"]


def test_a_path_through_another_spelling_of_the_case_directory_settles(tmp_path):
    """The case directory reached through a link: the call's absolute path
    carries the link's spelling, the kinds row the case-relative one."""
    from core.evidence_profile import settle_kind_from_tool, settled_kinds
    case = _ambiguous_case(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(case, target_is_directory=True)
    args = json.dumps({"image": str(link / "evidence" / "CORP-WS01.img")})
    assert settle_kind_from_tool(case, "vol_pslist", args, _vol_ok())
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "memory"} and _plan_names(case) == []
    # A file outside the case is none of its evidence, whatever it is named.
    other = tmp_path / "elsewhere" / "evidence"
    other.mkdir(parents=True)
    (other / "CORP-WS02.img").write_bytes(b"\x00" * 8192)
    args = json.dumps({"image": str(other / "CORP-WS02.img")})
    assert settle_kind_from_tool(case, "vol_pslist", args, _vol_ok()) is False


def test_a_disk_image_by_its_header_is_never_settled(tmp_path):
    from core.evidence_profile import settle_kind, settled_kinds
    case = _case(tmp_path, {"evidence/CORP-DC01.img": _mbr()})
    assert settle_kind(case, "evidence/CORP-DC01.img", "memory", tool="vol_pslist") is False
    assert settled_kinds(case) == {}


def test_a_disk_open_the_call_named_settles_the_file_as_disk(tmp_path):
    from core.evidence_access import record_open_from_tool, stage_for_path
    from core.evidence_profile import settled_kinds
    case = _ambiguous_case(tmp_path)
    img = case / "evidence" / "CORP-WS01.img"
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": str(img)}), success=True)
    assert stage_for_path(case, str(img)) == "opened"
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "disk"}
    profile = ensure_evidence_profile(case)
    assert {f["path"]: f["class"] for f in profile["files"]} == {"evidence/CORP-WS01.img": "disk"}
    assert profile["ambiguous"] == [] and "memory" not in profile["present_classes"]


def test_a_declared_memory_row_outranks_the_disk_tools_open(tmp_path):
    from core.evidence_access import record_open_from_tool
    from core.evidence_profile import known_kinds, settled_kinds
    case = _ambiguous_case(tmp_path, links="| CORP-WS01 | memory | evidence/CORP-WS01.img | RAM capture |\n")
    img = case / "evidence" / "CORP-WS01.img"
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": str(img)}), success=True)
    assert settled_kinds(case) == {} and known_kinds(case) == {"evidence/CORP-WS01.img": "memory"}
    assert {f["path"]: f["class"] for f in ensure_evidence_profile(case)["files"]} == {
        "evidence/CORP-WS01.img": "memory"}


def test_an_open_from_the_one_pending_fallback_settles_nothing(tmp_path):
    """A tsk_fls whose arguments name no image path marks the one pending
    entry opened by a guess; a guess seals no kind."""
    from core.evidence_access import record_open_from_tool, stage_for_path
    from core.evidence_profile import settled_kinds
    case = _ambiguous_case(tmp_path)
    img = case / "evidence" / "CORP-WS01.img"
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": "mnt/corp-ws01/fs", "inode": 5}),
                          success=True)
    assert stage_for_path(case, str(img)) == "opened"
    assert settled_kinds(case) == {} and ensure_evidence_profile(case)["ambiguous"] == ["evidence/CORP-WS01.img"]


def test_an_open_of_an_export_with_the_same_basename_settles_nothing(tmp_path):
    from core.evidence_access import record_open_from_tool
    from core.evidence_profile import settled_kinds
    case = _ambiguous_case(tmp_path)
    export = case / "analysis" / "CORP-WS01.img"
    export.parent.mkdir()
    export.write_bytes(b"\x00" * 4096)
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": str(export)}), success=True)
    assert settled_kinds(case) == {} and ensure_evidence_profile(case)["ambiguous"] == ["evidence/CORP-WS01.img"]


def test_a_prior_access_failed_entry_of_a_file_the_profile_calls_memory_leaves_on_rebuild(tmp_path):
    """The declaration came after the plan recorded the failed disk open:
    the profile's case-relative path is matched against the plan's absolute
    one, and the entry leaves with the rebuild."""
    from core.mount_plan import build_mount_plan, load_mount_plan, mark_image_access_failed
    case = _ambiguous_case(tmp_path)
    img = case / "evidence" / "CORP-WS01.img"
    mark_image_access_failed(case, img, error="no filesystem", tool="tsk_fls")
    entry = load_mount_plan(case)["images"][0]
    assert entry["status"] == "access_failed" and os.path.isabs(entry["path"])
    (case / "CASE.md").write_text("# CASE-A\n\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n"
                                  "|---|---|---|---|\n| CORP-WS01 | memory | evidence/CORP-WS01.img | |\n",
                                  encoding="utf-8")
    later = time.time() + 5
    os.utime(case / "CASE.md", (later, later))
    profile = ensure_evidence_profile(case)
    assert [f["path"] for f in profile["files"] if f["class"] == "memory"] == ["evidence/CORP-WS01.img"]
    assert build_mount_plan(case, persist=True, auto_mount=False)["images"] == []
    assert _plan_names(case) == []


def test_a_kinds_row_whose_file_changed_is_ignored(tmp_path):
    from core.evidence_profile import settle_kind, settled_kinds
    case = _ambiguous_case(tmp_path)
    img = case / "evidence" / "CORP-WS01.img"
    assert settle_kind(case, img, "memory", tool="vol_pslist")
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "memory"}
    with img.open("ab") as fh:
        fh.write(b"\x00" * 512)
    assert settled_kinds(case) == {}
    assert build_evidence_profile(case)["ambiguous"] == ["evidence/CORP-WS01.img"]
    # The replaced file is judged afresh: a new proof is taken.
    assert settle_kind(case, img, "disk", tool="tsk_fls")
    assert settled_kinds(case) == {"evidence/CORP-WS01.img": "disk"}


def test_a_settled_kind_is_read_by_the_per_path_compat_check(tmp_path):
    from core.evidence_profile import settle_kind
    from tools.evidence_compat import named_input_classes
    case = _ambiguous_case(tmp_path)
    assert named_input_classes({"image_path": "evidence/CORP-WS01.img"}, str(case)) == {"disk", "memory"}
    settle_kind(case, "evidence/CORP-WS01.img", "memory", tool="vol_pslist")
    assert named_input_classes({"image_path": "evidence/CORP-WS01.img"}, str(case)) == {"memory"}

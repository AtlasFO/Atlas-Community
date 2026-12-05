"""The report's evidence section states what the run established about each
image's integrity: the stored acquisition digest and its verification when
the image carries one, else the custody hash of the file as received."""
from __future__ import annotations

import json
from pathlib import Path

from core.report_assemble import _integrity_lines


def _plan(tmp_path: Path, images) -> Path:
    (tmp_path / ".atlas").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": images}), encoding="utf-8")
    return tmp_path


def test_a_verified_acquisition_digest_is_stated(tmp_path):
    root = _plan(tmp_path, [{"basename": "notebook.E01", "hash_preflight": {
        "success": True, "full_hash": True, "md5": "a" * 32,
        "acquisition_hashes": {"md5": "b" * 32}, "acquisition_verified": True}}])
    lines = _integrity_lines(root)
    assert lines == [f"- `notebook.E01`: acquisition MD5 `{'b' * 32}` (verified by ewfverify)"]


def test_an_unverified_digest_and_a_mismatch_say_so(tmp_path):
    root = _plan(tmp_path, [
        {"basename": "big.E01", "hash_preflight": {"success": True, "acquisition_hashes": {"md5": "c" * 32},
                                                   "acquisition_verified": None}},
        {"basename": "bad.E01", "hash_preflight": {"success": True, "acquisition_hashes": {"md5": "d" * 32},
                                                   "acquisition_verified": False}}])
    lines = _integrity_lines(root)
    assert "stored digest, not re-verified" in lines[0] and "MISMATCH" in lines[1]


def test_a_raw_image_states_its_custody_hash(tmp_path):
    root = _plan(tmp_path, [
        {"basename": "disk.dd", "hash_preflight": {"success": True, "full_hash": True, "md5": "e" * 32}},
        {"basename": "huge.dd", "hash_preflight": {"success": True, "full_hash": False, "md5": "f" * 64}},
        {"basename": "failed.dd", "hash_preflight": {"success": False, "error": "unreadable"}}])
    lines = _integrity_lines(root)
    assert len(lines) == 2
    assert "custody hash of the file as received" in lines[0]
    assert "sampled fingerprint, full hash deferred" in lines[1]


def test_no_plan_no_lines(tmp_path):
    assert _integrity_lines(tmp_path) == []


def test_an_image_whose_repaired_view_was_served_says_which_bytes_the_view_restores(tmp_path):
    built = {"repair": [63 * 512], "repair_checked": True, "repair_overlay_fp": "1:2:3"}
    root = _plan(tmp_path, [
        {"basename": "CORP-WS01.dd", "container": built, "repair_served": [63 * 512],
         "hash_preflight": {"success": True, "full_hash": True, "md5": "e" * 32}},
        # Served once, the plain view since (a later start failed): still said.
        {"basename": "CORP-WS02.vhdx", "repair_served": [2048 * 512, 4096 * 512],
         "container": dict(built, repair=[2048 * 512, 4096 * 512], repair_error="the repaired view did not start")},
        {"basename": "CORP-WS03.dd", "container": {"repair": [63 * 512], "repair_checked": True,
                                                   "repair_error": "qemu-io is not installed"}},
        # An overlay built whose daemon never came up: nothing went through it.
        {"basename": "CORP-WS04.vhdx", "container": built},
        {"basename": "CORP-WS05.vhdx", "container": {"repair": [], "repair_checked": True}}])
    lines = _integrity_lines(root)
    assert len(lines) == 3
    assert lines[0].startswith("- `CORP-WS01.dd`: its NTFS boot sector at sector 63 lacks the 0x55AA end marker "
                               "(bytes 510-511)")
    # The record is the case's (kept by a fresh start), so no line speaks of one run.
    assert ("in the analysis of this case Atlas served its tools a read-only view that restores those two bytes "
            "per sector and nothing else") in lines[0]
    assert not any("this run" in line.lower() for line in lines)
    assert lines[0].endswith("The image file was not written: its hash is that of the file as received.")
    assert "custody hash" in lines[1] and "CORP-WS01.dd" in lines[1]
    assert "`CORP-WS02.vhdx`: its NTFS boot sectors at sectors 2048, 4096 lack" in lines[2]   # no hash, still said
    assert not any(f"CORP-WS0{n}" in line for n in (3, 4, 5) for line in lines)               # never served: no line

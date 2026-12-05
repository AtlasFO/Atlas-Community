"""Mount plan + derived revisit (case-driven V1)."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from core.mount_plan import (
    build_mount_plan,
    _classify_image,
    plane_a_auto_mount_allowed,
)
from core.derived_revisit import derive_revisit_tasks
from core.evidence_links import save_evidence_links
from core.investigation_tasks import reconcile_case_md, add_derived_task, load_tasks
from core.incremental import plane_a_scan


def test_classify_e01_auto_vs_vmdk_plan_only(tmp_path: Path):
    e01 = tmp_path / "disk.E01"
    e01.write_bytes(b"x")
    vmdk = tmp_path / "disk.vmdk"
    vmdk.write_bytes(b"y")
    a = _classify_image(e01)
    assert a["action"] == "auto_mount"
    assert a["image_type"] == "ewf"
    b = _classify_image(vmdk)
    assert b["action"] == "plan_only"
    assert b["image_type"] == "vmdk"


def test_classify_srudb_skipped_not_disk(tmp_path: Path):
    sru = tmp_path / "SRUDB.dat"
    sru.write_bytes(b"not-a-disk")
    c = _classify_image(sru)
    assert c["action"] == "skip"
    assert c.get("image_type") == "non_disk_artifact"
    assert c.get("access_gated") is False


def test_ewf_continuation_segments_ride_with_their_first_segment(tmp_path: Path):
    for name in ("disk.E02", "disk.E04", "disk.Ex03"):
        seg = tmp_path / name
        seg.write_bytes(b"EVF")
        c = _classify_image(seg)
        assert c["action"] == "skip", name
        assert c["image_type"] == "ewf_segment"
        assert c["access_gated"] is False
    first = tmp_path / "disk.E01"
    first.write_bytes(b"EVF")
    assert _classify_image(first)["action"] == "auto_mount"


def test_plane_a_auto_mount_policy_off(monkeypatch):
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "off")
    ok, reason = plane_a_auto_mount_allowed()
    assert ok is False
    assert "off" in reason


def test_auto_mount_skipped_when_sudo_unavailable(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "auto")
    monkeypatch.delenv("ATLAS_SKIP_SUDO_CHECK", raising=False)
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "host.E01").write_bytes(b"fake-ewf")
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)
    with patch(
        "core.mount_plan.plane_a_auto_mount_allowed",
        return_value=(False, "sudo_unavailable:test"),
    ), patch("core.mount_plan._auto_mount_e01") as mount_fn:
        plan = build_mount_plan(case, persist=True, auto_mount=True)
    mount_fn.assert_not_called()
    assert any("auto_mount_skipped" in n for n in (plan.get("soft_notes") or []))
    assert plan.get("auto_mounted") == []


def test_non_ntfs_soft_plan_only(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "force")
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "linux.E01").write_bytes(b"fake-ewf")
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)

    def _fake_mount(case_dir, entry):
        return {
            "success": False,
            "gate": "non_ntfs",
            "stderr": "Could not detect NTFS partition from mmls output.",
            "hash_preflight": {"success": True, "full_hash": False},
        }

    with patch("core.mount_plan._auto_mount_e01", side_effect=_fake_mount):
        plan = build_mount_plan(case, persist=True, auto_mount=True)
    img = next(i for i in plan["images"] if i.get("image_type") == "ewf")
    assert img["status"] == "plan_only"
    assert img["action"] == "plan_only"
    assert plan.get("errors") == []
    assert any("non_ntfs" in n for n in (plan.get("soft_notes") or []))


def test_hash_preflight_before_mount(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "force")
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    e01 = ev / "host.E01"
    e01.write_bytes(b"fake-ewf-bytes")
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)
    calls: list[str] = []

    def _hash(path):
        calls.append(f"hash:{path}")
        return {"success": True, "full_hash": False, "deferred": True,
                "sampled_sha256": "abc"}

    def _mount(image, ewf_mp, fs_mp):
        calls.append("mount")
        return {"success": True, "ntfs_offset_bytes": 0}

    with patch("tools.hashing.verify_evidence_hash", side_effect=_hash), \
         patch("tools.ewf.mount_full_image", side_effect=_mount), \
         patch("core.mount_plan._path_is_mounted", return_value=False):
        plan = build_mount_plan(case, persist=True, auto_mount=True)
    assert calls[0].startswith("hash:")
    assert "mount" in calls
    img = next(i for i in plan["images"] if i.get("basename") == "host.E01")
    assert img.get("hash_preflight", {}).get("success") is True


def test_build_mount_plan_without_auto(tmp_path: Path):
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "host.E01").write_bytes(b"fake-ewf")
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate host\n",
        encoding="utf-8",
    )
    # Build profile via plane A or ensure_evidence_profile
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)
    plan = build_mount_plan(case, persist=True, auto_mount=False)
    assert plan["images"]
    assert any(i.get("image_type") == "ewf" for i in plan["images"])
    assert (case / ".atlas" / "mount_plan.json").is_file()
    # auto_mount=False → no mount attempts
    assert plan.get("auto_mounted") == []


def test_a_rebuilt_plan_keeps_the_volume_offsets_reads_succeeded_at(tmp_path: Path):
    """The pre-run pass rebuilds the plan; the offset a filesystem tool
    succeeded at stays the default for an image that is still there."""
    from core.evidence_profile import ensure_evidence_profile
    from core.mount_plan import note_volume_offset, volume_offset
    case = tmp_path / "CASE-A"
    (case / "evidence").mkdir(parents=True)
    img = case / "evidence" / "CORP-DC01.dd"
    img.write_bytes(b"\x00" * 4096)
    gone = case / "evidence" / "CORP-WS02.dd"
    gone.write_bytes(b"\x00" * 4096)
    ensure_evidence_profile(case, refresh=True)
    note_volume_offset(case, img, 63)
    note_volume_offset(case, gone, 2048)
    gone.unlink()
    build_mount_plan(case, persist=True, auto_mount=False)
    assert volume_offset(case, img) == 63
    assert volume_offset(case, gone) is None


def test_an_open_recorded_by_a_partition_table_read_is_dropped(tmp_path: Path):
    """An image counts as opened once its filesystem opened; a plan entry a
    partition-table read marked opened waits for its open again."""
    from core.evidence_profile import ensure_evidence_profile
    from core.mount_plan import load_mount_plan, save_mount_plan
    case = tmp_path / "CASE-A"
    (case / "evidence").mkdir(parents=True)
    for name in ("CORP-DC01.dd", "CORP-WS02.dd"):
        (case / "evidence" / name).write_bytes(b"\x00" * 4096)
    ensure_evidence_profile(case, refresh=True)
    plan = build_mount_plan(case, persist=True, auto_mount=False)
    tools = {"CORP-DC01.dd": "tsk_tsk_mmls", "CORP-WS02.dd": "tsk_fls"}
    for img in plan["images"]:
        img.update(status="opened", opened_tool=tools[img["basename"]])
    save_mount_plan(case, plan)
    rebuilt = build_mount_plan(case, persist=True, auto_mount=False)
    status = {i["basename"]: i.get("status") for i in load_mount_plan(case)["images"]}
    assert status == {"CORP-DC01.dd": None, "CORP-WS02.dd": "opened"}
    assert "reopen:CORP-DC01.dd" in rebuilt["soft_notes"]


def _case_with_hosts(tmp_path: Path, labels: list[str]) -> Path:
    """A case whose evidence links name ``labels`` as its hosts."""
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Determine what the host name was\n",
        encoding="utf-8",
    )
    reconcile_case_md(case, persist=True)
    save_evidence_links(case, {"links": [
        {"label": h, "path": f"evidence/{h.lower()}.E01", "kind": "disk"}
        for h in labels
    ]})
    return case


def test_derived_revisit_crosses_the_hosts_the_case_knows(tmp_path: Path):
    case = _case_with_hosts(tmp_path, ["WS-ALPHA", "WS-BRAVO"])
    out = derive_revisit_tasks(
        case,
        {"affected_claims": [
            {"id": "c-1", "statement": "Staging tools found on WS-ALPHA"},
        ]},
        persist=True,
    )
    assert out["success"]
    texts = [t["text"] for t in load_tasks(case)["tasks"]]
    derived = [t for t in texts if t.startswith("[derived]")]
    # The other host is raised, the one the claim already names is not.
    # Match the target, not the statement the task quotes back.
    targets = {t.split("Re-check ", 1)[1].split(" for ", 1)[0] for t in derived}
    assert targets == {"WS-BRAVO"}
    # Explicit add_derived still works.
    d = add_derived_task(
        case,
        "[derived] Re-check WS-ALPHA for staging indicators related to: test",
        related_claim_ids=["c-1"],
    )
    assert d["created"] is True


def test_derived_revisit_reads_no_host_out_of_prose_or_a_file_name(tmp_path: Path):
    """"the host name" is not a host, and an evidence basename is not one."""
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    for name in ("alpha.log", "alpha2", "alpha3.log"):
        (case / "evidence" / name).write_bytes(b"x")
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Recover the host name from the image\n",
        encoding="utf-8",
    )
    reconcile_case_md(case, persist=True)
    save_evidence_links(case, {"links": [
        {"label": "WS-ALPHA", "path": "evidence/alpha.log", "kind": "log"},
    ]})
    out = derive_revisit_tasks(
        case,
        {"affected_claims": [
            {"id": "c-1", "statement": "Contraband recovered from the image"},
        ]},
        persist=True,
    )
    assert out["success"]
    assert out["created"] == []
    assert out["note"] == "case knows fewer than two hosts"
    assert not [t for t in load_tasks(case)["tasks"]
                if t["text"].startswith("[derived]")]


def test_derived_revisit_skips_a_claim_that_says_nothing(tmp_path: Path):
    case = _case_with_hosts(tmp_path, ["WS-ALPHA", "WS-BRAVO"])
    out = derive_revisit_tasks(
        case,
        {"affected_claims": [{"id": "c-1", "statement": "", "host": ""}]},
        persist=True,
    )
    assert out["created"] == []


def test_plane_a_writes_mount_plan_key(tmp_path: Path):
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "a.txt").write_bytes(b"x")
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Determine compromise\n",
        encoding="utf-8",
    )
    r = plane_a_scan(case, persist=True)
    assert r["success"]
    tr = r.get("task_reconcile") or {}
    assert "mount_plan" in tr or "mount_plan_error" in tr


def test_hash_preflight_carries_the_images_acquisition_digest(monkeypatch):
    """The mount plan records the digest the image stores over the media and
    whether the data still hashes to it, when the hash tool read it."""
    import tools.hashing as hashing
    from core.mount_plan import _preflight_hash_before_mount
    monkeypatch.setattr(hashing, "verify_evidence_hash", lambda p: {
        "success": True, "full_hash": True, "md5": "a" * 32,
        "acquisition_hashes": {"md5": "b" * 32}, "acquisition_verified": True,
        "media_size_bytes": 4294967296})
    out = _preflight_hash_before_mount("/case/evidence/disk.E01")
    assert out["acquisition_hashes"] == {"md5": "b" * 32}
    assert out["acquisition_verified"] is True and out["media_size_bytes"] == 4294967296
    monkeypatch.setattr(hashing, "verify_evidence_hash", lambda p: {"success": True, "md5": "a" * 32})
    assert "acquisition_hashes" not in _preflight_hash_before_mount("/case/evidence/disk.raw")


def test_the_raw_device_of_an_ewf_image_is_found_from_the_plan_or_the_convention(tmp_path):
    """TSK reads an Expert Witness image through the device ewfmount exposes:
    the one the plan recorded, else the auto-mount convention path, and
    nothing when neither is exposed."""
    from core.mount_plan import ewf_device_for, is_ewf_image, save_mount_plan
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    image = case / "evidence" / "host#1.E01"
    image.parent.mkdir(); image.write_bytes(b"EVF")
    assert is_ewf_image(image) and not is_ewf_image(case / "evidence" / "disk.dd")
    assert ewf_device_for(case, image) is None
    conv = case / "mnt" / "host_1" / "ewf" / "ewf1"
    conv.parent.mkdir(parents=True); conv.write_bytes(b"\x00" * 512)
    assert ewf_device_for(case, image) == str(conv)
    other = case / "mnt" / "manual" / "ewf1"
    other.parent.mkdir(parents=True); other.write_bytes(b"\x00" * 512)
    save_mount_plan(case, {"images": [{"path": str(image), "mount_result": {"ewf_device": str(other)}}]})
    assert ewf_device_for(case, image) == str(other)
    assert ewf_device_for(None, image) is None


def _plan_case(tmp_path: Path, *images: str) -> Path:
    case = tmp_path / "case"
    for rel in images:
        f = case / "evidence" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"fake-ewf")
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)
    return case


def test_a_plan_that_says_mounted_is_mounted_again_when_the_mount_is_gone(tmp_path: Path, monkeypatch):
    """After a reboot or an unmount the prior plan still says mounted; the
    rebuild checks the mount table and mounts the image again."""
    from core.mount_plan import save_mount_plan
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "force")
    case = _plan_case(tmp_path, "host.E01")
    image = case / "evidence" / "host.E01"
    fs = case / "mnt" / "host" / "fs"
    save_mount_plan(case, {"images": [{
        "path": str(image), "basename": "host.E01", "stem": "host", "status": "mounted",
        "action": "auto_mount", "access_gated": True, "image_type": "ewf",
        "mount_result": {"success": True, "mount_point": str(fs)}}]})
    mounts: list[str] = []

    def _mount(case_dir, entry):
        mounts.append(entry.get("mount_stem"))
        return {"success": True, "mount_point": str(fs)}

    with patch("core.mount_plan._path_is_mounted", return_value=False), \
         patch("core.mount_plan._auto_mount_e01", side_effect=_mount):
        plan = build_mount_plan(case, persist=True, auto_mount=True)
    assert mounts == ["host"]
    assert any(n == "remount:host.E01" for n in plan["soft_notes"])
    img = next(i for i in plan["images"] if i.get("basename") == "host.E01")
    assert img["status"] == "mounted"

    # The same plan with the mount live gets no call.
    mounts.clear()
    with patch("core.mount_plan._path_is_mounted", return_value=True), \
         patch("tools.ewf._existing_mount_of", return_value=None), \
         patch("core.mount_plan._auto_mount_e01", side_effect=_mount):
        build_mount_plan(case, persist=True, auto_mount=True)
    assert mounts == []


def test_a_stale_mount_is_no_longer_claimed_with_auto_mount_off(tmp_path: Path):
    from core.mount_plan import save_mount_plan
    case = _plan_case(tmp_path, "host.E01")
    save_mount_plan(case, {"images": [{
        "path": str(case / "evidence" / "host.E01"), "basename": "host.E01", "stem": "host",
        "status": "mounted", "action": "auto_mount", "access_gated": True,
        "mount_result": {"success": True, "mount_point": str(case / "mnt" / "host" / "fs")}}]})
    with patch("core.mount_plan._path_is_mounted", return_value=False):
        plan = build_mount_plan(case, persist=True, auto_mount=False)
    img = next(i for i in plan["images"] if i.get("basename") == "host.E01")
    assert img.get("status") != "mounted"
    assert img["mount_result"]["stale"] is True


def test_images_of_one_name_get_folders_of_their_own(tmp_path: Path, monkeypatch):
    from core.mount_plan import ewf_device_for, mount_dir_for
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "force")
    case = _plan_case(tmp_path, "a/disk.E01", "b/disk.E01", "c/laptop.E01")
    folders: dict[str, str] = {}

    def _mount(case_dir, entry):
        folders[entry["path"]] = entry["mount_stem"]
        return {"success": True,
                "mount_point": str(case_dir / "mnt" / entry["mount_stem"] / "fs"),
                "ewf_device": str(case_dir / "mnt" / entry["mount_stem"] / "ewf" / "ewf1")}

    with patch("core.mount_plan._path_is_mounted", return_value=False), \
         patch("core.mount_plan._auto_mount_e01", side_effect=_mount):
        plan = build_mount_plan(case, persist=True, auto_mount=True)
    a = str(case / "evidence" / "a" / "disk.E01")
    b = str(case / "evidence" / "b" / "disk.E01")
    assert folders[a] != folders[b]
    assert folders[a].startswith("disk-") and folders[b].startswith("disk-")
    assert folders[str(case / "evidence" / "c" / "laptop.E01")] == "laptop"

    # A rebuild keeps every folder; the live mounts are reused, not remounted.
    with patch("core.mount_plan._path_is_mounted", return_value=True), \
         patch("tools.ewf._existing_mount_of", return_value=None), \
         patch("core.mount_plan._auto_mount_e01") as again:
        plan2 = build_mount_plan(case, persist=True, auto_mount=True)
    again.assert_not_called()
    assert {i["path"]: i["mount_stem"] for i in plan2["images"]} == folders

    # The same image named by an equivalent path spelling gets the same folder.
    from core.mount_plan import _assign_mount_stems
    twins = [{"path": a, "stem": "disk"},
             {"path": str(case / "evidence" / "b" / ".." / "b" / "disk.E01"), "stem": "disk"}]
    _assign_mount_stems(case, twins)
    assert twins[1]["mount_stem"] == folders[b]

    entry_b = next(i for i in plan2["images"] if i["path"] == b)
    assert mount_dir_for(case, b, entry_b) == str(case / "mnt" / folders[b])
    dev_b = case / "mnt" / folders[b] / "ewf" / "ewf1"
    dev_b.parent.mkdir(parents=True, exist_ok=True)
    dev_b.write_bytes(b"\x00" * 512)
    assert ewf_device_for(case, b) == str(dev_b)
    assert ewf_device_for(case, a) is None


def test_a_folder_shared_through_a_reuse_record_goes_back_to_the_image_that_mounted_it(tmp_path: Path):
    from core.mount_plan import _assign_mount_stems
    case = tmp_path / "case"
    fs = str(case / "mnt" / "disk" / "fs")
    images = [
        {"path": str(case / "evidence" / "b" / "disk.E01"), "stem": "disk",
         "mount_result": {"success": True, "reused": True, "mount_point": fs}},
        {"path": str(case / "evidence" / "a" / "disk.E01"), "stem": "disk",
         "mount_result": {"success": True, "mount_point": fs}},
    ]
    _assign_mount_stems(case, images)
    assert images[1]["mount_stem"] == "disk"
    assert images[0]["mount_stem"].startswith("disk-")


# ── a raw CD image (2352-byte sectors) is read through its user data ──────

def _cd_case(tmp_path: Path, mode: int = 1):
    from core.mount_plan import _assign_mount_stems, _classify_image, save_mount_plan
    from tests.core.test_artifact_kind_and_obligations import optical_volume, raw_cd
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    disc = case / "evidence" / "CORP-DISC01.bin"
    disc.write_bytes(raw_cd(optical_volume(volume_id=b"CORP_DISC_A"), mode))
    images = [_classify_image(disc)]
    _assign_mount_stems(case, images)
    save_mount_plan(case, {"images": images})
    return case, disc


def test_a_raw_cd_image_is_read_through_the_copy_of_its_user_data(tmp_path: Path):
    """Every reader asks raw_device_for: a 2352-byte-sector image answers
    with the 2048-byte copy of its user data in the image's own mount folder,
    kept while its source is the same file, written again when it is not."""
    import os
    from core.artifact_kind import optical_volume_at
    from core.mount_plan import raw_device_for
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    for mode in (1, 2):
        case, disc = _cd_case(tmp_path / f"mode{mode}", mode)
        copy, why = raw_device_for(case, disc)
        assert why == "" and copy == str(case / "mnt" / "CORP-DISC01" / "user-data.iso")
        data = Path(copy).read_bytes()
        assert len(data) == 40 * 2048 and data[16 * 2048 + 1:16 * 2048 + 6] == b"CD001"
        assert data[16 * 2048 + 40:16 * 2048 + 51] == b"CORP_DISC_A"
        assert optical_volume_at(copy, 0) == "iso9660"
    first = os.stat(copy).st_ino
    assert raw_device_for(case, disc) == (copy, "") and os.stat(copy).st_ino == first      # kept
    st = disc.stat()
    os.utime(disc, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert raw_device_for(case, disc) == (copy, "") and os.stat(copy).st_ino != first      # written again
    assert raw_device_for(case, copy) == (None, "")             # the copy itself is read as it is
    iso = case / "evidence" / "CORP-DISC02.iso"
    iso.write_bytes(optical_volume())
    assert raw_device_for(case, iso) == (None, "")
    assert [p.name for p in (case / "mnt" / "CORP-DISC01").iterdir() if p.name.endswith(".part")] == []


def test_two_raw_cd_images_of_one_name_and_length_never_share_a_copy(tmp_path: Path):
    """A CD image the plan does not hold (one inside a mounted filesystem, a
    path a tool was given) gets a folder named by its stem and its real
    path: two track01.bin of one length each read as themselves."""
    from core.mount_plan import raw_device_for
    from tests.core.test_artifact_kind_and_obligations import optical_volume, raw_cd
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    paths = []
    for host, vol in (("CORP-WS01", b"DISC_ONE"), ("CORP-WS02", b"DISC_TWO")):
        p = case / "mnt" / host / "fs" / "Users" / "jane.doe" / "track01.bin"
        p.parent.mkdir(parents=True)
        p.write_bytes(raw_cd(optical_volume(volume_id=vol)))
        paths.append(p)
    one, two = (raw_device_for(case, p)[0] for p in paths)
    assert one and two and one != two
    assert raw_device_for(case, paths[0])[0] == one
    for copy, vol in ((one, b"DISC_ONE"), (two, b"DISC_TWO")):
        assert Path(copy).read_bytes()[16 * 2048 + 40:16 * 2048 + 48] == vol


def test_a_raw_cd_image_whose_copy_cannot_be_written_says_why(tmp_path: Path, monkeypatch):
    """No room above the disk-space floor: no copy is started, the reader
    gets the reason."""
    from core import diskguard
    from core.mount_plan import raw_device_for
    from core.raw_views import CD_COPY_FAILED
    case, disc = _cd_case(tmp_path)
    monkeypatch.setattr(diskguard, "check", lambda path=None: {
        "ok": True, "path": str(path), "free_bytes": 100 * 2**20, "required_bytes": 2048 * 2**20,
        "free_mb": 100.0, "required_mb": 2048.0})
    copy, why = raw_device_for(case, disc)
    assert copy is None and why.startswith(CD_COPY_FAILED) and "MB" in why
    assert not (case / "mnt" / "CORP-DISC01" / "user-data.iso").exists()


# The custody record (hash_preflight) stays with an image across plan
# rebuilds while the image's files are, by stat, the ones it was taken from;
# a kept record that still stands spares the preflight read. Invented files.

import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402

import pytest  # noqa: E402

_FULL = {"success": True, "full_hash": True, "md5": "a" * 32}
_DEFERRED = {"success": True, "full_hash": False, "deferred": True, "sampled_sha256": "5" * 64}


@pytest.fixture
def ewf_case(tmp_path, monkeypatch):
    import tools.hashing as h
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "force")
    monkeypatch.setattr(h, "_HASH_CACHE_PATH", str(tmp_path / "cache" / "hash_cache.json"))
    monkeypatch.setattr(h, "_HASH_CACHE", None)
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    for name, body in (("CORP-WS01.E01", b"\x11" * 4096), ("CORP-WS01.E02", b"\x22" * 4096)):
        (ev / name).write_bytes(body)
        os.utime(ev / name, (1_000_000_000, 1_000_000_000))
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(case, refresh=True)
    yield case.resolve()
    monkeypatch.setattr(h, "_HASH_CACHE", None)


class _Verify:
    def __init__(self, result):
        self.result, self.calls = result, 0

    def __call__(self, path):
        self.calls += 1
        return dict(self.result)


def _e01(case, verify, *, auto=True, mounted=False, name="CORP-WS01.E01"):
    with patch("tools.hashing.verify_evidence_hash", side_effect=verify), \
         patch("tools.ewf.mount_full_image", return_value={"success": True}), \
         patch("core.mount_plan._path_is_mounted", return_value=mounted):
        plan = build_mount_plan(case, persist=True, auto_mount=auto)
    return next(i for i in plan["images"] if i.get("basename") == name)


def test_a_kept_record_survives_every_pass_and_spares_the_preflight(ewf_case):
    import core.paths
    verify = _Verify(_FULL)
    rec = _e01(ewf_case, verify)["hash_preflight"]
    assert verify.calls == 1
    assert rec["segments_stat"] and rec["cap_gb"] == core.paths.FULL_HASH_MAX_GB and rec["hashed_at"]
    assert _e01(ewf_case, verify)["hash_preflight"] == rec                    # stale mount: mounted again
    assert _e01(ewf_case, verify, auto=False)["hash_preflight"] == rec        # no auto-mount this pass
    assert _e01(ewf_case, verify, mounted=True)["hash_preflight"] == rec      # still mounted
    assert verify.calls == 1


def _new_inode_same_stat(path):
    st = os.stat(path)
    tmp = path.with_name(path.name + ".new")
    tmp.write_bytes(path.read_bytes())
    os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
    os.replace(tmp, path)


@pytest.mark.parametrize("change", ["second segment touched", "first segment rewritten",
                                    "second segment replaced, same name, size and mtime"])
def test_a_changed_segment_preflights_again(ewf_case, change):
    ev = ewf_case / "evidence"
    verify = _Verify(_FULL)
    _e01(ewf_case, verify)
    if change == "second segment touched":
        os.utime(ev / "CORP-WS01.E02", (1_000_000_100, 1_000_000_100))
    elif change == "first segment rewritten":
        (ev / "CORP-WS01.E01").write_bytes(b"\x13" * 4096)
    else:
        _new_inode_same_stat(ev / "CORP-WS01.E02")
    _e01(ewf_case, verify)
    assert verify.calls == 2


@pytest.mark.parametrize("result", [{"success": False, "error": "no such tool"},
                                    dict(_FULL, acquisition_error="ewfverify gave no verdict")])
def test_a_record_that_cannot_stand_is_carried_and_preflighted_again(ewf_case, result):
    verify = _Verify(result)
    rec = _e01(ewf_case, verify)["hash_preflight"]
    assert _e01(ewf_case, verify, auto=False)["hash_preflight"] == rec
    _e01(ewf_case, verify)
    assert verify.calls == 2


def test_a_deferred_record_stands_until_the_cap_changes_or_full_digests_exist(ewf_case, monkeypatch):
    import core.paths
    import tools.hashing as h
    verify = _Verify(_DEFERRED)
    _e01(ewf_case, verify)
    rec = _e01(ewf_case, verify)["hash_preflight"]
    assert rec["deferred"] is True                                             # over-cap record kept
    assert _e01(ewf_case, verify, mounted=True)["hash_preflight"] == rec       # still mounted
    assert _e01(ewf_case, verify, auto=False)["hash_preflight"] == rec         # no auto-mount
    assert verify.calls == 1
    monkeypatch.setattr(core.paths, "FULL_HASH_MAX_GB", core.paths.FULL_HASH_MAX_GB + 1)
    _e01(ewf_case, verify)
    assert verify.calls == 2
    img = str(ewf_case / "evidence" / "CORP-WS01.E01")
    h.seed_hash_cache([(h._cache_key(os.stat(img), img), {
        "success": True, "size_bytes": 4096, "md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64})])
    _e01(ewf_case, verify)
    assert verify.calls == 3


def test_a_record_without_its_files_identity_is_not_carried(ewf_case):
    _e01(ewf_case, _Verify(_FULL))
    plan_file = ewf_case / ".atlas" / "mount_plan.json"
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    for img in plan["images"]:
        (img.get("hash_preflight") or {}).pop("segments_stat", None)
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    assert "hash_preflight" not in _e01(ewf_case, _Verify(_FULL), auto=False)


def test_after_the_intake_scan_the_preflight_reads_nothing_and_keeps_the_intake_time(ewf_case):
    import tools.hashing as h
    from core.evidence_catalog import scan_evidence
    units = scan_evidence(ewf_case)
    unit = next(u for u in units.values() if u["path"].endswith("CORP-WS01.E01"))
    reads = []
    real = h.file_digests
    with patch.object(h, "_ewf_acquisition", return_value={}), \
         patch.object(h, "file_digests", side_effect=lambda *a, **k: (reads.append(1), real(*a, **k))[1]), \
         patch("tools.ewf.mount_full_image", return_value={"success": True}), \
         patch("core.mount_plan._path_is_mounted", return_value=False):
        plan = build_mount_plan(ewf_case, persist=True, auto_mount=True)
    rec = next(i for i in plan["images"] if i.get("basename") == "CORP-WS01.E01")["hash_preflight"]
    assert reads == []
    assert (rec["success"], rec["full_hash"], rec["cache_hit"]) == (True, True, True)
    assert rec["md5"] == hashlib.md5(b"\x11" * 4096).hexdigest()
    from datetime import datetime, timezone
    assert rec["hashed_at"] == datetime.fromtimestamp(
        unit["hashed_at_ns"] / 1e9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_the_set_identity_is_the_ledger_set(ewf_case):
    from core.evidence_profile import ensure_evidence_profile
    from core.paths import image_set
    ev = ewf_case / "evidence"
    for name, body in (("CORP-WS01.E01.txt", b"imager log, examiner jane.doe\n"),
                       ("CORP-WS06.Ex01", b"\x61" * 4096), ("CORP-WS06.Ex02", b"\x62" * 4096)):
        (ev / name).write_bytes(body)
        os.utime(ev / name, (1_000_000_000, 1_000_000_000))
    ensure_evidence_profile(ewf_case, refresh=True)
    assert image_set(str(ev / "CORP-WS06.Ex01")) == [str(ev / "CORP-WS06.Ex01"), str(ev / "CORP-WS06.Ex02")]
    assert image_set(str(ev / "CORP-WS01.E01")) == [str(ev / "CORP-WS01.E01"), str(ev / "CORP-WS01.E02")]
    verify = _Verify(_FULL)
    e01 = _e01(ewf_case, verify)["hash_preflight"]                            # one pass, both sets
    ex01 = _e01(ewf_case, verify, name="CORP-WS06.Ex01")["hash_preflight"]
    assert verify.calls == 2
    (ev / "CORP-WS01.E01.txt").write_bytes(b"imager log, examiner jane.doe, amended\n")
    _new_inode_same_stat(ev / "CORP-WS06.Ex02")
    assert _e01(ewf_case, verify)["hash_preflight"] == e01                    # the log is no segment
    assert verify.calls == 3                                                  # a re-copied .Ex02
    assert _e01(ewf_case, verify, name="CORP-WS06.Ex01")["hash_preflight"]["segments_stat"] != ex01["segments_stat"]


@pytest.mark.parametrize("result, again", [
    (dict(_FULL, acquisition_hashes={"md5": "a" * 32}, acquisition_verified=True), False),
    (dict(_FULL, acquisition_hashes={"md5": "a" * 32}, acquisition_verified=False), False),
    (dict(_FULL, acquisition_hashes={"md5": "a" * 32}, acquisition_verified=None), True),
    (dict(_DEFERRED, acquisition_hashes={"md5": "a" * 32}, acquisition_verified=None), True),
])
def test_a_cap_change_preflights_only_the_records_the_cap_shaped(ewf_case, monkeypatch, result, again):
    import core.paths
    verify = _Verify(result)
    _e01(ewf_case, verify)
    monkeypatch.setattr(core.paths, "FULL_HASH_MAX_GB", core.paths.FULL_HASH_MAX_GB + 1)
    _e01(ewf_case, verify)
    assert verify.calls == (2 if again else 1)


def test_an_image_that_stores_no_digest_keeps_its_record(ewf_case):
    from tools.hashing import NO_ACQUISITION_DIGEST
    verify = _Verify(dict(_FULL, acquisition_error=NO_ACQUISITION_DIGEST))
    rec = _e01(ewf_case, verify)["hash_preflight"]
    assert rec["acquisition_error"] == NO_ACQUISITION_DIGEST
    assert _e01(ewf_case, verify)["hash_preflight"] == rec
    assert verify.calls == 1

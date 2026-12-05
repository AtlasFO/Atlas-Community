"""Raw views of disk containers (core.raw_views): the pinned format, the
one-node-at-a-time probe and its refusals, the plan's view, fold and
refusal per container, the view's lifecycle, the readers that take a
view for a container, the teardown and the jobs that read a view.

No test here runs qemu: qemu-img's JSON and the daemons are invented.
tests/core/test_raw_views_vm.py runs the real tools where they exist."""
from __future__ import annotations

import errno
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from core import raw_views as rv


# ── invented files ────────────────────────────────────────────────────────

MBR = bytes(446) + bytes([0x80, 0, 0, 0, 0x07, 0, 0, 0]) + struct.pack("<II", 2048, 4096) + bytes(48) + b"\x55\xaa"


def _write(path: Path, head: bytes, size: int = 4096) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(head + bytes(max(0, size - len(head))))
    return str(path)


def _qcow2(path: Path, version: int = 3, incompat: int = 0) -> str:
    head = bytearray(104)
    head[0:4] = b"QFI\xfb"
    head[4:8] = struct.pack(">I", version)
    head[72:80] = struct.pack(">Q", incompat)
    return _write(path, bytes(head))


def _vdi(path: Path, image_type: int = 1) -> str:
    head = bytearray(0x200)
    head[0:40] = b"<<< invented VirtualBox Disk Image >>>\n\x00"
    head[0x40:0x44] = b"\x7f\x10\xda\xbe"
    head[0x4C:0x50] = struct.pack("<I", image_type)
    return _write(path, bytes(head))


def _vhd(path: Path, disk_type: int = 3, current: int = 10_000_384) -> str:
    footer = bytearray(512)
    footer[0:8] = b"conectix"
    footer[28:32] = b"vpc "
    footer[48:56] = struct.pack(">Q", current)
    footer[60:64] = struct.pack(">I", disk_type)
    body = bytes(footer) + bytes(4096) + bytes(footer)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return str(path)


def _descriptor(path: Path, extents: list[str], parent_cid: str = "ffffffff", hint: str = "") -> str:
    lines = ["# Disk DescriptorFile", "version=1", "CID=0a1b2c3d", f'parentCID={parent_cid}',
             'createType="monolithicFlat"']
    if hint:
        lines.append(f'parentFileNameHint="{hint}"')
    lines += [f'RW 8192 FLAT "{e}" 0' for e in extents]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


class FakeQemu:
    """qemu-img info by (path, format): every call recorded."""

    def __init__(self, answers: dict):
        self.answers = answers
        self.calls: list[tuple[str, str]] = []

    def __call__(self, path, fmt):
        self.calls.append((path, fmt))
        answer = self.answers.get(path)
        if answer is None:
            return None, f"Could not open '{path}': No such file or directory"
        return answer, ""


# ── the pinned format ─────────────────────────────────────────────────────

def test_the_name_and_the_magic_pin_the_format(tmp_path):
    assert rv.pinned_format(_write(tmp_path / "a.vmdk", b"KDMV"))[0] == "vmdk"
    assert rv.pinned_format(_descriptor(tmp_path / "b.vmdk", ["b-flat.vmdk"]))[0] == "vmdk"
    assert rv.pinned_format(_write(tmp_path / "c-flat.vmdk", MBR)) == ("raw", "")
    assert rv.pinned_format(_vhd(tmp_path / "d.vhd"))[0] == "vpc"
    assert rv.pinned_format(_write(tmp_path / "e.vhd", MBR)) == ("raw", "")
    assert rv.pinned_format(_write(tmp_path / "f.vhdx", b"vhdxfile"))[0] == "vhdx"
    assert rv.pinned_format(_qcow2(tmp_path / "g.qcow2"))[0] == "qcow2"
    assert rv.pinned_format(_qcow2(tmp_path / "h.img"))[0] == "qcow2"
    assert rv.pinned_format(_write(tmp_path / "i.img", MBR)) == ("raw", "")
    assert rv.pinned_format(_vdi(tmp_path / "j.vdi"))[0] == "vdi"


def test_a_name_that_says_raw_is_never_probed_as_a_container(tmp_path):
    # The old format-probing attack: a raw-named file whose first bytes are a
    # QCOW2 header naming a host file.
    assert rv.pinned_format(_qcow2(tmp_path / "CORP-WS01.dd")) == ("raw", "")
    assert rv.pinned_format(_qcow2(tmp_path / "CORP-WS01.raw")) == ("raw", "")
    assert rv.pinned_format(_qcow2(tmp_path / "CORP-WS01.001")) == ("raw", "")


def test_a_header_its_name_does_not_allow_is_refused(tmp_path):
    for name, head in (("a.vhdx", MBR), ("b.vdi", b"QFI\xfb\x00\x00\x00\x03"), ("c.qcow2", MBR)):
        fmt, why = rv.pinned_format(_write(tmp_path / name, head))
        assert fmt == "" and why, name
    fmt, why = rv.pinned_format(_write(tmp_path / "d-delta.vmdk", b"COWD"))
    assert fmt == "" and "COWD" in why


def test_a_qcow_of_version_one_has_no_view(tmp_path):
    c = rv.probe(_qcow2(tmp_path / "old.qcow", version=1))
    assert c["unsupported"] and not c["chain"] and not c["refused"]


# ── the probe ─────────────────────────────────────────────────────────────

def _info(fmt: str, path: str, size: int = 67_108_864, **extra) -> dict:
    return {"format": fmt, "filename": path, "virtual-size": size, "actual-size": 1_048_576, **extra}


def test_a_renamed_sparse_vmdk_is_one_node(tmp_path, monkeypatch):
    top = _write(tmp_path / "ev" / "CORP-WS01.vmdk", b"KDMV")
    q = FakeQemu({top: _info("vmdk", top, **{"format-specific": {"type": "vmdk", "data": {
        "extents": [{"filename": top}]}}})})
    monkeypatch.setattr(rv, "_qemu_info", q)
    c = rv.probe(top)
    assert [n["path"] for n in c["chain"]] == [top] and not c["parts"] and not c["refused"]
    assert q.calls == [(top, "vmdk")]
    assert set(c["files"]) == {top}


def test_split_extents_in_the_folder_are_parts(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    top = _descriptor(ev / "CORP-FS01.vmdk", ["CORP-FS01-s001.vmdk", "CORP-FS01-s002.vmdk"])
    parts = [_write(ev / f"CORP-FS01-s00{i}.vmdk", b"KDMV") for i in (1, 2)]
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("vmdk", top, **{"format-specific": {
        "type": "vmdk", "data": {"extents": [{"filename": p} for p in parts]}}})}))
    c = rv.probe(top)
    assert c["parts"] == sorted(parts) and len(c["chain"]) == 1


@pytest.mark.parametrize("how", ["absolute", "dotdot", "symlink", "fifo"])
def test_an_extent_outside_the_folder_or_not_a_file_is_refused(tmp_path, monkeypatch, how):
    ev = tmp_path / "ev"
    outside = _write(tmp_path / "outside" / "secret.bin", b"invented-secret-2031")
    if how == "absolute":
        name = outside
    elif how == "dotdot":
        name = str(ev / ".." / "outside" / "secret.bin")
    elif how == "symlink":
        (ev).mkdir(parents=True, exist_ok=True)
        os.symlink(outside, ev / "CORP-WS01-flat.vmdk")
        name = str(ev / "CORP-WS01-flat.vmdk")
    else:
        ev.mkdir(parents=True, exist_ok=True)
        os.mkfifo(ev / "CORP-WS01-flat.vmdk")
        name = str(ev / "CORP-WS01-flat.vmdk")
    top = _descriptor(ev / "CORP-WS01.vmdk", [os.path.basename(name)])
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("vmdk", top, **{"format-specific": {
        "type": "vmdk", "data": {"extents": [{"filename": name}]}}})}))
    c = rv.probe(top)
    assert c["refused"].startswith("an extent names") and not c["chain"]
    # The refusal is kept by the image's and its folder's identity only.
    assert set(c["files"]) == {os.path.realpath(top), os.path.realpath(os.path.dirname(top))}


@pytest.mark.parametrize("backing", ["nbd://127.0.0.1:10809/x", "http://203.0.113.7/base.qcow2",
                                     'json:{"driver": "file", "filename": "/etc/hostname"}'])
def test_a_backing_that_is_not_a_plain_file_is_refused_unprobed(tmp_path, monkeypatch, backing):
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    q = FakeQemu({top: _info("qcow2", top, **{"backing-filename": backing, "full-backing-filename": backing})})
    monkeypatch.setattr(rv, "_qemu_info", q)
    c = rv.probe(top)
    assert "not a plain file" in c["refused"]
    assert q.calls == [(top, "qcow2")]     # the backing is never opened


def test_a_backing_chain_in_the_folder_is_probed_node_by_node_pinned(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    base = _qcow2(ev / "base.qcow2")
    top = _qcow2(ev / "CORP-WS01.qcow2")
    q = FakeQemu({
        top: _info("qcow2", top, **{"backing-filename": "base.qcow2", "full-backing-filename": base,
                                   "backing-filename-format": "qcow2"}),
        base: _info("qcow2", base)})
    monkeypatch.setattr(rv, "_qemu_info", q)
    c = rv.probe(top)
    assert [n["path"] for n in c["chain"]] == [top, base]
    assert q.calls == [(top, "qcow2"), (base, "qcow2")]
    graph = rv.node_graph(c["chain"])
    assert graph["file"]["filename"] == top and graph["read-only"] is True
    assert graph["backing"]["file"]["filename"] == base and graph["backing"]["backing"] is None
    assert rv.json_filename(c["chain"]).startswith("json:{")


def test_a_backing_named_raw_by_its_header_but_qcow2_by_its_name_is_refused(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    base = _qcow2(ev / "base.qcow2")
    top = _qcow2(ev / "CORP-WS01.qcow2")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("qcow2", top, **{
        "backing-filename": base, "full-backing-filename": base, "backing-filename-format": "raw"})}))
    assert "header says the backing file is raw" in rv.probe(top)["refused"]


def test_a_backing_chain_that_loops_is_refused(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    a, b = _qcow2(ev / "a.qcow2"), _qcow2(ev / "b.qcow2")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({
        a: _info("qcow2", a, **{"backing-filename": b, "full-backing-filename": b}),
        b: _info("qcow2", b, **{"backing-filename": a, "full-backing-filename": a})}))
    assert rv.probe(a)["refused"] == "its backing chain loops"


def test_a_qcow2_with_an_external_data_file_is_refused_before_qemu(tmp_path, monkeypatch):
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2", incompat=0b100)
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    assert "external data file" in rv.probe(top)["refused"] and q.calls == []


def test_a_vmdk_delta_without_a_parent_hint_is_refused(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    _write(ev / "CORP-WS01-000001-flat.vmdk", MBR)
    top = _descriptor(ev / "CORP-WS01-000001.vmdk", ["CORP-WS01-000001-flat.vmdk"], parent_cid="0a1b2c3d")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("vmdk", top)}))
    assert "without a parent qemu can find" in rv.probe(top)["refused"]


def test_a_vmdk_delta_whose_parent_changed_is_refused(tmp_path, monkeypatch):
    ev = tmp_path / "ev"
    _write(ev / "CORP-WS01-flat.vmdk", MBR)
    _write(ev / "CORP-WS01-000001-flat.vmdk", MBR)
    base = _descriptor(ev / "CORP-WS01.vmdk", ["CORP-WS01-flat.vmdk"])           # CID 0a1b2c3d
    top = _descriptor(ev / "CORP-WS01-000001.vmdk", ["CORP-WS01-000001-flat.vmdk"],
                      parent_cid="99999999", hint="CORP-WS01.vmdk")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({
        top: _info("vmdk", top, **{"backing-filename": "CORP-WS01.vmdk", "full-backing-filename": base}),
        base: _info("vmdk", base)}))
    assert "the parent changed after the snapshot" in rv.probe(top)["refused"]


def test_vhd_and_vdi_of_a_differencing_type_are_refused(tmp_path, monkeypatch):
    vhd = _vhd(tmp_path / "ev" / "a.vhd", disk_type=4)
    vdi = _vdi(tmp_path / "ev" / "b.vdi", image_type=4)
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({vhd: _info("vpc", vhd), vdi: _info("vdi", vdi)}))
    assert "VHD of type 4" in rv.probe(vhd)["refused"]
    assert "VDI of type 4" in rv.probe(vdi)["refused"]


def test_a_vhd_qemu_sizes_short_states_the_cut(tmp_path, monkeypatch):
    vhd = _vhd(tmp_path / "ev" / "a.vhd", disk_type=3, current=10_000_384)
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({vhd: _info("vpc", vhd, size=9_830_400)}))
    c = rv.probe(vhd)
    assert not c["refused"] and any("169984 bytes" in n for n in c["notes"])


def test_internal_qcow2_snapshots_are_named(tmp_path, monkeypatch):
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("qcow2", top, snapshots=[
        {"id": "1", "name": "before-update-2031"}, {"id": "2", "name": "after-update-2031"}])}))
    notes = rv.probe(top)["notes"]
    assert any("2 internal snapshot(s) (before-update-2031, after-update-2031)" in n for n in notes)


def test_a_same_size_swap_with_its_time_set_back_is_seen(tmp_path, monkeypatch):
    """A swapped descriptor of the same size whose modify time was set back
    keeps size and mtime; its change time (and inode) cannot be set back."""
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("qcow2", top)}))
    c = rv.probe(top)
    st = os.stat(top)
    swapped = tmp_path / "ev" / "swap.tmp"
    swapped.write_bytes(Path(top).read_bytes()[:-1] + b"\x01")
    os.replace(swapped, top)
    os.utime(top, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert os.path.getsize(top) == st.st_size and not rv.probe_is_current(c)


def test_a_stored_probe_is_current_until_a_file_changes(tmp_path, monkeypatch):
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({top: _info("qcow2", top)}))
    c = rv.probe(top)
    assert rv.probe_is_current(c)
    os.utime(top, (2_000_000_000, 2_000_000_000))
    assert not rv.probe_is_current(c)


# ── the plan ──────────────────────────────────────────────────────────────

@pytest.fixture
def views(monkeypatch):
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "")


def _entries(root: Path, *paths: str) -> list[dict]:
    from core.mount_plan import _assign_mount_stems, _classify_image
    images = [_classify_image(Path(p)) for p in paths]
    _assign_mount_stems(root, images)
    return images


def test_tops_parts_and_earlier_states_in_the_plan(tmp_path, monkeypatch, views):
    from core.mount_plan import _classify_containers
    ev = Path(os.path.realpath(tmp_path)) / "evidence"
    flat = _write(ev / "CORP-WS01-flat.vmdk", MBR)
    base = _descriptor(ev / "CORP-WS01.vmdk", ["CORP-WS01-flat.vmdk"])
    delta = _write(ev / "CORP-WS01-000001.vmdk", b"KDMV")
    chains = {
        delta: {"format": "vmdk", "chain": [{"path": delta, "format": "vmdk", "virtual_size": 8, "actual_size": 1},
                                            {"path": base, "format": "vmdk", "virtual_size": 8, "actual_size": 1}],
                "parts": [flat], "notes": [], "refused": "", "unsupported": "", "files": {delta: "x"}},
        base: {"format": "vmdk", "chain": [{"path": base, "format": "vmdk", "virtual_size": 8, "actual_size": 1}],
               "parts": [flat], "notes": [], "refused": "", "unsupported": "", "files": {base: "x"}},
        flat: {"format": "raw", "chain": [], "parts": [], "notes": [], "refused": "", "unsupported": "",
               "files": {}},
    }
    monkeypatch.setattr(rv, "probe", lambda p: dict(chains[os.path.realpath(p)]))
    root = Path(os.path.realpath(tmp_path))
    images = _entries(root, delta, base, flat)
    _classify_containers(root, images)
    by = {os.path.basename(i["path"]): i for i in images}
    top, earlier, part = by["CORP-WS01-000001.vmdk"], by["CORP-WS01.vmdk"], by["CORP-WS01-flat.vmdk"]
    assert top["recommended_tool"] == "tsk.mmls" and "raw view mnt/" in top["reason"]
    assert earlier["earlier_state_of"] == "evidence/CORP-WS01-000001.vmdk"
    assert "read on demand, not listed at intake" in earlier["reason"]
    assert part["action"] == "skip" and part["reason"].startswith("part of evidence/CORP-WS01")

    from core import contents_index as ci
    from core.mount_plan import save_mount_plan
    save_mount_plan(root, {"images": images})
    listed = [os.path.basename(i["path"]) for i in ci._disk_images(root)]
    assert listed == ["CORP-WS01-000001.vmdk"]


def test_a_refused_container_is_access_failed_with_the_reason(tmp_path, monkeypatch, views):
    from core.mount_plan import _classify_containers
    top = _qcow2(tmp_path / "evidence" / "CORP-WS01.qcow2")
    monkeypatch.setattr(rv, "probe", lambda p: {"format": "qcow2", "chain": [], "parts": [], "notes": [],
                                                "refused": "Could not open backing file: invented", "files": {}})
    images = _entries(tmp_path, top)
    _classify_containers(tmp_path, images)
    img = images[0]
    assert img["status"] == "access_failed" and img["opened_tool"] == "raw_view"
    assert "Could not open backing file" in img["access_error"] and "not opened" in img["reason"]


def test_without_views_on_this_host_the_route_is_the_copy(tmp_path, monkeypatch):
    from core.mount_plan import _classify_containers
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "fusermount3 is not installed")
    monkeypatch.setattr(rv, "probe", lambda p: pytest.fail("no probe without views"))
    images = _entries(tmp_path, _write(tmp_path / "evidence" / "a.vmdk", b"KDMV"),
                      _qcow2(tmp_path / "evidence" / "b.qcow2"))
    _classify_containers(tmp_path, images)
    assert "img.vmdk_export_raw" in images[0]["reason"] and "no raw views" in images[0]["reason"]
    assert images[1]["recommended_tool"] == "img.vmdk_export_raw"


def test_with_views_off_the_plan_is_left_as_it_was(tmp_path, monkeypatch):
    from core.mount_plan import _classify_containers
    monkeypatch.setattr(rv, "probe", lambda p: pytest.fail("no probe with views off"))
    images = _entries(tmp_path, _write(tmp_path / "evidence" / "a.vmdk", b"KDMV"))
    before = json.dumps(images, sort_keys=True)
    _classify_containers(tmp_path, images)
    assert json.dumps(images, sort_keys=True) == before


# ── one view's lifecycle ──────────────────────────────────────────────────

def _case_with_container(tmp_path: Path) -> tuple[Path, dict, str]:
    from core.mount_plan import save_mount_plan
    root = tmp_path / "CASE"
    top = _qcow2(root / "evidence" / "CORP-WS01.qcow2")
    entry = {"path": top, "basename": "CORP-WS01.qcow2", "stem": "CORP-WS01", "mount_stem": "CORP-WS01",
             "media_role": "disk", "image_type": "qcow2", "action": "plan_only",
             "container": {"format": "qcow2", "chain": [{"path": top, "format": "qcow2",
                                                         "virtual_size": 8, "actual_size": 1}],
                           "parts": [], "notes": [], "refused": "", "unsupported": "", "files": {}}}
    save_mount_plan(root, {"images": [entry]})
    return root, entry, top


class Host:
    """The view's world: the mount table, the daemons (alive or not), their
    starts, what the started daemon opened, and the re-probe right before a
    start (the stored probe by default: nothing changed)."""

    def __init__(self, monkeypatch, state="absent", daemons=(), start_ok=True, alive=(), container=None,
                 outside="", serve=b"", repaired=b"", repair_error="", held=()):
        self.state, self.daemons, self.start_ok = state, list(daemons), start_ok
        self.alive, self.container, self.outside = set(alive), container, outside
        self.started, self.stopped, self.unmounted, self.probed = [], [], [], []
        # What the served view shows: the disk's bytes, and the bytes a
        # view over the repair overlay shows; the overlays built.
        self.serve, self.repaired, self.repair_error, self.overlays = serve, repaired, repair_error, []
        self.held = set(held)
        self.pid = 4241                      # the first start is pid 4242
        monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
        monkeypatch.setattr(rv, "host_support", lambda: "")
        monkeypatch.setattr(rv, "view_state", lambda p: self.state)
        monkeypatch.setattr(rv, "mounted", lambda p: self.state != "absent")
        monkeypatch.setattr(rv, "daemons", lambda proc="/proc": list(self.daemons))
        monkeypatch.setattr(rv, "_alive", lambda pid: pid in self.alive)
        monkeypatch.setattr(rv, "_stop", self._stop)
        monkeypatch.setattr(rv, "fuse_unmount", self._unmount)
        monkeypatch.setattr(rv, "_start", self._start)
        monkeypatch.setattr(rv, "probe", self._probe)
        monkeypatch.setattr(rv, "opened_outside",
                            lambda pid, top_dir, proc="/proc", allow=frozenset(): self.outside)
        monkeypatch.setattr(rv, "_repair_overlay", self._repair_overlay)
        monkeypatch.setattr(rv, "held_by_running_jobs", lambda root: set(self.held))

    def _probe(self, path):
        self.probed.append(path)
        if self.container is not None:
            return json.loads(json.dumps(self.container))
        from core.mount_plan import load_mount_plan
        return dict(load_mount_plan(Path(path).parents[1])["images"][0]["container"])

    def _stop(self, pids):
        self.stopped.extend(pids)
        self.alive -= set(pids)
        self.daemons = [d for d in self.daemons if d["pid"] not in pids]

    def _unmount(self, path):
        self.unmounted.append(path)
        self.state = "absent"
        return True

    def _repair_overlay(self, overlay, chain, offsets):
        self.overlays.append((overlay, chain[0]["path"], list(offsets)))
        if self.repair_error:
            return self.repair_error
        Path(overlay).write_bytes(b"QFI\xfb")
        return ""

    def _start(self, chain, view):
        self.started.append((chain[0]["path"], view))
        if not self.start_ok:
            return "Failed to mount FUSE session to export"
        self.state = "live"
        self.pid += 1
        self.alive.add(self.pid)
        self.daemons = [{"pid": self.pid, "mountpoint": rv._norm(view), "source": chain[0]["path"],
                         "files": [n["path"] for n in chain]}]
        if self.serve:
            over = os.path.basename(chain[0]["path"]) == rv.REPAIR_NAME
            Path(view).write_bytes(self.repaired if over else self.serve)
        return ""


def test_a_live_recorded_view_is_reused_without_a_start(tmp_path, monkeypatch):
    from core.mount_plan import live_raw_view, save_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    entry["mount_result"] = {"raw_view": view, "raw_view_source": top, "raw_view_pid": 4242}
    entry["container"]["repair_checked"] = True
    save_mount_plan(root, {"images": [entry]})
    host = Host(monkeypatch, state="live", alive={4242})
    assert live_raw_view(root, top) == view
    assert rv.ensure(root, entry) == (view, "") and not host.started and not host.probed


def test_a_recorded_view_whose_daemon_died_is_restarted(tmp_path, monkeypatch):
    # A stat answers "live" from the FUSE attribute cache for about a second
    # after the daemon died; the recorded pid tells.
    from core.mount_plan import live_raw_view, save_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    entry["mount_result"] = {"raw_view": view, "raw_view_source": top, "raw_view_pid": 999}
    save_mount_plan(root, {"images": [entry]})
    host = Host(monkeypatch, state="live")
    assert live_raw_view(root, top) == ""          # the copy tool does not take it for up either
    assert rv.ensure(root, entry) == (view, "")
    assert host.unmounted == [view] and host.started


def test_a_reused_view_clears_the_failure_an_earlier_start_recorded(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan, save_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    entry.update(status="access_failed", opened_tool="raw_view", access_error="exited -15",
                 mount_result={"raw_view": view, "raw_view_source": top, "raw_view_pid": 4242})
    save_mount_plan(root, {"images": [entry]})
    Host(monkeypatch, state="live", alive={4242})
    assert rv.ensure(root, entry) == (view, "")
    img = load_mount_plan(root)["images"][0]
    assert "status" not in img and "access_error" not in img


def test_one_reader_at_a_time_holds_the_views_lock(tmp_path, monkeypatch):
    import fcntl
    root, entry, top = _case_with_container(tmp_path)
    host = Host(monkeypatch)
    held = []

    def _start(chain, view):
        lock = os.open(os.path.join(os.path.dirname(view), rv.LOCK_NAME), os.O_RDWR)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(False)
        except BlockingIOError:
            held.append(True)                       # another holder: ensure()'s own lock
        finally:
            os.close(lock)
        return Host._start(host, chain, view)

    monkeypatch.setattr(rv, "_start", _start)
    assert rv.ensure(root, entry)[0] and held == [True]


def test_a_container_that_changed_since_the_plan_is_not_started(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    swapped = dict(entry["container"], chain=[], files={top: "x"},
                   refused="an extent names '/elsewhere/secret.bin', which lies outside the image's folder")
    host = Host(monkeypatch, container=swapped)
    view, why = rv.ensure(root, entry)
    assert view is None and "outside the image's folder" in why and not host.started
    img = load_mount_plan(root)["images"][0]
    assert img["container"]["refused"] and img["status"] == "access_failed"


def test_a_clean_change_is_started_only_once_it_is_checked_twice(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    grown = json.loads(json.dumps(entry["container"]))
    grown["chain"][0]["virtual_size"] = 16
    host = Host(monkeypatch, container=grown)
    view, why = rv.ensure(root, entry)
    assert view is None and why.startswith(rv.START_FAILED) and not host.started
    from core.mount_plan import _container_entry
    again = _container_entry(root, top)                # the next read: stored == fresh now
    assert rv.ensure(root, again)[0] and host.started


def test_a_daemon_that_opened_a_file_outside_the_folder_is_stopped(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    host = Host(monkeypatch, outside="/elsewhere/secret.bin")
    view, why = rv.ensure(root, entry)
    assert view is None and "opened /elsewhere/secret.bin" in why
    assert 4242 in host.stopped and host.unmounted


def test_opened_outside_reads_what_the_daemon_holds(tmp_path):
    folder = tmp_path / "ev"
    inside = _write(folder / "CORP-WS01.qcow2", b"QFI\xfb")
    outside = _write(tmp_path / "elsewhere" / "secret.bin", b"x")
    fd = tmp_path / "proc" / "123" / "fd"
    fd.mkdir(parents=True)
    os.symlink(inside, fd / "3")
    os.symlink("/dev/null", fd / "4")
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc")) == ""
    os.symlink(outside, fd / "5")
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc")) == outside


def test_opened_outside_counts_a_disk_held_outside_the_folder(tmp_path, monkeypatch):
    import stat as st
    folder = tmp_path / "ev"
    folder.mkdir()
    fd = tmp_path / "proc" / "123" / "fd"
    fd.mkdir(parents=True)
    os.symlink("/dev/invented-disk", fd / "7")
    real_stat = os.stat

    def _stat(path, *a, **k):
        if str(path).endswith("/fd/7"):
            return os.stat_result((st.S_IFBLK | 0o660, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path, *a, **k)

    monkeypatch.setattr(rv.os, "stat", _stat)
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc")) == "/dev/invented-disk"


def test_an_absent_view_is_started_and_recorded(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    host = Host(monkeypatch)
    view, why = rv.ensure(root, entry)
    assert view == str(root / "mnt" / "CORP-WS01" / "disk") and why == "" and host.started
    assert os.path.isfile(view)                      # the mountpoint file
    from core.mount_plan import load_mount_plan
    mr = load_mount_plan(root)["images"][0]["mount_result"]
    assert mr["raw_view"] == view and mr["raw_view_source"] == top and mr["raw_view_pid"] == 4242


def test_a_stale_view_is_unmounted_before_its_file_is_touched(tmp_path, monkeypatch):
    # After SIGKILL of its daemon the view answers every stat with ENOTCONN;
    # only the mount table knows it, and opening it to create it would fail.
    root, entry, top = _case_with_container(tmp_path)
    host = Host(monkeypatch, state="stale")
    real_open = open
    view = rv.view_path(root, entry)

    def _open(path, *a, **k):
        if str(path) == view and host.state == "stale":
            raise OSError(errno.ENOTCONN, "Transport endpoint is not connected")
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", _open)
    assert rv.ensure(root, entry) == (view, "")
    assert host.unmounted == [view] and host.started


def test_a_daemon_serving_another_file_at_the_view_is_stopped(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    other = {"pid": 77, "mountpoint": rv._norm(view), "source": "/elsewhere/CORP-DC01.qcow2"}
    host = Host(monkeypatch, state="live", daemons=[other])
    assert rv.ensure(root, entry) == (view, "")
    assert 77 in host.stopped and host.started


def test_a_lost_start_race_reuses_the_winners_view(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    host = Host(monkeypatch, start_ok=False)

    def _start(chain, v):
        host.state = "live"
        host.daemons = [{"pid": 5150, "mountpoint": rv._norm(v), "source": top}]
        return "Failed to mount FUSE session to export"

    monkeypatch.setattr(rv, "_start", _start)
    assert rv.ensure(root, entry) == (view, "")


def test_a_failed_start_is_recorded_and_returned_never_raised(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    Host(monkeypatch, start_ok=False)
    view, why = rv.ensure(root, entry)
    assert view is None and "Failed to mount FUSE session" in why
    from core.mount_plan import load_mount_plan
    img = load_mount_plan(root)["images"][0]
    assert img["status"] == "access_failed" and "Failed to mount" in img["mount_result"]["view_error"]


def test_a_container_without_a_chain_has_no_view(tmp_path, monkeypatch):
    root, entry, top = _case_with_container(tmp_path)
    entry["container"] = {"format": "vpc", "chain": [], "refused": "it is a VHD of type 4"}
    host = Host(monkeypatch)
    assert rv.ensure(root, entry) == (None, "it is a VHD of type 4") and not host.started


# ── the readers ───────────────────────────────────────────────────────────

def test_a_view_path_a_result_named_resolves_to_its_container(tmp_path, monkeypatch):
    from core.mount_plan import raw_device_for
    root, entry, top = _case_with_container(tmp_path)
    Host(monkeypatch)
    view = str(root / "mnt" / "CORP-WS01" / "disk")
    assert not os.path.exists(view)                  # stale or gone: exists says False
    assert raw_device_for(root, view) == (view, "")
    assert raw_device_for(root, top) == (view, "")
    assert raw_device_for(root, str(root / "evidence" / "other.dd")) == (None, "")


def test_the_index_and_tsk_read_the_view_and_plaso_too(tmp_path, monkeypatch):
    from core import contents_index as ci
    from tools import plaso, sleuthkit
    root, entry, top = _case_with_container(tmp_path)
    Host(monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    view = str(root / "mnt" / "CORP-WS01" / "disk")
    assert ci._readable(root, top) == (view, "")
    assert sleuthkit._tsk_readable(top) == (view, None)
    assert plaso._targeted_cmd(top, "/tmp/x.plaso", "WindowsEventLogs")[-1] == view
    assert plaso._timeline_cmd(str(root / "evidence" / "CORP-WS01.E01"), "/tmp/x.plaso")[-1].endswith(".E01")


def test_a_container_without_a_view_is_refused_with_the_reason(tmp_path, monkeypatch):
    from core import contents_index as ci
    from tools import sleuthkit
    root, entry, top = _case_with_container(tmp_path)
    Host(monkeypatch, start_ok=False)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    readable, why = ci._readable(root, top)
    assert readable == "" and "Failed to mount FUSE session" in why
    _img, refusal = sleuthkit._tsk_readable(top)
    assert refusal["gate"] == "image_format" and "Failed to mount FUSE session" in refusal["error"]


def test_a_failed_view_start_inside_a_tsk_call_leaves_one_failed_attempt(tmp_path, monkeypatch):
    """The view start is no trace entry: the TSK tool's own refusal is the
    record, a failed attempt on the image, and nothing reads as a read."""
    from core import middleware
    from core.execution_log import ExecutionLog
    from tools import sleuthkit
    root, entry, top = _case_with_container(tmp_path)
    Host(monkeypatch, start_ok=False)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    log = ExecutionLog()
    log.configure("CASE", str(tmp_path / "trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    before = len(log._entries)
    fls = getattr(sleuthkit.tsk_fls, "fn", sleuthkit.tsk_fls)
    result = fls(top)
    middleware._trace_success_baseline("tsk_tsk_fls", 0.1, before, result=result, args={"image": top})
    added = log._entries[before:]
    assert [e["type"] for e in added] == ["tool_call"]
    assert added[0]["cmd"] == "<py>:tsk_tsk_fls" and added[0]["success"] is False
    assert top in json.dumps(added[0])                # the attempt names the image
    assert not any(e.get("success") for e in added)


def test_each_cause_of_a_missing_view_has_its_own_next_step():
    host = rv.read_refusal("evidence/a.vmdk", f"{rv.NO_HOST_VIEWS}: fusermount3 is not installed")
    start = rv.read_refusal("evidence/a.vmdk", f"{rv.START_FAILED}: Failed to mount FUSE session")
    refused = rv.read_refusal("evidence/a.vhd", "it is a VHD of type 4 (differencing or other)")
    assert "img.vmdk_export_raw copies it" in host and "Run the read again" not in host
    assert "Run the read again" in start
    assert "a copy would read it the same way" in refused and "No tsk.* tool reads it" in refused
    assert "Next: try plaso" in refused
    assert "when this host" not in host + start + refused     # no condition left for the reader


# ── the index keeps only a settled failure ────────────────────────────────

def _index_case(tmp_path, monkeypatch, listing: dict, readable: str):
    from core import contents_index as ci
    calls = []

    def _list(root, image, readable=None, reason="", progress=None):
        calls.append(image)
        return dict(listing, call_ids=[1])

    monkeypatch.setattr(ci, "_list_image", _list)
    monkeypatch.setattr(ci, "_readable", lambda root, image: (readable, ""))
    monkeypatch.setattr(ci, "_trace_call_ids", lambda root: {1})
    monkeypatch.setattr(ci, "_source_fp", lambda root, image: "fp-1")
    return calls


@pytest.mark.parametrize("reason,settled,kept", [
    ("no filesystem The Sleuth Kit can open", True, True),
    ("the raw view stopped answering (its daemon is gone)", False, False),
    ("listing timed out", False, False),
])
def test_a_failed_listing_is_kept_only_when_settled(tmp_path, monkeypatch, reason, settled, kept):
    from core import contents_index as ci
    from core.mount_plan import save_mount_plan
    root = tmp_path / "CASE"
    img = _write(root / "evidence" / "CORP-WS01.dd", MBR)
    save_mount_plan(root, {"images": [{"path": img, "media_role": "disk", "action": "plan_only"}]})
    listing = {"rows": [], "listed": False, "complete": False, "reason": reason, "volumes": [],
               "settled": settled}
    calls = _index_case(tmp_path, monkeypatch, listing, img)
    con = ci._connect(root, create=True)
    out = {"listed": [], "failed": [], "kept": []}
    ci._build_images(con, root, out)
    ci._build_images(con, root, out)
    assert len(calls) == (1 if kept else 2)


def test_a_failed_listing_of_the_container_is_listed_again_through_its_view(tmp_path, monkeypatch):
    from core import contents_index as ci
    from core.mount_plan import save_mount_plan
    root = tmp_path / "CASE"
    img = _write(root / "evidence" / "CORP-WS01.vmdk", b"KDMV")
    save_mount_plan(root, {"images": [{"path": img, "media_role": "disk", "action": "plan_only"}]})
    listing = {"rows": [], "listed": False, "complete": False, "volumes": [], "settled": True,
               "reason": "no filesystem The Sleuth Kit can open"}
    calls = _index_case(tmp_path, monkeypatch, listing, img)
    con = ci._connect(root, create=True)
    out = {"listed": [], "failed": [], "kept": []}
    ci._build_images(con, root, out)                 # read through the container: settled there
    monkeypatch.setattr(ci, "_readable", lambda root, image: (str(root / "mnt" / "x" / "disk"), ""))
    ci._build_images(con, root, out)                 # a view now: listed again
    assert len(calls) == 2


# ── teardown ──────────────────────────────────────────────────────────────

def _proc(tmp_path: Path, pid: int, argv: list[str]) -> None:
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")


def test_daemons_are_found_by_their_command_line(tmp_path):
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    export = json.dumps({"type": "fuse", "mountpoint": view, "writable": False})
    block = json.dumps({"driver": "qcow2", "file": {"driver": "file", "filename": "/ev/CORP-WS01.qcow2"}})
    _proc(tmp_path, 300, ["/usr/bin/qemu-storage-daemon", "--daemonize", "--blockdev", block, "--export", export])
    _proc(tmp_path, 301, ["/usr/bin/sleep", "100"])
    _proc(tmp_path, 302, ["/usr/bin/qemu-storage-daemon", "--blockdev", block, "--export",
                          f"type=fuse,id=w,node-name=top,mountpoint={view}2,writable=on"])
    found = rv.daemons(str(tmp_path / "proc"))
    assert found == [{"pid": 300, "mountpoint": rv._norm(view), "source": "/ev/CORP-WS01.qcow2",
                      "files": ["/ev/CORP-WS01.qcow2"], "writable": False},
                     {"pid": 302, "mountpoint": rv._norm(view + "2"), "source": "/ev/CORP-WS01.qcow2",
                      "files": ["/ev/CORP-WS01.qcow2"], "writable": "on"}]


def test_stop_under_stops_the_case_daemons_by_command_line_and_spares(tmp_path, monkeypatch):
    case = tmp_path / "CASE"
    a, b = str(case / "mnt" / "a" / "disk"), str(case / "mnt" / "b" / "disk")
    other = str(tmp_path / "OTHER" / "mnt" / "c" / "disk")
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [
        {"pid": 1, "mountpoint": rv._norm(a), "source": ""}, {"pid": 2, "mountpoint": rv._norm(b), "source": ""},
        {"pid": 3, "mountpoint": rv._norm(other), "source": ""}])
    stopped = []
    monkeypatch.setattr(rv, "_stop", stopped.extend)
    assert rv.stop_under(str(case), spare={b}) == [1] and stopped == [1]


def test_teardown_unmounts_own_fuse_without_root_and_keeps_a_jobs_view(tmp_path, monkeypatch):
    from core import mounts
    base = os.path.realpath(str(tmp_path / "CASE"))
    view, kept = f"{base}/mnt/a/disk", f"{base}/mnt/b/disk"
    uid = os.getuid()
    proc = tmp_path / "proc_mounts"
    proc.write_text("".join(f"/dev/fuse {mp} fuse rw,user_id={uid},group_id={uid} 0 0\n" for mp in (view, kept)))
    stops, unmounts = [], []
    monkeypatch.setattr(rv, "stop_under", lambda path, spare=frozenset(): stops.append((path, set(spare))))

    def _fuse(mp):
        unmounts.append(mp)
        proc.write_text(f"/dev/fuse {kept} fuse rw,user_id={uid},group_id={uid} 0 0\n")
        return True

    monkeypatch.setattr(rv, "fuse_unmount", _fuse)
    monkeypatch.setattr("core.executor.run", lambda *a, **k: pytest.fail("no sudo umount for an own FUSE mount"))
    result = mounts.unmount_all_under(base, str(proc), spare={kept})
    assert unmounts == [view] and result["unmounted"] == [view] and stops == [(base, {kept})]


# ── root and a user's FUSE mount ──────────────────────────────────────────

def test_a_root_tool_on_a_view_is_refused_before_sudo(tmp_path, monkeypatch):
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    uid = os.getuid()
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(rv._norm(view), "fuse", ["rw", f"user_id={uid}"])])
    refusal = rv.sudo_refusal(["bulk_extractor", "-o", "/tmp/out", view])
    assert refusal["gate"] == "sudo_reads_user_fuse" and "tsk.*" in refusal["error"]
    assert rv.sudo_refusal(["umount", view]) is None
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(rv._norm(view), "fuse", ["rw", f"user_id={uid}",
                                                                              "allow_other"])])
    assert rv.sudo_refusal(["bulk_extractor", view]) is None

    from core import executor
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(rv._norm(view), "fuse", ["rw", f"user_id={uid}"])])
    monkeypatch.setattr(executor, "_log_tool", lambda r: None)
    monkeypatch.setattr(executor, "_sudo_auth_preflight", lambda cmd: pytest.fail("sudo is never asked"))
    res = executor.run(["foremost", "-i", view, "-o", str(tmp_path / "out")], needs_sudo=True)
    assert res["success"] is False and res["gate"] == "sudo_reads_user_fuse"


# ── background jobs ───────────────────────────────────────────────────────

def test_a_job_records_the_views_it_reads_and_the_teardown_spares_them(tmp_path, monkeypatch):
    case = tmp_path / "CASE"
    view = str(case / "mnt" / "CORP-WS01" / "disk")
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [{"pid": 4242, "mountpoint": rv._norm(view),
                                                              "source": "x"}])
    reads = rv.views_named(case, ["log2timeline.py", "--storage-file", "/tmp/x.plaso", view,
                                  json.dumps({"items": [{"device": view}]})])
    assert reads == {"mnt_paths": [view], "raw_views": [{"path": view, "pid": 4242}]}

    job_dir = case / "analysis" / "jobs" / "20310101T000000_plaso_targeted_1_1"
    job_dir.mkdir(parents=True)
    runner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "tools.jobs_runner",
                               str(job_dir)])
    try:
        (job_dir / "meta.json").write_text(json.dumps({"supervisor_pid": runner.pid, **reads}))
        assert rv.held_by_running_jobs(case) == {view}
        (job_dir / "exit_code").write_text("0")
        assert rv.held_by_running_jobs(case) == set()
    finally:
        runner.kill()
        runner.wait()


def test_a_job_whose_view_lost_its_daemon_fails(tmp_path, monkeypatch):
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [{"pid": 9, "mountpoint": rv._norm(view), "source": ""}])
    monkeypatch.setattr(rv, "view_state", lambda p: "live")
    assert rv.view_lost({"raw_views": [{"path": view, "pid": 9}]}) == ""
    assert "stopped while it ran" in rv.view_lost({"raw_views": [{"path": view, "pid": 8}]})

    from tools import jobs_runner
    job_dir = tmp_path / "job"
    job_dir.mkdir()
    (job_dir / "meta.json").write_text(json.dumps({
        "argv": [sys.executable, "-c", "pass"], "needs_sudo": False, "params": {},
        "raw_views": [{"path": view, "pid": 8}]}))
    jobs_runner.main(str(job_dir))
    meta = json.loads((job_dir / "meta.json").read_text())
    assert (job_dir / "exit_code").read_text() == "1" and "stopped while it ran" in meta["view_lost"]


# ── the copy fallback ─────────────────────────────────────────────────────

def test_the_copy_is_refused_while_a_view_serves_the_disk(tmp_path, monkeypatch):
    from tools import imaging
    root, entry, top = _case_with_container(tmp_path)
    monkeypatch.setattr(rv, "probe", lambda p: dict(entry["container"]))
    monkeypatch.setattr(imaging, "_open_case_dir", lambda: str(root))
    monkeypatch.setattr("core.mount_plan.live_raw_view", lambda case, p: str(root / "mnt" / "CORP-WS01" / "disk"))
    fn = getattr(imaging.vmdk_export_raw, "fn", imaging.vmdk_export_raw)
    res = fn(top, str(root / "analysis" / "exports" / "CORP-WS01.raw"))
    assert res["gate"] == "raw_view_live" and "force_reexport=True" in res["error"]


def test_the_copy_keeps_the_floor_and_reads_the_checked_graph(tmp_path, monkeypatch):
    from tools import imaging
    root, entry, top = _case_with_container(tmp_path)
    monkeypatch.setattr(rv, "probe", lambda p: dict(entry["container"]))
    monkeypatch.setattr(imaging, "_open_case_dir", lambda: str(root))
    monkeypatch.setattr("core.mount_plan.live_raw_view", lambda case, p: "")
    monkeypatch.setattr(imaging, "_sparse_files_supported", lambda d: False)
    ran = []
    monkeypatch.setattr(imaging, "run", lambda cmd, **k: ran.append(cmd) or {"success": True})
    monkeypatch.setattr("core.mount_plan.register_exported_image", lambda *a, **k: None)
    total = 10 * 1024 ** 3
    monkeypatch.setattr(imaging.shutil, "disk_usage", lambda p: type("U", (), {"free": 1024 ** 3 + 100,
                                                                              "total": total})())
    monkeypatch.setattr("core.diskguard.check", lambda p: {"required_bytes": 1024 ** 3})
    fn = getattr(imaging.vmdk_export_raw, "fn", imaging.vmdk_export_raw)
    out = str(root / "analysis" / "exports" / "CORP-WS01.raw")
    res = fn(top, out)                               # 8 bytes needed + a 1 GiB floor: fits
    assert ran and ran[0][:4] == ["qemu-img", "convert", "-O", "raw"] and ran[0][4].startswith("json:{")
    monkeypatch.setattr("core.diskguard.check", lambda p: {"required_bytes": 1024 ** 3 + 1000})
    res = fn(top, out, force_reexport=True)
    assert res["success"] is False and "the case volume keeps free" in res["error"]


def test_no_case_identifiers_are_baked_into_the_module():
    """The module knows formats, qemu and FUSE; no host, user or file of any
    case reaches its logic."""
    src = Path("core/raw_views.py").read_text()
    code = re.sub(r'"""(?:.|\n)*?"""', "", src)
    code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#")).lower()
    for token in ("corp-ws01", "corp-fs01", "corp-dc01", "jane.doe", "203.0.113", "2031"):
        assert token not in code, token


# ── review fixes: no views on the host, the VHD copy qemu reads, root bypasses ──

def test_on_a_host_without_views_the_readers_name_the_copy(tmp_path, monkeypatch):
    from core import contents_index as ci
    from core.mount_plan import _classify_containers, save_mount_plan
    from tools import sleuthkit
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "fusermount3 is not installed")
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    vmdk = _write(root / "evidence" / "CORP-WS01.vmdk", b"KDMV")
    vhdx = _write(root / "evidence" / "CORP-WS02.vhdx", b"vhdxfile")
    images = _entries(root, vmdk, vhdx)
    _classify_containers(root, images)
    save_mount_plan(root, {"images": images})
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    _img, refusal = sleuthkit._tsk_readable(vmdk)
    assert refusal and "img.vmdk_export_raw copies it" in refusal["error"]
    readable, why = ci._readable(root, vhdx)
    assert readable == "" and why.startswith(rv.NO_HOST_VIEWS)


def test_the_vhd_type_is_checked_in_the_copy_qemu_reads(tmp_path, monkeypatch):
    path = tmp_path / "ev" / "CORP-WS01.vhd"
    _vhd(path, disk_type=3)
    data = bytearray(path.read_bytes())
    data[60:64] = struct.pack(">I", 4)               # the start copy says differencing, the end dynamic
    path.write_bytes(bytes(data))
    monkeypatch.setattr(rv, "_qemu_info", FakeQemu({str(path): _info("vpc", str(path))}))
    assert "VHD of type 4" in rv.probe(str(path))["refused"]


def test_root_is_refused_on_a_view_however_the_command_names_it(tmp_path, monkeypatch):
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    os.makedirs(os.path.dirname(view))
    Path(view).write_bytes(b"")
    uid = os.getuid()
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(os.path.realpath(view), "fuse", ["rw", f"user_id={uid}"])])
    link = tmp_path / "link-to-view"
    os.symlink(view, link)
    for argv, cwd in ((["foremost", "-i", str(link)], None),
                      (["foremost", f"-i{view}"], None),
                      (["sh", "-c", f"cat {view} > /dev/null"], None),
                      (["foremost", "-i", "mnt/CORP-WS01/disk"], str(tmp_path / "CASE"))):
        assert rv.sudo_refusal(argv, cwd), argv


def test_a_refused_probe_is_kept_until_the_image_or_its_folder_changes(tmp_path, monkeypatch):
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    q = FakeQemu({top: _info("qcow2", top, **{"backing-filename": "nbd://127.0.0.1:10809/x"})})
    monkeypatch.setattr(rv, "_qemu_info", q)
    c = rv.probe(top)
    assert c["refused"] and rv.probe_is_current(c)
    _write(tmp_path / "ev" / "CORP-WS01-new.qcow2", b"QFI\xfb")    # a file added beside it
    assert not rv.probe_is_current(c)


# ── review fixes: the guards no other test would miss ─────────────────────

def test_probes_and_starts_never_run_through_the_executor(tmp_path, monkeypatch):
    """A view's probe and start are infrastructure, never an executor entry
    that the ledger could read as a read of the image."""
    def _executor(*a, **k):
        raise AssertionError("core.executor.run called")

    monkeypatch.setattr("core.executor.run", _executor)
    calls = []

    def _sub(argv, **k):
        calls.append(argv[0])
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"format": "qcow2"}), stderr="")

    monkeypatch.setattr(rv.subprocess, "run", _sub)
    top = _qcow2(tmp_path / "ev" / "CORP-WS01.qcow2")
    assert rv._qemu_info(top, "qcow2")[0] == {"format": "qcow2"}
    assert rv._start([{"path": top, "format": "qcow2"}], str(tmp_path / "mnt" / "x" / "disk")) == ""
    assert {"qemu-storage-daemon"} <= set(calls)


def test_the_run_end_teardown_keeps_what_running_jobs_read(tmp_path, monkeypatch):
    from agent import cli
    held = {str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")}
    monkeypatch.setattr("core.raw_views.held_by_running_jobs", lambda case: set(held))
    seen = {}

    def _unmount(path, proc_mounts=None, spare=frozenset()):
        seen.update(path=path, spare=set(spare))
        return {"unmounted": [], "failed": [], "remaining": []}

    monkeypatch.setattr("core.mounts.unmount_all_under", _unmount)
    ui = type("UI", (), {"info": lambda self, m: None, "warn": lambda self, m: None})()
    cli._teardown_local_mounts(tmp_path / "CASE", ui)
    assert seen == {"path": str(tmp_path / "CASE"), "spare": held}


def test_a_root_job_on_a_view_is_refused_at_its_start(tmp_path, monkeypatch):
    from tools import jobs
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    uid = os.getuid()
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(rv._norm(view), "fuse", ["rw", f"user_id={uid}"])])
    monkeypatch.setattr(jobs, "_jobs_root", lambda: pytest.fail("refused before any job dir"))
    res = jobs._start_job("bulk_extractor", {"image_path": view, "output_dir": str(tmp_path / "out")})
    assert res["success"] is False and res["gate"] == "sudo_reads_user_fuse"


def test_a_read_through_the_view_opens_its_image_and_nothing_like_it_does(tmp_path):
    from core.evidence_access import record_open_from_tool
    from core.mount_plan import load_mount_plan, save_mount_plan
    root = tmp_path / "CASE"
    a = _qcow2(root / "evidence" / "CORP-WS01.qcow2")
    b = _qcow2(root / "evidence" / "CORP-WS02.qcow2")
    save_mount_plan(root, {"images": [
        {"path": a, "basename": "CORP-WS01.qcow2", "stem": "CORP-WS01", "mount_stem": "CORP-WS01",
         "media_role": "disk", "access_gated": True, "action": "plan_only"},
        {"path": b, "basename": "CORP-WS02.qcow2", "stem": "CORP-WS02", "mount_stem": "CORP-WS02",
         "media_role": "disk", "access_gated": True, "action": "plan_only"}]})
    for near in ("mnt/CORP-WS01/disk-x", "mnt/CORP-WS01/diskette"):
        record_open_from_tool(root, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": near}), success=True)
        assert not any(i.get("status") == "opened" for i in load_mount_plan(root)["images"]), near
    record_open_from_tool(root, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": "mnt/CORP-WS01/disk"}),
                          success=True)
    status = {i["basename"]: i.get("status") for i in load_mount_plan(root)["images"]}
    assert status == {"CORP-WS01.qcow2": "opened", "CORP-WS02.qcow2": None}


# ── the plan written by several processes at once ────────────────────────

def test_processes_recording_views_at_once_keep_every_entry(tmp_path):
    """Readers in several processes record their views and failures on the
    plan at once (a run, a dashboard chat, the copy tool). Every entry and
    every process's last write must survive: no torn plan read and saved
    back empty, no update saved over by a writer that never loaded it."""
    import sys
    from core.mount_plan import load_mount_plan, save_mount_plan
    root = tmp_path / "CASE"
    paths = [_qcow2(root / "evidence" / f"CORP-WS{n:02d}.qcow2") for n in range(1, 7)]
    save_mount_plan(root, {"images": [{"path": p, "basename": Path(p).name, "media_role": "disk",
                                       "action": "plan_only"} for p in paths]})
    repo = Path(__file__).resolve().parents[2]
    child = (
        "import sys; sys.path.insert(0, sys.argv[1]); from core import raw_views as rv\n"
        "root, path = sys.argv[2], sys.argv[3]\n"
        "view = path + '.view'\n"
        "for n in range(40):\n"
        "    rv._record(root, {'path': path}, view, path, 1000 + n)\n"
        "    rv._fail(root, {'path': path}, f'invented failure {n}')\n"
        "rv._record(root, {'path': path}, view, path, 999999)\n")
    procs = [subprocess.Popen([sys.executable, "-c", child, str(repo), str(root), p],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for p in paths]
    errors = [p.communicate(timeout=240)[1] for p in procs]
    assert all(p.returncode == 0 for p in procs), errors
    images = {i["path"]: i for i in load_mount_plan(root)["images"]}
    assert sorted(images) == sorted(paths)
    assert all(images[p]["mount_result"]["raw_view_pid"] == 999999 for p in paths), \
        {Path(p).name: images[p].get("mount_result") for p in paths}


# ── the evidence guard and a raw view's clock ─────────────────────────────

def _served(monkeypatch, view: Path, source: str, *, writable=False, daemons: int = 1, mounts: int = 1,
            pid: int = 4242):
    """``view`` as qemu-storage-daemon ``pid`` of this user serves it."""
    mp = rv._norm(str(view))
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [
        {"pid": pid, "mountpoint": mp, "source": source, "writable": writable}] * daemons)
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(mp, "fuse", ["rw", "nosuid", "nodev"])] * mounts)
    monkeypatch.setattr(rv, "held_files", lambda p, proc="/proc": [source] if p == pid else [])


def _stopped(monkeypatch, view: Path, *, stale: bool = False):
    """The daemon is gone: the placeholder is a plain file again, or with
    ``stale`` the mount is still in the table and answers no stat."""
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [])
    monkeypatch.setattr(rv, "held_files", lambda p, proc="/proc": [])
    mp = rv._norm(str(view))
    monkeypatch.setattr(rv, "_proc_mounts", lambda: [(mp, "fuse", ["rw"])] if stale else [])
    if stale:
        monkeypatch.setattr(os, "lstat", lambda p, *a, **k: (_ for _ in ()).throw(OSError(107, "ENOTCONN"))
                            if str(p) == str(view) else os.stat(p, *a, follow_symlinks=False, **k))


VIEW_CHANGED = {"change": "raw view changed"}


def test_the_evidence_guard_compares_a_live_views_source_in_its_place(tmp_path, monkeypatch):
    """qemu's FUSE export reports the current time as a view's mtime on every
    stat; the guard's before/after lstat would call every read through a view
    an evidence modification. A live read-only view is replaced by the files
    its daemon reads; the lock beside it and anything else is compared."""
    from core import evidence_guard
    root = tmp_path / "CASE"
    source = _write(root / "evidence" / "CORP-WS01.qcow2", b"QFI\xfb", size=16)
    view = root / "mnt" / "CORP-WS01" / "disk"
    lock = view.with_name(rv.LOCK_NAME)
    other = root / "mnt" / "CORP-WS01" / "notes.txt"
    for f in (view, lock, other):
        _write(f, b"x", size=16)
    _served(monkeypatch, view, source)
    cmd = ["fls", "-r", "-o", "2048", str(view)]
    before = evidence_guard.snapshot_evidence_refs(cmd)
    assert evidence_guard._is_view(before[str(view)]) and {source, str(lock), str(other)} <= set(before)
    os.utime(view, ns=(1, 2))                         # the daemon's clock moves on
    assert evidence_guard.evidence_changes(before, cmd) == []
    for f in (source, str(lock), str(other)):        # the evidence behind it, the lock, a file beside it
        os.utime(f, ns=(3, 4))
        assert evidence_guard.evidence_changes(before, cmd) == [{"path": f, "change": "modified"}], f
        before = evidence_guard.snapshot_evidence_refs(cmd)


@pytest.mark.parametrize("served", [
    {"writable": True}, {"writable": None}, {"writable": "off"},   # a writable export, or not said false
    {"daemons": 2}, {"daemons": 0},                                # two daemons there, or none
    {"mounts": 2}, {"mounts": 0},                                  # a mount on top, or not mounted
])
def test_a_view_not_served_read_only_by_one_daemon_is_compared_as_itself(tmp_path, monkeypatch, served):
    view = _write(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk", b"x", size=16)
    _served(monkeypatch, Path(view), str(tmp_path / "CASE" / "evidence" / "CORP-WS01.qcow2"), **served)
    assert rv.view_sources(view) is None


def test_a_served_view_names_its_daemon_and_its_files(tmp_path, monkeypatch):
    view = _write(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk", b"x", size=16)
    source = str(tmp_path / "CASE" / "evidence" / "CORP-WS01.qcow2")
    _served(monkeypatch, Path(view), source)
    assert rv.view_sources(view) == (4242, [source])


def test_only_a_disk_under_mnt_can_be_a_view(tmp_path, monkeypatch):
    elsewhere = tmp_path / "CASE" / "evidence" / "CORP-WS01" / "disk"
    _served(monkeypatch, elsewhere, "/x")
    assert rv.view_sources(str(elsewhere)) is None
    lock = tmp_path / "CASE" / "mnt" / "CORP-WS01" / rv.LOCK_NAME
    _served(monkeypatch, lock, "/x")
    assert rv.view_sources(str(lock)) is None


def test_a_path_the_second_snapshot_misses_is_read_again(tmp_path, monkeypatch):
    """A view that stops mid-command drops its sources from the second
    snapshot: unchanged files are not reported removed."""
    from core import evidence_guard
    root = tmp_path / "CASE"
    source = _write(root / "evidence" / "CORP-WS01.qcow2", b"QFI\xfb", size=16)
    view = _write(root / "mnt" / "CORP-WS01" / "disk", b"x", size=16)
    _served(monkeypatch, Path(view), source)
    cmd = ["fls", view]
    before = evidence_guard.snapshot_evidence_refs(cmd)
    _stopped(monkeypatch, Path(view))
    changes = evidence_guard.evidence_changes(before, cmd)
    assert {"path": source, "change": "removed"} not in changes
    assert [c["path"] for c in changes] == [view]     # marker against stat: the view changed, no source did
    assert changes == [{"path": view, **VIEW_CHANGED}]


def _view_case(tmp_path, monkeypatch):
    from core import evidence_guard
    root = tmp_path / "CASE"
    source = _write(root / "evidence" / "CORP-WS01.qcow2", b"QFI\xfb", size=16)
    view = _write(root / "mnt" / "CORP-WS01" / "disk", b"x", size=16)
    return evidence_guard, Path(view), source


def test_a_daemon_stopping_under_the_command_is_a_view_change_not_a_created_file(tmp_path, monkeypatch):
    """Clean stop: the placeholder is a plain file again; stale stop: the
    mount stays in the table and every stat fails. Neither is silent and
    neither reads as a file appearing."""
    eg, view, source = _view_case(tmp_path, monkeypatch)
    cmd = ["fls", str(view)]
    _served(monkeypatch, view, source)
    before = eg.snapshot_evidence_refs(cmd)
    _stopped(monkeypatch, view)
    assert eg.evidence_changes(before, cmd) == [{"path": str(view), **VIEW_CHANGED}]
    _stopped(monkeypatch, view, stale=True)
    assert eg.snapshot_evidence_refs(cmd)[str(view)] is None
    assert eg.evidence_changes(before, cmd) == [{"path": str(view), **VIEW_CHANGED}]


def test_a_view_coming_up_under_the_command_is_a_view_change_not_a_created_source(tmp_path, monkeypatch):
    eg, view, source = _view_case(tmp_path, monkeypatch)
    cmd = ["fls", str(view)]
    _stopped(monkeypatch, view)
    before = eg.snapshot_evidence_refs(cmd)
    assert source not in before
    _served(monkeypatch, view, source)
    assert eg.evidence_changes(before, cmd) == [{"path": str(view), **VIEW_CHANGED}]


def test_a_daemon_restarting_with_the_same_files_is_a_view_change(tmp_path, monkeypatch):
    eg, view, source = _view_case(tmp_path, monkeypatch)
    cmd = ["fls", str(view)]
    _served(monkeypatch, view, source, pid=4242)
    before = eg.snapshot_evidence_refs(cmd)
    _served(monkeypatch, view, source, pid=5555)
    assert eg.evidence_changes(before, cmd) == [{"path": str(view), **VIEW_CHANGED}]


def test_a_source_written_beside_a_view_change_is_still_modified(tmp_path, monkeypatch):
    """A write to the evidence is reported in both directions: the daemon
    stopping (the source is re-read) and the view coming up (the source was
    named by the command, so its first snapshot holds its stat)."""
    eg, view, source = _view_case(tmp_path, monkeypatch)
    cmd = ["fls", str(view)]
    _served(monkeypatch, view, source)
    before = eg.snapshot_evidence_refs(cmd)
    _stopped(monkeypatch, view)
    os.utime(source, ns=(3, 4))
    both = [{"path": source, "change": "modified"}, {"path": str(view), **VIEW_CHANGED}]
    assert eg.evidence_changes(before, cmd) == both
    cmd = ["cmp", str(view), source]
    before = eg.snapshot_evidence_refs(cmd)
    _served(monkeypatch, view, source)
    os.utime(source, ns=(5, 6))
    assert eg.evidence_changes(before, cmd) == both


def test_a_view_the_second_snapshot_misses_is_read_again_as_a_view(tmp_path, monkeypatch):
    """A served view whose key the second snapshot did not reach (a listing
    past the cap) is re-read as a view, marker against marker: no change."""
    eg, view, source = _view_case(tmp_path, monkeypatch)
    cmd = ["fls", str(view)]
    _served(monkeypatch, view, source)
    before = eg.snapshot_evidence_refs(cmd)
    monkeypatch.setattr(eg, "snapshot_evidence_refs", lambda c: {})
    assert eg.evidence_changes(before, cmd) == []


def test_held_files_are_the_regular_files_a_process_holds(tmp_path):
    held = _write(tmp_path / "ev" / "CORP-WS01.qcow2", b"QFI\xfb", size=16)
    fd = tmp_path / "proc" / "77" / "fd"
    fd.mkdir(parents=True)
    os.symlink(held, fd / "3")
    os.symlink(str(tmp_path / "ev"), fd / "4")       # a directory is no source
    assert rv.held_files(77, proc=str(tmp_path / "proc")) == [held]


# ── a VMDK's extents are checked before any qemu call ──────────────────

def _sparse_with_descriptor(path: Path, extent_name: str, capacity: int = 8192, desc_size: int = 2,
                            line: str = "", desc_sector: int = 1, lead: str = "") -> str:
    """A hosted sparse extent (KDMV) whose embedded descriptor names
    ``extent_name`` (or holds ``line``): descriptor at ``desc_sector``,
    ``lead`` before its CID lines. With capacity 0 qemu reads that
    descriptor as a full one and opens its extents."""
    head = bytearray(512)
    head[0:4] = b"KDMV"
    struct.pack_into("<I", head, 4, 1)
    struct.pack_into("<Q", head, 12, capacity)
    struct.pack_into("<QQ", head, 28, desc_sector, desc_size)
    desc = (f'# Disk DescriptorFile\n{lead}version=1\nCID=0a1b2c3d\nparentCID=ffffffff\n'
            f'createType="monolithicSparse"\n{line or f"RW 8192 SPARSE {chr(34)}{extent_name}{chr(34)}"}\n').encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(head) + bytes(512 * (desc_sector - 1)) + desc.ljust(1024, b"\0") + bytes(2048))
    return str(path)


@pytest.mark.parametrize("name", ["nbd://127.0.0.1:10809/x", "http://203.0.113.7/x.vmdk",
                                  'json:{"driver": "file", "filename": "/etc/hostname"}'])
def test_a_network_extent_is_refused_before_any_qemu_call(tmp_path, monkeypatch, name):
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    text = _descriptor(tmp_path / "ev" / "CORP-WS01.vmdk", [name])
    sparse = _sparse_with_descriptor(tmp_path / "ev" / "CORP-WS02.vmdk", name)
    # A json: name holds quotes, which no strict extent line can: refused as
    # a line qemu may read another way.
    words = "another way" if '"' in name else "not a plain file"
    for top in (text, sparse):
        assert words in rv.probe(top)["refused"], top
    assert q.calls == []


def test_an_absolute_or_missing_extent_is_refused_before_any_qemu_call(tmp_path, monkeypatch):
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    inside = _write(tmp_path / "ev" / "CORP-WS01-flat.vmdk", MBR)
    absolute = _descriptor(tmp_path / "ev" / "CORP-WS01.vmdk", [inside])
    missing = _descriptor(tmp_path / "ev" / "CORP-WS02.vmdk", ["CORP-WS02-flat.vmdk"])
    assert "an absolute path" in rv.probe(absolute)["refused"]
    assert "cannot be opened" in rv.probe(missing)["refused"]
    assert q.calls == []


def test_a_renamed_sparse_file_keeps_its_stale_extent_name(tmp_path, monkeypatch):
    """qemu reads a sparse file as its own one extent: the name its embedded
    descriptor gives (from before a rename) need not exist."""
    top = _sparse_with_descriptor(tmp_path / "ev" / "CORP-WS01.vmdk", "orig.vmdk")
    q = FakeQemu({top: _info("vmdk", top, **{"format-specific": {"type": "vmdk", "data": {
        "extents": [{"filename": top}]}}})})
    monkeypatch.setattr(rv, "_qemu_info", q)
    c = rv.probe(top)
    assert not c["refused"] and q.calls == [(top, "vmdk")]


def test_opened_outside_counts_any_socket_the_daemon_holds(tmp_path, monkeypatch):
    import stat as st
    folder = tmp_path / "ev"
    folder.mkdir()
    fd = tmp_path / "proc" / "123" / "fd"
    fd.mkdir(parents=True)
    os.symlink("socket:[4242]", fd / "11")
    real_stat = os.stat

    def _stat(path, *a, **k):
        if str(path).endswith("/fd/11"):
            return os.stat_result((st.S_IFSOCK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path, *a, **k)

    monkeypatch.setattr(rv.os, "stat", _stat)
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc")) == "socket:[4242]"


def _text_vmdk(path: Path, body: str, lead: str = "") -> str:
    """A text descriptor; ``lead`` goes before its CID lines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(('# Disk DescriptorFile\n' + lead + 'version=1\nCID=0a1b2c3d\nparentCID=ffffffff\n'
                      'createType="monolithicFlat"\n' + body).encode())
    return str(path)


# More than qemu's 10 KiB CID window, as comment lines.
_PAST_CID_WINDOW = "# padding padding padding padding\n" * 340


@pytest.mark.parametrize("form,words", [
    ("signed sectors", "another way"), ("no space before the type", "another way"),
    ("no space before the name", "another way"), ("after 70 KiB of comments", "an absolute path"),
    ("CR line ends", "an absolute path"),
    ("a capacity-0 sparse file with descriptor size 0", "lies outside the image's folder"),
    ("a name over qemu's 511 bytes", "another way"), ("past the window with no NUL", "runs past"),
    ("a FIFO named by a capacity-0 sparse file", "not a regular file"),
    ("a sparse extent holding a descriptor of its own", "a descriptor of its own"),
    ("CID lines after 11 KiB of comments", "10 KiB"),
    ("a capacity-0 sparse file with its CID lines after 11 KiB of comments", "10 KiB"),
    ("a sparse file whose descriptor starts at sector 2", "10 KiB from the file's start (from its second sector "
                                                           "in a sparse file), up to the first NUL")])
def test_an_extent_qemu_could_read_another_way_is_refused_before_any_qemu_call(tmp_path, monkeypatch, form, words):
    """qemu reads a descriptor with sscanf, up to 1 MiB, from a sparse file's
    descriptor offset whatever its size field says, and its CID lines from
    the first 10 KiB at byte 0 (text) or 512 (sparse) up to the first NUL,
    failing with no message when they are not there: a check that reads any
    of these forms otherwise lets qemu open a file outside the folder before
    the check after the open can refuse, or lets qemu fail with the cause
    unnamed. Each is refused from the file alone."""
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    ev = tmp_path / "ev"
    outside = _write(tmp_path / "outside.bin", MBR)
    flat = _write(ev / "CORP-WS01-flat.vmdk", MBR)
    top = ev / "CORP-WS01.vmdk"
    if form == "signed sectors":
        _text_vmdk(top, f'RW +2048 FLAT "{outside}" 0\n')
    elif form == "no space before the type":
        _text_vmdk(top, f'RW 2048FLAT "{outside}" 0\n')
    elif form == "no space before the name":
        _text_vmdk(top, f'RW 2048 FLAT"{outside}" 0\n')
    elif form == "after 70 KiB of comments":
        _text_vmdk(top, "# padding padding padding padding\n" * 2100 + f'RW 2048 FLAT "{outside}" 0\n')
    elif form == "CR line ends":
        top.write_bytes(('# Disk DescriptorFile\rversion=1\rCID=0a1b2c3d\rparentCID=ffffffff\r'
                         f'createType="monolithicFlat"\rRW 2048 FLAT "{outside}" 0\r').encode())
    elif form == "a capacity-0 sparse file with descriptor size 0":
        _sparse_with_descriptor(top, "../outside.bin", capacity=0, desc_size=0)
    elif form == "a name over qemu's 511 bytes":
        _text_vmdk(top, f'RW 2048 FLAT "{"sub/" * 128}../../{os.path.basename(flat)}" 0\n')
    elif form == "past the window with no NUL":
        _text_vmdk(top, "# x\n" * 262_144 + 'RW 2048 FLAT "CORP-WS01-flat.vmdk" 0\n')
    elif form == "a FIFO named by a capacity-0 sparse file":
        os.mkfifo(ev / "queue.vmdk")
        _sparse_with_descriptor(top, "queue.vmdk", capacity=0)
    elif form == "CID lines after 11 KiB of comments":
        _text_vmdk(top, 'RW 2048 FLAT "CORP-WS01-flat.vmdk" 0\n', lead=_PAST_CID_WINDOW)
    elif form == "a capacity-0 sparse file with its CID lines after 11 KiB of comments":
        _sparse_with_descriptor(top, "CORP-WS01-flat.vmdk", capacity=0, lead=_PAST_CID_WINDOW)
    elif form == "a sparse file whose descriptor starts at sector 2":
        # qemu reads the CID window from sector 1, all zeros here: its strstr
        # stops at the first NUL and never reaches the lines at sector 2.
        _sparse_with_descriptor(top, "CORP-WS01-flat.vmdk", desc_sector=2)
    else:
        _sparse_with_descriptor(ev / "CORP-WS01-s001.vmdk", "../outside.bin", capacity=0)
        _text_vmdk(top, 'RW 8192 SPARSE "CORP-WS01-s001.vmdk"\n')
    assert words in rv.probe(str(top))["refused"], form
    assert q.calls == []


def test_extent_lines_in_the_strict_form_still_open(tmp_path, monkeypatch):
    """Tabs, a ZERO extent, comments and lines whose first word is no access
    mode pass the check; the extents are then qemu's to open."""
    ev = tmp_path / "ev"
    _write(ev / "CORP-WS01-flat.vmdk", MBR)
    top = _text_vmdk(ev / "CORP-WS01.vmdk", '# RW 1 FLAT "/elsewhere" 0\nddb.adapterType = "lsilogic"\n'
                                            'RW\t2048\tFLAT\t"CORP-WS01-flat.vmdk"\t0\nRW 2048 ZERO\n')
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    rv.probe(top)
    # A descriptor past 64 KiB is read to its end, as qemu reads it (1 MiB).
    long = _text_vmdk(ev / "CORP-WS02.vmdk", "# padding padding padding padding\n" * 2100
                      + 'RW 2048 FLAT "CORP-WS01-flat.vmdk" 0\n')
    rv.probe(long)
    # The CID lines at the top pass qemu's 10 KiB CID window however far
    # below them the extent line sits.
    late = _text_vmdk(ev / "CORP-WS03.vmdk", _PAST_CID_WINDOW + 'RW 2048 FLAT "CORP-WS01-flat.vmdk" 0\n')
    rv.probe(late)
    assert q.calls == [(top, "vmdk"), (long, "vmdk"), (late, "vmdk")]


@pytest.mark.parametrize("kind", ["VMFSSPARSE", "SESPARSE", "FLAT"])
def test_an_extent_of_any_type_holding_a_descriptor_is_refused_before_any_qemu_call(tmp_path, monkeypatch, kind):
    """qemu reads more than SPARSE extents through its sparse opener, which
    takes a capacity-0 sparse file for a descriptor and opens what it names:
    whatever the line's type says, such a file is refused."""
    q = FakeQemu({})
    monkeypatch.setattr(rv, "_qemu_info", q)
    ev = tmp_path / "ev"
    _write(tmp_path / "outside.bin", MBR)
    _sparse_with_descriptor(ev / "CORP-WS01-s001.vmdk", "../outside.bin", capacity=0)
    top = _text_vmdk(ev / "CORP-WS01.vmdk", f'RW 8192 {kind} "CORP-WS01-s001.vmdk"{" 0" if kind == "FLAT" else ""}\n')
    assert "a descriptor of its own" in rv.probe(top)["refused"]
    assert q.calls == []


# ── a repaired view: an NTFS boot sector without its end marker ───────────

def _ntfs_boot(marker: bool) -> bytes:
    """An invented NTFS boot sector: OEM name, 512-byte sectors, 8 per
    cluster, 100 sectors; the jump and the boot code zero, the end marker
    present or not."""
    b = bytearray(512)
    b[3:11] = b"NTFS    "
    b[11:13] = (512).to_bytes(2, "little")
    b[13] = 8
    b[40:48] = (100).to_bytes(8, "little")
    if marker:
        b[510:512] = b"\x55\xaa"
    return bytes(b)


def _stub_disk(marker: bool, start: int = 63) -> bytes:
    """64 KiB: an MBR naming one NTFS partition at ``start``, its boot
    sector with or without the end marker."""
    mbr = bytearray(MBR)
    mbr[446:462] = bytes([0x80, 0, 0, 0, 0x07, 0, 0, 0]) + struct.pack("<II", start, 100)
    disk = bytearray(65536)
    disk[:512] = mbr
    disk[start * 512:start * 512 + 512] = _ntfs_boot(marker)
    return bytes(disk)


def _repaired_case(tmp_path, monkeypatch, **host) -> tuple[Path, dict, str, str, str, "Host"]:
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    overlay = rv.overlay_path(root, entry)
    h = Host(monkeypatch, serve=_stub_disk(False), repaired=_stub_disk(True), **host)
    return root, entry, top, view, overlay, h


def test_a_containers_view_is_checked_once_and_restarted_over_the_repair_overlay(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    assert rv.ensure(root, entry) == (view, "")
    # The plain start, the check on the live view, the overlay, the restart.
    assert host.started == [(top, view), (overlay, view)]
    assert host.overlays == [(overlay, top, [63 * 512])]
    img = load_mount_plan(root)["images"][0]
    c, mr = img["container"], img["mount_result"]
    assert c["repair"] == [63 * 512] and c["repair_checked"] is True and c["repair_overlay_fp"] == rv._fp(overlay)
    assert mr["raw_view_source"] == top and mr["raw_view_top"] == overlay and mr["raw_view_pid"] == 4243
    assert ("its NTFS boot sector at sector 63 lacks the 0x55AA end marker; the view restores those "
            "two bytes and nothing else") in img["reason"]
    assert "collection" not in img["reason"] and "next" not in img["reason"].lower()
    # Up and checked: reused without a start, a probe or a check.
    assert rv.ensure(root, entry) == (view, "")
    assert len(host.started) == 2 and len(host.overlays) == 1
    from core.mount_plan import live_raw_view
    assert live_raw_view(root, top) == view


def test_a_plain_daemon_on_an_entry_with_a_repair_is_replaced_never_adopted(tmp_path, monkeypatch):
    from core.mount_plan import save_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch, state="live")
    Path(overlay).parent.mkdir(parents=True)
    Path(overlay).write_bytes(b"QFI\xfb")
    entry["container"].update(repair=[63 * 512], repair_checked=True, repair_overlay_fp=rv._fp(overlay))
    save_mount_plan(root, {"images": [entry]})
    host.daemons = [{"pid": 77, "mountpoint": rv._norm(view), "source": top, "files": [top]}]
    host.alive.add(77)
    assert rv.ensure(root, entry) == (view, "")
    assert 77 in host.stopped and host.started == [(overlay, view)]
    assert host.overlays == []                       # the overlay on disk is the one recorded: kept


def test_a_repaired_view_whose_daemon_died_restarts_over_the_existing_overlay(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan, save_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch, state="live")
    Path(overlay).parent.mkdir(parents=True)
    Path(overlay).write_bytes(b"QFI\xfb")
    entry["container"].update(repair=[63 * 512], repair_checked=True, repair_overlay_fp=rv._fp(overlay))
    entry["mount_result"] = {"raw_view": view, "raw_view_source": top, "raw_view_top": overlay,
                             "raw_view_pid": 999}
    save_mount_plan(root, {"images": [entry]})
    assert rv.ensure(root, entry) == (view, "")      # no "files changed" failure: the repair keys are no probe keys
    assert host.started == [(overlay, view)] and host.overlays == []
    assert "view_error" not in load_mount_plan(root)["images"][0]["mount_result"]
    # The overlay replaced by another file: rebuilt, never a silent plain view.
    host.daemons, host.state = [], "absent"
    Path(overlay).write_bytes(b"QFI\xfb" + b"\0")
    assert rv.ensure(root, entry) == (view, "")
    assert host.overlays == [(overlay, top, [63 * 512])] and host.started[-1] == (overlay, view)


def test_the_probe_keys_leave_the_repair_out():
    assert set(rv._PROBE_KEYS).isdisjoint({"repair", "repair_checked", "repair_error", "repair_overlay_fp"})


def test_a_failed_overlay_build_leaves_the_plain_view_and_records_why(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch,
                                                           repair_error="qemu-io is not installed")
    assert rv.ensure(root, entry) == (view, "")
    assert host.started == [(top, view)]              # the plain daemon stays; no restart for nothing
    img = load_mount_plan(root)["images"][0]
    c = img["container"]
    assert c["repair"] == [63 * 512] and c["repair_checked"] is True
    assert c["repair_error"] == "qemu-io is not installed" and "repair_overlay_fp" not in c
    assert img["mount_result"]["raw_view_top"] == top
    assert ("no repaired view is served (qemu-io is not installed): the Sleuth Kit refuses it as it is"
            in img["reason"])
    # Not tried again on every read: the plain view is reused as recorded.
    assert rv.ensure(root, entry) == (view, "")
    assert len(host.started) == 1 and len(host.overlays) == 1


def test_a_view_a_running_job_reads_is_restarted_for_the_repair_on_a_later_ensure(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    host.held = {view}
    assert rv.ensure(root, entry) == (view, "")
    assert host.started == [(top, view)] and host.overlays == []
    assert load_mount_plan(root)["images"][0]["container"]["repair"] == [63 * 512]   # the result is recorded
    host.held = set()
    assert rv.ensure(root, entry) == (view, "")
    assert host.started == [(top, view), (overlay, view)]


def test_a_view_that_cannot_be_read_for_the_check_stays_plain_and_unchecked(tmp_path, monkeypatch):
    import core.artifact_kind as ak
    from core.mount_plan import load_mount_plan
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    reads = []

    def _unreadable(device):
        reads.append(device)
        raise OSError(errno.ENOTCONN, "Transport endpoint is not connected")

    monkeypatch.setattr(ak, "unsigned_ntfs_boot_sectors", _unreadable)
    assert rv.ensure(root, entry) == (view, "")
    c = load_mount_plan(root)["images"][0]["container"]
    assert "repair_checked" not in c and "Transport endpoint" in c["repair_error"]
    assert host.started == [(top, view)] and reads == [view]
    assert rv.ensure(root, entry) == (view, "") and reads == [view]      # not retried on every call


def test_an_unchecked_live_view_is_checked_through_the_lock_once(tmp_path, monkeypatch):
    # An entry from before the check (a live view, no repair_checked) is
    # not reused as it is: the check runs once, then the fast path holds.
    from core.mount_plan import load_mount_plan, save_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    view = rv.view_path(root, entry)
    entry["mount_result"] = {"raw_view": view, "raw_view_source": top, "raw_view_pid": 4242}
    save_mount_plan(root, {"images": [entry]})
    Path(view).parent.mkdir(parents=True)
    Path(view).write_bytes(_stub_disk(True))         # a sound disk: nothing to repair
    host = Host(monkeypatch, state="live", alive={4242},
                daemons=[{"pid": 4242, "mountpoint": rv._norm(view), "source": top, "files": [top]}])
    assert rv.ensure(root, entry) == (view, "") and not host.started and not host.probed
    c = load_mount_plan(root)["images"][0]["container"]
    assert c["repair_checked"] is True and c["repair"] == []


def test_a_raw_image_with_a_stub_boot_sector_gets_a_view_and_a_sound_one_stays_as_it_was(tmp_path, monkeypatch, views):
    from core.mount_plan import _classify_containers, _container_entry, save_mount_plan
    root = Path(os.path.realpath(tmp_path))
    ev = root / "evidence"
    ev.mkdir()
    stub, sound = ev / "CORP-WS01.dd", ev / "CORP-WS02.dd"
    stub.write_bytes(_stub_disk(False))
    sound.write_bytes(_stub_disk(True))
    images = _entries(root, str(stub), str(sound))
    before = {i["path"]: dict(i) for i in images}
    _classify_containers(root, images)
    by = {os.path.basename(i["path"]): i for i in images}
    c = by["CORP-WS01.dd"]["container"]
    assert c["format"] == "raw" and [n["path"] for n in c["chain"]] == [str(stub)]
    assert c["repair"] == [63 * 512] and c["repair_checked"] is True and c["files"]
    assert by["CORP-WS01.dd"]["reason"].startswith("raw disk image: tsk.*, plaso and the contents index read it "
                                                   "through its read-only raw view mnt/CORP-WS01/disk; its NTFS "
                                                   "boot sector at sector 63 lacks the 0x55AA end marker")
    assert by["CORP-WS01.dd"]["image_type"] == "raw_or_container"
    assert by["CORP-WS02.dd"] == before[str(sound)]                 # byte for byte what it was
    assert by["CORP-WS02.dd"]["reason"].startswith("raw/container") and "container" not in before[str(sound)]
    save_mount_plan(root, {"images": images})
    assert _container_entry(root, stub) is not None and _container_entry(root, sound) is None


def test_the_candidates_are_raw_and_dd_names_and_no_iso(tmp_path):
    from core.mount_plan import _container_candidate
    for name, want in (("a.raw", True), ("a.DD", True), ("a.iso", False), ("a.bin", False), ("a.vhdx", True)):
        p = tmp_path / name
        p.write_bytes(b"\0")
        assert _container_candidate({"path": str(p), "media_role": "disk"}) is want, name


def test_a_stub_listing_stays_settled_and_is_listed_again_once_the_repair_is_recorded(tmp_path, monkeypatch):
    from core import contents_index as ci
    from core.mount_plan import save_mount_plan, update_container
    root = tmp_path / "CASE"
    img = _write(root / "evidence" / "CORP-WS01.vmdk", b"KDMV")
    container = {"format": "vmdk", "chain": [{"path": img, "format": "vmdk", "virtual_size": 8, "actual_size": 1}],
                 "parts": [], "notes": [], "refused": "", "unsupported": "", "files": {img: "fp"}}
    save_mount_plan(root, {"images": [{"path": img, "media_role": "disk", "action": "plan_only",
                                       "container": container}]})
    listing = {"rows": [], "listed": False, "complete": False, "volumes": [], "settled": True,
               "reason": "no filesystem The Sleuth Kit can open",
               "hint": "the NTFS boot sector at sector 63 lacks the 0x55AA end marker"}
    calls = []

    def _list(root, image, readable=None, reason="", progress=None):
        calls.append(image)
        return dict(listing, call_ids=[1])

    monkeypatch.setattr(ci, "_list_image", _list)
    monkeypatch.setattr(ci, "_readable", lambda root, image: (str(root / "mnt" / "CORP-WS01" / "disk"), ""))
    monkeypatch.setattr(ci, "_trace_call_ids", lambda root: {1})
    con = ci._connect(root, create=True)
    out = {"listed": [], "failed": [], "kept": []}
    ci._build_images(con, root, out)
    ci._build_images(con, root, out)
    con.commit()
    assert len(calls) == 1                           # settled: the hint is beside the class, not in it
    assert ci.failed_images(root) == [("evidence/CORP-WS01.vmdk", "no filesystem The Sleuth Kit can open; "
                                       "the NTFS boot sector at sector 63 lacks the 0x55AA end marker")]
    update_container(root, img, dict(container, repair=[63 * 512], repair_checked=True))
    ci._build_images(con, root, out)
    assert len(calls) == 2                           # the view changed: listed again through the repaired one


def test_the_listing_failure_carries_the_marker_hint_beside_its_reason_class(tmp_path, monkeypatch):
    from core import contents_index as ci
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.dd"
    img.parent.mkdir(parents=True)
    img.write_bytes(_stub_disk(False))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "0")
    mmls = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "002:  000:000   0000000063   0000000162   0000000100   NTFS / exFAT (0x07)\n")

    def _run(cmd, timeout):
        if cmd[0] == "mmls":
            return {"success": True, "stdout": mmls, "stderr": "", "exit_code": 0}
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1}

    monkeypatch.setattr(ci, "_run", _run)
    out = ci._list_image(root, str(img))
    assert out["reason"] == "no filesystem The Sleuth Kit can open" and out["settled"] is True
    assert out["hint"].startswith("The NTFS boot sector at sector 63 lacks the 0x55AA end marker (bytes 510-511 "
                                  "hold 00 00). The Sleuth Kit and plaso refuse this volume as it is")
    assert "Raw views are switched off" in out["hint"]


@pytest.mark.parametrize("views, support, expect", [
    ("0", "", "Raw views are switched off (ATLAS_RAW_VIEWS), so no repaired view serves it"),
    ("1", "fusermount3 is not installed", "This host serves no raw views (fusermount3 is not installed), so no repaired view"),
    ("1", "", "No repaired view of it is planned, so no repaired view serves it: mark the volume blocked with this reason."),
])
def test_a_tsk_read_of_a_stub_names_the_sector_and_why_no_view_serves_it(tmp_path, monkeypatch, views, support,
                                                                        expect):
    from unittest.mock import patch
    import core.paths
    from core.mount_plan import save_mount_plan
    from tools.sleuthkit import tsk_fsstat
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.dd"
    img.parent.mkdir(parents=True)
    img.write_bytes(_stub_disk(False))
    save_mount_plan(root, {"images": [{"path": str(img), "media_role": "disk", "action": "plan_only"}]})
    monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(root))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", views)
    monkeypatch.setattr(rv, "host_support", lambda: support)
    mmls = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "002:  000:000   0000000063   0000000162   0000000100   NTFS / exFAT (0x07)\n")

    def run(cmd, **kw):
        if cmd[0] == "mmls":
            return {"success": True, "stdout": mmls, "stderr": ""}
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type"}

    with patch("tools.sleuthkit.run", side_effect=run):
        out = getattr(tsk_fsstat, "fn", tsk_fsstat)(str(img))
    assert out["success"] is False and out["offset_sectors_used"] == 63
    assert out["error"].startswith("The NTFS boot sector at sector 63 lacks the 0x55AA end marker")
    assert expect in out["error"] and "hint" not in out
    assert "collection" not in out["error"] and "write" not in out["error"] and "fix" not in out["error"]
    # A sound sector at the offset: the failure as the tool reported it.
    img.write_bytes(_stub_disk(True))
    with patch("tools.sleuthkit.run", side_effect=run):
        out = getattr(tsk_fsstat, "fn", tsk_fsstat)(str(img))
    assert "hint" not in out and "error" not in out


def test_a_tsk_read_through_a_plain_view_whose_repair_failed_names_the_error(tmp_path, monkeypatch):
    from core.mount_plan import save_mount_plan
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.qcow2"
    view = root / "mnt" / "CORP-WS01" / "disk"
    view.parent.mkdir(parents=True)
    img.parent.mkdir(parents=True)
    img.write_bytes(b"QFI\xfb")
    view.write_bytes(_stub_disk(False))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "")
    save_mount_plan(root, {"images": [{"path": str(img), "basename": "CORP-WS01.qcow2", "stem": "CORP-WS01",
                                       "mount_stem": "CORP-WS01", "media_role": "disk",
                                       "container": {"format": "qcow2", "chain": [{"path": str(img), "format": "qcow2"}],
                                                     "repair": [63 * 512], "repair_checked": True,
                                                     "repair_error": "qemu-io is not installed"}}]})
    hint = rv.repair_hint(root, str(img), str(view), 63 * 512)
    assert hint.endswith("carries them unchanged. Its repaired view could not be built (qemu-io is not installed), "
                         "so no repaired view serves it: mark the volume blocked with this reason.")


def test_opened_outside_allows_the_repair_overlay_beside_the_view(tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    overlay = tmp_path / "mnt" / "CORP-WS01" / "repair.qcow2"
    overlay.parent.mkdir(parents=True)
    overlay.write_bytes(b"QFI\xfb")
    fd = tmp_path / "proc" / "123" / "fd"
    fd.mkdir(parents=True)
    os.symlink(str(overlay), fd / "7")
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc")) == str(overlay)
    assert rv.opened_outside(123, str(folder), proc=str(tmp_path / "proc"), allow={str(overlay)}) == ""


def test_the_repair_overlay_is_built_by_qemu_img_and_qemu_io_on_the_checked_graph(tmp_path, monkeypatch):
    top = str(tmp_path / "evidence" / "CORP-WS01.qcow2")
    overlay = str(tmp_path / "mnt" / "CORP-WS01" / "repair.qcow2")
    Path(overlay).parent.mkdir(parents=True)
    chain = [{"path": top, "format": "qcow2", "virtual_size": 65536, "actual_size": 0}]
    calls = []

    def _sub(argv, **kw):
        calls.append(argv)
        if argv[0] == "qemu-img":
            Path(overlay).write_bytes(b"QFI\xfb")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(rv.shutil, "which", lambda p: f"/usr/bin/{p}")
    monkeypatch.setattr(rv.subprocess, "run", _sub)
    assert rv._repair_overlay(overlay, chain, [63 * 512]) == ""
    assert calls[0] == ["qemu-img", "create", "-q", "-f", "qcow2", overlay, "65536"]
    io = calls[1]
    assert io[:5] == ["qemu-io", "-c", f"write -P 0x55 {63 * 512 + 510} 1", "-c", f"write -P 0xaa {63 * 512 + 511} 1"]
    graph = json.loads(io[5].removeprefix("json:"))
    assert graph["file"]["filename"] == overlay and "read-only" not in graph
    assert graph["backing"] == rv.node_graph(chain) and graph["backing"]["read-only"] is True
    # Without qemu-io: the reason, no file left.
    monkeypatch.setattr(rv.shutil, "which", lambda p: None if p == "qemu-io" else f"/usr/bin/{p}")
    assert rv._repair_overlay(overlay, chain, [63 * 512]) == "qemu-io is not installed"

    def _fail(argv, **kw):
        return subprocess.CompletedProcess(argv, 1, "", "qemu-io: can't open: no such file")

    monkeypatch.setattr(rv.shutil, "which", lambda p: f"/usr/bin/{p}")
    monkeypatch.setattr(rv.subprocess, "run", _fail)
    assert rv._repair_overlay(overlay, chain, [63 * 512]).startswith("the repair overlay could not be built (")
    assert not os.path.exists(overlay)


# ── a raw image without its repaired view, the overlay's one spelling, the
#    retry after a plan build ─────────────────────────────────────────────

def _raw_stub_case(tmp_path, monkeypatch) -> tuple[Path, Path, str]:
    """A case whose one image is a raw .dd with a stub boot sector, its plan
    written on a host that serves views: (root, image, view)."""
    from core.mount_plan import _classify_containers, save_mount_plan
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.dd"
    img.parent.mkdir(parents=True)
    img.write_bytes(_stub_disk(False))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "")
    images = _entries(root, str(img))
    _classify_containers(root, images)
    assert images[0]["container"]["chain"] and "raw view" in images[0]["reason"]
    save_mount_plan(root, {"images": images})
    return root, img, rv.view_path(root, images[0])


def test_a_raw_image_whose_view_this_host_cannot_serve_is_read_as_it_is(tmp_path, monkeypatch):
    from unittest.mock import patch
    import core.paths
    from core.mount_plan import (_classify_containers, _merge_prior_images, load_mount_plan, raw_device_for,
                                 save_mount_plan)
    from tools.sleuthkit import _tsk_readable, tsk_fsstat, tsk_mmls
    root, img, view = _raw_stub_case(tmp_path, monkeypatch)
    monkeypatch.setattr(rv, "host_support", lambda: "fusermount3 is not installed")     # the case on another host
    monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(root))
    # Before any plan build there: the read is not refused for want of the view.
    assert raw_device_for(root, img) == (None, "") and _tsk_readable(str(img)) == (str(img), None)
    assert raw_device_for(root, view) == (str(img), "")          # a call that named the view reads the image
    # The plan build there: the entry reads as a raw image that never had a view.
    fresh = _entries(root, str(img))
    plain = fresh[0]["reason"]
    images = _merge_prior_images(fresh, load_mount_plan(root)["images"])
    _classify_containers(root, images)
    save_mount_plan(root, {"images": images})
    assert images[0]["reason"] == plain and "raw view" not in plain and images[0].get("status") != "access_failed"
    mmls = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "002:  000:000   0000000063   0000000162   0000000100   NTFS / exFAT (0x07)\n")
    ran = []

    def run(cmd, **kw):
        ran.append(cmd)
        if cmd[0] == "mmls":
            return {"success": True, "stdout": mmls, "stderr": ""}
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type"}

    with patch("tools.sleuthkit.run", side_effect=run):
        table = getattr(tsk_mmls, "fn", tsk_mmls)(str(img))
        out = getattr(tsk_fsstat, "fn", tsk_fsstat)(str(img), 63)
    assert table["success"] is True and all(str(img) in c for c in ran)      # the image itself, every read
    assert out["error"].startswith("The NTFS boot sector at sector 63 lacks the 0x55AA end marker")
    assert "This host serves no raw views (fusermount3 is not installed)" in out["error"]
    assert "img.vmdk_export_raw" not in out["error"] and "gate" not in out


def test_a_raw_image_whose_view_does_not_start_is_read_as_it_is_and_never_marked_failed(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan, raw_device_for
    root, img, view = _raw_stub_case(tmp_path, monkeypatch)
    host = Host(monkeypatch, start_ok=False)
    assert raw_device_for(root, img) == (None, "") and host.started
    entry = load_mount_plan(root)["images"][0]
    assert entry.get("status") != "access_failed" and "access_error" not in entry
    assert entry["mount_result"]["view_error"].startswith(rv.START_FAILED)
    hint = rv.repair_hint(root, str(img), str(img), 63 * 512)
    assert "lacks the 0x55AA end marker" in hint and hint.endswith("mark the volume blocked with this reason.")
    # A container is still refused with the reason: its bytes are not the disk's.
    croot, centry, _top = _case_with_container(tmp_path / "c")
    cview, why = rv.ensure(croot, centry)
    assert cview is None and why.startswith(rv.START_FAILED)
    assert load_mount_plan(croot)["images"][0]["status"] == "access_failed"


def test_a_repaired_view_is_one_daemon_whatever_the_spelling_of_the_case_folder(tmp_path, monkeypatch):
    from core.mount_plan import live_raw_view
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(str(real), str(tmp_path / "link"))
    root, entry, top = _case_with_container(real)
    linked = tmp_path / "link" / "CASE"
    host = Host(monkeypatch, serve=_stub_disk(False), repaired=_stub_disk(True))
    assert rv.ensure(root, dict(entry))[1] == "" and len(host.started) == 2      # plain, checked, the overlay
    stops = list(host.stopped)
    assert rv.overlay_path(linked, entry) == rv.overlay_path(root, entry)
    assert rv.ensure(linked, dict(entry))[1] == "" and rv.ensure(root, dict(entry))[1] == ""
    assert len(host.started) == 2 and host.stopped == stops                      # adopted, never restarted
    assert live_raw_view(linked, top) and live_raw_view(root, top)


def test_a_failed_repair_is_tried_again_after_the_next_plan_build_and_never_per_read(tmp_path, monkeypatch):
    from core.mount_plan import _PROBE_VERSION, _classify_containers, load_mount_plan, save_mount_plan
    root, entry, top = _case_with_container(tmp_path)
    entry["container"].update(files={top: rv._fp(top)}, v=_PROBE_VERSION)       # a probe that stays current
    save_mount_plan(root, {"images": [entry]})
    view, overlay = rv.view_path(root, entry), rv.overlay_path(root, entry)
    host = Host(monkeypatch, serve=_stub_disk(False), repaired=_stub_disk(True),
                repair_error="the repair overlay could not be built (No space left on device)")
    assert rv.ensure(root, entry) == (view, "") and rv.ensure(root, entry) == (view, "")
    assert len(host.overlays) == 1                                               # not per read
    host.repair_error = ""                                                       # the cause is gone
    assert rv.ensure(root, entry) == (view, "") and len(host.overlays) == 1      # still not per read
    plan = load_mount_plan(root)
    probes = len(host.probed)                                                    # one per start so far
    _classify_containers(root, plan["images"])                                   # the next plan build
    assert "repair_error" not in plan["images"][0]["container"] and len(host.probed) == probes   # none of its own
    save_mount_plan(root, plan)
    assert rv.ensure(root, load_mount_plan(root)["images"][0]) == (view, "")
    img = load_mount_plan(root)["images"][0]
    assert len(host.overlays) == 2 and host.started[-1] == (overlay, view)
    assert "repair_error" not in img["container"] and img["mount_result"]["raw_view_top"] == overlay
    assert "the view restores those two bytes and nothing else" in img["reason"]


def _overlay_start_fails(monkeypatch, host) -> None:
    """Every start over the repair overlay fails; a plain start works."""
    start = host._start

    def _start(chain, v):
        if os.path.basename(chain[0]["path"]) == rv.REPAIR_NAME:
            host.started.append((chain[0]["path"], v))
            return "Could not open the overlay"
        return start(chain, v)

    monkeypatch.setattr(rv, "_start", _start)

def test_a_start_over_the_overlay_that_fails_serves_the_plain_view_and_records_why(tmp_path, monkeypatch):
    from core.mount_plan import load_mount_plan
    from core.report_assemble import _integrity_lines
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    _overlay_start_fails(monkeypatch, host)
    assert rv.ensure(root, entry) == (view, "")
    assert [s[0] for s in host.started] == [top, overlay, top]                   # plain, the overlay, plain again
    img = load_mount_plan(root)["images"][0]
    assert img["container"]["repair_error"] == "the repaired view did not start (Could not open the overlay)"
    assert img.get("status") != "access_failed" and img["mount_result"]["raw_view_top"] == top
    assert "no repaired view is served (the repaired view did not start" in img["reason"]
    assert rv.ensure(root, entry) == (view, "") and len(host.started) == 3       # not per read
    # The overlay was built and never served: the report claims no repaired view.
    assert img["container"]["repair_overlay_fp"] and "repair_served" not in img and _integrity_lines(root) == []

def test_a_repair_served_once_stays_on_record_when_a_later_start_fails_and_across_plan_builds(tmp_path, monkeypatch):
    from core.mount_plan import _classify_containers, _merge_prior_images, load_mount_plan
    from core.report_assemble import _integrity_lines
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    assert rv.ensure(root, entry) == (view, "")
    assert load_mount_plan(root)["images"][0]["repair_served"] == [63 * 512]
    host.daemons, host.state = [], "absent"                                      # its daemon died
    _overlay_start_fails(monkeypatch, host)
    assert rv.ensure(root, load_mount_plan(root)["images"][0]) == (view, "")
    img = load_mount_plan(root)["images"][0]
    assert img["container"]["repair_error"] and img["mount_result"]["raw_view_top"] == top    # plain again
    assert img["repair_served"] == [63 * 512]
    assert "sector 63 lacks the 0x55AA end marker" in _integrity_lines(root)[0]
    # A plan build (a fresh scan merged with the prior entry, a probe that
    # replaces the container record) leaves it.
    scanned = {k: v for k, v in img.items() if k not in ("container", "mount_result", "repair_served")}
    merged = _merge_prior_images([scanned], [img])
    host.container = {k: v for k, v in img["container"].items() if not k.startswith("repair")}
    _classify_containers(root, merged)
    assert "repair" not in merged[0]["container"] and merged[0]["repair_served"] == [63 * 512]

@pytest.mark.parametrize("served_before", [False, True])
def test_one_ensure_stays_bounded_when_the_plan_cannot_be_written_and_the_overlay_start_fails(
        tmp_path, monkeypatch, served_before):
    import core.mount_plan as mp
    root, entry, top, view, overlay, host = _repaired_case(tmp_path, monkeypatch)
    if served_before:
        assert rv.ensure(root, entry) == (view, "")
        host.daemons, host.state = [], "absent"                                  # its daemon died
    _overlay_start_fails(monkeypatch, host)

    def _full(*a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(mp, "save_mount_plan", _full)                            # nothing this ensure learns is stored
    n = len(host.started)
    assert rv.ensure(root, mp.load_mount_plan(root)["images"][0]) == (view, "")
    # The check's restart and the fallback keep the entry in hand: the
    # overlay is tried once, the plain view started once after it.
    assert [s[0] for s in host.started[n:]] == ([overlay, top] if served_before else [top, overlay, top])


def test_resolve_path_on_a_stub_gets_the_explanation_in_place_of_the_folded_stderr(tmp_path, monkeypatch):
    from unittest.mock import patch
    import core.paths
    from core.mount_plan import save_mount_plan
    from tools.sleuthkit import tsk_resolve_path
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.dd"
    img.parent.mkdir(parents=True)
    img.write_bytes(_stub_disk(False))
    save_mount_plan(root, {"images": [{"path": str(img), "media_role": "disk", "action": "plan_only"}]})
    monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(root))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "0")

    def run(cmd, **kw):
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1}

    with patch("tools.sleuthkit.run", side_effect=run):
        out = getattr(tsk_resolve_path, "fn", tsk_resolve_path)(str(img), "Windows/System32", 63)
    assert out["error"].startswith("The NTFS boot sector at sector 63 lacks the 0x55AA end marker")
    assert out["stderr"] == "Cannot determine file system type"
    img.write_bytes(_stub_disk(True))                       # a sound sector: the tool's own words stand
    with patch("tools.sleuthkit.run", side_effect=run):
        out = getattr(tsk_resolve_path, "fn", tsk_resolve_path)(str(img), "Windows/System32", 63)
    assert out["error"] == "Cannot determine file system type"


_JOB = "20310304T101500_bulk_extractor_1_1"
_MMLS_63 = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "002:  000:000   0000000063   0000000162   0000000100   NTFS / exFAT (0x07)\n")


@pytest.fixture
def held_stub(tmp_path, monkeypatch):
    """A container whose repair at sector 63 is on record while the view
    without it is up (its daemon exports the evidence) and a running
    background job reads that view: (root, image, view, job folder)."""
    import core.paths
    from core.mount_plan import save_mount_plan
    root = Path(os.path.realpath(tmp_path)) / "CASE"
    img = root / "evidence" / "CORP-WS01.qcow2"
    view = root / "mnt" / "CORP-WS01" / "disk"
    view.parent.mkdir(parents=True)
    img.parent.mkdir(parents=True)
    img.write_bytes(b"QFI\xfb")
    view.write_bytes(_stub_disk(False))
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "1")
    monkeypatch.setattr(rv, "host_support", lambda: "")
    monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(root))
    save_mount_plan(root, {"images": [{"path": str(img), "basename": "CORP-WS01.qcow2", "stem": "CORP-WS01",
                                       "mount_stem": "CORP-WS01", "media_role": "disk",
                                       "container": {"format": "qcow2", "chain": [{"path": str(img), "format": "qcow2"}],
                                                     "repair": [63 * 512], "repair_checked": True}}]})
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [{"pid": 4242, "mountpoint": rv._norm(str(view)),
                                                              "source": str(img)}])
    job_dir = root / "analysis" / "jobs" / _JOB
    job_dir.mkdir(parents=True)
    runner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "tools.jobs_runner",
                               str(job_dir)])
    (job_dir / "meta.json").write_text(json.dumps({"job_id": _JOB, "supervisor_pid": runner.pid,
                                                   "mnt_paths": [str(view)]}))
    yield root, img, view, job_dir
    runner.kill()
    runner.wait()


def test_a_read_at_a_volume_whose_repaired_view_a_job_holds_back_is_pending(held_stub, monkeypatch):
    from core.mount_plan import _container_entry, update_container
    root, img, view, job_dir = held_stub
    text = rv.repair_pending(root, str(img), 63 * 512)
    # The step and the job first (a failure latch keeps a message's start).
    assert text.startswith(f"Run this read again after background job {_JOB} has ended: job.job_wait waits for it, "
                           "and other evidence can be read first. The read was not run.")
    assert "NTFS volume at sector 63" in text and "blocked" not in text and "bytes 510" not in text
    assert rv.repair_pending(root, str(view), 63 * 512) == text          # the image named by its view
    assert rv.jobs_reading(root, str(view)) == [_JOB] and rv.held_by_running_jobs(root) == {str(view)}
    assert rv.repair_pending(root, str(img), 0) == ""                    # no repair on record at that sector
    assert rv.repair_pending(None, str(img), 63 * 512) == ""
    # The repaired view is the one up: nothing is pending.
    entry = _container_entry(root, str(img))
    plain = rv.daemons()
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": [dict(plain[0], source=rv.overlay_path(root, entry))])
    assert rv.repair_pending(root, str(img), 63 * 512) == ""
    monkeypatch.setattr(rv, "daemons", lambda proc="/proc": list(plain))
    # A repair that failed is the hint's to explain (the plain view stands).
    update_container(root, img, dict(entry["container"], repair_error="qemu-io is not installed"))
    assert rv.repair_pending(root, str(img), 63 * 512) == ""
    update_container(root, img, entry["container"])
    assert rv.repair_pending(root, str(img), 63 * 512) == text
    # The job has ended: the next ensure starts the repaired view, the read runs.
    (job_dir / "exit_code").write_text("0")
    assert rv.repair_pending(root, str(img), 63 * 512) == "" and rv.jobs_reading(root, str(view)) == []


def test_a_stub_read_on_the_plain_view_of_a_planned_repair_says_to_read_again(held_stub):
    from core.mount_plan import _container_entry, update_container
    root, img, view, job_dir = held_stub
    # A reader that did not ask first, the job still running: the job is named.
    hint = rv.repair_hint(root, str(img), str(view), 63 * 512)
    assert hint.startswith(f"Run this read again after background job {_JOB} has ended: ")
    (job_dir / "exit_code").write_text("0")
    hint = rv.repair_hint(root, str(img), str(view), 63 * 512)
    assert hint == ("Run this read again: the repaired view of the image starts with the next read. Atlas reads "
                    "the NTFS volume at sector 63 through a repaired view of the image (its boot sector lacks the "
                    "0x55AA end marker every tsk.* tool and plaso check first; the view restores it, the image "
                    "file stays as received); this read ran on the view without the repair.")
    # A stub the recorded repair does not cover is served by no repaired view.
    entry = _container_entry(root, str(img))
    update_container(root, img, dict(entry["container"], repair=[2048 * 512]))
    hint = rv.repair_hint(root, str(img), str(view), 63 * 512)
    assert hint.endswith("No repaired view of it is planned, so no repaired view serves it: mark the volume "
                         "blocked with this reason.")


def test_a_tsk_read_at_a_pending_volume_is_refused_before_it_runs(held_stub):
    from unittest.mock import patch
    from core.coverage_ledger import _failed_attempt
    from core.middleware import _app_level_failure
    from tools.sleuthkit import tsk_fsstat
    root, img, view, job_dir = held_stub
    ran: list[list[str]] = []

    def run(cmd, **kw):
        ran.append([str(c) for c in cmd])
        if cmd[0] == "mmls":
            return {"success": True, "stdout": _MMLS_63, "stderr": ""}
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1}

    fsstat = getattr(tsk_fsstat, "fn", tsk_fsstat)
    with patch("tools.sleuthkit.run", side_effect=run), \
            patch("core.mount_plan.raw_device_for", return_value=(str(view), "")):
        out = fsstat(str(img), 63)
        assert ran == [] and out["success"] is False and out["gate"] == "image_format"
        assert out["error"].startswith(f"Run this read again after background job {_JOB} has ended")
        # The trace takes it as a gate's refusal: no failed read of the volume.
        error, failure_class = _app_level_failure(out)
        assert failure_class == "gate_refusal"
        assert not _failed_attempt({"success": False, "failure_class": failure_class, "stderr": error})
        # No offset named: the one volume is found, the read there is not run.
        out = fsstat(str(img))
        assert [c[0] for c in ran] == ["fsstat", "mmls"] and "63" not in ran[0]
        assert out["gate"] == "image_format" and _JOB in out["error"]
        # The job has ended: the read runs (a live host's ensure would have
        # started the repaired view; here the plain bytes are still read).
        (job_dir / "exit_code").write_text("0")
        ran.clear()
        out = fsstat(str(img), 63)
        assert ran and ran[0][:3] == ["fsstat", "-o", "63"] and "gate" not in out
        assert out["error"].startswith("Run this read again: the repaired view of the image starts with the next read.")


def test_plaso_is_neither_run_nor_started_as_a_job_while_a_repair_is_pending(held_stub, monkeypatch):
    """log2timeline reads the whole image: both sync tools and both job
    starts answer with the pending refusal (any recorded repair), run
    nothing and start no job, and proceed once the holding job has ended."""
    from unittest.mock import MagicMock, patch
    from core.call_memo import WAITS_FOR_JOBS
    from core.execution_log import log
    from core.mount_plan import _container_entry, update_container
    from tools import jobs, plaso
    root, img, view, job_dir = held_stub
    log.configure("CASE", str(root / "analysis" / "CASE_trace.json"), save_session=False)
    # A reader of the whole image: the lowest recorded repair is named.
    whole = rv.pending_refusal(root, str(img))
    assert whole == rv.pending_refusal(root, str(img), 63 * 512) and whole[WAITS_FOR_JOBS] == [_JOB]
    entry = _container_entry(root, str(img))
    update_container(root, img, dict(entry["container"], repair=[2048 * 512, 63 * 512]))
    assert rv.pending_refusal(root, str(img)) == whole
    assert "sector 2048" in rv.repair_pending(root, str(img), 2048 * 512)
    update_container(root, img, entry["container"])
    ran: list[list[str]] = []
    deferred: list[str] = []

    def run(cmd, **kw):
        ran.append([str(c) for c in cmd])
        return {"success": True, "stdout": "", "stderr": "", "exit_code": 0}

    calls = [
        (plaso.plaso_create_timeline, (str(img), str(root / "analysis" / "t.plaso"))),
        (plaso.plaso_create_targeted, (str(img), str(root / "analysis" / "g.plaso"), "WindowsEventLogs")),
        (jobs.job_start_plaso_timeline, (str(img), str(root / "analysis" / "jt.plaso"))),
        (jobs.job_start_plaso_targeted, (str(img), str(root / "analysis" / "jg.plaso"), "WindowsEventLogs")),
    ]
    with patch("tools.plaso.run", side_effect=run), \
            patch("tools.plaso.maybe_defer", side_effect=lambda kind, *a: deferred.append(kind)), \
            patch("core.mount_plan.raw_device_for", return_value=(str(view), "")), \
            patch("tools.jobs.subprocess.Popen", return_value=MagicMock(pid=12345)) as popen:
        for tool, args in calls:
            out = getattr(tool, "fn", tool)(*args)
            assert out["success"] is False and out["gate"] == "image_format" and out[WAITS_FOR_JOBS] == [_JOB]
            assert out["error"] == whole["error"]
        assert ran == [] and deferred == [] and not popen.called
        assert [d.name for d in (root / "analysis" / "jobs").iterdir()] == [_JOB]
        # The job has ended: the sync tools run log2timeline on the view,
        # the job starts write their job folders.
        (job_dir / "exit_code").write_text("0")
        for tool, args in calls:
            out = getattr(tool, "fn", tool)(*args)
            assert out["success"] is True and "gate" not in out
        assert deferred == ["plaso_timeline", "plaso_targeted"]
        assert [c[0] for c in ran] == ["log2timeline.py"] * 2 and all(c[-1] == str(view) for c in ran)
        assert popen.call_count == 2 and len(list((root / "analysis" / "jobs").iterdir())) == 3


def test_a_repeat_of_a_pending_refusal_is_not_called_a_refusal_that_cannot_pass(held_stub):
    """The same read sent again while the job still runs (job.job_wait
    returns before a long job ends) meets the same refusal: it still starts
    with its step, the loop does not mark it a repeat to change or drop,
    and no failure to diagnose is latched. The same result without the
    jobs it waits for is marked and latched as any other refusal."""
    from unittest.mock import patch
    from core.call_memo import WAITS_FOR_JOBS
    from tests.agent.test_call_once import _agent, _CountingBox
    from tools.sleuthkit import tsk_fsstat
    root, img, view, job_dir = held_stub
    with patch("core.mount_plan.raw_device_for", return_value=(str(view), "")):
        out = getattr(tsk_fsstat, "fn", tsk_fsstat)(str(img), 63)
    assert out[WAITS_FOR_JOBS] == [_JOB]
    pending = json.dumps(out, indent=2)
    plain = json.dumps({k: v for k, v in out.items() if k != WAITS_FOR_JOBS}, indent=2)
    args = {"image": str(img), "offset_sectors": 63}
    a = _agent(_CountingBox([pending] * 3))
    for turn in (1, 2, 3):
        got = a._call_once("tsk_fsstat", dict(args), turn=turn)
        assert got["result"] == pending and got["issue"] is None
        assert json.loads(got["result"])["error"].startswith(f"Run this read again after background job {_JOB}")
    b = _agent(_CountingBox([plain] * 2))
    first = b._call_once("tsk_fsstat", dict(args), turn=1)
    again = b._call_once("tsk_fsstat", dict(args), turn=2)
    assert first["issue"] and "REPEATED REFUSAL (#2)" in again["result"]


def test_a_listing_leaves_a_pending_volume_unlisted_and_unsettled(held_stub, monkeypatch):
    from core import contents_index as ci
    root, img, view, job_dir = held_stub
    ran: list[str] = []

    def _run(cmd, timeout):
        ran.append(cmd[0])
        if cmd[0] == "mmls":
            return {"success": True, "stdout": _MMLS_63, "stderr": "", "exit_code": 0}
        return {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1}

    monkeypatch.setattr(ci, "_run", _run)
    out = ci._list_image(root, str(img), readable=str(view))
    assert "fls" not in ran and not out["listed"] and out["settled"] is False
    assert out["reason"] == ci._REPAIR_PENDING and ci._REPAIR_PENDING not in ci._SETTLED_REASONS
    assert out["hint"].startswith(f"Run this read again after background job {_JOB} has ended")
    # Without the job the listing runs; on these plain bytes it is the
    # filesystem's own failure, with the step that starts the repaired view.
    (job_dir / "exit_code").write_text("0")
    out = ci._list_image(root, str(img), readable=str(view))
    assert "fls" in ran and out["hint"].startswith("Run this read again: the repaired view")


def test_a_repaired_views_daemon_reports_the_overlay_as_its_top_and_the_evidence_below(tmp_path):
    view = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / "disk")
    overlay = str(tmp_path / "CASE" / "mnt" / "CORP-WS01" / rv.REPAIR_NAME)
    block = json.dumps({"driver": "qcow2", "node-name": "top", "file": {"driver": "file", "filename": overlay},
                        "backing": {"driver": "vhdx", "file": {"driver": "file", "filename": "/ev/CORP-WS01.vhdx"}}})
    export = json.dumps({"type": "fuse", "mountpoint": view, "writable": False})
    _proc(tmp_path, 300, ["/usr/bin/qemu-storage-daemon", "--daemonize", "--blockdev", block, "--export", export])
    assert rv.daemons(str(tmp_path / "proc")) == [{"pid": 300, "mountpoint": rv._norm(view), "source": overlay,
                                                   "files": [overlay, "/ev/CORP-WS01.vhdx"], "writable": False}]

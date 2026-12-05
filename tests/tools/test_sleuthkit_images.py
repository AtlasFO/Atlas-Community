"""A disk tool called on an image that is not on disk names the images the case has."""

import pytest


class TestAMissingImageNamesTheImagesTheCaseHas:
    """A model that writes an export's name from memory gets the case's
    real image names back, not the library's stat error."""

    def test_the_refusal_lists_the_registered_images(self, tmp_path):
        import json
        from unittest.mock import MagicMock, patch
        from tools.sleuthkit import tsk_mmls
        (tmp_path / ".atlas").mkdir()
        (tmp_path / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
            {"basename": "host.vmdk"},
            {"origin": "export_raw", "path": str(tmp_path / "analysis" / "exports" / "host.raw")},
        ]}))
        elog = MagicMock()
        elog.case_dir.return_value = str(tmp_path)
        with patch("core.execution_log.log", elog):
            out = getattr(tsk_mmls, "fn", tsk_mmls)("analysis/exports/host_raw.img")
        assert out["success"] is False and out["gate"] == "image_not_found"
        assert "analysis/exports/host.raw" in out["error"] and "host.vmdk" in out["error"]

    def test_an_existing_image_is_not_refused(self, tmp_path):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_mmls
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00" * 512)
        with patch("tools.sleuthkit.run", return_value={"success": True, "stdout": "", "stderr": ""}) as run:
            getattr(tsk_mmls, "fn", tsk_mmls)(str(img))
        run.assert_called_once()


def test_an_absent_component_answers_with_the_path_not_found_gate(tmp_path):
    """The resolver walked to the parent and the component is not there: the
    reply carries what was there instead, under a gate the failure latch
    reads as an answer."""
    from unittest.mock import patch
    from tools.sleuthkit import tsk_resolve_path
    img = tmp_path / "disk.raw"
    img.write_bytes(b"\x00" * 512)
    listing = {"success": True, "stdout": "d/d 39-144-1:\tWindows\nd/d 40-144-1:\tSystem32\n",
               "stderr": "", "truncated": False}
    with patch("tools.sleuthkit.run", return_value=listing):
        out = getattr(tsk_resolve_path, "fn", tsk_resolve_path)(str(img), "Windows/sru")
    assert out["success"] is False and out["gate"] == "path_not_found"
    assert out["missing"] == "sru" and "System32" in out["siblings"]


def test_a_second_walk_reuses_the_listings_already_read(tmp_path):
    """Resolving a sibling path lists only the directory not read before:
    an image does not change while a run reads it, and re-running fls for
    the root at every walk logged the same listing to the trace each time."""
    from unittest.mock import patch
    from tools import sleuthkit
    from tools.sleuthkit import tsk_resolve_path
    sleuthkit._LISTINGS.clear()
    img = tmp_path / "disk.raw"
    img.write_bytes(b"\x00" * 512)
    listings = {
        None: "d/d 200-144-1:\tProgram Files\nd/d 210-144-1:\tDocuments and Settings\n",
        200: "d/d 300-144-1:\tToolDir\nd/d 310-144-1:\tSuite\n",
        300: "r/r 301-128-1:\ttool.ini\n",
        310: "r/r 311-128-1:\thelper.dll\n",
    }

    def run(cmd, **kw):
        inode = int(cmd[-1]) if cmd[-1].isdigit() else None
        return {"success": True, "stdout": listings[inode], "stderr": "", "truncated": False}

    fn = getattr(tsk_resolve_path, "fn", tsk_resolve_path)
    with patch("tools.sleuthkit.run", side_effect=run) as mocked:
        first = fn(str(img), "Program Files/ToolDir/tool.ini")
        second = fn(str(img), "Program Files/Suite/helper.dll")
    assert first["success"] and first["inode"] == "301-128-1"
    assert second["success"] and second["inode"] == "311-128-1"
    walked = [int(c.args[0][-1]) if c.args[0][-1].isdigit() else None for c in mocked.call_args_list]
    assert walked == [None, 200, 300, 310]
    sleuthkit._LISTINGS.clear()


class TestAnEwfImageIsReadThroughItsDevice:
    """The Sleuth Kit reads raw images. Given an Expert Witness container it
    reads the raw device ewfmount exposes when one is mounted, and names
    what to mount when none is - instead of reporting the compressed
    container as an encrypted volume."""

    @staticmethod
    def _case(tmp_path, monkeypatch, *, mounted):
        import core.paths
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        image = case / "evidence" / "notebook.E01"
        image.write_bytes(b"EVF" * 64)
        if mounted:
            dev = case / "mnt" / "notebook" / "ewf" / "ewf1"
            dev.parent.mkdir(parents=True)
            dev.write_bytes(b"\x00" * 512)
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        return case, str(image)

    def test_a_mounted_image_is_read_through_ewf1(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        case, image = self._case(tmp_path, monkeypatch, mounted=True)
        listing = {"success": True, "stdout": "d/d 5-144-1:\tWindows\n", "stderr": "", "truncated": False}
        with patch("tools.sleuthkit.run", return_value=listing) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(image, offset_sectors=63)
        assert out["success"]
        assert run.call_args.args[0][-1] == str(case / "mnt" / "notebook" / "ewf" / "ewf1")
        assert out["image_resolved"] == {"from": image, "to": str(case / "mnt" / "notebook" / "ewf" / "ewf1")}

    def test_an_unmounted_image_gets_the_mount_recipe_not_an_entropy_message(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        _case, image = self._case(tmp_path, monkeypatch, mounted=False)
        with patch("tools.sleuthkit.run") as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(image)
        run.assert_not_called()
        assert out["success"] is False and out["gate"] == "image_format"
        assert "ewf.ewf_mount" in out["error"] and "ewf1" in out["error"]
        assert "compressed" in out["error"]

    def test_a_raw_image_is_read_as_given(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00" * 512)
        with patch("tools.sleuthkit.run", return_value={"success": True, "stdout": "", "stderr": ""}) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(img), offset_sectors=2048)
        assert out["success"] and "image_resolved" not in out
        assert run.call_args.args[0][-1] == str(img)


class TestAFilesystemToolFindsTheLoneVolume:
    """A filesystem tool given a whole-disk image and no offset reads the
    partition table and, when it names exactly one volume, reads that
    volume; with several it lists them and asks."""

    MMLS_ONE = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
                "      Slot      Start        End          Length       Description\n"
                "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
                "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
                "002:  000:000   0000002048   0000204799   0000202752   NTFS / exFAT (0x07)\n")
    MMLS_TWO = MMLS_ONE + "003:  000:001   0000204800   0000409599   0000204800   Linux (0x83)\n"

    @staticmethod
    def _run(mmls_text):
        def run(cmd, **kw):
            if cmd[0] == "mmls":
                return {"success": True, "stdout": mmls_text, "stderr": ""}
            if "-o" in cmd:
                return {"success": True, "stdout": "r/r 5-144-1:\t$MFT\n", "stderr": "",
                        "offset": cmd[cmd.index("-o") + 1]}
            return {"success": False, "stdout": "", "stderr": "Cannot determine file system type"}
        return run

    def test_one_volume_is_read_at_its_offset(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        img = tmp_path / "stick.raw"; img.write_bytes(b"\x00" * 512)
        with patch("tools.sleuthkit.run", side_effect=self._run(self.MMLS_ONE)) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(img))
        assert out["success"] and out["offset_sectors_used"] == 2048 and out["offset"] == "2048"
        assert [c.args[0][0] for c in run.call_args_list] == ["fls", "mmls", "fls"]

    def test_several_volumes_are_listed_not_guessed(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fsstat
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        img = tmp_path / "disk.raw"; img.write_bytes(b"\x00" * 512)
        with patch("tools.sleuthkit.run", side_effect=self._run(self.MMLS_TWO)) as run:
            out = getattr(tsk_fsstat, "fn", tsk_fsstat)(str(img))
        assert out["success"] is False
        assert "offset_sectors=2048" in out["hint"] and "offset_sectors=204800" in out["hint"]
        assert [c.args[0][0] for c in run.call_args_list] == ["fsstat", "mmls"]

    def test_an_offset_the_caller_gave_is_never_second_guessed(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        img = tmp_path / "disk.raw"; img.write_bytes(b"\x00" * 512)
        failing = {"success": False, "stdout": "", "stderr": "Cannot determine file system type"}
        with patch("tools.sleuthkit.run", return_value=failing) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(img), 63)
        assert out["success"] is False and run.call_count == 1

    def test_a_path_walk_finds_the_lone_volume_and_remembers_it(self, tmp_path, monkeypatch):
        """A path walk reports the listing's failure as its own error; it
        still reads the lone volume, and later calls default to its offset."""
        from unittest.mock import patch
        from core.mount_plan import volume_offset
        from tools import sleuthkit
        from tools.sleuthkit import tsk_resolve_path
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        sleuthkit._LISTINGS.clear()
        img = tmp_path / "CORP-WS02.raw"; img.write_bytes(b"\x00" * 512)

        def run(cmd, **kw):
            if cmd[0] == "mmls":
                return {"success": True, "stdout": self.MMLS_ONE, "stderr": ""}
            if "-o" in cmd:
                return {"success": True, "stderr": "",
                        "stdout": "d/d 29-144-1:\tC\nr/r 64-128-1:\tnotes.txt\n"}
            return {"success": False, "stdout": "", "stderr": "Cannot determine file system type"}

        with patch("tools.sleuthkit.run", side_effect=run):
            out = getattr(tsk_resolve_path, "fn", tsk_resolve_path)(str(img), "C")
        assert out["success"] and out["offset_sectors_used"] == 2048
        assert volume_offset(tmp_path, img) == 2048


class TestAMountedFilesystemDirectoryIsReadThroughItsDevice:
    """A mounted filesystem directory is not an image; the Sleuth Kit gets
    the device the filesystem was mounted from, or a refusal that says what
    the directory is, instead of a raw-open error about a directory."""

    def test_the_convention_sibling_device_is_used(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        case = tmp_path / "case"
        fs = case / "mnt" / "host" / "fs"; fs.mkdir(parents=True)
        dev = case / "mnt" / "host" / "ewf" / "ewf1"; dev.parent.mkdir(parents=True); dev.write_bytes(b"\x00" * 512)
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        with patch("tools.sleuthkit.run", return_value={"success": True, "stdout": "d/d 5-144-1:\tWindows\n", "stderr": ""}) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(fs), offset_sectors=2048)
        assert out["success"] and run.call_args.args[0][-1] == str(dev)
        assert out["image_resolved"] == {"from": str(fs), "to": str(dev)}

    def test_the_plans_recorded_device_wins(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from core.mount_plan import save_mount_plan
        from tools.sleuthkit import tsk_fls
        import core.paths
        case = tmp_path / "case"; (case / ".atlas").mkdir(parents=True)
        fs = case / "mnt" / "manual" / "root"; fs.mkdir(parents=True)
        dev = case / "mnt" / "manual" / "ewf1"; dev.write_bytes(b"\x00" * 512)
        save_mount_plan(case, {"images": [{"path": str(case / "evidence" / "d.E01"),
                                            "mount_result": {"mount_point": str(fs), "ewf_device": str(dev)}}]})
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        with patch("tools.sleuthkit.run", return_value={"success": True, "stdout": "", "stderr": ""}) as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(fs), offset_sectors=63)
        assert out["success"] and run.call_args.args[0][-1] == str(dev)

    def test_a_directory_with_no_device_is_refused_with_what_it_is(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(tmp_path))
        d = tmp_path / "somedir"; d.mkdir()
        with patch("tools.sleuthkit.run") as run:
            out = getattr(tsk_fls, "fn", tsk_fls)(str(d))
        run.assert_not_called()
        assert out["success"] is False and out["gate"] == "image_format"
        assert "mounted filesystem" in out["error"] and "raw device" in out["error"]


class TestAFileOfAMountedFilesystemAndTheNoFilesystemMessage:
    """A file inside a mounted filesystem given as the image is refused
    with the two ways to read it; The Sleuth Kit's "possible encryption"
    is said for what it is, naming an optical volume's filesystem and its
    mount point."""

    def _case(self, tmp_path):
        from core.mount_plan import save_mount_plan
        case = tmp_path / "case"; (case / ".atlas").mkdir(parents=True)
        fs = case / "mnt" / "disc" / "fs"; fs.mkdir(parents=True)
        dev = case / "mnt" / "disc" / "ewf" / "ewf1"; dev.parent.mkdir(parents=True)
        raw = bytearray(2048 * 40)
        raw[16 * 2048 + 1:16 * 2048 + 6] = b"BEA01"
        raw[17 * 2048 + 1:17 * 2048 + 6] = b"NSR03"
        dev.write_bytes(bytes(raw))
        img = case / "evidence" / "CORP-WS01" / "disc.E01"; img.parent.mkdir(parents=True); img.write_bytes(b"EVF")
        save_mount_plan(case, {"images": [{"path": str(img), "mount_result": {
            "success": True, "mount_point": str(fs), "ewf_device": str(dev)}}]})
        return case, fs, dev, img

    def test_a_file_under_a_mount_is_no_image(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_istat
        import core.paths
        case, fs, _dev, _img = self._case(tmp_path)
        f = fs / "Users" / "jane.doe" / "setup.exe"; f.parent.mkdir(parents=True); f.write_bytes(b"MZ" + bytes(64))
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        with patch("tools.sleuthkit.run") as run:
            out = getattr(tsk_istat, "fn", tsk_istat)(str(f), 0)
        run.assert_not_called()
        assert out["success"] is False and out["gate"] == "image_format"
        assert "file inside the mounted filesystem mnt/disc/fs" in out["error"] and "tsk.index_find" in out["error"]
        # A nested image (a filesystem at its start) is read like any image.
        from tests.tools.test_ewf import _fat_boot_sector
        nested = fs / "Users" / "jane.doe" / "card.img"; nested.write_bytes(_fat_boot_sector() + bytes(512))
        with patch("tools.sleuthkit.run", return_value={"success": True, "stdout": "", "stderr": ""}) as run:
            ok = getattr(tsk_istat, "fn", tsk_istat)(str(nested), 5)
        assert run.called and ok.get("gate") != "image_format"

    def test_the_entropy_message_names_the_optical_filesystem_and_its_mount(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_fls
        import core.paths
        case, _fs, dev, img = self._case(tmp_path)
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        failed = {"success": False, "stdout": "", "stderr": "Possible encryption detected (High entropy (7.65))",
                  "exit_code": 1}
        with patch("tools.sleuthkit.run", side_effect=lambda *a, **k: dict(failed)), \
                patch("tools.sleuthkit._single_volume_offset", return_value=(None, [])):
            out = getattr(tsk_fls, "fn", tsk_fls)(str(dev))
        assert out["success"] is False
        assert "found no filesystem it reads" in out["hint"] and "UDF, which The Sleuth Kit does not read" in out["hint"]
        with patch("tools.sleuthkit.run", side_effect=lambda *a, **k: dict(failed)), \
                patch("tools.sleuthkit._single_volume_offset", return_value=(None, [])):
            by_image = getattr(tsk_fls, "fn", tsk_fls)(str(img))
        assert "mounted read-only at mnt/disc/fs" in by_image["hint"]


class TestAnAddressOutsideTheFilesystem:
    """An entry number taken from elsewhere (a timeline built on the original
    volume, another image, another copy) is outside this filesystem's range.
    The Sleuth Kit says so with the range's edge; the result says to find the
    file by its path here, within the 200 characters a failure latch quotes."""

    TOO_LARGE = "Metadata address too large for image (27)"

    @staticmethod
    def _case(tmp_path, monkeypatch, case_dir=True):
        import core.paths
        (tmp_path / ".atlas").mkdir(exist_ok=True)
        monkeypatch.setattr(core.paths, "active_case_dir",
                            lambda: str(tmp_path) if case_dir else None)
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00" * 512)
        return img

    @staticmethod
    def _says_resolve(hint):
        head = hint[:200]
        return head.startswith("metadata address outside this filesystem's range") \
            and "tsk.resolve_path" in head and "tsk.fls" in head

    def _icat(self, tmp_path, img, result, **kw):
        from unittest.mock import patch
        from tools.sleuthkit import tsk_icat
        with patch("tools.sleuthkit.run_with_output_file", return_value=dict(result)):
            return getattr(tsk_icat, "fn", tsk_icat)(str(img), "123456-128-4",
                                                     str(tmp_path / "out.bin"), **kw)

    def test_icat_points_at_the_files_path(self, tmp_path, monkeypatch):
        img = self._case(tmp_path, monkeypatch)
        out = self._icat(tmp_path, img, {"success": False, "stderr": self.TOO_LARGE})
        assert out["success"] is False and out["stderr"] == self.TOO_LARGE
        assert self._says_resolve(out["hint"]) and "(last address 27)" in out["hint"]

    def test_without_a_case_directory_it_still_says_so(self, tmp_path, monkeypatch):
        img = self._case(tmp_path, monkeypatch, case_dir=False)
        out = self._icat(tmp_path, img, {"success": False, "stderr": self.TOO_LARGE})
        assert self._says_resolve(out["hint"])

    def test_a_call_without_an_offset_reads_the_remembered_volume(self, tmp_path, monkeypatch):
        """No offset means the one that worked before, not another volume:
        the answer is about the address."""
        from core.mount_plan import note_volume_offset
        img = self._case(tmp_path, monkeypatch)
        note_volume_offset(tmp_path, img, 2048)
        out = self._icat(tmp_path, img, {"success": False, "stderr": self.TOO_LARGE})
        assert self._says_resolve(out["hint"]) and "different volume" not in out["hint"]

    def test_a_named_other_volume_is_named_first(self, tmp_path, monkeypatch):
        """Another volume has its own range: the offset that worked comes first."""
        from core.mount_plan import note_volume_offset
        img = self._case(tmp_path, monkeypatch)
        note_volume_offset(tmp_path, img, 2048)
        out = self._icat(tmp_path, img, {"success": False, "stderr": self.TOO_LARGE},
                         offset_sectors=63)
        assert "offset_sectors=2048" in out["hint"] and "different volume" in out["hint"]

    def test_a_successful_extraction_remembers_its_volume(self, tmp_path, monkeypatch):
        from core.mount_plan import volume_offset
        img = self._case(tmp_path, monkeypatch)
        out = self._icat(tmp_path, img, {"success": True, "stderr": ""}, offset_sectors=2048)
        assert out["success"] and "hint" not in out
        assert volume_offset(tmp_path, img) == 2048

    @pytest.mark.parametrize("tool, stderr, bound", [
        ("tsk_istat", "Metadata address is too large for image (27)", "(last address 27)"),
        ("tsk_ffind", "Inode is too large for image (4097)", "(last address 4097)"),
        ("tsk_istat", "Metadata address too small for image (2)", "(first address 2)"),
        ("tsk_fls", "Invalid walk range (fatfs_dir_open_meta: invalid a_addr value: 999999\n)", ""),
    ])
    def test_every_tool_that_takes_an_address_says_so(self, tmp_path, monkeypatch,
                                                      tool, stderr, bound):
        from unittest.mock import patch
        import tools.sleuthkit as sk
        img = self._case(tmp_path, monkeypatch)
        fn = getattr(getattr(sk, tool), "fn", getattr(sk, tool))
        with patch("tools.sleuthkit.run", return_value={"success": False, "stdout": "", "stderr": stderr}):
            out = fn(str(img), offset_sectors=2048, inode=999999)
        assert self._says_resolve(out["hint"])
        if bound:
            assert bound in out["hint"]
        else:
            assert "(last address" not in out["hint"] and "(first address" not in out["hint"]

    @pytest.mark.parametrize("stderr", [
        "Cannot determine file system type",
        "Attribute not found in file (ntfs_attr: 128-99 not found)",
        "Error reading image file (raw_read: offset 4096 too large)",
    ])
    def test_other_failures_get_no_address_advice(self, tmp_path, monkeypatch, stderr):
        img = self._case(tmp_path, monkeypatch)
        out = self._icat(tmp_path, img, {"success": False, "stderr": stderr}, offset_sectors=2048)
        assert "metadata address" not in str(out.get("hint") or "")


class TestOpticalMediaThroughTheReaders:
    """A UDF volume's no-filesystem line points at the contents index that
    lists it; a raw CD image (2352-byte sectors) is read through the copy of
    its user data, or refused with what the copy needs."""

    LEAD = "The Sleuth Kit found no filesystem it reads here (it reports possible encryption then)."

    def _disc(self, tmp_path, name, ids):
        from tests.core.test_artifact_kind_and_obligations import optical_volume
        p = tmp_path / name
        p.write_bytes(optical_volume(ids))
        return str(p)

    def test_the_udf_line_names_the_index_and_the_iso9660_line_stays(self, tmp_path, monkeypatch):
        import core.paths
        from tools.sleuthkit import _no_fs_line
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: None)
        udf = self._disc(tmp_path, "udf.iso", (b"BEA01", b"NSR03", b"TEA01"))
        monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "1")
        line = _no_fs_line(udf, udf)
        assert line.startswith(self.LEAD + " The volume is UDF, which The Sleuth Kit does not read")
        assert "the contents index lists it with 7-Zip" in line and "tsk_index_find" in line and "handle" in line
        monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "0")
        assert "handle" not in _no_fs_line(udf, udf) and "tsk_index_find" in _no_fs_line(udf, udf)
        monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "0")
        assert _no_fs_line(udf, udf) == self.LEAD + " The volume is UDF, which The Sleuth Kit does not read."
        iso = self._disc(tmp_path, "plain.iso", (b"CD001",))
        assert _no_fs_line(iso, iso) == self.LEAD + " The volume is ISO 9660."

    def test_the_plain_no_filesystem_message_gets_the_udf_line_only_on_udf(self, tmp_path, monkeypatch):
        """A UDF volume's zeroed system area draws The Sleuth Kit's plain
        message, not the entropy one: the index line comes with it there,
        and nothing is added on any other volume."""
        from unittest.mock import patch
        import core.paths
        from tools.sleuthkit import tsk_fls
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: None)
        plain = {"success": False, "stdout": "", "stderr": "Cannot determine file system type", "exit_code": 1}
        for name, ids, udf in (("udf.iso", (b"BEA01", b"NSR03", b"TEA01"), True), ("plain.iso", (b"CD001",), False)):
            disc = self._disc(tmp_path, name, ids)
            with patch("tools.sleuthkit.run", side_effect=lambda *a, **k: dict(plain)), \
                    patch("tools.sleuthkit._single_volume_offset", return_value=(None, [])):
                out = getattr(tsk_fls, "fn", tsk_fls)(disc)
            if udf:
                assert out["hint"].startswith("The volume is UDF, which The Sleuth Kit does not read; the contents")
                assert "possible encryption" not in out["hint"]
            else:
                assert "hint" not in out

    def test_a_raw_cd_image_is_read_through_its_copy_or_refused_with_what_the_copy_needs(self, tmp_path, monkeypatch):
        from unittest.mock import patch
        import core.paths
        from core import diskguard
        from tests.core.test_artifact_kind_and_obligations import optical_volume, raw_cd
        from tools.sleuthkit import _tsk_readable, tsk_fls
        case = tmp_path / "case"
        (case / ".atlas").mkdir(parents=True)
        (case / "evidence").mkdir()
        disc = case / "evidence" / "CORP-DISC01.bin"
        disc.write_bytes(raw_cd(optical_volume(), 2))
        monkeypatch.setattr(core.paths, "active_case_dir", lambda: str(case))
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return {"success": True, "stdout": "r/r 5:\tREADME.TXT", "stderr": "", "exit_code": 0}
        with patch("tools.sleuthkit.run", side_effect=run):
            out = getattr(tsk_fls, "fn", tsk_fls)(str(disc))
        copy = out["image_resolved"]["to"]
        assert out["image_resolved"]["from"] == str(disc) and copy.endswith("/user-data.iso")
        assert copy in seen[-1] and str(disc) not in seen[-1]
        other = case / "evidence" / "CORP-DISC02.bin"
        other.write_bytes(raw_cd(optical_volume(volume_id=b"CORP_DISC_B"), 1))
        monkeypatch.setattr(diskguard, "check", lambda path=None: {
            "ok": True, "path": str(path), "free_bytes": 100 * 2**20, "required_bytes": 2048 * 2**20,
            "free_mb": 100.0, "required_mb": 2048.0})
        _img, refusal = _tsk_readable(str(other))
        # A failed read by the host's fault, not a gate's refusal: the block the text asks for stands on it.
        assert refusal["success"] is False and refusal["failure_class"] == "disk_floor" and "gate" not in refusal
        err = refusal["error"]
        assert err.startswith(f"{other} is a raw CD image") and "2352-byte sectors" in err
        assert "2048-byte" in err and "mark the image blocked" in err


class TestTheWordingsOfAFilesystemThatDidNotOpen:
    """The Sleuth Kit names the failures of opening a filesystem in its
    error table; each reader matches the ones it speaks of."""

    def test_no_filesystem_is_three_wordings_and_several_types_is_a_fourth(self):
        from tools.sleuthkit import _ENCRYPTED_RE, _ENTROPY_RE, _FS_NOT_OPENED_RE, _NO_FS_RE
        none, signed, entropy = ("Cannot determine file system type", "Encryption detected (LUKS)",
                                 "Possible encryption detected (High entropy (7.98))")
        several = "Multiple file system types detected (NTFS or FAT)"
        assert all(_NO_FS_RE.search(s) and _FS_NOT_OPENED_RE.search(s) for s in (none, signed, entropy))
        # a filesystem is there: only the reader of unopened volumes takes this one
        assert _FS_NOT_OPENED_RE.search(several) and not _NO_FS_RE.search(several)
        assert [bool(_ENCRYPTED_RE.search(s)) for s in (none, signed, entropy)] == [False, True, False]
        assert [bool(_ENTROPY_RE.search(s)) for s in (none, signed, entropy)] == [False, False, True]
        for other in ("no encryption key was given", "Invalid magic value", "encryption: none"):
            assert not _FS_NOT_OPENED_RE.search(other)

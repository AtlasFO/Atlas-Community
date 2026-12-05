"""Every delivered piece of evidence is an item with a status: containers
are items of their own wherever they sit, segments fold into their head,
the rest groups by the top level of evidence/; a probe call naming a path
under an item credits it, a listing, a hash, a recorded finding or an
ancestor directory does not; the report, the rerun and the checks read it,
and the finish floor does not."""
import json

import pytest

from core import coverage_ledger as cl
from core import evidence_items as ei

FILES = [
    "disk.E01", "disk.E02", "traffic.pcap", "tools.zip", "notes.txt", "notes.txt:Zone.Identifier",
    "kape/C/Windows/System32/winevt/Logs/Security.evtx", "kape/C/Windows/System32/winevt/Logs/System.evtx",
    "kape/C/Users/u/NTUSER.DAT", "kape/C/Windows/MEMORY.DMP", "kape/C/memdump.mem",
    "wrap/inner/only.log", "split/image.001", "split/image.002",
    "logs/app.log.001", "logs/app.log.002", "logs/app.log.003",
    "vm/disk.vmdk", "vm/disk-flat.vmdk", ".DS_Store",
]


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    (d / ".atlas").mkdir(parents=True)
    for rel in FILES:
        p = d / "evidence" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * 16)
    (d / "evidence" / "traffic.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    cl.build_coverage_ledger(d)
    return d


def _items(case):
    return {i["path"]: i for i in cl.load_ledger(case)["items"].values()}


def _probe(case, tool, args, result='{"success": true, "_atlas_call_id": 7}'):
    cl.observe_tool_paths(case, tool_name=tool, cmd_or_args=json.dumps(args), success=True, result_text=result)


class TestGrouping:
    def test_containers_segments_and_the_rest(self, case):
        items = _items(case)
        kinds = {p: i["kind"] for p, i in items.items()}
        assert kinds == {
            "evidence/disk.E01": "image", "evidence/traffic.pcap": "capture", "evidence/tools.zip": "archive",
            "evidence/kape/C/memdump.mem": "memory", "evidence/split/image.001": "image",
            "evidence/vm/disk.vmdk": "image", "evidence/notes.txt": "file", "evidence/kape/C": "tree",
            "evidence/wrap/inner/only.log": "file", "evidence/logs": "tree",
        }
        assert items["evidence/disk.E01"]["segments"] == ["evidence/disk.E02"]
        assert items["evidence/split/image.001"]["segments"] == ["evidence/split/image.002"]
        assert items["evidence/vm/disk.vmdk"]["segments"] == ["evidence/vm/disk-flat.vmdk"]
        assert all(i["status"] == "unseen" for i in items.values())

    def test_a_rebuild_keeps_the_state_of_unchanged_items(self, case):
        _probe(case, "table_table_query", {"path": "evidence/logs/app.log.002"})
        cl.build_coverage_ledger(case)
        assert _items(case)["evidence/logs"]["status"] == "examined"


class TestContact:
    def test_a_file_inside_a_tree_is_counted_against_the_tree(self, case):
        _probe(case, "ez_evtxecmd", {"file_path": "evidence/kape/C/Windows/System32/winevt/Logs/Security.evtx"})
        tree = _items(case)["evidence/kape/C"]
        assert tree["status"] == "examined" and tree["examined_by"] == {"call_id": "7", "tool": "ez_evtxecmd"}
        row = next(r for r in ei.rows(case) if r["path"] == "evidence/kape/C")
        assert (row["named_files"], row["files"], row["named_folders"]) == (1, 4, 0)
        # a container inside the tree takes what lies under it; a crash
        # dump the profile reads as a file stays in the tree
        _probe(case, "vol_vol_pslist", {"memory_path": "evidence/kape/C/memdump.mem"})
        assert _items(case)["evidence/kape/C/memdump.mem"]["status"] == "examined"
        row = next(r for r in ei.rows(case) if r["path"] == "evidence/kape/C")
        assert row["named_files"] == 1

    def test_a_named_folder_is_counted_as_a_folder(self, case):
        _probe(case, "ez_evtxecmd", {"directory": "evidence/kape/C/Windows/System32/winevt/Logs"})
        row = next(r for r in ei.rows(case) if r["path"] == "evidence/kape/C")
        assert (row["named_files"], row["named_folders"]) == (0, 1)

    def test_listings_hashes_findings_and_ancestors_credit_nothing(self, case):
        _probe(case, "misc_list_evidence_dir", {"path": "evidence/traffic.pcap"})
        _probe(case, "hash_hash_file", {"file_path": "evidence/traffic.pcap"})
        _probe(case, "misc_record_finding", {"description": "beaconing in evidence/traffic.pcap"})
        _probe(case, "strings_grep", {"path": "evidence"})
        _probe(case, "yara_scan", {"path": "evidence/kape"})
        assert all(i["status"] == "unseen" for i in _items(case).values())

    def test_a_job_start_reads_nothing_until_its_job_has(self, case, monkeypatch):
        """The start's result stands for its trace record (tools.jobs stamps
        it): the job's outcome is the read, not the start's success."""
        from core.execution_log import ExecutionLog
        (case / "analysis").mkdir(exist_ok=True)
        log = ExecutionLog()
        log.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
        monkeypatch.setattr("core.execution_log.log", log)
        job = "20310301T081200_bulk_extractor_7_0"
        cid = log.record_tool_call(f"[background job {job}] bulk_extractor -o analysis/be evidence/split/image.001",
                                   True, False, 0, 0)
        args, result = {"image_path": "evidence/split/image.001"}, json.dumps({"_atlas_call_id": cid, "success": True})
        _probe(case, "job_job_start_bulk_extractor", args, result=result)
        assert _items(case)["evidence/split/image.001"]["status"] == "unseen"        # no record: still running
        jd = case / "analysis" / "jobs" / job
        jd.mkdir(parents=True)
        (jd / "meta.json").write_text(json.dumps({"job_id": job, "exit_code": 0}), encoding="utf-8")
        (jd / "exit_code").write_text("0", encoding="utf-8")
        _probe(case, "job_job_start_bulk_extractor", args, result=result)
        assert _items(case)["evidence/split/image.001"]["status"] == "examined"

    def test_a_failed_call_credits_nothing(self, case):
        cl.observe_tool_paths(case, tool_name="net_tshark", cmd_or_args='{"pcap_path": "evidence/traffic.pcap"}',
                              success=False, result_text="ERROR: bad file")
        assert _items(case)["evidence/traffic.pcap"]["status"] == "unseen"

    def test_an_image_is_read_through_its_mount(self, case):
        (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
            {"path": str(case / "evidence" / "disk.E01"), "mount_result": {}}]}), encoding="utf-8")
        _probe(case, "tsk_tsk_fls", {"path": str(case / "mnt" / "disk" / "fs" / "Windows")})
        assert _items(case)["evidence/disk.E01"]["status"] == "examined"

    def test_an_archive_is_read_through_the_folder_it_was_extracted_to(self, case):
        out = case / "exports" / "tools"
        out.mkdir(parents=True)
        for n in ("a.exe", "b.dll", "c.txt"):
            (out / n).write_bytes(b"x")
        cl.register_derived_outputs(case, tool_name="archive_zip_extract",
                                    arguments={"archive_path": "evidence/tools.zip", "output_dir": "exports/tools"},
                                    result_text='{"success": true}')
        _probe(case, "misc_pe_info", {"file_path": "exports/tools/a.exe"})
        row = next(r for r in ei.rows(case) if r["path"] == "evidence/tools.zip")
        assert row["status"] == "examined" and (row["named_files"], row["files"]) == (1, 3)


class TestBlocked:
    def test_a_blocked_item_needs_a_failed_attempt_and_no_read(self, case):
        r = cl.mark_unit_blocked(case, "evidence/traffic.pcap", reason="capture header is corrupt", trace_entries=[])
        assert not r["success"] and "no tool call" in r["error"]
        trace = [{"type": "tool_call", "cmd": "<py>:net_tshark evidence/traffic.pcap",
                  "success": False, "failure_class": "tool_error"}]
        r = cl.mark_unit_blocked(case, "evidence/traffic.pcap", reason="capture header is corrupt", trace_entries=trace)
        assert r["success"] and _items(case)["evidence/traffic.pcap"]["status"] == "blocked"
        # the blocking call names the path in the model's own words: no read
        _probe(case, "coverage_mark_blocked", {"path": "evidence/traffic.pcap"})
        assert _items(case)["evidence/traffic.pcap"]["status"] == "blocked"
        _probe(case, "table_table_query", {"path": "evidence/logs/app.log.001"})
        # Read is the trace's answer: the call that read a file of the folder.
        trace = [{"type": "tool_call", "call_id": 7, "cmd": "<py>:table_table_query", "success": True,
                  "args": json.dumps({"path": "evidence/logs/app.log.001"})},
                 {"type": "tool_call", "cmd": "<py>:x evidence/logs", "success": False, "failure_class": "tool_error"}]
        r = cl.mark_unit_blocked(case, "evidence/logs", reason="unreadable encoding throughout", trace_entries=trace)
        assert not r["success"] and "was read by call 7" in r["error"]

    def test_a_blocked_unit_blocks_its_item(self, case):
        trace = [{"type": "tool_call", "cmd": "fls evidence/disk.E01", "mcp_tool": "tsk_tsk_fls",
                  "success": False, "failure_class": "tool_error", "stderr": "invalid EWF header checksum"}]
        r = cl.mark_unit_blocked(case, "evidence/disk.E01", reason="EWF header checksum fails", trace_entries=trace)
        assert r["success"] and _items(case)["evidence/disk.E01"]["status"] == "blocked"


class TestReaders:
    def test_report_table_and_gaps_in_both_languages(self, case, monkeypatch):
        monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "0")  # the table before listed and read were apart
        _probe(case, "net_tshark", {"pcap_path": "evidence/traffic.pcap"})
        findings = [{"finding_id": "F-001", "input_call_ids": [7]}, {"finding_id": "F-002", "input_call_ids": [9]}]
        en = ei.report_lines(case, findings, "en")
        assert en[0].startswith("**Evidence coverage:** 1 of 10 delivered items examined, 0 blocked, 9 not examined")
        row = next(x for x in en if "traffic.pcap" in x)
        assert "| capture | examined | call 7 (net_tshark) | F-001 |" in row
        assert en.index(row) == len(en) - 1                 # not examined first
        assert "`evidence/disk.E01` (+1 segments)" in "\n".join(en)
        gaps = ei.gap_lines(case, "en")
        assert len(gaps) == 9 and not any("traffic.pcap" in g for g in gaps)
        de = ei.report_lines(case, findings, "de")
        assert de[0].startswith("**Auswertung der Beweismittel:** 1 von 10") and "Mitschnitt" in "\n".join(de)
        assert ei.gap_lines(case, "de")[0].startswith("- Nicht ausgewertet:")

    def test_the_rerun_is_pending_while_an_item_is_unread(self, case):
        from core.incremental import summarize_work
        work = summarize_work({"case_dir": str(case)}, open_tasks=[])
        assert work["pending"] and "10 delivered items not yet examined" in work["reasons"]
        led = cl.load_ledger(case)
        for i in led["items"].values():
            i["status"] = "blocked"
        cl.save_ledger(case, led)
        assert summarize_work({"case_dir": str(case)}, open_tasks=[])["pending"] is False

    def test_the_rerun_brief_lists_what_is_unread_and_what_was_read_in_part(self, case):
        from core.rerun_brief import build_rerun_brief
        _probe(case, "table_table_query", {"path": "evidence/logs/app.log.001"})
        text = build_rerun_brief(case, {"case_id": "X"})["text"]
        section = text.split("## Evidence not yet examined", 1)[1].split("\n## ", 1)[0]
        assert "- evidence/traffic.pcap" in section and "- evidence/logs\n" not in section
        assert "- evidence/logs: calls named 1 of 3 files" in section

    def test_a_clear_resets_the_items(self, case):
        _probe(case, "net_tshark", {"pcap_path": "evidence/traffic.pcap"})
        cl.reset_unit_statuses(case)
        item = _items(case)["evidence/traffic.pcap"]
        assert item["status"] == "unseen" and item["touched"] == [] and item["examined_by"] is None

    def test_the_finish_floor_ignores_the_items(self, case):
        led = cl.load_ledger(case)
        before = (cl.ready_for_degraded_exit(case), cl.exit_block_reason(case))
        for i in led["items"].values():
            i["status"] = "examined"
        cl.save_ledger(case, led)
        assert (cl.ready_for_degraded_exit(case), cl.exit_block_reason(case)) == before

    def test_a_handling_stop_withholds_names_but_keeps_the_rows(self, case, monkeypatch):
        from core import handling_stop as hs
        monkeypatch.setattr(hs, "state", lambda _c: {"class": "csam", "frame": "subject"})
        monkeypatch.setattr(hs, "path_is_media", lambda p: str(p).endswith("notes.txt"))
        text = "\n".join(ei.report_lines(case, [], "en"))
        assert "notes.txt" not in text and "withheld under the handling stop" in text
        assert "evidence/notes.txt" not in ei.unseen(case)


# A Windows disk as its partition table lists it: the EFI system partition
# and the first data partition open, the reserved partition holds no
# filesystem by design, the second data partition is encrypted.
GPT_FOUR = ("GUID Partition Table (EFI)\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
            "      Slot      Start        End          Length       Description\n"
            "000:  Meta      0000000000   0000000000   0000000001   Safety Table\n"
            "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
            "002:  Meta      0000000001   0000000001   0000000001   GPT Header\n"
            "003:  Meta      0000000002   0000000033   0000000032   Partition Table\n"
            "004:  000       0000002048   0000034815   0000032768   EFI system partition\n"
            "005:  001       0000034816   0000067583   0000032768   Microsoft reserved partition\n"
            "006:  002       0000067584   0008456191   0008388608   Basic data partition\n"
            "007:  003       0008456192   0016777182   0008320991   Basic data partition\n")
EFI, MSR, DATA, LOCKED = 2048, 34816, 67584, 8456192
NO_FS = "Cannot determine file system type"
BITLOCKER = "Encryption detected (BitLocker)"
IMAGE = "evidence/disk.E01"
VOLUME = "- Volume not opened: `evidence/disk.E01` (+1 segments) offset_sectors="
MSR_LINE = VOLUME + f"{MSR} (Microsoft reserved partition): fls: {NO_FS}."
LOCKED_LINE = VOLUME + f"{LOCKED} (Basic data partition): fls: {BITLOCKER}."


class TestUnopenedVolumes:
    """A listed volume that did not open beside one that did is a gap line
    of its image: the image's status alone says nothing of it."""

    @pytest.fixture
    def disk(self, case):
        """The image as the intake leaves it: its EWF device and the mount
        of the first data partition in the plan, the partition table and a
        listing of every volume in the trace, written as the executor
        writes them (a program's command line, no tool's name)."""
        import core.execution_log as elog
        from core.mount_plan import save_mount_plan
        (case / "analysis").mkdir()
        elog.log.configure("CASE-A", str(case / "analysis" / "CASE-A_trace.json"), save_session=False)
        self.case, self.ewf1 = case, str(case / "mnt" / "disk" / "ewf" / "ewf1")
        self.plan = {"images": [{"path": str(case / IMAGE), "media_role": "disk", "status": "mounted", "mount_result": {
            "success": True, "mount_point": str(case / "mnt" / "disk" / "fs"), "ewf_device": self.ewf1,
            "volume_offset_sectors": DATA}}]}
        save_mount_plan(case, self.plan)
        elog.log.record_tool_call(f"mmls {self.ewf1}", True, False, 0, 0, stdout_excerpt=GPT_FOUR)
        self.calls = {start: self._fls(start, said) for start, said in
                      ((EFI, ""), (MSR, NO_FS), (DATA, ""), (LOCKED, BITLOCKER))}
        return case

    def _fls(self, start, said="", device=""):
        import core.execution_log as elog
        return elog.log.record_tool_call(f"fls -r -m / -o {start} {device or self.ewf1}", not said, False, 0,
                                         1 if said else 0, stderr=said)

    def _tool(self, tool, args, cmd="", ok=True, stdout="", stderr="", **marks):
        """An analyst's call as the trace holds it: the program its wrapper
        ran under the tool's name (or the record of the dict it returned,
        with no ``cmd``), stamped with the call's arguments."""
        import core.execution_log as elog
        token = elog.current_mcp_tool.set(tool)
        try:
            cid = elog.log.record_tool_call(cmd or f"<py>:{tool}", ok, False, 0, 0 if ok else 1, stderr=stderr,
                                            stdout_excerpt=stdout)
        finally:
            elog.current_mcp_tool.reset(token)
        elog.log.annotate_tool_call(cid, args=json.dumps(args, sort_keys=True), **marks)
        return cid

    def _lines(self, language="en"):
        return [x for x in ei.gap_lines(self.case, language) if "offset_sectors=" in x]

    def _both(self):
        return [f"{MSR_LINE} (call {self.calls[MSR]})", f"{LOCKED_LINE} (call {self.calls[LOCKED]})"]

    def _msr(self):
        return self._both()[:1]

    def _replan(self, **mount_result):
        from core.mount_plan import save_mount_plan
        self.plan["images"][0]["mount_result"].update(mount_result)
        save_mount_plan(self.case, self.plan)

    def _loop(self, device="/dev/loop7", image="", offset=LOCKED * 512):
        return self._tool("img_losetup_create", {"image_path": image or self.ewf1, "offset_bytes": offset},
                          f"sudo losetup -f --show -o {offset} {image or self.ewf1}", stdout=device + "\n")

    def _bde(self, device="/dev/loop7", ok=True):
        return self._tool("img_bde_mount", {"image_path": device, "mount_point": "mnt/unlocked"},
                          f"sudo bdemount -r 000000-000000 {device} mnt/unlocked", ok=ok,
                          stderr="" if ok else "Unable to open source volume")

    def test_each_listed_volume_that_did_not_open_is_named_with_the_programs_words(self, disk):
        gaps = ei.gap_lines(disk, "en")
        own = next(i for i, x in enumerate(gaps) if x.startswith("- Not examined: `evidence/disk.E01`"))
        assert gaps[own + 1:own + 3] == self._both() == self._lines()      # start order, after the image's own line
        assert self._lines("de")[0].startswith("- Volume nicht geöffnet: `evidence/disk.E01` (+1 Segmente) "
                                               f"offset_sectors={MSR} (Microsoft reserved partition): fls: {NO_FS}. "
                                               f"(Aufruf {self.calls[MSR]})")
        # the last failure at a start is the one cited; a relisting that fails again moves the call
        again = self._fls(LOCKED, BITLOCKER)
        assert self._lines()[1] == f"{LOCKED_LINE} (call {again})"

    def test_the_table_reader_keeps_what_the_volume_checks_read(self, disk):
        from core.execution_log import trace_tool_calls
        entries = trace_tool_calls(disk)
        paths = [IMAGE, "evidence/disk.E02"]
        table, rows, unit = cl._volume_table(disk, paths, entries)
        assert (table, unit) == (True, 512) and rows == {
            EFI: "EFI system partition", MSR: "Microsoft reserved partition", DATA: "Basic data partition",
            LOCKED: "Basic data partition"}
        assert cl._volume_starts(disk, paths, entries) == (True, {EFI, MSR, DATA, LOCKED})
        assert cl._volume_table(disk, ["evidence/split/image.001"], entries) == (False, None, 512)
        assert cl._volume_starts(disk, ["evidence/split/image.001"], entries) == (False, None)

    def test_a_volume_a_call_opened_or_read_is_no_gap(self, disk):
        # the filesystem opens for the analyst (tsk.fsstat), by the tool's own record
        self._tool("tsk_tsk_fsstat", {"image": IMAGE, "offset_sectors": LOCKED}, f"fsstat -o {LOCKED} {self.ewf1}")
        assert self._lines() == self._msr()

    def test_a_relisting_that_succeeds_through_another_view_of_the_image_is_no_gap(self, disk):
        # the view the image's mount folder holds reaches the image as its EWF device does
        self._fls(MSR, device=str(disk / "mnt" / "disk" / "disk"))
        assert self._lines() == self._both()[1:]

    def test_a_mount_at_the_volume_is_no_gap(self, disk):
        self._tool("ewf_mount_ntfs", {"ewf_device": self.ewf1, "mount_point": "mnt/disk/fs2",
                                      "offset_bytes": LOCKED * 512},
                   f"sudo mount -o ro,loop,norecovery,offset={LOCKED * 512} {self.ewf1} mnt/disk/fs2")
        assert self._lines() == self._msr()

    def test_a_mount_that_failed_or_only_made_its_folder_leaves_the_gap(self, disk):
        args = {"ewf_device": self.ewf1, "mount_point": "mnt/disk/fs2", "offset_bytes": LOCKED * 512}
        self._tool("ewf_mount_ntfs", args, "sudo mkdir -p mnt/disk/fs2")
        self._tool("ewf_mount_ntfs", args, f"sudo mount -o ro,loop,norecovery,offset={LOCKED * 512} {self.ewf1} "
                                           "mnt/disk/fs2", ok=False, stderr="wrong fs type")
        assert self._lines() == self._both()
        # a mount the tool found standing leaves the record of its answer alone
        self._tool("ewf_mount_ntfs", args, stdout=json.dumps({"success": True, "reused": True}))
        assert self._lines() == self._msr()

    def test_an_offset_that_is_no_whole_sector_leaves_the_image_unsaid(self, disk):
        self._tool("ewf_mount_ntfs", {"ewf_device": self.ewf1, "mount_point": "mnt/disk/fs2",
                                      "offset_bytes": LOCKED * 512 + 7},
                   f"sudo mount -o ro,loop,norecovery,offset={LOCKED * 512 + 7} {self.ewf1} mnt/disk/fs2")
        assert self._lines() == []

    def test_a_decrypted_volume_on_a_loop_device_is_joined_to_its_image(self, disk):
        self._loop()
        assert self._lines() == self._both()                 # an attach alone mounts nothing
        self._bde(ok=False)
        assert self._lines() == self._both()
        self._bde()
        assert self._lines() == self._msr()
        # the filesystem mounted from the decrypted layer is the same volume, not a device of no image
        self._tool("ewf_mount_ntfs", {"ewf_device": "mnt/unlocked/bde1", "mount_point": "mnt/unlocked_fs",
                                      "offset_bytes": 0},
                   "sudo mount -o ro,loop,norecovery,offset=0 mnt/unlocked/bde1 mnt/unlocked_fs")
        assert self._lines() == self._msr()

    def test_a_device_is_tied_to_its_image_by_the_view_that_made_it_or_to_none(self, disk):
        mount = "sudo mount -o ro,loop,norecovery,offset={} {} mnt/other_fs"
        other = str(disk / "evidence" / "split" / "image.001")
        self._tool("ewf_mount_ntfs", {"ewf_device": other, "mount_point": "mnt/other_fs", "offset_bytes": LOCKED * 512},
                   mount.format(LOCKED * 512, other))
        assert self._lines() == self._both()                 # another image's volume
        # a raw view at a place of the analyst's choosing mounts nothing, and ties the device under it
        self._tool("ewf_ewf_mount", {"image": IMAGE, "mount_point": "mnt/custom"},
                   f"sudo ewfmount -X allow_other {IMAGE} mnt/custom")
        assert self._lines() == self._both()
        self._tool("ewf_mount_ntfs", {"ewf_device": "mnt/custom/ewf1", "mount_point": "mnt/other_fs",
                                      "offset_bytes": LOCKED * 512}, mount.format(LOCKED * 512, "mnt/custom/ewf1"))
        assert self._lines() == self._msr()
        # a copy of a partition is tied to no image by its record: the mount from it may be any image's
        self._tool("img_bde_mount", {"image_path": "exports/part4.raw", "mount_point": "mnt/unlocked"},
                   "sudo bdemount -r 000000-000000 exports/part4.raw mnt/unlocked")
        assert self._lines() == []

    def test_a_filesystem_mount_on_the_loop_device_adds_its_own_offset(self, disk):
        self._loop(offset=(LOCKED - 8) * 512)
        self._tool("ewf_mount_ntfs", {"ewf_device": "/dev/loop7", "mount_point": "mnt/disk/fs2",
                                      "offset_bytes": 8 * 512},
                   f"sudo mount -o ro,loop,norecovery,offset={8 * 512} /dev/loop7 mnt/disk/fs2")
        assert self._lines() == self._msr()
        # at offset 0 of a device attached at the volume itself
        self._loop("/dev/loop8", offset=MSR * 512)
        self._tool("ewf_mount_ntfs", {"ewf_device": "/dev/loop8", "mount_point": "mnt/disk/fs3", "offset_bytes": 0},
                   "sudo mount -o ro,loop,norecovery,offset=0 /dev/loop8 mnt/disk/fs3")
        assert self._lines() == []

    def test_a_loop_device_attached_to_another_image_since_is_not_this_images(self, disk):
        self._loop()
        self._loop(image=str(disk / "evidence" / "split" / "image.001"), offset=0)   # the same device, handed out again
        self._bde()
        assert self._lines() == self._both()

    def test_a_mount_on_a_loop_device_nothing_traced_attached_leaves_every_image_unsaid(self, disk):
        self._loop()
        self._tool("img_losetup_detach", {"loop_device": "/dev/loop7"}, "sudo losetup -d /dev/loop7")
        assert self._lines() == self._both()
        self._bde()                                          # attached again by nothing on record
        assert self._lines() == []

    def test_the_plans_mount_decides_by_the_volume_it_recorded(self, disk):
        self._replan(success=False, stale=True, volume_offset_sectors=LOCKED)   # mounted there once
        assert self._lines() == self._msr()
        for state in ({"success": True, "stale": False}, {"success": False, "stale": True}):
            self._replan(volume_offset_sectors=None, **state)   # a mount whose volume was not proved
            assert self._lines() == []
        self._replan(success=False, stale=False)             # a mount that failed mounted nothing
        assert self._lines() == self._both()

    def test_an_offset_the_plan_remembers_a_tool_succeeded_at_is_no_gap(self, disk):
        from core.mount_plan import note_volume_offset
        assert note_volume_offset(disk, str(disk / IMAGE), LOCKED)
        assert self._lines() == self._msr()

    @pytest.mark.parametrize("record,lines", [
        ({"success": True, "volume_offset_sectors": LOCKED}, 1),      # a mount it found standing, the volume named
        ({"success": True, "volume_offset_sectors": None}, 0),        # a reused mount it could not prove
        ({"success": True, "fs_type": "ntfs"}, 0),                    # no volume in the record
        ("cut", 0),                                                   # a cut record
        ((f",offset={LOCKED * 512}",), 1),                            # its own mount: the offset its line gave
        (("",), 2),                                                   # a line naming none mounts the disk's start
    ])
    def test_a_whole_image_mount_is_placed_by_its_mount_line_or_the_record_of_its_answer(self, disk, record, lines):
        args = {"image_e01": IMAGE, "ewf_mount_point": "mnt/disk/ewf", "fs_mount_point": "mnt/disk/fs2"}
        self._tool("ewf_mount_full_image", args, f"mmls {self.ewf1}", stdout=GPT_FOUR)   # the table it reads first
        assert self._lines() == self._both()
        if isinstance(record, tuple):
            self._tool("ewf_mount_full_image", args,
                       f"sudo mount -o ro,loop,norecovery{record[0]} {self.ewf1} mnt/disk/fs2")
        else:
            text = json.dumps({"success": True, "volume_offset_sectors": LOCKED})[:-9] if record == "cut" \
                else json.dumps(record)
            self._tool("ewf_mount_full_image", args, stdout=text, result_record=True)
        assert self._lines() == self._both()[:lines]

    @pytest.mark.parametrize("second", ["ntfs", "bde"])
    def test_a_volume_mounted_from_a_whole_image_mounts_own_view_is_tied_to_its_image(self, disk, second):
        args = {"image_e01": IMAGE, "ewf_mount_point": "mnt/work/ewf", "fs_mount_point": "mnt/work/fs"}
        view = "mnt/work/ewf/ewf1"
        self._tool("ewf_mount_full_image", args, f"sudo ewfmount -X allow_other {IMAGE} mnt/work/ewf")
        self._tool("ewf_mount_full_image", args, f"mmls {view}", stdout=GPT_FOUR)
        self._tool("ewf_mount_full_image", args,
                   f"sudo mount -o ro,loop,norecovery,offset={DATA * 512} {view} mnt/work/fs")
        assert self._lines() == self._both()
        if second == "ntfs":
            self._tool("ewf_mount_ntfs",
                       {"ewf_device": view, "mount_point": "mnt/work/fs2", "offset_bytes": LOCKED * 512},
                       f"sudo mount -o ro,loop,norecovery,offset={LOCKED * 512} {view} mnt/work/fs2")
        else:
            self._loop(image=view)
            self._bde()
        assert self._lines() == self._msr()

    def test_a_mount_record_naming_no_device_that_reaches_no_image_leaves_every_image_unsaid(self, disk):
        self._tool("ewf_mount_ntfs", {}, "sudo mount -o ro,loop,norecovery,offset=0 /dev/loop9 mnt/x")
        assert self._lines() == []

    def test_only_a_failure_that_speaks_of_the_filesystem_at_a_listed_start_is_a_gap(self, disk):
        import core.execution_log as elog
        elog.log.record_tool_call(f"fls -r -m / -o {EFI} {self.ewf1}", False, False, 0, 1, stderr="")      # no words
        elog.log.record_tool_call(f"fls -r -m / -o 999 {self.ewf1}", False, False, 0, 1, stderr=NO_FS)     # not listed
        elog.log.record_tool_call(f"fls -r -m / -o {EFI} {self.ewf1}", False, False, 0, 1, stderr=NO_FS,
                                  timed_out=True, failure_class="view_lost")                                # no attempt
        assert self._lines() == self._both()
        # an image whose every read failed is blocked: its reason stands, no volume line under it
        led = cl.load_ledger(disk)
        next(i for i in led["items"].values() if i["path"] == IMAGE).update(status="blocked", blocked_reason="no key")
        cl.save_ledger(disk, led)
        assert self._lines() == []

    def test_more_than_one_filesystem_type_at_a_start_is_a_volume_that_did_not_open(self, disk):
        from tools.sleuthkit import _NO_FS_RE
        said = "Multiple file system types detected (NTFS or FAT)"
        cid = self._tool("tsk_tsk_fls", {"image": IMAGE, "offset_sectors": MSR}, ok=False,
                         stderr=f"Error opening the volume\n{said}")
        # the matching line of the last failure there, behind the tool whose record it is
        assert self._lines()[0] == VOLUME + f"{MSR} (Microsoft reserved partition): tsk_fls: {said}. (call {cid})"
        assert not _NO_FS_RE.search(said)                    # a filesystem is there: no "no filesystem" reader fires

    def test_evidence_text_is_printed_inline_and_never_for_a_withheld_image(self, disk, monkeypatch):
        import core.execution_log as elog
        from core import handling_stop as hs
        name = "Basic `data| " + "x" * 90
        elog.log.record_tool_call(f"mmls {self.ewf1}", True, False, 0, 0,
                                  stdout_excerpt=GPT_FOUR.replace("Microsoft reserved partition", name))
        line = self._lines()[0]
        shown = ("Basic \\`data\\| " + "x" * 90)[:82]           # the name with its markdown escaped
        assert f"({shown})" in line and "x" * 68 not in line   # 80 of the name
        assert line.count("`") == 3                           # the image's own code span, one literal backtick
        monkeypatch.setattr(hs, "state", lambda _c: {"class": "csam", "frame": "subject"})
        monkeypatch.setattr(hs, "path_is_media", lambda p: str(p).endswith("disk.E01"))
        assert self._lines() == [f"- Volume not opened: withheld under the handling stop offset_sectors={start} "
                                 f"(call {self.calls[start]})" for start in (MSR, LOCKED)]


# ── machines and their hosts ─────────────────────────────────────────────

EVF = b"EVF\x09\x0d\x0a\xff\x00" + bytes(600)
HIVE = b"regf" + bytes(4092)
KAPE = ("C/Windows/System32/config/SYSTEM", "C/Windows/System32/config/SOFTWARE", "C/Users/jane.doe/NTUSER.DAT")


def _laid(root, files, entries):
    (root / ".atlas").mkdir(parents=True)
    for rel, data in files.items():
        p = root / "evidence" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"entries": entries, "hosts": sorted({e["label"] for e in entries})}))
    cl.build_coverage_ledger(root)
    return root


def _ws01(path, kind="disk"):
    return [{"label": "CORP-WS01", "path": path, "kind": kind}]


def test_images_memory_and_collected_installations_are_machines_and_archives_and_exports_are_not(tmp_path):
    files = {"disk.E01": EVF, "mem.vmem": bytes(4096), "triage.zip": b"PK\x03\x04" + bytes(64),
             "exports/evtx/Security.evtx": bytes(64), **{f"kape/{n}": HIVE for n in KAPE}}
    view = ei.machine_hosts(_laid(tmp_path / "CASE-A", files, []))
    assert view == ei.MachineHosts(resolved=(), hostless=("evidence/disk.E01", "evidence/kape"),
                                   units=("evidence/disk.E01", "evidence/kape"), bound=frozenset(), loose=1)
    assert ei.machine_hosts(_laid(tmp_path / "CASE-B", {"triage.zip": b"PK\x03\x04" + bytes(64),
                                                         "exports/x.csv": b"a\n"}, [])) is None


def test_a_unit_holding_an_item_of_a_host_is_that_hosts_and_a_grouping_folder_splits(tmp_path):
    same = _laid(tmp_path / "CASE-A", {"x/x.E01": EVF, **{f"x/kape/{n}": HIVE for n in KAPE}},
                 _ws01("evidence/x/x.E01"))
    view = ei.machine_hosts(same)
    assert view.resolved == ("CORP-WS01", "CORP-WS01") and view.hostless == () and view.bound == {"corp-ws01"}
    grouped = _laid(tmp_path / "CASE-B", {"hosts/WS01/a.E01": EVF, **{f"hosts/WS02/kape/{n}": HIVE for n in KAPE}},
                    _ws01("evidence/hosts/WS01", "folder"))
    view = ei.machine_hosts(grouped)
    assert view.resolved == ("CORP-WS01",) and view.hostless == ("evidence/hosts/WS02",)


def test_a_tree_above_a_folder_per_host_is_a_machine_per_folder_and_names_each_host(tmp_path):
    root = _laid(tmp_path / "CASE-A", {f"triage/{h}/{n}": HIVE for h in ("WS01", "WS02") for n in KAPE},
                 _ws01("evidence/triage/WS01", "folder"))
    view = ei.machine_hosts(root)
    assert view.units == ("evidence/triage/WS01", "evidence/triage/WS02") and view.resolved == ("CORP-WS01",)
    assert view.hostless == ("evidence/triage/WS02",) and view.bound == {"corp-ws01"}
    assert ei.delivered_hosts(root) == ["CORP-WS01"]
    entries = _ws01("evidence/triage/WS01", "folder") + [
        {"label": "CORP-WS02", "path": "evidence/triage/WS02", "kind": "folder"}]
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"entries": entries, "hosts": ["CORP-WS01", "CORP-WS02"]}))
    assert ei.delivered_hosts(root) == ["CORP-WS01", "CORP-WS02"]
    assert ei.machine_hosts(root).resolved == ("CORP-WS01", "CORP-WS02")


def test_a_host_stored_at_the_ledger_build_is_not_read_and_a_relink_names_the_new_label(tmp_path):
    root = _laid(tmp_path / "CASE-A", {"x.E01": EVF, "y.E01": EVF, "fw/fw.log": b"x\n"},
                 _ws01("evidence/x.E01") + [{"label": "firewall", "path": "evidence/fw", "kind": "folder"}])
    ledger = cl.load_ledger(root)
    for item in ledger["items"].values():
        item["host"] = "firewall" if item["path"].startswith("evidence/fw") else "CORP-WS01"
    cl.save_ledger(root, ledger)
    assert ei.machine_hosts(root).hostless == ("evidence/y.E01",)
    # A label the case takes as no host is never a delivered host, nor a path.
    assert ei.delivered_hosts(root) == ["CORP-WS01"]
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/x.E01"}, {"label": "CORP-WS02", "path": "evidence/y.E01"}]}))
    assert ei.delivered_hosts(root) == ["CORP-WS01", "CORP-WS02"]
    assert ei.machine_hosts(root).resolved == ("CORP-WS01", "CORP-WS02")

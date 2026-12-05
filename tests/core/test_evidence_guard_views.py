"""The executor's evidence guard when a raw view changed under the command
(core.evidence_guard.VIEW_CHANGED): the result is refused with its own class,
view_lost, which both trace loggers keep and which the read rule, the work
order and the review count as neither a read nor a failure. Invented paths."""
import json

import pytest

from core import middleware
from core.execution_log import log
from core.executor import run

VIEW_CHANGED = "raw view changed"


@pytest.fixture
def case(tmp_path):
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "a.csv").write_text("a,b\n1,2\n")
    log.configure("VIEWS", str(tmp_path / "trace.json"), save_session=False)
    return tmp_path


def _run(case, monkeypatch, changes):
    monkeypatch.setattr("core.evidence_guard.evidence_changes", lambda before, cmd: list(changes))
    return run(["cat", str(case / "evidence" / "a.csv")], timeout=10)


def test_a_view_change_alone_is_refused_as_view_lost(case, monkeypatch):
    view = str(case / "mnt" / "CORP-WS01" / "disk")
    r = _run(case, monkeypatch, [{"path": view, "change": VIEW_CHANGED}])
    assert r["success"] is False and r["failure_class"] == "view_lost"
    assert "evidence_modified" not in r and "EVIDENCE MODIFIED" not in r["stderr"]
    from core.raw_views import view_changed
    said = view_changed([view])
    assert r["stderr"].startswith(said) and said.startswith("Run the read again on the image")
    assert f"the raw view {view} changed under this command" in said
    for word in ("evidence", "modified", "tampering", "replaced"):
        assert word not in said.replace(view, "").lower()
    # The next step survives a failure latch's cut (agent.tool_investigate
    # fingerprints 120 characters, keeps 180) whatever the path's length.
    long_view = "/cases/CASE-A/mnt/" + "CORP-WS01-" * 5 + "/disk"
    assert len(long_view) > 60 and "Run the read again on the image" in view_changed([long_view])[:120]
    assert view_changed([long_view]).index("the raw view") < 120
    assert log._entries[-1]["failure_class"] == "view_lost"           # the executor's entry
    assert middleware._app_level_failure(r) == (r["stderr"][:512], "view_lost")   # the middleware's


def test_a_view_change_beside_a_written_file_is_evidence_modified(case, monkeypatch):
    view = str(case / "mnt" / "CORP-WS01" / "disk")
    side = str(case / "evidence" / "side.txt")
    r = _run(case, monkeypatch, [{"path": side, "change": "created"}, {"path": view, "change": VIEW_CHANGED}])
    assert r["success"] is False and "failure_class" not in r
    assert r["evidence_modified"] == [{"path": side, "change": "created"},
                                      {"path": view, "change": VIEW_CHANGED}]
    assert r["stderr"].startswith("EVIDENCE MODIFIED") and side in r["stderr"] and view in r["stderr"]
    assert log._entries[-1]["failure_class"] == "tool_error"


def test_view_lost_is_neither_a_read_nor_a_failed_attempt():
    from core import coverage_ledger as cl
    from core import work_order
    from core.investigation_tasks import _not_a_failed_read
    entry = {"type": "tool_call", "call_id": 7, "success": False, "exit_code": 0, "mcp_tool": "tsk_tsk_fls",
             "cmd": "fls /cases/CASE-A/mnt/CORP-WS01/disk", "failure_class": "view_lost",
             "stderr": "the raw view /cases/CASE-A/mnt/CORP-WS01/disk changed under this command"}
    assert cl._failed_attempt(entry) is False and cl.failed_read_attempt(entry) is False
    assert work_order._outcome(entry) is None
    assert "run the read again on the image" in _not_a_failed_read(entry, "tsk_tsk_fls")
    assert "view_lost" not in cl._HOST_FAULTS


def test_view_lost_does_not_count_toward_the_review_failure_rate():
    from agent.review import detect_stall
    entries = [{"call_id": i, "type": "tool_call", "cmd": f"fls {i}", "success": True, "mcp_tool": "tsk_tsk_fls"}
               for i in range(1, 31)]
    entries += [{"call_id": i, "type": "tool_call", "cmd": "fls disk", "success": False,
                 "mcp_tool": "tsk_tsk_fls", "failure_class": "view_lost"} for i in range(31, 45)]
    r = detect_stall(entries)
    assert "high_failure_rate" not in r["hits"]
    assert r["signals"]["high_failure_rate"]["failures"] == 0


# ── a refused read settles nothing: it is read once more, the second result stands ──

_VIEW = "/cases/CASE-A/mnt/CORP-WS01/disk"
_NO_FS = "Cannot determine file system type"
_MMLS = ("DOS Partition Table\nUnits are in 512-byte sectors\n\n"
         "      Slot      Start        End          Length       Description\n"
         "002:  000:000   0000000063   0000000162   0000000100   NTFS / exFAT (0x07)\n")
_ROW = "0|/Windows/notepad.exe|64-128-1|r/rrwxrwxrwx|0|0|100|1900000000|1900000000|1900000000|1900000000\n"


def _refused():
    """The executor's refusal of a read whose view changed under it, the
    program's own words (read off a placeholder) kept behind the sentence."""
    from core.raw_views import view_changed
    return {"success": False, "failure_class": "view_lost", "stdout": "", "exit_code": 1,
            "stderr": view_changed([_VIEW]) + " " + _NO_FS}


def _tsk_read(monkeypatch, results):
    """A tsk tool under tools.sleuthkit._reads_image answering ``results``
    in turn: (what the tool returned, how often the image was resolved)."""
    from tools import sleuthkit as sk
    resolved = []
    monkeypatch.setattr(sk, "_tsk_readable", lambda image: (resolved.append(image) or _VIEW, None))
    monkeypatch.setattr(sk, "_single_volume_offset", lambda *a, **k: pytest.fail("no volume search on a refusal"))

    @sk._reads_image
    def read(image, offset_sectors=None):
        return dict(results.pop(0))

    return read("/cases/CASE-A/evidence/CORP-WS01.qcow2"), len(resolved)


def _stage_after(tmp_path, result):
    """The image's access stage after the loop's write for a tsk_fls result."""
    from core.evidence_access import parse_tool_result_success, record_open_from_tool, stage_for_path
    from core.mount_plan import register_exported_image
    case = tmp_path / "CASE-A"
    (case / "evidence").mkdir(parents=True)
    (case / "analysis").mkdir()
    raw = case / "analysis" / "CORP-WS01.raw"
    raw.write_bytes(b"raw")
    register_exported_image(case, raw)
    ok, err = parse_tool_result_success(json.dumps(result))
    record_open_from_tool(case, tool_name="tsk_fls", cmd_or_args=json.dumps({"image": str(raw)}),
                          success=ok, error=err)
    return stage_for_path(case, str(raw))


def test_a_tsk_read_refused_for_its_view_is_read_once_more_and_opens_the_image(tmp_path, monkeypatch):
    out, resolved = _tsk_read(monkeypatch, [_refused(), {"success": True, "stdout": "r/r 64-128-1:\tnotepad.exe"}])
    assert out["success"] is True and resolved == 2          # resolved again: the view is started before the re-read
    assert _stage_after(tmp_path, out) == "opened"


def test_a_view_refused_twice_stands_and_ends_as_a_failed_open(tmp_path, monkeypatch):
    out, resolved = _tsk_read(monkeypatch, [_refused(), _refused(), {"success": True}])
    assert resolved == 2 and out["failure_class"] == "view_lost" and "hint" not in out and "error" not in out
    assert out["stderr"].startswith("Run the read again on the image")
    assert _stage_after(tmp_path, out) == "access_failed"    # a view that fails on every read still ends


def _volume_read(monkeypatch, reads, mmls):
    """As _tsk_read, on a disk whose one filesystem starts at a volume and
    a call that names no offset: the tool answers ``reads`` in turn, mmls
    answers ``mmls`` in turn. (result, the offsets the tool was called at,
    how often the image was resolved); explaining the boot sector fails."""
    from tools import sleuthkit as sk
    resolved, offsets = [], []
    monkeypatch.setattr(sk, "_tsk_readable", lambda image: (resolved.append(image) or _VIEW, None))
    monkeypatch.setattr(sk, "run", lambda cmd, **kw: dict(mmls.pop(0)))
    monkeypatch.setattr("core.raw_views.repair_hint",
                        lambda *a, **k: pytest.fail("no boot-sector explanation of a read the view refused"))

    @sk._reads_image
    def read(image, offset_sectors=None):
        offsets.append(offset_sectors)
        return dict(reads.pop(0))

    return read("/cases/CASE-A/evidence/CORP-WS01.qcow2"), offsets, len(resolved)


_NO_FS_AT_0 = {"success": False, "stdout": "", "stderr": _NO_FS, "exit_code": 1}
_LISTED = {"success": True, "stdout": "r/r 64-128-1:\tnotepad.exe"}
_TABLE = {"success": True, "stdout": _MMLS, "stderr": "", "exit_code": 0}


def test_a_read_at_the_volume_refused_for_its_view_is_read_once_more(tmp_path, monkeypatch):
    out, offsets, resolved = _volume_read(monkeypatch, [_NO_FS_AT_0, _refused(), _LISTED], [_TABLE])
    assert out["success"] is True and out["offset_sectors_used"] == 63
    assert offsets == [None, 63, 63] and resolved == 2
    assert _stage_after(tmp_path, out) == "opened"


def test_a_read_at_the_volume_refused_twice_stands_unexplained(tmp_path, monkeypatch):
    out, offsets, _ = _volume_read(monkeypatch, [_NO_FS_AT_0, _refused(), _refused()], [_TABLE])
    assert offsets == [None, 63, 63] and out["failure_class"] == "view_lost"
    assert "hint" not in out and "error" not in out and out["stderr"].startswith("Run the read again on the image")
    assert _stage_after(tmp_path, out) == "access_failed"


def test_a_volume_search_refused_for_its_view_is_made_once_more(tmp_path, monkeypatch):
    out, offsets, resolved = _volume_read(monkeypatch, [_NO_FS_AT_0, _LISTED], [_refused(), _TABLE])
    assert out["success"] is True and out["offset_sectors_used"] == 63 and offsets == [None, 63] and resolved == 2


def test_a_volume_search_refused_twice_returns_the_refusal_and_reads_no_offset(tmp_path, monkeypatch):
    # The first read's "no filesystem at offset 0" is true of any partitioned
    # disk; with the table unread it is not the result, the refusal is.
    out, offsets, resolved = _volume_read(monkeypatch, [_NO_FS_AT_0], [_refused(), _refused()])
    assert offsets == [None] and resolved == 2 and out["failure_class"] == "view_lost"
    assert "hint" not in out and "error" not in out and out["stderr"].startswith("Run the read again on the image")
    assert _stage_after(tmp_path, out) == "access_failed"


def test_a_failed_tsk_read_of_another_class_is_not_read_again(monkeypatch):
    from tools import sleuthkit as sk
    monkeypatch.setattr(sk, "_tsk_readable", lambda image: (_VIEW, None))
    calls = []

    @sk._reads_image
    def read(image):
        calls.append(image)
        return {"success": False, "stderr": "Invalid inode value", "exit_code": 1}

    assert read("/cases/CASE-A/evidence/CORP-WS01.qcow2")["stderr"] == "Invalid inode value" and len(calls) == 1


def _list(tmp_path, monkeypatch, fls, mmls=None):
    """core.contents_index._list_image of a partitioned image whose fls
    (and mmls) calls answer in turn: (the listing, the programs run)."""
    from core import contents_index as ci
    root = tmp_path / "CASE-A"
    img = root / "evidence" / "CORP-WS01.dd"
    img.parent.mkdir(parents=True)
    img.write_bytes(b"\0" * 1024)
    monkeypatch.setenv("ATLAS_RAW_VIEWS", "0")
    mmls = list(mmls or [{"success": True, "stdout": _MMLS, "stderr": "", "exit_code": 0}])
    ran = []

    def _run(cmd, timeout, **kw):
        ran.append(cmd[0])
        return dict((mmls if cmd[0] == "mmls" else fls).pop(0))

    monkeypatch.setattr(ci, "_run", _run)
    monkeypatch.setattr("core.raw_views.repair_hint", lambda *a, **k: "boot sector hint")
    return ci._list_image(root, str(img)), ran


def test_a_listing_refused_for_its_view_is_listed_once_more(tmp_path, monkeypatch):
    out, ran = _list(tmp_path, monkeypatch, [_refused(), {"success": True, "stdout": _ROW, "exit_code": 0}])
    assert ran == ["mmls", "fls", "fls"]
    assert out["listed"] and out["complete"] and out["reason"] == "" and out["volumes"] == [63]


def test_a_listing_refused_twice_is_never_settled(tmp_path, monkeypatch):
    from core import contents_index as ci
    assert ci._failure_reason(_refused()) == ci._VIEW_CHANGED not in ci._SETTLED_REASONS
    out, ran = _list(tmp_path, monkeypatch, [_refused(), _refused()])
    assert ran == ["mmls", "fls", "fls"]
    assert out["settled"] is False and out["reason"] == ci._VIEW_CHANGED and out["hint"] == ""
    assert not out["listed"]                                  # the next build lists the image again


def test_a_partition_table_the_view_did_not_serve_lists_no_volume(tmp_path, monkeypatch):
    from core import contents_index as ci
    out, ran = _list(tmp_path, monkeypatch, [], mmls=[_refused(), _refused()])
    assert ran == ["mmls", "mmls"]                            # no fls at a guessed offset 0
    assert out["settled"] is False and out["reason"] == ci._VIEW_CHANGED and out["volumes_all"] is False


def test_a_listing_that_failed_on_the_filesystem_itself_stays_settled(tmp_path, monkeypatch):
    out, ran = _list(tmp_path, monkeypatch, [{"success": False, "stdout": "", "stderr": _NO_FS, "exit_code": 1}])
    assert ran == ["mmls", "fls"]
    assert out["settled"] is True and out["reason"] == "no filesystem The Sleuth Kit can open"
    assert out["hint"] == "boot sector hint"


def test_a_path_lookup_passes_the_refusal_on_with_its_class(monkeypatch):
    from tools import sleuthkit as sk
    runs = []
    monkeypatch.setattr(sk, "_tsk_readable", lambda image: (_VIEW, None))
    monkeypatch.setattr(sk, "run", lambda cmd, **kw: runs.append(cmd) or _refused())
    monkeypatch.setattr(sk, "_listing", lambda *a: None)
    monkeypatch.setattr(sk, "_image_missing", lambda image: None)
    lookup = getattr(sk.tsk_resolve_path, "fn", sk.tsk_resolve_path)
    out = lookup("/cases/CASE-A/evidence/CORP-WS01.qcow2", "Windows/notepad.exe")
    assert out["failure_class"] == "view_lost" and len(runs) == 2     # read once more, then the refusal stands

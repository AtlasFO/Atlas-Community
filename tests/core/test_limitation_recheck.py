"""A part limitation is judged by one gate, when it is recorded
(core.investigation_tasks._limitation_refusal through update_task) and again
at every Plane A (recheck_limitations): source_absent waits for the images in
scope to open (one that does not open is the part's unreadable), unreadable
does not stand against a call that went through the image's filesystem, and
a stored limitation the gate refuses today is an open part again."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core import contents_index as ci
from core import execution_log as elog
from core import request_parts as rp
from core.evidence_access import media_entries, record_open_from_tool
from core.incremental import plane_a_scan
from core.investigation_tasks import (
    _limitation_refusal,
    load_tasks,
    recheck_limitations,
    update_task,
)
from tests.core.test_contents_index import (
    WS01,
    _body,
    _build,
    _fake_run,
    _image,
    _links,
    _looked,
    _plan,
    case,  # noqa: F401 - fixture
)
from tests.core.test_coverage_review import TIMELINE, WS1, WS2, _call, _make_case
from tests.core.test_mount_read_credit import MMLS

NO_SRUM = "no SRUDB.dat was collected, the usage database is not in the image"


def _absent(case, reason=NO_SRUM, **part):  # noqa: F811
    return _limitation_refusal(case, part, "source_absent", reason, [])


def _two(case, monkeypatch, *more):  # noqa: F811
    """CORP-WS01's image lists at intake, CORP-WS02's does not open; ``more``
    are images no link gives to a host, listed."""
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-WS02", "evidence/disk/corp-ws02.raw")])
    _plan(case, [_image(case, n) for n in ("corp-ws01.raw", "corp-ws02.raw", *more)])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01, **{n: [_body("notes.txt")] for n in more}})


# -- source_absent and the images no call opened ---------------------------

def test_source_absent_waits_for_an_image_no_call_opened(case, monkeypatch):  # noqa: F811
    _two(case, monkeypatch)
    plan = case / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    for img in doc["images"]:
        img["recommended_tool"] = "tsk.mmls"
    plan.write_text(json.dumps(doc), encoding="utf-8")
    refused = _absent(case, host="CORP-WS02")
    assert refused.startswith("'evidence/disk/corp-ws02.raw' was never opened (access_stage=planned; "
                              "the intake listing failed: ")
    # The call that records the open, never the plan's first step as an arrow.
    assert 'Open it: tsk_mmls(image="evidence/disk/corp-ws02.raw") names its volumes' in refused
    assert "tsk_fls over its directory" in refused and "recommended=" not in refused
    assert "limit the part as unreadable: name the image in the reason and cite the failed call" in refused
    assert "on what the listing shows" not in refused
    # The host whose image is listed is judged on its listing, once the
    # analyst looked: the intake's listing is none.
    assert "no successful analyst call named 'evidence/disk/corp-ws01.raw'" in _absent(case, host="CORP-WS01")
    _looked(case, "corp-ws01.raw")   # the analyst's listing
    assert _absent(case, host="CORP-WS01") is None
    assert _absent(case, hosts=["CORP-WS01"]) is None


def test_a_part_with_no_host_is_scoped_by_what_its_reason_names(case, monkeypatch):  # noqa: F811
    _two(case, monkeypatch, "stick7.dd")
    _looked(case, "corp-ws01.raw")   # the analyst's listing
    hostless = _absent(case)
    assert hostless and "corp-ws02.raw" in hostless
    assert _absent(case, "no SRUDB.dat was collected for CORP-WS01, its image holds no usage database") is None
    assert _absent(case, "no SRUDB.dat was collected for CORP-WS02, its image holds no usage database")
    # A medium named by its label scopes the check like a host: a reason
    # that names only opened media is judged on them.
    assert _absent(case, "no SRUDB.dat is on stick7, the medium holds no usage database") is None
    # The part's own host comes first.
    assert _absent(case, "no SRUDB.dat is on stick7, the medium holds no usage database", host="CORP-WS02")


def test_an_image_the_links_give_to_no_host_holds_every_host(case, monkeypatch):  # noqa: F811
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "stick7.dd")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    refused = _absent(case, host="CORP-WS01")
    assert refused and "evidence/disk/stick7.dd" in refused


def test_an_image_that_did_not_open_holds_the_absence_until_it_opens(case, monkeypatch):  # noqa: F811
    _two(case, monkeypatch)
    image = str(case / "evidence" / "disk" / "corp-ws02.raw")

    def attempt(ok):
        record_open_from_tool(case, tool_name="tsk_fsstat", cmd_or_args=json.dumps({"image": image}),
                              success=ok, error="" if ok else "Cannot determine file system type")
        return next(e["access_stage"] for e in media_entries(case) if e["path"] == image)

    _looked(case, "corp-ws01.raw")   # the analyst's listing
    assert attempt(False) == "access_failed"
    refused = _absent(case, host="CORP-WS02")
    assert refused.startswith("'evidence/disk/corp-ws02.raw' did not open (access_stage=access_failed: "
                              "Cannot determine file system type; the intake listing failed: ")
    assert 'Open it: tsk_mmls(image="evidence/disk/corp-ws02.raw")' in refused
    assert refused.endswith("If no volume opens, limit the part as unreadable: name the image in the reason "
                            "and cite the failed open.")
    assert _absent(case, host="CORP-WS01") is None
    assert attempt(True) == "opened"
    _looked(case, "corp-ws02.raw")   # the analyst's listing
    assert _absent(case, host="CORP-WS02") is None


def test_the_hold_applies_with_the_index_off(case, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "0")
    _links(case, [("CORP-WS02", "evidence/disk/corp-ws02.raw")])
    _plan(case, [_image(case, "corp-ws02.raw")])
    refused = _absent(case, host="CORP-WS02")
    assert refused and refused.startswith("'evidence/disk/corp-ws02.raw' was never opened (access_stage=planned)")


@pytest.mark.parametrize("index", ["1", "0"])
def test_the_image_an_absence_was_looked_for_in_is_the_place_not_the_source(case, monkeypatch, index):  # noqa: F811
    """The image the reason names, by its name or its case path, is where
    the source was looked for: before an open the hold answers it with the
    open step, after the open the absence stands, and with the index off the
    same. A case file that is no medium, named as absent, stays present."""
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", index)
    _two(case, monkeypatch)
    image = str(case / "evidence" / "disk" / "corp-ws02.raw")
    by_name = "no SRUDB.dat in corp-ws02.raw: its sru folder lists no database"
    by_path = "no SRUDB.dat in evidence/disk/corp-ws02.raw: its sru folder lists no database"
    for reason in (by_name, by_path):
        refused = _absent(case, reason, host="CORP-WS02")
        assert refused and refused.startswith("'evidence/disk/corp-ws02.raw' was never opened"), refused
    record_open_from_tool(case, tool_name="tsk_fsstat", cmd_or_args=json.dumps({"image": image}), success=True)
    _looked(case, "corp-ws02.raw")   # the analyst's listing
    assert _absent(case, by_name, host="CORP-WS02") is None
    assert _absent(case, by_path, host="CORP-WS02") is None
    # A sighting with a place is the medium only at the plan's path (its
    # absolute or its case path); a same-named file elsewhere is a source.
    def known(**at):
        return {"k": {"name": "corp-ws02.raw", "size": 65536, "host": "CORP-WS02", "lpath": "", **at}}
    for at in ({"abs": image, "path": ""}, {"path": "evidence/disk/corp-ws02.raw", "abs": ""}):
        assert _limitation_refusal(case, {"host": "CORP-WS02"}, "source_absent", by_name, [],
                                   known=known(**at)) is None, at
    for at in ({"path": "mnt/vol1/backup/corp-ws02.raw", "abs": ""},
               {"path": "", "abs": str(case / "mnt/vol1/backup/corp-ws02.raw")}):
        refused = _limitation_refusal(case, {"host": "CORP-WS02"}, "source_absent", by_name, [], known=known(**at))
        assert refused and refused.startswith(
            f"'{at['path'] or 'corp-ws02.raw'}' is present in this case on CORP-WS02 (see"), (at, refused)
    # A loose case file is a source: named as absent, it is present.
    (case / "evidence" / "disk" / "ws02-usage.csv").write_text("account,app\n", encoding="utf-8")
    refused = _absent(case, "no ws02-usage.csv was collected for CORP-WS02, usage is not known", host="CORP-WS02")
    assert refused and "ws02-usage.csv' is present in this case" in refused, refused


def test_the_presence_refusal_names_the_host_the_source_was_seen_on(case, monkeypatch):  # noqa: F811
    """A part with no host is scoped by every host its reason names, an
    excluded one too: the refusal names the host of the copy it found, so
    the reason that names only the host meant is the way on."""
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1")
    _two(case, monkeypatch)
    record_open_from_tool(case, tool_name="tsk_fsstat", success=True,
                          cmd_or_args=json.dumps({"image": str(case / "evidence/disk/corp-ws02.raw")}))
    _looked(case, "corp-ws02.raw")   # the analyst's listing
    both = "On CORP-WS02 the winevt/Logs folder holds no Security.evtx; CORP-WS01 is out of scope"
    refused = _absent(case, both)
    assert refused and refused.startswith(
        "'Windows/System32/winevt/Logs/Security.evtx' is present in this case on CORP-WS01 (see"), refused
    assert _absent(case, "On CORP-WS02 the winevt/Logs folder holds no Security.evtx") is None


# -- the stored limitation, judged again at Plane A ------------------------

A1, A2 = "evidence/hosts/CORP-WS01/ws01.dd", "evidence/hosts/CORP-WS02/ws02.dd"
ASK = "## Investigation Requests\n\n- Which account staged the archive?\n\n"
SCOPE = "The backup server is out of scope.\n\n"


def _trace_doc(case):  # noqa: F811
    return case / "analysis" / "CASE-A_trace.json"


def _calls(case, *entries, keep=True):  # noqa: F811
    """The case's trace with ``entries`` added, as the run that made those
    calls left it (``keep`` False: a trace that holds only them, as after a
    fresh start), open as the live log."""
    have = (elog.trace_entries(case) or []) if keep else []
    if not keep:
        _no_trace(case)
    _trace_doc(case).write_text(json.dumps({"case_id": "CASE-A", "entries": [*have, *entries]}),
                                encoding="utf-8")
    elog.log.configure("CASE-A", str(_trace_doc(case)), save_session=False)


def _no_trace(case):  # noqa: F811
    for f in (case / "analysis").glob("CASE-A_trace.json*"):
        f.unlink()


def _started(tmp_path, monkeypatch, listings, requests=ASK, images=(A1, A2)):
    """A two-host case after its first Plane A, the live log on its trace;
    ``listings`` are the images the intake can list (the others stay
    unopened)."""
    monkeypatch.setenv("ATLAS_PLANE_A_AUTO_MOUNT", "off")
    root = _make_case(tmp_path, images=images, requests=requests)
    (root / "analysis").mkdir(exist_ok=True)
    elog.log.configure("CASE-A", str(_trace_doc(root)), save_session=False)
    monkeypatch.setattr(ci, "_run", _fake_run(listings))
    plane_a_scan(root, persist=True)
    return root, [t["id"] for t in load_tasks(root)["tasks"]]


def _limit(case, tid, basis, reason, calls=()):  # noqa: F811
    return update_task(case, tid, parts={"p1": {"limitation": {
        "basis": basis, "reason": reason, "call_ids": list(calls)}}})


def _part(case, tid):  # noqa: F811
    task = next(t for t in load_tasks(case)["tasks"] if t["id"] == tid)
    return task, task["parts"][0]


NOT_READ = f"the disk image {A2} of CORP-WS02 could not be read"
FAILED_OPEN = _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=0)
LATER_READ = _call(109, "tsk_tsk_icat", image=A2, offset_sectors=63, inode="200-128-1")


def test_an_unreadable_limitation_is_open_again_once_a_call_read_the_image(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    _calls(root, FAILED_OPEN)
    assert _limit(root, tid, "unreadable", NOT_READ, [104])["success"]
    assert _part(root, tid)[0]["status"] == "blocked_missing_evidence"
    # A failed open with no read of the image stands.
    held = plane_a_scan(root, persist=True)
    assert "limitations_reopened" not in held["task_reconcile"]
    assert tid not in held["work"]["questions"]["open"]

    _calls(root, LATER_READ)
    res = plane_a_scan(root, persist=True)
    assert res["task_reconcile"]["limitations_reopened"] == {tid: ["p1"]}
    task, part = _part(root, tid)
    assert (task["status"], part["status"], part["limitation"]) == ("open", "open", {})
    assert "call 109 (tsk_icat) read its filesystem" in task["note"]
    work = res["work"]
    assert tid in work["questions"]["open"] and work["questions"]["reopened"] == [tid]
    assert "1 open question (1 reopened)" in work["reasons"] and work["pending"]
    # The gate that reopened it refuses the same limitation in the run.
    again = _limit(root, tid, "unreadable", NOT_READ, [104])
    assert not again["success"] and again["gate"] == "task_part_limitation"
    assert "call 104 did not open the image, but call 109 (tsk_icat) read its filesystem" in again["error"]
    assert ("Look for the source in it (tsk.fls over its directory): read it and limit the part as examined "
            "citing that read, limit it as source_absent if it is not there, or answer it.") in again["error"]
    assert _part(root, tid)[1]["status"] == "open"
    # A second pass changes nothing.
    second = plane_a_scan(root, persist=True)
    assert "limitations_reopened" not in second["task_reconcile"]
    assert second["work"]["questions"]["reopened"] == []


def test_a_volume_that_does_not_open_stands_beside_one_that_reads(tmp_path, monkeypatch):
    root, _ = _started(tmp_path, monkeypatch, {})
    _calls(root, _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=1026048),
           _call(105, "tsk_tsk_fls", image=A2, offset_sectors=2048))
    assert _limitation_refusal(root, {}, "unreadable", NOT_READ, [104]) is None
    _calls(root, _call(106, "tsk_tsk_icat", image=A2, offset_sectors=1026048, inode="200-128-1"))
    assert "call 106 (tsk_icat) read its filesystem" in _limitation_refusal(root, {}, "unreadable", NOT_READ, [104])


def _unreadable(root, *calls):
    """The gate's answer to unreadable citing call 104, with ``calls`` in the trace."""
    _calls(root, *calls)
    return _limitation_refusal(root, {}, "unreadable", NOT_READ, [104])


@pytest.mark.parametrize("tool, args", [
    ("strings_strings_file_identify", {"file_path": A2}),
    ("strings_strings_hexdump", {"file_path": A2, "length": 512}),
    ("carving_bulk_extractor_scan", {"image": A2}),
    ("strings_strings_hexdump", {"file_path": "mnt/ws02/ewf/ewf1", "length": 512}),
])
def test_a_call_over_the_image_files_bytes_is_no_read_of_its_filesystem(tmp_path, monkeypatch, tool, args):
    root, _ = _started(tmp_path, monkeypatch, {})
    _mount(root)
    assert _unreadable(root, FAILED_OPEN, _call(109, tool, **args)) is None


@pytest.mark.parametrize("tool, args", [
    ("tsk_tsk_fsstat", {"image": A2, "offset_sectors": 2048}),
    ("tsk_tsk_fls", {"image": A2, "offset_sectors": 2048}),
    ("tsk_tsk_resolve_path", {"image": A2, "path": "/Windows/System32/config/SYSTEM"}),
    ("registry_registry_query", {"hive_path": "mnt/ws02/fs/Windows/System32/config/SYSTEM"}),
])
def test_a_call_through_the_filesystem_answers_a_failed_open(tmp_path, monkeypatch, tool, args):
    root, _ = _started(tmp_path, monkeypatch, {})
    _mount(root)
    name = tool.split("_", 1)[1]
    assert f"call 109 ({name}) read its filesystem" in _unreadable(root, FAILED_OPEN, _call(109, tool, **args))


def _mount(root):
    """The access plan with CORP-WS02's volume at sector 2048 mounted."""
    point = root / "mnt" / "ws02" / "fs"
    (point / "Windows" / "System32" / "config").mkdir(parents=True)
    (point / "Windows" / "System32" / "config" / "SYSTEM").write_bytes(b"regf")
    (root / "mnt" / "ws02" / "ewf").mkdir()
    (root / "mnt" / "ws02" / "ewf" / "ewf1").write_bytes(b"\0" * 512)
    plan = root / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    row = next(i for i in doc["images"] if i["path"].endswith("ws02.dd"))
    row.update(status="mounted", mount_result={"success": True, "mount_point": str(point),
                                               "ewf_device": str(root / "mnt" / "ws02" / "ewf" / "ewf1"),
                                               "volume_offset_sectors": 2048})
    plan.write_text(json.dumps(doc), encoding="utf-8")


def test_a_mount_read_answers_a_failed_open_of_the_mounted_volume_only(tmp_path, monkeypatch):
    root, _ = _started(tmp_path, monkeypatch, {})
    _mount(root)
    read = _call(109, "registry_registry_query", hive_path="mnt/ws02/fs/Windows/System32/config/SYSTEM")
    table = {**_call(103, "tsk_tsk_mmls", image=A2), "stdout_excerpt": MMLS}
    assert _unreadable(root, table, _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=206848),
                       read) is None
    assert "call 109 (registry_query) read its filesystem" in _unreadable(
        root, _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=2048))


def test_a_failed_open_at_an_offset_that_is_no_volume_start_is_image_wide(tmp_path, monkeypatch):
    root, _ = _started(tmp_path, monkeypatch, {})
    wrong = _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=63)
    listing = _call(109, "tsk_tsk_fls", image=A2, offset_sectors=2048)
    # No partition-table answer in the trace: the offset is taken as a volume's.
    assert _unreadable(root, wrong, listing) is None
    # The table lists volumes at 2048 and 206848: sector 63 asked none of them.
    assert "call 109 (tsk_fls) read its filesystem" in _unreadable(
        root, {**_call(103, "tsk_tsk_mmls", image=A2), "stdout_excerpt": MMLS})
    # A failed open at a listed start stands beside the volume that reads.
    assert _unreadable(root, _call(104, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=206848)) is None


def test_an_image_that_does_not_open_is_limited_as_unreadable_never_as_absent(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    absent = "no Security.evtx was collected for CORP-WS02, its logon records are not in the evidence"
    record_open_from_tool(root, tool_name="tsk_fsstat", cmd_or_args=json.dumps({"image": str(root / A2)}),
                          success=False, error="Cannot determine file system type")
    # A dump of the image file after the failed open: the usual next step.
    _calls(root, FAILED_OPEN, _call(109, "strings_strings_hexdump", file_path=A2, length=512))
    refused = _limit(root, tid, "source_absent", absent)
    assert not refused["success"] and f"'{A2}' did not open (access_stage=access_failed" in refused["error"]
    assert _limit(root, tid, "unreadable", NOT_READ, [104])["success"]
    assert "limitations_reopened" not in plane_a_scan(root, persist=True)["task_reconcile"]
    # An absence an earlier gate admitted over the failed open is open again.
    _store_limit(root, tid, "source_absent", absent)
    assert recheck_limitations(root) == ({tid: ["p1"]}, [])


NOT_THERE = "Security.evtx is not in the evidence of {}, nothing holds it"


def _absent_on(root, host):
    return _limitation_refusal(root, {"host": host}, "source_absent", NOT_THERE.format(host), [])


def test_a_failed_open_does_not_undo_the_intakes_mount(tmp_path, monkeypatch):
    root, _ = _started(tmp_path, monkeypatch, {})
    _mount(root)
    _calls(root, _call(105, "registry_registry_query", hive_path="mnt/ws02/fs/Windows/System32/config/SYSTEM"))
    assert _absent_on(root, "CORP-WS02") is None
    # An open with no offset fails on the image the run reads through its mount.
    record_open_from_tool(root, tool_name="tsk_fsstat", cmd_or_args=json.dumps({"image": str(root / A2)}),
                          success=False, error="Cannot determine file system type")
    _calls(root, _call(106, "tsk_tsk_fsstat", ok=False, image=A2, offset_sectors=0))
    assert [e["access_stage"] for e in media_entries(root) if e["path"].endswith("ws02.dd")] == ["opened"]
    assert _absent_on(root, "CORP-WS02") is None
    assert "call 105 (registry_query) read its filesystem" in _limitation_refusal(
        root, {}, "unreadable", NOT_READ, [106])


@pytest.mark.parametrize("flip", [False, True])
@pytest.mark.parametrize("relative", [False, True])
def test_same_named_images_of_two_hosts_are_opened_and_held_apart(tmp_path, monkeypatch, flip, relative):
    """One image name in every host's folder: an open, a failed open and the
    absence hold each go to the image of the path, in either plan order and
    for a path spelled from the case folder."""
    root, _ = _started(tmp_path, monkeypatch, {}, images=(WS1, WS2))
    plan = root / ".atlas" / "mount_plan.json"
    doc = json.loads(plan.read_text(encoding="utf-8"))
    if flip:
        doc["images"].reverse()
        plan.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    def stages():
        return {Path(e["path"]).parent.name: e["access_stage"] for e in media_entries(root)}

    def spelled(rel):
        return json.dumps({"image": rel if relative else str(root / rel), "offset_sectors": 2048})

    record_open_from_tool(root, tool_name="tsk_fls", cmd_or_args=spelled(WS1), success=True)
    _calls(root, _call(108, "tsk_tsk_fls", image=WS1, offset_sectors=2048))   # the analyst's listing
    assert stages() == {"CORP-WS01": "opened", "CORP-WS02": "planned"}
    assert _absent_on(root, "CORP-WS01") is None
    assert f"'{WS2}' was never opened" in _absent_on(root, "CORP-WS02")
    record_open_from_tool(root, tool_name="tsk_fsstat", cmd_or_args=spelled(WS2), success=False,
                          error="Cannot determine file system type")
    assert stages() == {"CORP-WS01": "opened", "CORP-WS02": "access_failed"}
    assert f"'{WS2}' did not open" in _absent_on(root, "CORP-WS02")
    # A later failed open of the opened image finds its own entry and undoes nothing.
    record_open_from_tool(root, tool_name="tsk_fsstat", cmd_or_args=spelled(WS1), success=False, error="bad offset")
    assert stages() == {"CORP-WS01": "opened", "CORP-WS02": "access_failed"}


def test_a_limitation_the_gate_fails_on_is_left_and_named(tmp_path, monkeypatch):
    asks = "## Investigation Requests\n\n- Which account staged the archive?\n- Which address received it?\n\n"
    root, (t1, t2) = _started(tmp_path, monkeypatch, {}, requests=asks)
    _calls(root, _call(103, "coverage_mark_blocked", path=A2, reason="filesystem does not open"))
    for t in (t1, t2):
        _store_limit(root, t, "unreadable", NOT_READ, [103])
    import core.investigation_tasks as it
    gate, judged = it._limitation_refusal, []

    def failing(case_dir, part, *a, **kw):
        judged.append(part.get("id"))
        if len(judged) == 1:
            raise RuntimeError("no verdict")
        return gate(case_dir, part, *a, **kw)

    monkeypatch.setattr(it, "_limitation_refusal", failing)
    res = plane_a_scan(root, persist=True)["task_reconcile"]
    assert res["limitations_reopened"] == {t2: ["p1"]}
    assert res["limitations_unjudged"] == [f"{t1}/p1: no verdict"]
    assert [_part(root, t)[1]["status"] for t in (t1, t2)] == ["limited", "open"]


def test_limitations_that_hold_are_left(tmp_path, monkeypatch):
    asks = ("## Investigation Requests\n\n- Which account staged the archive?\n"
            "- Which address received the archive?\n- When was the backup server reached?\n\n")
    root, (t1, t2, t3) = _started(tmp_path, monkeypatch, {}, requests=SCOPE + asks)
    _calls(root, FAILED_OPEN, _call(105, "table_table_grep", path=TIMELINE, pattern="jane.doe"))
    assert _limit(root, t1, "unreadable", NOT_READ, [104])["success"]
    assert _limit(root, t2, "examined", "supertimeline.csv was searched for the transfer and names no "
                                        "receiving address", [105])["success"]
    assert _limit(root, t3, "out_of_scope", "the backup server is excluded by the brief")["success"]
    res = plane_a_scan(root, persist=True)
    assert "limitations_reopened" not in res["task_reconcile"]
    assert [_part(root, t)[1]["status"] for t in (t1, t2, t3)] == ["limited"] * 3

    # The brief no longer excludes anything: only that limitation falls.
    brief = root / "CASE.md"
    brief.write_text(brief.read_text(encoding="utf-8").replace(SCOPE, ""), encoding="utf-8")
    res = plane_a_scan(root, persist=True)
    assert res["task_reconcile"]["limitations_reopened"] == {t3: ["p1"]}
    assert [_part(root, t)[1]["status"] for t in (t1, t2, t3)] == ["limited", "limited", "open"]


def test_a_stored_absence_is_open_again_when_an_image_of_the_host_waits(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {"ws01.dd": WS01})
    reason = "no SRUDB.dat was collected for CORP-WS01, its image holds no usage database"
    # The other host's image never opened; this host's did.
    refused = _limit(root, tid, "source_absent", reason.replace("WS01", "WS02"))
    assert not refused["success"] and refused["gate"] == "task_part_limitation"
    assert f"'{A2}' was never opened" in refused["error"] and _part(root, tid)[1]["status"] == "open"
    _calls(root, _call(108, "tsk_tsk_fls", image=A1, offset_sectors=63))   # the analyst's listing
    assert _limit(root, tid, "source_absent", reason)["success"]
    assert "limitations_reopened" not in plane_a_scan(root, persist=True)["task_reconcile"]

    (root / "evidence/hosts/CORP-WS01/data7.dd").write_bytes(b"\0" * 2048)
    res = plane_a_scan(root, persist=True)
    assert res["task_reconcile"]["limitations_reopened"] == {tid: ["p1"]}
    assert "evidence/hosts/CORP-WS01/data7.dd' was never opened" in _part(root, tid)[0]["note"]


def test_a_stored_absence_is_open_again_when_the_listing_holds_the_source(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {"ws01.dd": WS01})
    reason = "no SRUDB.dat was collected for CORP-WS01, its image holds no usage database"
    _calls(root, _call(108, "tsk_tsk_fls", image=A1, offset_sectors=63))   # the analyst's listing
    assert _limit(root, tid, "source_absent", reason)["success"]
    # The image is delivered again with the database in it.
    (root / A1).write_bytes(b"\1" * 8192)
    monkeypatch.setattr(ci, "_run", _fake_run({"ws01.dd": [
        *WS01, _body("Windows/System32/sru/SRUDB.dat", "210-128-1", 4_194_304)]}))
    res = plane_a_scan(root, persist=True)
    assert res["task_reconcile"]["limitations_reopened"] == {tid: ["p1"]}
    assert "SRUDB.dat' is present in this case" in _part(root, tid)[0]["note"]


def _store_limit(case, tid, basis, reason, calls=(), **part):  # noqa: F811
    """A limitation as an earlier version's gate left it in the store."""
    path = case / ".atlas" / "investigation_tasks.json"
    store = json.loads(path.read_text(encoding="utf-8"))
    p = next(t for t in store["tasks"] if t["id"] == tid)["parts"][0]
    p.update(part)
    rp.limit(p, basis, reason, calls)
    path.write_text(json.dumps(store), encoding="utf-8")


def test_a_limitation_recorded_under_older_gate_rules_is_judged_by_todays(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    # Cited: the analyst's own block mark, which is no failed read.
    _calls(root, _call(103, "coverage_mark_blocked", path=A2, reason="filesystem does not open"))
    _store_limit(root, tid, "unreadable", NOT_READ, [103])
    assert _part(root, tid)[0]["status"] == "blocked_missing_evidence"
    res = plane_a_scan(root, persist=True)
    assert res["task_reconcile"]["limitations_reopened"] == {tid: ["p1"]}
    assert _part(root, tid)[0]["status"] == "open" and tid in res["work"]["questions"]["open"]
    assert "limitations_reopened" not in plane_a_scan(root, persist=True)["task_reconcile"]


def test_code_made_limitations_are_not_judged(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    _calls(root, FAILED_OPEN)
    # Cited: a failed call, which an examination by an analyst could not rest on.
    _store_limit(root, tid, "examined", rp.NOT_AFFECTED_PREFIX + "no sign of the intrusion on CORP-WS02", [104])
    assert recheck_limitations(root) == ({}, [])
    _store_limit(root, tid, "examined", "every standard sub-question was examined without an answer", [104],
                 kind="umbrella")
    assert recheck_limitations(root) == ({}, [])
    _store_limit(root, tid, "examined", "the image of CORP-WS02 was examined and holds no answer", [104],
                 kind="value")
    assert recheck_limitations(root) == ({tid: ["p1"]}, [])


def test_a_limitation_whose_calls_the_trace_does_not_hold_is_not_judged(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    _calls(root, FAILED_OPEN)
    assert _limit(root, tid, "unreadable", NOT_READ, [104])["success"]
    # A fresh start: the trace holds only newer calls, a read of the image among them.
    _calls(root, _call(120, "tsk_tsk_icat", image=A2, offset_sectors=63, inode="200-128-1"), keep=False)
    assert "limitations_reopened" not in plane_a_scan(root, persist=True)["task_reconcile"]
    assert _part(root, tid)[1]["status"] == "limited"
    # No trace at all: the same; an absence is judged without one.
    elog.log.configure("OTHER", str(tmp_path / "other_trace.json"), save_session=False)
    _no_trace(root)
    assert elog.trace_entries(root) is None and recheck_limitations(root) == ({}, [])
    _store_limit(root, tid, "source_absent", "no SRUDB.dat was collected for CORP-WS02, the image holds none")
    assert recheck_limitations(root) == ({tid: ["p1"]}, [])


def test_the_recheck_reads_the_cases_trace_not_the_live_log(tmp_path, monkeypatch):
    root, (tid,) = _started(tmp_path, monkeypatch, {})
    _calls(root, FAILED_OPEN)
    assert _limit(root, tid, "unreadable", NOT_READ, [104])["success"]
    _calls(root, LATER_READ)
    # The process's log is another case's: the case's own trace is on disk.
    elog.log.configure("OTHER", str(tmp_path / "other_trace.json"), save_session=False)
    assert recheck_limitations(root) == ({tid: ["p1"]}, [])

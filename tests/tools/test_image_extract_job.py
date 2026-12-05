"""ATLAS_IMAGE_EXTRACT_JOB: one background job copies a path, a
glob or a folder out of several disk images, resolved through the contents
index; the worker copies each item with icat or tsk_recover and records its
size and hash; the collect ties every copy to its index entry. Invented
fixtures only (CORP-WS01, CORP-SRV02, jane.doe, dates in 2031)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core import contents_index as ci
from tests.core.test_contents_index import SRV02, WS01, _body, _build, _image, _links, _plan, case  # noqa: F401
from tools import image_extract_runner as runner
from tools import jobs

PREFETCH = [_body("Windows/Prefetch", "40-144-1", 0, "d/drwxrwxrwx"),
            _body("Windows/Prefetch/TOOL.EXE-0A1B2C3D.pf", "41-128-1", 1000),
            _body("Windows/Prefetch/EDIT.EXE-4E5F6071.pf", "42-128-1", 2000),
            _body("Users/jane.doe/notes[1].txt", "43-128-1", 10)]
SECURITY = "Windows/System32/winevt/Logs/Security.evtx"


@pytest.fixture
def images(case, monkeypatch):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-SRV02", "evidence/disk/corp-srv02.raw")])
    _plan(case, [_image(case, "corp-ws01.raw"), _image(case, "corp-srv02.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01 + PREFETCH, "corp-srv02.raw": SRV02})
    return case


def _start(*args, **kw):
    popen = MagicMock()
    popen.pid = 4242
    with patch("tools.jobs.subprocess.Popen", return_value=popen):
        return jobs.job_start_image_extract(*args, **kw)


def _manifest(result: dict) -> dict:
    _dir, meta, _err = jobs._load_job(result["job_id"])
    return json.loads(Path(meta["argv"][-1]).read_text(encoding="utf-8"))


def test_every_image_and_path_resolves_through_the_index(images):
    r = _start("all", [SECURITY, "Users/*/NTUSER.DAT", "Windows/Prefetch/"])
    assert r["success"] is True and r["items"] == 4
    assert r["folder"].startswith("analysis/extracted/batch-")
    assert sorted(r["unmatched"]) == ["evidence/disk/corp-srv02.raw: Users/*/NTUSER.DAT: no entry of its listing matches",
                                      "evidence/disk/corp-srv02.raw: Windows/Prefetch/: no entry of its listing matches"]
    items = {(Path(i["image"]).stem, i["path"]): i for i in _manifest(r)["items"]}
    sec = items[("corp-ws01", SECURITY)]
    assert sec["inode"] == "200-128-1" and sec["is_dir"] is False
    assert sec["dest"] == str(images / r["folder"] / "corp-ws01" / SECURITY)
    assert ("corp-srv02", SECURITY) in items and ("corp-ws01", "Users/jane.doe/NTUSER.DAT") in items
    assert items[("corp-ws01", "Windows/Prefetch")]["is_dir"] is True
    assert items[("corp-ws01", "Windows/Prefetch")]["size"] == 3000
    # The same request writes the same manifest, so a running or finished job is found again.
    assert _start("all", [SECURITY, "Users/*/NTUSER.DAT", "Windows/Prefetch/"])["cmd"] == r["cmd"]


def test_a_host_label_names_its_image_and_an_unknown_name_is_reported(images):
    r = _start(["CORP-SRV02"], SECURITY)
    assert r["success"] is True and r["items"] == 1
    bad = _start(["CORP-WS77"], SECURITY)
    assert bad["success"] is False and "names no image of this case" in bad["unmatched"][0]


def _fake_tools(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "icat").write_text(
        "#!/usr/bin/env python3\nimport sys\ninode = sys.argv[-1]\n"
        "if inode.startswith('999'):\n    sys.stderr.write('Error reading inode'); sys.exit(1)\n"
        "sys.stdout.write('content of ' + inode)\n", encoding="utf-8")
    (bin_dir / "tsk_recover").write_text(
        "#!/usr/bin/env python3\nimport os, sys\nout = sys.argv[-1]\n"
        "for n in ('TOOL.EXE-0A1B2C3D.pf', 'EDIT.EXE-4E5F6071.pf'):\n"
        "    open(os.path.join(out, n), 'w').write(n)\n", encoding="utf-8")
    for f in bin_dir.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")


def test_the_worker_copies_files_and_folders_and_names_each_failure(tmp_path, monkeypatch, capsys):
    _fake_tools(tmp_path, monkeypatch)
    out = tmp_path / "out"
    items = [{"entry_id": 1, "image": "evidence/disk/corp-ws01.raw", "path": SECURITY, "device": "/dev/null",
              "offset": 2048, "inode": "200-128-1", "is_dir": False, "dest": str(out / "ws01" / SECURITY),
              "timeout": 60},
             {"entry_id": 2, "image": "evidence/disk/corp-ws01.raw", "path": "Users/jane.doe/NTUSER.DAT",
              "device": "/dev/null", "offset": 0, "inode": "999-128-1", "is_dir": False,
              "dest": str(out / "ws01" / "Users/jane.doe/NTUSER.DAT"), "timeout": 60},
             {"entry_id": 3, "image": "evidence/disk/corp-ws01.raw", "path": "Windows/Prefetch", "device": "/dev/null",
              "offset": 0, "inode": "40-144-1", "is_dir": True, "dest": str(out / "ws01" / "Windows/Prefetch"),
              "timeout": 60}]
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"items": items, "result": str(tmp_path / "m.result.json")}), encoding="utf-8")
    assert runner.main(str(m)) == 1
    done = {r["entry_id"]: r for r in json.loads((tmp_path / "m.result.json").read_text())["items"]}
    copy = Path(items[0]["dest"])
    assert copy.read_text() == "content of 200-128-1"
    assert done[1]["sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest() and done[1]["size"] == copy.stat().st_size
    assert done[2]["ok"] is False and "Error reading inode" in done[2]["error"]
    assert not Path(items[1]["dest"]).exists() and not Path(items[1]["dest"] + ".part").exists()
    assert done[3]["ok"] is True and done[3]["files"] == 2
    printed = capsys.readouterr().out
    assert "failed: evidence/disk/corp-ws01.raw::Users/jane.doe/NTUSER.DAT" in printed
    assert "2 of 3 item(s) copied" in printed and str(copy) not in printed


def test_the_collect_ties_every_copy_to_its_entry(images, tmp_path, monkeypatch):
    _fake_tools(tmp_path, monkeypatch)
    r = _start(["CORP-WS01"], [SECURITY, "Windows/Prefetch/"])
    job_dir, meta, _ = jobs._load_job(r["job_id"])
    assert runner.main(meta["argv"][-1]) == 0
    meta["exit_code"] = 0
    (job_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    (job_dir / "exit_code").write_text("0")
    out = jobs._collect_impl(r["job_id"])
    assert out["success"] is True and out["copied"] == 2 and out["failures"] == []
    assert out["folder"] == r["folder"] and out["image_folders"] == [r["folder"] + "/corp-ws01"]
    src = ci.copy_source(images, f"{r['folder']}/corp-ws01/{SECURITY}")
    assert src["inner_path"] == SECURITY and src["call_id"] == out["_atlas_call_id"] and len(src["sha256"]) == 64
    assert ci.copy_source(images, f"{r['folder']}/corp-ws01/Windows/Prefetch")["size"] is None
    assert jobs._collect_impl(r["job_id"])["already_collected"] is True


def test_the_switch_off_refuses_and_the_view_names_the_job_only_when_on(images, monkeypatch):
    assert "Read many: job.job_start_image_extract" in ci._read_line()
    monkeypatch.setenv("ATLAS_IMAGE_EXTRACT_JOB", "0")
    assert "Read many" not in ci._read_line()
    r = _start("all", [SECURITY])
    assert r["success"] is False and "off in this run" in r["error"]


def test_the_extract_is_no_read_and_is_refused_under_a_handling_stop():
    from core.coverage_ledger import is_probe_tool
    from core.handling_stop import tool_class
    assert is_probe_tool("job_job_start_image_extract") is False
    assert tool_class("job_job_start_image_extract") == "refused"


def _collected(images, tmp_path, monkeypatch, paths, dest=""):
    _fake_tools(tmp_path, monkeypatch)
    r = _start(["CORP-WS01"], paths, dest)
    job_dir, meta, _ = jobs._load_job(r["job_id"])
    assert runner.main(meta["argv"][-1]) == 0
    meta["exit_code"] = 0
    (job_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    (job_dir / "exit_code").write_text("0")
    return r, jobs._collect_impl(r["job_id"])


def test_a_parse_over_the_folder_closes_its_planned_read_and_reads_no_copy_by_itself(images, tmp_path,
                                                                                      monkeypatch):
    """The work order closes the planned read the parse reached, as parsed with
    no report of what it processed (not resolved); no file of
    the folder counts as read from the command line alone: what a parser
    processed is its own report, and a processed file nobody looked at is
    parsed (core.contents_index.read_state_by_class)."""
    import core.execution_log as elog
    r, _out = _collected(images, tmp_path, monkeypatch, [SECURITY, "Users/*/NTUSER.DAT"])
    log = elog.log
    image = "evidence/disk/corp-ws01.raw"
    sec = log.add_work_item("plan", [], "ez_ez_evtxecmd", {"host": "CORP-WS01", "path": image,
                                                           "inner_path": SECURITY}, "the Security log")
    hive = log.add_work_item("plan", [], "ez_ez_recmd_hive", {"host": "CORP-WS01", "path": image,
                                                              "inner_path": "Users/jane.doe/NTUSER.DAT"}, "the hive")
    args = {"evtx_path": str(images / r["folder"])}
    cid = log.record_tool_call("<py>:ez_ez_evtxecmd", True, False, 0, 0, stdout_excerpt="1 file parsed")
    log.annotate_tool_call(cid, args=json.dumps(args), mcp_tool="ez_ez_evtxecmd")
    entry = next(e for e in log._entries if e.get("call_id") == cid)
    assert log.close_items_for_call("ez_ez_evtxecmd", args, [entry]) == [sec["call_id"]]
    # The parse ran on the item's file and reports nothing it processed: the
    # planned call is done, the file is not counted read.
    from core.work_order import PARSED_UNREPORTED
    assert sec["status"] == "parsed" and sec["outcome"] == PARSED_UNREPORTED and hive["status"] == "due"
    state = {row["path"]: row["state"] for row in ci.find(images, host="CORP-WS01")["rows"]}
    assert state[SECURITY] != "read" and state["Users/jane.doe/NTUSER.DAT"] != "read"


def test_each_file_of_a_folder_copy_is_tied_to_its_own_entry(images, tmp_path, monkeypatch):
    r, out = _collected(images, tmp_path, monkeypatch, ["Windows/Prefetch/"])
    src = ci.copy_source(images, f"{r['folder']}/corp-ws01/Windows/Prefetch/TOOL.EXE-0A1B2C3D.pf")
    assert src["inner_path"] == "Windows/Prefetch/TOOL.EXE-0A1B2C3D.pf" and src["call_id"] == out["_atlas_call_id"]


def test_a_second_job_copies_from_the_first_copy(images, tmp_path, monkeypatch):
    hive = "Users/jane.doe/NTUSER.DAT"
    first, _ = _collected(images, tmp_path, monkeypatch, [hive])
    copy = images / first["folder"] / "corp-ws01" / hive
    copy.write_bytes(b"r" * 2_097_152)                   # the size the index lists
    # The copy as registered (size and sha256): a copy rewritten since is
    # another file and serves no request (contents_index.reusable_copy).
    src = ci.copy_source(images, str(copy))
    ci.record_copy(images, str(copy), src["entry_id"], src["call_id"], copy.stat().st_size,
                   hashlib.sha256(copy.read_bytes()).hexdigest())
    monkeypatch.setenv("PATH", "/nonexistent")          # no icat: only the earlier copy can serve
    second = _start(["CORP-WS01"], [hive], "analysis/second")
    _dir, meta, _ = jobs._load_job(second["job_id"])
    item = _manifest(second)["items"][0]
    assert item["reuse"] == str(copy)
    assert runner.main(meta["argv"][-1]) == 0
    assert Path(item["dest"]).read_bytes() == copy.read_bytes()


def test_only_the_star_is_a_wildcard(images):
    rows = ci.entries_matching(images, "evidence/disk/corp-ws01.raw", "Users/*/notes[1].txt")
    assert [x["path"] for x in rows] == ["Users/jane.doe/notes[1].txt"]
    assert ci.entries_matching(images, "evidence/disk/corp-ws01.raw", "Users/jane.doe/notes?1].txt") == []


_TSK = all(shutil.which(t) for t in ("icat", "fls", "mkfs.vfat", "mcopy"))


@pytest.mark.skipif(not _TSK, reason="The Sleuth Kit and mtools are not installed here; the VM run covers it")
def test_the_worker_on_a_small_invented_image(tmp_path):
    """The runner with the real icat on a FAT image built here (skipped
    where The Sleuth Kit or mtools are missing)."""
    import subprocess
    img = tmp_path / "small.img"
    subprocess.run(["mkfs.vfat", "-C", str(img), "1024"], check=True, capture_output=True)
    (tmp_path / "note.txt").write_text("invented content for CORP-WS01", encoding="utf-8")
    subprocess.run(["mcopy", "-i", str(img), str(tmp_path / "note.txt"), "::NOTE.TXT"], check=True)
    listing = subprocess.run(["fls", "-p", str(img)], check=True, capture_output=True, text=True).stdout
    inode = next(ln.split()[-2].rstrip(":") for ln in listing.splitlines() if ln.rstrip().endswith("NOTE.TXT"))
    dest = tmp_path / "out" / "NOTE.TXT"
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"result": str(tmp_path / "r.json"), "items": [
        {"entry_id": 1, "image": "small.img", "path": "NOTE.TXT", "device": str(img), "offset": 0,
         "inode": inode, "is_dir": False, "dest": str(dest), "timeout": 60}]}), encoding="utf-8")
    assert runner.main(str(m)) == 0
    assert dest.read_text(encoding="utf-8") == "invented content for CORP-WS01"


# ── an entry 7-Zip listed (a UDF volume's) is copied by 7-Zip ─────────────

def test_an_inode_less_entry_is_copied_by_7zip_by_its_path(case, tmp_path, monkeypatch):
    """The item of an entry without a metadata address names the folder
    7-Zip extracts below; the worker copies it with 7-Zip, never with icat
    or tsk_recover given no inode, and fails an item 7-Zip wrote nothing for."""
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    from tests.core.test_contents_index import SLT, _optical_run
    img = _image(case, "corp-disc01.iso", optical_volume((b"BEA01", b"NSR03", b"TEA01")))
    _plan(case, [img])
    monkeypatch.setattr(ci, "_run", _optical_run([], SLT))
    ci.build(case)
    r = _start(["corp-disc01.iso"], ["Reports/", "autorun.inf"])
    assert r["success"] is True and r["items"] == 2
    items = {i["path"]: i for i in _manifest(r)["items"]}
    folder = case / r["folder"] / "corp-disc01"
    for path in ("Reports", "autorun.inf"):
        assert items[path]["inode"] == "" and items[path]["base"] == str(folder)
        assert items[path]["dest"] == str(folder / path) and items[path]["device"] == img
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "argv.jsonl"
    (bin_dir / "7z").write_text(
        "#!/usr/bin/env python3\nimport json, os, sys\nargs = sys.argv[1:]\n"
        f"open({str(log)!r}, 'a').write(json.dumps([args, os.environ.get('TZ')]) + '\\n')\n"
        "base = next(a[2:] for a in args if a.startswith('-o'))\npath = args[-1]\n"
        "if 'missing' in path:\n    sys.exit(0)\n"
        "t = os.path.join(base, path)\n"
        "if '.' not in os.path.basename(path):\n"
        "    os.makedirs(t, exist_ok=True)\n"
        "    for n in ('a.docx', 'b.docx'):\n        open(os.path.join(t, n), 'w').write(n)\n"
        "else:\n    os.makedirs(os.path.dirname(t), exist_ok=True)\n    open(t, 'w').write('udf ' + path)\n",
        encoding="utf-8")
    (bin_dir / "7z").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    out = tmp_path / "out"
    work = [dict(items["autorun.inf"]), dict(items["Reports"]),
            {**items["autorun.inf"], "entry_id": 99, "path": "missing.txt", "dest": str(out / "missing.txt"),
             "base": str(out)}]
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"items": work, "result": str(tmp_path / "m.result.json")}), encoding="utf-8")
    assert runner.main(str(m)) == 1
    done = {d["entry_id"]: d for d in json.loads((tmp_path / "m.result.json").read_text())["items"]}
    copy = folder / "autorun.inf"
    assert copy.read_text() == "udf autorun.inf"
    assert done[items["autorun.inf"]["entry_id"]]["sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest()
    assert done[items["Reports"]["entry_id"]]["ok"] is True and done[items["Reports"]["entry_id"]]["files"] == 2
    assert done[99]["ok"] is False and "nothing" in done[99]["error"]
    argv = [json.loads(line) for line in log.read_text().splitlines()]
    assert argv[0] == [["x", "-y", "-bd", "-spd", "-tUdf", f"-o{folder}", "--", img, "autorun.inf"], "UTC"]


def _fake_7z(tmp_path, monkeypatch, body: str) -> None:
    """A ``7z`` on PATH whose copy run is ``body`` (python; ``base`` is the
    -o folder, ``path`` the entry's path)."""
    bin_dir = tmp_path / "bin7z"
    bin_dir.mkdir()
    (bin_dir / "7z").write_text(
        "#!/usr/bin/env python3\nimport os, sys, time\nargs = sys.argv[1:]\n"
        "base = next(a[2:] for a in args if a.startswith('-o'))\npath = args[-1]\n"
        "def write(rel, data):\n    t = os.path.join(base, rel)\n    os.makedirs(os.path.dirname(t), exist_ok=True)\n"
        "    open(t, 'w').write(data)\n" + body, encoding="utf-8")
    (bin_dir / "7z").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")


def _run_items(tmp_path, items: list[dict]) -> dict:
    m = tmp_path / "m7.json"
    m.write_text(json.dumps({"items": items, "result": str(tmp_path / "m7.result.json")}), encoding="utf-8")
    runner.main(str(m))
    return {d["entry_id"]: d for d in json.loads((tmp_path / "m7.result.json").read_text())["items"]}


def test_a_name_with_a_parent_part_is_no_item_and_no_dest_outside_its_folder_is_touched(case, tmp_path,
                                                                                         monkeypatch):
    """A listed name with ".." parts, pulled in by a pattern, is reported
    unmatched with the reason and gets no item. The worker itself refuses
    an item whose dest is not below its image's folder, with or without a
    metadata address, before 7-Zip or icat runs and whatever the exit would
    be: the file there stays and nothing is created."""
    from tests.core.test_artifact_kind_and_obligations import optical_volume
    from tests.core.test_contents_index import _optical_run
    crafted = "a/../../../../CASE.md"
    img = _image(case, "corp-disc01.iso", optical_volume((b"BEA01", b"NSR03", b"TEA01")))
    _plan(case, [img])
    listing = (f"--\nPath = {{image}}\n{{errors}}\n----------\nPath = a\nFolder = +\n\nPath = {crafted}\nFolder = -\n"
               "Size = 9\n\nPath = README.md\nFolder = -\nSize = 4\n")
    monkeypatch.setattr(ci, "_run", _optical_run([], listing))
    ci.build(case)
    r = _start(["corp-disc01.iso"], ["*.md"])
    assert r["success"] is True and [i["path"] for i in _manifest(r)["items"]] == ["README.md"]
    assert r["unmatched"] == [f"evidence/disk/corp-disc01.iso: {crafted}: not copied, {ci.PARENT_PART}"]
    only = _start(["corp-disc01.iso"], [crafted])
    assert only["success"] is False and ci.PARENT_PART in only["unmatched"][0]
    brief = tmp_path / "CASE.md"
    base = tmp_path / "out" / "batch" / "corp-disc01"
    rc = tmp_path / "rc.txt"
    # 7-Zip drops the ".." parts of what it writes: the file lands inside base.
    _fake_7z(tmp_path, monkeypatch, f"write('a/CASE.md', 'disc file')\nsys.exit(int(open({str(rc)!r}).read()))\n")
    for code in ("0", "2"):
        rc.write_text(code, encoding="utf-8")
        brief.write_text("the case brief", encoding="utf-8")
        item = {"entry_id": 7, "image": "corp-disc01.iso", "path": crafted, "inode": "", "is_dir": 0, "size": 14,
                "device": img, "base": str(base), "dest": str(base / crafted), "timeout": 20}
        done = _run_items(tmp_path, [item, {**item, "entry_id": 8, "inode": "41-128-1"}])
        assert [d["ok"] for d in done.values()] == [False, False] and "outside the image's folder" in done[7]["error"]
        assert brief.read_text(encoding="utf-8") == "the case brief" and not base.exists()
        assert not list(tmp_path.glob("CASE.md.*"))


def test_the_worker_keeps_a_copy_on_an_error_of_the_volume_and_no_part_of_a_file(tmp_path, monkeypatch):
    """Exit code 2 with an error 7-Zip names for the volume as a whole: a
    file at its listed size and a folder stand, with the error as a note;
    a short file, a file 7-Zip names an error for and what a run past its
    deadline left are removed and reported failed. A file already at the
    dest is never taken for the copy."""
    base = tmp_path / "out" / "corp-disc01"
    _fake_7z(tmp_path, monkeypatch,
             "if 'slow' in path:\n    write(path, 'par')\n    time.sleep(30)\n"
             "if path == 'Logs':\n    write('Logs/a.evtx', 'aaaa')\n    write('Logs/b.evtx', 'bb')\n"
             "elif 'none' not in path:\n    write(path, 'short' if 'short' in path else 'twelve bytes')\n"
             "sys.stderr.write('\\nERRORS:\\nHeaders Error\\n\\n')\n"
             "if 'bad' in path:\n    sys.stderr.write('ERROR: Data Error : ' + path + '\\n')\n"
             "    print('Sub items Errors: 1')\n"
             "sys.exit(2)\n")

    def item(n: int, path: str, **kw) -> dict:
        return {"entry_id": n, "image": "corp-disc01.iso", "path": path, "inode": "", "is_dir": 0, "size": 12,
                "device": "/dev/null", "base": str(base), "dest": str(base / path), "timeout": 20, **kw}
    (base / "Logs").mkdir(parents=True)
    (base / "Logs" / "none.evtx").write_text("twelve bytes", encoding="utf-8")      # left by an earlier run
    done = _run_items(tmp_path, [item(1, "Logs/ok.evtx"), item(2, "Logs/short.evtx"), item(3, "Logs/bad.evtx"),
                                 item(4, "Logs/none.evtx"), item(5, "Logs/slow.evtx", timeout=1),
                                 item(6, "Logs", is_dir=1, size=None)])
    assert done[1]["ok"] is True and done[1]["note"] == "7-Zip reported on the volume: Headers Error"
    assert done[1]["sha256"] == hashlib.sha256(b"twelve bytes").hexdigest()
    assert done[6]["ok"] is True and done[6]["note"] == done[1]["note"] and done[6]["files"] >= 2
    assert [done[n]["ok"] for n in (2, 3, 4, 5)] == [False] * 4
    assert "Headers Error" in done[2]["error"] and "ERROR: Data Error : Logs/bad.evtx" in done[3]["error"]
    assert "did not finish within 1 s" in done[5]["error"]
    for name in ("short", "bad", "none", "slow"):
        assert not (base / "Logs" / f"{name}.evtx").exists()
    # The collect names the copies that stand on such an error.
    meta = {"params": {"manifest": str(tmp_path / "m7.json"), "output_dir": str(tmp_path / "out")}}
    summary = jobs._image_extract_summary(meta, record=False)
    assert summary["copied"] == 2 and len(summary["failures"]) == 4
    assert summary["copied_with"] == ["corp-disc01.iso::Logs/ok.evtx: 7-Zip reported on the volume: Headers Error",
                                      "corp-disc01.iso::Logs: 7-Zip reported on the volume: Headers Error"]

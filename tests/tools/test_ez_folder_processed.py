"""A folder parse of LECmd, JLECmd, RBCmd, PECmd or RECmd is stamped with
the files its own report names (tools.eztools.folder_processed), only files
of its input, and only after the guard's verdict: a run the guard downgraded
has no stamp, and its executor entry gets the verdict (core.middleware
._trace_success_baseline), so neither the read credit
(core.evidence_identity.call_reads processed) nor the work order's close
counts it. Invented fixtures only (jane.doe, CORP-WS01, 2031)."""
from __future__ import annotations

import os
import sys
import types

import pytest

import tools.eztools as E
from tools.eztools import (EZ_PROCESSED_LINE, EZ_SOURCE_LINE, _stamp_files, _stamp_report,
                           folder_processed)
from tests.core.test_contents_index import case  # noqa: F401,E402

RECENT = "Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent"


def _recent(tmp_path):
    d = tmp_path / RECENT
    d.mkdir(parents=True)
    for name in ("report (final).docx.lnk", "notes.txt.lnk"):
        (d / name).write_bytes(b"L\0\0\0")
    return d


def _dashed(path) -> str:
    return f"---------- Processed {path} in 0.16113480 seconds ----------"


def test_the_processed_lines_name_the_folders_files(tmp_path):
    d = _recent(tmp_path)
    out = "\n".join([f"Processing {d}/report (final).docx.lnk",
                     _dashed(f"{d}/report (final).docx.lnk"),
                     _dashed(f"{d}/notes.txt.lnk"),
                     _dashed(f"{d}/notes.txt.lnk")])
    assert folder_processed(out, str(d), EZ_PROCESSED_LINE) == [str(d / "report (final).docx.lnk"),
                                                                 str(d / "notes.txt.lnk")]


def test_a_forged_line_outside_the_input_or_of_no_file_names_nothing(tmp_path):
    d = _recent(tmp_path)
    (tmp_path / "secret.txt").write_text("x")
    out = "\n".join([f"Source file: {tmp_path}/secret.txt",
                     f"Source file: {d}/../../../../../../../secret.txt",
                     f"Source file: {d}/missing.lnk",
                     f"Source file: {d}/notes.txt.lnk"])
    assert folder_processed(out, str(d), EZ_SOURCE_LINE) == [str(d / "notes.txt.lnk")]


def test_a_single_file_input_names_itself_only(tmp_path):
    d = _recent(tmp_path)
    f = d / "notes.txt.lnk"
    out = f"Source file: {f}\nSource file: {d}/report (final).docx.lnk"
    assert folder_processed(out, str(f), EZ_SOURCE_LINE) == [str(f)]


def test_a_symlinked_collection_is_stamped_and_credited_at_its_case_path(trace, tmp_path_factory):
    import core.execution_log as elog
    from core.evidence_identity import call_reads
    outside = tmp_path_factory.mktemp("usb") / "corp-ws02-collection"
    (outside / "C" / RECENT).mkdir(parents=True)
    (outside / "C" / RECENT / "notes.txt.lnk").write_bytes(b"L\0\0\0")
    (trace / "evidence").mkdir()
    (trace / "evidence" / "corp-ws02-collection").symlink_to(outside, target_is_directory=True)
    given = trace / "evidence" / "corp-ws02-collection" / "C" / RECENT
    cid = elog.log.record_tool_call(f"dotnet LECmd.dll -d {given}", True, False, 0, 0)
    _stamp_report({"_atlas_call_id": cid, "success": True, "stdout": _dashed(f"{given}/notes.txt.lnk"),
                   "output_paths": [str(trace / "analysis" / "lnk.csv")]}, str(given), EZ_PROCESSED_LINE, "lnk.csv")
    entry = elog.log.index().by_call_id[cid]
    rel = f"evidence/corp-ws02-collection/C/{RECENT}/notes.txt.lnk"
    assert entry["processed"]["files"] == [{"path": rel, "rows": None}]
    assert ("file", rel) in call_reads(trace, entry)["processed"]


@pytest.fixture
def trace(tmp_path, monkeypatch):
    """A live trace for a case at tmp_path; the output-path check stays out
    of the way (the fake runner writes under tmp_path)."""
    import core.execution_log as elog
    (tmp_path / "analysis").mkdir()
    elog.log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr(elog.log, "case_dir", lambda: str(tmp_path))
    monkeypatch.setattr(E, "assert_output_safe", lambda *a, **k: None)
    return tmp_path


def _entries():
    import core.execution_log as elog
    return [e for e in elog.log._entries if e.get("type") == "tool_call"]


def _fake_ez(monkeypatch, stdout, write=None, mcp_tool="", exit_code=0):
    """A stand-in for the runner: records the executor's entry as the family
    exits (0, whatever happened; ``exit_code`` for a release that exits
    non-zero), returns ``stdout`` (a dict by tool or one text) and writes
    what ``write(output_dir, tool)`` says."""
    import core.execution_log as elog

    def fake(dll, args, output_dir=None, **kw):
        tool = dll.rsplit("/", 1)[-1].removesuffix(".dll")
        if write and output_dir:
            os.makedirs(output_dir, exist_ok=True)
            write(output_dir, tool)
        cid = elog.log.record_tool_call(f"dotnet {tool}.dll {' '.join(args)}", exit_code == 0, False, 0, exit_code)
        if mcp_tool:
            elog.log._entries[-1]["mcp_tool"] = mcp_tool
        text = stdout.get(tool, "") if isinstance(stdout, dict) else stdout
        return {"success": exit_code == 0, "exit_code": exit_code, "_atlas_call_id": cid, "stdout": text}
    monkeypatch.setattr(E, "_ez", fake)


def _one_row(*names):
    def write(output_dir, _tool):
        for name in names:
            with open(os.path.join(output_dir, name), "w", encoding="utf-8") as fh:
                fh.write("A,B\n1,2\n")
    return write


def test_the_stamp_is_on_the_calls_own_entry(trace):
    import core.execution_log as elog
    d = _recent(trace)
    cid = elog.log.record_tool_call("dotnet LECmd.dll -d x", True, False, 0, 0)
    _stamp_report({"_atlas_call_id": cid, "success": True, "stdout": _dashed(f"{d}/notes.txt.lnk"),
                   "output_paths": [str(trace / "analysis" / "lnk.csv")]}, str(d), EZ_PROCESSED_LINE, "lnk.csv")
    entry = next(e for e in elog.log._entries if e.get("call_id") == cid)
    assert entry["processed"] == {"output": "analysis/lnk.csv", "filter": "",
                                  "files": [{"path": f"{RECENT}/notes.txt.lnk", "rows": None}]}
    # a failed run stamps nothing, whatever its report says
    cid2 = elog.log.record_tool_call("dotnet LECmd.dll -d x", False, False, 1, 0)
    _stamp_report({"_atlas_call_id": cid2, "success": False, "stdout": _dashed(f"{d}/notes.txt.lnk")},
                  str(d), EZ_PROCESSED_LINE)
    assert "processed" not in next(e for e in elog.log._entries if e.get("call_id") == cid2)


# (h) the output named is the produced file of the requested stem
def test_the_stamps_output_is_the_produced_file_of_the_requested_stem(trace):
    import core.execution_log as elog
    d = _recent(trace)
    outs = [str(trace / "analysis" / n) for n in ("x_Timeline.csv", "x.csv", "other.csv")]
    cid = elog.log.record_tool_call("dotnet JLECmd.dll -d x", True, False, 0, 0)
    _stamp_files({"_atlas_call_id": cid, "success": True, "output_paths": outs},
                 [(str(d / "notes.txt.lnk"), None)], "x.csv")
    assert elog.log.index().by_call_id[cid]["processed"]["output"] == "analysis/x.csv"
    cid = elog.log.record_tool_call("dotnet SQLECmd.dll -d x", True, False, 0, 0)
    _stamp_files({"_atlas_call_id": cid, "success": True, "output_paths": outs}, [(str(d / "notes.txt.lnk"), None)])
    assert elog.log.index().by_call_id[cid]["processed"]["output"] == "analysis/other.csv"   # no stem: first by name


# the folder wrappers, end to end: the verdict first, then the stamp
WRAPPERS = {
    "lecmd": (lambda d, out, reb: E.ez_lecmd(str(d), output_dir=out), _dashed, "lnk.csv", ""),
    "jlecmd": (lambda d, out, reb: E.ez_jlecmd(str(d), output_dir=out), _dashed, "jumplists.csv", ""),
    "pecmd": (lambda d, out, reb: E.ez_pecmd(str(d), output_dir=out), _dashed, "prefetch.csv", ""),
    "rbcmd": (lambda d, out, reb: E.ez_rbcmd(str(d), output_dir=out), lambda p: f"Source file: {p}",
              "recyclebin.csv", ""),
    "recmd_dir": (lambda d, out, reb: E.ez_recmd_dir(str(d), output_dir=out, batch_file=reb),
                  lambda p: f"Total hives found: 1\nProcessing hive {p}", "registry_all.csv", "batch keys.reb"),
    "recmd_batch": (lambda d, out, reb: E.ez_recmd_batch(str(d), reb, output_dir=out),
                    lambda p: f"Total hives found: 1\nProcessing hive {p}", "registry.csv", "batch keys.reb"),
}


@pytest.mark.parametrize("tool", sorted(WRAPPERS))
def test_each_folder_wrapper_stamps_its_report_after_the_verdict(trace, monkeypatch, tool):
    call, line, csv, filt = WRAPPERS[tool]
    d = _recent(trace)
    if tool.startswith("recmd"):
        (d / "notes.txt.lnk").write_bytes(b"regf")           # RECmd's arm: the named file is a hive
    out = trace / "analysis" / "out"
    _fake_ez(monkeypatch, line(f"{d}/notes.txt.lnk"), write=_one_row(csv))
    res = call(d, str(out), str(trace / "keys.reb"))
    assert res["success"] is True and res["output_paths"] == [str(out / csv)]
    assert _entries()[-1]["processed"] == {"output": f"analysis/out/{csv}", "filter": filt,
                                           "files": [{"path": f"{RECENT}/notes.txt.lnk", "rows": None}]}


AUTO, CUST = "1a2b3c4d5e6f7a8b.automaticDestinations-ms", "9f8e7d6c5b4a3f2e.customDestinations-ms"


@pytest.mark.parametrize("tool, names, csvs, split, relates", [
    # JLECmd splits automatic and custom lists over two CSVs and names the first:
    # the custom list's records are not in the named table.
    ("jlecmd", (AUTO, CUST), ("jumplists_AutomaticDestinations.csv", "jumplists_CustomDestinations.csv"), 2, False),
    # PECmd's Timeline CSV projects its main CSV, which holds every record.
    ("pecmd", ("TOOLX.EXE-1A2B3C4D.pf",), ("prefetch.csv", "prefetch_Timeline.csv"), 0, True),
    ("mftecmd", ("$MFT",), ("mft.csv",), 0, True)])
def test_a_parse_relates_its_named_table_to_its_files_only_when_the_table_holds_every_record(
        trace, monkeypatch, tool, names, csvs, split, relates):
    from core.ioc_pivots import _parsed_sources
    d = trace / "in"
    d.mkdir()
    for name in names:
        (d / name).write_bytes(b"\0" * 8)
    out = trace / "analysis" / "out"
    _fake_ez(monkeypatch, "\n".join(_dashed(d / n) for n in names), write=_one_row(*csvs))
    {"jlecmd": lambda: E.ez_jlecmd(str(d), output_dir=str(out)),
     "pecmd": lambda: E.ez_pecmd(str(d), output_dir=str(out)),
     "mftecmd": lambda: E.ez_mftecmd(str(d / names[0]), output_dir=str(out))}[tool]()
    stamp = _entries()[-1]["processed"]
    assert stamp["output"] == f"analysis/out/{csvs[0]}" and stamp.get("records_split", 0) == split
    target = f"in/{names[-1]}"
    assert _parsed_sources(str(trace), f'{{"path": "analysis/out/{csvs[0]}"}}', {target}) == (
        {target} if relates else set())


# (a) a run the guard downgrades: the report's success line and nothing written
def test_a_run_the_guard_downgrades_has_no_stamp(trace, monkeypatch):
    d = _recent(trace)
    _fake_ez(monkeypatch, f"Processing {d}/notes.txt.lnk\n{_dashed(f'{d}/notes.txt.lnk')}")
    res = E.ez_lecmd(str(d), output_dir=str(trace / "analysis" / "out"))
    assert res["success"] is False and "parsed nothing" in res["error"]
    assert "processed" not in _entries()[-1]


# (b) the attempt line is no success line
def test_a_file_only_attempted_is_not_stamped(trace, monkeypatch):
    d = _recent(trace)
    _fake_ez(monkeypatch, f"Processing {d}/notes.txt.lnk\nError processing file: invalid LNK signature\n"
                          f"{_dashed(f'{d}/report (final).docx.lnk')}", write=_one_row("lnk.csv"))
    res = E.ez_lecmd(str(d), output_dir=str(trace / "analysis" / "out"))
    assert res["success"] is True
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == [f"{RECENT}/report (final).docx.lnk"]


# (c) a wrapper without a per-file success line stamps nothing, whatever its stdout holds
EVERY_SHAPE = ("Processing {p}\n---------- Processed {p} in 0.1 seconds ----------\nSource file: {p}\n"
               "Processing hive {p}\nTotal hives found: 1\nProcessed 1 files in 0.2 seconds\n")


@pytest.mark.parametrize("tool", ["rla", "bstrings", "wxtcmd", "amcache"])
def test_a_wrapper_without_a_success_line_stamps_nothing(trace, monkeypatch, tool):
    hive = trace / "Amcache.hve"
    hive.write_bytes(b"regf" + b"\0" * 4092)
    out = trace / "analysis" / "out"
    _fake_ez(monkeypatch, EVERY_SHAPE.format(p=hive), write=_one_row("Amcache.hve", "bstrings.txt", "table.csv"))
    res = {"rla": lambda: E.ez_rla(str(hive), output_dir=str(out)),
           "bstrings": lambda: E.ez_bstrings(str(hive), output_dir=str(out)),
           "wxtcmd": lambda: E.ez_wxtcmd(str(hive), output_dir=str(out)),
           "amcache": lambda: E.ez_amcacheparser(str(hive), output_dir=str(out))}[tool]()
    assert res["success"] is True, res
    assert not any("processed" in e for e in _entries())


# (d) PECmd's platform refusal: libscca parses, the PECmd entry is the record
def _pyscca(monkeypatch, broken: str):
    fake = types.ModuleType("pyscca")

    def _open(path):
        if broken in path:
            raise OSError("unable to read file header")
        return types.SimpleNamespace()
    fake.open = _open
    monkeypatch.setitem(sys.modules, "pyscca", fake)


def _prefetch(trace):
    pf = trace / "Prefetch"
    pf.mkdir()
    for name in ("BROKEN.EXE-00000001.pf", "TOOLX.EXE-1A2B3C4D.pf"):
        (pf / name).write_bytes(b"MAM\x04" + b"\0" * 16)
    return pf


def test_the_prefetch_fallback_stamps_the_files_it_parsed_on_the_pecmd_entry(trace, monkeypatch):
    pf = _prefetch(trace)
    _pyscca(monkeypatch, "BROKEN")
    _fake_ez(monkeypatch, E._PECMD_PLATFORM_MSG)
    res = E.ez_pecmd(str(pf), output_dir=str(trace / "analysis" / "out"))
    entry = _entries()[-1]
    assert res["success"] is True and res["records"] == 1 and res["_atlas_call_id"] == entry["call_id"]
    assert entry["processed"] == {"output": "analysis/out/prefetch.csv", "filter": "",
                                  "files": [{"path": "Prefetch/TOOLX.EXE-1A2B3C4D.pf", "rows": None}]}


def test_a_fallback_that_parsed_nothing_stamps_nothing_and_keeps_its_failure(trace, monkeypatch):
    pf = _prefetch(trace)
    _pyscca(monkeypatch, ".pf")
    _fake_ez(monkeypatch, E._PECMD_PLATFORM_MSG)
    res = E.ez_pecmd(str(pf), output_dir=str(trace / "analysis" / "out"))
    entry = _entries()[-1]
    assert res["success"] is False and "no prefetch records parsed" in res["error"]
    assert res["_atlas_call_id"] == entry["call_id"] and "processed" not in entry
    # the callers without a call id are unchanged
    assert "_atlas_call_id" not in E._prefetch_fallback(str(pf), str(trace / "analysis" / "out"), "p.csv")


def test_the_prefetch_fallback_walks_the_folder_tree_as_pecmd_does(trace, monkeypatch):
    # A folder above two hosts' Prefetch folders is one input (PECmd -d
    # recurses): the fallback parses and stamps every .pf below it.
    top = trace / "pulled"
    for host, name in (("CORP-LT07", "TOOLA.EXE-0A0B0C0D.pf"), ("CORP-LT08", "TOOLB.EXE-1A1B1C1D.pf")):
        (top / host / "Prefetch").mkdir(parents=True)
        (top / host / "Prefetch" / name).write_bytes(b"MAM\x04" + b"\0" * 16)
    (top / "CORP-LT08" / "Prefetch" / "notes.txt").write_text("x", encoding="utf-8")
    _pyscca(monkeypatch, "BROKEN")
    _fake_ez(monkeypatch, E._PECMD_PLATFORM_MSG)
    res = E.ez_pecmd(str(top), output_dir=str(trace / "analysis" / "out"))
    entry = _entries()[-1]
    assert res["success"] is True and res["records"] == 2
    assert [f["path"] for f in entry["processed"]["files"]] == [
        "pulled/CORP-LT07/Prefetch/TOOLA.EXE-0A0B0C0D.pf", "pulled/CORP-LT08/Prefetch/TOOLB.EXE-1A1B1C1D.pf"]


# (g) RECmd: hives below the input only, the batch as the filter
def test_a_recmd_folder_parse_stamps_its_hives_under_the_batch(trace, monkeypatch):
    hives = trace / "config"
    hives.mkdir()
    for n in ("SYSTEM", "SOFTWARE"):
        (hives / n).write_bytes(b"regf")
    (trace / "NTUSER.DAT").write_bytes(b"regf")
    _fake_ez(monkeypatch, f"Total hives found: 3\nProcessing hive {hives}/SYSTEM\nProcessing hive {hives}/SOFTWARE\n"
                          f"Processing hive {trace}/NTUSER.DAT\n", write=_one_row("registry_all.csv"))
    res = E.ez_recmd_dir(str(hives), output_dir=str(trace / "analysis" / "out"), batch_file=str(trace / "keys.reb"))
    assert res["success"] is True
    stamp = _entries()[-1]["processed"]
    assert [f["path"] for f in stamp["files"]] == ["config/SYSTEM", "config/SOFTWARE"]
    assert stamp["filter"] == "batch keys.reb" and stamp["output"] == "analysis/out/registry_all.csv"


# RECmd writes no CSV when the batch matched nothing: hives read is a true negative, none found a failure
def test_recmd_hives_read_and_no_match_is_a_true_negative_and_no_hive_a_failure(trace, monkeypatch):
    hives = trace / "config"
    hives.mkdir()
    (hives / "SYSTEM").write_bytes(b"regf")
    out = str(trace / "analysis" / "out")
    _fake_ez(monkeypatch, f"Total hives found: 1\nProcessing hive {hives}/SYSTEM\n"
                          "Found 0 key/value pairs across 1 file\nTotal search time: 0.100 seconds")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is True and "true negative" in res["note"] and "keys.reb" in res["note"]
    assert "output_paths" not in res
    assert _entries()[-1]["processed"] == {"output": "", "filter": "batch keys.reb",
                                           "files": [{"path": "config/SYSTEM", "rows": None}]}
    _fake_ez(monkeypatch, "Total hives found: 0\n")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is False and "wrote no output" in res["error"]
    assert "processed" not in _entries()[-1]
    _fake_ez(monkeypatch, "")                                # no report at all
    res = E.ez_recmd_dir(str(hives), output_dir=out)
    assert res["success"] is False


# each hive by its own block of RECmd's report: an aborted or failed hive is no read
_ABORT = ("Registry hive is dirty and no transaction logs were found in the same directory! LOGs should have "
          "same base name as the hive. Aborting!!")


def _two_hives(trace):
    hives = trace / "config"
    hives.mkdir()
    for n in ("SYSTEM", "SOFTWARE"):
        (hives / n).write_bytes(b"regf")
    return hives


def test_recmd_hives_that_all_aborted_are_a_failure_and_one_read_is_the_true_negative(trace, monkeypatch):
    hives = _two_hives(trace)
    out = str(trace / "analysis" / "out")
    _fake_ez(monkeypatch, f"Total hives found: 2\n\nProcessing hive {hives}/SYSTEM\n{_ABORT}\n\n"
                          f"Processing hive {hives}/SOFTWARE\nThere was an error: Bad signature\n"
                          "Found 0 key/value pairs across 2 files\n")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is False and "wrote no output" in res["error"] and "true negative" not in str(res)
    assert res["hint"].startswith("RECmd did not read 2 of 2 hive(s): SYSTEM: Registry hive is dirty")
    assert "SOFTWARE: There was an error: Bad signature" in res["hint"] and "<name>.LOG1" in res["hint"]
    assert "processed" not in _entries()[-1]
    _fake_ez(monkeypatch, f"Total hives found: 2\nProcessing hive {hives}/SYSTEM\n{_ABORT}\n"
                          f"Processing hive {hives}/SOFTWARE\nFound 0 key/value pairs across 2 files\n")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is True and res["note"].startswith("RECmd read 1 hive(s) and batch keys.reb")
    assert "did not read 1 of 2 hive(s): SYSTEM" in res["note"]
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == ["config/SOFTWARE"]


def test_a_recmd_table_stamps_only_the_hives_their_blocks_read(trace, monkeypatch):
    hives = _two_hives(trace)
    _fake_ez(monkeypatch, f"Total hives found: 2\nProcessing hive {hives}/SYSTEM\n{_ABORT}\n"
                          f"Processing hive {hives}/SOFTWARE\nFound 3 key/value pairs across 2 files\n"
                          "There was an error: a line after the total is no hive's\n",
             write=_one_row("registry_all.csv"))
    res = E.ez_recmd_dir(str(hives), output_dir=str(trace / "analysis" / "out"), batch_file=str(trace / "keys.reb"))
    assert res["success"] is True and res["note"].startswith("RECmd did not read 1 of 2 hive(s): SYSTEM")
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == ["config/SOFTWARE"]


# RECmd's failure lines differ by release: each known form is a hive not read
_TOTAL = "Found 0 key/value pairs across 2 files\n"


@pytest.mark.parametrize("line", [
    "There was an error processing {p}: Index was outside the bounds of the array.",
    "There was an error: Index was outside the bounds of the array.",
    "Could not access {p} because it is in use",
    "{p} does not exist. Skipping",
])
def test_every_known_recmd_failure_line_is_a_hive_not_read(trace, monkeypatch, line):
    hives = _two_hives(trace)
    out = str(trace / "analysis" / "out")
    bad = line.format(p=f"{hives}/SYSTEM")
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\n{bad}\n{_TOTAL}")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)          # the only hive: a failure
    assert res["success"] is False and "true negative" not in str(res) and f"SYSTEM: {bad[:40]}" in res["hint"]
    assert "processed" not in _entries()[-1]
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\n{bad}\nProcessing hive {hives}/SOFTWARE\n{_TOTAL}")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is True and "did not read 1 of 2 hive(s): SYSTEM" in res["note"]
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == ["config/SOFTWARE"]


# RECmd's closing count is the net under the lines: a failure it counts and no known line names credits no hive
def test_a_recmd_count_beyond_the_named_failures_credits_no_hive(trace, monkeypatch):
    hives = _two_hives(trace)
    out = str(trace / "analysis" / "out")
    unknown = f"Processing hive {hives}/SYSTEM\nThe hive did not load (a wording no release prints)\n"
    _fake_ez(monkeypatch, f"{unknown}Processing hive {hives}/SOFTWARE\n{_TOTAL}\n1 hive(s) could not be processed\n")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is False and "true negative" not in str(res)
    assert "counts 1 more hive(s) it could not process" in res["hint"] and "processed" not in _entries()[-1]
    # with a CSV the run stands, the count is named and still no hive is stamped
    _fake_ez(monkeypatch, f"{unknown}Processing hive {hives}/SOFTWARE\nFound 3 key/value pairs across 2 files\n"
                          "1 hive(s) could not be processed\n", write=_one_row("registry_all.csv"))
    res = E.ez_recmd_dir(str(hives), output_dir=out, batch_file=str(trace / "keys.reb"))
    assert res["success"] is True and "counts 1 more hive(s)" in res["note"] and res["output_paths"]
    assert "processed" not in _entries()[-1]
    # a count the named failures account for (the skipped file is not in it) leaves the verdict to the blocks
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\n{_ABORT}\nProcessing hive {hives}/SOFTWARE\n{_TOTAL}"
                          "1 hive(s) could not be processed\n")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is True and "counts" not in res["note"] and "true negative" in res["note"]
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == ["config/SOFTWARE"]
    assert E._recmd_hives(f"Processing hive {hives}/SYSTEM\n{hives}/SYSTEM does not exist. Skipping\n{_TOTAL}"
                          "1,204 hive(s) could not be processed\n")[2] == 1204


# RECmd takes a folder's files by name and skips a non-hive without a line: the file's signature decides
def test_a_hive_named_file_without_the_signature_is_not_read(trace, monkeypatch):
    hives = _two_hives(trace)
    (hives / "SYSTEM").write_bytes(b"\0" * 4096)             # a copy that holds no hive data
    out = str(trace / "analysis" / "out")
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\n{_TOTAL}")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is False and "true negative" not in str(res)
    assert "SYSTEM: no file with the registry hive signature (regf)" in res["hint"]
    assert "processed" not in _entries()[-1]
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\nProcessing hive {hives}/SOFTWARE\n{_TOTAL}")
    res = E.ez_recmd_batch(str(hives), str(trace / "keys.reb"), output_dir=out)
    assert res["success"] is True and "did not read 1 of 2 hive(s): SYSTEM: no file with" in res["note"]
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == ["config/SOFTWARE"]
    # a path the report names that is no regular file is opened by nobody
    os.mkfifo(hives / "SAM")
    assert E._recmd_hives(f"Processing hive {hives}/SAM\n")[1] == [(f"{hives}/SAM", E._RECMD_NO_HIVE)]


# a release that exits non-zero over a hive it could not read: the failure stands and carries its cause
def test_a_recmd_run_that_exits_nonzero_over_a_hive_names_it_in_the_hint(trace, monkeypatch):
    hives = _two_hives(trace)
    out = trace / "analysis" / "out"
    _fake_ez(monkeypatch, f"Processing hive {hives}/SYSTEM\n{_ABORT}\nProcessing hive {hives}/SOFTWARE\n"
                          "Found 3 key/value pairs across 2 files\n1 hive(s) could not be processed\n",
             write=_one_row("registry_all.csv"), exit_code=1)
    res = E.ez_recmd_dir(str(hives), output_dir=str(out), batch_file=str(trace / "keys.reb"))
    assert res["success"] is False and "output_paths" not in res and "note" not in res
    assert res["hint"].startswith("RECmd did not read 1 of 2 hive(s): SYSTEM: Registry hive is dirty")
    assert "<name>.LOG1" in res["hint"] and f"RECmd still wrote {out / 'registry_all.csv'}" in res["hint"]
    assert "processed" not in _entries()[-1]
    # a failed run whose report names no hive is handed on as it is
    _fake_ez(monkeypatch, "Unhandled exception", exit_code=134)
    res = E.ez_recmd_dir(str(hives), output_dir=str(out), batch_file=str(trace / "keys.reb"))
    assert res["success"] is False and "hint" not in res


# (i) the wrappers that had no guard: a silent exit 0 with nothing written is no success
@pytest.mark.parametrize("tool", ["recmd_dir", "recmd_batch", "sumecmd", "sbecmd", "mftecmd_dir", "mftecmd",
                                  "mftecmd_usn"])
def test_a_guarded_wrapper_that_wrote_nothing_is_no_success(trace, monkeypatch, tool):
    d = trace / "in"
    d.mkdir()
    f = d / "SYSTEM"
    f.write_bytes(b"regf")
    _fake_ez(monkeypatch, "Total hives found: 0\nDone")
    out = str(trace / "analysis" / "out")
    res = {"recmd_dir": lambda: E.ez_recmd_dir(str(d), output_dir=out),
           "recmd_batch": lambda: E.ez_recmd_batch(str(d), str(trace / "k.reb"), output_dir=out),
           "sumecmd": lambda: E.ez_sumecmd(str(d), output_dir=out),
           "sbecmd": lambda: E.ez_sbecmd(str(f), output_dir=out),
           "mftecmd_dir": lambda: E.ez_mftecmd_dir(str(d), output_dir=out),
           "mftecmd": lambda: E.ez_mftecmd(str(f), output_dir=out),
           "mftecmd_usn": lambda: E.ez_mftecmd_usn(str(f), output_dir=out)}[tool]()
    assert res["success"] is False and "wrote no output" in res["error"]


# the verdict is written back to the executor's entry, where every reader takes it from
def test_the_verdict_is_written_back_to_the_executors_entry(trace, monkeypatch):
    import core.execution_log as elog
    from core import middleware
    from core.work_order import _call_view, _close_by, _outcome, reads_of
    d = _recent(trace)
    out = str(trace / "analysis" / "out")
    args = {"lnk_path": str(d), "output_dir": out}

    def item():
        return {"call_id": 60, "status": "due", "origin": "plan", "tool": "ez_lecmd",
                "target": {"path": RECENT}, "attempts": []}
    # the control: a run that parsed closes the folder item and is its read
    before = len(elog.log._entries)
    _fake_ez(monkeypatch, _dashed(f"{d}/notes.txt.lnk"), write=_one_row("lnk.csv"), mcp_tool="ez_ez_lecmd")
    res = E.ez_lecmd(str(d), output_dir=out)
    middleware._trace_success_baseline("ez_ez_lecmd", 0.1, before, result=res, args=args)
    good = elog.log._entries[before:]
    assert len(good) == 1 and good[0]["success"] is True
    closed = item()
    assert _close_by(closed, _call_view(good[0], case_dir=str(trace)), str(trace)) is True
    assert closed["status"] == "resolved"
    assert reads_of(elog.log, str(trace), [item()])[60]["call"] == good[0]["call_id"]
    # the downgraded run: its entry flips, no close, no read
    before = len(elog.log._entries)
    _fake_ez(monkeypatch, _dashed(f"{d}/notes.txt.lnk"), mcp_tool="ez_ez_lecmd")
    res = E.ez_lecmd(str(d), output_dir=str(trace / "analysis" / "out2"))
    middleware._trace_success_baseline("ez_ez_lecmd", 0.1, before, result=res,
                                       args={"lnk_path": str(d), "output_dir": str(trace / "analysis" / "out2")})
    bad = elog.log._entries[before:]
    assert len(bad) == 1 and bad[0]["success"] is False and bad[0]["failure_class"] == "tool_error"
    assert "parsed nothing" in bad[0]["stderr"] and _outcome(bad[0]) == "failed"
    open_item = item()
    _close_by(open_item, _call_view(bad[0], case_dir=str(trace)), str(trace))
    assert open_item["status"] != "resolved" and open_item.get("outcome") != "resolved"
    # its only reads are the control's: the recount names that call, never this one
    hits = reads_of(elog.log, str(trace), [item()])
    assert hits[60]["call"] == good[0]["call_id"]


@pytest.mark.parametrize("libscca, said", [("parses nothing", "no prefetch records parsed"),
                                           ("missing", "the fallback parser is not installed")])
def test_a_failed_fallback_flips_the_pecmd_entry_instead_of_adding_one(trace, monkeypatch, libscca, said):
    import core.execution_log as elog
    from core import middleware
    pf = _prefetch(trace)
    if libscca == "missing":
        monkeypatch.setitem(sys.modules, "pyscca", None)        # import pyscca raises ImportError
    else:
        _pyscca(monkeypatch, ".pf")
    _fake_ez(monkeypatch, E._PECMD_PLATFORM_MSG, mcp_tool="ez_ez_pecmd")
    before = len(elog.log._entries)
    res = E.ez_pecmd(str(pf), output_dir=str(trace / "analysis" / "out"))
    middleware._trace_success_baseline("ez_ez_pecmd", 0.1, before, result=res, args={"prefetch_path": str(pf)})
    added = elog.log._entries[before:]
    assert len(added) == 1 and added[0]["success"] is False
    assert said in added[0]["stderr"]


def test_a_class_parsed_into_no_output_file_says_so(case, monkeypatch):
    from core import contents_index as ci
    from core.coverage_ledger import load_ledger
    from core.evidence_disposition import credit_dispositions, report_lines
    from tests.core.test_evidence_disposition import _built
    led = _built(case, monkeypatch)
    image = next(i for i in led["items"].values() if i["kind"] == "image")
    label = next(c["label"] for c in led["classes"].values() if c["item"] == image["id"])
    monkeypatch.setattr(ci, "read_state_by_class", lambda c, imgs, files=None: {img: {
        label: {"total": 2, "read": 0, "partial": 0, "parsed": 2, "outputs": [], "filters": []}} for img in imgs})
    credit_dispositions(case)
    c = next(c for c in load_ledger(case)["classes"].values() if c["item"] == image["id"] and c["label"] == label)
    assert c["state"] == "parsed" and "into ," not in c["reason"]
    assert c["reason"].startswith("2 of 2 files parsed into no output file: parse them into an output or read them")
    lines = report_lines(case)
    assert any(f": {label} (" in ln and "into no output file" in ln for ln in lines)
    assert not any(ln.startswith("- ?:") for ln in lines)


# ── a reader that cannot run on this host; SBECmd's folder; a list reported empty ──
#
# The lines are the programs' and the runtime's own public output forms; the
# library name, the hosts and the paths are invented.

PLATFORM_REFUSAL = ("ExampleCmd version 1.0.0.0\n\nNon-Windows platforms not supported due to the need to load ESI "
                    "specific Windows libraries! Exiting...\n")
LOAD_FAILURE = ("Unhandled exception. System.DllNotFoundException: Unable to load shared library 'libexample.so' "
                "or one of its dependencies.")
SBE = "Users/jane.doe/AppData/Local/Microsoft/Windows"


def _all_installed(monkeypatch):
    """Every program and module counts as installed, so the availability
    marks hold only what the run's own trace taught."""
    import tools.tool_capabilities as TC
    for probe in ("missing_binaries", "missing_modules", "missing_probed"):
        monkeypatch.setattr(TC, probe, lambda: [])
    return TC


def _fake_run(monkeypatch, stdout="", stderr="", exit_code=0, write=None, mcp_tool=""):
    """_fake_ez with a stderr; returns {"args", "calls"} of what was run."""
    import core.execution_log as elog
    seen: dict = {"calls": 0}

    def fake(dll, args, output_dir=None, **kw):
        tool = dll.rsplit("/", 1)[-1].removesuffix(".dll")
        seen.update(args=list(args), calls=seen["calls"] + 1)
        if write and output_dir:
            os.makedirs(output_dir, exist_ok=True)
            write(output_dir, tool)
        cid = elog.log.record_tool_call(f"dotnet {tool}.dll {' '.join(args)}", exit_code == 0, False, 0, exit_code,
                                        stderr=stderr)
        if mcp_tool:
            elog.log._entries[-1]["mcp_tool"] = mcp_tool
        return {"success": exit_code == 0, "exit_code": exit_code, "_atlas_call_id": cid, "stdout": stdout,
                "stderr": stderr}
    monkeypatch.setattr(E, "_ez", fake)
    return seen


def _srum(trace):
    from core.input_kind import _ESE_MAGIC
    db = trace / "Windows" / "System32" / "sru" / "SRUDB.dat"
    db.parent.mkdir(parents=True)
    db.write_bytes(b"\0" * 4 + _ESE_MAGIC + b"\0" * 4096)
    return db


def _hives(trace, *names):
    d = trace / SBE
    d.mkdir(parents=True)
    for n in names:
        (d / n).write_bytes(b"regf" + b"\0" * 60)
    return d


def test_sbecmd_reads_a_hive_through_its_folder_and_is_stamped_from_its_own_report(trace, monkeypatch):
    d = _hives(trace, "UsrClass.dat", "NTUSER.DAT")
    hive, out = d / "UsrClass.dat", str(trace / "analysis" / "out")
    report = (f"Processing {hive}\nFinished processing {hive}\n"
              f"Processing {d}/NTUSER.DAT\nFinished processing {d}/NTUSER.DAT\n")
    seen = _fake_run(monkeypatch, report, write=_one_row("UsrClass_shellbags.csv", "NTUSER_shellbags.csv"))
    res = E.ez_sbecmd(str(hive), output_dir=out)
    assert res["success"] is True, res
    assert seen["args"] == ["-d", str(d), "--csv", out, "--csvf", "shellbags.csv"]      # its folder, never -f
    assert res["also_processed"] == [str(d / "NTUSER.DAT")] and "also_processed" in res["note"]
    assert _entries()[-1]["processed"] == {"output": "analysis/out/UsrClass_shellbags.csv",
                                           "filter": E._SBE_FILTER,
                                           "files": [{"path": f"{SBE}/UsrClass.dat", "rows": None}]}
    # a folder: that folder, and every hive the report closes
    res = E.ez_sbecmd(str(d), output_dir=out)
    assert res["success"] is True and seen["args"][:2] == ["-d", str(d)] and "also_processed" not in res
    stamp = _entries()[-1]["processed"]
    assert stamp["filter"] == E._SBE_FILTER == "ShellBags keys"
    assert [f["path"] for f in stamp["files"]] == [f"{SBE}/UsrClass.dat", f"{SBE}/NTUSER.DAT"]
    # a missing path is refused before anything is spawned
    calls = seen["calls"]
    res = E.ez_sbecmd(str(d / "missing.dat"), output_dir=out)
    assert res["success"] is False and "path not found" in res["error"] and seen["calls"] == calls


def test_sbecmd_rows_of_other_hives_are_no_read_of_the_hive_asked_for(trace, monkeypatch):
    d = _hives(trace, "UsrClass.dat", "NTUSER.DAT")
    hive, out = d / "UsrClass.dat", str(trace / "analysis" / "out")
    (trace / "elsewhere.dat").write_bytes(b"regf")
    _fake_run(monkeypatch, f"Finished processing {d}/NTUSER.DAT\n", write=_one_row("NTUSER_shellbags.csv"))
    res = E.ez_sbecmd(str(hive), output_dir=out)
    assert res["success"] is False and "did not parse" in res["error"] and f"{d}/NTUSER.DAT" in res["error"]
    assert "processed" not in _entries()[-1]
    for report in (f"Finished processing {trace}/elsewhere.dat\n",                        # a file outside the folder
                   f"There was an error processing {hive}. Error message: bad signature\n"
                   f"Finished processing {hive}\n",                                       # an error line names it
                   f"There was an error exporting to CSV. Error: no space\nFinished processing {hive}\n"):
        _fake_run(monkeypatch, report, write=_one_row("x_shellbags.csv"))
        res = E.ez_sbecmd(str(hive), output_dir=out)
        assert res["success"] is False and "it parsed no hive" in res["error"], report
        assert "processed" not in _entries()[-1]
    # a folder call stamps nothing for the hive its report failed
    _fake_run(monkeypatch, f"There was an error processing {hive}. Error message: bad signature\n"
                           f"Finished processing {d}/NTUSER.DAT\n", write=_one_row("NTUSER_shellbags.csv"))
    assert E.ez_sbecmd(str(d), output_dir=out)["success"] is True
    assert [f["path"] for f in _entries()[-1]["processed"]["files"]] == [f"{SBE}/NTUSER.DAT"]


def test_a_platform_refusal_is_the_hosts_fact_and_marks_the_reader_for_the_run(trace, monkeypatch):
    import core.execution_log as elog
    from core import middleware
    from core.coverage_ledger import _HOST_FAULTS, _failed_attempt, failed_read_attempt
    TC = _all_installed(monkeypatch)
    db, out = _srum(trace), str(trace / "analysis" / "out")
    assert TC.CANNOT_RUN in _HOST_FAULTS and TC.is_installed("ez.srumecmd")
    _fake_run(monkeypatch, PLATFORM_REFUSAL, mcp_tool="ez_ez_srumecmd")
    before = len(elog.log._entries)
    res = E.ez_srumecmd(str(db), output_dir=out)
    assert res["success"] is False and res["failure_class"] == "reader_cannot_run"
    assert "SrumECmd cannot run on this host" in res["error"] and "says nothing about the input" in res["error"]
    # the route names the other reader only; the tool the model calls is named to stay off it
    assert res["hint"].startswith("Read this input with ese.esedb_export. ")
    assert res["hint"].endswith("Do not call ez.srumecmd again in this run: it fails the same way on every input.")
    middleware._trace_success_baseline("ez_ez_srumecmd", 0.1, before, result=res,
                                       args={"srum_path": str(db), "output_dir": out})
    added = elog.log._entries[before:]
    assert len(added) == 1 and added[0]["success"] is False and added[0]["failure_class"] == "reader_cannot_run"
    assert "processed" not in added[0]                              # no stamp: no read credit
    assert _failed_attempt(added[0]) is True and failed_read_attempt(added[0]) is False
    assert TC.unavailable_tools()["ez.srumecmd"].startswith("cannot run on this host: it refuses this platform")
    assert not TC.is_installed("ez.srumecmd") and TC.is_installed("ese.esedb_export")
    assert TC.runnable(["ez.srumecmd", "ese.esedb_export"]) == ["ese.esedb_export"]


@pytest.mark.parametrize("stdout, stderr, exit_code", [
    ("Error processing database: Unable to load shared library 'libexample.so' or one of its dependencies.\n"
     "Results saved to: /out", "", 0),                                          # a tool that catches it
    ("ExampleCmd version 1.0.0.0", LOAD_FAILURE, 0),                             # the runtime's own form
    ("", LOAD_FAILURE + "\n   at Example.Program.Main(String[] args)", 134)])     # with a failing exit status
def test_a_native_library_that_does_not_load_is_the_hosts_fact(trace, monkeypatch, stdout, stderr, exit_code):
    import core.execution_log as elog
    from core import middleware
    TC = _all_installed(monkeypatch)
    db = trace / "History"
    db.write_bytes(b"SQLite format 3\0")
    out = str(trace / "analysis" / "out")
    _fake_run(monkeypatch, stdout, stderr, exit_code, mcp_tool="ez_ez_sqlecmd")
    before = len(elog.log._entries)
    res = E.ez_sqlecmd(str(db), output_dir=out)
    assert res["success"] is False and res["failure_class"] == "reader_cannot_run"
    assert "cannot run on this host" in res["error"] and "libexample.so" in res["error"]
    assert res["hint"] != E._SQLITE_ALT_HINT and "Do not call ez.sqlecmd again" in res["hint"]
    # the entry takes the class, also one that failed by its exit status
    middleware._trace_success_baseline("ez_ez_sqlecmd", 0.1, before, result=res, args={"db_path": str(db)})
    added = elog.log._entries[before:]
    assert len(added) == 1 and added[0]["failure_class"] == "reader_cannot_run" and "ez.sqlecmd" in TC.cannot_run_tools()
    # the parsers that count rows take the same word
    d = _recent(trace)
    _fake_run(monkeypatch, stdout, stderr, exit_code)
    res = E.ez_lecmd(str(d), output_dir=out)
    assert res["success"] is False and res["failure_class"] == "reader_cannot_run" and "LECmd cannot run" in res["error"]


def test_the_sqlite_interop_keeps_its_own_routes(trace, monkeypatch):
    _all_installed(monkeypatch)
    db = trace / "History"
    db.write_bytes(b"SQLite format 3\0")
    _fake_run(monkeypatch, "", "Unhandled exception: System.DllNotFoundException: Unable to load shared library "
                               "'SQLite.Interop.dll'")
    res = E.ez_sqlecmd(str(db), output_dir=str(trace / "analysis" / "out"))
    assert res["failure_class"] == "reader_cannot_run" and "SQLite.Interop.dll" in res["error"]
    # its own routes, and the one sentence that keeps the model off it on the next database
    assert res["hint"] == E._SQLITE_ALT_HINT + " Do not call ez.sqlecmd again in this run: it fails the same way " \
                                               "on every input."


def test_a_missing_program_file_of_the_family_carries_the_class(trace, monkeypatch):
    import core.execution_log as elog
    from core import middleware
    TC = _all_installed(monkeypatch)
    monkeypatch.setattr(E, "_resolve_ez_dll", lambda dll: str(trace / "absent" / "SrumECmd.dll"))
    before = len(elog.log._entries)
    res = E._ez(f"{E.EZ}/SrumECmd.dll", ["--csv", str(trace / "analysis")])
    assert res["success"] is False and res["failure_class"] == TC.CANNOT_RUN and "is not installed at" in res["error"]
    middleware._trace_success_baseline("ez_ez_srumecmd", 0.1, before, result=res)
    assert "SrumECmd.dll is not installed" in TC.cannot_run_tools()["ez.srumecmd"]


def test_a_run_that_left_proof_of_a_read_stays_a_success_whatever_its_output_holds(trace, monkeypatch):
    """The host lines are asked only when nothing was read: these parsers
    print strings of the evidence, and one of them must never fail a run
    that wrote rows or mark a working reader."""
    TC = _all_installed(monkeypatch)
    d, out = _recent(trace), str(trace / "analysis" / "out")
    both = PLATFORM_REFUSAL + LOAD_FAILURE + "\n"
    _fake_run(monkeypatch, both + _dashed(f"{d}/notes.txt.lnk"), write=_one_row("lnk.csv"))
    res = E.ez_lecmd(str(d), output_dir=out)
    assert res["success"] is True and "failure_class" not in res
    _fake_run(monkeypatch, both + "Processed 2 out of 2 files in 0.1 seconds\n")      # read, no row in scope
    res = E.ez_lecmd(str(d), output_dir=out)
    assert res["success"] is True and "true negative" in res["note"] and "failure_class" not in res
    _fake_run(monkeypatch, both, write=_one_row("srum.csv"))
    res = E.ez_srumecmd(str(_srum(trace)), output_dir=out)
    assert res["success"] is True and "failure_class" not in res
    assert TC.cannot_run_tools() == {}


def test_the_phrase_inside_a_record_line_is_an_ordinary_failure(trace, monkeypatch):
    _all_installed(monkeypatch)
    d, out = _recent(trace), str(trace / "analysis" / "out")
    inside = ("Arguments: -note Non-Windows platforms not supported\n"
              "Target: C:\\Users\\jane.doe\\System.DllNotFoundException: Unable to load shared library 'libexample.so'\n")
    _fake_run(monkeypatch, inside)
    res = E.ez_lecmd(str(d), output_dir=out)
    assert res["success"] is False and "failure_class" not in res and "parsed nothing" in res["error"]
    _fake_run(monkeypatch, inside)
    res = E.ez_srumecmd(str(_srum(trace)), output_dir=out)
    assert res["success"] is False and "failure_class" not in res and "wrote no output" in res["error"]


def test_pecmds_platform_line_is_the_inputs_fact_and_marks_nothing(trace, monkeypatch):
    import core.execution_log as elog
    from core import middleware
    TC = _all_installed(monkeypatch)
    pf = _prefetch(trace)
    _pyscca(monkeypatch, "BROKEN")
    _fake_ez(monkeypatch, E._PECMD_PLATFORM_MSG + " due to the need to load decompression specific Windows "
                          "libraries! Exiting...", mcp_tool="ez_ez_pecmd")
    before = len(elog.log._entries)
    res = E.ez_pecmd(str(pf), output_dir=str(trace / "analysis" / "out"))
    middleware._trace_success_baseline("ez_ez_pecmd", 0.1, before, result=res, args={"prefetch_path": str(pf)})
    assert res["success"] is True and res["records"] == 1 and "failure_class" not in res
    assert not any(e.get("failure_class") == TC.CANNOT_RUN for e in _entries())
    assert TC.cannot_run_tools() == {} and TC.is_installed("ez.pecmd")


def test_a_jump_list_the_tool_reports_empty_is_a_true_negative(trace, monkeypatch):
    d = trace / "Users" / "jane.doe" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent" / "CustomDestinations"
    d.mkdir(parents=True)
    a, b = d / "1a2b3c4d5e6f7a8b.customDestinations-ms", d / "9f8e7d6c5b4a3f2e.customDestinations-ms"
    for f in (a, b):
        f.write_bytes(b"\0" * 24)
    out = str(trace / "analysis" / "out")
    empty = "Error processing {}. Message: Empty custom destinations jump list\n"
    _fake_run(monkeypatch, empty.format(a))
    res = E.ez_jlecmd(str(a), output_dir=out)
    assert res["success"] is True and "reports each empty" in res["note"] and "true negative" in res["note"]
    # one list reported empty and one the report is silent about: the failure stays
    res = E.ez_jlecmd(str(d), output_dir=out)
    assert res["success"] is False and "parsed nothing" in res["error"]
    _fake_run(monkeypatch, empty.format(a) + empty.format(b))
    assert E.ez_jlecmd(str(d), output_dir=out)["success"] is True
    # another exception text that starts with "Empty" is no read of the file
    _fake_run(monkeypatch, "Error processing {}. Message: Empty stream header\n".format(a))
    assert E.ez_jlecmd(str(a), output_dir=out)["success"] is False

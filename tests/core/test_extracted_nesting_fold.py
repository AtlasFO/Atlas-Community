"""Extracted outputs that nest, and the report's fold of their gap lines.

A file belongs to the deepest registered output folder that holds it
(core.coverage_ledger._owner_dir): one count, one read owed, one leave, for
every reader of the outputs (the finish count, the open block, the leave
gate, the picture lines). A stored leave holds over any subset of the
members it kept. The report prints one line per host over that host's
outputs (extracted_report_lines); the model's form is not folded.
Invented fixtures only (CASE-A, CORP-WS01, CORP-DC01, dates in 2031)."""
from __future__ import annotations

import json
import os

import pytest

from core import coverage_ledger as cl
from core import evidence_leave as L
from core.execution_log import ExecutionLog
from tests.core.test_extracted_leave import _read

OUT = "analysis/ws01"
HIVE = f"{OUT}/hive"
SRC = "evidence/corp-ws01.raw"
TOOL = "net_tshark_export_objects"          # any tool with a case-material input and an output folder
OWN = ("system.csv", "notes.txt")
INNER = ("sam.csv", "software.csv", "desk.png")


@pytest.fixture
def nest(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("evidence", ".atlas", HIVE):
        (root / sub).mkdir(parents=True)
    (root / SRC).write_bytes(b"\0" * 64)
    (root / "evidence" / "corp-dc01.raw").write_bytes(b"\0" * 64)
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": SRC}, {"label": "CORP-DC01", "path": "evidence/corp-dc01.raw"}]}),
        encoding="utf-8")
    for name in OWN:
        (root / OUT / name).write_bytes(b"key,value\nProductName,Example OS\n")
    for name in INNER:
        (root / HIVE / name).write_bytes(b"rid,name\n500,Administrator\n")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    from core.provenance import reset_cache
    reset_cache()
    made = log.record_tool_call(f"export {SRC} {root}/{OUT}", True, False, 0, 0)
    log.annotate_tool_call(made, mcp_tool=TOOL, args=json.dumps({"pcap_file": SRC, "output_dir": OUT}))
    prov = {f"{OUT}/{n}": {"call": made, "class": "derived"} for n in OWN}
    prov.update({f"{HIVE}/{n}": {"call": made, "class": "derived"} for n in INNER})
    (root / ".atlas" / "output_provenance.json").write_text(json.dumps({"files": prov}), encoding="utf-8")
    return root, log


def _register(root, folder, *, artifacts=(), atlas_read=False):
    return cl.register_derived_outputs(
        root, tool_name=TOOL, arguments={"pcap_file": SRC, "output_dir": folder},
        result_text=json.dumps({"success": True, "artifact_paths": list(artifacts)}), atlas_read=atlas_read)


def _outs(root):
    return {o["path"]: o for o in cl.extracted_outputs(root)}


def _unit_of(led, folder):
    return next(u for u in led["units"].values() if u.get("path") == folder)


# 1 ── ownership ───────────────────────────────────────────────────────────

def test_one_call_registers_a_folder_and_its_subfolder_and_each_file_has_one_owner(nest):
    root, log = nest
    # The call's output folder and the folder of a file it reports: two units.
    assert _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"]) == [OUT, HIVE]
    outs = _outs(root)
    assert outs[OUT]["classes"] == {"txt": [0, 1], "csv": [0, 1]}
    assert outs[HIVE]["classes"] == {"png": [0, 1], "csv": [0, 2]}
    assert sum(m for o in outs.values() for _n, m in o["classes"].values()) == len(OWN) + len(INNER)
    assert [rel for _f, rel in cl.derived_members(root, OUT)["csv"]] == [f"{OUT}/system.csv"]
    assert [rel for _f, rel in cl.derived_members(root, HIVE)["csv"]] == [f"{HIVE}/sam.csv", f"{HIVE}/software.csv"]
    from core.investigation_exit import completion_disclosure
    assert completion_disclosure(root)["extracted_classes_unread"] == 4
    # One read credits one unit: the outer folder's own csv stays owed.
    _read(log, f"{HIVE}/sam.csv", "rid,name")
    outs = _outs(root)
    assert outs[HIVE]["classes"]["csv"] == [1, 2] and "csv" not in outs[HIVE]["open"]
    assert outs[OUT]["classes"]["csv"] == [0, 1] and "csv" in outs[OUT]["open"]
    assert outs[OUT]["sample"]["csv"] == f"{OUT}/system.csv"
    assert completion_disclosure(root)["extracted_classes_unread"] == 3


def test_the_picture_lines_count_a_nested_picture_once(nest, monkeypatch):
    root, _log = nest
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    monkeypatch.setattr("tools.images.unavailable", lambda _root: "no vision model is set")
    from core.report_assemble import undescribed_picture_lines
    (line,) = undescribed_picture_lines(root)
    assert line.startswith(f"- 1 picture in {HIVE} (png) was not identified by their content")


def test_two_outputs_of_one_real_folder_keep_every_file_and_a_same_named_sibling_is_no_inner_one(nest):
    root, _log = nest
    (root / "analysis" / "ws01-old").mkdir()
    (root / "analysis" / "ws01-old" / "old.csv").write_bytes(b"a,b\n")
    os.symlink(root / OUT, root / "analysis" / "alias")
    _register(root, OUT)
    _register(root, "analysis/ws01-old")
    led = cl.load_ledger(root)
    dirs = cl._unit_dirs(root, led)
    # A folder whose name starts like another's is not below it.
    assert cl._owner_dir(os.path.realpath(root / "analysis/ws01-old/old.csv"), dirs.values()) == dirs["analysis/ws01-old"]
    assert len(cl._derived_files(root, {"path": OUT}, dirs.values())[1]) == len(OWN) + len(INNER)
    # A second unit path that resolves to the same folder prunes nothing of it.
    assert cl._derived_files(root, {"path": OUT}, [*dirs.values(), os.path.realpath(root / "analysis/alias")])[1] \
        == cl._derived_files(root, {"path": OUT})[1]


def test_a_link_in_the_outer_folder_to_an_inner_file_is_the_inner_outputs_file(nest):
    root, _log = nest
    os.symlink(root / HIVE / "sam.csv", root / OUT / "sam-link.csv")
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    outs = _outs(root)
    assert outs[OUT]["classes"]["csv"] == [0, 1] and outs[HIVE]["classes"]["csv"] == [0, 2]


def test_the_files_of_an_output_atlas_read_itself_are_owed_by_no_output(nest):
    root, _log = nest
    base = f"{OUT}/base"
    (root / base).mkdir()
    (root / base / "listing.csv").write_bytes(b"path,size\n")
    _register(root, OUT)
    assert _outs(root)[OUT]["classes"]["csv"] == [0, 4]            # one unit: every file below it
    assert _register(root, base, atlas_read=True) == [base]
    _register(root, HIVE)
    outs = _outs(root)
    assert set(outs) == {OUT, HIVE} and outs[OUT]["classes"]["csv"] == [0, 1]
    led = cl.load_ledger(root)
    assert cl.member_unit(root, led, f"{base}/listing.csv") == base
    assert L.find_unit(led, f"{base}/listing.csv", root) == ("", None)


def test_a_member_path_resolves_to_the_output_whose_members_list_it(nest):
    root, _log = nest
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    led = cl.load_ledger(root)
    for folder in (OUT, HIVE):
        for cls, rows in cl.derived_members(root, folder).items():
            for _f, rel in rows:
                level, unit = L.find_unit(led, rel, root)
                assert (level, unit["path"], unit["label"]) == ("derived", folder, cls), rel
    assert cl.member_unit(root, led, "analysis/elsewhere/x.csv") == ""


def test_the_output_folders_are_resolved_once_per_call_from_the_ledger_the_reader_loaded(nest, monkeypatch):
    root, _log = nest
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    loads: list[int] = []
    resolved: list[int] = []
    real_load, real_dirs = cl.load_ledger, cl._unit_dirs
    monkeypatch.setattr(cl, "load_ledger", lambda *a, **k: loads.append(1) or real_load(*a, **k))
    monkeypatch.setattr(cl, "_unit_dirs", lambda *a: resolved.append(1) or real_dirs(*a))
    assert len(cl.extracted_outputs(root)) == 2
    assert loads == [1] and resolved == [1]
    del loads[:], resolved[:]
    with cl.one_walk():
        cl.derived_members(root, OUT)
        cl.derived_members(root, HIVE)
    assert resolved == [1]


# 2 ── the leave gate and the stored leave ─────────────────────────────────

REASON = "sam.csv lists the built-in accounts only, nothing of the intrusion"


def _no_proof_reads(root, ref):
    """The reads a leave with no proof is told to cite, as the refusal prints them."""
    r = L.set_disposition(root, ref, "left", "unlikely_to_help", REASON, [])
    assert not r["success"] and "(none cited)" in r["error"], r
    return r["error"].partition("reads of it: ")[2].split(";")[0]


def test_a_read_of_an_inner_file_is_a_read_of_the_inner_output_alone_by_identity_and_in_the_refusals_list(nest):
    root, log = nest
    (root / OUT / "sub").mkdir()
    (root / OUT / "sub" / "extra.csv").write_bytes(b"key,value\n")       # the outer's own, below a plain folder
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    inner = _read(log, f"{HIVE}/sam.csv", "rid,name\n500,Administrator")
    # By identity: the read file is no member of the outer class.
    r = L.set_disposition(root, f"{OUT} (csv)", "left", "unlikely_to_help", REASON, [inner])
    assert not r["success"] and "read no file of this class" in r["error"]
    assert f"(for example {OUT}/" in r["error"] and HIVE not in r["error"]
    # The reads to cite: the export that read the source, never the call
    # that read only the inner output's file; that one is the inner's.
    assert _no_proof_reads(root, f"{OUT} (csv)") == "call 1 (net_tshark_export_objects)"
    assert _no_proof_reads(root, f"{HIVE} (csv)").startswith(f"call {inner} (strings_read_text)")
    # A read of the outer's own file, and one of a plain folder that holds
    # one, are listed; one pointed at the inner output's folder is not.
    own = _read(log, f"{OUT}/system.csv", "key,value\nProductName,Example OS")
    sub = _read(log, f"{OUT}/sub", "key,value")
    whole = _read(log, HIVE, "rid,name")
    assert _no_proof_reads(root, f"{OUT} (csv)") == (
        f"call {sub} (strings_read_text), call {own} (strings_read_text), call 1 (net_tshark_export_objects)")
    listed = _no_proof_reads(root, f"{HIVE} (csv)")
    assert listed.startswith(f"call {whole} (strings_read_text)") and f"call {inner} (strings_read_text)" in listed
    # The same read leaves the inner class.
    r = L.set_disposition(root, f"{HIVE} (csv)", "left", "unlikely_to_help", REASON, [inner])
    assert r["success"] and r["unit"] == f"{HIVE} (csv)" and r["files"] == 2, r


def test_a_folder_read_written_with_a_closing_slash_is_listed_for_the_output_that_owns_the_folder(nest):
    root, log = nest
    (root / OUT / "sub").mkdir()
    (root / OUT / "sub" / "extra.csv").write_bytes(b"key,value\n")
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    # "dir/" is the folder "dir": the output's own folder and a plain folder
    # that holds a file of it are the outer's, the inner output's folder is
    # the inner's alone.
    outer = _read(log, f"{OUT}/", "key,value")
    sub = _read(log, f"{OUT}/sub/", "key,value")
    inner = _read(log, f"{HIVE}/", "rid,name")
    assert _no_proof_reads(root, f"{OUT} (csv)") == (
        f"call {sub} (strings_read_text), call {outer} (strings_read_text), call 1 (net_tshark_export_objects)")
    listed = _no_proof_reads(root, f"{HIVE} (csv)")
    assert listed.startswith(f"call {inner} (strings_read_text)")
    assert f"call {outer} " not in listed and f"call {sub} " not in listed


def test_a_proof_whose_rows_name_inner_files_leaves_the_inner_class_not_the_outer_one(nest):
    root, log = nest
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    proof = _read(log, f"{OUT}/notes.txt", "exported hives: sam.csv, software.csv")
    r = L.set_disposition(root, f"{OUT} (csv)", "left", "unlikely_to_help", REASON, [proof])
    assert not r["success"] and "read no file of this class" in r["error"]
    assert f"(for example {OUT}/system.csv)" in r["error"] and HIVE not in r["error"]
    r = L.set_disposition(root, f"{HIVE} (csv)", "left", "unlikely_to_help", REASON, [proof])
    assert r["success"] and r["files"] == 2, r
    outs = _outs(root)
    assert outs[HIVE]["left"]["csv"]["kind"] == "unlikely_to_help" and "csv" in outs[OUT]["open"]
    # The inner leave holds when the outer folder is registered again.
    _register(root, OUT)
    assert _outs(root)[HIVE]["left"]["csv"]["kind"] == "unlikely_to_help"


def _stored_leave(root, folder, cls, rels):
    led = cl.load_ledger(root)
    _unit_of(led, folder).setdefault("left_classes", {})[cls] = {
        "kind": "unlikely_to_help", "reason": "stock exports, nothing of the intrusion", "proof_call_ids": [1],
        "members": cl.class_fingerprint(rels), "member_rels": sorted(rels), "acknowledged_entities": []}
    cl.save_ledger(root, led)


def test_a_stored_leave_holds_over_a_subset_of_its_members_and_reopens_on_an_added_one(nest):
    root, _log = nest
    _register(root, OUT)
    members = [rel[len(OUT) + 1:] for _f, rel in cl.derived_members(root, OUT)["csv"]]
    assert members == ["hive/sam.csv", "hive/software.csv", "system.csv"]
    _stored_leave(root, OUT, "csv", members)
    assert _outs(root)[OUT]["left"]["csv"]["kind"] == "unlikely_to_help"
    # An output registered below it takes its files: the outer class is
    # still left, the inner one is open with its own counts.
    assert _register(root, HIVE) == [HIVE]
    outs = _outs(root)
    assert outs[OUT]["left"]["csv"]["kind"] == "unlikely_to_help" and not outs[OUT]["reopened"]
    assert outs[OUT]["classes"]["csv"] == [0, 1] and "csv" not in outs[OUT]["open"]
    assert "csv" in outs[HIVE]["open"] and outs[HIVE]["classes"]["csv"] == [0, 2]
    # A member deleted adds nothing unread.
    _stored_leave(root, HIVE, "csv", ["sam.csv", "software.csv"])
    (root / HIVE / "software.csv").unlink()
    outs = _outs(root)
    assert outs[HIVE]["left"]["csv"]["kind"] == "unlikely_to_help" and not outs[HIVE]["reopened"]
    # A member added reopens the class and is offered.
    (root / HIVE / "security.csv").write_bytes(b"rid,name\n")
    outs = _outs(root)
    assert outs[HIVE]["reopened"]["csv"] == "1 files added since the leave"
    assert outs[HIVE]["sample"]["csv"] == f"{HIVE}/security.csv" and "csv" in outs[HIVE]["open"]


def test_a_leave_that_kept_only_the_digest_reopens_on_any_change(nest):
    root, _log = nest
    _register(root, HIVE)
    _stored_leave(root, HIVE, "csv", ["sam.csv", "software.csv"])
    led = cl.load_ledger(root)
    del _unit_of(led, HIVE)["left_classes"]["csv"]["member_rels"]
    cl.save_ledger(root, led)
    assert _outs(root)[HIVE]["left"]["csv"]["kind"] == "unlikely_to_help"
    (root / HIVE / "software.csv").unlink()
    assert _outs(root)[HIVE]["reopened"]["csv"] == "the class's files changed since the leave"


# 3 ── the report's fold ───────────────────────────────────────────────────

def _o(path, classes, source=SRC, **kw):
    return {"path": path, "made": "reg_export", "source_rel": source, "classes": classes,
            "blocked": "", "sample": {}, "readers": {}, "left": {}, "reopened": {}, "parted": {},
            "open": [k for k, (n, _m) in classes.items() if not n], **kw}


EMPTY = {"kind": "empty", "basis": "every file is empty (size 0)"}


def test_the_report_folds_a_hosts_outputs_into_one_line_and_keeps_a_single_outputs_own_line(nest):
    root, _log = nest
    dc = _o("analysis/dc01/logons", {"csv": [0, 3]}, "evidence/corp-dc01.raw")
    outputs = [
        _o("analysis/ws01/a", {"csv": [2, 10], "txt": [0, 4]}),
        _o("exports/misc2", {"bin": [0, 2]}, ""),
        _o("analysis/ws01/e", {"csv": [0, 5]}, left={"csv": EMPTY}),
        _o("analysis/ws01/b", {"csv": [0, 30]}),
        dc,
        _o("analysis/ws01/c", {"csv": [0, 5]}, left={"csv": EMPTY}),
        _o("analysis/ws01/whole", {"csv": [3, 3]}),                      # wholly read: no line, no count
        _o("analysis/ws01/d", {"log": [0, 7]}),
        _o("analysis/ws01/f", {"json": [0, 2]}, blocked="the reads failed"),
        _o("exports/misc1", {"bin": [1, 2], "dat": [0, 1]}, ""),
    ]
    assert cl.extracted_report_lines(root, outputs) == [
        # a host's only output: the line as it was
        "- Extracted output not wholly read: analysis/dc01/logons (\"reg_export\"): csv 0 of 3 read",
        ("- Extracted output not wholly read on CORP-WS01: 2 of 63 files read in 6 outputs; classes not wholly "
         "read: csv 2 of 50, log 0 of 7, txt 0 of 4, json 0 of 2; nothing read in 5: analysis/ws01/b, "
         "analysis/ws01/d, analysis/ws01/c and 2 more; partly read in 1: analysis/ws01/a; csv left in 2 outputs "
         '(10 files): empty (every file is empty (size 0)); blocked in 1 output: "the reads failed"'),
        # the outputs of no host fold the same way, last
        ("- Extracted output not wholly read: 1 of 5 files read in 2 outputs; classes not wholly read: "
         "bin 1 of 4, dat 0 of 1; nothing read in 1: exports/misc2; partly read in 1: exports/misc1"),
    ]
    assert cl.extracted_report_lines(root, [dc]) == [f"- Extracted output not wholly read: {ln}"
                                                     for ln in cl.extracted_lines([dc])]
    assert cl.extracted_report_lines(root, [outputs[6]]) == [] and cl.extracted_report_lines(root, []) == []


def test_every_distinct_leave_and_blocked_reason_is_printed_once_with_its_count(nest):
    root, _log = nest
    words = {"kind": "unlikely_to_help", "basis": '"stock exports"'}
    outputs = ([_o(f"analysis/ws01/n{i}", {"csv": [0, 1]}, left={"csv": EMPTY}) for i in range(4)]
               + [_o("analysis/ws01/m", {"csv": [0, 2], "txt": [0, 1]}, left={"csv": words, "txt": EMPTY}),
                  _o("analysis/ws01/x", {"dat": [0, 1]}, blocked="reader exited 2"),
                  _o("analysis/ws01/y", {"dat": [0, 1]}, blocked="reader exited 2"),
                  _o("analysis/ws01/z", {"dat": [0, 1]}, blocked="the reads failed")])
    (line,) = cl.extracted_report_lines(root, outputs)
    assert line.endswith(
        '; nothing read in 8: analysis/ws01/m, analysis/ws01/n0, analysis/ws01/n1 and 5 more'
        '; csv left in 4 outputs (4 files): empty (every file is empty (size 0))'
        '; csv left in 1 output (2 files): unlikely_to_help ("stock exports")'
        '; txt left in 1 output (1 file): empty (every file is empty (size 0))'
        '; blocked in 2 outputs: "reader exited 2"; blocked in 1 output: "the reads failed"')


def test_the_fold_names_where_a_partial_gap_is_and_counts_a_leaves_unread_files(nest):
    root, _log = nest
    outputs = [_o("analysis/ws01/p1", {"csv": [1, 3]}),
               _o("analysis/ws01/p2", {"csv": [1, 9], "txt": [2, 2]}),
               _o("analysis/ws01/p3", {"csv": [4, 5], "log": [0, 2]}, left={"csv": EMPTY}),
               _o("analysis/ws01/p4", {"csv": [1, 3]}, left={"csv": EMPTY}),
               _o("analysis/ws01/p0", {"csv": [2, 5]}),
               _o("analysis/ws01/n", {"csv": [0, 1]})]
    (line,) = cl.extracted_report_lines(root, outputs)
    # Most unread files first, then by path; the two totals are the line's outputs.
    assert line.endswith("11 of 30 files read in 6 outputs; classes not wholly read: csv 9 of 26, log 0 of 2"
                         "; nothing read in 1: analysis/ws01/n"
                         "; partly read in 5: analysis/ws01/p2, analysis/ws01/p0, analysis/ws01/p3 and 2 more"
                         "; csv left in 2 outputs (3 files): empty (every file is empty (size 0))")
    (line,) = cl.extracted_report_lines(root, outputs[:2])
    assert line.endswith("; partly read in 2: analysis/ws01/p2, analysis/ws01/p1") and "nothing read" not in line


def test_the_fold_takes_an_outputs_host_from_its_source_and_the_models_form_is_one_line_per_output(nest):
    root, _log = nest
    _register(root, OUT, artifacts=[f"{HIVE}/sam.csv"])
    outputs = cl.extracted_outputs(root)
    assert [o["source_rel"] for o in outputs] == [SRC, SRC]
    (line,) = cl.extracted_report_lines(root, outputs)
    assert line == ("- Extracted output not wholly read on CORP-WS01: 0 of 5 files read in 2 outputs; classes not "
                    f"wholly read: csv 0 of 3, png 0 of 1, txt 0 of 1; nothing read in 2: {HIVE}, {OUT}")
    model = cl.extracted_lines(outputs, only_open=True)
    assert len(model) == 2 and model[0].startswith(f"{OUT} (") and model[1].startswith(f"{HIVE} (")
    assert f"read \"{OUT}/system.csv\"" in model[0] and f"read \"{HIVE}/sam.csv\"" in model[1]

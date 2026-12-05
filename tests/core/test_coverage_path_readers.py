"""The coverage path parses a class file by file, each with the reader of
its own name through the class route's rule (evidence_leave
.readers_for_name: declared names first, else the extension), taking the
file alone; a reader that also requires an output folder is skipped, a
file no reader resolves is counted by cause. A parse that writes files
writes into a new folder of its own, and the sweep searches that folder
whole. Invented fixtures only (CASE-A, CORP-WS01, jane.doe, img.raw)."""
from __future__ import annotations

import json
import os

import pytest

from core import coverage_path as CP
from core import evidence_leave as L


def _schema(*required, extra=()):
    props = {p: {"type": "string"} for p in (*required, *extra)}
    return {"properties": props, "required": list(required)}


REGISTRY = [
    ("steg_steg_extract", _schema("image_path", "output_dir", extra=("passphrase",)), "Extract hidden data.",
     {"reads": ["image/jpeg"]}),
    ("archive_archive_extract_7z", _schema("archive_path", "output_dir"), "Extract a 7z archive.",
     {"reads": ["application/x-7z-compressed"]}),
    ("strings_strings_exiftool_metadata", _schema("file_path"), "Extract metadata.",
     {"reads": ["image/*"], "depth": "metadata"}),
    ("ez_ez_evtxecmd", _schema("evtx_path", extra=("output_dir",)), "Parse event logs."),
]

# Readers that declare the names they read (meta input_names) beside one
# reached by its extension and the text tool.
NAMED = [
    ("ez_ez_recmd_hive", _schema("hive_path", extra=("output_dir",)), "Parse a registry hive.",
     {"input_names": ["SYSTEM", "SOFTWARE", "NTUSER.DAT", "*.hve"]}),
    ("ez_ez_pecmd", _schema("prefetch_path", extra=("output_dir",)), "Parse Prefetch files.",
     {"input_names": ["*.pf"]}),
    ("ez_ez_wxtcmd", _schema("db_path", extra=("output_dir",)), "Parse an activities store.",
     {"input_names": ["ActivitiesCache.db"]}),
    ("sqlite_sqlite_dump", _schema("db_path"), "Dump a database."),
    ("strings_strings_grep", _schema("pattern", "path"), "Search text."),
]


def test_the_single_input_reader_is_found_by_listed_name_and_a_folder_taking_one_is_skipped():
    assert CP.single_input_reader(["steg.extract", "strings.exiftool_metadata"], REGISTRY) == (
        "strings.exiftool_metadata", "file_path")
    assert CP.single_input_reader(["archive.extract_7z", "ez.evtxecmd"], REGISTRY) == ("ez.evtxecmd", "evtx_path")
    assert CP.single_input_reader(["steg_steg_extract", "archive.archive_extract_7z"], REGISTRY) == ("", "")
    assert CP.single_input_reader([], REGISTRY) == ("", "")


# ── readers_for_name: the class route's rule, one name at a time ────────

@pytest.fixture
def named(monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    return L.name_tables()


def test_a_name_resolves_by_declaration_first_then_by_extension_never_a_declaring_reader_by_extension(named):
    assert L.readers_for_name("SYSTEM", named) == (["ez.recmd_hive"], True)          # a declared literal
    assert L.readers_for_name("A.EXE-1234.pf", named) == (["ez.pecmd"], True)        # a declared pattern
    assert L.readers_for_name("ActivitiesCache.db", named) == (["ez.wxtcmd"], True)  # the declaring one only
    assert L.readers_for_name("other.db", named) == (["sqlite.dump"], True)          # the declaring one excluded
    assert L.readers_for_name("notes.txt", named) == (["strings.grep"], True)        # text tools
    assert L.readers_for_name("notes.xyz", named) == ([], False)                     # an undeclared extension
    assert L.readers_for_name("README", named) == ([], False)                        # extensionless, undeclared


def test_the_name_is_the_paths_last_segment_whatever_the_separator_and_case(named):
    for spelled in ("C/Windows/System32/config/system", "C\\Windows\\System32\\config\\SYSTEM", "config/SYSTEM/"):
        assert L.readers_for_name(spelled, named) == (["ez.recmd_hive"], True), spelled


def test_the_change_journal_resolves_by_its_stream_name_and_by_a_collectors_copy_name():
    """The registry's own declarations: the journal's readers are found by
    the stream's name on a live volume and by the names collectors give
    its copy; the stream beside it that no reader takes, and a parser's
    output named after the journal, are not the journal."""
    from tools.tool_capabilities import readers_by_input_name
    usn = ["ez.mftecmd_usn", "misc.usnparser_parse"]
    tables = L.name_tables()
    for name in ("$Extend/$UsnJrnl:$J", "$j", "C/$Extend/$J", "$usnjrnl%3a$j",
                 "uploads/auto/C%3A/$Extend/$UsnJrnl%3A$J"):
        assert L.readers_for_name(name, tables) == (usn, True), name
        assert readers_by_input_name(name) == usn, name
    assert L.readers_for_name("$max", tables) == ([], False)
    assert L.readers_for_name("$Extend/$UsnJrnl:$Max", tables) == ([], False)
    for output in ("$UsnJrnl:$J_usn.csv", "$J_usn.csv"):
        assert not set(usn) & set(L.readers_for_name(output, tables)[0]), output
        assert readers_by_input_name(output) == [], output


def test_name_tables_are_empty_when_the_registry_fails(monkeypatch):
    def boom():
        raise RuntimeError("no registry")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", boom)
    tables = L.name_tables()
    assert tables[0] == [] and tables[1] == {} and tables[3] == []
    assert L.readers_for_name("SYSTEM", tables) == ([], False)


def test_unit_readers_class_branch_is_the_union_of_readers_for_name_over_its_members(named):
    """Parity pin for the extraction: same readers, same order, same known."""
    names = ["Users/jane.doe/notes.txt", "SYSTEM", "A.EXE-1234.pf", "other.db", "ActivitiesCache.db", "README"]
    unit = {"label": "x", "names": names}
    item = {"id": "i", "path": "evidence/disk/corp-ws01.raw", "kind": "image", "host": "CORP-WS01"}
    expected, known = [], True
    for n in sorted(str(n).lower() for n in names):            # the branch sorts the names as the unit spells them
        r, k = L.readers_for_name(n, named)
        expected += r
        known = known and k
    assert L.unit_readers("/nonexistent", "class", unit, item) == (list(dict.fromkeys(expected)), known)
    assert not known and expected == ["ez.pecmd", "ez.wxtcmd", "sqlite.dump", "ez.recmd_hive", "strings.grep"]
    item2 = dict(item)
    assert L.unit_readers("/nonexistent", "class", {"label": "x", "names": ["SYSTEM", "other.db"]}, item2) == (
        ["sqlite.dump", "ez.recmd_hive"], True)


# ── parse_class: one reader per file ─────────────────────────────────────

@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: REGISTRY)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (["CORP-WS01::/a.jpg"], 1))
    monkeypatch.setattr("core.memory_batch.foreground_busy", lambda c: False)
    return root


class _Box:
    def __init__(self):
        self.calls = []

    def call(self, name, args, budget_free=False):
        self.calls.append((name, args))
        return '{"rows": [], "_atlas_call_id": 81}', False


def _inputs(calls):
    """Each call with its file argument alone (the output arguments are
    pinned by their own tests)."""
    return [(n, {k: v for k, v in a.items() if not k.startswith("output_")}) for n, a in calls]


def test_the_parse_carries_the_readers_own_file_parameter(case):
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "images", "files": 1})
    assert p["reader"] == "strings.exiftool_metadata" and p["parsed"] == 1 and p["error"] == ""
    assert box.calls == [("strings.exiftool_metadata", {"file_path": "CORP-WS01::/a.jpg"})]


def test_a_mixed_class_gives_each_file_the_reader_of_its_own_name_and_counts_the_rest(case, monkeypatch):
    hive, pf, other = ("img.raw::C/Windows/System32/config/SYSTEM", "img.raw::C/Windows/Prefetch/A.EXE-1234.pf",
                       "img.raw::Users/jane.doe/notes.xyz")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: ([hive, pf, other], 3))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "system files", "files": 3})
    assert _inputs(box.calls) == [("ez.recmd_hive", {"hive_path": hive}), ("ez.pecmd", {"prefetch_path": pf})]
    assert p["reader"] == "ez.recmd_hive, ez.pecmd" and p["files"] == 3 and p["parsed"] == 2 and p["of"] == 3
    assert p["error"] == p["unresolved"] == "1 file(s) no reader declares (e.g. notes.xyz)"


def test_a_root_level_handle_resolves_by_its_name_not_the_images(case, monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (["img.raw::SYSTEM"], 1))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "hives", "files": 1})
    assert _inputs(box.calls) == [("ez.recmd_hive", {"hive_path": "img.raw::SYSTEM"})] and p["parsed"] == 1


def test_the_single_input_reader_is_chosen_once_per_reader_list(case, monkeypatch):
    handles = ["img.raw::C/Windows/Prefetch/A.EXE-1234.pf", "img.raw::C/Windows/Prefetch/B.EXE-5678.pf",
               "img.raw::C/Windows/System32/config/SYSTEM", "img.raw::C/Users/jane.doe/NTUSER.DAT"]
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (handles, 4))
    seen = []
    real = CP.single_input_reader
    monkeypatch.setattr(CP, "single_input_reader", lambda readers, reg: seen.append(tuple(readers)) or real(readers, reg))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "system files", "files": 4})
    assert seen == [("ez.pecmd",), ("ez.recmd_hive",)] and p["parsed"] == 4
    assert [n for n, _a in box.calls] == ["ez.pecmd", "ez.pecmd", "ez.recmd_hive", "ez.recmd_hive"]


def test_a_class_whose_readers_all_need_more_than_the_file_is_reported_not_called(case, monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas",
                        lambda: [REGISTRY[0], REGISTRY[1], REGISTRY[3]])      # no single-input jpeg reader
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "images", "files": 1})
    assert p["reader"] == "" and p["parsed"] == 0 and p["files"] == 1 and box.calls == []
    assert p["error"] == "no single-input reader: 1 file(s) whose readers need more than the file (steg.extract)"


def test_an_uninstalled_reader_is_skipped_by_its_listed_name(case, monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: [REGISTRY[2], REGISTRY[3]])
    monkeypatch.setattr("tools.tool_capabilities._not_installed",
                        lambda: {"strings.strings_exiftool_metadata"})      # the mark's own spelling
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "images", "files": 1})
    assert box.calls == [] and p["reader"] == ""
    assert p["error"] == ("no installed reader: 1 file(s) whose readers are not installed "
                          "(strings.exiftool_metadata)")


def test_a_format_no_reader_declares_is_never_called_no_installed_reader(case, monkeypatch):
    many = [f"img.raw::Users/jane.doe/note{i}.xyz" for i in range(6)]
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (many, 6))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "notes", "files": 6})
    assert box.calls == [] and "installed" not in p["error"]
    assert p["error"] == "6 file(s) no reader declares (e.g. note0.xyz, note1.xyz, note2.xyz, note3.xyz)"


def test_parse_errors_come_before_the_unresolved_summary(case, monkeypatch):
    hive, other = "img.raw::C/Windows/System32/config/SYSTEM", "img.raw::Users/jane.doe/notes.xyz"
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: ([hive, other], 2))

    class Box:
        def call(self, name, args, budget_free=False):
            return '{"success": false, "error": "hive is dirty", "_atlas_call_id": 82}', False
    p = CP.parse_class(Box(), case, {"host": "CORP-WS01"}, {"label": "system files", "files": 2})
    assert p["parsed"] == 0 and p["reader"] == "ez.recmd_hive"
    assert p["error"] == "hive is dirty; 1 file(s) no reader declares (e.g. notes.xyz)"
    assert p["unresolved"] == "1 file(s) no reader declares (e.g. notes.xyz)"       # alone, whatever the errors' length


def test_a_failure_with_no_error_text_is_named_by_its_note_or_gate(case, monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles",
                        lambda *a, **k: (["img.raw::C/Windows/Prefetch/A.EXE-1234.pf"], 1))
    for result, reason in (({"error": "", "gate": "call_deadline", "note": "stopped at its deadline"},
                            "stopped at its deadline"),
                           ({"error": "", "gate": "call_deadline"}, "call_deadline"),
                           ({}, "failed, no reason stated")):
        class Box:
            def call(self, name, args, budget_free=False, result=result):
                return json.dumps({"success": False, **result, "_atlas_call_id": 82}), False
        p = CP.parse_class(Box(), case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 1})
        assert p["parsed"] == 0 and p["error"] == reason


def test_a_parse_that_states_no_row_count_is_never_shown_as_zero_rows(case, monkeypatch):
    handles = [f"img.raw::C/Windows/Prefetch/{n}.EXE-1234.pf" for n in "ABC"]
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (handles, 3))

    def parse(results):
        class Box:
            n = 0

            def call(self, name, args, budget_free=False):
                Box.n += 1
                return json.dumps({"success": True, **results[Box.n - 1], "_atlas_call_id": 80 + Box.n}), False
        return CP.parse_class(Box(), case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 3})
    written = {"records_written": 200}                                   # its rows are in its output file
    none = parse([written] * 3)
    assert (none["rows"], none["unstated"]) == (0, 3)
    assert CP._rows_shown(none) == "row count not stated by 3 parse(s)"
    mixed = parse([{"row_count": 7}, written, {"rows": [1, 2]}])
    assert (mixed["rows"], mixed["unstated"]) == (9, 1)
    assert CP._rows_shown(mixed) == "9 row(s) from 2 parse(s), row count not stated by 1 parse(s)"
    stated = parse([{"row_count": 0}, {"rows": []}, {"count": 4}])           # a stated zero is a count
    assert stated["unstated"] == 0 and CP._rows_shown(stated) == "4 row(s)"
    assert CP._rows_shown({"rows": 0}) == "0 row(s)"                         # a class with nothing parsed


# ── a parse's outputs: its own folder, searched whole ────────────────────

def test_each_writing_parse_gets_a_new_folder_of_its_own_never_the_shared_exports_folder(case, monkeypatch):
    handles = ["img.raw::C/Windows/Prefetch/A.EXE-1234.pf", "img.raw::C/Windows/Prefetch/B.EXE-5678.pf"]
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (handles, 2))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 2})
    folders = [a["output_dir"] for _n, a in box.calls]
    assert p["parsed"] == 2 and [set(a) for _n, a in box.calls] == [{"prefetch_path", "output_dir"}] * 2
    assert len(set(folders)) == 2 and all(os.path.isdir(f) for f in folders)
    assert {os.path.dirname(f) for f in folders} == {str(case / "analysis" / "coverage")}


def test_every_output_parameter_points_into_the_folder_and_a_reader_without_one_gets_none(case, monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: [
        ("misc_misc_evtx_dump", _schema("evtx_path", extra=("output_path", "output_csv", "max_records")),
         "Read an event log.")])
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (["img.raw::C/Logs/Security.evtx"], 1))
    box = _Box()
    assert CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "event logs", "files": 1})["parsed"] == 1
    (_name, args), = box.calls
    folder = os.path.dirname(args["output_path"])
    assert args == {"evtx_path": "img.raw::C/Logs/Security.evtx", "output_path": os.path.join(folder, "out.path"),
                    "output_csv": os.path.join(folder, "out.csv")}
    assert os.path.isdir(folder) and os.path.dirname(folder) == str(case / "analysis" / "coverage")
    # a reader that writes nowhere (no output parameter) is given no folder
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: REGISTRY)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (["CORP-WS01::/a.jpg"], 1))
    before = sorted(os.listdir(case / "analysis" / "coverage"))
    CP.parse_class(_Box(), case, {"host": "CORP-WS01"}, {"label": "images", "files": 1})
    assert sorted(os.listdir(case / "analysis" / "coverage")) == before


def test_a_failed_parse_leaves_no_folder_behind(case, monkeypatch):
    handles = ["img.raw::C/Windows/Prefetch/A.EXE-1234.pf", "img.raw::C/Windows/Prefetch/B.EXE-5678.pf"]
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: NAMED)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: (handles, 2))

    class Box(_Box):
        def call(self, name, args, budget_free=False):
            self.calls.append((name, args))
            with open(os.path.join(args["output_dir"], "byproduct.bin"), "w") as fh:
                fh.write("x")
            ok = len(self.calls) == 1
            return json.dumps({"success": ok, "error": "" if ok else "bad header", "_atlas_call_id": 80 + len(self.calls)}), False
    box = Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 2})
    kept, removed = (a["output_dir"] for _n, a in box.calls)
    assert p["parsed"] == 1 and p["calls"] == [81] and os.path.isdir(kept) and not os.path.exists(removed)


def test_a_reader_whose_one_parameter_takes_no_handle_is_never_called(case, monkeypatch):
    # A parameter name that is no path parameter (core.paths.is_path_param).
    blind = [("ez_ez_wxtcmd", _schema("store_key", extra=("output_dir",)), "Parse an activities store.",
              {"input_names": ["ActivitiesCache.db"]})]
    assert CP.single_input_reader(["ez.wxtcmd"], blind) == ("", "")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: blind)
    monkeypatch.setattr("core.contents_index.class_handles",
                        lambda *a, **k: (["img.raw::Users/jane.doe/ActivitiesCache.db"], 1))
    box = _Box()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "activity stores", "files": 1})
    assert box.calls == [] and p["parsed"] == 0 and p["reader"] == ""
    assert p["error"] == "1 file(s) whose readers take no image handle (ez.wxtcmd)"
    assert not os.path.exists(case / "analysis" / "coverage")


def test_the_reader_that_declares_the_literal_name_is_picked_before_one_a_pattern_matched(case, monkeypatch):
    registry = NAMED + [("ez_ez_amcacheparser", _schema("amcache_path", extra=("output_dir",)),
                         "Parse the application compatibility store.", {"input_names": ["Amcache.hve"]})]
    named, other = "img.raw::C/Windows/AppCompat/Programs/Amcache.hve", "img.raw::C/Users/jane.doe/settings.hve"
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: registry)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a, **k: ([named, other], 2))
    # the class route's union keeps the declaration order
    assert L.readers_for_name("Amcache.hve", L.name_tables())[0] == ["ez.recmd_hive", "ez.amcacheparser"]
    box = _Box()
    CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "hives", "files": 2})
    assert _inputs(box.calls) == [("ez.amcacheparser", {"amcache_path": named}), ("ez.recmd_hive", {"hive_path": other})]


def _trace(monkeypatch, case, entries):
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    monkeypatch.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())


def test_the_sweep_searches_the_folder_a_parse_was_given_whatever_its_result_names(case, monkeypatch):
    root = case / "analysis" / "coverage"
    one, two, empty = root / "parse-1", root / "parse-2", root / "parse-3"
    for d in (one / "sub", two, empty):
        d.mkdir(parents=True)
    (one / "sub" / "registry.csv").write_text("KeyPath,ValueData\nServices/updater,C:/Users/jane.doe/u.exe\n")
    (two / "registry.csv").write_text("KeyPath,ValueData\nRun/sync,203.0.113.9\n")       # the same default name
    silent = json.dumps({"success": True, "stdout": "Processing hive"})                   # names no file
    entries = {
        1: {"call_id": 1, "stdout_excerpt": silent, "args": json.dumps({"hive_path": "/x/SYSTEM", "output_dir": str(one)})},
        2: {"call_id": 2, "stdout_excerpt": silent, "args": json.dumps({"hive_path": "/x/SAM", "output_dir": str(two)})},
        # the result names the call's own folder and no file in it: searched whole, nothing there
        3: {"call_id": 3, "stdout_excerpt": json.dumps({"success": True, "output_dir": str(empty)}),
            "args": json.dumps({"hive_path": "/x/SECURITY", "output_dir": str(empty)})},
        # a file parameter never written, its folder there
        4: {"call_id": 4, "stdout_excerpt": silent, "args": json.dumps({"output_path": str(empty / "out.path")})},
    }
    _trace(monkeypatch, case, entries)
    assert CP.sweep_calls(["jane.doe", "203.0.113.9", "corp-ws07"], [1, 2]) == (["jane.doe", "203.0.113.9"], True)
    assert CP.sweep_calls(["jane.doe"], [2]) == ([], True)                                # each parse by its own file
    assert CP.sweep_calls(["jane.doe"], [3]) == ([], True)
    assert CP.sweep_calls(["jane.doe"], [4]) == ([], True)


def test_the_sweep_is_not_whole_when_a_parses_recorded_output_cannot_be_reached(case, monkeypatch):
    (case / "analysis" / "coverage").mkdir()
    gone = case / "analysis" / "coverage" / "parse-9"                                     # removed since the parse
    silent = json.dumps({"success": True, "stdout": "Processing hive"})
    entries = {
        1: {"call_id": 1, "stdout_excerpt": silent, "args": json.dumps({"output_dir": str(gone)})},
        2: {"call_id": 2, "stdout_excerpt": silent, "args": json.dumps({"output_path": str(gone / "out.path")})},
        3: {"call_id": 3, "stdout_excerpt": silent, "args": json.dumps({"output_dir": str(gone)})[:20]},   # cut
        4: {"call_id": 4, "stdout_excerpt": silent, "args": json.dumps({"output_dir": "analysis/exports"})},
    }
    _trace(monkeypatch, case, entries)
    for cid in entries:
        assert CP.sweep_calls(["jane.doe"], [cid]) == ([], False), cid


# ── a reader the host cannot run is spawned once ──────────────────────────

TWO_READERS = [
    ("ez_ez_pecmd", _schema("prefetch_path", extra=("output_dir",)), "Parse Prefetch files.",
     {"input_names": ["*.pf"]}),
    ("scca_scca_parse", _schema("file_path"), "Parse Prefetch files.", {"input_names": ["*.pf"]}),
]


class _HostBox(_Box):
    """A toolbox whose first reader says the host cannot run it."""

    def call(self, name, args, budget_free=False):
        self.calls.append((name, args))
        if name == "ez.pecmd":
            return json.dumps({"success": False, "failure_class": "reader_cannot_run",
                               "error": "PECmd cannot run on this host: it refuses this platform; it read "
                                        "nothing, so this says nothing about the input"}), False
        return '{"rows": [], "_atlas_call_id": 81}', False


def test_a_reader_the_host_cannot_run_is_spawned_once_and_the_files_are_picked_again(case, monkeypatch):
    a, b = "img.raw::C/Windows/Prefetch/A.EXE-1234.pf", "img.raw::C/Windows/Prefetch/B.EXE-5678.pf"
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: TWO_READERS)
    monkeypatch.setattr("core.contents_index.class_handles", lambda *a_, **k: ([a, b], 2))
    box = _HostBox()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 2})
    assert _inputs(box.calls) == [("ez.pecmd", {"prefetch_path": a}), ("scca.parse", {"file_path": a}),
                                  ("scca.parse", {"file_path": b})]
    assert p["parsed"] == 2 and p["reader"] == "ez.pecmd, scca.parse" and "cannot run on this host" in p["error"]
    # no other reader of the files: one spawn, the rest counts with the files no installed reader reads
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: TWO_READERS[:1])
    box = _HostBox()
    p = CP.parse_class(box, case, {"host": "CORP-WS01"}, {"label": "prefetch", "files": 2})
    assert _inputs(box.calls) == [("ez.pecmd", {"prefetch_path": a})]
    assert p["parsed"] == 0 and "2 file(s) whose readers are not installed (ez.pecmd)" in p["unresolved"]

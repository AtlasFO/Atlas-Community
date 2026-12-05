"""ATLAS_FORMAT_READER_ROUTING: a generic text tool over an input whose
format has an installed reader is refused with the readers named, for a
director's or planner's read (check_read) and an analyst's call alike.
Invented fixtures only (CORP-WS04, jane.doe)."""
from __future__ import annotations

import json

import pytest

import tools.tool_capabilities as T

_REAL_REGISTRY = T.registered_tool_schemas      # bound before the fixture below replaces the name

TOOLS = [
    ("ez_ez_recmd_hive", {"properties": {"hive_path": {"type": "string",
                                                       "description": "path to SYSTEM, SOFTWARE, NTUSER.DAT, etc."}},
                          "required": ["hive_path"]}, "Parse a registry hive."),
    ("ez_ez_pecmd", {"properties": {"prefetch_path": {"type": "string"}}, "required": ["prefetch_path"]},
     "Parse Prefetch files."),
]


@pytest.fixture(autouse=True)
def _registry(monkeypatch):
    monkeypatch.setattr(T, "_index_class", lambda p: "an artefact")
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: TOOLS)
    monkeypatch.setattr(T, "_not_installed", lambda: set())


def test_a_text_tool_over_a_parsed_format_is_refused_with_its_readers():
    why = T.generic_text_refusal("strings.strings_grep", "C/Windows/System32/config/SYSTEM")
    assert "ez.recmd_hive" in why and "raw text" in why
    assert "ez.pecmd" in T.generic_text_refusal("strings_strings_extract", "C/Windows/Prefetch")
    assert T.generic_text_refusal("strings.strings_grep", "C/Users/jane.doe/notes.txt") == ""
    assert T.generic_text_refusal("strings.hexdump", "C/Windows/System32/config/SYSTEM") == ""


def test_an_uninstalled_reader_routes_nothing(monkeypatch):
    monkeypatch.setattr(T, "_not_installed", lambda: {"ez.recmd_hive", "ez.pecmd"})
    assert T.generic_text_refusal("strings.strings_grep", "C/Windows/System32/config/SYSTEM") == ""


def test_the_analysts_call_meets_the_same_rule(tmp_path):
    from core.input_kind import check_tool_input_kind
    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"regf" + b"\0" * 100)
    with pytest.raises(ValueError) as e:
        check_tool_input_kind("strings_strings_grep", {"file_path": str(hive), "pattern": "x"})
    body = json.loads(str(e.value))
    assert body["gate"] == "wrong_input_kind" and "ez.recmd_hive" in body["use_instead"]


def test_off_nothing_is_routed(monkeypatch):
    monkeypatch.setenv("ATLAS_FORMAT_READER_ROUTING", "0")
    assert T.generic_text_refusal("strings.strings_grep", "C/Windows/System32/config/SYSTEM") == ""


def test_a_proposed_read_is_refused_at_check_read(tmp_path):
    from core.question_plan import check_read
    v, why = check_read(str(tmp_path), {"tool": "strings.strings_grep", "host": "CORP-WS04", "pattern": "x",
                                        "source": "C/Windows/Prefetch"}, {"strings.strings_grep"})
    assert v is None and "ez.pecmd" in why


def test_every_format_reader_is_a_reading_tool_for_the_plan(monkeypatch):
    from core import question_plan as Q
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: TOOLS + [
        ("misc_parse_scheduled_tasks", {"properties": {"tasks_dir": {"type": "string"}},
                                        "required": ["tasks_dir"]}, "Parse scheduled task files.")])
    monkeypatch.setattr("tools.tool_capabilities.tool_capability_manifest", lambda: {"capabilities": []})
    names = {t for t, _p in Q.reading_tools()}
    assert "misc.parse_scheduled_tasks" in names and "ez.pecmd" in names
    v, why = Q.check_read("/nonexistent", {"tool": "misc.parse_scheduled_tasks", "host": "", "source": "x"},
                          names)
    assert "not a reading tool" not in why


def test_a_literal_grep_is_allowed_once_a_reader_ran_on_the_same_input(monkeypatch):
    monkeypatch.setattr(T, "_index_class", lambda p: "registry hives")
    path = "C/Windows/System32/config/SYSTEM"
    monkeypatch.setattr(T, "_reader_ran_on", lambda p, readers: False)
    assert "parse it first" in T.generic_text_refusal("strings.strings_grep", path, pattern="jane.doe")
    monkeypatch.setattr(T, "_reader_ran_on", lambda p, readers: True)
    assert T.generic_text_refusal("strings.strings_grep", path, pattern="jdoe") == ""
    assert T.generic_text_refusal("strings.strings_grep", path, pattern="j.*doe") != ""     # a pattern
    assert T.generic_text_refusal("strings.strings_extract", path) != ""                    # never a strings pass
    assert T.generic_text_refusal("strings.read_text", path, is_text=False) != ""


def test_a_name_routes_only_when_the_index_classes_it_an_artefact(monkeypatch):
    monkeypatch.setattr(T, "_index_class", lambda p: "")
    assert T.readers_for_input("C/Users/jane.doe/Documents/system") == ("", [])
    monkeypatch.setattr(T, "_index_class", lambda p: "registry hives")
    assert T.readers_for_input("C/Windows/System32/config/SYSTEM")[1]


def test_the_image_openers_are_registered_namespaces():
    from agent.toolbox import Toolbox
    from core.evidence_leave import _OPENING_NAMESPACES
    namespaces = {i.namespace for i in Toolbox().tools.values()}
    assert all(ns in namespaces for kinds in _OPENING_NAMESPACES.values() for ns in kinds)
    assert "af" not in _OPENING_NAMESPACES["image"]


def test_any_jsonl_is_plain_text_and_hayabusas_own_output_keeps_its_reader(monkeypatch):
    from core.evidence_leave import readers_for
    from tools.tool_capabilities import readers_by_format
    monkeypatch.undo()                                      # the registry as it is
    table = readers_by_format(T.registered_tool_schemas())
    assert table.get("hayabusa jsonl") == ["hayabusa.summary"] and "jsonl" not in table
    assert T.readers_for_input("exports/corp-ws04-alerts.jsonl") == ("", [])
    assert T.generic_text_refusal("strings.strings_grep", "exports/corp-ws04-alerts.jsonl", pattern="jane") == ""
    assert readers_for("jsonl") and all("strings" in r for r in readers_for("jsonl"))


# -- a declared media type: a strings pass stays a read, a text read of a binary is refused --

MEDIA = TOOLS + [
    ("steg_steg_extract", {"properties": {"image_path": {"type": "string"}, "output_dir": {"type": "string"}},
                           "required": ["image_path", "output_dir"]}, "Extract hidden data.",
     {"reads": ["image/jpeg"]}),
    ("misc_pdfid_scan", {"properties": {"pdf_path": {"type": "string"}}, "required": ["pdf_path"]},
     "Quick triage of a PDF file using pdfid.", {"reads": ["application/pdf"]}),
]


def test_a_text_read_of_a_binary_of_a_declared_type_is_refused_a_strings_pass_is_not(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: MEDIA)
    jpeg = tmp_path / "notes.txt"                                   # a JPEG named as text
    jpeg.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\0" * 64)
    why = T.generic_text_refusal("strings.read_text", str(jpeg), is_text=False)
    assert "steg.extract" in why and "strings_extract and strings_grep stay allowed" in why
    assert T.generic_text_refusal("strings.strings_extract", str(jpeg)) == ""
    assert T.generic_text_refusal("strings.strings_grep", str(jpeg), pattern="jane.doe") == ""
    text = tmp_path / "notes.jpg"                                   # text named as an image
    text.write_text("jane.doe logged on\n", encoding="utf-8")
    assert T.generic_text_refusal("strings.read_text", str(text), is_text=True) == ""


def test_a_handle_or_a_planned_read_is_never_refused_by_the_type_rule(monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: MEDIA)
    handle = "evidence/disk/corp-ws04.raw::C/Users/jane.doe/a.jpg"
    assert T.readers_for_input(handle)[1] == ["steg.extract"]        # the readers are named
    assert T.generic_text_refusal("strings.read_text", handle, is_text=None) == ""
    assert T.generic_text_refusal("strings.read_text", handle, is_text=False) == ""     # not a file here
    from core.input_kind import check_tool_input_kind
    check_tool_input_kind("strings_read_text", {"file_path": handle})                  # no raise


def test_the_parameter_route_decides_before_the_type_route(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: MEDIA)
    named = tmp_path / "report.pdf"
    named.write_bytes(b"%PDF-1.4\n" + b"\0" * 64)
    assert "parse it first" in T.generic_text_refusal("strings.strings_extract", str(named))   # pdf: its parser
    renamed = tmp_path / "00007.dat"
    renamed.write_bytes(b"%PDF-1.4\n" + b"\0" * 64)
    assert T.readers_for_input(str(renamed))[0] == "application/pdf"
    assert T.generic_text_refusal("strings.strings_extract", str(renamed)) == ""              # the type: a read
    assert T.generic_text_refusal("strings.read_text", str(renamed), is_text=False) != ""


# ── a reader that declares names is reached by its own names only ─────────
#
# One parameter name labels readers of different stores; the readers and
# their names are invented.

DB_TOOLS = [
    ("lite_lite_parse", {"properties": {"db_path": {"type": "string"}}, "required": ["db_path"]},
     "Parse a row store.", {"input_names": ["History", "*.sqlite"]}),
    ("blockdb_blockdb_export", {"properties": {"db_path": {"type": "string"}}, "required": ["db_path"]},
     "Export a block database.", {"input_names": ["usage.dat", "*.edb"]}),
    ("rows_rows_query", {"properties": {"path": {"type": "string"}}, "required": ["path"]},
     "Query the rows of a table file.", {"input_names": ["History"]}),
]
HISTORY = "C/Users/jane.doe/AppData/Local/Vendor/Browser/History"


def test_two_readers_under_one_label_are_each_reached_by_their_own_names(monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: DB_TOOLS)
    label, readers = T.readers_for_input(HISTORY)
    assert readers == ["lite.parse"] and label.startswith("db")
    assert T.readers_for_input("C/Windows/System32/sru/usage.dat") == (label, ["blockdb.export"])
    # a name nobody declares and the extension route are unchanged
    assert T.readers_for_input("C/Users/jane.doe/notes.xyz") == ("", [])
    assert T.readers_for_input("C/ProgramData/Vendor/store.db") == (label, ["lite.parse", "blockdb.export"])


def test_a_declarer_under_no_label_is_returned_when_no_labelled_declarer_runs_here(monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: DB_TOOLS)
    monkeypatch.setattr(T, "_not_installed", lambda: {"lite.parse"})
    assert T.readers_for_input(HISTORY)[1] == ["rows.query"]        # never the reader of the other store
    assert T.readers_for_input("C/Users/jane.doe/notes.xyz") == ("", [])
    assert T.readers_for_input("C/ProgramData/Vendor/store.db")[1] == ["blockdb.export"]
    # a declarer that has no label at all, and no labelled one beside it
    monkeypatch.setattr(T, "registered_tool_schemas", lambda: DB_TOOLS[2:])
    monkeypatch.setattr(T, "_not_installed", lambda: set())
    assert T.readers_for_input(HISTORY) == ("history", ["rows.query"])
    # the index-class gate is unchanged: a file that only shares the name routes nowhere
    monkeypatch.setattr(T, "_index_class", lambda p: "")
    assert T.readers_for_input(HISTORY) == ("", [])


# ── a SQLite store: read by the table tools, by content and by name ────────
#
# On the real registry: the declarations are the thing under test.

@pytest.fixture
def real_registry(monkeypatch):
    monkeypatch.setattr(T, "registered_tool_schemas", _REAL_REGISTRY)
    monkeypatch.setattr(T, "_index_class", lambda p: "")


def _sqlite_store(path):
    import sqlite3
    con = sqlite3.connect(path)
    con.execute("create table accounts(name text)")
    con.execute("insert into accounts values ('jane.doe')")
    con.commit()
    con.close()
    return str(path)


def test_a_sqlite_store_is_typed_and_read_by_the_table_tools(real_registry, tmp_path):
    import tools.media_types as MT
    assert MT.CANONICAL["application/x-sqlite3"] == "application/vnd.sqlite3"
    assert MT.name_type("C/Users/jane.doe/places.sqlite") == "application/vnd.sqlite3"
    assert T.readers_for_input("img.raw::C/Users/jane.doe/places.sqlite") == ("application/vnd.sqlite3",
                                                                              ["table.query"])
    pytest.importorskip("magic")
    label, readers = T.readers_for_input(_sqlite_store(tmp_path / "Store"))    # no extension: by content
    assert label == "application/vnd.sqlite3" and "table.query" in readers


def test_the_class_route_names_the_table_reader_for_a_store_and_never_for_another_db(real_registry):
    import core.evidence_leave as L
    tables = L.name_tables()
    assert L.readers_for_name("History", tables) == (["ez.sqlecmd", "table.query"], True)
    assert L.readers_for_name("places.sqlite", tables) == (["ez.sqlecmd", "table.query"], True)
    xlsx = L.readers_for_name("report.xlsx", tables)
    assert xlsx[1] is True and "table.query" in xlsx[0]             # a declared media type reaches a name-declarer
    # an extension whose label readers all declare other names: what the file is, is not known
    assert L.readers_for_name("fts_42.db", tables) == ([], False)
    assert L.readers_for_name("thumbcache_32.db", tables) == (["thumbcache.extract"], True)
    assert L.readers_for_name("Windows.db", tables) == (["winsearch.index_export"], True)
    assert L.readers_for_name("app.db", tables) == ([], False)
    assert "ese.esedb_export" in L.readers_for_name("SRUDB.dat", tables)[0]     # its own name still reaches it


def test_a_loose_db_item_that_is_a_store_counts_the_table_reader_among_its_readers(real_registry, tmp_path):
    pytest.importorskip("magic")
    import core.evidence_leave as L
    (tmp_path / "evidence").mkdir()
    _sqlite_store(tmp_path / "evidence" / "app.db")
    (tmp_path / "evidence" / "fts_42.db").write_bytes(b"\x00" * 68)
    (tmp_path / "evidence" / "thumbcache_32.db").write_bytes(b"CMMM" + b"\x00" * 64)
    readers, known = L.unit_readers(str(tmp_path), "item", {}, {"path": "evidence/app.db", "kind": "file"})
    assert known and "table.query" in readers and "ese.esedb_export" in readers
    other, _known = L.unit_readers(str(tmp_path), "item", {}, {"path": "evidence/fts_42.db", "kind": "file"})
    assert "table.query" not in other
    thumbs, known = L.unit_readers(str(tmp_path), "item", {}, {"path": "evidence/thumbcache_32.db", "kind": "file"})
    assert known and "thumbcache.extract" in thumbs and "table.query" not in thumbs


def test_a_name_a_reader_declares_beats_an_extension_label_of_other_stores(real_registry, tmp_path):
    """Both reader channels give one answer: the extension label .db names a
    SQLite and an ESE reader, each with its own names; a file whose name a
    third reader declares is that reader's. real_registry has the contents
    index class nothing, so these hold for a file the index does not class."""
    def answer(path):
        return T.readers_for_input(path, gone=set())
    for name in ("thumbcache_256.db", "thumbcache_idx.db", "Thumbs.db"):
        assert answer(f"C/Users/jane.doe/AppData/Local/Microsoft/Windows/Explorer/{name}") == (
            "thumbcache", ["thumbcache.extract"]), name
    assert answer("C/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db") == (
        "search index", ["winsearch.index_export"])
    db = ("db (database file)", ["ez.sqlecmd", "ese.esedb_export"])
    assert answer("C/ProgramData/Microsoft/Network/Downloader/qmgr.db") == db     # nobody declares it: as before
    assert answer("C/ProgramData/Vendor/foo.db") == db
    assert answer("C/Users/jane.doe/Documents/system") == ("", [])               # a bare word stays gated
    sample = tmp_path / "thumbcache_96.db"
    sample.write_bytes(b"CMMM" + b"\x00" * 64)
    assert [n for n, _m in T.class_readers(str(sample), gone=set())] == ["thumbcache_extract"]


def test_a_typed_reader_that_also_declares_names_is_no_reader_of_one_named_file_of_an_image(real_registry):
    """The plan turns a whole-image read of a one-file reader into that file
    and refuses it when the image holds none of its names; a reader of any
    file of a type is neither, whatever names it also declares."""
    from core.question_plan import _input_names, image_input
    assert _input_names("table_query") == () and _input_names("table.query") == ()
    assert "History" in _input_names("ez_sqlecmd")
    assert image_input("/nonexistent", "table_query", "evidence/disk/corp-ws01.raw") == ("", "")


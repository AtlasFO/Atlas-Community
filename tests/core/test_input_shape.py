"""One verdict on a (tool, target) pair for the plan check and the tool gate.

core.input_kind.target_verdict judges a tool and its target by the gate's
rules (the family's member rule over a file or a folder's top-level files,
then the shape the tool's registration declares); the plan door
(question_plan.check_reads), the director's entry door and the stored items'
backstop ask it as the gate does. Invented fixtures only (CASE-A, CORP-WS01)."""
from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path

import pytest

from core import contents_index as ci
from core import input_kind as IK
from core import question_plan as Q

EVTX = b"ElfFile\x00" + b"\x00" * 504
HIVE = b"regf" + b"\x00" * 508

S = {"type": "string"}
SCHEMAS = [
    ("one_reader", {"properties": {"path": S}, "required": ["path"]}, "", {"input_shape": "file"}),
    ("tree_reader", {"properties": {"output_dir": S, "logs_dir": S}}, "", {}),
    ("plain_reader", {"properties": {"path": S}}),                        # a two-field entry
    ("misc_evtx_one", {"properties": {"evtx_path": S}, "required": ["evtx_path"]}, "", {"input_shape": "file"}),
    ("hayabusa_scan", {"properties": {"evtx_path": S, "output_dir": S}}, "", {"input_shape": "either"}),
]


def _passes(name: str, args: dict) -> bool:
    try:
        IK.check_tool_input_kind(name, args, case_dir=None)
    except ValueError:
        return False
    return True


def _refusal(name: str, args: dict) -> dict:
    with pytest.raises(ValueError) as ei:
        IK.check_tool_input_kind(name, args, case_dir=None)
    return json.loads(str(ei.value))


@pytest.fixture
def synthetic(monkeypatch):
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", lambda: SCHEMAS)


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "CASE-A"
    for d in ("analysis/logs", "analysis/tables", "analysis/hives", "analysis/empty", ".atlas"):
        (root / d).mkdir(parents=True)
    (root / "CASE.md").write_text("# Case: CASE-A\n", encoding="utf-8")
    (root / "analysis/logs/Security.evtx").write_bytes(EVTX)
    (root / "analysis/logs/System.evtx").write_bytes(EVTX)
    (root / "analysis/hives/SYSTEM").write_bytes(HIVE)
    (root / "analysis/tables/a.csv").write_text("user,host\njane.doe,CORP-WS01\n", encoding="utf-8")
    (root / "analysis/tables/b.csv").write_text("user,host\njohn.roe,CORP-WS01\n", encoding="utf-8")
    (root / "analysis/blob.bin").write_bytes(b"\x00\x01\x02\xff" * 64)
    return root


# ── the registry: the shape a tool declares ───────────────────────────────

def test_input_shape_reads_the_declaration_then_a_folder_named_parameter(synthetic):
    from tools.tool_capabilities import input_param, input_shape, tool_input_param
    assert input_shape("one_reader") == "file"
    assert input_shape("tree_reader") == "either"            # logs_dir: the first input that is no output
    assert input_shape("plain_reader") == "" and input_shape("not_registered") == ""
    assert tool_input_param("tree_reader") == "logs_dir" and tool_input_param("plain_reader") == "path"
    assert input_param({"properties": {"output_dir": S}}) == ""


def test_input_shape_is_no_verdict_when_the_registry_cannot_be_read(monkeypatch):
    def broken():
        raise RuntimeError("no registry")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", broken)
    from tools.tool_capabilities import input_shape
    assert input_shape("one_reader") == ""
    assert IK.target_verdict("one_reader", "/nonexistent") == (None, None)


# ── the verdict: shape and member rule, on this disk and in a listing ─────

def test_a_one_file_tool_on_a_folder_is_refused_naming_the_files_it_reads(synthetic, case):
    logs, tables = case / "analysis/logs", case / "analysis/tables"
    verdict, detail = IK.target_verdict("one_reader", str(tables), shown="analysis/tables")
    assert verdict is False and detail["shape"] == "file"
    assert detail["files"] == ["analysis/tables/a.csv", "analysis/tables/b.csv"]
    assert "analysis/tables/a.csv, analysis/tables/b.csv" in detail["error"]
    assert detail["discovery_next"]["arguments"] == {"path": "analysis/tables/a.csv"}
    assert IK.target_verdict("one_reader", str(tables / "a.csv")) == (None, None)
    assert IK.target_verdict("plain_reader", str(tables)) == (None, None)          # no declaration: no verdict
    assert IK.target_verdict("tree_reader", str(logs)) == (True, None)
    # The event-log member rule before the shape: a folder of non-members is
    # refused in the family's words; members pass it, then the shape decides.
    verdict, detail = IK.target_verdict("misc_evtx_one", str(tables))
    assert verdict is False and "no .evtx files at the top level" in detail["error"] and "shape" not in detail
    verdict, detail = IK.target_verdict("misc_evtx_one", str(logs))
    assert verdict is False and detail["files"] == [str(logs / "Security.evtx"), str(logs / "System.evtx")]
    assert IK.target_verdict("hayabusa_scan", str(logs)) == (True, None)
    assert IK.target_verdict("hayabusa_scan", str(tables))[0] is False
    assert IK.target_verdict("hayabusa_scan", str(case / "analysis/empty")) == (True, None)   # it takes folders


def test_an_inner_path_is_judged_by_the_listing_and_unknown_is_no_verdict(synthetic):
    logs = "C/Windows/System32/winevt/Logs"
    kids = [(f"{logs}/Security.evtx", False), (f"{logs}/old", True)]
    assert IK.target_verdict("hayabusa_scan", logs, is_dir=True, members=kids, on_disk=False) == (True, None)
    v, d = IK.target_verdict("hayabusa_scan", logs, is_dir=True, members=[(f"{logs}/x.csv", False)], on_disk=False)
    assert v is False and repr(logs) in d["error"]
    assert IK.target_verdict("hayabusa_scan", logs, on_disk=False) == (None, None)       # may be a folder
    assert IK.target_verdict("misc_evtx_one", logs, on_disk=False)[0] is False          # one file, no .evtx
    v, d = IK.target_verdict("misc_evtx_one", logs, is_dir=True, members=kids, on_disk=False)
    assert v is False and d["files"] == [f"{logs}/Security.evtx"]
    assert IK.target_verdict("one_reader", logs, is_dir=True, on_disk=False)[1]["files"] == []


# ── every spelling, one verdict; plan and gate, one verdict ──────────────

def _reading_tools():
    from core.work_order import is_reading_tool, takes_target
    from tools.tool_capabilities import _dotted, input_param, registered_tool_schemas
    return [(e[0], _dotted(e[0]), input_param(e[1])) for e in registered_tool_schemas()
            if is_reading_tool(e[0]) and takes_target(e[1]) and input_param(e[1])]


TARGETS = ("analysis/logs", "analysis/hives", "analysis/tables", "analysis/empty",
           "analysis/logs/Security.evtx", "analysis/hives/SYSTEM", "analysis/tables/a.csv", "analysis/blob.bin")


def test_every_spelling_of_a_tool_gets_one_verdict(case):
    tools = _reading_tools()
    assert len(tools) > 50
    for name, dotted, _p in tools:
        for rel in TARGETS:
            a = IK.target_verdict(name, str(case / rel))
            b = IK.target_verdict(dotted, str(case / rel))
            assert a[0] == b[0], (name, rel)


def test_the_plan_check_and_the_gate_give_one_verdict_on_every_reading_tool(case):
    """Over every registered reading tool and a folder of members, of
    non-members, an empty folder, a member and a non-member file of each
    family: the plan keeps the pair exactly when the gate passes it, and a
    folder the plan turns into its files is refused by the gate while each
    of those files passes it."""
    wrong = []
    for name, dotted, param in _reading_tools():
        for rel in TARGETS:
            reads, why = Q.check_reads(str(case), {"host": "", "tool": dotted, "source": rel, "pattern": "x",
                                                   "why": "w"}, {dotted})
            gate = _passes(name, {param: str(case / rel), "pattern": "x"})
            paths = [r["target"].get("path") for r in reads if not r["target"].get("inner_path")]
            others = [p for p in paths if p != rel]
            if others:
                ok = not gate and all(_passes(name, {param: str(case / p), "pattern": "x"}) for p in others)
            else:
                ok = (rel in paths) == gate
            if not ok:
                wrong.append((name, rel, paths, gate, why[:90]))
    assert wrong == []


# ── every "file" declaration is its body's ────────────────────────────────

def _handler(name: str):
    import server
    from fastmcp import FastMCP
    ns, rest = name.split("_", 1)
    found = []
    for sub in (v for v in vars(server).values() if isinstance(v, FastMCP) and v is not server.mcp):
        try:
            t = asyncio.run(sub.get_tool(rest))
        except Exception:  # noqa: BLE001 - not this sub-server's tool
            continue
        if getattr(t, "fn", None) is not None:
            found.append(t.fn)
    assert len(found) == 1, (name, found)
    return found[0]


def test_every_tool_declared_one_file_refuses_a_folder_in_its_body(tmp_path, monkeypatch):
    import subprocess
    from tools.tool_capabilities import input_param, input_shape, registered_tool_schemas
    ran: list = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: ran.append(a) or (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: ran.append(a) or (_ for _ in ()).throw(AssertionError))
    # A folder holding a member of every family (an event log, a hive, a
    # table, an ESE database), so no member rule refuses it before the body
    # reaches its own folder check; well-formed values for parsed arguments.
    folder = tmp_path / "input"
    folder.mkdir()
    (folder / "a.csv").write_text("a,b,c\n1,2,3\n4,5,6\n", encoding="utf-8")
    (folder / "Security.evtx").write_bytes(EVTX)
    (folder / "SYSTEM").write_bytes(HIVE)
    (folder / "SRUDB.dat").write_bytes(b"\0" * 4 + b"\xef\xcd\xab\x89" + b"\0" * 504)
    out = tmp_path / "out"
    out.mkdir()
    dummy = {"string": "x", "integer": 1, "number": 1, "boolean": False, "array": ["a"]}
    named = {"event_ids": "4624", "pattern": "x", "group_by": ["a"]}
    declared = [e for e in registered_tool_schemas() if input_shape(e[0]) == "file"]
    assert len(declared) >= 15
    for name, schema, *_rest in declared:
        props = schema.get("properties") or {}
        args = {p: named.get(p, dummy.get((props[p] or {}).get("type"), "x")) for p in schema.get("required") or []}
        args[input_param(schema)] = str(folder)
        if "output_dir" in props:
            args["output_dir"] = str(out)
        res = _handler(name)(**args)
        assert isinstance(res, dict) and res.get("success") is False, (name, res)
        assert "directory" in str(res.get("error") or "").casefold(), (name, res)     # the body's folder check
        assert ran == [], name


# ── the gate: one text, its own way out ───────────────────────────────────

def test_the_gate_refuses_a_one_file_tool_on_a_folder_in_the_plan_checks_words(case):
    folder = str(case / "analysis/tables")
    body = _refusal("table_table_query", {"path": folder})
    assert body["gate"] == IK.GATE and "wrong input shape" in body["error"]
    assert f"{folder}/a.csv" in body["error"] and body["discovery_next"]["arguments"] == {"path": f"{folder}/a.csv"}
    assert "principle" not in body and "table_grep" not in json.dumps(body)
    why, files = Q.pair_refusal(str(case), {"tool": "table.table_query", "target": {"path": "analysis/tables"}})
    assert files == ["analysis/tables/a.csv", "analysis/tables/b.csv"]
    assert why.replace("table.table_query", "T").replace("analysis/tables", "F") == \
        body["error"].split(". ", 1)[1].replace("table_table_query", "T").replace(folder, "F")
    assert _passes("table_table_query", {"path": f"{folder}/a.csv"})
    assert _passes("hayabusa_triage", {"evtx_path": str(case / "analysis/logs"), "output_dir": str(case)})


def test_every_way_out_of_a_refusal_is_a_call_the_gate_passes(case):
    """Over every reading tool and every target (a folder and a file of each
    family): a refusal's discovery_next passes this gate and never names a
    refused folder again; a shape refusal always names a way out."""
    bad = []
    for name, _dotted, param in _reading_tools():
        for rel in TARGETS:
            target = str(case / rel)
            try:
                IK.check_tool_input_kind(name, {param: target, "pattern": "x"}, case_dir=None)
                continue
            except ValueError as e:
                body = json.loads(str(e))
            nxt = body.get("discovery_next")
            if nxt and (not _passes(nxt["tool"], dict(nxt["arguments"]))
                        or os.path.isdir(target) and target in json.dumps(nxt["arguments"]).replace(f"{target}/", "")):
                bad.append((name, rel, nxt))
            if "wrong input shape" in body["error"] and (not body.get("use_instead") or "principle" in body):
                bad.append((name, rel, body))
    assert bad == []


@pytest.fixture
def every_reader_installed(monkeypatch):
    """Readers named by their declaration, whatever this host has installed."""
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())


def test_a_mixed_folder_gives_the_files_the_tool_reads_at_both_doors(case, every_reader_installed):
    mixed = case / "analysis/mixed"
    mixed.mkdir()
    for n in ("a.csv", "b.csv"):
        (mixed / n).write_text("user,host,seen\njane.doe,CORP-WS01,2031-01-02\n", encoding="utf-8")
    for n in ("Application.evtx", "Security.evtx", "System.evtx"):
        (mixed / n).write_bytes(EVTX)
    (mixed / "SYSTEM").write_bytes(HIVE)
    reads, why = _plan(case, "table.table_query", "analysis/mixed", pattern="jane")
    assert [r["target"]["path"] for r in reads] == ["analysis/mixed/a.csv", "analysis/mixed/b.csv"], why
    body = _refusal("table_table_query", {"path": str(mixed)})
    assert "it reads 2 of the 6 files" in body["error"]
    assert body["discovery_next"]["arguments"] == {"path": f"{mixed}/a.csv"}
    # A table read of a file its body does not take is refused at the gate,
    # naming the file's readers, never the table default or the parsers' principle.
    body = _refusal("table_table_query", {"path": str(mixed / "Security.evtx")})
    assert "hayabusa.triage" in body["use_instead"] and "principle" not in body and "discovery_next" not in body
    assert "ez.recmd_hive" in _refusal("table_table_query", {"path": str(mixed / "SYSTEM")})["use_instead"]
    # An ESE reader reads none of a folder of tables and names their reader.
    body = _refusal("ese_esedb_info", {"db_path": str(case / "analysis/tables")})
    assert "none of the 2 files" in body["error"] and body["use_instead"] == "table.table_query / table.table_grep"
    assert Q.pair_refusal(str(case), {"tool": "ese.esedb_info", "target": {"path": "analysis/tables"}})[1] == []
    # A text read of an event-log folder: its files go to their parsers (the
    # format route is part of the verdict), at the plan door and at the gate.
    reads, why = _plan(case, "strings.read_text", "analysis/logs")
    assert reads == [] and "hayabusa.triage" in why
    body = _refusal("strings_read_text", {"file_path": str(case / "analysis/logs")})
    assert "hayabusa.triage" in body["error"] and "discovery_next" not in body
    # A byte scan of a folder of tables: the files' reader and its way out.
    body = _refusal("strings_strings_grep", {"file_path": str(case / "analysis/tables"), "pattern": "jane"})
    assert body["use_instead"] == "table.table_query / table.table_grep"
    assert body["discovery_next"]["tool"] == "table.table_grep" and _passes("table.table_grep", body["discovery_next"]["arguments"])
    # A folder of folders alone names them.
    (case / "analysis/nest/one").mkdir(parents=True)
    body = _refusal("table_table_query", {"path": str(case / "analysis/nest")})
    assert "only folders" in body["error"] and "nest/one" in body["error"]


def test_the_family_refusals_way_out_is_one_the_gate_passes(case):
    """A family refusal's default way out (table_grep on the path) is given
    only where it passes: on a folder, its first file table_grep reads."""
    body = _refusal("ez_ez_amcacheparser", {"amcache_path": str(case / "analysis/hives")})
    assert "discovery_next" not in body                                    # a hive folder: no table in it
    (case / "analysis/hives/run.csv").write_text("user,host,seen\njane.doe,CORP-WS01,2031-01-02\n", encoding="utf-8")
    body = _refusal("ez_ez_amcacheparser", {"amcache_path": str(case / "analysis/hives")})
    assert body["discovery_next"]["arguments"]["path"] == str(case / "analysis/hives/run.csv")
    body = _refusal("ez_ez_evtxecmd", {"evtx_path": str(case / "analysis/tables")})
    assert body["discovery_next"]["arguments"]["path"] == str(case / "analysis/tables/a.csv")
    assert "discovery_next" not in _refusal("ez_ez_recmd_hive", {"hive_path": str(case / "analysis/blob.bin")})


def test_a_file_no_reader_is_found_for_is_refused_naming_no_reader(case, every_reader_installed):
    """A table or ESE refusal of a file no lookup resolves (extension, media
    type, the hive and event-log headers, the table body) says that, at the
    gate on the file and on a folder of such files, and at the plan door;
    no text points at a reader the error does not hold."""
    import hashlib
    bins = case / "analysis/bins"
    bins.mkdir()
    for n in ("blob1.bin", "blob2.bin"):      # bytes of no format: no header, no media type
        (bins / n).write_bytes(b"".join(hashlib.sha256(bytes([k, len(n)])).digest() for k in range(32)))
    for name, key, tool in (("ese_esedb_info", "db_path", "ese.esedb_info"),
                            ("table_table_query", "path", "table.table_query")):
        body = _refusal(name, {key: str(bins / "blob1.bin")})
        assert body["use_instead"] == IK._NO_READER and "discovery_next" not in body and "principle" not in body
        body = _refusal(name, {key: str(bins)})
        assert "none of the 2 files" in body["error"] and "blob1.bin:" not in body["error"]
        assert body["use_instead"] == f"{name} on a file it reads" and "discovery_next" not in body
        why, files = Q.pair_refusal(str(case), {"tool": tool, "target": {"path": "analysis/bins"}})
        assert "none of the 2 files" in why and "blob1.bin:" not in why and files == []
        why, _ = Q.pair_refusal(str(case), {"tool": tool, "target": {"path": "analysis/bins/blob1.bin"}})
        assert why and "readers" not in why
        assert "error names" not in json.dumps(body) + why


def test_the_input_parameter_is_the_case_material_one(case):
    from tools.tool_capabilities import input_param
    assert input_param({"properties": {"inline_rule": S, "file_path": S}, "required": ["inline_rule", "file_path"]}) \
        == "file_path"
    assert input_param({"properties": {"srum_path": S, "software_hive": S}}) == "srum_path"   # the schema's order
    assert input_param({"properties": {"rules_path": S}, "required": ["rules_path"]}) == "rules_path"
    assert input_param({"properties": {"output_dir": S, "logs_dir": S}}) == "logs_dir"
    # The plan judges the scan's input as the gate does.
    csv = case / "analysis/tables/a.csv"
    reads, _why = _plan(case, "yara.yara_scan_strings", "analysis/tables/a.csv")
    assert reads == [] and not _passes("yara_yara_scan_strings", {"inline_rule": "rule r { condition: true }",
                                                                  "file_path": str(csv)})


def test_the_family_refusals_keep_their_words(case):
    csv = str(case / "analysis/tables/a.csv")
    body = _refusal("ez_ez_evtxecmd", {"evtx_path": csv})
    assert body == IK.build_wrong_kind_refusal("ez_ez_evtxecmd", param="evtx_path", path=csv,
                                               detail=IK.refuse_preparsed_evtx(csv))
    hives = str(case / "analysis/hives")
    body = _refusal("ez_ez_recmd_hive", {"hive_path": hives})
    assert body == IK.build_wrong_kind_refusal("ez_ez_recmd_hive", param="hive_path", path=hives,
                                               detail=IK.refuse_preparsed_hive(hives))


def test_the_shape_check_fails_open_on_a_registry_error(case, monkeypatch):
    def broken():
        raise RuntimeError("no registry")
    monkeypatch.setattr("tools.tool_capabilities.registered_tool_schemas", broken)
    assert _passes("table_table_query", {"path": str(case / "analysis/tables")})


# ── the plan door ─────────────────────────────────────────────────────────

def _plan(case, tool, source, **kw):
    return Q.check_reads(str(case), {"host": "", "tool": tool, "source": source, "why": "w", **kw}, {tool})


def test_a_case_folder_is_judged_as_the_folder_it_is(case):
    reads, why = _plan(case, "hayabusa.triage", "analysis/logs")
    assert why == "" and [r["target"]["path"] for r in reads] == ["analysis/logs"]
    reads, why = _plan(case, "hayabusa.triage", "analysis/tables")
    assert reads == [] and "cannot read analysis/tables" in why


def test_a_one_file_tool_on_a_case_folder_stands_for_the_files_it_reads(case):
    reads, why = _plan(case, "table.table_query", "analysis/tables", pattern="jane")
    assert [r["target"]["path"] for r in reads] == ["analysis/tables/a.csv", "analysis/tables/b.csv"], why
    assert ["file 1 of 2" in reads[0]["why"], "file 2 of 2" in reads[1]["why"]] == [True, True]
    (case / "analysis/tables/b.csv").unlink()
    reads, _w = _plan(case, "table.table_query", "analysis/tables", pattern="jane")
    assert [r["target"]["path"] for r in reads] == ["analysis/tables/a.csv"]
    for k in range(6):
        (case / f"analysis/tables/c{k}.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    reads, _w = _plan(case, "table.table_query", "analysis/tables", pattern="jane")
    assert len(reads) == 4 and "file 4 of 7" in reads[-1]["why"]
    # No file of the folder the tool reads: refused, never a read lost silently.
    reads, why = _plan(case, "misc.evtx_dump", "analysis/empty")
    assert reads == [] and "holds no file at its top level" in why
    reads, why = _plan(case, "strings.strings_grep", "analysis/tables", pattern="jane")
    assert reads == [] and "none of the 7 files at its top level" in why            # structured text: no byte scan


def _listed_case(case, image, paths):
    (case / image).parent.mkdir(parents=True, exist_ok=True)
    (case / image).write_bytes(b"\0" * 512)
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(case / image), "media_role": "disk", "action": "plan_only",
         "image_type": "raw_or_container"}]}), encoding="utf-8")
    con = ci._connect(case, create=True)
    rows = [{"path": p, "name": p.rsplit("/", 1)[-1], "size": 0 if d else 10, "volume": 0, "deleted": 0,
             "is_dir": int(d)} for p, d in paths]
    ci._insert_entries(con, "", image, rows, "image")
    ci._meta_set(con, f"image:{image}", {"listed": 1, "complete": 1, "volumes": [0], "volumes_all": 1,
                                         "entries": len(rows)})
    con.commit()
    con.close()


DISK = "evidence/disk/corp-ws01.raw"
LOGS = "Windows/System32/winevt/Logs"


def test_an_inner_folder_is_judged_by_its_listed_files(case):
    _listed_case(case, DISK, [(LOGS, True), (f"{LOGS}/Security.evtx", False), (f"{LOGS}/Setup.evtx", False),
                              ("Windows/Temp", True), ("Windows/Temp/out.csv", False)])
    assert ci.listed_entry(case, "", LOGS, image=DISK)[0] is True
    reads, why = _plan(case, "hayabusa.triage", f"{DISK}::{LOGS}")
    assert why == "" and [r["target"]["inner_path"] for r in reads] == [LOGS]
    reads, why = _plan(case, "misc.evtx_dump", f"{DISK}::{LOGS}")
    assert [r["target"]["inner_path"] for r in reads] == [f"{LOGS}/Security.evtx", f"{LOGS}/Setup.evtx"]
    assert all(r["target"]["path"] == DISK for r in reads)
    reads, why = _plan(case, "hayabusa.triage", f"{DISK}::Windows/Temp")
    assert reads == [] and "cannot read Windows/Temp" in why
    reads, _why = _plan(case, "table.table_query", f"{DISK}::{LOGS}")        # no table among the listed logs
    assert reads == []


def test_a_folder_of_a_listing_in_part_has_no_members_to_judge_by(case):
    """A listing in part may not hold a folder's files yet: unknown is
    never absent, so an event-log reader on that folder stands."""
    _listed_case(case, DISK, [(LOGS, True), (f"{LOGS}/readme.txt", False)])
    reads, why = _plan(case, "hayabusa.triage", f"{DISK}::{LOGS}")
    assert reads == [] and f"cannot read {LOGS}" in why                      # whole listing: absent
    con = ci._connect(case)
    ci._meta_set(con, f"image:{DISK}", {"listed": 1, "complete": 0, "volumes": [0], "volumes_all": 1, "entries": 2})
    con.commit()
    con.close()
    assert ci.listed_entry(case, "", LOGS, image=DISK) == (True, None)
    reads, why = _plan(case, "hayabusa.triage", f"{DISK}::{LOGS}")
    assert why == "" and [r["target"]["inner_path"] for r in reads] == [LOGS]


def test_image_input_on_a_case_folder(case):
    """A plain case folder has no listing of its own: image_input leaves the
    read as named and the folder is judged by its files. A case folder the
    index lists as an image root is read as an image is: one declared input
    file in its complete listing names the read."""
    assert Q.image_input(str(case), "ez.pecmd", "analysis/tables") == ("", "")
    reads, _w = _plan(case, "ez.pecmd", "analysis/tables")
    assert [r["target"] for r in reads] == [{"host": "", "pattern": "", "window": None, "path": "analysis/tables"}]
    root = "analysis/collect"
    (case / root).mkdir()
    con = ci._connect(case, create=True)
    ci._insert_entries(con, "", root, [{"path": "Windows/Prefetch/TOOL.EXE-1A2B3C4D.pf", "name": "TOOL.EXE-1A2B3C4D.pf",
                                        "size": 10, "volume": 0, "deleted": 0}], "image")
    ci._meta_set(con, f"image:{root}", {"listed": 1, "complete": 1, "volumes": [0], "volumes_all": 1, "entries": 1})
    con.commit()
    con.close()
    assert Q.image_input(str(case), "ez.pecmd", root) == ("Windows/Prefetch/TOOL.EXE-1A2B3C4D.pf", "")
    reads, _w = _plan(case, "ez.pecmd", root)
    assert [(r["target"]["path"], r["target"]["inner_path"]) for r in reads] == \
        [(root, "Windows/Prefetch/TOOL.EXE-1A2B3C4D.pf")]


# ── the director's entry door and the stored items' backstop ─────────────

def test_the_director_entry_door_judges_the_pair_and_takes_a_case_folder(case):
    from core.work_order import parse_director_entries
    refused: list = []
    out = parse_director_entries({"priority_tools": ["hayabusa.triage analysis/logs",
                                                     "table.table_query analysis/tables",
                                                     "misc.evtx_dump analysis/empty"]}, str(case), refused)
    assert [(e["tool"], e["target"]["path"]) for e in out] == [
        ("hayabusa_triage", "analysis/logs"), ("table_query", "analysis/tables/a.csv"),
        ("table_query", "analysis/tables/b.csv")]                           # split as the plan door splits it
    assert "file 2 of 2" in out[2]["why"]
    assert len(refused) == 1 and "holds no file at its top level" in refused[0]


@pytest.fixture
def log(case, monkeypatch):
    from core.execution_log import ExecutionLog
    lg = ExecutionLog()
    lg.configure("CASE-A", str(case / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", lg)
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    return lg


def test_a_stored_folder_target_is_split_into_the_files_its_tool_reads_or_moot(case, log):
    from core.work_order import _settle_stored_targets, _stored_target_fix, add_work_item
    _listed_case(case, DISK, [(LOGS, True), (f"{LOGS}/Security.evtx", False), (f"{LOGS}/Setup.evtx", False)])
    # A ruling's inner path that is a case folder: its first file, the other one an item of its own.
    item = {"tool": "table.table_query", "why": "w", "target": {"host": "", "path": DISK, "inner_path": "analysis/tables"}}
    new, _why, siblings = _stored_target_fix(str(case), item)
    assert new["path"] == "analysis/tables/a.csv" and [t["path"] for t, _w in siblings] == ["analysis/tables/b.csv"]
    item = {"tool": "hayabusa.triage", "target": {"host": "", "path": DISK, "inner_path": "analysis/logs"}}
    assert _stored_target_fix(str(case), item)[0]["path"] == "analysis/logs"
    # A listed inner folder: a one-file tool reads its files; a folder reader and a listed file stand.
    item = {"tool": "misc.evtx_dump", "why": "w", "target": {"host": "", "path": DISK, "inner_path": LOGS}}
    new, _why, siblings = _stored_target_fix(str(case), item)
    assert new["inner_path"] == f"{LOGS}/Security.evtx" and [t["inner_path"] for t, _w in siblings] == [f"{LOGS}/Setup.evtx"]
    assert _stored_target_fix(str(case), {**item, "tool": "hayabusa.triage"}) is None
    assert _stored_target_fix(str(case), {**item, "target": {**item["target"], "inner_path": f"{LOGS}/Security.evtx"}}) is None

    a = add_work_item(log, "director", ["Q1"], "misc.evtx_dump", {"host": "", "path": DISK, "inner_path": LOGS},
                      "the host's logs", case_dir=str(case))
    b = add_work_item(log, "director", ["Q1"], "misc.evtx_dump", {"path": "analysis/empty"}, "empty", case_dir=str(case))
    c = add_work_item(log, "director", ["Q1"], "hayabusa.triage", {"path": "analysis/logs"}, "logs", case_dir=str(case))
    changed = _settle_stored_targets(log, str(case))
    items = {e["call_id"]: e for e in log._entries if e.get("type") == "work_item"}
    assert items[a["call_id"]]["target"]["inner_path"] == f"{LOGS}/Security.evtx" and items[a["call_id"]]["status"] == "due"
    sib = [e for k, e in items.items() if k not in (a["call_id"], b["call_id"], c["call_id"])]
    assert [(e["target"]["inner_path"], e["status"], e["task_ids"]) for e in sib] == [(f"{LOGS}/Setup.evtx", "due", ["Q1"])]
    assert "file 2 of 2" in sib[0]["why"]
    assert items[b["call_id"]]["status"] == "moot" and "holds no file" in items[b["call_id"]]["moot_reason"]
    assert items[c["call_id"]]["status"] == "due"
    assert set(changed) == {a["call_id"], b["call_id"], sib[0]["call_id"]}


def test_the_promote_door_refuses_a_target_its_tool_reads_nothing_of(case, log, every_reader_installed):
    from core.work_order import add_work_item, dispose_work_item
    p = add_work_item(log, "director", ["Q2"], "table.table_query", {}, "the exported tables", status="proposed",
                      case_dir=str(case))
    res = dispose_work_item(log, p["call_id"], "promote", target={"inner_path": "analysis/logs"})
    assert res["ok"] is False and "none of the 2 files" in res["error"] and "hayabusa.triage" in res["error"]
    res = dispose_work_item(log, p["call_id"], "promote", target={"inner_path": "analysis/tables"})
    assert res["ok"] is True and res["item"]["target"]["path"] == "analysis/tables"
    assert "read as the files" in res["note"] and "analysis/tables/a.csv" in res["note"]


def test_the_plan_check_names_no_tool_family_of_its_own():
    src = Path(Q.__file__).read_text(encoding="utf-8")
    assert not re.search(r"_TOOL_RE\b", src)
    assert os.path.basename(Q.__file__) == "question_plan.py"

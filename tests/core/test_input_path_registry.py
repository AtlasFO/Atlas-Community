"""The input-path parameter table (core.paths.INPUT_PATH_PARAMS) against the
registered tools, and its consumers: the case-scope gate, discovery_first,
the input budget, the derived-output source, the compat classes and the
investigate inputs. A live tool's paths are the endpoint's, a container is
resolved by its reader, a resource is the tool's own material. Invented
fixtures only (CASE-A, CORP-WS01, CORP-WS02, dates in 2031)."""
from __future__ import annotations

import json
import os
import re
import tempfile

import pytest

from core.paths import (
    CASE_MATERIAL_PARAM_NAMES,
    CASE_PATH_PARAM_NAMES,
    EVIDENCE_PATH_PARAM_NAMES,
    INPUT_PATH_PARAM_NAMES,
    INPUT_PATH_PARAMS,
    NOT_INPUT_PATHS,
    OUTPUT_NAME_PARAM_NAMES,
    OUTSIDE_ROOTS_HINT,
    path_args,
    remote_paths,
)

# 1 ── the table against the registry ──────────────────────────────────────

# A lexical path shape of a parameter name, independent of the table and of
# is_path_param (which reads the table).
_SHAPE = re.compile(r"(?:^|_)(?:paths?|files?|dirs?|directory|folder|images?|hive|db|journal|root|device|"
                    r"target|raw|csv|dump|bodyfile)(?:_|$)|(?:path|file|hive|image)s?$")

# Path-valued names the shape does not catch, kept out of the table: their
# values are no single path a gate could check.
KNOWN_SHAPE_MISSES = {
    "sources": "table_grep's tables, an array",
    "yara_rules": "a rules file or an inline rule text",
}

# Per listed name, the namespaces whose tools take it. A tool of another
# namespace taking a listed name may mean something else by it (a remote
# path, an output folder): confirm its role, then add the namespace here.
SNAPSHOT = {
    "file_path": {"bin", "deob", "hash", "misc", "strings", "yara"},
    "file1": {"hash"}, "file2": {"hash"},
    "directory": {"hash", "misc", "strings", "yara"},
    "path": {"coverage", "img", "live", "misc", "table"},
    "image_path": {"carve", "images", "img", "job", "steg", "yara"},
    "evtx_path": {"ez", "hayabusa", "job", "misc"},
    "hive_path": {"ez", "misc"},
    "evidence_path": {"hash", "job", "misc", "plaso"},
    "input_path": {"crypto"}, "target_path": {"ez"}, "pcap_file": {"net"}, "archive_path": {"archive"},
    "mft_path": {"ez", "misc"}, "db_path": {"ese", "ez"}, "mft_csv_path": {"af"}, "bodyfile": {"tsk"},
    "hives_dir": {"ez"}, "office_path": {"misc"}, "pdf_path": {"misc"}, "pst_path": {"misc"},
    "amcache_csv_path": {"af"}, "amcache_path": {"ez"}, "appcompat_csv_path": {"af"}, "dump_file": {"yara"},
    "eml_path": {"misc"}, "emlx_path": {"misc"}, "evt_path": {"evt"}, "evtx_csv_path": {"af"},
    "evtx_dir": {"misc"}, "hayabusa_jsonl_path": {"hayabusa"}, "index_path": {"tsk"}, "j_path": {"ez"},
    "jump_list_path": {"ez"}, "lnk_path": {"ez"}, "msg_path": {"misc"}, "odl_dir": {"misc"},
    "pecmd_csv_path": {"af"}, "prefetch_path": {"ez"}, "profile_path": {"misc"}, "recycle_bin_path": {"ez"},
    "resources_dir": {"evt"}, "rfc_path": {"ez"}, "settings_dir": {"misc"}, "setupapi_log_path": {"misc"},
    "software_hive": {"ez"}, "srum_path": {"ez"}, "stream_path": {"af"}, "sum_dir": {"ez"},
    "system_hive": {"ez"}, "tasks_dir": {"misc"}, "usn_csv_path": {"af"}, "usrclass_path": {"ez"},
    "volume_dir": {"ez"}, "mount_root": {"af"}, "target": {"hash", "misc"}, "target_directory": {"hash"},
    "file_a": {"bin"}, "file_b": {"bin"}, "usn_journal": {"misc"}, "timeline_db": {"ez"},
    "unallocated_raw": {"carve"}, "system_hive_csv": {"af"}, "quarantine_path": {"misc"},
    "thumbcache_path": {"thumbcache"}, "edb_path": {"thumbcache"}, "search_index_path": {"winsearch"},
    "image": {"ewf", "tsk", "vol"}, "memory_image": {"vol"}, "input_image": {"img"}, "image_e01": {"ewf"},
    "image_or_device": {"img"}, "descriptor_path": {"img"}, "images": {"job"}, "device": {"img"},
    "ewf_device": {"ewf"}, "loop_device": {"img"},
    "rules_path": {"live", "yara"}, "sigma_dir": {"misc"}, "rules_dir": {"misc"}, "rules_file": {"net"},
    "maps_dir": {"ez"}, "batch_file": {"ez"}, "config_file": {"carve", "job"}, "table_path": {"correlate"},
    "ground_truth_path": {"accuracy"}, "hash_db": {"tsk"}, "manifest_file": {"hash"},
    "recovery_key_file": {"img"},
    "case_dir": {"claim", "correlate", "misc"}, "fs_path": {"tsk"}, "paths": {"job"}, "target_dir": {"live"},
    "file_hash": {"enrich"}, "file_types": {"carve", "img", "job"}, "path_substring": {"correlate"},
    "profile": {"hayabusa"}, "profiles": {"correlate"}, "hive_offset": {"vol"},
}


def _texty(s) -> bool:
    if not isinstance(s, dict):
        return False
    ty = s.get("type")
    types = ty if isinstance(ty, list) else [ty]
    if "string" in types:
        return True
    if "array" in types:
        return _texty(s.get("items") or {})
    return any(_texty(x) for x in s.get("anyOf") or [])


@pytest.fixture(scope="module")
def registry():
    from tools.tool_capabilities import registered_tool_schemas
    rows = registered_tool_schemas()
    assert len(rows) > 100, "the tool registry did not load"
    return [(name, (schema or {}).get("properties") or {}) for name, schema, _d, _m in rows]


def test_every_path_shaped_parameter_has_exactly_one_entry(registry):
    assert not set(INPUT_PATH_PARAMS) & set(NOT_INPUT_PATHS)
    assert set(INPUT_PATH_PARAMS.values()) <= {"evidence", "container", "resource"}
    assert all(NOT_INPUT_PATHS.values())
    shaped = {p for _t, props in registry for p, s in props.items()
              if _texty(s) and _SHAPE.search(p) and p not in CASE_PATH_PARAM_NAMES
              and p not in OUTPUT_NAME_PARAM_NAMES}
    assert sorted(shaped - set(INPUT_PATH_PARAMS) - set(NOT_INPUT_PATHS)) == []
    taken = {p for _t, props in registry for p in props}
    assert sorted((set(INPUT_PATH_PARAMS) | set(NOT_INPUT_PATHS)) - taken) == []
    for name in KNOWN_SHAPE_MISSES:          # still taken, still missed, still out of the table
        assert name in taken and not _SHAPE.search(name)
        assert name not in INPUT_PATH_PARAMS and name not in NOT_INPUT_PATHS


def test_a_listed_name_is_taken_only_by_the_namespaces_it_was_confirmed_for(registry):
    assert set(SNAPSHOT) == set(INPUT_PATH_PARAMS) | set(NOT_INPUT_PATHS)
    new = sorted({f"{p} taken by {t} (namespace {t.split('_', 1)[0]}): confirm its role, then add the namespace"
                  " (a tool reading paths on another machine goes into core.paths.remote_paths, not this table)"
                  for t, props in registry for p in props
                  if p in SNAPSHOT and t.split("_", 1)[0] not in SNAPSHOT[p]})
    assert new == []


# The evidence inputs of the bulk parsers (input_scale.is_bulk_parse_tool)
# the input budget does not count, each with its reason. The budget refuses
# only a folder whose per-file output would enter the conversation; a single
# file runs disk-first. A new bulk parser's input fails here until it is
# counted (BULK_INPUT_PARAM_NAMES) or named.
BULK_NOT_COUNTED = {
    "dump_file": "one process dump: a single file",
    "hayabusa_jsonl_path": "one finished results file, summarised: a single file",
    "j_path": "one $J stream: a single file",
    "mft_path": "one $MFT: a single file",
    "unallocated_raw": "one unallocated extract: a single file",
    "evtx_dir": "chainsaw's hunt over the folder, its output the detections: a shard would split one hunt",
    "volume_dir": "the volume MFTECmd searches for its $MFT, written to disk (writes_output)",
}


def test_every_bulk_parsers_evidence_input_is_counted_or_named(registry):
    from core.input_scale import BULK_INPUT_PARAM_NAMES, is_bulk_parse_tool
    taken = {p for t, props in registry if is_bulk_parse_tool(t) for p in props if INPUT_PATH_PARAMS.get(p) == "evidence"}
    assert sorted(taken - set(BULK_INPUT_PARAM_NAMES)) == sorted(BULK_NOT_COUNTED)


def test_derived_tuples_and_the_bulk_inputs():
    from core.input_scale import BULK_INPUT_PARAM_NAMES
    assert INPUT_PATH_PARAM_NAMES == tuple(INPUT_PATH_PARAMS)
    assert set(BULK_INPUT_PARAM_NAMES) <= set(EVIDENCE_PATH_PARAM_NAMES)
    n_ev = len(EVIDENCE_PATH_PARAM_NAMES)
    assert CASE_MATERIAL_PARAM_NAMES[:n_ev] == EVIDENCE_PATH_PARAM_NAMES     # evidence before containers
    assert {INPUT_PATH_PARAMS[n] for n in CASE_MATERIAL_PARAM_NAMES[n_ev:]} == {"container"}
    assert "rules_path" not in CASE_MATERIAL_PARAM_NAMES and "image" not in EVIDENCE_PATH_PARAM_NAMES


@pytest.mark.parametrize("name", ["live_live_read_file", "live_read_file", "live.read_file", "live__read_file",
                                  "atlas:live_live_yara_scan", "live:read_file"])
def test_every_spelling_of_a_live_tool_has_remote_paths(name):
    assert remote_paths(name)
    assert path_args(name, {"path": "/etc/hostname"}, EVIDENCE_PATH_PARAM_NAMES) == []


def test_a_local_tool_has_local_paths():
    assert not remote_paths("table_table_grep") and not remote_paths("table.grep") and not remote_paths("")
    assert path_args("table_table_grep", {"path": " /x ", "file_path": "", "directory": 3},
                     EVIDENCE_PATH_PARAM_NAMES) == [("path", "/x")]


# 2-6 ── the gates ─────────────────────────────────────────────────────────

@pytest.fixture
def scope(tmp_path, monkeypatch):
    """A case outside every fixed root (the temp root moved away)."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "no-temp-root"))
    monkeypatch.delenv("ATLAS_EVIDENCE_ROOTS", raising=False)
    case = tmp_path / "CASE-A"
    for sub in ("evidence", "analysis"):
        (case / sub).mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    from core.execution_log import log
    monkeypatch.setattr(log, "case_dir", lambda: str(case))
    return case, outside


def _outside(tool, **args):
    from core.middleware import _find_outside_case_arg
    return _find_outside_case_arg(tool, args)


def test_a_live_tool_reads_the_endpoint_not_this_machine(scope, tmp_path):
    _case, outside = scope
    f = outside / "hostname"
    f.write_text("CORP-WS01\n")
    assert _outside("live_live_read_file", host="CORP-WS01", path=str(f)) is None
    assert _outside("table_table_grep", path=str(f)) == str(f)                 # control
    from core.discovery_first import check_and_resolve_input_paths
    guess = str(outside / "hostnam")
    args = {"host": "CORP-WS01", "path": guess}
    assert check_and_resolve_input_paths("live_live_read_file", args, case_dir=None) == (args, [])
    with pytest.raises(ValueError):                                            # control: a local guess is checked
        check_and_resolve_input_paths("table_table_grep", {"path": guess}, case_dir=None)
    yara = {"host": "CORP-WS01", "rules_path": "/srv/rules-on-endpoint.yar", "target_dir": "/home"}
    assert check_and_resolve_input_paths("live_live_yara_scan", yara, case_dir=None) == (yara, [])
    from core import input_scale
    assert input_scale.check("live_live_yara_scan", yara, case_dir=None, max_dir_files=1) is None
    from agent.tool_investigate import input_paths
    assert input_paths("live_live_read_file", args) == []
    assert input_paths("table_table_grep", {"path": f" {f} "}) == [str(f)]


def test_discovery_resolves_no_near_miss_outside_the_roots(scope):
    case, outside = scope
    from core.discovery_first import check_and_resolve_input_paths, load_knowledge, remember_known_path
    (outside / "hostname").write_text("CORP-WS01\n")
    guess = str(outside / "hostnam")
    for tool, param in (("net_tshark_conversations", "pcap_file"), ("strings_strings_read_text", "file_path")):
        with pytest.raises(ValueError) as e:
            check_and_resolve_input_paths(tool, {param: guess}, case_dir=case)
        assert str(outside / "hostname") not in str(e.value) and OUTSIDE_ROOTS_HINT in str(e.value)
    assert not [k for k, v in load_knowledge(case)["known_paths"].items() if str(outside) in k + v["resolved"]]
    remember_known_path(case, guess, str(outside / "hostname"))               # a mapping out, written before
    with pytest.raises(ValueError):
        check_and_resolve_input_paths("strings_strings_read_text", {"file_path": guess}, case_dir=case)
    (case / "evidence" / "hostname").write_text("CORP-WS01\n")              # control: a near-miss inside
    new, res = check_and_resolve_input_paths(
        "strings_strings_read_text", {"file_path": str(case / "evidence" / "hostnam")}, case_dir=case)
    assert new["file_path"] == str(case / "evidence" / "hostname") and res[0]["method"] == "sibling_unique"


def test_a_rules_folder_is_the_tools_own_material(scope):
    _case, outside = scope
    rules = outside / "rules"
    rules.mkdir()
    for i in range(3):
        (rules / f"r{i}.yar").write_text(f"rule r{i} {{ condition: false }}\n")
    sample = outside / "sample.bin"
    sample.write_bytes(b"\0" * 16)
    from core import input_scale
    assert input_scale.check("yara_yara_scan_file", {"file_path": str(sample), "rules_path": str(rules)},
                             case_dir=None, max_dir_files=1) is None
    refused = input_scale.check("yara_yara_scan_directory", {"directory": str(rules)}, case_dir=None,
                                max_dir_files=1)
    assert refused and refused.get("gate")                                      # control: as input it counts
    assert _outside("misc_chainsaw_hunt", sigma_dir=str(rules)) is None
    assert _outside("misc_chainsaw_hunt", evtx_dir=str(outside)) == str(outside)


@pytest.mark.parametrize("tool,param,name", [("net_tshark_conversations", "pcap_file", "CORP-WS01_2031-03-01.pcap"),
                                             ("ez_ez_mftecmd", "mft_path", "$MFT")])
def test_a_missing_parser_input_gets_the_discovery_refusal(tmp_path, tool, param, name):
    from core.discovery_first import check_and_resolve_input_paths
    with pytest.raises(ValueError) as e:
        check_and_resolve_input_paths(tool, {param: str(tmp_path / "nowhere" / name)}, case_dir=None)
    assert [m["param"] for m in json.loads(str(e.value))["missing"]] == [param]
    assert check_and_resolve_input_paths(tool, {param: ""}, case_dir=None) == ({param: ""}, [])


@pytest.mark.parametrize("tool,name", [("tsk_tsk_fls", "CORP-WS01.E01"), ("vol_vol_pslist", "CORP-WS01_2031-03-01.mem")])
def test_a_missing_container_is_left_to_its_reader(tmp_path, tool, name):
    (tmp_path / name.replace("WS01", "WS02")).write_bytes(b"\0" * 64)
    from core.discovery_first import check_and_resolve_input_paths
    args = {"image": str(tmp_path / name)}
    assert check_and_resolve_input_paths(tool, args, case_dir=None) == (args, [])


def test_attached_evidence_passes_and_a_deeper_link_out_is_refused(scope, tmp_path, monkeypatch):
    case, outside = scope
    image = outside / "CORP-WS01.E01"
    image.write_bytes(b"EVF\0")
    os.symlink(image, case / "evidence" / "CORP-WS01.E01")                  # an entry attached in place
    assert _outside("misc_misc_list_evidence_dir", path=str(case / "evidence" / "CORP-WS01.E01")) is None
    assert _outside("misc_misc_list_evidence_dir", path=str(image)) is None
    linked = case / "analysis" / "CORP-WS01.E01"                             # misc.symlink_evidence's link
    os.symlink(case / "evidence" / "CORP-WS01.E01", linked)
    assert _outside("misc_misc_list_evidence_dir", path=str(linked)) is None
    stray = outside / "stub-resolv.conf"
    stray.write_text("nameserver 10.0.0.1\n")
    tree = case / "evidence" / "CORP-WS02" / "etc"
    tree.mkdir(parents=True)
    os.symlink(stray, tree / "resolv.conf")                                  # the suspect system's own link
    assert _outside("strings_strings_read_text", file_path=str(tree / "resolv.conf")) == str(tree / "resolv.conf")
    os.symlink(stray, case / "analysis" / "notes.txt")
    assert _outside("strings_strings_read_text", file_path=str(case / "analysis" / "notes.txt")) is not None


def test_a_mirror_runs_linked_evidence_passes(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "no-temp-root"))
    monkeypatch.delenv("ATLAS_EVIDENCE_ROOTS", raising=False)
    real = tmp_path / "CASE-A"
    (real / "evidence").mkdir(parents=True)
    (real / "evidence" / "CORP-WS01_logons.csv").write_text("user,time\njane.doe,2031-03-01\n")
    mirror = tmp_path / "runs" / "CASE-A-r1"
    mirror.mkdir(parents=True)
    os.symlink(os.path.realpath(real / "evidence"), mirror / "evidence")
    from core.execution_log import log
    monkeypatch.setattr(log, "case_dir", lambda: str(mirror))
    for p in (mirror / "evidence" / "CORP-WS01_logons.csv", real / "evidence" / "CORP-WS01_logons.csv"):
        assert _outside("table_table_grep", path=str(p)) is None


# 7 ── the consumers ───────────────────────────────────────────────────────

def test_a_memory_image_names_its_class_and_a_rules_file_none(tmp_path):
    from tools.evidence_compat import named_input_classes
    mem = tmp_path / "evidence" / "CORP-WS01_2031-03-01.mem"
    mem.parent.mkdir()
    mem.write_bytes(b"\0" * 4096)
    rules = tmp_path / "r.yar"
    rules.write_text("rule r { condition: false }\n")
    assert "memory" in named_input_classes({"image": str(mem)}, tmp_path)
    assert named_input_classes({"rules_path": str(rules)}, tmp_path) == set()


def test_a_cut_plugin_scan_is_not_settled_by_another_plugins_clean_read(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_INPROCESS_DEADLINE", "1")
    from agent.tool_investigate import input_paths, settle_investigate_debt
    mem = tmp_path / "CORP-WS01_2031-03-01.mem"
    mem.write_bytes(b"\0" * 64)
    args = {"image": str(mem)}
    issue = {"tool": "vol_vol_malfind", "kind": "incomplete_scan", "blocking_finish": True,
             "inputs": input_paths("vol_vol_malfind", args)}
    reads = [("vol_vol_pslist", input_paths("vol_vol_pslist", args))]
    assert len(settle_investigate_debt([issue], succeeded={"vol_vol_pslist"}, reads=reads)) == 1
    named = dict(issue, inputs=[str(mem)])                                   # control: named, it would settle
    assert settle_investigate_debt([named], succeeded={"vol_vol_pslist"}, reads=[("vol_vol_pslist", [str(mem)])]) == []


FOLDER = "exports/vol_malfind"


@pytest.fixture
def derived(tmp_path, monkeypatch):
    from core import coverage_ledger as cl
    from core.execution_log import ExecutionLog
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas", FOLDER):
        (root / sub).mkdir(parents=True)
    (root / "evidence" / "corp-ws01.mem").write_bytes(b"\0" * 64)
    (root / "evidence" / "corp-ws02.raw").write_bytes(b"\0" * 64)
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "evidence/corp-ws01.mem"},
        {"label": "CORP-WS02", "path": "evidence/corp-ws02.raw"}]}), encoding="utf-8")
    members = ("pid.4412.vad.0x1000.dmp", "pid.4412.vad.0x2000.dmp")
    for n in members:
        (root / FOLDER / n).write_bytes(b"MZ plain bytes")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    from core.provenance import reset_cache
    reset_cache()
    args = {"image": "evidence/corp-ws01.mem", "dump": True, "output_dir": FOLDER}
    made = log.record_tool_call(f"vol -f evidence/corp-ws01.mem -o {root}/{FOLDER} windows.malfind", True, False, 0, 0)
    log.annotate_tool_call(made, mcp_tool="vol_vol_malfind", args=json.dumps(args))
    (root / ".atlas" / "output_provenance.json").write_text(json.dumps({"files": {
        f"{FOLDER}/{n}": {"call": made, "class": "derived"} for n in members}}), encoding="utf-8")
    assert cl.register_derived_outputs(root, tool_name="vol_vol_malfind", arguments=args,
                                       result_text='{"success": true}') == [FOLDER]
    return root, log


def test_an_output_made_from_an_image_carries_the_images_host(derived):
    root, log = derived
    from core import coverage_ledger as cl
    from core import evidence_leave as L
    unit = next(u for u in cl.load_ledger(root)["units"].values() if u.get("path") == FOLDER)
    assert unit["source_rel"] == "evidence/corp-ws01.mem" and "from corp-ws01.mem" in unit["reason"]
    level, cls = L.find_unit(cl.load_ledger(root), f"{FOLDER} (dmp)", root)
    assert level == "derived" and cls["host"] == "CORP-WS01"
    cid = log.record_tool_call("<py>:strings_strings_read_text", True, False, 0, 0, stdout_excerpt="MZ header")
    log.annotate_tool_call(cid, args=json.dumps({"file_path": "evidence/corp-ws02.raw"}),
                           mcp_tool="strings_strings_read_text")
    r = L.set_disposition(root, f"{FOLDER} (dmp)", "left", "unlikely_to_help",
                          "pid.4412.vad.0x1000.dmp is a plain mapped section with no code", [cid])
    assert not r["success"] and f"call {cid} read another host's evidence" in r["error"]

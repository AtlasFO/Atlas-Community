"""A limitation about a host whose evidence the Evidence Links hold rests on
that host's evidence (core.investigation_tasks._limitation_refusal):
source_absent waits for an analyst call that listed or read it
(_host_looks: the intake's listing, a lane's pass, a call pointed at a folder
above it and an open alone are no look), and examined or unreadable cite a
call that reached it. Invented fixtures only (CASE-A, CORP-WS01, CORP-WS02,
CORP-SRV02, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
import time

import pytest

import core.execution_log as elog
from core.evidence_links import sync_evidence_links
from core.investigation_tasks import (
    _host_looks,
    _limitation_refusal,
    load_tasks,
    recheck_limitations,
    update_task,
)
from tests.core.test_contents_index import (  # noqa: F401
    WS01,
    _build,
    _image,
    _links,
    _looked,
    _plan,
    case,
)

NONE_LOOKED = "(Atlas's intake listing and a call pointed at a folder above it are not looks)"
WAY_ON = ("; if the source is not there, limit the part as source_absent; if a read of it holds no answer, limit "
          "it as examined citing that read; if it does not open or parse, limit it as unreadable citing the "
          "failed call; until then leave the part open.")
NO_RDP = "No RDP logs exist for CORP-WS02 in the case evidence"


def _hosts(tmp_path, hosts=("CORP-WS01", "CORP-WS02"), brief=""):
    """A case whose brief names no host: one collected installation per
    host, the links derived from the layout, the live log on its trace."""
    root = tmp_path / "CASE-A"
    (root / ".atlas").mkdir(parents=True)
    (root / "analysis").mkdir()
    (root / "CASE.md").write_text("**Case ID:** CASE-A\n\n## Investigation Requests\n- What happened on the "
                                  "hosts?\n" + brief, encoding="utf-8")
    for host in hosts:
        cfg = root / "evidence" / host / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        (cfg / "SYSTEM").write_bytes(b"regf" + b"\0" * 64)
    sync_evidence_links(root, persist=True)
    elog.log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    return root


def _ran(tool, ok=True, ref="", args=None, **entry):
    """One call as the toolbox records it in the live trace (``entry``:
    fields of the trace entry set after, as a lane's ``source``)."""
    cid = elog.log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1, evidence_ref=ref,
                                    stderr="" if ok else "Error opening directory")
    elog.log._entries[-1]["args"] = json.dumps(args if args is not None else {"path": ref})
    elog.log._entries[-1].update(entry)
    return cid


def _absent(root, reason=NO_RDP, **part):
    return _limitation_refusal(root, part, "source_absent", reason, [])


def _limit(root, basis, reason, calls, **part):
    return _limitation_refusal(root, part, basis, reason, list(calls))


WS02 = "evidence/CORP-WS02"
HIVE2 = f"{WS02}/Windows/System32/config/SYSTEM"
HIVE1 = "evidence/CORP-WS01/Windows/System32/config/SYSTEM"


# -- source_absent: the four states the refusal names -------------------------

def test_a_folder_host_never_looked_into_holds_no_absence(tmp_path):
    root = _hosts(tmp_path)
    refused = _absent(root, host="CORP-WS02")
    assert refused == (f"'{WS02}' (CORP-WS02's evidence) is in this case and no successful analyst call named "
                       f"'{WS02}' or a file in it {NONE_LOOKED}, so what it holds is unknown and no source can be "
                       "called absent from it. Look for the source in it (misc_list_evidence_dir over the folder) "
                       "or read a file of it" + WAY_ON)
    # The words are no test: an acronym, a folder, no file named at all.
    for reason in ("No Prefetch folder exists for CORP-WS02 in the evidence",
                   "No source for CORP-WS02 exists in the case evidence"):
        assert _absent(root, reason, host="CORP-WS02") == refused


def test_an_image_the_intake_listed_is_no_look_of_the_analysts(case, monkeypatch):  # noqa: F811
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    assert _host_looks(case) == ({}, {})          # the index's own listing names no tool
    refused = _absent(case, "no SRUDB.dat was collected for CORP-WS01, the usage database is not there",
                      host="CORP-WS01")
    assert refused.startswith("'evidence/disk/corp-ws01.raw' (CORP-WS01's evidence) is in this case and no "
                              "successful analyst call named 'evidence/disk/corp-ws01.raw' or a file in it "
                              + NONE_LOOKED)
    assert "Look for the source in it (tsk_fls over its directory) or read a file of it" in refused


def test_a_read_over_the_folder_above_the_host_reaches_no_host(tmp_path):
    root = _hosts(tmp_path)
    _ran("strings_strings_grep", ref="evidence", args={"file_path": "evidence", "pattern": "mstsc"})
    _ran("misc_list_evidence_dir", ref="evidence")
    refused = _absent(root, host="CORP-WS02")
    assert refused and f"no successful analyst call named '{WS02}' or a file in it {NONE_LOOKED}" in refused


@pytest.mark.parametrize("tool, args", [
    ("tsk_tsk_mmls", None),
    ("strings_strings_stat_file", {"file_path": HIVE2}),
])
def test_an_open_or_a_stat_alone_is_named_and_is_no_look(tmp_path, tool, args):
    root = _hosts(tmp_path)
    cid = _ran(tool, ref=HIVE2 if args else WS02, args=args or {"image": WS02})
    name = tool.split("_", 1)[1]
    refused = _absent(root, host="CORP-WS02")
    assert refused.startswith(f"'{WS02}' (CORP-WS02's evidence) was only opened or identified (call {cid}, {name}); "
                              f"no analyst call listed or read a file in it {NONE_LOOKED}, so what it holds is "
                              "unknown"), refused


def test_every_tool_the_refusals_name_is_registered(tmp_path, case, monkeypatch):  # noqa: F811
    from core.coverage_ledger import listed_tool_name
    from tools.tool_capabilities import registered_tool_schemas
    registered = {listed_tool_name(e[0]) for e in registered_tool_schemas()}
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    texts = [_absent(case, "no SRUDB.dat was collected for CORP-WS01, the usage database is not there",
                     host="CORP-WS01")]
    texts.append(_absent(_hosts(tmp_path / "a"), host="CORP-WS02"))
    root = _hosts(tmp_path / "b")
    for tool in ("tsk_tsk_mmls", "strings_strings_stat_file"):
        _ran(tool, ref=HIVE2, args={"file_path": HIVE2})
    texts.append(_absent(root, host="CORP-WS02"))
    import re
    named = {m for t in texts for m in re.findall(r"\b([a-z]+_[a-z_]+)\b", t)}
    assert named == {"misc_list_evidence_dir", "tsk_fls", "tsk_mmls", "source_absent"}, named
    assert named - {"source_absent"} <= registered
    assert "strings_stat_file" in registered


# -- what is a look ------------------------------------------------------------

@pytest.mark.parametrize("tool, ref, args", [
    ("misc_list_evidence_dir", WS02, {"path": WS02}),
    ("registry_registry_query", HIVE2, {"hive_path": HIVE2, "key": "ControlSet001\\Services"}),
])
def test_an_analyst_listing_or_read_of_the_host_licenses_the_absence(tmp_path, tool, ref, args):
    root = _hosts(tmp_path)
    cid = _ran(tool, ref=ref, args=args)
    assert _host_looks(root)[0] == {"corp-ws02": cid}
    assert _absent(root, host="CORP-WS02") is None
    assert _absent(root, host="CORP-WS01")       # one host's look is not another's


def test_a_path_lookup_that_found_no_component_is_a_look(tmp_path):
    root = _hosts(tmp_path)
    elog.log.record_tool_call("<py>:tsk_tsk_resolve_path", False, False, 0, 1, evidence_ref=HIVE2,
                              stderr="[path_not_found] 'Prefetch' not found under Windows",
                              failure_class="gate_refusal")
    assert _absent(root, host="CORP-WS02") is None


@pytest.mark.parametrize("entry", [
    {"source": "coverage"},                        # a lane's parse earns no read credit
    {"intake": True},                              # Atlas's intake read
    {"success": False},                            # a listing that failed
])
def test_calls_that_are_no_analyst_look(tmp_path, entry):
    root = _hosts(tmp_path)
    _ran("misc_list_evidence_dir", ref=WS02, args={"path": WS02}, **entry)
    assert _absent(root, host="CORP-WS02")


def test_an_executor_entry_with_no_tool_is_no_look(tmp_path):
    root = _hosts(tmp_path)
    # A bare program as the command: a call Atlas made itself (a baseline parse).
    elog.log.record_tool_call(f"RECmd -f {root / HIVE2} --csv out", True, False, 0, 0, evidence_ref=HIVE2)
    assert _host_looks(root) == ({}, {})
    assert _absent(root, host="CORP-WS02")


def test_the_hosts_in_scope(tmp_path):
    root = _hosts(tmp_path)
    _ran("misc_list_evidence_dir", ref="evidence/CORP-WS01", args={"path": "evidence/CORP-WS01"})
    # A part with no host: the hosts its reason names, or no check at all.
    assert _absent(root, NO_RDP).startswith(f"'{WS02}' (CORP-WS02's evidence)")
    assert _absent(root, "No RDP logs exist for CORP-WS01 in the case evidence") is None
    assert _absent(root, "No capture of the network traffic was collected for the case") is None
    # Every host of the part: the one not looked into is named.
    refused = _absent(root, "No RDP logs exist in the case evidence", hosts=["CORP-WS01", "CORP-WS02"])
    assert refused.startswith(f"'{WS02}' (CORP-WS02's evidence)")
    # A host with no evidence linked, or whose evidence is gone: nothing to look into.
    assert _absent(root, "No RDP logs exist for CORP-WS09 in the case evidence", host="CORP-WS09") is None
    import shutil
    shutil.rmtree(root / WS02)
    assert _absent(root, host="CORP-WS02") is None


def test_a_part_with_no_host_is_scoped_by_its_own_words(tmp_path):
    """A part split from the brief's questions carries no host field: the
    hosts its text names are in scope beside the ones the reason names."""
    root = _hosts(tmp_path)
    collected = "No RDP or TerminalServices logs were collected in the case"
    q = "Did anyone log on to CORP-WS02 over RDP?"
    # words and reason that name no host: no host check (the ceiling)
    assert _absent(root, collected, text="Was data taken out of the network?") is None
    assert _absent(root, collected, text=q).startswith(f"'{WS02}' (CORP-WS02's evidence) is in this case")
    _ran("misc_list_evidence_dir", ref=WS02, args={"path": WS02})
    assert _absent(root, collected, text=q) is None
    # every host the words name is looked into before the absence stands
    assert _absent(root, collected, text="Did CORP-WS01 connect to CORP-WS02 over RDP?").startswith(
        "'evidence/CORP-WS01' (CORP-WS01's evidence)")


def test_an_alias_is_judged_as_its_host(tmp_path):
    root = _hosts(tmp_path)
    links = json.loads((root / ".atlas" / "evidence_links.json").read_text(encoding="utf-8"))
    links["aliases"] = {"ws02.example.com": "CORP-WS02"}
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(links), encoding="utf-8")
    assert _absent(root, host="ws02.example.com").startswith(f"'{WS02}' (CORP-WS02's evidence)")
    _ran("misc_list_evidence_dir", ref=WS02, args={"path": WS02})
    assert _absent(root, host="ws02.example.com") is None


def test_the_open_walk_agrees_with_the_unopened_refusal(case, monkeypatch):  # noqa: F811
    """The image the intake listed: refused, then a partition table (only
    opened, named), then a listing of its root: the absence stands."""
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": WS01})
    reason = "no SRUDB.dat was collected for CORP-WS01, the usage database is not there"
    assert "no successful analyst call named" in _absent(case, reason, host="CORP-WS01")
    cid = _ran("tsk_tsk_mmls", ref="evidence/disk/corp-ws01.raw", args={"image": "evidence/disk/corp-ws01.raw"})
    opened = _absent(case, reason, host="CORP-WS01")
    assert f"was only opened or identified (call {cid}, tsk_mmls)" in opened
    assert "(tsk_fls over its directory)" in opened
    _looked(case, "corp-ws01.raw")
    assert _absent(case, reason, host="CORP-WS01") is None


# -- examined and unreadable: the cited call reached the part's host ----------

def test_a_read_of_another_host_limits_no_part_of_this_one(tmp_path):
    root = _hosts(tmp_path)
    dc = _ran("registry_registry_query", ref=HIVE1, args={"hive_path": HIVE1, "key": "Run"})
    own = _ran("registry_registry_query", ref=HIVE2, args={"hive_path": HIVE2, "key": "Run"})
    why = "Read the SYSTEM hive of CORP-WS02; it holds no persistence entry"
    refused = _limit(root, "examined", why, [dc], host="CORP-WS02", id="s6")
    assert refused == (f"part s6 is about CORP-WS02, and the cited call {dc} reached CORP-WS01's evidence, not "
                       f"CORP-WS02's ('{WS02}'): a read of another host's evidence limits no part of this one. "
                       "Cite the call that read CORP-WS02's evidence, or read it first.")
    assert _limit(root, "examined", why, [own], host="CORP-WS02") is None
    assert _limit(root, "examined", why, [dc, own], host="CORP-WS02") is None
    # A part with no host: the hosts its reason names, one of them reached
    # (a reason names another host as a value).
    assert _limit(root, "examined", why, [dc])
    assert _limit(root, "examined", "The SYSTEM hive of CORP-WS01 names no service that CORP-WS02 pushed",
                  [dc]) is None
    # ... and the hosts its own words name: the read's host in the part's
    # text, the other host in the reason.
    pushed = "The SYSTEM hive holds no service pushed to CORP-WS02"
    assert _limit(root, "examined", pushed, [dc], text="Did CORP-WS01 push a service to CORP-WS02?") is None
    assert _limit(root, "examined", pushed, [dc], text="Was a service pushed to CORP-WS02?", id="q2") == (
        f"part q2 is about CORP-WS02, and the cited call {dc} reached CORP-WS01's evidence, not CORP-WS02's "
        f"('{WS02}'): a read of another host's evidence limits no part of this one. Cite the call that read "
        "CORP-WS02's evidence, or read it first.")


def test_a_read_over_the_folder_above_the_host_is_placed_on_no_host(tmp_path):
    root = _hosts(tmp_path)
    greps = [_ran("strings_strings_grep", ref="evidence", args={"file_path": "evidence", "pattern": "mstsc"})
             for _ in range(2)]
    why = "A search for mstsc over the evidence of CORP-WS02 found no hit"
    assert _limit(root, "examined", why, greps[:1], host="CORP-WS02", id="s7") == (
        f"part s7 is about CORP-WS02, and the cited call {greps[0]} was pointed at a folder above CORP-WS02's "
        f"evidence ('{WS02}') or named none of it, so it is placed on no host. Cite the call that read "
        "CORP-WS02's evidence, or read it first.")
    assert _limit(root, "examined", why, greps, host="CORP-WS02", id="s7") == (
        f"part s7 is about CORP-WS02, and the cited calls {greps[0]}, {greps[1]} were pointed at a folder above "
        f"CORP-WS02's evidence ('{WS02}') or named none of it, so they are placed on no host. Cite the call "
        "that read CORP-WS02's evidence, or read it first.")


def test_an_unreadable_part_cites_its_own_hosts_failed_read(tmp_path):
    root = _hosts(tmp_path)
    args = {"hive_path": HIVE1, "key": "Run"}
    other = elog.log.record_tool_call("<py>:registry_registry_query", False, False, 0, 1, evidence_ref=HIVE1,
                                      stderr="Invalid magic value", failure_class="tool_error")
    elog.log._entries[-1]["args"] = json.dumps(args)
    own = elog.log.record_tool_call("<py>:registry_registry_query", False, False, 0, 1, evidence_ref=HIVE2,
                                    stderr="Invalid magic value", failure_class="tool_error")
    elog.log._entries[-1]["args"] = json.dumps({**args, "hive_path": HIVE2})
    why = "the SYSTEM hive of CORP-WS02 does not parse, its header is damaged"
    refused = _limit(root, "unreadable", why, [other], host="CORP-WS02")
    assert refused and refused.startswith("the part is about CORP-WS02, and the cited call") and \
        "Cite the call that failed to read CORP-WS02's evidence" in refused
    assert _limit(root, "unreadable", why, [own], host="CORP-WS02") is None


def test_a_zero_hit_search_over_a_merged_export_reaches_its_hosts_for_examined_only(case, monkeypatch):  # noqa: F811
    from tests.core.test_export_profile import _setup
    rel = _setup(case, monkeypatch)
    cid = _ran("table_table_grep", ref=rel, args={"path": rel, "pattern": "jane.doe"},
               result_meta={"matched_rows": 0, "returned_rows": 0})
    _looked(case, "corp-ws01.raw")
    # The export holds CORP-SRV02's rows, but its image no call looked into.
    assert _absent(case, "no web server log of jane.doe exists on CORP-SRV02 in the evidence",
                   host="CORP-SRV02").startswith("'evidence/disk/corp-srv02.raw' (CORP-SRV02's evidence)")
    assert _limit(case, "examined", "the timeline.csv export holds no row of jane.doe in the window", [cid],
                  host="CORP-SRV02") is None


# -- the callers ---------------------------------------------------------------

def _per_host_task(root):
    from core.investigation_tasks import reconcile_case_md
    reconcile_case_md(root, persist=True)
    task = load_tasks(root)["tasks"][0]
    return task["id"], {p["host"]: p["id"] for p in task["parts"]
                        if p.get("kind") == "standard" and p.get("text", "").startswith("persistence on ")}


def test_one_call_limits_only_the_parts_of_hosts_looked_into(tmp_path):
    root = _hosts(tmp_path, ("CORP-WS01", "CORP-WS02", "CORP-WS03"))
    tid, pid = _per_host_task(root)
    _ran("misc_list_evidence_dir", ref="evidence/CORP-WS01", args={"path": "evidence/CORP-WS01"})
    res = update_task(root, tid, parts={pid[h]: {"limitation": {
        "basis": "source_absent", "reason": f"No Run key or service of an intruder exists on {h}"}}
        for h in ("CORP-WS01", "CORP-WS02", "CORP-WS03")})
    task = next(t for t in load_tasks(root)["tasks"] if t["id"] == tid)
    status = {p["host"]: p["status"] for p in task["parts"] if p["id"] in pid.values()}
    assert status == {"CORP-WS01": "limited", "CORP-WS02": "open", "CORP-WS03": "open"}
    text = json.dumps(res)
    assert "'evidence/CORP-WS02' (CORP-WS02's evidence)" in text and "'evidence/CORP-WS03' (CORP-WS03" in text


def test_recheck_reopens_an_absence_and_a_cross_host_examined_limit(tmp_path):
    """A stored analyst limit (a frontier item's examined one too) is judged
    again by the same door."""
    from core import request_parts as rp
    root = _hosts(tmp_path, ("CORP-WS01", "CORP-WS02", "CORP-WS03"))
    tid, pid = _per_host_task(root)
    dc = _ran("registry_registry_query", ref=HIVE1, args={"hive_path": HIVE1, "key": "Run"})
    path = root / ".atlas" / "investigation_tasks.json"
    why = "Read the SYSTEM hive of CORP-WS02; it holds no persistence entry"

    def store(cited):
        doc = json.loads(path.read_text(encoding="utf-8"))
        for p in next(t for t in doc["tasks"] if t["id"] == tid)["parts"]:
            if p["id"] == pid["CORP-WS02"]:
                rp.limit(p, "examined", why, [cited])
            if p["id"] == pid["CORP-WS03"]:
                rp.limit(p, "source_absent", "No Run key of an intruder exists on CORP-WS03 in the evidence", [])
        path.write_text(json.dumps(doc), encoding="utf-8")

    store(dc)
    assert recheck_limitations(root)[0] == {tid: [pid["CORP-WS02"], pid["CORP-WS03"]]}
    # Read and looked into: the same limits stand.
    store(_ran("registry_registry_query", ref=HIVE2, args={"hive_path": HIVE2, "key": "Run"}))
    _ran("misc_list_evidence_dir", ref="evidence/CORP-WS03", args={"path": "evidence/CORP-WS03"})
    assert recheck_limitations(root)[0] == {}


def test_a_frontier_examined_limit_off_its_host_is_kept_as_an_observation(tmp_path):
    """agent.frontier.SubmitApplier._view writes a view row's examined limit
    through update_task: refused for a read of another host, the item keeps
    what it saw as an observation with the refusal's note, nothing raised;
    on its own host's read the limit is stored."""
    from types import SimpleNamespace

    from agent.frontier import SubmitApplier
    root = _hosts(tmp_path)
    tid, pid = _per_host_task(root)
    part = pid["CORP-WS02"]

    class _Map:
        def __init__(self):
            self.obs = []

        def views(self, open_only=False):
            return [{"view_id": 3, "task_id": tid, "part_id": part, "spec": {},
                     "rows": [{"row_key": "CORP-WS02", "status": "open"}]}]

        def add_observation(self, text, *_a):
            self.obs.append(text)
            return {"ok": True, "entity_id": len(self.obs)}

    def applier(m):
        item = {"task_ids": [tid], "source_ref": {"kind": "view_row", "view_id": 3, "row_key": "CORP-WS02"}}
        return SubmitApplier(SimpleNamespace(), str(root), m, item, "view_row_opened")

    why = "the Run key rows of the hive hold no start of an intruder's binary"
    dc = _ran("registry_registry_query", ref=HIVE1, args={"hive_path": HIVE1, "key": "Run"})
    m = _Map()
    ap = applier(m)
    ap._view(None, {"call_ids": [dc], "why": why})
    assert ap.out["observations"] == 1 and m.obs and why in m.obs[0]
    assert any("is about CORP-WS02" in n and f"call {dc} reached CORP-WS01's evidence" in n
               for n in ap.out["notes"]), ap.out["notes"]
    stored = next(p for p in load_tasks(root)["tasks"][0]["parts"] if p["id"] == part)
    assert stored["status"] == "open"
    own = _ran("registry_registry_query", ref=HIVE2, args={"hive_path": HIVE2, "key": "Run"})
    m = _Map()
    ap = applier(m)
    ap._view(None, {"call_ids": [own], "why": why})
    stored = next(p for p in load_tasks(root)["tasks"][0]["parts"] if p["id"] == part)
    assert stored["status"] == "limited" and not m.obs and ("limitation", tid, part) in ap.effects


def test_the_looks_over_a_long_trace(tmp_path):
    """One pass over a 5000-call trace (measured, no cap): the time goes to
    the build record."""
    root = _hosts(tmp_path)
    calls = [{"type": "tool_call", "call_id": i, "cmd": "<py>:misc_list_evidence_dir", "success": True,
              "args": json.dumps({"path": f"evidence/CORP-WS0{1 + i % 2}", "n": i}), "ts": "2031-03-05T09:00:00Z"}
             for i in range(1, 5001)]
    started = time.monotonic()
    looks, _opens = _host_looks(root, calls)
    took = time.monotonic() - started
    assert looks == {"corp-ws02": 1, "corp-ws01": 2}
    print(f"_host_looks over 5000 calls: {took:.2f} s")

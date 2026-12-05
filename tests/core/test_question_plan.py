"""The work order's sources: the anchors from the
brief's narrative, the plan's validation, the source behind a claim's rows,
absence contradictions as items, the director's vocabulary-free parse and
the order block in the director's input. Invented fixtures only (CORP-WS04,
CORP-HUB01, CORP-SRV02, jane.doe, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest

from core import question_plan as Q
from core import work_order as W
from core.execution_log import ExecutionLog

BRIEF = """# Case: CASE-A

## Context
The first host CORP-WS04 was compromised before 2031-03-16; the hub was reached between 03/16/2031 and March 18, 2031.
An admin workstation (the word console is not a host) is out of scope.

## What you already know
- account corp\\jdoe used the tool upd.exe
- traffic to 203.0.113.9

## Evidence Links
| Host | Path |
|---|---|
| CORP-WS04 | evidence/corp-ws04.raw |
| CORP-SRV02 | evidence/corp-srv02.raw |
"""


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text(BRIEF, encoding="utf-8")
    for name in ("corp-ws04.raw", "corp-srv02.raw"):
        (root / "evidence" / name).write_bytes(b"\0")
    (root / "evidence" / "corp-ws04_timeline.csv").write_text("date,time,desc\n", encoding="utf-8")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"links": [
        {"label": "CORP-WS04", "path": "evidence/corp-ws04.raw"},
        {"label": "CORP-SRV02", "path": "evidence/corp-srv02.raw"}]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return root, log


def test_narrative_sections_leave_out_the_inventories():
    from core.case_knowledge import narrative_sections
    heads = [h for h, _b in narrative_sections(BRIEF)]
    assert "Context" in heads and "Evidence Links" not in heads


def test_anchors_name_the_narratives_hosts_the_briefs_indicators_and_dated_sentences(case):
    root, _log = case
    block = Q.question_anchors(str(root), {"id": "task-0001", "text": "Which account ran upd.exe?"})
    assert "- hosts the question names: none" in block
    assert "- hosts the brief names: CORP-WS04" in block and "CORP-SRV02" not in block
    assert "jdoe" in block and "203.0.113.9" in block
    assert 'dated sentence (brief, Context): "The first host CORP-WS04 was compromised before 2031-03-16;' in block
    assert block.count("dated sentence") == 1          # one sentence carries all three dates


def test_a_graded_case_gets_hosts_and_dated_sentences_and_no_indicator(case):
    root, _log = case
    with patch("core.case_knowledge._graded", return_value=True):
        block = Q.question_anchors(str(root), {"id": "task-0001", "text": "q"})
    assert "203.0.113.9" not in block and "CORP-WS04" in block and "dated sentence" in block


def test_the_plan_reply_is_validated_and_a_case_file_preferred(case):
    root, log = case
    reply = ("Here is the plan:\n" + json.dumps({"reads": [
        {"host": "CORP-WS04", "source": "C/Windows/Prefetch", "tool": "ez.pecmd", "why": "execution"},
        {"host": "CORP-NOPE", "source": "x.txt", "tool": "ez.pecmd", "why": "unknown host"},
        {"host": "CORP-WS04", "source": "evidence/corp-ws04_timeline.csv", "tool": "table.table_grep",
         "pattern": "", "why": "no pattern"},
        {"host": "CORP-WS04", "source": "corp-ws04_timeline.csv", "tool": "table.table_grep",
         "pattern": "upd.exe", "why": "the timeline"},
        {"host": "CORP-WS04", "source": "x", "tool": "nope.tool", "why": "unknown tool"},
        {"host": "CORP-WS04", "source": "C/Users", "tool": "ez.pecmd", "why": "sixth"}]}) + "\nDone.")
    tools = [("ez.pecmd", "Prefetch"), ("table.table_grep", "search tables")]
    with patch("tools.reasoning._ask", return_value={"conclusion": reply, "_atlas_call_id": 7}):
        r = Q.plan_question(log, str(root), {"id": "task-0001", "text": "q"}, tools)
    assert r["reads"] == 6 and r["invalid"] == 3 and len(r["items"]) == 2
    # each refused read keeps why: the run's record says what was wrong with it
    assert [(x["host"], x["tool"]) for x in r["refused"]] == [
        ("CORP-NOPE", "ez.pecmd"), ("CORP-WS04", "table.table_grep"), ("CORP-WS04", "nope.tool")]
    # The refusal names the case's hosts: the planner corrects instead of guessing.
    assert r["refused"][0]["why"] == "host CORP-NOPE is not a host of this case; its hosts: CORP-WS04, CORP-SRV02"
    assert r["refused"][1]["why"] == "a search needs a pattern"
    pre, grep = r["items"]
    assert pre["target"]["path"] == "evidence/corp-ws04.raw" and pre["target"]["inner_path"] == "C/Windows/Prefetch"
    assert grep["target"]["path"] == "evidence/corp-ws04_timeline.csv" and grep["target"]["pattern"] == "upd.exe"
    assert all(i["origin"] == "plan" and i["status"] == "due" for i in r["items"])
    with patch("tools.reasoning._ask", return_value={"conclusion": "I cannot plan this."}):
        r = Q.plan_question(log, str(root), {"id": "task-0002", "text": "q"}, tools)
    assert r["empty"] is True and r["reason"] == "the plan reply held no read"


def test_a_plan_cut_twice_is_an_empty_plan_with_its_reason(case):
    """A length-cut plan reply is asked again one level lower (the
    one-answer allowance in tools.reasoning._ask); a second cut leaves the
    question without a plan, and says why."""
    root, log = case
    cut = {"success": False, "conclusion": "", "gate": "reply_length_cut", "length_cuts": 2,
           "error": "the reply ran past the one-answer allowance twice"}
    with patch("tools.reasoning._ask", return_value=cut):
        r = Q.plan_question(log, str(root), {"id": "task-0003", "text": "q"}, [("ez.pecmd", "Prefetch")])
    assert r["empty"] and "cut at the one-answer allowance twice" in r["reason"]


def test_a_single_image_case_without_host_labels_validates_by_source(case):
    root, log = case
    (root / ".atlas" / "evidence_links.json").unlink()
    (root / "evidence" / "corp-srv02.raw").unlink()
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    v = Q.validate_read(str(root), {"host": "", "source": "C/Users/jane.doe/NTUSER.DAT", "tool": "ez.pecmd"},
                        {"ez.pecmd"})
    assert v and v["target"]["host"] == "" and v["target"]["path"] == "evidence/corp-ws04.raw"


def _table_call(root, log, pattern, rows):
    spill = root / "analysis" / f"spill_{len(log._entries)}.json"
    spill.write_text(json.dumps({"success": True, "hits": rows}), encoding="utf-8")
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="{}",
                               stdout_file=str(spill))
    log.annotate_tool_call(cid, args=json.dumps({"path": "evidence/corp-ws04_timeline.csv", "pattern": pattern}))
    return cid


def _claim(root, cid, statement, call):
    graph = root / ".atlas" / "claim_graph.json"
    data = json.loads(graph.read_text()) if graph.is_file() else {"nodes": {}, "edges": []}
    data["nodes"][cid] = {"id": cid, "kind": "claim", "status": "new", "statement": statement,
                          "input_call_ids": [call], "host": "CORP-WS04"}
    graph.write_text(json.dumps(data), encoding="utf-8")


def test_the_source_behind_a_claims_rows_becomes_one_item_per_file(case, monkeypatch):
    monkeypatch.setenv("ATLAS_SOURCE_IN_CASE", "0")   # every row source as a hint
    root, log = case
    call = _table_call(root, log, r"https://updates\.example\.net/x|upd\.exe", [
        {"host": "CORP-WS04", "desc": "visit https://updates.example.net/x",
         "filename": "OS:/C/Users/jdoe/AppData/Local/Browser/History"},
        {"host": "CORP-WS04", "desc": "upd.exe started",
         "filename": "OS:/C/Windows/System32/winevt/Logs/Security.evtx"},
        {"host": "CORP-WS04", "desc": "file entry", "filename": "OS:/C/Tools/upd.exe"},
        {"host": "CORP-WS04", "desc": "folder", "filename": "OS:/C/Tools/updates.example.net/"}])
    _claim(root, "C0031", "CORP-WS04 visited https://updates.example.net/x and ran upd.exe", call)
    task = {"id": "task-0001", "related_claim_ids": ["C0031"]}
    made = Q.source_items_for_question(log, str(root), task)
    hints = sorted(i["target"]["source_hint"] for i in made)
    assert hints == ["OS:/C/Tools/upd.exe", "OS:/C/Users/jdoe/AppData/Local/Browser/History",
                     "OS:/C/Windows/System32/winevt/Logs/Security.evtx"]
    assert all(i["origin"] == "source" and i["target"]["host"] == "CORP-WS04" for i in made)
    assert "rows behind C0031 were parsed from" in made[0]["why"]
    assert len(Q.source_items_for_question(log, str(root), task)) == 3
    assert len(log.work_items()) == 3


def test_the_identifier_must_be_what_the_cited_call_searched_for(case):
    root, log = case
    call = _table_call(root, log, r"jane\.doe", [
        {"user": "jane.doe", "desc": "203.0.113.9 contacted", "filename": "OS:/C/Logs/proxy.log"}])
    _claim(root, "C0040", "The workstation contacted 203.0.113.9", call)
    assert Q.source_items_for_question(log, str(root), {"id": "task-0001", "related_claim_ids": ["C0040"]}) == []
    _claim(root, "C0041", "Activity on 2031-03-16 only", call)
    assert Q.source_items_for_question(log, str(root), {"id": "task-0001", "related_claim_ids": ["C0041"]}) == []


def test_absence_contradictions_become_items_on_the_claims_host(case):
    root, log = case
    clash = {"claim_id": "C0050", "artifact": "Security.evtx", "size": 100, "indexed_by": "mft",
             "statement": "no Security.evtx", "host": "CORP-WS04", "claim_host": "CORP-WS04",
             "path": "evidence/corp-ws04.raw"}
    hostless = {**clash, "claim_id": "C0051", "claim_host": "", "host": "", "path": ""}
    with patch("core.artifact_value.contradicted_absence_claims", return_value=[clash, hostless]):
        a, b = Q.absence_items(log, str(root))
    assert a["status"] == "due" and a["target"]["host"] == "CORP-WS04" and a["origin"] == "absence"
    assert b["status"] == "proposed" and b["target"]["source_hint"] == "Security.evtx"
    from core.artifact_value import format_value_nudge
    assert "C0050" in format_value_nudge([], [clash])


def test_the_directors_entries_parse_without_artefact_names(case):
    root, _log = case
    data = {"directives": {"priority_tools": [
        "ez.pecmd | CORP-WS04 C/Windows/Prefetch",
        "vol.pslist CORP-WS04 the beacon",
        "ez.pecmd C/Windows/Prefetch on an unnamed machine",
        "claim.snapshot CORP-WS04"]}}
    refused: list[str] = []
    out = W.parse_director_entries(data, str(root), refused)
    # A host alone and a path on no host leave no target a call can reach:
    # no item (it would never close), the entry reported instead.
    assert [o["status"] for o in out] == ["due"]
    assert out[0]["target"] == {"host": "CORP-WS04", "inner_path": "C/Windows/Prefetch",
                                "path": "evidence/corp-ws04.raw"}
    # A path on no host of a two-image case is refused naming the images.
    assert refused[0] == f"vol.pslist: {W.NOT_TRACKED}"
    assert refused[1].startswith("ez.pecmd: 'C/Windows/Prefetch' names no image of the case (images: ")
    assert "evidence/corp-ws04.raw" in refused[1] and "evidence/corp-srv02.raw" in refused[1]
    assert "not tracked as work" in W.NOT_TRACKED


def test_a_director_entry_naming_the_image_then_the_file_keeps_both(case):
    """The probe's shape: the director names the image, then the path
    inside it, as dict fields or in one line, or writes the handle."""
    root, _log = case
    want = {"host": "CORP-WS04", "path": "evidence/corp-ws04.raw",
            "inner_path": "C/Windows/System32/winevt/Logs/Security.evtx"}
    data = {"directives": {"priority_tools": [
        {"tool": "ez.evtxecmd", "host": "CORP-WS04", "image": "evidence/corp-ws04.raw",
         "path": "C/Windows/System32/winevt/Logs/Security.evtx", "why": "logons after 2031-03-16"},
        "ez.evtxecmd on CORP-WS04: evidence/corp-ws04.raw C/Windows/System32/winevt/Logs/Security.evtx",
        "ez.evtxecmd evidence/corp-ws04.raw::C/Windows/System32/winevt/Logs/Security.evtx"]}}
    out = W.parse_director_entries(data, str(root))
    assert [o["target"] for o in out] == [want, want, want] and all(o["status"] == "due" for o in out)
    from core.contents_index import image_handles_on
    if image_handles_on():
        assert W.ready_call({"tool": "ez_evtxecmd", "target": want}, ["file_path"]) == (
            'ez_evtxecmd(file_path="evidence/corp-ws04.raw::C/Windows/System32/winevt/Logs/Security.evtx")')


def test_a_host_label_in_a_handle_never_becomes_the_items_path(case, monkeypatch):
    """Without a contents index the handle's image part may be a host
    label: the item gets that host and its image, and the label is never
    taken for a path."""
    root, _log = case
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "0")
    data = {"priority_tools": ["ez.evtxecmd CORP-WS04::C/Windows/System32/winevt/Logs/Security.evtx"]}
    (o,) = W.parse_director_entries(data, str(root))
    assert o["target"] == {"host": "CORP-WS04", "path": "evidence/corp-ws04.raw",
                           "inner_path": "C/Windows/System32/winevt/Logs/Security.evtx"}
    # A label that is no host of the case and no image leaves a path inside
    # nothing: no item, the entry reported with the images it could name.
    data = {"priority_tools": ["ez.evtxecmd CORP-NONE::C/Windows/System32/winevt/Logs/Security.evtx"]}
    refused: list[str] = []
    assert W.parse_director_entries(data, str(root), refused) == []
    assert len(refused) == 1 and refused[0].startswith("ez.evtxecmd: ") and "names no image of the case" in refused[0]


def test_a_director_entry_matching_a_proposal_adopts_it(case):
    root, log = case
    prop = log.add_work_item("index", [], "ez_pecmd", {"host": "CORP-WS04", "path": "evidence/corp-ws04.raw",
                                                        "inner_path": "C/Windows/Prefetch"}, "x", status="proposed")
    e = W.parse_director_entries({"priority_tools": ["ez.pecmd | CORP-WS04 C/Windows/Prefetch"]}, str(root))[0]
    got = log.add_work_item("director", [], e["tool"], e["target"], e["why"], status=e["status"])
    assert got is prop and prop["status"] == "due"


def test_the_order_block_reaches_the_director_and_its_digest(case):
    root, log = case
    import tools.dair as D
    with patch.object(D, "_case_root", return_value=str(root)):
        before = D._gaps_digest()["work_items"]
        log.add_work_item("plan", ["task-0001"], "ez_pecmd",
                          {"path": "evidence/corp-ws04.raw", "inner_path": "C/Windows/Prefetch"}, "x")
        log.add_work_item("series", [], "", None, "3 of 40 logs read", status="proposed")
        block = D._gaps_block()
        after = D._gaps_digest()["work_items"]
    # A series with no folder on record names no target (a promote by id is refused).
    assert "WORK ORDER (due" in block and "PROPOSED" in block and "series (no target): 3 of 40 logs read" in block
    assert before != after


def test_tools_writing_the_runs_own_output_are_never_readers(monkeypatch):
    """The run's own outputs (report writers, the case document, the
    indicator and ATT&CK exports, the trace export) are never readers; the
    evidence format converters read evidence and are."""
    for t in ("misc.write_final_report", "misc.write_projected_final_report", "misc_write_case_document",
              "export.export_iocs", "export_export_navigator", "accuracy_accuracy_export_report",
              "misc_export_execution_log"):
        assert not W.is_reading_tool(t), t
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())   # availability is not this test's subject
    readers = {t for t, _w in Q.reading_tools()}
    assert not {"misc.write_final_report", "misc.write_projected_final_report"} & readers
    for t in ("ese.esedb_export", "evt.evt_export", "misc.pff_export", "plaso.export_csv"):
        assert W.is_reading_tool(t), t
        assert t in readers, t
    # A tool writing a filtered copy of a capture reads the capture (evidence).
    assert W.is_reading_tool("net_tcpdump_write_filtered")
    # A VMDK flattened to raw is a conversion the coverage ledger does not
    # count as a content read (core.coverage_ledger.reads_content); the
    # own-output rule leaves it alone either way.
    assert not W._OWN_OUTPUT_RE.search(W.listed("img.vmdk_export_raw"))
    assert W.is_reading_tool("ez.evtxecmd")


def test_a_value_lookup_is_no_reader_and_its_planned_read_names_the_call(case, monkeypatch):
    """A look-up of a value (an enrichment service, the threat-context
    sweep) reads no file of the case,
    so it is no reading tool and a read by it is refused, also on a host
    with no listing indexed (where an inner path stands unchecked); the
    refusal gives the call with the value and the director's channel."""
    root, _log = case
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    for t in ("enrich.whois_lookup", "enrich_enrich_oui_lookup", "enrich.vt_lookup_domain", "search.intel_sweep"):
        assert W.is_value_lookup(t) and not W.is_reading_tool(t), t
    assert not W.is_value_lookup("ez.recmd_hive") and W.is_reading_tool("ez.recmd_hive")
    names = {t for t, _w in Q.reading_tools()}
    assert names and not any(W.is_value_lookup(t) for t in names)
    for tool, value, call in (("enrich.whois_lookup", "update-cdn.example.com",
                               'enrich.whois_lookup(domain="update-cdn.example.com")'),
                              ("enrich.oui_lookup", "00:00:5E:00:53:01",
                               'enrich.oui_lookup(mac_or_oui="00:00:5E:00:53:01")')):
        reads, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": value, "tool": tool}, names)
        assert reads == [], reads
        assert "reads no file of the case" in why and call in why and "directives.priority_tools" in why, why
    # A file path as the source is refused alike: the tool, not the target, decides.
    reads, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": "Users/jane.doe/NTUSER.DAT",
                                           "tool": "enrich.whois_lookup"}, names)
    assert reads == [] and "looks up a value" in why
    # The plan check reads the registered schema (a four-field registry entry).
    assert "domain" in (Q._input_schema("enrich.whois_lookup") or {}).get("properties", {})


def test_a_tool_with_no_input_a_target_reaches_is_not_offered_and_is_told_why(case, monkeypatch):
    """A tool with no string parameter can never close an item, so the
    planner is not offered it; a plan that names one, or a look-up that
    takes no value, is told it takes no input; a look-up the availability
    marks name is told it is unavailable, never sent to priority_tools."""
    root, _log = case
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())
    names = {t for t, _w in Q.reading_tools()}
    no_input = ("crypto.algorithms_supported", "steg.steg_status", "live.live_hosts", "attribution.attribute_actors")
    assert names and not names & set(no_input), names & set(no_input)
    for tool in (*no_input, "enrich.enrichment_status"):
        reads, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": "Users/jane.doe/NTUSER.DAT",
                                               "tool": tool}, names)
        assert reads == [] and "takes no input that can name a file" in why, (tool, why)
    _r, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": "intel-0003", "tool": "search.intel_sweep"},
                            names)
    assert "looks up a value" in why and "outside source" not in why, why
    monkeypatch.setattr("tools.tool_capabilities.unavailable_tools",
                        lambda: {"enrich.whois_lookup": "its service key is not set"})
    _r, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": "update-cdn.example.com",
                                        "tool": "enrich.whois_lookup"}, names)
    assert "unavailable in this run (its service key is not set)" in why and "priority_tools" not in why, why


def _mount_plan(root, images):
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / p), "media_role": "disk", "action": "plan_only", "image_type": "raw_or_container"}
        for p in images]}), encoding="utf-8")


def test_a_handle_source_is_split_into_image_and_inner_path(case):
    root, log = case
    _mount_plan(root, ["evidence/corp-ws04.raw", "evidence/corp-srv02.raw"])
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS04", "path": "evidence/corp-ws04.raw"},
        {"label": "CORP-SRV02", "path": "evidence/corp-srv02.raw"}]}), encoding="utf-8")
    v, why = Q.check_read(str(root), {"host": "", "source": "evidence/corp-ws04.raw::Windows/Prefetch/UPD.EXE-1.pf",
                                      "tool": "ez.pecmd"}, {"ez.pecmd"})
    assert v, why
    assert v["target"]["path"] == "evidence/corp-ws04.raw"
    assert v["target"]["inner_path"] == "Windows/Prefetch/UPD.EXE-1.pf" and v["target"]["host"] == "CORP-WS04"


def test_a_host_finds_its_image_through_the_evidence_links(case):
    root, log = case
    (root / "evidence" / "img-0001.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS04", "path": "evidence/img-0001.raw"},
        {"label": "CORP-SRV02", "path": "evidence/corp-srv02.raw"}]}), encoding="utf-8")
    (root / "CASE.md").write_text(BRIEF.split("## Evidence Links")[0], encoding="utf-8")
    (root / "evidence" / "corp-ws04.raw").unlink()
    for cached in (root / ".atlas").glob("evidence_*profile*.json"):
        cached.unlink()                      # the inventory is read again with the new image
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    assert W._host_image(str(root), "CORP-WS04") == "evidence/img-0001.raw"


def test_a_failed_line_names_the_call_and_a_blocker_read_its_origin(case, monkeypatch):
    root, log = case
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    item = log.add_work_item("plan", ["task-0001"], "table_table_grep",
                             {"path": "evidence/corp-ws04_timeline.csv", "pattern": "upd.exe"}, "x")
    item.update(status="failed", basis_call_id=77, outcome="unreadable")
    assert "by call 77 (unreadable)" in W.work_order_for_director(log, str(root))
    log.add_work_item("blocker", ["task-0001"], "", {}, "the pre-report check names this question",
                      status="proposed")
    from core.answer_synthesis import _reads_block
    lines = [r["text"] for r in _reads_block({"id": "task-0001"}, root)]
    assert any(t.startswith("blocker the pre-report check names this question: proposed") for t in lines)


# ── a hostless image's reads are checked against its own listing ─────────

def _hostless(root):
    """CASE-A as one image no evidence link ties to a host."""
    (root / ".atlas" / "evidence_links.json").unlink()
    (root / "evidence" / "corp-srv02.raw").unlink()
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)


def _listing(root, image, paths):
    from core import contents_index as ci
    con = ci._connect(root, create=True)
    ci._insert_entries(con, "", image, [{"path": p, "name": p.rsplit("/", 1)[-1], "size": 10} for p in paths],
                       "image")
    con.commit()
    con.close()


def test_a_hostless_image_read_stands_before_its_listing_exists(case):
    root, _log = case
    _hostless(root)
    _listing(root, "evidence/other.raw", ["notes.txt"])      # an index, but no row of this image
    reads, why = Q.check_reads(str(root), {"host": "", "source": "Windows/System32/config/SYSTEM",
                                           "tool": "ez.recmd_hive"}, {"ez.recmd_hive"})
    assert why == "" and reads[0]["target"]["inner_path"] == "Windows/System32/config/SYSTEM"


def test_a_hostless_image_read_its_listing_lacks_is_refused_naming_the_image(case):
    root, _log = case
    _hostless(root)
    _listing(root, "evidence/corp-ws04.raw", ["notes.txt", "$FAT1"])
    reads, why = Q.check_reads(str(root), {"host": "", "source": "Windows/System32/config/SYSTEM",
                                           "tool": "ez.recmd_hive"}, {"ez.recmd_hive"})
    assert reads == [] and "listing of evidence/corp-ws04.raw" in why
    reads, why = Q.check_reads(str(root), {"host": "", "source": "notes.txt", "tool": "strings.read_text"},
                               {"strings.read_text"})
    assert why == "" and reads[0]["target"]["path"] == "evidence/corp-ws04.raw"


def test_a_director_entry_naming_a_file_its_hostless_image_lacks_is_no_item(case):
    root, _log = case
    _hostless(root)
    _listing(root, "evidence/corp-ws04.raw", ["notes.txt"])
    data = {"directives": {"priority_tools": [
        "ez.recmd_hive evidence/corp-ws04.raw Windows/System32/config/SYSTEM",
        "strings.read_text evidence/corp-ws04.raw notes.txt"]}}
    out = W.parse_director_entries(data, str(root))
    assert [o["target"].get("inner_path") for o in out] == ["notes.txt"]


# ── a planned read's tool must take an input a target can reach ─────────

@pytest.mark.parametrize("params, stands", [
    ({"properties": {"pcap_file": {"type": "string"}, "limit": {"type": "integer"}}}, True),
    ({"properties": {"pattern": {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}}},
     True),
    ({"properties": {}}, False),
    ({"properties": {"count": {"type": "integer"}}}, False),
])
def test_a_planned_reads_tool_needs_a_string_parameter(case, monkeypatch, params, stands):
    root, _log = case
    monkeypatch.setattr(Q, "_input_schema", lambda tool: params)
    reads, why = Q.check_reads(str(root), {"host": "CORP-WS04", "source": "evidence/corp-ws04_timeline.csv",
                                           "tool": "net.capture_reader"}, {"net.capture_reader"})
    assert bool(reads) is stands
    assert stands or "takes no input that can name a file" in why


def test_a_tool_the_registry_does_not_know_is_not_refused_for_its_schema():
    assert W.takes_target(None) is True
    assert W.takes_target({"properties": {"files": {"type": "array", "items": {"type": "string"}}}}) is True


def test_a_planned_read_naming_the_image_after_its_path_is_that_image_and_volume(case):
    """A planned source that holds a case image beside a path in it, in the
    form a planner rewrites a handle into ("<path> (<image>@<offset>)"), is
    that image, its volume and the path; the host is named by the image's
    file name as well as by its label."""
    root, _log = case
    src = "Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent (evidence/corp-ws04.raw@2048)"
    reads, why = Q.check_reads(str(root), {"host": "corp-ws04.raw", "source": src, "tool": "ez.lecmd",
                                            "pattern": "*.lnk"}, {"ez.lecmd"})
    assert reads, why
    t = reads[0]["target"]
    assert t["host"] == "CORP-WS04" and t["path"] == "evidence/corp-ws04.raw"
    assert t["inner_path"] == "Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent"
    assert t["handle"] == "evidence/corp-ws04.raw@2048::Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent"


def test_a_one_host_case_takes_its_host_for_a_hostless_read_and_entry(tmp_path, monkeypatch):
    """With one host, a planned read or a director entry that names none is
    that host's (the evidence folders give it when the brief names none)."""
    root = tmp_path / "CASE-B"
    for sub in ("analysis", "evidence/CORP-WS05", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("# Case: CASE-B\n\n**Case ID:** CASE-B\n", encoding="utf-8")
    (root / "evidence" / "CORP-WS05" / "corp-ws05.raw").write_bytes(b"\0")
    from core.coverage_ledger import build_coverage_ledger
    from core.evidence_links import sync_evidence_links
    sync_evidence_links(root, persist=True)
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure("CASE-B", str(root / "analysis" / "CASE-B_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    v = Q.validate_read(str(root), {"host": "", "source": "C/Users/jane.doe/NTUSER.DAT", "tool": "ez.pecmd"},
                        {"ez.pecmd"})
    assert v and v["target"]["host"] == "CORP-WS05" and v["target"]["path"] == "evidence/CORP-WS05/corp-ws05.raw"
    (o,) = W.parse_director_entries({"priority_tools": ["ez.pecmd C/Windows/Prefetch"]}, str(root))
    assert o["status"] == "due" and o["target"]["host"] == "CORP-WS05"
    assert o["target"]["path"] == "evidence/CORP-WS05/corp-ws05.raw" and o["target"]["inner_path"] == "C/Windows/Prefetch"


_VMDK_DESCRIPTOR = b"# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicFlat\"\n"


def _image_case(root, monkeypatch, files, links, plan):
    """A case of invented images under ``root`` (its name is the case id).
    ``files``: case paths, or (path, bytes); a .vmdk that is no -flat extent
    gets a descriptor head, any other file zero bytes. ``links``: (label,
    path) entries, None for no links file. ``plan``: (path, extra plan
    fields) per listed disk image, "build" for build_mount_plan over the
    files, None for no access plan."""
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text(f"# Case: {root.name}\n\n## Context\nsynthetic\n", encoding="utf-8")
    for f in files:
        rel, data = f if isinstance(f, tuple) else (f, None)
        if data is None:
            data = _VMDK_DESCRIPTOR if rel.endswith(".vmdk") and "-flat" not in rel else b"\0" * 512
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    if links is not None:
        (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
            {"label": h, "path": p} for h, p in links]}), encoding="utf-8")
    if plan == "build":
        from core.mount_plan import build_mount_plan
        build_mount_plan(root, auto_mount=False)
    elif plan is not None:
        (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
            {"path": str(root / rel), "media_role": "disk", "image_type": "raw_or_container", **extra}
            for rel, extra in plan]}), encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure(root.name, str(root / "analysis" / f"{root.name}_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return root


def _bare_read(root, host):
    return Q.check_read(str(root), {"host": host, "source": "Windows/Prefetch", "tool": "ez.pecmd"}, {"ez.pecmd"})


def _runs(root, path):
    """Whether the handle the target becomes (work_order._item_handle's
    form) names an image of the case, resolve's first step."""
    from core import contents_index as ci
    return ci.names_case_image(str(root), f"{path}::Windows/Prefetch")


def test_a_multi_file_image_is_targeted_by_the_file_the_index_lists(tmp_path, monkeypatch):
    """A bare inner path targets the file an image handle resolves to (the
    access plan's listed image): a part the plan reads through its head and
    an earlier state read through its top are no second image of the host,
    so the read stands on the head or the top instead of being refused as
    naming two images."""
    head, part = "evidence/ws04/img-0001.vmdk", "evidence/ws04/img-0001-flat.vmdk"
    plan = [(head, {"action": "plan_only"}), (part, {"action": "skip", "reason": "part of " + head}),
            ("evidence/srv02/img-0002.raw", {"action": "plan_only"})]
    root = _image_case(tmp_path / "CASE-B", monkeypatch, [p for p, _e in plan],
                       [("CORP-WS04", "evidence/ws04"), ("CORP-SRV02", "evidence/srv02")], plan)
    assert sorted(W._disk_images_of(str(root))) == ["evidence/srv02/img-0002.raw", head]
    assert W._host_image(str(root), "CORP-WS04") == head
    v, why = _bare_read(root, "CORP-WS04")
    assert v, why
    assert v["target"]["path"] == head and v["target"]["inner_path"] == "Windows/Prefetch" and _runs(root, head)
    (o,) = W.parse_director_entries({"priority_tools": ["ez.pecmd CORP-WS04 Windows/Prefetch"]}, str(root))
    assert o["status"] == "due" and o["target"]["path"] == head
    # One image in two files, no labels: the case's one image is the head.
    head = "evidence/img-0001.vmdk"
    plan = [(head, {"action": "plan_only"}),
            ("evidence/img-0001-flat.vmdk", {"action": "skip", "reason": "part of " + head})]
    root = _image_case(tmp_path / "CASE-C", monkeypatch, [p for p, _e in plan], None, plan)
    assert Q._single_image(str(root)) == head
    v, why = _bare_read(root, "")
    assert v, why
    assert v["target"]["path"] == head and _runs(root, head)
    # A snapshot chain in one folder: the top, never the base.
    top, base = "evidence/ws04/img-0001-000001.vmdk", "evidence/ws04/img-0001.vmdk"
    plan = [(top, {"action": "plan_only"}), (base, {"action": "plan_only", "earlier_state_of": top})]
    root = _image_case(tmp_path / "CASE-D", monkeypatch, [p for p, _e in plan], [("CORP-WS04", "evidence/ws04")],
                       plan)
    assert W._host_image(str(root), "CORP-WS04") == top
    v, why = _bare_read(root, "CORP-WS04")
    assert v, why
    assert v["target"]["path"] == top and _runs(root, top)


def test_a_bare_path_never_targets_an_image_the_index_does_not_list(tmp_path, monkeypatch):
    """A host whose link names a part the plan reads through its head: no
    read can run on the part (its handle resolves to no image), so the plan
    read, the director entry and the promote door refuse instead of making
    an item that never closes, and the director's image list names the
    head, not the part. The other host's read stands."""
    head, part, other = "evidence/img-0001.vmdk", "evidence/img-0001-flat.vmdk", "evidence/img-0002.raw"
    plan = [(head, {"action": "plan_only"}), (part, {"action": "skip", "reason": "part of " + head}),
            (other, {"action": "plan_only"})]
    root = _image_case(tmp_path / "CASE-B", monkeypatch, [p for p, _e in plan],
                       [("CORP-WS04", part), ("CORP-SRV02", other)], plan)
    assert not _runs(root, part)
    assert W._host_image(str(root), "CORP-WS04") == ""
    v, why = _bare_read(root, "CORP-WS04")
    assert not v and "no image of CORP-WS04 holds it" in why
    refused: list[str] = []
    assert W.parse_director_entries({"priority_tools": ["ez.pecmd CORP-WS04 Windows/Prefetch"]}, str(root),
                                    refused) == []
    (text,) = refused
    assert head in text and other in text and part not in text
    target, refusal, _note = W._resolve_promote(str(root), {"target": {}},
                                                {"host": "CORP-WS04", "inner_path": "Windows/Prefetch"})
    assert target is None and refusal == W.PROMOTE_NO_TARGET
    v, why = _bare_read(root, "CORP-SRV02")
    assert v, why
    assert v["target"]["path"] == other


def test_the_ledger_image_stands_without_a_plan_and_an_export_is_no_second_image(tmp_path, monkeypatch):
    """No access plan: the ledger's intake images are the candidates as
    they are. A plan that also lists the image's raw export: the export is
    no intake unit, so the host still has one image, the intake file."""
    root = _image_case(tmp_path / "CASE-B", monkeypatch, ["evidence/corp-ws04.raw", "evidence/corp-srv02.raw"],
                       [("CORP-WS04", "evidence/corp-ws04.raw"), ("CORP-SRV02", "evidence/corp-srv02.raw")], None)
    assert sorted(W._disk_images_of(str(root))) == ["evidence/corp-srv02.raw", "evidence/corp-ws04.raw"]
    assert W._host_image(str(root), "CORP-WS04") == "evidence/corp-ws04.raw"
    v, why = _bare_read(root, "CORP-WS04")
    assert v and v["target"]["path"] == "evidence/corp-ws04.raw", why
    image, export = "evidence/corp-ws04.vmdk", "analysis/exports/corp-ws04.raw"
    plan = [(image, {"action": "plan_only"}), (export, {"action": "plan_only", "origin": "export_raw", "source": image})]
    root = _image_case(tmp_path / "CASE-C", monkeypatch, [image, export], [("CORP-WS04", image)], plan)
    assert W._disk_images_of(str(root)) == [image]
    assert W._host_image(str(root), "CORP-WS04") == image
    v, why = _bare_read(root, "CORP-WS04")
    assert v and v["target"]["path"] == image, why


def test_a_memory_dump_with_a_disk_suffix_is_no_second_image_of_its_host(tmp_path, monkeypatch):
    """A headered memory dump named like a disk (.raw) beside the host's disk
    image: the ledger holds both as intake units, the access plan built over
    the files lists the disk only, so the host's bare read targets the disk
    instead of being refused as naming two images; with no links the case's
    one image is the disk."""
    disk, mem = "evidence/ws04/disk.E01", "evidence/ws04/mem.raw"
    files = [(disk, b"EVF\x09\x0d\x0a\xff\x00" + b"\0" * 504), (mem, b"EMiL" + b"\0" * 4092)]
    root = _image_case(tmp_path / "CASE-B", monkeypatch, files, [("CORP-WS04", "evidence/ws04")], "build")
    from core.coverage_ledger import load_ledger
    from core.mount_plan import load_mount_plan
    assert sorted(str(u["path"]) for u in load_ledger(root)["units"].values()) == [disk, mem]
    assert [str(i["path"]).rsplit("/evidence/", 1)[-1] for i in load_mount_plan(root)["images"]] == ["ws04/disk.E01"]
    assert W._disk_images_of(str(root)) == [disk]
    assert W._host_image(str(root), "CORP-WS04") == disk
    v, why = _bare_read(root, "CORP-WS04")
    assert v and v["target"]["path"] == disk, why
    root = _image_case(tmp_path / "CASE-C", monkeypatch, files, None, "build")
    assert Q._single_image(str(root)) == disk
    v, why = _bare_read(root, "")
    assert v and v["target"]["path"] == disk, why

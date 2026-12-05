"""The director's review job (ATLAS_DIRECTOR_REVIEW): it reads the
questions, the order, what each question's claims rest on and the findings
since its last review, and answers with work items and rulings on the
order's items. Invented fixtures only (CORP-WS04, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core.execution_log import ExecutionLog

CSV = "evidence/corp-ws04_timeline.csv"


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / CSV).write_text("date,time,desc\n", encoding="utf-8")
    (root / "evidence" / "corp-ws04.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS04", "path": "evidence/corp-ws04.raw"}]}), encoding="utf-8")
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "status": "open", "text": "Which account ran upd.exe?", "related_claim_ids": []},
        {"id": "task-0002", "status": "partial", "text": "When did it start?", "related_claim_ids": []}]}),
        encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    return root, log


def test_the_prompt_is_the_job_not_the_batch_plan(monkeypatch):
    from tools.dair import _dair_sys
    text = _dair_sys()
    assert "Your job is the work order." in text and '"work_items": []' in text
    assert "executes ONLY what you list" not in text and "ALSO run anti-forensics detectors" not in text
    assert "BEFORE reason.synthesize, call BOTH" not in text and "PHASE STACK:" in text
    monkeypatch.setenv("ATLAS_DIRECTOR_REVIEW", "0")
    assert "executes ONLY what you list" in _dair_sys()
    monkeypatch.setenv("ATLAS_DIRECTOR_REVIEW", "1")
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    assert "executes ONLY what you list" in _dair_sys()


def test_the_review_block_holds_questions_order_claims_and_new_findings(case):
    root, log = case
    from core import claim_graph as G
    from tools.dair import _review_block
    due = log.add_work_item("plan", ["task-0001"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "x")
    log.add_work_item("index", [], "", {"host": "CORP-WS04", "source_hint": "C/Users/jane.doe/NTUSER.DAT"},
                      "the case index lists NTUSER.DAT", status="proposed")
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="row")
    claim = G.upsert_claim_from_finding(root, statement="jane.doe ran upd.exe on CORP-WS04",
                                        confidence="LIKELY", finding_call_id=cid + 1000, input_call_ids=[cid],
                                        analyst_call_ids=[cid], fresh=True)["claim_id"]
    tasks = json.loads((root / ".atlas" / "investigation_tasks.json").read_text())
    tasks["tasks"][0]["related_claim_ids"] = [claim]
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(tasks))
    log.record_finding("jane.doe ran upd.exe on CORP-WS04", "LIKELY", source="test")
    block = _review_block()
    assert "QUESTIONS (all; status | items due/done/failed | claims linked | question):" in block
    assert "- task-0001 open     | 1/0/0 | 1 | Which account ran upd.exe?" in block
    assert f"- task-0001: {claim} rests on call {cid}" in block
    assert f"#{due['call_id']}" in block and (
        "PROPOSED (adopt one by its id: it keeps the target it names, a series its folder; inner_path and host only "
        "for one marked (no target), which needs them; or keep with a note):") in block
    assert "NEW FINDINGS SINCE THE LAST REVIEW:" in block and "jane.doe ran upd.exe" in block


def _assess(raw: dict):
    from tools.dair import dair_assess
    with patch("tools.dair._ask", return_value={"success": True, "raw": "DAIR_ASSESSMENT " + json.dumps(raw),
                                                "input_tokens": 1, "output_tokens": 1}):
        return dair_assess("review", phase_stack=None)


def test_work_items_and_rulings_from_the_reply(case):
    root, log = case
    prop = log.add_work_item("index", [], "", {"host": "CORP-WS04", "source_hint": "NTUSER.DAT"},
                             "the case index lists NTUSER.DAT", status="proposed")
    stale = log.add_work_item("plan", ["task-0002"], "table_table_grep", {"path": CSV, "pattern": "4624"}, "y")
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [
               {"task_ids": ["task-0001"], "tool": "table.table_grep", "host": "CORP-WS04",
                "source": "corp-ws04_timeline.csv", "pattern": "upd.exe", "why": "who ran it"},
               {"task_ids": ["task-0001"], "tool": "nope.tool", "host": "CORP-WS04", "source": "x", "why": "bad"}],
           "deferred_intent_dispositions": [
               {"call_id": prop["call_id"], "action": "promote", "inner_path": "C/Users/jane.doe/NTUSER.DAT"},
               {"call_id": stale["call_id"], "action": "dismiss", "basis_call_id": 999}]}
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]):
        r = _assess(raw)
    added = [i for i in log.work_items() if i["origin"] == "director"]
    assert len(added) == 1 and added[0]["target"]["pattern"] == "upd.exe" and added[0]["status"] == "due"
    assert r["work_items_refused"] and "table.table_grep" in r["directives"]["priority_tools"]
    assert prop["status"] == "due" and prop["target"]["inner_path"] == "C/Users/jane.doe/NTUSER.DAT"
    rulings = {x["id"]: x for x in r["work_item_rulings"]}
    assert rulings[stale["call_id"]]["ok"] is False and "neither read nor failed" in rulings[stale["call_id"]]["error"]
    assert stale["status"] == "due"


def test_a_lookup_asked_as_a_work_item_is_no_item_and_the_next_review_is_told_the_call(case):
    """The director's look-up of a value (here on a host with no listing
    indexed, where an inner path would stand unchecked) makes no item: it
    is refused with the call that runs it, and the next review sees it."""
    _root, log = case
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [{"task_ids": ["task-0001"], "tool": "enrich.whois_lookup", "host": "CORP-WS04",
                           "source": "update-cdn.example.com", "why": "registrant"}],
           "deferred_intent_dispositions": []}
    r = _assess(raw)
    assert not [i for i in log.work_items() if i["origin"] == "director"]
    assert not r["work_items_added"]
    (line,) = r["work_items_refused"]
    assert 'enrich.whois_lookup(domain="update-cdn.example.com")' in line and "directives.priority_tools" in line
    from tools.dair import _review_block
    assert "REFUSED AT THE LAST REVIEW" in _review_block() and 'domain="update-cdn.example.com"' in _review_block()


def test_the_loop_review_carries_the_analysts_latest_notes(case, monkeypatch):
    root, log = case
    from agent.loop import Agent
    from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=root, quiet=True)
    agent.case_dir = str(root)
    agent._log = lambda rec: None
    agent.messages = [{"role": "assistant", "content": "Next I will read the Prefetch folder of CORP-WS04."}]
    seen = {}
    monkeypatch.setattr("tools.dair.dair_assess", lambda summary, phase_stack=None: seen.setdefault("s", summary) and {})
    agent._director_event(3, "due_set_empty")
    assert "ANALYST'S LATEST NOTES" in seen["s"] and "Prefetch folder of CORP-WS04" in seen["s"]


def test_a_host_less_proposal_is_adopted_with_a_host_and_a_digit_string_id_counts(case):
    root, log = case
    prop = log.add_work_item("reason", [], "ez.recmd_hive", {"source_hint": "NTUSER.DAT"}, "who ran it",
                             status="proposed")
    item = log.add_work_item("plan", ["task-0002"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "y")
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="0 rows")
    log.annotate_tool_call(cid, args=json.dumps({"path": CSV, "pattern": "upd.exe"}), mcp_tool="table_table_grep")
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [{"task_ids": ["task-0001"], "tool": "table.table_grep", "host": "CORP-WS99",
                           "source": "x.csv", "pattern": "a", "why": "w"}],
           "deferred_intent_dispositions": [
               {"call_id": str(prop["call_id"]), "action": "promote", "host": "corp-ws04",
                "inner_path": "Users/jane.doe/NTUSER.DAT"},
               {"call_id": item["call_id"], "action": "dismiss", "basis_call_id": str(cid)}]}
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]):
        r = _assess(raw)
    assert prop["status"] == "due" and prop["target"]["host"] == "CORP-WS04"
    assert prop["target"]["path"] == "evidence/corp-ws04.raw"
    assert item["status"] == "dismissed" and item["basis_call_id"] == cid
    assert "host CORP-WS99 is not a host of this case" in r["work_items_refused"][0]
    from tools.dair import _review_block
    assert "REFUSED AT THE LAST REVIEW" in _review_block() and "CORP-WS99" in _review_block()


def test_the_review_block_names_the_readers_by_format(case):
    root, log = case
    log.add_work_item("plan", ["task-0001"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "x")
    from tools.dair import _review_block
    assert "READERS BY INPUT FORMAT" in _review_block()


def test_a_failed_item_is_shown_as_closed_without_a_ruling(case):
    root, log = case
    item = log.add_work_item("plan", ["task-0001"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "x")
    item["status"] = "failed"
    item["outcome"] = "file unreadable"
    from tools.dair import _DIRECTOR_JOB, _review_block
    block = _review_block()
    assert "FAILED (closed, no ruling" in block and f"#{item['call_id']}" in block
    assert "rulings are for due and proposed items" in _DIRECTOR_JOB


def test_no_ruling_rewrites_a_closed_item(case):
    root, log = case
    from core import work_order as W
    item = log.add_work_item("plan", ["task-0001"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "x")
    item.update(status="failed", outcome="unreadable")
    for action in ("dismiss", "promote", "keep"):
        r = W.dispose_work_item(log, item["call_id"], action, basis_call_id=1, target={"inner_path": "x"}, note="n")
        assert r["ok"] is False and "closed items take no ruling" in r["error"]
    assert item["status"] == "failed" and item["outcome"] == "unreadable" and "keep_note" not in item


def test_a_refused_promote_is_shown_to_the_next_review_with_keep_as_the_ruling(case):
    root, log = case
    series = log.add_work_item("series", [], "", None, "3 of 40 logs read", status="proposed")
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [],
           "deferred_intent_dispositions": [{"call_id": series["call_id"], "action": "promote", "note": "read them"}]}
    r = _assess(raw)
    assert series["status"] == "proposed"
    ruling = r["work_item_rulings"][0]
    assert ruling["ok"] is False and "no target a call can reach" in ruling["error"] and ruling["error"].endswith("or keep")
    assert r["work_items_refused"] == [f"ruling promote #{series['call_id']}: {ruling['error']}"[:300]]
    from tools.dair import _last_refused_reads
    assert _last_refused_reads() == r["work_items_refused"]
    from tools.dair import _review_block
    assert "REFUSED AT THE LAST REVIEW" in _review_block() and "or keep" in _review_block()


def _call(log, tool, args):
    from core.execution_log import args_record
    cid = log.record_tool_call(f"<py>:{tool}", True, False, 0, 0, stdout_excerpt="out")
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool)
    return log.index().by_call_id[cid]


def test_a_keep_note_naming_a_call_that_missed_the_item_is_refused_and_not_reported(case):
    root, log = case
    from core import work_order as W
    from tools.dair import _review_block
    prop = log.add_work_item("index", [], "", {"host": "CORP-WS04", "path": CSV},
                             "the case index lists the timeline", status="proposed")
    far = _call(log, "strings_read_text", {"file": "evidence/corp-ws04_notes.txt"})
    near = _call(log, "fs_list_dir", {"path": CSV})
    pid = prop["call_id"]

    def gap_line():
        return next(ln for ln in W.report_lines(log, str(root)) if f"#{pid} " in ln)

    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [], "deferred_intent_dispositions": [
               {"call_id": pid, "action": "keep", "note": f"covered by call {far['call_id']}"}]}
    r = _assess(raw)
    ruling = r["work_item_rulings"][0]
    assert ruling["ok"] is False and ruling["error"].startswith(
        f"keep of #{pid} refused: its note names call {far['call_id']}, which neither read nor failed")
    assert r["work_items_refused"] == [f"ruling keep #{pid}: {ruling['error']}"[:300]]
    assert "REFUSED AT THE LAST REVIEW" in _review_block() and f"keep of #{pid} refused" in _review_block()
    assert prop["status"] == "proposed" and "keep_note" not in prop
    assert gap_line().endswith("proposed by the case index, not adopted")
    raw["deferred_intent_dispositions"] = [
        {"call_id": pid, "action": "keep", "note": f"listed by call {near['call_id']}; read after the hives"}]
    r = _assess(raw)
    assert r["work_item_rulings"][0]["ok"] is True and "work_items_refused" not in r
    assert gap_line().endswith(f"not adopted: listed by call {near['call_id']}; read after the hives")


def _fallback_gaps(monkeypatch, tmp_path, questions, unread=()):
    """The fallback director's inputs (no work order) on invented data."""
    import core.artifact_value as av
    import core.contents_index as ci
    import core.work_order as wo
    from tools import dair
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    monkeypatch.setattr(dair, "_case_root", lambda: str(tmp_path))
    monkeypatch.setattr(ci, "host_view_on", lambda: False)
    monkeypatch.setattr(av, "unexamined_high_value", lambda case, limit=12, **_k: list(unread)[:limit])
    monkeypatch.setattr(wo, "open_question_parts", lambda case: questions)
    return dair


def test_the_fallback_gaps_block_names_every_open_question_and_counts_cut_parts(monkeypatch, tmp_path):
    questions = []
    for n in range(1, 11):
        t = {"id": f"task-{n:04d}", "text": f"Invented question {n} on CORP-WS04"}
        if n == 3:
            parts = [{"id": f"p{k}", "text": f"part {k}", "type": "account"} for k in range(1, 10)]
        elif n == 7:
            parts = [{"id": "", "text": t["text"], "type": ""}]     # a question without parts
        else:
            parts = [{"id": "p1", "text": "when", "type": "timestamp"}]
        questions.append((t, parts))
    unread = [{"path": f"C/Users/jane.doe/file{k}.lnk", "why": "a shortcut"} for k in range(13)]
    dair = _fallback_gaps(monkeypatch, tmp_path, questions, unread)
    text = dair._gaps_block()
    rows = [line for line in text.splitlines() if line.startswith("- task-")]
    assert [r.split()[1] for r in rows] == [f"task-{n:04d}" for n in range(1, 11)]
    nine = rows[2]
    assert all(f"p{k} part {k}" in nine for k in range(1, 7)) and "p7 " not in nine
    assert nine.endswith("; +3 more open parts")
    assert rows[6] == "- task-0007 Invented question 7 on CORP-WS04"
    assert "file9.lnk" in text and "file10.lnk" not in text
    assert "- +3 more unread high-value artifacts" in text


def test_the_gaps_digest_keys_a_question_without_parts(monkeypatch, tmp_path):
    """Adding or closing a question without parts changes what the gaps
    block shows, so it changes the digest the standing assessment keys on."""
    questions = [({"id": "task-0001", "text": "When did it start?"}, [{"id": "p1", "text": "when", "type": "timestamp"}])]
    dair = _fallback_gaps(monkeypatch, tmp_path, questions)
    before = dair._gaps_digest()["open_parts"]
    questions.append(({"id": "task-0002", "text": "Who ran upd.exe?"},
                      [{"id": "", "text": "Who ran upd.exe?", "type": ""}]))
    added = dair._gaps_digest()["open_parts"]
    assert added != before and "task-0002:" in added
    questions.pop()
    assert dair._gaps_digest()["open_parts"] == before


def _plan(root, *rels, offset=None):
    from core.mount_plan import note_volume_offset
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / rel), "media_role": "disk", "action": "plan_only", "image_type": "raw_or_container",
         "recommended_tool": "tsk.mmls"} for rel in rels]}), encoding="utf-8")
    if offset:
        for rel in rels:
            note_volume_offset(root, str(root / rel), offset)


def _open_items(*items):
    return {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
            "work_items": [{"task_ids": ["task-0001"], "why": "open it", **it} for it in items],
            "deferred_intent_dispositions": []}


def _assess_with_tsk(raw):
    """The review with the Sleuth Kit installed (the open call is never named for a tool this host lacks)."""
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]), \
            patch("tools.tool_capabilities.is_installed", return_value=True):
        return _assess(raw)


def test_a_director_open_of_an_unopened_image_is_answered_with_the_call(case):
    """A Sleuth Kit call the director prescribes on a medium no call opened
    is refused with the call that records the open, not as a tool the run
    lacks; any other non-reading tool, and the same call once the medium is
    open, keep the plain refusal."""
    root, log = case
    _plan(root, "evidence/corp-ws04.raw", offset=2048)
    raw = _open_items({"tool": "tsk.fsstat", "host": "CORP-WS04", "source": "corp-ws04.raw"},
                      {"tool": "nope.tool", "host": "CORP-WS04", "source": "x"})
    r = _assess_with_tsk(raw)
    first, second = r["work_items_refused"]
    assert ("evidence/corp-ws04.raw is not opened yet; the open is the analyst's call, not a work item: "
            'tsk_fsstat(image="evidence/corp-ws04.raw", offset_sectors=2048)') in first
    assert "not a reading tool" not in first and "nope.tool is not a reading tool" in second
    assert not [i for i in log.work_items() if i["origin"] == "director"]
    from core.mount_plan import mark_image_opened
    mark_image_opened(root, str(root / "evidence" / "corp-ws04.raw"), tool="tsk_fsstat")
    assert "tsk.fsstat is not a reading tool" in _assess_with_tsk(raw)["work_items_refused"][0]
    # A host without the Sleuth Kit never names a Sleuth Kit call: the availability refusal stands.
    _plan(root, "evidence/corp-ws04.raw", offset=2048)
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]), \
            patch("tools.tool_capabilities.is_installed", return_value=False):
        line = _assess(raw)["work_items_refused"][0]
    assert "not opened yet" not in line and "unavailable in this run" in line


def test_a_host_tied_to_an_image_only_by_a_link_gets_the_open_call(tmp_path, monkeypatch):
    """The read's medium is the host's image through the Evidence Links,
    also when no file name carries the host."""
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "evidence" / "img-0007.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-SRV02", "path": "evidence/img-0007.raw"}]}), encoding="utf-8")
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "status": "open", "text": "Which account ran upd.exe?", "related_claim_ids": []}]}),
        encoding="utf-8")
    from core.coverage_ledger import build_coverage_ledger
    build_coverage_ledger(root)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    _plan(root, "evidence/img-0007.raw", offset=206848)
    raw = _open_items({"tool": "tsk.fls", "host": "CORP-SRV02", "source": "Windows/System32/winevt/Logs"})
    r = _assess_with_tsk(raw)
    assert ("evidence/img-0007.raw is not opened yet; the open is the analyst's call, not a work item: "
            'tsk_fsstat(image="evidence/img-0007.raw", offset_sectors=206848)') in r["work_items_refused"][0]


def test_a_ruling_host_is_read_as_a_reads_host_and_a_refusal_names_the_hosts(case):
    root, log = case
    (root / "evidence" / "dc01.raw").write_bytes(b"\0")
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS04", "path": "evidence/corp-ws04.raw"},
        {"label": "CORP-DC01", "path": "evidence/dc01.raw"}]}), encoding="utf-8")
    # The image is added after the fixture's profile save; the profile's staleness check reads evidence/ mtimes
    # with a 10 ms tolerance, so a file written within that window is no change. Refresh it explicitly.
    from core.coverage_ledger import build_coverage_ledger
    from core.evidence_profile import ensure_evidence_profile
    ensure_evidence_profile(root, refresh=True)
    build_coverage_ledger(root)
    by_stem = log.add_work_item("reason", [], "ez.recmd_hive", {"source_hint": "SYSTEM"}, "services",
                                status="proposed")
    off = log.add_work_item("reason", [], "ez.recmd_hive", {"source_hint": "SOFTWARE"}, "installs",
                            status="proposed")
    kept = log.add_work_item("plan", ["task-0002"], "table_table_grep", {"path": CSV, "pattern": "upd.exe"}, "y")
    gone = log.add_work_item("plan", ["task-0002"], "table_table_grep", {"path": CSV, "pattern": "4624"}, "z")
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="0 rows")
    log.annotate_tool_call(cid, args=json.dumps({"path": CSV, "pattern": "4624"}), mcp_tool="table_table_grep")
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [{"task_ids": ["task-0001"], "tool": "table.table_grep", "host": "CORP-WS99",
                           "source": "x.csv", "pattern": "a", "why": "w"}],
           "deferred_intent_dispositions": [
               {"call_id": by_stem["call_id"], "action": "promote", "host": "dc01",
                "inner_path": "Windows/System32/config/SYSTEM"},
               {"call_id": off["call_id"], "action": "promote", "host": "CORP-WS99",
                "inner_path": "Windows/System32/config/SOFTWARE"},
               {"call_id": kept["call_id"], "action": "keep", "host": "no-such-host", "note": "later"},
               {"call_id": gone["call_id"], "action": "dismiss", "host": "no-such-host", "basis_call_id": cid}]}
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]):
        r = _assess(raw)
    # The image's stem names its host, as it does for a planned read.
    assert by_stem["status"] == "due" and by_stem["target"]["host"] == "CORP-DC01"
    assert by_stem["target"]["path"] == "evidence/dc01.raw"
    # An unknown host is refused naming the hosts, wherever the refusal is read.
    listed = "host CORP-WS99 is not a host of this case; its hosts: CORP-WS04, CORP-DC01"
    rulings = {x["id"]: x for x in r["work_item_rulings"]}
    assert off["status"] == "proposed" and rulings[off["call_id"]]["error"] == listed
    read_line = next(x for x in r["work_items_refused"] if x.startswith("table.table_grep CORP-WS99"))
    assert read_line.endswith(f"({listed})")
    assert f"ruling promote #{off['call_id']}: {listed}" in r["work_items_refused"]
    from tools.dair import _review_block
    assert "REFUSED AT THE LAST REVIEW" in _review_block() and listed in _review_block()
    # Keep and dismiss take no host: the string the strict schema makes the model write is ignored.
    assert rulings[kept["call_id"]]["ok"] and kept["status"] == "due"
    assert rulings[gone["call_id"]]["ok"] and gone["status"] == "dismissed" and gone["basis_call_id"] == cid


def test_a_promote_with_a_host_in_a_case_naming_no_host_meets_the_target_guard(case):
    root, log = case
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": []}), encoding="utf-8")
    from core.work_order import PROMOTE_NO_TARGET
    prop = log.add_work_item("reason", ["task-0001"], "", None, "a run log would date the start", status="proposed")
    raw = {"current_phase": "Analyze", "stack_action": "stay", "directives": {"priority_tools": []},
           "work_items": [],
           "deferred_intent_dispositions": [{"call_id": prop["call_id"], "action": "promote", "host": "CORP-WS04"}]}
    r = _assess(raw)
    ruling = r["work_item_rulings"][0]
    assert prop["status"] == "proposed" and ruling["ok"] is False
    assert "is not a host of this case" not in ruling["error"] and ruling["error"].endswith(PROMOTE_NO_TARGET)

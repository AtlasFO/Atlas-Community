"""supersedes= replaces the same finding recorded again, not whatever it
names. A record whose words do not restate the named finding stands beside
it: the named finding keeps its claim, its indicators and the parts it
answers, the result says the name was not applied and how to retire the
finding, and the pair is named before the report while both stand.
Invented fixtures only (CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core.execution_log import ExecutionLog

DOWNLOADS = ("Browser history for jane.doe on CORP-WS01 records downloads of syncsetup.exe and "
             "keys.csv (90 bytes) on 2031-03-02 between 09:10 and 09:40.")
DOCUMENT = ("The file Plan.docx (8,192 bytes) was created on jane.doe's Desktop on CORP-WS01 at "
            "2031-03-04 10:15 and copies of the same size appeared in two sync folders.")
SHARPER = DOCUMENT[:-1] + ", written by SyncTool.exe at 2031-03-04 10:16."
OUT1 = "2031-03-02 09:10 syncsetup.exe 2031-03-02 09:40 keys.csv 90"
OUT2 = "2031-03-04 10:15 Plan.docx 8192 Desktop SyncA SyncB 2031-03-04 10:16 SyncTool.exe"


@pytest.fixture(autouse=True)
def _quiet(monkeypatch, tmp_path):
    from tools.mitre import _load_json
    table = tmp_path / "mitre_techniques.json"
    table.write_text(json.dumps({"techniques": {}}), encoding="utf-8")
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    _load_json.cache_clear()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"), \
         patch("tools.correlate.DEFAULT_MITRE_PATH", str(table)):
        yield
    _load_json.cache_clear()


@pytest.fixture
def case(tmp_path):
    from core.investigation_tasks import reconcile_case_md
    (tmp_path / ".atlas").mkdir()
    (tmp_path / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    (tmp_path / "CASE.md").write_text(
        "## Investigation Requests\n\n- Which files did jane.doe download on CORP-WS01?\n"
        "- Was data copied off CORP-WS01, and where to?\n", encoding="utf-8")
    reconcile_case_md(tmp_path, persist=True)
    return tmp_path


@pytest.fixture
def log(case):
    lg = ExecutionLog()
    lg.configure("BESIDE", str(case / "trace.json"), save_session=False)
    lg.record_dair_call("Analyze", "", False, "", "", "stay", "")
    return lg


def _record(log, case, description, out, **kw):
    from tools.misc import record_finding
    cid = log.record_tool_call("table.grep -f analysis/ws01/timeline.csv", True, False, 0, 0, stdout_excerpt=out)
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        return record_finding(description=description, confidence=kw.pop("confidence", "LIKELY"),
                              source="table.grep", host="CORP-WS01", linked_call_id=cid, input_call_ids=[cid],
                              supporting_evidence=out, **kw)


def _nodes(case):
    from core.claim_graph import load_graph
    return load_graph(str(case)).get("nodes") or {}


def _entry(log, call_id):
    return next(e for e in log._entries if e.get("call_id") == call_id)


def test_a_named_finding_the_record_does_not_restate_stands_beside_it(log, case):
    from core.claim_graph import is_current_belief, supersede
    from core.investigation_tasks import load_tasks, update_task
    from tools.misc import standing_duplicates_warning
    first = _record(log, case, DOWNLOADS, OUT1, indicators=[{"type": "file", "value": "keys.csv", "side": "attacker"}])
    old = first["claim_id"]
    tid = load_tasks(case)["tasks"][0]["id"]
    assert update_task(case, tid, parts={"p1": {"claim_ids": [old]}})["success"]
    r = _record(log, case, DOCUMENT, OUT2, confidence="SUSPECTED", supersedes=old)
    new = r["claim_id"]
    assert r["success"] and not r.get("duplicate")
    assert "superseded_claim_id" not in r and "replaces_call_id" not in r
    nodes = _nodes(case)
    assert is_current_belief(nodes[old]) and is_current_belief(nodes[new])
    # The judgement comes before the call, which names both ids.
    note = r["supersedes_not_applied"]
    assert note.startswith(f"supersedes={old} not applied: this record does not restate finding call_id "
                           f"{first['_atlas_call_id']} ('Browser history for jane.doe")
    assert note.index("so both stand") < note.index("only if this record states what it stated") \
        < note.index(f"claim.supersede(old_id={old}, new_id={new}, reason=...)")
    # The named finding keeps what a supersession would have moved: its
    # typed rows (here one the check refused, which is carried the same way).
    assert [i["value"] for i in nodes[old]["indicators_dropped"]] == ["keys.csv"]
    assert not nodes[new].get("indicators") and not nodes[new].get("indicators_dropped")
    part = load_tasks(case)["tasks"][0]["parts"][0]
    assert (part["status"], part["claim_ids"], part.get("closed_by")) == ("answered", [old], "analyst")
    # The record and its claim carry the name that was not applied.
    entry = _entry(log, r["_atlas_call_id"])
    assert entry["supersedes_declined_claim_id"] == old
    assert entry["supersedes_declined_call_id"] == first["_atlas_call_id"] and "replaces_call_id" not in entry
    assert nodes[new]["supersedes_declined"] == old
    # Named before the report while both stand, and no longer once one is retired.
    # Its own sentence (the two are no duplicates), the judgement before the call.
    assert standing_duplicates_warning(nodes) == (
        f"A supersedes= that was not applied, both findings stand: {new} was recorded to replace {old}, not "
        f"applied (other words): retire {old} by {new} only if {new} states what {old} stated (claim.supersede); "
        "else keep both.")
    assert supersede(str(case), old, new, reason="the later record states the same finding")["success"]
    assert standing_duplicates_warning(_nodes(case)) == ""


def test_the_pre_report_check_names_the_pair(log, case):
    from tools.reasoning import reason_pre_report_check
    first = _record(log, case, DOWNLOADS, OUT1)
    r = _record(log, case, DOCUMENT, OUT2, confidence="SUSPECTED", supersedes=first["claim_id"])
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        check = reason_pre_report_check()
    lines = [w for w in check["warnings"] if "supersedes= that was not applied" in w]
    assert len(lines) == 1 and f"{r['claim_id']} was recorded to replace {first['claim_id']}, not applied" in lines[0]


def test_a_negated_restatement_replaces(log, case):
    """A correction negates the finding it corrects: the same words, so the
    name is applied."""
    first = _record(log, case, DOWNLOADS, OUT1)
    r = _record(log, case, DOWNLOADS.replace("records downloads", "records no downloads"), OUT1,
                supersedes=first["claim_id"])
    assert r["success"] and r["superseded_claim_id"] == first["claim_id"]
    assert "supersedes_not_applied" not in r and _nodes(case)[first["claim_id"]]["status"] == "superseded"


def test_a_sharper_re_record_replaces(log, case):
    first = _record(log, case, DOCUMENT, OUT2)
    r = _record(log, case, SHARPER, OUT2, supersedes=str(first["_atlas_call_id"]))
    assert r["success"] and r["superseded_claim_id"] == first["claim_id"] and "supersedes_not_applied" not in r


def test_with_the_guard_off_the_name_replaces(log, case, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_NEAR_DUPLICATE_MIN", "off")
    first = _record(log, case, DOWNLOADS, OUT1)
    r = _record(log, case, DOCUMENT, OUT2, confidence="SUSPECTED", supersedes=first["claim_id"])
    assert r["superseded_claim_id"] == first["claim_id"] and "supersedes_not_applied" not in r


REREAD = ("jane.doe's browser history on CORP-WS01 shows syncsetup.exe and keys.csv downloaded on "
          "2031-03-03 between 08:05 and 08:20.")
OUT3 = "2031-03-03 08:05 syncsetup.exe 2031-03-03 08:20 keys.csv 90"


def test_a_finding_under_review_is_replaced_in_other_words(log, case):
    """A review asks for the replacement that states what a re-read shows:
    other words than the finding under review, and still its replacement,
    when the read shows the identifiers it names. A read that shows none of
    them shows it wrong: the name is refused and the withdrawal named."""
    from core.claim_graph import load_graph, save_graph
    first = _record(log, case, DOWNLOADS, OUT1)
    graph = load_graph(str(case))
    graph["nodes"][first["claim_id"]]["status"] = "needs_review"
    save_graph(str(case), graph)
    r = _record(log, case, DOCUMENT, OUT2, confidence="SUSPECTED", supersedes=first["claim_id"])
    assert not r["success"] and r["gate"] == "supersedes_target", r
    assert f'claim.supersede(old_id="{first["claim_id"]}", reason="shown wrong by call ' in r["error"]
    r = _record(log, case, REREAD, OUT3, confidence="SUSPECTED", supersedes=first["claim_id"])
    assert r["success"] and r["superseded_claim_id"] == first["claim_id"] and "supersedes_not_applied" not in r


def test_a_mistyped_name_points_at_the_finding_the_record_sharpens(log, case):
    """The record sharpens one standing finding and names another. The note
    names the one it sharpens first and gives no ready-made call for the
    one named; the refinement note stays; all three stand."""
    from core.claim_graph import is_current_belief
    wrong = _record(log, case, DOWNLOADS, OUT1)
    meant = _record(log, case, DOCUMENT, OUT2)
    r = _record(log, case, SHARPER, OUT2, supersedes=wrong["claim_id"])
    assert r["success"] and "superseded_claim_id" not in r
    assert r["refines_call_id"] == meant["_atlas_call_id"] and "sharper version of finding call_id" in r["refinement"]
    note = r["supersedes_not_applied"]
    assert note.startswith(f"supersedes={wrong['claim_id']} not applied. This record is a sharper version of "
                           f"finding call_id {meant['_atlas_call_id']} ('The file Plan.docx")
    assert note.index(f"call_id {meant['_atlas_call_id']}") < note.index(f"call_id {wrong['_atlas_call_id']}")
    assert "the one named, which stands; retire it only if this record states what it stated" in note
    assert "old_id=" not in note
    nodes = _nodes(case)
    assert all(is_current_belief(nodes[x["claim_id"]]) for x in (wrong, meant, r))
    # Before the report the record is paired with the finding it sharpens,
    # by that rule alone: no line pairs it with the one named.
    from tools.misc import standing_duplicates_warning
    warning = standing_duplicates_warning(nodes)
    assert f"{r['claim_id']} refines {meant['claim_id']}" in warning
    assert wrong["claim_id"] not in warning and "not applied" not in warning
    assert "supersedes_declined" not in nodes[r["claim_id"]]
    assert _entry(log, r["_atlas_call_id"])["supersedes_declined_claim_id"] == wrong["claim_id"]


def test_the_note_names_how_the_record_stands_to_the_other_finding():
    from tools.misc import _supersedes_beside_note
    beside = {"name": "C0001", "call_id": 3, "claim_id": "C0001", "description": DOWNLOADS}
    near = {"call_id": 5, "relation": "elaborates", "description": DOCUMENT}
    assert "This record restates at more length finding call_id 5 (" in _supersedes_beside_note(beside, near, "C0003")
    repair = _supersedes_beside_note(beside, None, "C0003", repaired={"call_id": 5, "description": DOCUMENT})
    assert repair.startswith("supersedes=C0001 not applied. This record is the citation repair of finding call_id 5 (")
    assert "which it replaces. It does not restate finding call_id 3 (" in repair and "old_id=" not in repair


UNSHOWN = "The account svc_backup logged on to CORP-WS01 from 203.0.113.9 at 2031-03-02 10:42."
LOWERED = ("A remote logon to CORP-WS01 as svc_backup could not be confirmed: the cited call does not show the "
           "account or the address.")
KERNEL = '[{"Variable": "Kernel Base", "Value": "0xf80162a14000"}]'
LOGON_ROW = "2031-03-02 10:42 4624 svc_backup 203.0.113.9 CORP-WS01"


def _miscited(log, case):
    """A standing finding whose cited call shows none of its identifiers,
    as the report check's reader judges it."""
    from tools.reasoning import _miscited_finding_entries
    r = _record(log, case, UNSHOWN, KERNEL)
    assert r["success"], r
    entry = _entry(log, r["_atlas_call_id"])
    assert _miscited_finding_entries([entry], list(log._entries)) == [entry]
    return r


def test_a_finding_its_cited_calls_do_not_show_is_replaced_in_other_words(log, case):
    """The report check tells the analyst to lower such a finding by
    recording it again with supersedes=, as a limitation: other words, and
    the replacement the check asked for."""
    first = _miscited(log, case)
    r = _record(log, case, LOWERED, KERNEL, confidence="UNCONFIRMED", supersedes=str(first["_atlas_call_id"]))
    assert r["success"] and r["superseded_claim_id"] == first["claim_id"] and "supersedes_not_applied" not in r
    assert _nodes(case)[first["claim_id"]]["status"] == "superseded"


def test_the_same_finding_its_cited_call_shows_stands_beside_that_record(log, case):
    """The words alone do not replace it: only the citation differs from
    the test above."""
    first = _record(log, case, UNSHOWN, LOGON_ROW)
    r = _record(log, case, LOWERED, KERNEL, confidence="UNCONFIRMED", supersedes=str(first["_atlas_call_id"]))
    assert r["success"] and "superseded_claim_id" not in r and "not applied" in r["supersedes_not_applied"]
    assert _nodes(case)[first["claim_id"]]["status"] != "superseded"


def test_a_citation_repair_of_another_finding_gets_no_ready_made_call(log, case, monkeypatch):
    """The record repairs one finding's citations (its words, calls that
    show it) and names another: the note names the repair, the named
    finding gets no ready-made call and no pair before the report."""
    from tools.misc import record_finding, standing_duplicates_warning
    monkeypatch.setenv("ATLAS_LINEAGE_WIRING", "0")
    wrong = _record(log, case, DOWNLOADS, OUT1)
    broken = _miscited(log, case)
    shows = log.record_tool_call("table.grep -f analysis/ws01/prefetch.csv", True, False, 0, 0,
                                 stdout_excerpt=LOGON_ROW)
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        r = record_finding(description=UNSHOWN, confidence="LIKELY", source="table.grep", host="CORP-WS01",
                           linked_call_id=shows, input_call_ids=[shows], supersedes=wrong["claim_id"])
    assert r["success"] and r["repairs_call_id"] == broken["_atlas_call_id"]
    assert r["superseded_claim_id"] == broken["claim_id"]
    note = r["supersedes_not_applied"]
    assert f"is the citation repair of finding call_id {broken['_atlas_call_id']}" in note and "old_id=" not in note
    nodes = _nodes(case)
    assert nodes[wrong["claim_id"]]["status"] != "superseded" and "supersedes_declined" not in nodes[r["claim_id"]]
    assert standing_duplicates_warning(nodes) == ""


def test_a_fold_into_another_finding_says_the_name_was_not_applied(log, case):
    wrong = _record(log, case, DOWNLOADS, OUT1)
    meant = _record(log, case, DOCUMENT, OUT2)
    r = _record(log, case, DOCUMENT, OUT2, supersedes=wrong["claim_id"])
    assert r["duplicate"] and r["existing_call_id"] == meant["_atlas_call_id"]
    assert (f"supersedes={wrong['claim_id']} was not applied: this record does not restate finding call_id "
            f"{wrong['_atlas_call_id']}, which stands") in r["note"]
    assert _nodes(case)[wrong["claim_id"]]["status"] != "superseded"


def test_the_texts_the_model_reads_say_what_the_name_does():
    import inspect

    from core import investigation_tasks
    from tools import misc
    from tools._gates import supersedes_target
    doc = " ".join((misc.record_finding.__doc__ or "").split())
    assert "The name replaces only a record that keeps the finding's words" in doc
    assert "it is recorded beside it (`supersedes_not_applied`)" in doc
    assert "supersedes_beside" in (supersedes_target.__doc__ or "")
    refusal = " ".join(inspect.getsource(investigation_tasks.update_task).split())
    assert "which replaces it when the record keeps its words" in refusal.replace('" f"', "")

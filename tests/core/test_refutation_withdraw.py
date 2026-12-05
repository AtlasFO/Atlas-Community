"""A belief shown wrong is withdrawn with a reason naming the one that
refutes it; nothing it carried (typed rows and their side, question links,
dependants) passes to the refuter. supersede with a successor keeps its
revision meaning: the corrected or sharper version takes them over.
resolve_conflict withdraws its losers the same way. The report lists the
withdrawn findings with their reason and the rows that left with them; the
rerun brief keeps them as disproven. Invented story: 203.0.113.40 first
called the C2 server, then shown to be the site's update mirror
update.example.com (CORP-WS01, jane.doe, vxupdate.exe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import claim_graph as cg

C2 = "203.0.113.40 is the C2 server: the implant on CORP-WS01 beacons to it every 300 seconds."
MIRROR = "203.0.113.40 resolves to update.example.com, the site's own update mirror, serving signed packages."
SHARPER = "203.0.113.40 is the C2 server on port 8443: the implant on CORP-WS01 beacons to it every 300 seconds."
ROW = {"type": "ip", "value": "203.0.113.40", "side": "attacker"}


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text("# Case: X\n\n**Case ID:** X\n**System owner:** victim\n\n"
                               "## Investigation Requests\n\n- Which server does the implant on CORP-WS01 "
                               "use for command and control?\n", encoding="utf-8")
    from core.investigation_tasks import reconcile_case_md
    reconcile_case_md(d, persist=True)
    return d


def _pair(case, new=MIRROR, rows=(ROW,)):
    old = cg.add_claim(case, C2, confidence="LIKELY", host="CORP-WS01")["node_id"]
    cg.set_claim_indicators(case, old, [dict(r) for r in rows])
    nid = cg.add_claim(case, new, confidence="LIKELY", host="CORP-WS01")["node_id"]
    return old, nid


def _answer_with(case, cid):
    from core.investigation_tasks import load_tasks, save_tasks
    store = load_tasks(case)
    t = store["tasks"][0]
    t.update(status="answered", related_claim_ids=[cid])
    for p in t.get("parts") or []:
        p.update(status="answered", claim_ids=[cid], closed_by="analyst", value="203.0.113.40")
    save_tasks(case, store)
    assert load_tasks(case)["tasks"][0]["status"] == "answered"
    return str(t["id"])


def _node(case, nid):
    return cg.get_node(cg.load_graph(case), nid)


def _assert_refuted(case, old, new, task_id, rec_id):
    from core.investigation_tasks import load_tasks, repair_unsupported_answers
    from core.ioc_catalog import build_catalog
    from core.recommendations import build_catalog as recs
    o, n = _node(case, old), _node(case, new)
    assert o["status"] == "withdrawn" and new in o["withdraw_reason"] and not o.get("superseded_by")
    assert not any(r.get("side") for r in n.get("indicators") or [])
    task = next(t for t in load_tasks(case)["tasks"] if t["id"] == task_id)
    assert new not in task.get("related_claim_ids", [])
    assert not any(new in (p.get("claim_ids") or []) for p in task.get("parts") or [])
    repair_unsupported_answers(case)                 # close-out: the question is open again
    task = next(t for t in load_tasks(case)["tasks"] if t["id"] == task_id)
    assert task["status"] not in ("answered", "partial") and task["parts"][0]["status"] != "answered"
    row = next(r for r in recs(case)["recommendations"] if r["id"] == rec_id)
    assert row["basis_lost"] is True and row["basis"][0]["id"] == old
    assert not any(r.get("value") == "203.0.113.40" for r in build_catalog(case)["iocs"])


def _rec(case, basis):
    return cg.add_recommendation(case, action="Isolate CORP-WS01 from the network", phase="contain",
                                 basis_ids=[basis], hosts=["CORP-WS01"])["node_id"]


def test_the_refutation_exit_withdraws_and_hands_nothing_to_the_refuter(case):
    old, new = _pair(case)
    tid = _answer_with(case, old)
    rec = _rec(case, old)
    from tools.claim_tools import supersede
    r = supersede(old_id=old, reason=f"shown wrong by {new}: the DNS log resolves it to the update mirror",
                  case_dir=str(case))
    assert r["success"] and r["withdrawn"]
    # What leaves with it is named at once: the typed row and the
    # question it alone answered.
    assert r["rows_withdrawn"] == [{"type": "ip", "value": "203.0.113.40", "side": "attacker"}]
    assert r["answers_lost"] == [tid] and "claim.add_indicators" in r["note"]
    _assert_refuted(case, old, new, tid, rec)


def test_the_correction_exit_carries_the_side_to_the_sharper_version(case):
    old, new = _pair(case, new=SHARPER, rows=())
    cg.set_claim_indicators(case, old, [dict(ROW)])
    tid = _answer_with(case, old)
    assert cg.supersede(case, old, new, reason="sharper: the port")["success"]
    row = _node(case, new)["indicators"][0]
    assert row["side"] == "attacker" and row["carried_from"] == old
    from core.investigation_tasks import load_tasks, repair_unsupported_answers
    assert new in load_tasks(case)["tasks"][0]["related_claim_ids"] and tid
    repair_unsupported_answers(case)
    assert load_tasks(case)["tasks"][0]["status"] == "answered"


def test_a_resolved_conflicts_loser_is_withdrawn_naming_the_winner(case):
    old, new = _pair(case)
    tid = _answer_with(case, old)
    rec = _rec(case, old)
    k = cg.add_conflict(case, "Is 203.0.113.40 the C2 server or the update mirror?", claim_ids=[old, new])
    r = cg.resolve_conflict(case, k["node_id"], winning_claim_id=new, reason="the DNS log decides it")
    assert r["success"]
    loser = r["supersede_results"][0]
    assert loser["withdrawn"] and loser["rows_withdrawn"][0]["value"] == "203.0.113.40"
    assert _node(case, old)["withdraw_reason"] == f"shown wrong by {new} ({k['node_id']}): the DNS log decides it"
    assert _node(case, k["node_id"])["winning_claim_id"] == new
    _assert_refuted(case, old, new, tid, rec)


def test_a_withdrawal_reopens_the_questions_it_alone_answered_at_once(case):
    # No close-out between: the run sees the question open for the rest of
    # it. A task the withdrawn belief does not answer is left to close-out,
    # however unsupported.
    from core.investigation_tasks import load_tasks, repair_unsupported_answers, save_tasks
    old, new = _pair(case)
    tid = _answer_with(case, old)
    store = load_tasks(case)
    stale = json.loads(json.dumps(store["tasks"][0]))
    stale.update(id="task-0099", related_claim_ids=["C0098"], parts=[])
    store["tasks"].append(stale)
    save_tasks(case, store)
    r = cg.supersede(case, old, reason=f"shown wrong by {new}: the DNS log resolves it to the update mirror")
    assert r["answers_lost"] == [tid] and f"Questions {old} alone answered are reopened: {tid}." in r["note"]
    by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
    assert by_id[tid]["status"] not in ("answered", "partial")
    assert by_id[tid]["parts"][0]["status"] == "open" and not by_id[tid]["parts"][0]["claim_ids"]
    assert by_id["task-0099"]["status"] == "answered"
    assert repair_unsupported_answers(case) == ["task-0099"]
    assert load_tasks(case)["tasks"][-1]["note"].startswith("reopened at close-out: marked answered ")


def test_the_withdraw_result_bounds_the_rows_it_names(case):
    old = cg.add_claim(case, C2, confidence="LIKELY", host="CORP-WS01")["node_id"]
    node = _node(case, old)
    g = cg.load_graph(case)
    g["nodes"][old]["indicators"] = [{"type": "ip", "value": f"203.0.113.{i}", "side": "attacker"}
                                     for i in range(40, 48)]
    cg.save_graph(case, g)
    r = cg.supersede(case, old, reason="shown wrong by C0099: the addresses are the mirror pool")
    assert len(r["rows_withdrawn"]) == 5 and r["rows_withdrawn_more"] == 3 and node
    assert "+3 more" in r["note"] and "203.0.113.47" not in r["note"]


@pytest.mark.parametrize("lang,head,word", [("en", "### Withdrawn findings", "withdrawn"),
                                            ("de", "### Zurückgezogene Befunde", "zurückgezogen")])
def test_both_report_renderers_list_withdrawn_findings_with_the_quoted_reason(case, lang, head, word):
    old, new = _pair(case)
    cg.supersede(case, old, reason=f"shown wrong by {new}: the DNS log\nresolves it to the mirror")
    lines = cg.withdrawn_finding_lines(cg.load_graph(case), lang)
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith(f"- **{old}**: \"203.0.113.40 is the C2 server")
    assert f'; {word}: "shown wrong by {new}: the DNS log resolves it to the mirror"' in line
    assert 'ip "203.0.113.40" (attacker)' in line and "\n" not in line
    from unittest.mock import patch
    from core.report_projection import deterministic_section_generator, section_context
    with patch("core.case_config.get_report_language", return_value=lang):
        ctx = section_context(case, "appendix")
    assert ctx["withdrawn"] == lines
    text = deterministic_section_generator(ctx, {})
    assert head in text and line in text
    from unittest.mock import patch
    from core.report_assemble import assemble_client_report
    with patch("core.case_config.get_report_language", return_value=lang):
        report = assemble_client_report(case, compose=False)
    assert f"{head}\n\n{line}\n" in report


def test_the_no_conflict_line_says_none_was_recorded():
    from core.report_i18n import t
    assert t("no_conflicts", "en") == "No conflict between findings was recorded."
    assert t("no_conflicts", "de") == "Es wurde kein Konflikt zwischen Befunden erfasst."


def test_every_text_that_retires_the_wrong_one_names_the_withdraw_exit():
    from core.investigation_tasks import WEAK_HOW
    from tools.misc import standing_contradictions_warning
    form = 'claim.supersede(old_id="<the wrong one>", reason="shown wrong by <the other>: <what it shows>")'
    nodes = {"C0001": {"id": "C0001", "kind": "claim", "status": "new", "host": "CORP-WS01",
                       "statement": "vxupdate.exe on CORP-WS01 is malicious and beacons to 203.0.113.40 hourly."},
             "C0002": {"id": "C0002", "kind": "claim", "status": "new", "host": "CORP-WS01",
                       "statement": "vxupdate.exe on CORP-WS01 is not malicious and beacons to 203.0.113.40 hourly."}}
    warning = standing_contradictions_warning(nodes)
    assert "C0001 and C0002" in warning and form in warning
    assert 'claim.supersede(old_id="<id named>", reason="shown wrong by <new id>: <what it shows>")' in WEAK_HOW
    assert "claim.supersede(old_id=<id named>, new_id=<new id>)" in WEAK_HOW     # a confirmation or sharper value


def test_the_contradiction_warning_names_the_withdraw_exit(monkeypatch):
    import tools.misc as M
    monkeypatch.setattr(M, "standing_contradictions", lambda nodes: [
        {"older": "C0001", "newer": "C0002", "words": ["malicious"]}])
    w = M.standing_contradictions_warning({})
    assert 'claim.supersede(old_id="<the wrong one>", reason="shown wrong by <the other>' in w
    assert "claim.add_conflict" in w and "(claim.supersede)." not in w


def _label_conflict_note(case, old, new):
    from core import incident_map as IM
    IM.record_notes(case)
    cg.set_claim_indicators(case, new, [{"type": "ip", "value": "203.0.113.40", "side": "victim"}])
    keys: list[str] = []
    notes = [n for n in IM.record_notes(case, keys) if n.startswith("Current beliefs label")]
    assert len(notes) == 1 and keys == ["203.0.113.40"]
    return notes[0]


@pytest.mark.parametrize("wrong", ["older", "newer"])
def test_the_label_conflict_note_names_the_value_and_each_side_with_its_belief(case, wrong):
    """The map's note gives the model what its exits need: the value as
    written and the belief holding each label; each exit runs as written."""
    import re

    from tools import claim_tools as T
    old, new = _pair(case)
    note = _label_conflict_note(case, old, new)
    assert note.startswith(f"Current beliefs label endpoint 203.0.113.40 as attacker and benign "
                           f"(attacker by {old}; benign by {new}).")
    assert "e:" not in note and "<the wrong one>" not in note
    assert f'claim.add_conflict(statement="<what they disagree on>", claim_ids="{old},{new}")' in note
    gone, keep = (old, new) if wrong == "older" else (new, old)
    m = re.search(rf'- {keep} shows {gone} wrong: claim\.supersede\(old_id="({gone})", '
                  rf'reason="(shown wrong by {keep}: )<what it shows>"\)', note)
    r = T.supersede(old_id=m[1], reason=m[2] + "the resolver log decides it", case_dir=str(case))
    assert r["success"] and r["withdrawn"]
    assert _node(case, gone)["status"] == "withdrawn" and cg.is_current_belief(_node(case, keep))


def test_the_withdraw_result_says_a_refuted_row_is_typed_on_no_belief(case):
    old, new = _pair(case)
    note = cg.supersede(case, old, reason=f"shown wrong by {new}: the address is the update mirror")["note"]
    assert "ip 203.0.113.40 (attacker)" in note
    assert "on the belief that states it, with the side that belief gives it" in note
    assert "a row this withdrawal refutes is typed again on no belief" in note


def test_every_needs_review_text_names_the_withdraw_form(case):
    """The rerun objective, the rerun brief's goal and steps and the plan's
    revisit step close a re-read belief with one phrase: withdrawn without
    new_id when the evidence shows it wrong."""
    from agent.prompts import rerun_objective
    from core.investigation_plan import build_investigation_plan
    from core.rerun_brief import build_rerun_brief
    phrase = cg.review_outcome()
    assert 'claim.supersede(old_id="<its id>", reason="shown wrong by' in phrase and "with no new_id" in phrase
    assert "new_id only when a new belief states a corrected version" in phrase
    old, _ = _pair(case)
    g = cg.load_graph(case)
    g["nodes"][old]["status"] = "needs_review"
    cg.save_graph(case, g)
    plane = {"evidence_diff": {}, "affected_claims": [{"id": old}], "open_conflicts": []}
    assert build_rerun_brief(case, plane)["text"].count(phrase) == 2           # the goal and step 5
    steps = build_investigation_plan(case, plane, persist=False)["steps"]
    assert [s for s in steps if s["action"] == "revisit_claims" and phrase in s["summary"]]
    assert phrase in rerun_objective(None, {"claims_to_review": [old]})


def test_the_label_conflict_withdraw_exit_moves_no_second_row(case):
    """The map's note on an address labelled both ways, taken as the note
    says: the older belief also typed vxupdate.exe as the attacker's, and
    that row does not reach the benign statement."""
    old, new = _pair(case, rows=(ROW, {"type": "file", "value": "vxupdate.exe", "side": "attacker"}))
    cg.set_claim_indicators(case, new, [{"type": "ip", "value": "203.0.113.40", "side": "victim"}])
    assert cg.supersede(case, old, reason=f"shown wrong by {new}: the address is the update mirror")["success"]
    rows = _node(case, new)["indicators"]
    assert [r["value"] for r in rows] == ["203.0.113.40"] and rows[0]["side"] == "victim"


def test_the_rerun_brief_keeps_withdrawn_beliefs_as_disproven(case):
    from core.rerun_brief import build_rerun_brief, refresh_investigation_memory
    old, new = _pair(case)
    cg.supersede(case, old, reason=f"shown wrong by {new}: the DNS log resolves it to the mirror")
    mem = refresh_investigation_memory(case)
    gone = {d["id"]: d for d in mem["disproven_assumptions"]}
    assert gone[old]["withdrawn"] is True and new in gone[old]["reason"]
    text = build_rerun_brief(case, {"evidence_diff": {}, "affected_claims": [], "open_conflicts": []})["text"]
    assert "## Previously superseded or withdrawn conclusions / claims" in text
    assert f"- **{old}** withdrawn (shown wrong by {new}" in text

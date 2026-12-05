"""A part reopened by a successor silent on its kind keeps the replaced
belief as its anchor (carry: reopened_from), and the finish's part line
offers a standing belief that answers it (request_parts.part_offers): one
tied by the strict read among the linked beliefs, or one that states the
value the part printed (with nothing printed, every value the replaced
belief stated for the part), put through the update's own test so the
offered bind is taken. A successor that says the part's value is unknown
keeps no anchor. Invented fixtures only (CORP-WS01,
CORP-DC01, 10.0.0.x, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import copy

import pytest

from core import request_parts as rp
from core import work_order as W

C2 = "Which IP address was the C2 server?"
TWO = "Which IP address did the attacker use, and which IP address was the C2 server?"
OSES = "What are the operating systems of both hosts?"
X_C2 = "The C2 server was 203.0.113.9."
SILENT = "The implant on CORP-WS01 beaconed every 60 seconds."
RESTATER = "CORP-WS01 connected to 203.0.113.9 over TCP 443 at 2031-03-04 10:12:07."
BOTH_OS = "CORP-WS01 runs Windows 10 Pro and CORP-DC01 runs Windows Server 2019 Standard."
ROW_OS = "The registry of CORP-WS01 reads Windows 10 Pro and CORP-DC01 reads Windows Server 2019 Standard."


def _node(nid, statement, tier="LIKELY", status="new", host="CORP-WS01", kind="claim"):
    return {"id": nid, "kind": kind, "status": status, "statement": statement, "host": host, "confidence": tier}


def _reopened(text=C2, x=X_C2, successor=SILENT, linked=("C1",), **extra):
    """``text``'s first part bound by the analyst to C1 (``x``), then C1
    replaced by C3 (``successor``)."""
    task = {"id": "task-0001", "text": text, "parts": rp.split_request(text), "related_claim_ids": list(linked)}
    nodes = {"C1": _node("C1", x), **{k: v for k, v in extra.items()}}
    rp.assign(task, nodes, ["C1"], explicit={"p1": ["C1"]}, lenient=True, only={"p1"})
    assert task["parts"][0]["status"] == "answered"
    nodes["C1"]["status"] = "superseded"
    nodes["C3"] = _node("C3", successor)
    rp.carry(task, "C1", "C3", nodes, known_hosts=["CORP-WS01", "CORP-DC01"])
    return task, nodes


# ── carry keeps the anchor ────────────────────────────────────────────────

def test_a_silent_successor_keeps_the_anchor_and_a_correction_keeps_none():
    task, _n = _reopened()
    p1 = task["parts"][0]
    assert p1["status"] == "open" and p1["reopened_from"] == {"from": "C1", "value": "203.0.113.9"}
    corrected, _n = _reopened(successor="The C2 server was 198.51.100.7.")
    assert corrected["parts"][0]["value"] == "198.51.100.7" and "reopened_from" not in corrected["parts"][0]
    negated, _n = _reopened(successor="CORP-WS01 never connected to 203.0.113.9.")
    assert negated["parts"][0]["status"] == "open" and "reopened_from" not in negated["parts"][0]


@pytest.mark.parametrize("retraction", [
    "The C2 server address could not be determined from the beacon rows.",               # a gap
    "No C2 server address was found in the proxy logs of CORP-WS01.",                    # an absence
    "The C2 server is unknown; the beacon used a domain fronted through a CDN.",         # negated
])
def test_a_successor_that_says_the_part_is_unknown_keeps_no_anchor_and_offers_nothing(retraction):
    """The analyst withdrew the value: a standing belief that states it is
    not offered back."""
    task, nodes = _reopened(successor=retraction, C2=_node("C2", RESTATER))
    p1 = task["parts"][0]
    assert p1["status"] == "open" and "reopened_from" not in p1
    assert rp.part_offers(task, p1, nodes, ["CORP-WS01"]) == []


def test_a_replaced_belief_that_states_no_value_of_the_kind_anchors_nothing():
    """The analyst linked a belief that speaks to the part with no value of
    its kind: every candidate would restate "all" of nothing."""
    task, nodes = _reopened(text="What is the operating system of CORP-WS01?",
                            x="The operating system of CORP-WS01 was read from its SOFTWARE hive.",
                            successor="The implant beaconed every 60 seconds.", linked=("C1", "C2"), C2=_node("C2", "CORP-WS01 runs Windows 10 Pro."))
    p1 = task["parts"][0]
    assert p1["status"] == "open" and "reopened_from" not in p1
    # An anchor of no value ties nothing: a belief nobody linked is not offered by it.
    p1["reopened_from"] = {"from": "C1", "value": ""}
    task["related_claim_ids"] = ["C3"]
    assert rp.part_offers(task, p1, nodes, ["CORP-WS01"]) == []


def test_an_answer_a_limitation_and_a_retype_drop_the_anchor():
    task, nodes = _reopened()
    p1 = task["parts"][0]
    rp._answer(p1, nodes["C3"], "")
    assert "reopened_from" not in p1
    p1["reopened_from"] = {"from": "C1", "value": "203.0.113.9"}
    rp.limit(p1, "examined", "read and holds no address", [7])
    assert "reopened_from" not in p1
    stale = {"text": C2, "parts_version": "old", "parts_source": "deterministic",
             "parts": [{**rp.split_request(C2)[0], "type": "name", "reopened_from": {"from": "C1", "value": ""}}]}
    assert rp.retype_parts(stale) and stale["parts"][0]["type"] == "ip" and "reopened_from" not in stale["parts"][0]


# ── what part_offers offers ───────────────────────────────────────────────

def test_a_linked_restater_of_the_anchor_is_offered_with_the_anchor_value():
    task, nodes = _reopened(linked=("C1", "C2"), C2=_node("C2", RESTATER))
    assert rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01"]) == [("C2", "LIKELY", ["203.0.113.9"])]


@pytest.mark.parametrize("why,c2", [
    ("below the answer floor", _node("C2", RESTATER, tier="SUSPECTED")),
    ("an absence", _node("C2", "No connection to 203.0.113.9 was found on CORP-WS01.")),
])
def test_a_belief_below_the_floor_or_one_that_does_not_state_the_value_is_not_offered(why, c2):
    task, nodes = _reopened(linked=("C1", "C2"), C2=c2)
    assert rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01"]) == [], why


def test_an_unlinked_strict_answerer_is_not_offered_without_an_anchor():
    task = {"id": "task-0001", "text": C2, "parts": rp.split_request(C2), "related_claim_ids": ["C1"]}
    nodes = {"C1": _node("C1", SILENT), "C2": _node("C2", X_C2)}
    assert rp.part_offers(task, task["parts"][0], nodes) == []
    task["related_claim_ids"] = ["C1", "C2"]
    assert rp.part_offers(task, task["parts"][0], nodes) == [("C2", "LIKELY", ["203.0.113.9"])]


def test_an_anchor_restater_the_update_unlinked_is_offered():
    """update_task(related_claim_ids=...) replaces the links: the restating
    tie reads every current belief."""
    task, nodes = _reopened(linked=("C1",), C2=_node("C2", RESTATER))
    task["related_claim_ids"] = ["C3"]
    assert rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01"]) == [("C2", "LIKELY", ["203.0.113.9"])]


def test_the_two_values_of_a_connection_offer_only_the_value_the_part_printed():
    task, nodes = _reopened(text="Which IP address did the attacker use?",
                            x="The attacker at 203.0.113.7 connected to 10.0.0.5.",
                            C2=_node("C2", "10.0.0.5 received the session from 203.0.113.7."))
    assert task["parts"][0]["reopened_from"] == {"from": "C1", "value": "203.0.113.7"}
    assert rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01"]) == [("C2", "LIKELY", ["203.0.113.7"])]


def test_a_restater_of_the_printed_value_alone_is_offered_and_one_of_the_other_value_is_not():
    """The anchor is the value the part printed, not every value of the
    kind the replaced belief states beside it."""
    task, nodes = _reopened(text="Which IP address did the attacker use?",
                            x="The attacker at 203.0.113.7 connected to CORP-DC01 (10.0.0.5) over RDP.",
                            C2=_node("C2", "The attacker used 203.0.113.7 for every logon."),
                            C4=_node("C4", "The RDP session reached 10.0.0.5."))
    task["related_claim_ids"] = ["C3"]
    assert rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01", "CORP-DC01"]) == \
        [("C2", "LIKELY", ["203.0.113.7"])]


def test_a_claim_in_a_c2_clause_is_offered_for_the_c2_part_only():
    task = {"id": "task-0001", "text": TWO, "parts": rp.split_request(TWO), "related_claim_ids": ["C2"]}
    nodes = {"C2": _node("C2", "The implant reached its C2 server at 203.0.113.9 over TCP 443.")}
    attacker, c2 = task["parts"]
    assert rp.part_offers(task, attacker, nodes) == []
    assert rp.part_offers(task, c2, nodes) == [("C2", "LIKELY", ["203.0.113.9"])]


def test_a_value_another_standing_belief_names_without_stating_it_is_not_offered():
    task, nodes = _reopened(linked=("C1", "C2", "C4"), C2=_node("C2", RESTATER),
                            C4=_node("C4", "The C2 server was 203.0.113.7, not 203.0.113.9."))
    got = rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01"])
    assert all("203.0.113.9" not in vals for _c, _t, vals in got)


def test_a_plural_part_is_offered_a_belief_that_states_several_and_not_a_one_value_reading():
    task, nodes = _reopened(text=OSES, x=BOTH_OS, linked=("C1", "C2", "O1"),
                            C2=_node("C2", ROW_OS),
                            O1=_node("O1", "The registry of CORP-WS01 reads Windows 10 Pro.", kind="observation"))
    assert task["parts"][0]["reopened_from"]["from"] == "C1"
    got = rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01", "CORP-DC01"])
    assert [(c, vals) for c, _t, vals in got] == [("C2", ["Windows 10 Pro", "Windows Server 2019 Standard"])]


def test_an_off_host_belief_is_not_offered_for_a_per_host_part():
    task = {"id": "task-0001", "text": "What happened?", "related_claim_ids": ["C2", "C3"],
            "parts": [{**rp._part("s2", "initial activity on CORP-WS01", "datetime", "standard"),
                       "host": "CORP-WS01"}]}
    nodes = {"C2": _node("C2", "The initial activity was at 2031-03-04 10:02:11.", host="CORP-DC01"),
             "C3": _node("C3", "The initial activity was at 2031-03-04 09:58:40.")}
    got = rp.part_offers(task, task["parts"][0], nodes, ["CORP-WS01", "CORP-DC01"])
    assert [c for c, _t, _v in got] == ["C3"]


# ── through the case: the line, the bind, nothing stored ─────────────────

def _case(tmp_path, request_text):
    from core.investigation_tasks import reconcile_case_md
    case = tmp_path / "K"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(f"## Investigation Requests\n\n- {request_text}\n", encoding="utf-8")
    return case, reconcile_case_md(case, persist=True)["added"][0]


def _claim(case, statement, tier="LIKELY"):
    from core.claim_graph import add_claim
    return add_claim(case, statement, confidence=tier, host="CORP-WS01", enforce_validation=False)["node_id"]


def _task(case):
    from core.investigation_tasks import load_tasks
    return load_tasks(case)["tasks"][0]


def _reopened_case(tmp_path, text=C2, restaters=(RESTATER,)):
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, text)
    x = _claim(case, X_C2)
    others = [_claim(case, s) for s in restaters]
    assert update_task(case, tid, related_claim_ids=[x, *others], parts={"p1": {"claim_ids": [x]}})["success"]
    assert supersede(case, x, _claim(case, SILENT), reason="reworded")["success"]
    return case, tid, others


def test_the_offered_belief_bound_through_the_update_answers_the_part(tmp_path):
    from core.investigation_tasks import update_task
    case, tid, (c2,) = _reopened_case(tmp_path)
    assert update_task(case, tid, related_claim_ids=[])["success"]       # the update drops every link
    lines = W.open_work_lines(W.open_work(None, str(case), derived=False))
    call = f'misc.update_investigation_task({tid}, parts={{"p1": {{"claim_ids": ["{c2}"]}}}})'
    assert lines == [
        "Question parts still open: a part whose line names a finding is bound to it with the call that line "
        f"gives when the finding answers it; for the rest, {W.PART_HOW}; a part left open is stated as open in "
        "the report:",
        f"- {tid} p1 Which IP address was the C2 server (ip): {c2} [LIKELY] states 203.0.113.9; if it answers the "
        f"part, bind it: {call}"]
    assert update_task(case, tid, parts={"p1": {"claim_ids": [c2]}})["success"]
    p1 = _task(case)["parts"][0]
    assert (p1["status"], p1["value"], p1["claim_ids"]) == ("answered", "203.0.113.9", [c2])
    assert "reopened_from" not in p1


def test_findings_that_differ_are_listed_with_no_single_finding_call(tmp_path):
    case, tid, (c2, c4) = _reopened_case(tmp_path, restaters=(X_C2.replace(".9", ".7"), RESTATER))
    lines = W.open_work_lines(W.open_work(None, str(case), derived=False))
    assert lines[1] == (f"- {tid} p1 Which IP address was the C2 server (ip): {c2} [LIKELY] states 203.0.113.7; "
                        f"{c4} [LIKELY] states 203.0.113.9; they differ: read evidence for it, then bind the one "
                        'the reads support (parts={"p1": {"claim_ids": ["<id>"]}})')
    assert "misc.update_investigation_task(" not in "\n".join(lines[1:])


def test_an_offered_part_leaves_the_read_list_and_nothing_is_stored(tmp_path):
    case, tid, (c2,) = _reopened_case(tmp_path, text=f"{C2} When did the first beacon leave CORP-WS01?")
    before = copy.deepcopy(_task(case))
    work = W.open_work(None, str(case), derived=False)
    shown = copy.deepcopy(work["parts"])
    lines = W.open_work_lines(work)
    assert lines[1].startswith(f"- {tid}: read evidence for p2 When did the first beacon leave CORP-WS01")
    assert "p1" not in lines[1] and lines[2].startswith(f"- {tid} p1 Which IP address was the C2 server (ip): {c2}")
    assert _task(case) == before and work["parts"] == shown
    summary = W.open_work_summary(work)
    assert "bound to it" not in summary and summary.endswith(f"For the parts: {W.PART_HOW}.")


def test_without_an_offer_the_head_and_the_lines_are_as_before(tmp_path):
    case, tid = _case(tmp_path, C2)
    lines = W.open_work_lines(W.open_work(None, str(case), derived=False))
    assert lines == [f"Question parts still open: {W.PART_HOW}; a part left open is stated as open in the report:",
                     f"- {tid}: read evidence for p1 Which IP address was the C2 server (ip)"]

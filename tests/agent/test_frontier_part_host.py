"""A frontier finding named for a part on another host than its own (agent.
frontier.SubmitApplier._serve_parts): the part refuses it by the host rule,
the finding is never withdrawn for that, and it is bound to the open part
that asks the same of its own host only after every part it named was
tried. Invented fixtures only (CORP-DC01, CORP-WS01, jane.doe, svc_kit.exe,
dates in 2031)."""
from __future__ import annotations

import json

import pytest

from agent.frontier import SubmitApplier
from core import request_parts as rp
from tests.agent.test_frontier_submit import (
    _FINDING,
    _SERVE_PARTS,
    _env,
    _GraphAgent,
    _item,
    _run,
)

RAN = {**_FINDING, "entities": []}     # recorded on CORP-WS01, names CORP-WS01 only


@pytest.fixture
def served(tmp_path, monkeypatch):
    """A request with the per-host standard parts of two hosts, the real
    part gates behind _serve_parts, and a record path that writes beliefs."""
    case, log, m = _env(tmp_path, monkeypatch)
    monkeypatch.setattr(SubmitApplier, "_serve_parts", _SERVE_PARTS)
    task = {"id": "task-0001", "text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
    rp.ensure_parts(task)
    rp.ensure_standard_parts(task, ["CORP-DC01", "CORP-WS01"])
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [task]}), encoding="utf-8")
    agent = _GraphAgent([])
    agent.case = case
    return case, SubmitApplier(agent, case, m, _item(log), "join_hit")


def _ref(case, host, text):
    return "task-0001/" + _part(case, host, text)["id"]


def _part(case, host, text):
    from core.investigation_tasks import load_tasks
    return next(p for p in load_tasks(case)["tasks"][0]["parts"] if p.get("host") == host
                and p["text"] == f"{text} on {host}")


def _withdrawn(case):
    from core.claim_graph import load_graph
    return [n for n in load_graph(case)["nodes"].values() if n.get("status") == "withdrawn"]


def test_a_later_named_part_on_the_findings_host_takes_it_before_any_sibling(served):
    case, ap = served
    finding = {**RAN, "bears_on": [_ref(case, "CORP-DC01", "attacker actions"), _ref(case, "CORP-WS01", "persistence")]}
    assert ap({"findings": [finding]}, _run(), False) is None
    assert ap.out["findings"] == 1 and ap.out["observations"] == 0 and not _withdrawn(case)
    assert _part(case, "CORP-WS01", "persistence")["claim_ids"] == ap.out["claims"]
    assert _part(case, "CORP-WS01", "attacker actions")["status"] == "open"     # the sibling was not tried
    assert _part(case, "CORP-DC01", "attacker actions")["status"] == "open"


def test_a_finding_named_only_for_another_hosts_part_is_bound_to_its_own_hosts_open_part(served):
    case, ap = served
    reply = ap({"findings": [{**RAN, "bears_on": [_ref(case, "CORP-DC01", "attacker actions")]}], "partial": True},
               _run(), False)
    sibling = _part(case, "CORP-WS01", "attacker actions")
    assert sibling["status"] == "answered" and sibling["claim_ids"] == ap.out["claims"]
    assert _part(case, "CORP-DC01", "attacker actions")["status"] == "open"
    assert ap.out["findings"] == 1 and ap.out["observations"] == 0 and not _withdrawn(case)
    assert f"it answers task-0001/{sibling['id']} (attacker actions on CORP-WS01)" in reply
    assert "which is on CORP-DC01" in reply


def test_with_its_own_hosts_part_answered_the_finding_is_kept_and_the_reply_names_the_host_refusal(served):
    case, ap = served
    assert ap({"findings": [{**RAN, "bears_on": [_ref(case, "CORP-WS01", "attacker actions")]}]}, _run(), False) is None
    first = list(ap.out["claims"])
    other = {**RAN, "statement": "svc_kit.exe was started by jane.doe from C:\\Users\\Public on CORP-WS01.",
             "bears_on": [_ref(case, "CORP-DC01", "attacker actions")]}
    assert ap({"findings": [other]}, _run(), False) is None
    reply = ap.out["notes"][-1]      # a final submit: the item's record carries it
    assert ap.out["findings"] == 2 and ap.out["observations"] == 0 and not _withdrawn(case)
    assert _part(case, "CORP-WS01", "attacker actions")["claim_ids"] == first      # no rebind
    assert _part(case, "CORP-DC01", "attacker actions")["status"] == "open"
    assert "it is kept as a finding and answers no part" in reply
    assert "is on CORP-DC01, and the finding is recorded on CORP-WS01 and does not name CORP-DC01" in reply


def test_a_gap_named_for_another_hosts_part_is_still_an_observation(served):
    case, ap = served
    gap = {**RAN, "statement": "It could not be determined what ran.",
           "bears_on": [_ref(case, "CORP-DC01", "attacker actions")]}
    assert ap({"findings": [gap]}, _run(), False) is None
    assert ap.out["findings"] == 0 and ap.out["observations"] == 1 and len(_withdrawn(case)) == 1
    assert _part(case, "CORP-WS01", "attacker actions")["status"] == "open"


def test_a_host_less_finding_its_cited_reads_place_is_bound_to_that_hosts_open_part(served):
    """A finding recorded on no host that names none, every cited call a
    read of CORP-WS01's evidence: named for CORP-DC01's part, it is refused
    by the host rule and the sibling retry binds CORP-WS01's part."""
    from core.claim_graph import add_claim, load_graph, save_graph
    case, ap = served
    cid = add_claim(case, "An outbound RDP session of jane.doe to 10.0.0.9 began at 2031-03-01 16:40:12 UTC.",
                    confidence="CONFIRMED", enforce_validation=False)["node_id"]
    graph = load_graph(case)
    graph["nodes"][cid].update(call_hosts={"6": ["CORP-WS01"]}, analyst_call_ids=[6])
    save_graph(case, graph)
    assert ap._serve_parts(cid, [_ref(case, "CORP-DC01", "attacker actions")]) == ""
    sibling = _part(case, "CORP-WS01", "attacker actions")
    assert sibling["status"] == "answered" and sibling["claim_ids"] == [cid]
    assert _part(case, "CORP-DC01", "attacker actions")["status"] == "open"
    assert "the part on the host it is on by its statement or its cited reads" in ap.part_note

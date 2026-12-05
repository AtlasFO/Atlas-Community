"""A part is judged alone, and on a supersession by the judgement that
closed it: a belief named for one part answers that part only, and the
successor of a belief keeps the parts that belief answered when it still
answers them, the analyst's stamp included, and reopens the others. Run
through claim_graph.supersede, the path every supersession takes. Invented
fixtures only (CORP-WS01, jane.doe, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import pytest

from core import request_parts as rp

LOGON = "When did jane.doe log on to CORP-WS01, and from which address?"
NETWORK = "Network — the delivery IP and the C2 IP."
AT = "jane.doe logged on to CORP-WS01 at 2031-03-02 09:50 UTC."


def _case(tmp_path, request_text):
    from core.investigation_tasks import reconcile_case_md
    case = tmp_path / "K"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(f"## Investigation Requests\n\n- {request_text}\n", encoding="utf-8")
    return case, reconcile_case_md(case, persist=True)["added"][0]


def _claim(case, statement, **kw):
    from core.claim_graph import add_claim
    return add_claim(case, statement, confidence="LIKELY", host="CORP-WS01", enforce_validation=False,
                     **kw)["node_id"]


def _task(case):
    from core.investigation_tasks import load_tasks
    return load_tasks(case)["tasks"][0]


def _parts(case):
    return {p["id"]: p for p in _task(case)["parts"]}


def test_assign_answers_only_the_parts_it_is_asked_about():
    task = {"text": NETWORK, "parts": rp.split_request(NETWORK)}
    node = {"id": "C1", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "",
            "statement": "The delivery IP is 203.0.113.44 and the C2 IP is 203.0.113.80."}
    nodes = {"C1": node}
    assert rp.assign(task, nodes, ["C1"], only={"p2"}) == ["p2"]
    assert [p["status"] for p in task["parts"]] == ["open", "answered"]
    assert rp.assign(task, nodes, ["C1"], only=set()) == []
    assert rp.assign(task, nodes, ["C1"]) == ["p1"]


def test_a_belief_named_for_one_part_answers_only_that_part(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, NETWORK)
    both = _claim(case, "The delivery IP is 203.0.113.44 and the C2 IP is 203.0.113.80.")
    assert update_task(case, tid, parts={"p1": {"claim_ids": [both]}})["success"]
    parts = _parts(case)
    assert (parts["p1"]["status"], parts["p1"]["value"]) == ("answered", "203.0.113.44")
    assert parts["p2"]["status"] == "open" and _task(case)["status"] == "partial"


def test_a_successor_that_gaps_one_part_reopens_it_and_keeps_the_other(tmp_path):
    """Both parts closed by the analyst on one belief; the successor still
    states the delivery address and states a gap for the C2 address. A
    supersession is no naming: the gapped part reopens, whatever the
    statement as a whole asserts."""
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, NETWORK)
    old = _claim(case, "Network: delivery IP is 203.0.113.44; the C2 IP is 203.0.113.80.")
    assert update_task(case, tid, status="answered", related_claim_ids=[old],
                       parts={"p1": {"claim_ids": [old]}, "p2": {"claim_ids": [old]}})["success"]
    assert _task(case)["status"] == "answered"
    new = _claim(case, "Network: delivery IP is 203.0.113.44; the C2 IP could not be established.")
    assert supersede(case, old, new, reason="the C2 address did not hold on a re-read")["success"]
    parts = _parts(case)
    assert (parts["p1"]["status"], parts["p1"]["value"], parts["p1"]["claim_ids"], parts["p1"].get("closed_by")) == (
        "answered", "203.0.113.44", [new], "analyst")
    assert parts["p2"]["status"] == "open" and parts["p2"]["claim_ids"] == [] and "closed_by" not in parts["p2"]
    assert _task(case)["status"] == "partial"


def test_the_same_words_recorded_again_keep_a_part_closed_by_value(tmp_path):
    """The analyst's naming waives the qualifier the binder asks of a belief
    that is only linked; the successor is judged as that naming was."""
    from core.claim_graph import load_graph, supersede, upsert_claim_from_finding
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, LOGON)
    old = _claim(case, AT)
    assert update_task(case, tid, parts={"p1": {"claim_ids": [old]}})["success"]
    before = _parts(case)["p1"]
    assert before["status"] == "answered" and before["closed_by"] == "analyst" and before["value"]
    new = upsert_claim_from_finding(case, statement=AT, confidence="CONFIRMED", host="CORP-WS01",
                                    finding_call_id=7, fresh=True)["claim_id"]
    assert new != old and load_graph(case)["nodes"][new]["statement"] == AT
    assert supersede(case, old, new, reason="recorded again at a higher tier")["success"]
    parts = _parts(case)
    # the printed value's source follows the supersession: the old id is never withdrawn later
    assert before["value_from"] == old and parts["p1"] == {**before, "claim_ids": [new], "value_from": new}
    assert parts["p2"]["status"] == "open" and _task(case)["status"] == "partial"


def test_a_sharper_successor_keeps_the_answer_and_closes_no_sibling(tmp_path):
    """The successor adds the address the second part asks for. It keeps the
    part its predecessor answered; the second part stays open until the
    analyst names a belief for it."""
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, LOGON)
    old = _claim(case, AT)
    assert update_task(case, tid, parts={"p1": {"claim_ids": [old]}})["success"]
    new = _claim(case, AT[:-1] + " from 203.0.113.7.")
    assert supersede(case, old, new, reason="the source address was read")["success"]
    parts = _parts(case)
    assert (parts["p1"]["status"], parts["p1"]["claim_ids"], parts["p1"].get("closed_by")) == (
        "answered", [new], "analyst")
    assert parts["p2"]["status"] == "open" and _task(case)["status"] == "partial"
    assert update_task(case, tid, parts={"p2": {"claim_ids": [new]}})["success"]
    assert _parts(case)["p2"]["claim_ids"] == [new] and _task(case)["status"] == "answered"


def test_a_successor_that_is_a_gap_reopens_the_part(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, LOGON)
    old = _claim(case, AT)
    assert update_task(case, tid, parts={"p1": {"claim_ids": [old]}})["success"]
    new = _claim(case, "When jane.doe logged on to CORP-WS01 could not be determined: the Security log was cleared.")
    assert supersede(case, old, new, reason="the logon record was read from the wrong host")["success"]
    parts = _parts(case)
    assert parts["p1"]["status"] == "open" and parts["p1"]["claim_ids"] == [] and "closed_by" not in parts["p1"]
    assert _task(case)["status"] in ("in_progress", "open")


class TestAStrictKindLinkedByTheAnalyst:
    """A part of a kind a link answers only through a read value, closed by
    the analyst on a belief that states none (the structural close): no
    typed test can re-judge it, so it follows the belief. It stays with a
    successor that is the same finding and reopens for any other."""

    BEACON = "The C2 IP of the beacon on CORP-WS01 is held in its encrypted configuration block in memory."

    def _closed(self, tmp_path):
        from core.investigation_tasks import update_task
        case, tid = _case(tmp_path, NETWORK)
        old = _claim(case, self.BEACON)
        assert update_task(case, tid, parts={"p2": {"claim_ids": [old]}})["success"]
        part = _parts(case)["p2"]
        assert rp._needs_read_value(part) and (part["status"], part["value"]) == ("answered", "")
        assert part["bound_by"] == "analyst" and part["closed_by"] == "analyst"
        return case, old, part

    def test_the_same_finding_recorded_again_keeps_the_link(self, tmp_path):
        from core.claim_graph import supersede, upsert_claim_from_finding
        case, old, before = self._closed(tmp_path)
        new = upsert_claim_from_finding(case, statement=self.BEACON, confidence="CONFIRMED", host="CORP-WS01",
                                        finding_call_id=7, fresh=True)["claim_id"]
        assert supersede(case, old, new, reason="recorded again at a higher tier")["success"]
        assert _parts(case)["p2"] == {**before, "claim_ids": [new]}

    @pytest.mark.parametrize("successor", [
        # Its own negation: never the same finding.
        "The C2 IP of the beacon on CORP-WS01 is not held in its encrypted configuration block in memory.",
        # Other words: another statement, which the analyst has not named.
        "A scheduled task on CORP-WS01 started the backup agent at 2031-03-02 02:00 UTC.",
    ])
    def test_another_statement_reopens_the_part(self, tmp_path, successor):
        from core.claim_graph import supersede
        case, old, _before = self._closed(tmp_path)
        new = _claim(case, successor)
        assert supersede(case, old, new, reason="the earlier reading did not hold")["success"]
        part = _parts(case)["p2"]
        assert part["status"] == "open" and part["claim_ids"] == [] and "bound_by" not in part

    def test_with_the_guard_off_only_the_same_statement_keeps_the_link(self, tmp_path, monkeypatch):
        """The knob switches the record-time relation off, not the link: a
        successor with the same statement is the same finding whatever the
        knob; one the relation alone would have kept reopens."""
        from core.claim_graph import supersede, upsert_claim_from_finding
        monkeypatch.setenv("ATLAS_FINDING_NEAR_DUPLICATE_MIN", "off")
        case, old, before = self._closed(tmp_path)
        new = upsert_claim_from_finding(case, statement="  " + self.BEACON.upper(), confidence="CONFIRMED",
                                        host="CORP-WS01", finding_call_id=7, fresh=True)["claim_id"]
        assert supersede(case, old, new, reason="recorded again at a higher tier")["success"]
        assert _parts(case)["p2"] == {**before, "claim_ids": [new]}
        sharper = _claim(case, self.BEACON[:-1] + ", read at offset 4096.")
        assert supersede(case, new, sharper, reason="the offset was read")["success"]
        assert _parts(case)["p2"]["status"] == "open"

"""A question the depth hold keeps ``partial`` loads ``partial`` and every
writer that compares its status compares the same derivation
(investigation_tasks.effective_status): reading such a case saves nothing,
stamps nothing and marks nothing dirty, however often it is read. Invented
fixtures only (CASE-A, CORP-WS01, CORP-WS02, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import investigation_tasks as it
from core.request_parts import derive_status
from tests.core.test_contents_index import case  # noqa: F401
from tests.core.test_depth_read import _answer, _ask, _mixed


def _stored(case, status: str) -> None:
    """The task file as a writer left it (``answered``: a store written
    before the hold applied at the comparers), with no dirty marker."""
    path = it.tasks_path(case)
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["tasks"][0]["status"] = status
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    (case / ".atlas" / "orchestrator.dirty").unlink(missing_ok=True)


def _held(case, monkeypatch, arm: str, stored: str) -> str:
    """One host-wide question, every part answered, held: by the real ledger
    (a host with classes not read) or by a patched hold."""
    if arm == "ledger":
        _mixed(case)
    else:
        monkeypatch.setattr(it, "depth_hold", lambda _c, t: (bool(t.get("parts")), "held"))
    tid = _ask(case)
    _answer(case, tid)
    _stored(case, stored)
    return tid


def _stamp(case):
    p = it.tasks_path(case)
    return p.read_bytes(), p.stat().st_mtime_ns


ARMS = [(a, s) for a in ("ledger", "patched") for s in ("answered", "partial")]


@pytest.mark.parametrize("arm,stored", ARMS)
def test_reconcile_leaves_a_held_question_as_stored_and_it_loads_partial(case, monkeypatch, arm, stored):
    _held(case, monkeypatch, arm, stored)
    t = it.load_tasks(case)["tasks"][0]
    assert t["status"] == "partial" and derive_status(t) == "answered"
    assert it.effective_status(None, t) == derive_status(t)
    before = _stamp(case)
    for _ in range(2):
        r = it.reconcile_case_md(case)
        assert r["tasks"][0]["status"] == "partial"
    assert _stamp(case) == before
    assert not (case / ".atlas" / "orchestrator.dirty").exists()
    assert it.load_tasks(case)["tasks"][0]["status"] == "partial"


@pytest.mark.parametrize("arm,stored", ARMS)
def test_repair_with_current_support_reopens_nothing_and_saves_nothing(case, monkeypatch, arm, stored):
    _held(case, monkeypatch, arm, stored)
    before = _stamp(case)
    assert it.repair_unsupported_answers(case) == []
    assert _stamp(case) == before and not (case / ".atlas" / "orchestrator.dirty").exists()


def test_a_request_added_still_saves_and_a_lifted_hold_loads_answered(case, monkeypatch):
    _held(case, monkeypatch, "patched", "answered")
    before = _stamp(case)
    (case / "CASE.md").write_text("## Investigation Requests\n\n- What happened on the hosts?\n"
                                  "- Which account logged on to CORP-WS01?\n", encoding="utf-8")
    r = it.reconcile_case_md(case)
    assert len(r["added"]) == 1 and _stamp(case) != before
    assert r["tasks"][0]["status"] == "partial"
    monkeypatch.setattr(it, "depth_hold", lambda _c, _t: (False, ""))
    assert it.load_tasks(case)["tasks"][0]["status"] == "answered"


def test_parts_a_reconcile_writes_are_asked_the_hold_again(case, monkeypatch):
    """A legacy answered task without parts loads ``answered`` (no part, no
    hold); the parts this reconcile writes answer it, and the hold the load
    never asked applies to them, in the result and in the file."""
    calls = []
    monkeypatch.setattr(it, "depth_hold", lambda _c, t: (calls.append(t["id"]) or bool(t.get("parts")), ""))
    from core.claim_graph import add_claim
    q = "What happened on CORP-WS01?"
    (case / "CASE.md").write_text(f"## Investigation Requests\n\n- {q}\n", encoding="utf-8")
    cid = add_claim(case, "The attacker ran svc_kit.exe on CORP-WS01 at 2031-03-10 14:02:00.",
                    confidence="LIKELY", host="CORP-WS01")["node_id"]
    it.save_tasks(case, {"tasks": [{"id": "task-0001", "text": q, "status": "answered",
                                    "related_claim_ids": [cid]}], "next_id": 2})
    r = it.reconcile_case_md(case)
    t = r["tasks"][0]
    assert t["parts"] and derive_status(t) == "answered" and calls
    assert t["status"] == "partial"
    assert json.loads(it.tasks_path(case).read_text(encoding="utf-8"))["tasks"][0]["status"] == "partial"
    assert it.load_tasks(case)["tasks"][0]["status"] == "partial"


def test_two_scans_leave_a_held_question_byte_equal_and_the_dry_scan_shows_it_partial(case, monkeypatch):
    from core.incremental import plane_a_scan
    _held(case, monkeypatch, "patched", "answered")
    plane_a_scan(case, persist=True)
    stamp = it.tasks_path(case).read_bytes()
    plane_a_scan(case, persist=True)
    assert it.tasks_path(case).read_bytes() == stamp
    dry = plane_a_scan(case, persist=False)
    assert [t["status"] for t in dry["task_reconcile"]["tasks"]] == ["partial"]


def test_a_composed_answer_stays_a_hit_over_two_projections(case, monkeypatch):
    from core import answer_synthesis as A
    from core.case_config import get_report_language
    from dashboard.read_models import load_claim_graph, questions_projection
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "1")
    tid = _held(case, monkeypatch, "ledger", "answered")
    task = it.load_tasks(case)["tasks"][0]
    graph = load_claim_graph(str(case))
    graph["_case_dir"] = str(case)
    questions = A.competing_questions([task])
    sheet = A.answer_sheet(task, graph, questions, language=get_report_language(str(case)), case_dir=str(case))
    assert sheet["beliefs"]
    text = f"No attacker activity was found on the hosts [{sheet['beliefs'][0][0]}]."
    A._save_cache(case, {A.compose_cache_key(tid): {
        "fingerprint": A.sheet_fingerprint(sheet, graph), "text": text, "sentences": A.parse_composed(text)}})
    for _ in range(2):
        card = questions_projection(str(case))["questions"][0]
        assert card["answer"].get("composed") is True, card["answer"]
        assert card["status"] == "partial"

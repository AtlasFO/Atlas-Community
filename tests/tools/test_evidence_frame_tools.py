"""The evidence frame at the tools: record_finding stamps the evaluation on
the claim only at CONFIRMED, and the call whose write switched a neutral
brief's frame says so once on its result, logs the switch into the trace
and seeds the intake's precautions. Invented fixtures only (CASE-A,
CORP-WS01, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

from core import claim_graph as cg
from core import indicators as I
from core.execution_log import ExecutionLog

BRIEF = "# Case\n\n## Case Metadata\n\n| Field | Value |\n|---|---|\n| **Case ID** | CASE-A |\n"
ADDR = "203.0.113.7"
STDOUT = f"2031-02-04 12:06:28 tool.exe CORP-WS01 -> {ADDR}:443 ESTABLISHED"
DESC = f"tool.exe on CORP-WS01 opened a connection to {ADDR} on port 443"
ROW = {"type": "ip", "value": ADDR, "side": "attacker"}


def _evaluate_stub(verdict: str):
    def fake(finding, supporting_evidence, case_context="", input_call_ids=None):
        from core.execution_log import log
        cid = log.record_reason_call(
            "reason_evaluate_finding", True, f"VERDICT: {verdict}\n1. EVIDENCE SUPPORT - cited.", {},
            inputs={"user_message": f"FINDING:\n{finding}\n\nSUPPORTING EVIDENCE:\n{supporting_evidence}"},
            input_call_ids=input_call_ids)
        return {"success": True, "conclusion": f"VERDICT: {verdict}", "_atlas_call_id": cid}
    return fake


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "1")
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"), \
            patch("tools.misc._confirmed_presence", lambda *a, **k: None):
        yield


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text(BRIEF, encoding="utf-8")
    return root


@pytest.fixture
def log(case, monkeypatch):
    lg = ExecutionLog()
    lg.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
    lg.record_dair_call("Analyze", "", False, "", "", "stay", "")
    monkeypatch.setattr("core.execution_log.log", lg)
    return lg


@pytest.fixture
def seeded(monkeypatch):
    calls = []
    monkeypatch.setattr("core.ir_playbook.seed_from_intake", lambda cd: calls.append(str(cd)) or {})
    return calls


def _record(log, tier="CONFIRMED", verdict="SUPPORTED", desc=DESC, rows=(ROW,)):
    from tools.misc import record_finding
    tid = log.record_tool_call("netscan", True, False, 0, 0, stdout_excerpt=STDOUT)
    with patch("tools.reasoning.reason_evaluate_finding", _evaluate_stub(verdict)):
        return record_finding(desc, tier, "netscan", linked_call_id=tid, input_call_ids=[tid],
                              supporting_evidence=f"netscan: {STDOUT}", host="CORP-WS01",
                              indicators=[dict(r) for r in rows])


def _switches(log):
    return [e for e in log._entries if e.get("type") == "frame_switched"]


def test_a_confirmed_finding_switches_once_and_says_so_on_its_result(case, log, seeded):
    r = _record(log)
    assert r["success"] and r["confidence"] == "CONFIRMED", r
    node = cg.load_graph(case)["nodes"][r["claim_id"]]
    assert node["evaluate_call_id"] == r["evaluation"]["call_id"]
    assert I.frame_for(case) == "incident"
    assert r["frame_note"].startswith("# SYSTEM OWNER: NOT NAMED, INCIDENT ESTABLISHED BY THE EVIDENCE")
    # Logged at the write, so a switch on the run's last call is in the trace.
    [event] = _switches(log)
    assert event["claims"] == [r["claim_id"]] and event["evaluate_call_ids"] == [r["evaluation"]["call_id"]]
    assert event["tool"] == "record_finding" and seeded == [str(case)]
    again = _record(log, desc=f"tool.exe on CORP-WS01 sent 4 KB to {ADDR} over port 443")
    assert again["success"] and "frame_note" not in again
    assert len(_switches(log)) == 1 and len(seeded) == 1


@pytest.mark.parametrize("tier, verdict", [("LIKELY", "SUPPORTED"), ("LIKELY", "CHALLENGED")])
def test_below_confirmed_no_evaluation_is_stamped_and_nothing_switches(case, log, seeded, tier, verdict):
    r = _record(log, tier=tier, verdict=verdict)
    assert r["success"] and r["confidence"] == tier, r
    assert "evaluate_call_id" not in cg.load_graph(case)["nodes"][r["claim_id"]]
    assert I.frame_for(case) == "neutral" and "frame_note" not in r
    assert not _switches(log) and not seeded


def test_a_confirmed_request_lowered_on_the_way_does_not_switch(case, log, seeded):
    """SUPPORTED at CONFIRMED, then lowered to LIKELY because the presence
    of the cited values could not be checked: the evaluation is no basis."""
    with patch("tools.misc._confirmed_presence", side_effect=RuntimeError("no index")):
        r = _record(log)
    assert r["success"] and r["confidence"] == "LIKELY" and r["tier_auto_downgraded_from"] == "CONFIRMED", r
    assert "evaluate_call_id" not in cg.load_graph(case)["nodes"][r["claim_id"]]
    assert I.frame_for(case) == "neutral" and "frame_note" not in r and not _switches(log) and not seeded


def test_rows_added_to_a_confirmed_claim_switch_at_add_indicators(case, log, seeded):
    from tools.claim_tools import add_indicators
    r = _record(log, rows=())
    assert r["success"] and r["confidence"] == "CONFIRMED", r
    assert I.frame_for(case) == "neutral" and "frame_note" not in r
    out = add_indicators(r["claim_id"], [dict(ROW)], case_dir=str(case))
    assert out["success"] and out["frame_note"].startswith("# SYSTEM OWNER: NOT NAMED, INCIDENT"), out
    assert [e["tool"] for e in _switches(log)] == ["claim.add_indicators"] and len(seeded) == 1


def test_a_supersession_that_carries_the_row_switches_at_supersede(case, log, seeded):
    from tools.claim_tools import supersede
    old = cg.upsert_claim_from_finding(str(case), statement=DESC, confidence="LIKELY", host="CORP-WS01",
                                       finding_call_id=3, indicators=[dict(ROW)])["claim_id"]
    r = _record(log, rows=(), desc=f"tool.exe on CORP-WS01 held a session to {ADDR} for 40 minutes")
    assert r["success"] and r["confidence"] == "CONFIRMED" and "frame_note" not in r, r
    out = supersede(old, r["claim_id"], reason="the sharper claim restates it at CONFIRMED", case_dir=str(case))
    assert out["success"], out
    assert out["frame_note"].startswith("# SYSTEM OWNER: NOT NAMED, INCIDENT")
    assert [e["tool"] for e in _switches(log)] == ["claim.supersede"]


def test_a_fresh_start_keeps_a_standing_basis_and_drops_a_lapsed_one(case, log, seeded):
    from tools.misc import clear_case_run
    r = _record(log)
    marker = case / I.FRAME_FILE
    clear_case_run(str(case))
    assert marker.is_file() and I.frame_for(case) == "incident"
    cg.supersede(str(case), r["claim_id"], "", reason="withdrawn: the cited rows show another host")
    clear_case_run(str(case))
    assert not marker.is_file() and I.frame_for(case) == "neutral"

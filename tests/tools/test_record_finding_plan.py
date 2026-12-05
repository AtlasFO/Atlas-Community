"""A recorded finding and the response plan: the finding's validated
techniques are kept on its claim, and the class plan is built again
whatever tier the finding is recorded at. Invented fixtures only
(CORP-WS01, 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core.execution_log import ExecutionLog

OUTPUT = "RunCount 3 Path D:\\Tools\\keylog31.exe LastRun 2031-03-27 09:33:20"
FINDING = ("keylog31.exe, a keylogger, was executed 3 times from D:\\Tools\\keylog31.exe on CORP-WS01; its "
           "repeated execution constitutes keylogging of the user's input (T1056.001).")
RANSOM = "Files on CORP-WS01 were encrypted by the ransomware."


@pytest.fixture(autouse=True)
def _quiet(monkeypatch, tmp_path):
    # A minimal ATT&CK table, so the technique gate does not depend on the
    # machine-local cache.
    from tools.mitre import _load_json
    table = tmp_path / "mitre_techniques.json"
    table.write_text(json.dumps({"techniques": {"T1056.001": {
        "name": "Input Capture: Keylogging", "tactic": "collection"}}}), encoding="utf-8")
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    _load_json.cache_clear()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"), \
         patch("tools.correlate.DEFAULT_MITRE_PATH", str(table)):
        yield
    _load_json.cache_clear()


@pytest.fixture
def case(tmp_path):
    (tmp_path / ".atlas").mkdir()
    (tmp_path / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    (tmp_path / "CASE.md").write_text("**Case ID:** PLAN\n**System owner:** victim\n", encoding="utf-8")
    return tmp_path


def _record(case, **kw):
    from tools.misc import record_finding
    log = ExecutionLog()
    log.configure("PLAN", str(case / "trace.json"), save_session=False)
    log.record_dair_call("Analyze", "", False, "", "", "stay", "")
    cid = log.record_tool_call("ez.pecmd -d mnt/host/fs/Windows/Prefetch", True, False, 0, 0, stdout_excerpt=OUTPUT)
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        return record_finding(description=FINDING, confidence="SUSPECTED", source="ez.pecmd", linked_call_id=cid,
                              input_call_ids=[cid], host="CORP-WS01", supporting_evidence=OUTPUT, **kw)


def test_the_validated_techniques_are_kept_on_the_claim(case):
    from core.claim_graph import load_graph
    r = _record(case, mitre_techniques=["T1056.001"])
    assert r.get("success"), r
    assert not any(t.get("relevance") == "unsupported" for t in r["validated_techniques"])
    assert load_graph(case)["nodes"][r["claim_id"]]["validated_techniques"] == ["T1056.001"]


def test_a_finding_below_likely_still_builds_the_plan_and_gets_no_ask(case):
    from core.claim_graph import add_claim
    from core.recommendations import build_catalog
    # A belief no derivation ran for (a claim added by another path) and a
    # finding recorded below LIKELY: the record brings the plan up to date.
    add_claim(case, statement=RANSOM, confidence="LIKELY", host="CORP-WS01")
    assert build_catalog(case)["recommendations"] == []
    r = _record(case)
    assert r.get("success"), r
    assert "plan_ask" not in r and "derived_recommendations" not in r
    rows = [x for x in build_catalog(case)["recommendations"] if x["act"] == "isolate"]
    assert len(rows) == 1 and rows[0]["objects"] == ["CORP-WS01"]

"""A disposition is withdrawn by its call id through claim.supersede, with a
reason, once; its values are ruled on no more, and the readers of
dispositions (the recurring-indicator scan, the series word rule, the prior
knowledge block) drop it. A refused finding keeps its own withdrawal path.
Invented case data only (CORP-WS01, 203.0.113.x, 2031)."""
from __future__ import annotations

import pytest

from core import middleware
from core.execution_log import ExecutionLog, withdrawn_dispositions

SAID = "203.0.113.9 is the site's VPN gateway: no indicator"
WHY = "call 14 shows 203.0.113.9 fetching the payload at 2031-03-04 09:12"


@pytest.fixture
def log(tmp_path, monkeypatch):
    lg = ExecutionLog()
    lg.configure("CASE-A", str(tmp_path / "trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", lg)
    return lg


def _supersede(log, tmp_path, old_id, reason, new_id=""):
    """The tool call as the wrapped tool leaves it in the trace."""
    from tools.claim_tools import supersede
    before = len(log._entries)
    result = supersede(old_id, new_id, reason=reason, case_dir=str(tmp_path))
    middleware._trace_success_baseline("claim_supersede", 0.1, before, result=result,
                                       args={"old_id": old_id, "new_id": new_id, "reason": reason})
    return result


def _disposition(log):
    shown = log.record_tool_call("tshark -r capture.pcap", True, False, 0, 0,
                                 stdout_excerpt="09:12 203.0.113.9 -> CORP-WS01 tls")
    return log.record_agent_message(SAID, [shown], kind="disposition",
                                    rules_out=[{"value": "203.0.113.9", "side": "victim"}])


def test_a_disposition_is_withdrawn_once_with_a_reason(log, tmp_path):
    cid = _disposition(log)
    short = _supersede(log, tmp_path, f"call {cid}", "wrong")
    assert short["success"] is False and short["gate"] == "withdraw_reason"
    assert withdrawn_dispositions(log._entries) == {}
    done = _supersede(log, tmp_path, f"call {cid}", WHY)
    assert done == {"success": True, "withdrawn_disposition": cid, "reason": WHY}
    (got,) = withdrawn_dispositions(log._entries).values()
    assert got[1] == WHY
    again = _supersede(log, tmp_path, f"call {cid}", WHY)
    assert again["success"] is False and f"already withdrawn by call {got[0]}" in again["error"]
    oks = [e for e in log._entries if str(e.get("cmd") or "").endswith("claim_supersede") and e.get("success")]
    assert len(oks) == 1


def test_a_new_id_is_dropped_for_a_disposition(log, tmp_path):
    cid = _disposition(log)
    out = _supersede(log, tmp_path, str(cid), WHY, new_id="C0004")
    assert out["withdrawn_disposition"] == cid and out["new_id_dropped"].startswith(f"call {cid} withdrawn")
    # A reason in the withdrawal's own form drops the new_id before the lookup.
    cid2 = _disposition(log)
    out = _supersede(log, tmp_path, f"call {cid2}", f"shown wrong by C0004: {WHY}", new_id="C0004")
    assert out["withdrawn_disposition"] == cid2 and "C0004" in out["new_id_dropped"]


def test_plain_narration_and_a_refused_finding_keep_their_paths(log, tmp_path):
    from tools.claim_tools import _withdraw_refused
    note = log.record_agent_message("next: read the proxy log", [])
    out = _supersede(log, tmp_path, f"call {note}", WHY)
    assert out["success"] is False and "withdrawn_disposition" not in out
    before = len(log._entries)
    middleware._trace_success_baseline(
        "misc_record_finding", 0.1, before,
        result={"success": False, "gate": "citation_support", "error": "refused",
                "description": "CORP-WS01 fetched a payload from 203.0.113.9."},
        args={"description": "CORP-WS01 fetched a payload from 203.0.113.9.", "confidence": "LIKELY"})
    refused = log._entries[-1]["call_id"]
    # A refused finding with a new_id goes to the graph, as before.
    assert _withdraw_refused(f"call {refused}", "C0004", WHY) is None
    assert _withdraw_refused(f"call {refused}", "", WHY)["withdrawn_refused_finding"] == refused


def test_the_readers_drop_a_withdrawn_disposition(log, tmp_path):
    from core.ioc_pivots import unrecorded_evidence_indicators
    from core.source_sets import _words
    cid = _disposition(log)
    for _ in range(2):
        log.record_tool_call("tshark -r capture.pcap", True, False, 0, 0, stdout_excerpt="203.0.113.9 tls again")
    entries = list(log._entries)
    assert unrecorded_evidence_indicators(entries, None, min_calls=3) == []
    assert SAID.lower() in _words(tmp_path, [e for e in entries if e.get("type") == "tool_call" or e.get("kind")])[1]
    _supersede(log, tmp_path, f"call {cid}", WHY)
    entries = list(log._entries)
    assert [d["value"] for d in unrecorded_evidence_indicators(entries, None, min_calls=3)] == ["203.0.113.9"]
    assert _words(tmp_path, [e for e in entries if e.get("type") == "tool_call" or e.get("kind")])[1] == ""

"""A scratch case for the weak-answer readers (request_parts.weak_answers,
investigation_tasks.weakly_answered and the texts that carry its note): two
requests, beliefs added at a named tier. Invented data only."""
from __future__ import annotations

from pathlib import Path

Q_IP = "Which IP address did the beacon connect to?"
Q_ACC = "Which account created the scheduled task?"
WEAK = "The beacon on CORP-WS01 may have connected to 203.0.113.5."
# A weak finding that names a time none of the confirming ones below names:
# a record of one of them replaces nothing by itself (the model's exits do).
WEAK_AT = "The beacon on CORP-WS01 may have connected to 203.0.113.5 at 2031-03-04 10:14."
SAME = "The beacon on CORP-WS01 connected to 203.0.113.5 (firewall rows at 2031-03-04 10:12)."
# The same finding as a row reads: a second address before the one asked
# for (BOTH), and none of the request's words (PLAIN).
BOTH = "Firewall rows show CORP-WS01 (10.0.0.5) connected to 203.0.113.5 on TCP 443 at 2031-03-04 10:12."
PLAIN = "A TCP 443 session from 10.0.0.5 reached the outside address 203.0.113.5 at 2031-03-04 10:12."
ACCOUNT = "The account jane.doe created the scheduled task Updater on CORP-WS01."


def make_case(tmp_path: Path, requests=(Q_IP, Q_ACC)) -> Path:
    from core.investigation_tasks import reconcile_case_md
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID:** CASE-A\n\n## Investigation Requests\n"
                                  + "".join(f"- {r}\n" for r in requests), encoding="utf-8")
    reconcile_case_md(case)
    return case


def belief(case: Path, text: str, tier: str, *, obs: bool = False) -> str:
    from core import claim_graph as cg
    r = (cg.add_observation(case, text, confidence=tier, host="CORP-WS01") if obs
         else cg.add_claim(case, statement=text, confidence=tier, host="CORP-WS01"))
    return r["node_id"]


def tid(case: Path, i: int = 0) -> str:
    from core.investigation_tasks import load_tasks
    return load_tasks(case)["tasks"][i]["id"]


def close(case: Path, i: int, text: str, tier: str) -> str:
    """Request ``i`` closed on one new belief at ``tier``; its id."""
    from core.investigation_tasks import update_task
    cid = belief(case, text, tier)
    r = update_task(case, tid(case, i), status="answered", related_claim_ids=[cid])
    assert r["success"] and r["task"]["status"] == "answered", r
    return cid


def notes(case: Path) -> list[str]:
    from core.investigation_tasks import weakly_answered
    return [n for _t, n in weakly_answered(case)]


# ── through the real tool functions, under a trace of the test's own ─────

ROW = "2031-03-04 10:12:07 ALLOW TCP 10.0.0.5 203.0.113.5 443 CORP-WS01 beacon.exe"


def trace(case: Path, name: str = "CASE-A_trace.json"):
    """A trace of the case: a second name is a later session, which keeps
    the claim graph and the tasks and holds none of the earlier findings."""
    import json
    from core.execution_log import ExecutionLog
    (case / "analysis").mkdir(exist_ok=True)
    (case / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(case / "analysis" / name), save_session=False)
    log._entries.clear()
    log.record_dair_call("Analyze", "", False, "", "", "stay", "")   # a finding needs an active phase
    return log


def grep(log, row: str = ROW) -> int:
    """A successful table grep whose one returned row is ``row``."""
    import json
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, evidence_ref="analysis/firewall.csv",
                               stdout_excerpt=json.dumps({"path": "analysis/firewall.csv", "matched_rows": 1,
                                                          "returned_rows": 1, "rows": [row]}))
    log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/firewall.csv"}), mcp_tool="table_table_grep")
    return cid


def run_tool(log, case: Path, tool, **kw) -> dict:
    """``tool`` (a tools.* function as registered) called under ``log``."""
    from unittest.mock import patch
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)), \
         patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        return getattr(tool, "fn", tool)(**kw)


def record(log, case: Path, text: str, tier: str, *, row: str = ROW, host: str = "CORP-WS01", **kw) -> dict:
    """misc.record_finding of ``text`` citing a new grep that shows ``row``."""
    import tools.misc as misc
    cid = grep(log, row)
    return run_tool(log, case, misc.record_finding, description=text, confidence=tier, source="table_table_grep",
                    linked_call_id=cid, input_call_ids=[cid], host=host, supporting_evidence=row, **kw)

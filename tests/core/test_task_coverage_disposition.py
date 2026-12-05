"""A task answered requires a relevant HV disposition; the soft floor is no waiver."""
from __future__ import annotations

import pytest

import json
from pathlib import Path

from core.coverage_ledger import (
    build_coverage_ledger,
    mark_paths,
    ready_for_degraded_exit,
    refuse_answered_unseen_coverage,
    relevant_ledger_units,
)
from core.investigation_tasks import reconcile_case_md, update_task


def _real_claim(case, text="Attacker activity was observed on the host."):
    from core.claim_graph import add_claim
    r = add_claim(case, text, confidence="LIKELY", enforce_validation=False)
    assert r.get("success"), r
    return r["node_id"]


def _inv(case: Path, paths: list[str]) -> None:
    (case / ".atlas").mkdir(parents=True, exist_ok=True)
    (case / "evidence").mkdir(parents=True, exist_ok=True)
    for p in paths:
        fp = case / p
        fp.parent.mkdir(parents=True, exist_ok=True)
        if not fp.exists():
            fp.write_text("a,b\n1,2\n", encoding="utf-8")
    (case / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({
            "complete": True,
            "summary": {"high_value_parsed": paths},
        }),
        encoding="utf-8",
    )

@pytest.mark.usefixtures("todays_coverage")

def test_catch_all_answered_refused_until_disposed(tmp_path: Path):
    case = tmp_path / "PR"
    paths = [
        "evidence/vpn.csv",
        "evidence/host/Windows/System32/winevt/logs/Security.evtx",
        "evidence/other.csv",
    ]
    _inv(case, paths)
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n"
        "- Identify any other attacker activity in the evidence.\n",
        encoding="utf-8",
    )
    build_coverage_ledger(case)
    r = reconcile_case_md(case, persist=True)
    tid = r["added"][0]
    refuse = refuse_answered_unseen_coverage(
        case, "Identify any other attacker activity in the evidence.",
    )
    assert refuse and "relevant_coverage_unseen" in refuse
    cid = _real_claim(case)
    upd = update_task(case, tid, status="answered", related_claim_ids=[cid])
    assert upd.get("success") is False
    assert upd.get("gate") == "task_coverage_disposition"

    mark_paths(case, paths, status="probed")
    assert refuse_answered_unseen_coverage(
        case, "Identify any other attacker activity in the evidence.",
    ) is None
    upd2 = update_task(case, tid, status="answered", related_claim_ids=[cid])
    assert upd2.get("success") is True


def test_narrow_firewall_task_ignores_unrelated_evtx(tmp_path: Path):
    case = tmp_path / "Narrow"
    paths = [
        "evidence/vpn_logons.csv",
        "evidence/host/Windows/System32/winevt/logs/Security.evtx",
    ]
    _inv(case, paths)
    text = (
        "What suspicious activity can be identified on the firewall / "
        "VPN gateway logs, given that AD account svc.vpn is known?"
    )
    (case / "CASE.md").write_text(
        f"## Investigation Requests\n\n- {text}\n",
        encoding="utf-8",
    )
    build_coverage_ledger(case)
    mark_paths(case, ["evidence/vpn_logons.csv"], status="probed")
    # Security.evtx remains unseen — must not block a narrow VPN question.
    relevant = relevant_ledger_units(case, text)
    assert all("Security.evtx" not in str(u.get("path")) for u in relevant) or (
        refuse_answered_unseen_coverage(case, text) is None
    )
    r = reconcile_case_md(case, persist=True)
    tid = r["added"][0]
    upd = update_task(case, tid, status="answered",
                      related_claim_ids=[_real_claim(case)])
    assert upd.get("success") is True
    assert not ready_for_degraded_exit(case)  # Security still unseen


def test_fileserver_host_stem_matches_image_tree(tmp_path: Path):
    case = tmp_path / "FS"
    paths = [
        "evidence/FILESRV02-flat.vmdk/Windows/System32/winevt/logs/Security.evtx",
        "evidence/EDR_filesrv01_filecreate.csv",
    ]
    _inv(case, paths)
    text = (
        "What happened on the fileserver FILESRV01 (10.0.0.20), and how "
        "did the files reach D:\\Share?"
    )
    build_coverage_ledger(case)
    refuse = refuse_answered_unseen_coverage(case, text)
    assert refuse and "Security.evtx" in refuse
    mark_paths(case, paths, status="probed")
    assert refuse_answered_unseen_coverage(case, text) is None


def test_fresh_ledger_carries_no_task_ids(tmp_path: Path):
    """Units bind to a question by its text alone; a unit-to-task link that
    is one global list of every open task would bind every unit to every
    question."""
    case = tmp_path / "Two"
    _inv(case, ["evidence/vpn_logons.csv",
                "evidence/host/Windows/System32/winevt/logs/Security.evtx"])
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n"
        "- Which mailbox rules did the user jane.doe create?\n"
        "- Was the workstation CORP-WS01 compromised?\n",
        encoding="utf-8",
    )
    r = reconcile_case_md(case, persist=True)
    assert len(r["added"]) == 2
    ledger = build_coverage_ledger(case)
    assert ledger["units"]
    assert all("task_ids" not in u for u in ledger["units"].values())
    assert "task_ids" not in ledger["meta"]


@pytest.mark.usefixtures("todays_coverage")
def test_question_hitting_no_path_binds_no_unit_whatever_its_task_id(tmp_path: Path):
    """A question that is neither catch-all nor broad and names no path token
    binds no unit, also when its task existed before the ledger was built;
    the floor still holds the unseen units against the degraded exit."""
    case = tmp_path / "NoPath"
    paths = [
        "evidence/vpn_logons.csv",
        "evidence/host/Windows/System32/winevt/logs/Security.evtx",
    ]
    _inv(case, paths)
    text = "Which mailbox rules did the user jane.doe create in the webmail portal?"
    (case / "CASE.md").write_text(
        f"## Investigation Requests\n\n- {text}\n", encoding="utf-8",
    )
    r = reconcile_case_md(case, persist=True)  # the task exists before the build
    tid = r["added"][0]
    build_coverage_ledger(case)
    assert relevant_ledger_units(case, text) == []
    assert refuse_answered_unseen_coverage(case, text) is None
    cid = _real_claim(
        case, "The user jane.doe created a mailbox rule in the webmail portal "
              "that forwards incoming mail to an outside address.")
    upd = update_task(case, tid, status="answered", related_claim_ids=[cid])
    assert upd.get("success") is True, upd
    assert not ready_for_degraded_exit(case)  # both units still unseen


@pytest.mark.usefixtures("todays_coverage")
def test_catch_all_question_with_a_task_still_binds_all_units(tmp_path: Path):
    case = tmp_path / "CatchAll"
    paths = [
        "evidence/vpn_logons.csv",
        "evidence/host/Windows/System32/winevt/logs/Security.evtx",
        "evidence/other.csv",
    ]
    _inv(case, paths)
    text = "Identify any other attacker activity in the evidence."
    (case / "CASE.md").write_text(
        f"## Investigation Requests\n\n- {text}\n", encoding="utf-8",
    )
    r = reconcile_case_md(case, persist=True)
    tid = r["added"][0]
    ledger = build_coverage_ledger(case)
    bound = {u["path"] for u in relevant_ledger_units(case, text)}
    assert bound == {u["path"] for u in ledger["units"].values()}
    upd = update_task(case, tid, status="answered",
                      related_claim_ids=[_real_claim(case)])
    assert upd.get("success") is False
    assert upd.get("gate") == "task_coverage_disposition"

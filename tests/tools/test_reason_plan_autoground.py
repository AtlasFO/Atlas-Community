"""Plan grounding: an empty evidence_available defaults from the inventory."""
from __future__ import annotations

from unittest.mock import MagicMock, patch


def test_default_evidence_available_from_inventory():
    from tools.reasoning import _default_evidence_available

    entries = [
        {
            "type": "tool_call",
            "success": True,
            "call_id": 3,
            "cmd": "<py>:misc_inventory_evidence",
            "stdout_excerpt": "20 CSV files, 1 VMDK",
        }
    ]
    elog = MagicMock()
    elog._entries = entries
    elog.case_dir.return_value = None
    with patch("core.execution_log.log", elog):
        text, cids, src = _default_evidence_available()
    assert "20 CSV" in text
    assert cids == [3]
    assert "inventory" in src


def test_reason_plan_empty_arg_autogrounds_without_analyst_error():
    from tools.reasoning import reason_plan

    entries = [{
        "type": "tool_call",
        "success": True,
        "call_id": 3,
        "cmd": "<py>:misc_inventory_evidence",
        "stdout_excerpt": "evidence inventory ok",
    }]
    elog = MagicMock()
    elog._entries = entries
    elog.case_dir.return_value = None

    with patch("core.execution_log.log", elog), \
         patch("tools.reasoning._ask",
               return_value={"success": True, "conclusion": "plan"}) as ask:
        r = getattr(reason_plan, "fn", reason_plan)(
            "Investigate user01", evidence_available=None,
        )
    assert r["success"] is True
    assert r.get("evidence_available_grounded_from")
    user = ask.call_args[0][1]
    assert "evidence inventory ok" in user


def test_reason_plan_refuses_when_no_inventory():
    from tools.reasoning import reason_plan

    elog = MagicMock()
    elog._entries = []
    elog.case_dir.return_value = None
    with patch("core.execution_log.log", elog):
        r = getattr(reason_plan, "fn", reason_plan)(
            "Investigate", evidence_available="",
        )
    assert r["success"] is False
    assert r.get("gate") == "evidence_available_required"


def test_the_plan_grounding_names_the_open_step_of_a_pending_medium(tmp_path):
    """A pending disk medium shows its stage and the step that opens it, not
    the plan's first tool as the next step; an opened one its stage alone."""
    import json

    from core.mount_plan import mark_image_opened
    from tools.reasoning import _default_evidence_available

    case = tmp_path / "CASE-A"
    for d in ("evidence", ".atlas", "analysis"):
        (case / d).mkdir(parents=True)
    rows = []
    for name in ("CORP-WS01.raw", "CORP-WS02.raw"):
        (case / "evidence" / name).write_bytes(b"\0" * 512)
        rows.append({"path": str(case / "evidence" / name), "basename": name, "media_role": "disk",
                     "action": "plan_only", "image_type": "raw_or_container", "recommended_tool": "tsk.mmls"})
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": rows}), encoding="utf-8")
    mark_image_opened(case, "evidence/CORP-WS02.raw", tool="tsk_fls")
    elog = MagicMock()
    elog._entries = [{"type": "tool_call", "success": True, "call_id": 3,
                      "cmd": "<py>:misc_inventory_evidence", "stdout_excerpt": "2 raw images"}]
    elog.case_dir.return_value = str(case)
    with patch("core.execution_log.log", elog):
        text = _default_evidence_available()[0]
    assert 'CORP-WS01.raw: type=raw_or_container stage=planned open: tsk_mmls(image="evidence/CORP-WS01.raw")' in text
    assert "CORP-WS02.raw: type=raw_or_container stage=opened (" in text
    assert "next=" not in text

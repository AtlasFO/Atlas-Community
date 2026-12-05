"""atlas_finish coverage deferral + turn-budget semantics.

A run can end organically (atlas_finish) with most ledger units unseen and
every task open. There is deliberately NO
hard turn cap (ATLAS_AGENT_MAX_TURNS defaults to 0 = unlimited; turn 150 is a
one-shot advisory that explicitly says "continuing"). The corrective control
is a one-shot finish deferral that surfaces the concrete open units — never
a hard stop.
"""
from __future__ import annotations

from pathlib import Path


def _case_with_open_ledger(tmp_path: Path) -> Path:
    from core.coverage_ledger import build_coverage_ledger
    case = tmp_path / "case"
    evid = case / "evidence"
    evid.mkdir(parents=True)
    (case / ".atlas").mkdir()
    (case / "analysis").mkdir()
    (evid / "vpn_auth.csv").write_text("a,b\n1,2\n")
    (evid / "edr_events.csv").write_text("a,b\n1,2\n")
    build_coverage_ledger(case)
    return case


def _bare_agent(case_dir: str):
    from agent.loop import Agent
    a = Agent.__new__(Agent)
    a.case_dir = case_dir
    return a


class TestFinishCoverageCheck:
    """The deferral on the coverage ledger (ATLAS_WORK_ORDER off; with it
    on the deferral is keyed on the work order's due items)."""

    @staticmethod
    def setup_method(_m):
        import os
        os.environ["ATLAS_WORK_ORDER"] = "0"

    @staticmethod
    def teardown_method(_m):
        import os
        os.environ.pop("ATLAS_WORK_ORDER", None)

    def test_first_finish_deferred_with_gaps(self, tmp_path):
        case = _case_with_open_ledger(tmp_path)
        a = _bare_agent(str(case))
        msg = a._finish_coverage_check(wall_expired=False)
        assert "deferred" in msg
        assert "NOT a hard stop" in msg
        assert "vpn_auth.csv" in msg

    def test_the_unread_extracted_classes_come_under_the_one_head_the_work_order_finish_uses(self, tmp_path,
                                                                                              monkeypatch):
        import core.coverage_ledger as cl
        case = _case_with_open_ledger(tmp_path)
        monkeypatch.setattr(cl, "extracted_outputs", lambda _c, **kw: [{
            "path": "exports/carve", "made": "", "classes": {"jpg": [0, 2]}, "blocked": "", "open": ["jpg"],
            "sample": {"jpg": "exports/carve/jpg/a.jpg"}}])
        msg = _bare_agent(str(case))._finish_coverage_check(wall_expired=False)
        assert cl.extracted_open_head() + "\n  - exports/carve: read \"exports/carve/jpg/a.jpg\" (jpg, 0 of 2 read)" in msg

    def test_the_legacy_finish_lists_the_outputs_in_the_offer_order_the_open_parts_give(self, tmp_path, monkeypatch):
        import core.coverage_ledger as cl
        from core import work_order as W
        from core.execution_log import ExecutionLog
        from tests.core.test_work_order import _derived, _task_store
        case = _case_with_open_ledger(tmp_path)
        log = ExecutionLog()
        log.configure("CASE-A", str(case / "analysis" / "CASE-A_trace.json"), save_session=False)
        monkeypatch.setattr("core.execution_log.log", log)
        _derived(case, log, "exports/triage", [f"cache/f_{i:06x}" for i in range(20)], image="evidence/vpn_auth.csv")
        _derived(case, log, "exports/carve", ["pdf/f0100001.pdf"], image="evidence/vpn_auth.csv")
        _task_store(case, [{"id": "task-0001", "status": "open", "text": "Which PDF did jane.doe open?"}])
        msg = _bare_agent(str(case))._finish_coverage_check(wall_expired=False)
        lines = [x for x in msg.splitlines() if x.startswith("  - exports/")]
        assert lines[0].startswith("  - exports/carve (") and lines[1].startswith("  - exports/triage (")
        assert 'read "exports/carve/pdf/f0100001.pdf"' in lines[0]
        assert lines == [f"  - {x}" for x in cl.extracted_lines(W.open_outputs(str(case)), only_open=True)]

    def test_second_finish_always_passes(self, tmp_path):
        """The deferral is one-shot — it can never deadlock the run."""
        case = _case_with_open_ledger(tmp_path)
        a = _bare_agent(str(case))
        assert a._finish_coverage_check(wall_expired=False) != ""
        assert a._finish_coverage_check(wall_expired=False) == ""

    def test_wall_clock_bypasses(self, tmp_path):
        case = _case_with_open_ledger(tmp_path)
        a = _bare_agent(str(case))
        assert a._finish_coverage_check(wall_expired=True) == ""

    def test_ledger_ready_passes_immediately(self, tmp_path):
        from core.coverage_ledger import load_ledger, mark_paths
        case = _case_with_open_ledger(tmp_path)
        led = load_ledger(case)
        mark_paths(case, [u["path"] for u in led["units"].values()],
                   status="probed")
        a = _bare_agent(str(case))
        assert a._finish_coverage_check(wall_expired=False) == ""

    def test_no_case_dir_passes(self):
        a = _bare_agent("")
        assert a._finish_coverage_check(wall_expired=False) == ""


class TestNoHardTurnCap:
    def test_default_turn_budget_is_unlimited(self, monkeypatch):
        """A run may take 1000+ turns; only an explicit env opt-in caps it."""
        from core.run_budget import hard_turn_cap_enabled, initial_turn_limit
        assert hard_turn_cap_enabled(0) is False
        assert initial_turn_limit(0) >= 1000
        assert hard_turn_cap_enabled(150) is True  # lab/CI opt-in only

    def test_turn_advisory_message_is_not_a_stop(self):
        from core.run_budget import _TURN_ADVISORY_MSG
        assert "no hard turn abort" in _TURN_ADVISORY_MSG

"""The report lint's tool-noise rule is a rule for prose its writer can
change. A writer's own text: every line outside the gaps and recommendations
sections, deferred once. A projected text carries no word its caller sent (a
recorded finding's statement, the answer composer's sentence, the report
writer's): the rule is not applied, the write is not deferred and its result
says nothing of such lines. Invented fixtures only (CASE-A, CORP-WS01,
jane.doe)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from core import claim_graph as cg
from core.execution_log import ExecutionLog
from tools import misc

ANSWER = "The planned Prefetch read on CORP-WS01 failed with no record parsed [w12]."
NARRATIVE = "The first parser run failed with a timeout before the second one listed the task."
STATEMENT = "The registry parser failed with an access error, so the Run key of jane.doe was read from the raw hive."
GAP = "A planned read failed with an error."
Q_HEAD = "Q1 · Was the tool run on CORP-WS01? [SUSPECTED]"
F_HEAD = "F-001 · Run key [LIKELY]"


def _text() -> str:
    return ("# Report\n\n## 1. Executive Summary\n\nPlain summary.\n\n"
            f"## Answers to the Investigation Questions\n\n### {Q_HEAD}\n\n{ANSWER}\n\n"
            f"## 4. Detailed Findings\n\n### {F_HEAD}\n\n"
            f"**What happened.** {STATEMENT}\n\n**Why it matters.** {NARRATIVE}\n\n"
            f"## 6. Evidence Gaps and Open Questions\n\n- {GAP}\n")


@pytest.fixture
def ready(tmp_path):
    """A case whose pre-report check passed, as the active log, with a
    standing belief that holds the narrated statement."""
    (tmp_path / "analysis").mkdir()
    log = ExecutionLog()
    log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"))
    log.record_dair_call("Report", "", False, "", "", "stay", "")
    log.record_reason_call("reason_pre_report_check", True, "READY_TO_REPORT: true\nBLOCKING_ISSUES (0): none", {})
    graph = cg.empty_graph()
    graph["nodes"]["C0001"] = {"id": "C0001", "kind": "claim", "status": "new", "confidence": "SUSPECTED",
                               "statement": STATEMENT, "reasoning": "", "host": "CORP-WS01"}
    cg.save_graph(tmp_path, graph)
    with patch("core.execution_log.log", log):
        yield tmp_path, log


def test_a_writers_own_text_names_every_narrating_line_outside_the_gaps(ready):
    (warning,) = [w for w in misc._report_lint(_text()) if w.startswith("tool_noise_in_findings")]
    assert warning.endswith(
        f"Offending lines: [{Q_HEAD}] {ANSWER} | [{F_HEAD}] **What happened.** {STATEMENT}"
        f" | [{F_HEAD}] **Why it matters.** {NARRATIVE}")
    assert GAP not in warning


def test_a_projected_text_is_not_read_for_tool_noise(ready):
    assert not [w for w in misc._report_lint(_text(), projected=True) if "tool_noise" in w]


def test_a_projected_write_is_written_at_the_first_call_and_a_writers_is_deferred(ready):
    root, _log = ready
    out = root / "reports" / "CASE-A_final_report.md"
    res = misc._commit_final_report(str(out), _text(), source="write_projected_final_report")
    assert res["success"] is True and out.read_text(encoding="utf-8").startswith(_text())   # every line kept
    assert "lint_warnings" not in res and "lint_notes" not in res
    assert not misc._prior_lint_refusal(str(out))                          # no deferral was traced
    # The same text sent by a writer is that writer's to revise.
    own = root / "reports" / "CASE-A_own_report.md"
    res = misc._commit_final_report(str(own), _text(), source="write_final_report")
    assert res["success"] is False and res["gate"] == "report_lint" and not own.exists()
    assert any(w.startswith("tool_noise_in_findings") for w in res["lint_warnings"])

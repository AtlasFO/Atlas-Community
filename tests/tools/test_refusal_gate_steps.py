"""What a refused finding keeps of each refusing gate for its open-work line
(record_finding's gate_steps): every gate's remedy, the sentences it quotes
left out, cut to whole sentences with the last one kept. Invented case data
only (CORP-WS02, a task listing, 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core import middleware
from core import work_order as W
from core.execution_log import ExecutionLog
from core.text_bounds import cut, cut_keep_end
from tools._gates import GateContext
from tools._gates import universal_from_truncated as g

REST = "Task NightlySync on CORP-WS02 starts C:\\Tools\\sync.exe at 02:15."
NAMED = "None of the 4 task entries returned from tasks-ws02.csv names an Author."
UNNAMED = "No other task was ever registered."
ADVICE = "Every task in tasks-ws02.csv should be disabled."
WAY_OUT = "state what the shown rows show without the universal or the absence"
CUT_VIEW = {"type": "tool_call", "cmd": "<py>:table_table_query", "args": '{"path": "tasks-ws02.csv", "limit": 4}',
            "view_truncated": True, "view_omitted_chars": 1500, "stdout_excerpt": "tasks-ws02.csv TaskName Author",
            "result_meta": {"matched_rows": 260, "returned_rows": 4}}


def _gate(desc, entry=CUT_VIEW):
    return g.check(GateContext(description=desc, confidence="LIKELY", tier="LIKELY", source="t", linked_call_id=0,
                               tested_hypothesis_id="", log=None, idx=SimpleNamespace(by_call_id={1: entry}),
                               window=[], input_call_ids=[1]))


# ── the cut ───────────────────────────────────────────────────────────────

def test_a_cut_step_keeps_whole_leading_sentences_and_its_last_one():
    text = "The index lists 40 files. " + "One more file is listed here. " * 40 + "Or state it as not in the rows read."
    out = cut_keep_end(text, 600)
    assert len(text) > 1000 and len(out) <= 600
    head, last = out.split(" ... ")
    assert head.startswith("The index lists 40 files. One more") and head.endswith("listed here.")
    assert last == "Or state it as not in the rows read."
    assert cut_keep_end("Short. Text.", 600) == "Short. Text."
    # A last sentence over half the room, or no sentence end at all: the head cut.
    for long in ("First. " + "word " * 200, "word " * 200):
        assert cut_keep_end(long, 600) == cut(long, 600)


# ── the universal gate's step ─────────────────────────────────────────────

def test_the_universal_gates_step_is_its_remedy_and_quotes_no_sentence():
    r = _gate(f"{REST} {NAMED}")
    assert r["objected_sentences"] == [NAMED] and NAMED in r["error"]
    assert r["step"].startswith("Count first: ") and WAY_OUT in r["step"]
    assert "Author" not in r["step"] and "'" not in r["step"]
    assert r["step"] in r["error"]                       # the same words the refusal carries


def test_a_recommendation_is_routed_in_the_step_without_its_sentence():
    r = _gate(f"{REST} {ADVICE} {NAMED}")
    assert ADVICE in r["error"] and ADVICE not in r["step"] and "disabled" not in r["step"]
    assert "claim.add_recommendation(action=..., basis_ids=" in r["step"] and r["step"].endswith(
        "or leave call 1 out if the statement does not rest on it.")
    only = _gate(f"{REST} {ADVICE}")
    assert "claim.add_recommendation" in only["step"] and "Count first" not in only["step"]


def test_the_step_of_a_sentence_that_names_nothing_ends_on_the_way_out_however_long_the_hint():
    r = _gate(f"tasks-ws02.csv lists the task NightlySync. {UNNAMED}")
    assert r["step"].startswith("A sentence that names nothing call 1 read may rest on another search")
    assert r["step"].endswith("or leave call 1 out if the statement does not rest on it.")
    # A long hint (an executor's output on disk at a deep path) takes the
    # step over the bound: the cut keeps the remedy's last sentence.
    spilled = {"type": "tool_call", "cmd": "fls -r image.dd", "view_truncated": True, "view_omitted_chars": 4200,
               "stdout_file": "/cases/CASE-A/analysis/tool-output/" + "deep-folder/" * 40 + "fls.stdout"}
    long = _gate(UNNAMED, spilled)
    assert len(long["step"]) > 600
    kept = cut_keep_end(long["step"], 600)
    assert len(kept) <= 600 and WAY_OUT in kept and kept.startswith("A sentence that names nothing")


def test_the_legacy_refusal_returns_no_step(monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "0")
    r = _gate(f"{REST} {NAMED}")
    assert r is not None and "step" not in r


# ── record_finding keeps every refusing gate's step ───────────────────────

@pytest.fixture
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    lg = ExecutionLog()
    lg.configure("CASE-A", str(tmp_path / "trace.json"), save_session=False)
    lg.record_dair_call("Triage", "", False, "", "", "stay", "")
    with patch("core.execution_log.log", lg), \
            patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        yield lg


def _record(log, desc, tier="LIKELY"):
    """record_finding over a cut task listing, its refusal traced as the
    wrapped tool leaves it."""
    from tools.misc import record_finding
    view = log.record_tool_call("<py>:table_table_query", True, False, 0, 0,
                                evidence_ref="analysis/exports/tasks-ws02.csv",
                                stdout_excerpt="tasks-ws02.csv TaskName Author NightlySync C:\\Tools\\sync.exe 02:15")
    log.annotate_tool_call(view, args=json.dumps({"path": "tasks-ws02.csv", "limit": 4}), view_truncated=True,
                           view_omitted_chars=1500, result_meta={"matched_rows": 260, "returned_rows": 4})
    before = len(log._entries)
    r = record_finding(desc, tier, "table", linked_call_id=view, input_call_ids=[view])
    middleware._trace_success_baseline("misc_record_finding", 0.1, before, result=r,
                                       args={"description": desc, "confidence": tier})
    return r


def test_a_gate_that_named_a_sentence_has_its_step_and_the_refusal_hands_no_step_key_back(log):
    r = _record(log, f"{REST} {UNNAMED}")
    assert r["success"] is False and r["gate"] == "universal_from_truncated" and "step" not in r
    (step,) = r["gate_steps"]
    assert step["gate"] == "universal_from_truncated" and UNNAMED not in step["step"]
    assert WAY_OUT in step["step"] and len(step["step"]) <= 600
    # The open-work line: the sentence under Objected, the remedy under the
    # gate, shown at the bound it is stored at (the way out is not cut off).
    (item,) = W.refused_findings(log, None)[0]
    line = W.refused_line(item)
    assert f'Objected: "{UNNAMED}"' in line and "Gates asked: [universal_from_truncated] " in line
    asked = line.split("Gates asked: ")[1]
    assert WAY_OUT in asked and UNNAMED not in asked and "..." not in asked


def test_the_legacy_refusals_error_is_its_step(log, monkeypatch):
    monkeypatch.setenv("ATLAS_UNIVERSAL_GATE_V2", "0")
    r = _record(log, f"{REST} {UNNAMED}")
    assert r["gate"] == "universal_from_truncated" and "step" not in r
    assert r["gate_steps"] == [{"gate": "universal_from_truncated",
                                "step": cut_keep_end(r["error"].split(" ALSO REFUSED BY")[0], 600)}]


def test_every_refusing_gate_has_a_step_and_a_long_one_keeps_its_last_sentence(log):
    """The rule is record_finding's, whatever the gate: an error used as a
    step keeps the sentence it ends on (where a gate on absences names the
    wording it accepts)."""
    long = ("The searches cited read " + "; ".join(f"the export part-{k:02d}.csv, which holds no logon rows"
                                                  for k in range(20))
            + ". Read the log itself, or state the absence as what was read ('not in the <export> rows "
              "searched'), not as absent from the host.")
    failures = [{"success": False, "gate": "negative_completeness", "error": long, "description": "d",
                 "objected_sentences": ["No logon was recorded on CORP-WS02."], "step": "never handed back"},
                {"success": False, "gate": "evidence_strength", "detail_gate": "confirmed_requires_linked_call_id",
                 "error": "CONFIRMED needs linked_call_id. Pass it, or record the finding as LIKELY."}]
    with patch("tools._gates.run_all_gates", lambda ctx: [dict(f) for f in failures]):
        r = _record(log, f"{REST} No logon was recorded on CORP-WS02.")
    assert "step" not in r and [s["gate"] for s in r["gate_steps"]] == [
        "negative_completeness", "confirmed_requires_linked_call_id"]
    assert r["gate_steps"][0]["step"] == "never handed back"
    assert r["gate_steps"][1]["step"] == failures[1]["error"]
    failures[0].pop("step")
    with patch("tools._gates.run_all_gates", lambda ctx: [dict(f) for f in failures]):
        r = _record(log, f"{REST} No logon was recorded on CORP-WS02.")
    step = r["gate_steps"][0]["step"]
    assert len(long) > 1000 and len(step) <= 600 and step.startswith("The searches cited read the export part-00.csv")
    assert step.endswith("('not in the <export> rows searched'), not as absent from the host.")


# ── no gate's own way out is lost in the cut ──────────────────────────────

def test_the_evaluate_gates_step_keeps_the_lower_tier_with_a_review_named():
    from tools._gates.confirmed_requires_supported_evaluate import _missing
    words = "Task NightlySync on CORP-WS02 starts C:\\Tools\\sync.exe at 02:15 and was registered by jane.doe. " * 3
    reviewed = {"call_id": 12, "inputs": {"user_message": f"FINDING:\n{words}\n\nSUPPORTING EVIDENCE:\nrows"}}
    error = _missing(SimpleNamespace(description=REST, confidence="CONFIRMED"), reviewed)["error"]
    step = cut_keep_end(error, 600)
    assert len(" ".join(error.split())) > 600 and len(step) <= 600
    assert "or record it as SUSPECTED/LIKELY, which needs no evaluation." in step
    assert step.startswith("CONFIRMED tier requires a preceding reason.evaluate_finding call")


def test_the_export_shortfalls_step_keeps_the_wording_the_gate_accepts(monkeypatch):
    from tools._gates import negative_completeness as n
    why = "the export logons-ws02.csv, whose profile holds the channel but none of the event ids the claim names"
    monkeypatch.setattr("core.export_profile.export_covers", lambda case, e, rx, ids: (False, why))
    ctx = SimpleNamespace(log=SimpleNamespace(case_dir=lambda: "/cases/CASE-A"), notes={})
    error = n._profile_shortfall(ctx, "security", None, [{}] * 8, "no logon 4624 on CORP-WS02")
    step = cut_keep_end(error, 600)
    assert len(error) > 600 and len(step) <= 600
    assert "('not in the <export> rows searched'), not as absent from the host." in step
    assert step.startswith("The searches cited read the export logons-ws02.csv")

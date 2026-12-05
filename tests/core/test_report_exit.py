"""The report a stopped run owes is on disk before the narrative is tried.

Long runs ended with an empty reports/ although every finding was recorded:
the exit path built the whole projection — one live model call per narrative
section — before its first write, so anything that killed the process inside
that window threw the report away. These tests hold the floor-first order,
the atomic replace, the stage the dashboard reads, and the boundary that
keeps an exit report from passing as the analyst's own deliverable.
"""

from __future__ import annotations

import json
import os
import types
from pathlib import Path

import pytest

from core import report_exit
from core.report_exit import official_report_exists, write_exit_report
from core.report_projection import load_manifest


def _case(tmp_path: Path, *, claims: int = 2) -> Path:
    from tests.core.test_audit_fixes import _graph_with_claims
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "CASE.md").write_text(
        "# Case: T\n\n**Case ID:** T\n\n## Investigation Requests\n"
        "- What happened?\n", encoding="utf-8")
    if claims:
        _graph_with_claims(case, claims)
    return case


def _no_projection(monkeypatch):
    """Any narrative attempt is a test failure, not a slow test."""
    import core.investigation_state as inv

    def _boom(*a, **k):
        raise AssertionError("the exit path made a model call")
    monkeypatch.setattr(inv, "project_report_from_state", _boom)


# ── the floor lands first, without a network call ───────────────────────────

def test_the_deterministic_report_is_written_without_a_model_call(tmp_path,
                                                                  monkeypatch):
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    res = write_exit_report(case, "turn_cap", allow_llm=False)
    out = Path(res["path"])
    text = out.read_text(encoding="utf-8")
    assert res["written"] and res["stage"] == "deterministic"
    assert "Written at run end (turn_cap)" in text
    assert "without the narrative sections" in text
    assert "user1" in text                      # the findings are in the file
    man = load_manifest(case)
    assert man["report_stage"] == "deterministic"
    assert man["report_stage_reason"] == "turn_cap"
    assert man["last_deliverable_source"] == report_exit.EXIT_SOURCE_ASSEMBLED


def test_the_limitations_and_timeline_notice_are_in_the_document(tmp_path,
                                                                 monkeypatch):
    """Layer-4 policy belongs where a reader sees it, not in the manifest."""
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    text = Path(write_exit_report(case, "quiet", allow_llm=False)["path"]
                ).read_text(encoding="utf-8")
    assert "## Limitations" in text
    assert "Timeline unavailable" in text


def test_a_case_with_no_findings_gets_the_partial_stub(tmp_path, monkeypatch):
    """An empty section skeleton looks more finished than the case is."""
    case = _case(tmp_path, claims=0)
    _no_projection(monkeypatch)
    text = Path(write_exit_report(case, "stall", allow_llm=False)["path"]
                ).read_text(encoding="utf-8")
    assert "Investigation Report (Partial)" in text
    assert "No findings were promoted" in text
    assert "## Limitations" in text


@pytest.mark.parametrize("cached", [1, 0])
def test_the_partial_stub_keeps_the_composed_answers(tmp_path, monkeypatch, cached):
    """A stopped run composes its answers before the exit report is written
    again; with no finding promoted the stub replaces the assembled body, and
    the answers section the assembly built from composed answers stays in it.
    Scaffold answers (no composed one used) stay out, as the rest of the body."""
    case = _case(tmp_path, claims=0)
    _no_projection(monkeypatch)
    from core.report_projection import projection_dir
    body = ("# Investigation Report\n\n## Answers to the Investigation Questions\n\n"
            "**What happened?** The note on CORP-WS01 names 203.0.113.7 [p1].\n\n"
            "## Scope and Evidence\n\nestate\n")

    def _assembled(root, compose=True):
        d = projection_dir(root)
        d.mkdir(parents=True, exist_ok=True)
        (d / "answers.json").write_text(json.dumps({"composed": 0, "cached": cached, "fallback": 0}),
                                        encoding="utf-8")
        return body
    monkeypatch.setattr("core.report_assemble.assemble_client_report", _assembled)
    text = Path(write_exit_report(case, "stop_requested", allow_llm=False)["path"]).read_text(encoding="utf-8")
    assert "No findings were promoted" in text and "Scope and Evidence" not in text
    assert ("203.0.113.7" in text) is bool(cached)


def test_the_report_is_replaced_atomically(tmp_path, monkeypatch):
    """A reader never sees half a report: the text is written to a temp file
    in the same directory and moved into place in one step."""
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    out = report_exit.exit_report_path(case)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("previous report\n", encoding="utf-8")
    seen: list[tuple[str, str]] = []
    real_replace = os.replace

    def spy(src, dst, *a, **k):
        # At this instant the new text is complete in the temp file and the
        # old report is still whole — that is what makes the swap safe.
        seen.append((Path(src).read_text(encoding="utf-8"),
                     Path(dst).read_text(encoding="utf-8")))
        assert Path(src).parent == Path(dst).parent
        return real_replace(src, dst, *a, **k)

    monkeypatch.setattr(report_exit.os, "replace", spy)
    write_exit_report(case, "turn_cap", allow_llm=False)
    assert seen and "Written at run end" in seen[0][0]
    assert seen[0][1] == "previous report\n"
    assert not list(out.parent.glob(".*tmp"))


# ── the narrative sections are an upgrade over a file that exists ───────────

def test_the_upgrade_overwrites_the_floor_and_records_complete(tmp_path,
                                                               monkeypatch):
    case = _case(tmp_path)
    import core.investigation_state as inv
    stages: list[str] = []

    def fake_projection(case_dir, **kw):
        # The floor is on disk and the stage says so *before* the first call.
        stages.append(load_manifest(case_dir)["report_stage"])
        assert Path(kw["output_path"]).is_file()
        return {"success": True, "regenerate": {"fallbacks": []},
                "markdown": "# Report\n\n## 1. Executive Summary\n\nprose"}

    monkeypatch.setattr(inv, "project_report_from_state", fake_projection)
    res = write_exit_report(case, "finished", allow_llm=True)
    text = Path(res["path"]).read_text(encoding="utf-8")
    assert stages == ["upgrading"]
    assert res["stage"] == "complete" and res["upgraded"]
    assert "prose" in text and "without the narrative sections" not in text
    man = load_manifest(case)
    assert man["report_stage"] == "complete"
    assert man["last_deliverable_source"] == report_exit.EXIT_SOURCE_PROJECTED


def test_a_failed_upgrade_leaves_the_floor_in_place(tmp_path, monkeypatch):
    case = _case(tmp_path)
    import core.investigation_state as inv

    def boom(*a, **k):
        raise RuntimeError("no provider")

    monkeypatch.setattr(inv, "project_report_from_state", boom)
    res = write_exit_report(case, "finished", allow_llm=True)
    text = Path(res["path"]).read_text(encoding="utf-8")
    assert res["stage"] == "upgrade_failed" and not res["upgraded"]
    assert "without the narrative sections" in text and "user1" in text
    man = load_manifest(case)
    assert man["report_stage"] == "upgrade_failed"
    assert man["last_deliverable_source"] == report_exit.EXIT_SOURCE_ASSEMBLED


def test_an_interrupt_inside_the_upgrade_keeps_the_report(tmp_path, monkeypatch):
    case = _case(tmp_path)
    import core.investigation_state as inv

    def interrupt(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(inv, "project_report_from_state", interrupt)
    res = write_exit_report(case, "keyboard_interrupt", allow_llm=True)
    assert Path(res["path"]).is_file() and res["stage"] == "upgrade_failed"


# ── an exit report is never the analyst's deliverable ───────────────────────

def test_exit_and_official_deliverables_never_overlap():
    """The load-bearing guard: if an exit report could pass as an official
    one, every killed run would read as a finished one."""
    from core.report_exit import (
        EXIT_SOURCES, OFFICIAL_NAMES, OFFICIAL_NAME_PREFIXES, OFFICIAL_SOURCES,
    )
    assert not (EXIT_SOURCES & OFFICIAL_SOURCES)
    name = report_exit.exit_report_path(Path("/cases/c")).name.lower()
    assert name not in OFFICIAL_NAMES
    assert not name.startswith(OFFICIAL_NAME_PREFIXES)


def test_the_written_exit_report_does_not_count_as_a_final_report(tmp_path,
                                                                  monkeypatch):
    from agent.loop import Agent
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    assert official_report_exists(case) is False
    # The loop's own guard reads the same case directory and agrees.
    stub = types.SimpleNamespace(_tool_stats=[], case_dir=case)
    assert Agent._report_written(stub) is False


def test_an_official_report_is_left_alone_unless_forced(tmp_path, monkeypatch):
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    (case / "reports").mkdir(exist_ok=True)
    (case / "reports" / "final_report.md").write_text(
        "# The analyst's own report\n" + "x" * 128, encoding="utf-8")
    assert official_report_exists(case) is True
    assert write_exit_report(case, "turn_cap", allow_llm=False) == {
        "written": False, "skipped": "official_report_exists"}
    assert not report_exit.exit_report_path(case).exists()
    assert write_exit_report(case, "turn_cap", allow_llm=False,
                            force=True)["written"]


def test_a_case_with_only_an_exit_report_is_not_complete(tmp_path, monkeypatch):
    from core.investigation_exit import classify_finish_status
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "quiet", allow_llm=False)
    assert classify_finish_status(
        "quiet", case_dir=case,
        report_written=official_report_exists(case),
        synthesize_ok=True, pre_report_ready=True) != "complete"


# ── the dashboard says which version of the report is on screen ─────────────

@pytest.mark.parametrize("stage,alive,label", [
    ("deterministic", False, "Basis version — narrative pending"),
    ("upgrading", True, "Report generation in progress"),
    ("upgrading", False, "Report generation interrupted — basis version only"),
    ("upgrade_failed", False,
     "Narrative generation failed — basis version only"),
    ("complete", False, ""),
])
def test_the_report_tab_labels_every_stage(tmp_path, monkeypatch, stage, alive,
                                           label):
    from dashboard import read_models as rm
    case = _case(tmp_path)
    report_exit.record_report_stage(case, stage, "turn_cap",
                                    path=report_exit.exit_report_path(case),
                                    source=report_exit.EXIT_SOURCE_ASSEMBLED)
    monkeypatch.setattr(rm, "run_process_alive", lambda cd: alive)
    st = rm.report_stage(str(case))
    assert st["report_stage"] == stage
    assert st["report_label"] == label
    assert st["report_complete"] is (stage == "complete")


def test_an_analyst_written_report_carries_no_stage(tmp_path, monkeypatch):
    from dashboard import read_models as rm
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    (case / "reports" / "final_report.md").write_text(
        "# The analyst's own report\n" + "x" * 128, encoding="utf-8")
    st = rm.report_status(str(case))
    assert st["report_stage"] is None and st["report_complete"] is True
    assert st["report_label"] == ""


# ── the command that survives a kill ────────────────────────────────────────

def test_write_report_command_writes_from_the_case_directory_alone(tmp_path,
                                                                   monkeypatch,
                                                                   capsys):
    """Nothing in the dying process has to cooperate: the case directory is
    the whole input."""
    from agent import cli
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    args = types.SimpleNamespace(case=str(case), force=False, no_llm=True)
    cli.cmd_write_report(args)
    out = capsys.readouterr().out
    assert str(report_exit.exit_report_path(case)) in out
    assert report_exit.exit_report_path(case).is_file()
    assert json.loads(
        (case / ".atlas" / "report_projection" / "manifest.json").read_text(
            encoding="utf-8"))["report_stage"] == "deterministic"


def test_a_per_host_deliverable_is_not_the_official_report(tmp_path):
    """The projection manifest records whatever was assembled last. One
    host's report under an official source must not read as the case's
    report, or a run that still owes the estate's report is taken for
    complete."""
    from core.report_projection import save_manifest
    case = tmp_path / "CaseX"
    (case / "reports").mkdir(parents=True)
    host = case / "reports" / "host_WS01_report.md"
    host.write_text("# WS01\n" + "findings " * 20)
    save_manifest(case, {"last_assembled_path": str(host),
                         "last_deliverable_source": "write_projected_final_report"})
    assert official_report_exists(case) is False
    estate = case / "reports" / "estate_report.md"
    estate.write_text("# Estate\n" + "findings " * 20)
    save_manifest(case, {"last_assembled_path": str(estate),
                         "last_deliverable_source": "write_projected_final_report"})
    assert official_report_exists(case) is True


def _projection_stub(root, **kw):
    return {"success": True,
            "markdown": f"# Report\n\nbody for {Path(kw['output_path']).name}\n"}


def test_the_close_out_writes_the_host_reports_owed_and_then_the_estate_report(tmp_path, monkeypatch):
    """Every host that carries claims and has no report gets one, then the
    estate report; the estate report is the manifest's last deliverable
    under an official source, so the run reads as reported."""
    from core.claim_graph import load_graph, save_graph
    import core.investigation_state as inv
    case = _case(tmp_path)
    g = load_graph(case)
    g["nodes"]["C0002"]["host"] = "HOST02"
    save_graph(case, g)
    (case / "reports").mkdir()
    (case / "reports" / "host_HOST02_report.md").write_text("# already there\n")
    monkeypatch.setattr(inv, "project_report_from_state", _projection_stub)
    res = report_exit.close_out_reports(case, reason="gate_ready",
                                        verdict="READY_TO_REPORT: true")
    assert [Path(p).name for p in res["written"]] == ["host_HOST01_report.md", "estate_report.md"]
    assert res["errors"] == {}
    estate = (case / "reports" / "estate_report.md").read_text()
    assert "Closed out by Atlas (gate_ready)" in estate
    assert "body for estate_report.md" in estate
    assert "documented as limitations" not in estate
    assert official_report_exists(case) is True
    assert load_manifest(case)["last_deliverable_source"] == report_exit.CLOSE_OUT_SOURCE


def test_the_close_out_note_says_when_blockers_became_limitations(tmp_path, monkeypatch):
    import core.investigation_state as inv
    case = _case(tmp_path)
    monkeypatch.setattr(inv, "project_report_from_state", _projection_stub)
    verdict = ("READY_TO_REPORT: true\nBLOCKING_ISSUES (0): none\n"
               "DOCUMENTED_LIMITATIONS (1): DOCUMENTED LIMITATION (budget wrap-up — was blocking): x")
    report_exit.close_out_reports(case, reason="report_stall", verdict=verdict)
    text = (case / "reports" / "estate_report.md").read_text()
    assert "Closed out by Atlas (report_stall)" in text
    assert "documented as limitations" in text


def test_a_report_the_projection_cannot_produce_is_reported_not_raised(tmp_path, monkeypatch):
    """One report failing leaves the others written and the failure named."""
    import core.investigation_state as inv
    case = _case(tmp_path)

    def _flaky(root, **kw):
        if "host_" in kw["output_path"]:
            return {"success": False, "error": "no beliefs for this host"}
        return _projection_stub(root, **kw)

    monkeypatch.setattr(inv, "project_report_from_state", _flaky)
    res = report_exit.close_out_reports(case, reason="gate_ready")
    assert [Path(p).name for p in res["written"]] == ["estate_report.md"]
    assert list(res["errors"]) and "no beliefs" in next(iter(res["errors"].values()))
    assert official_report_exists(case) is True


def test_close_out_and_exit_sources_never_overlap():
    assert report_exit.CLOSE_OUT_SOURCE in report_exit.OFFICIAL_SOURCES
    assert report_exit.CLOSE_OUT_SOURCE not in report_exit.EXIT_SOURCES


# ── the ending the loop reached, not the reason it stopped ─────────────────

def test_every_reason_classify_accepts_is_an_ending():
    """The two lists are one decision, so they cannot drift apart.

    classify_finish_status treats these stop reasons like ``finished`` and
    lets the coverage verdict decide; a caller asking "did it end" must get
    the same answer for each of them.
    """
    from core.investigation_exit import (
        classify_finish_status,
        ended_through_a_completion_path,
    )
    for reason in ("finished", "quiet", "stall", "finish_deferred",
                   "report_stall", "closed_out"):
        status = classify_finish_status(
            reason, case_dir=None, report_written=True,
            synthesize_ok=True, pre_report_ready=True)
        assert ended_through_a_completion_path(status), reason


def test_a_run_that_was_cut_off_is_not_an_ending():
    """A cap or a deadlock echoes the stop reason back; that is not an end."""
    from core.investigation_exit import (
        classify_finish_status,
        ended_through_a_completion_path,
    )
    for reason in ("turn_cap", "wall_clock", "gate_deadlock", "llm_deadline"):
        status = classify_finish_status(
            reason, case_dir=None, report_written=True,
            synthesize_ok=True, pre_report_ready=True)
        assert status == reason
        assert not ended_through_a_completion_path(status), reason
    # Fail-closed: an unset status is never an ending.
    assert not ended_through_a_completion_path("")


def test_the_cli_reads_the_verdict_off_finish_status_alone(tmp_path):
    """A closed-out run is complete, and must not be read as unfinished.

    The regression: both CLI commands derived ``complete`` as
    ``stopped_reason == "finished" and finish_status == "complete"``, so a
    run the loop closed out itself scored exit 2 and never fed the brain,
    although its reports were written and its gate had passed.
    """
    import inspect
    from agent import cli
    from core.investigation_exit import ended_through_a_completion_path

    # The commands' bodies run under the case's run lock.
    for fn in (cli._run_locked, cli._train_locked):
        src = inspect.getsource(fn)
        assert 'stopped_reason") == "finished"' not in src, fn.__name__
        assert "ended_through_a_completion_path" in src, fn.__name__

    # The verdict a closed-out complete run yields.
    assert ended_through_a_completion_path("complete")
    assert ended_through_a_completion_path("incomplete_coverage")


def test_the_close_out_delivers_the_indicator_files(tmp_path, monkeypatch):
    """The indicator list is a deliverable of its own on the close-out path
    as on the tool path: both files land beside the reports."""
    import core.investigation_state as inv
    case = _case(tmp_path)
    monkeypatch.setattr(inv, "project_report_from_state", _projection_stub)
    res = report_exit.close_out_reports(case, reason="gate_ready", verdict="READY_TO_REPORT: true")
    files = res["indicator_files"]
    assert Path(files["markdown"]).is_file() and Path(files["csv"]).is_file()
    assert Path(files["markdown"]).parent == case / "reports"
    assert "Verify ownership before deploying a block item." in Path(files["markdown"]).read_text()


# ── what the floor owes without a model ─────────────────────────────────────

def test_the_floor_writes_the_indicator_files_it_points_at(tmp_path, monkeypatch):
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    res = write_exit_report(case, "keyboard_interrupt", allow_llm=False)
    assert (case / "reports" / "T_iocs.md").is_file()
    assert (case / "reports" / "T_iocs.csv").is_file()
    text = Path(res["path"]).read_text(encoding="utf-8")
    assert "reports/T_iocs.md" in text
    assert "could not be written" not in text


def test_the_floor_shows_the_recorded_plan_not_canned_advice(tmp_path, monkeypatch):
    from core.claim_graph import add_recommendation
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    add_recommendation(case, action="Isolate CORP-HOST01 from the network", phase="contain",
                       scope="host", urgency="now", basis_ids=["C0001"], hosts=["CORP-HOST01"])
    text = Path(write_exit_report(case, "keyboard_interrupt",
                                  allow_llm=False)["path"]).read_text(encoding="utf-8")
    assert "Isolate CORP-HOST01 from the network" in text
    assert "Containment/isolation decisions must follow" not in text
    assert "Finding-tied actions" not in text


def test_a_case_with_an_official_report_is_left_untouched(tmp_path, monkeypatch):
    import core.recommendations as rec
    case = _case(tmp_path)
    (case / "reports").mkdir()
    (case / "reports" / "final_report.md").write_text("# Final\n\n" + "x" * 200, encoding="utf-8")
    monkeypatch.setattr(rec, "derive_next_steps",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("touched")))
    assert write_exit_report(case, "manual", allow_llm=False)["written"] is False
    assert not (case / "reports" / "T_iocs.md").exists()


def _deliverable(case, monkeypatch, source, entry=None):
    """A case report written by ``source`` long before a finding (or
    ``entry``) the live trace recorded."""
    from core.execution_log import ExecutionLog
    from core.report_projection import save_manifest
    (case / "reports").mkdir(exist_ok=True)
    out = case / "reports" / "T_investigation_report.md"
    out.write_text("# The report\n" + "x" * 128, encoding="utf-8")
    report_exit.record_report_stage(case, report_exit.STAGE_COMPLETE, "written", path=out, source=source)
    man = load_manifest(case)
    man["last_assembled_at"] = "2001-01-01T00:00:00+00:00"
    save_manifest(case, man)
    (case / "analysis").mkdir(exist_ok=True)
    log = ExecutionLog()
    log.configure("T", str(case / "analysis" / "T_trace.json"), save_session=False)
    log._entries.append(entry or {"type": "finding", "call_id": 9, "ts": "2031-03-16T10:00:00+00:00"})
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    return out


def test_a_projected_report_findings_came_after_is_projected_again_in_place(tmp_path, monkeypatch):
    import core.investigation_state as inv
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    calls = []
    monkeypatch.setattr(inv, "project_report_from_state",
                        lambda root, **kw: calls.append(kw) or _projection_stub(root, **kw))
    res = write_exit_report(case, "finished", allow_llm=True)
    assert res == {"written": False, "refreshed": 1, "path": str(out),
                   "source": "write_projected_final_report", "stage": "complete"}
    assert out.read_text(encoding="utf-8").startswith("# Report") and not (case / "reports" / "estate_report.md").exists()
    assert calls[0]["regenerate_stale"] is True and calls[0]["force_regenerate_all"] is False
    assert load_manifest(case)["last_assembled_path"] == str(out)


@pytest.mark.parametrize("source, allow_llm", [("write_final_report", True), ("write_projected_final_report", False)])
def test_a_hand_written_report_or_an_ending_without_a_model_is_only_marked_stale(tmp_path, monkeypatch, capsys,
                                                                                 source, allow_llm):
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, source)
    _no_projection(monkeypatch)
    res = write_exit_report(case, "quiet", allow_llm=allow_llm)
    assert res == {"written": False, "stale": 1, "path": str(out)}
    assert out.read_text(encoding="utf-8").startswith("# The report")
    assert load_manifest(case)["report_stage"] == "stale"
    assert "1 finding(s), claim(s) or task update(s) were recorded after" in capsys.readouterr().err


def test_a_current_report_is_left_alone(tmp_path, monkeypatch):
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    from core.report_projection import save_manifest
    man = load_manifest(case)
    man["last_assembled_at"] = "2031-03-16T11:00:00+00:00"
    save_manifest(case, man)
    _no_projection(monkeypatch)
    assert write_exit_report(case, "finished", allow_llm=True) == {"written": False, "skipped": "official_report_exists"}
    assert out.read_text(encoding="utf-8").startswith("# The report")


def test_the_refresh_prepares_the_next_steps_and_indicators_first_and_keeps_the_close_out_note(tmp_path, monkeypatch):
    import core.investigation_state as inv
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, report_exit.CLOSE_OUT_SOURCE)
    out.write_text("# The report\n\n> **Closed out by Atlas (gate_ready).** the old note\n\nbody\n", encoding="utf-8")
    order = []
    monkeypatch.setattr(report_exit, "_derive_next_steps", lambda _r: order.append("next steps"))
    monkeypatch.setattr(report_exit, "_write_indicator_files", lambda _r: order.append("indicators") or {})
    monkeypatch.setattr(inv, "project_report_from_state",
                        lambda root, **kw: order.append("projection") or _projection_stub(root, **kw))
    assert write_exit_report(case, "quiet", allow_llm=True)["refreshed"] == 1
    assert order == ["next steps", "indicators", "projection"]
    assert out.read_text(encoding="utf-8") == ("# Report\n\n> **Closed out by Atlas (gate_ready).** the old note\n\n"
                                               "body for T_investigation_report.md\n")


@pytest.mark.parametrize("cmd, success, refreshed", [
    ("<py>:misc_update_investigation_task", True, 1),      # an answer or a limitation
    ("<py>:claim_add_claim", True, 1),
    ("<py>:misc_update_investigation_task", False, 0),     # refused: nothing changed
    ("<py>:strings_read_text", True, 0),                   # a read changes no section
])
def test_a_claim_or_a_task_update_after_the_report_refreshes_it(tmp_path, monkeypatch, cmd, success, refreshed):
    import core.investigation_state as inv
    case = _case(tmp_path)
    _deliverable(case, monkeypatch, "write_projected_final_report",
                 {"type": "tool_call", "call_id": 9, "ts": "2031-03-16T10:00:00+00:00", "cmd": cmd, "success": success})
    monkeypatch.setattr(inv, "project_report_from_state", _projection_stub)
    assert write_exit_report(case, "finished", allow_llm=True).get("refreshed", 0) == refreshed


def test_write_report_on_a_stale_projected_report_refreshes_it_and_exits_cleanly(tmp_path, monkeypatch, capsys):
    import core.investigation_state as inv
    from agent import cli
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    monkeypatch.setattr(inv, "project_report_from_state", _projection_stub)
    cli.cmd_write_report(types.SimpleNamespace(case=str(case), force=False, no_llm=False))   # no SystemExit
    assert out.read_text(encoding="utf-8").startswith("# Report") and "projected" in capsys.readouterr().err


# ── the trace copy beside the reports is taken again at every ending ────────

def _live_trace(case, monkeypatch):
    """The process's log bound to the case's trace document."""
    from core.execution_log import ExecutionLog
    (case / "analysis").mkdir(exist_ok=True)
    (case / "reports").mkdir(exist_ok=True)
    log = ExecutionLog()
    log.configure("T", str(case / "analysis" / "T_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    return log


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_the_ending_takes_the_trace_copy_again_from_the_document(tmp_path, monkeypatch):
    """The copy the model took early is replaced by the document as the last
    flush wrote it, a second writer's entries included: those are written
    through to the document and never enter this process's list. What the
    ending itself records (a report's answer) is in the copy too."""
    from core.execution_log import ExecutionLog
    case = _case(tmp_path)
    log = _live_trace(case, monkeypatch)
    _no_projection(monkeypatch)
    log.record_agent_message("note before the copy")
    log.export(str(case / "reports" / "T_trace"))
    other = ExecutionLog()
    other.configure("T", str(case / "analysis" / "T_trace.json"), save_session=False)
    other.record_agent_message("note of a second writer")
    log.record_agent_message("note after the copy")
    assert _json(case / "reports" / "T_trace.json")["entry_count"] == 1
    write_exit_report(case, "finished", allow_llm=False)
    doc, copy = _json(case / "analysis" / "T_trace.json"), _json(case / "reports" / "T_trace.json")
    assert copy == doc and copy["entry_count"] == len(doc["entries"]) > len(log._entries) >= 2
    assert set(copy) == {"schema_version", "case_id", "entry_count", "entries"}
    md = (case / "reports" / "T_trace.md").read_text(encoding="utf-8")
    assert "note of a second writer" in md and "note after the copy" in md


@pytest.mark.parametrize("field", ["T", None, "../x"])
def test_a_process_without_the_case_log_copies_the_document_on_disk(tmp_path, monkeypatch, field):
    """The write-report path: no live log of this case. The copy is named
    after the document's case id, after its file name when the field is
    missing or is no plain file name."""
    from core.execution_log import ExecutionLog
    case = _case(tmp_path)
    (tmp_path / "other" / "analysis").mkdir(parents=True)
    elsewhere = ExecutionLog()
    elsewhere.configure("O", str(tmp_path / "other" / "analysis" / "O_trace.json"), save_session=False)
    elsewhere.record_agent_message("note of another case")
    monkeypatch.setattr("core.execution_log.log", elsewhere)
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    _no_projection(monkeypatch)
    entries = [{"call_id": 1, "type": "investigation_narration", "ts": "2031-03-16T10:00:00+00:00",
                "content": "note on disk"},
               {"call_id": 2, "type": "investigation_narration", "ts": "2031-03-16T10:05:00+00:00",
                "content": "second note on disk"}]
    doc = {"schema_version": "2.0", "entry_count": 2, "entries": entries}
    if field is not None:
        doc["case_id"] = field
    (case / "analysis").mkdir()
    (case / "analysis" / "T_trace.json").write_text(json.dumps(doc), encoding="utf-8")
    write_exit_report(case, "manual", allow_llm=False)
    assert _json(case / "reports" / "T_trace.json") == {"schema_version": "2.0", "case_id": "T",
                                                        "entry_count": 2, "entries": entries}
    md = (case / "reports" / "T_trace.md").read_text(encoding="utf-8")
    assert "second note on disk" in md and "note of another case" not in md
    assert sorted(p.name for p in case.rglob("*_trace.*")) == ["T_trace.json", "T_trace.json", "T_trace.md"]


def test_a_case_without_a_trace_gets_no_copy_and_the_same_result(tmp_path, monkeypatch):
    from core.execution_log import ExecutionLog
    case = _case(tmp_path)
    monkeypatch.setattr("core.execution_log.log", ExecutionLog())
    _no_projection(monkeypatch)
    res = write_exit_report(case, "turn_cap", allow_llm=False)
    assert res == {"written": True, "path": str(case / "reports" / "T_investigation_report.md"),
                   "source": report_exit.EXIT_SOURCE_ASSEMBLED, "stage": "deterministic",
                   "findings": 2, "upgraded": False}
    assert not list((case / "reports").glob("*_trace.*"))


@pytest.mark.parametrize("failure", [OSError("no space left"), KeyboardInterrupt()])
def test_a_copy_that_cannot_be_written_leaves_the_earlier_one_and_the_ending_whole(tmp_path, monkeypatch, capsys,
                                                                                   failure):
    """Only the copy's own writes fail (an error, a second stop arriving
    during it): the earlier copy stays byte for byte, the report is written
    and the call returns what a run whose copy succeeds returns."""
    case = _case(tmp_path)
    log = _live_trace(case, monkeypatch)
    _no_projection(monkeypatch)
    log.record_agent_message("note before the copy")
    log.export(str(case / "reports" / "T_trace"))
    before = {n: (case / "reports" / n).read_bytes() for n in ("T_trace.json", "T_trace.md")}
    log.record_agent_message("note after the copy")
    real_replace = os.replace

    def failing(src, dst, *a, **k):
        if Path(dst).parent.name == "reports" and Path(dst).name.endswith(("_trace.json", "_trace.md")):
            raise failure
        return real_replace(src, dst, *a, **k)

    def shown() -> set[str]:
        return {p.name for p in (case / "reports").iterdir() if not p.name.startswith(".")}

    with monkeypatch.context() as m:
        m.setattr(report_exit.os, "replace", failing)
        failed = write_exit_report(case, "stop_requested", allow_llm=False)
    assert {n: (case / "reports" / n).read_bytes() for n in before} == before
    assert "Written at run end (stop_requested)" in Path(failed["path"]).read_text(encoding="utf-8")
    assert "the trace copy in reports/ was not written again" in capsys.readouterr().err
    names = shown()
    assert write_exit_report(case, "stop_requested", allow_llm=False) == failed
    assert shown() == names and "T_trace.json" in names
    assert _json(case / "reports" / "T_trace.json") == _json(case / "analysis" / "T_trace.json")
    assert "note after the copy" in (case / "reports" / "T_trace.md").read_text(encoding="utf-8")


def test_a_current_report_still_gets_the_trace_copy_taken_again(tmp_path, monkeypatch):
    """The clean ending: the report is written and current, so nothing is
    rewritten, and the entries recorded after the model's copy (the finish
    call) are in the copy all the same."""
    import core.execution_log as el
    from core.report_projection import save_manifest
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    man = load_manifest(case)
    man["last_assembled_at"] = "2031-03-16T11:00:00+00:00"
    save_manifest(case, man)
    _no_projection(monkeypatch)
    el.log.export(str(case / "reports" / "T_trace"))
    el.log.record_agent_message("note of the finish call")
    assert write_exit_report(case, "finished", allow_llm=True) == {"written": False,
                                                                   "skipped": "official_report_exists"}
    assert out.read_text(encoding="utf-8").startswith("# The report")
    assert _json(case / "reports" / "T_trace.json") == _json(case / "analysis" / "T_trace.json")
    assert "note of the finish call" in (case / "reports" / "T_trace.md").read_text(encoding="utf-8")


def test_the_second_write_of_a_stop_carries_what_was_recorded_between(tmp_path, monkeypatch):
    case = _case(tmp_path)
    log = _live_trace(case, monkeypatch)
    _no_projection(monkeypatch)
    log.record_agent_message("note before the stop")
    write_exit_report(case, "stop_requested", allow_llm=False)
    first = _json(case / "reports" / "T_trace.json")
    assert first == _json(case / "analysis" / "T_trace.json")
    assert "composed at the stop" not in (case / "reports" / "T_trace.md").read_text(encoding="utf-8")
    log.record_agent_message("note of the answers composed at the stop")
    write_exit_report(case, "stop_requested", allow_llm=False)
    last = _json(case / "reports" / "T_trace.json")
    assert last == _json(case / "analysis" / "T_trace.json") and last["entry_count"] > first["entry_count"]
    assert "note of the answers composed at the stop" in (case / "reports" / "T_trace.md").read_text(encoding="utf-8")


def test_entries_from_before_the_last_clear_are_not_copied(tmp_path, monkeypatch):
    """A dead run's entries left in the document stay out of the copy, as
    every reader of the trace leaves them out."""
    from core.execution_log import ExecutionLog
    case = _case(tmp_path)
    monkeypatch.setattr("core.execution_log.log", ExecutionLog())
    monkeypatch.setattr("core.execution_log.read_clear_marker_ts", lambda _root: "2031-03-16T10:02:00+00:00")
    entries = [{"call_id": 1, "type": "investigation_narration", "ts": "2031-03-16T10:00:00+00:00",
                "content": "note of the dead run"},
               {"call_id": 2, "type": "investigation_narration", "ts": "2031-03-16T10:05:00+00:00",
                "content": "note of this run"}]
    (case / "analysis").mkdir()
    (case / "analysis" / "T_trace.json").write_text(json.dumps(
        {"schema_version": "2.0", "case_id": "T", "entry_count": 2, "entries": entries}), encoding="utf-8")
    report_exit.export_case_trace(case)
    assert _json(case / "reports" / "T_trace.json")["entries"] == entries[1:]
    (case / "reports" / "T_trace.json").unlink()
    monkeypatch.setattr("core.execution_log.read_clear_marker_ts", lambda _root: "2031-03-16T10:09:00+00:00")
    report_exit.export_case_trace(case)                    # nothing of this run: no file
    assert not (case / "reports" / "T_trace.json").exists()


# ── one stage, bound to the file it is about ────────────────────────────────

_BASIS = "Basis version — narrative pending"


def _shown(case) -> tuple:
    """The report the dashboard shows for the case and the stage it gives it."""
    from dashboard import read_models as rm
    st = rm.report_status(str(case))
    return st.get("name"), st["report_stage"], st["report_label"]


def _make_newest(path: Path, than: Path) -> None:
    later = than.stat().st_mtime + 60
    os.utime(path, (later, later))


def _frozen(case, mover: str = "promotion") -> Path:
    """reports/ moved into a snapshot folder, as a rerun does it."""
    from core.report_snapshots import ensure_initial_report_layout, promote_rerun_snapshot
    if mover == "migration":
        return Path(ensure_initial_report_layout(case)["initial_report"])
    return Path(promote_rerun_snapshot(case, run_id="run-0001", force_snapshot=True)["rerun_dir"])


@pytest.mark.parametrize("left, stage, label", [(0, "complete", ""), (1, "deterministic", _BASIS),
                                                (None, "deterministic", _BASIS)])
def test_an_assembled_report_records_the_stage_of_the_file_it_wrote(tmp_path, monkeypatch, left, stage, label):
    """The assembler is a writer of the deliverable record like the exit
    path: the report it writes gets its own stage, complete once every
    section is written, so the exit report's stage is not read onto it."""
    from core.report_projection import assemble_report, regenerate_sections
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    if left is not None:                       # None: no section was ever written
        order = list(load_manifest(case)["section_order"])
        gen = regenerate_sections(case, section_ids=order[left:], only_stale=False,
                                  generator=lambda ctx, sec: f"## {ctx['title']}\n\nWritten for the test.\n")
        assert not gen["errors"]
    out = Path(assemble_report(case)["output_path"])
    _make_newest(out, report_exit.exit_report_path(case))
    man = load_manifest(case)
    assert (man["report_stage"], man["report_stage_reason"], man["report_stage_path"]) == (stage, "assembled", str(out))
    assert _shown(case) == (out.name, stage, label)


def test_a_report_the_stage_does_not_name_carries_none(tmp_path, monkeypatch):
    from dashboard import read_models as rm
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    floor = report_exit.exit_report_path(case)
    assert load_manifest(case)["report_stage_path"] == str(floor)
    assert _shown(case) == (floor.name, "deterministic", _BASIS)
    other = case / "reports" / "T_report.md"
    other.write_text("# Written beside it\n" + "x" * 128, encoding="utf-8")
    _make_newest(other, floor)
    assert _shown(case) == ("T_report.md", None, "")
    # Asked for the case, or of a manifest that names no file, the stage is read as before.
    assert rm.report_stage(str(case))["report_label"] == _BASIS
    from core.report_projection import save_manifest
    man = load_manifest(case)
    del man["report_stage_path"]
    save_manifest(case, man)
    assert _shown(case) == ("T_report.md", "deterministic", _BASIS)


def test_an_html_rendering_leaves_the_stage_and_a_json_export_the_whole_record(tmp_path, monkeypatch):
    """The stage belongs to the Markdown file a reader shows; an export of
    the projection is not a report at all."""
    from core.report_projection import assemble_report, manifest_path
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    floor = report_exit.exit_report_path(case)
    before = manifest_path(case).read_bytes()
    assert assemble_report(case, fmt="json")["output_path"].endswith(".json")
    assert manifest_path(case).read_bytes() == before
    html = assemble_report(case, fmt="html")["output_path"]
    man = load_manifest(case)
    assert html.endswith(".html") and man["last_assembled_path"] == html and man["last_assembled_format"] == "html"
    assert (man["report_stage"], man["report_stage_path"]) == ("deterministic", str(floor))
    assert _shown(case) == (floor.name, "deterministic", _BASIS)


def test_a_stage_recorded_without_a_path_names_the_deliverable_of_that_moment(tmp_path, monkeypatch):
    from core.report_projection import assemble_report
    case = _case(tmp_path)
    _no_projection(monkeypatch)                # the upgrade fails
    assert write_exit_report(case, "turn_cap", allow_llm=True)["stage"] == "upgrade_failed"
    man = load_manifest(case)
    assert (man["report_stage"], man["report_stage_path"]) == ("upgrade_failed", str(report_exit.exit_report_path(case)))
    html = assemble_report(case, fmt="html")["output_path"]
    report_exit.record_report_stage(case, report_exit.STAGE_STALE, "later")
    assert load_manifest(case)["report_stage_path"] == html


@pytest.mark.parametrize("mover", ["migration", "promotion"])
def test_an_analyst_report_on_the_exit_reports_path_has_no_stage_in_reports_or_in_a_snapshot(tmp_path, monkeypatch,
                                                                                              mover):
    """In a one-host case the report tool writes onto the exit report's own
    path. Its record is whole: no stage of the earlier write stays to be
    read onto the analyst's report once a snapshot holds it."""
    from core.investigation_state import record_deliverable
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    out = report_exit.exit_report_path(case)
    assert report_exit.case_report_path(case) == out and _shown(case) == (out.name, "deterministic", _BASIS)
    text = "# The analyst's report\n" + "x" * 128
    out.write_text(text, encoding="utf-8")
    record_deliverable(case, str(out), source="write_projected_final_report", content=text)
    man = load_manifest(case)
    assert "report_stage" not in man and man["report_stage_path"] == str(out)
    assert official_report_exists(case) is True and _shown(case) == (out.name, None, "")
    snap = _frozen(case, mover)
    assert (snap / out.name).is_file() and official_report_exists(case) is False
    assert _shown(case) == (out.name, None, "")


@pytest.mark.parametrize("named", [True, False])
def test_a_host_report_leaves_the_stage_with_the_case_report(tmp_path, monkeypatch, named):
    """A host's report is one deliverable of several: writing one, by the
    report tool or by the assembler, neither clears nor takes the stage of
    the case report, which a reader still shows first. So an exit report
    keeps its note through a resumed run that writes host reports. The same
    for a stage recorded without a file name."""
    from core.investigation_state import record_deliverable
    from core.report_projection import assemble_report, save_manifest
    case = _case(tmp_path)
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    floor = report_exit.exit_report_path(case)
    if not named:
        man = load_manifest(case)
        del man["report_stage_path"]
        save_manifest(case, man)

    def stage_half() -> dict:
        man = load_manifest(case)
        return {k: man.get(k) for k in ("report_stage", "report_stage_at", "report_stage_reason", "report_stage_path")}
    before = stage_half()
    assert before["report_stage"] == "deterministic" and before["report_stage_path"] == (str(floor) if named else None)
    host = case / "reports" / "host_CORP-DC01_report.md"
    assert report_exit.is_host_deliverable(host, case)
    text = "# One host\n" + "x" * 128
    host.write_text(text, encoding="utf-8")
    _make_newest(host, floor)
    record_deliverable(case, str(host), source="write_projected_final_report", content=text)
    assert load_manifest(case)["last_assembled_path"] == str(host) and stage_half() == before
    assert _shown(case) == (floor.name, "deterministic", _BASIS)
    assert assemble_report(case, output_path=str(host))["success"]
    _make_newest(host, floor)
    assert load_manifest(case)["last_assembled_path"] == str(host) and stage_half() == before
    assert _shown(case) == (floor.name, "deterministic", _BASIS)


def test_a_snapshot_copy_is_not_the_working_report_and_is_never_written(tmp_path, monkeypatch):
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    assert official_report_exists(case) is True
    snap = _frozen(case) / out.name
    frozen = snap.read_bytes()
    assert Path(load_manifest(case)["last_assembled_path"]) == snap
    assert official_report_exists(case) is False
    _no_projection(monkeypatch)                # a finding is newer than the snapshot's report
    assert report_exit.refresh_stale_report(case, "finished", allow_llm=True) == {}
    assert snap.read_bytes() == frozen and load_manifest(case)["report_stage"] == "complete"
    (case / "reports" / "estate_report.md").write_text("# Estate\n" + "x" * 128, encoding="utf-8")
    assert official_report_exists(case) is True


def test_a_rerun_after_a_promotion_owes_its_own_report(tmp_path, monkeypatch):
    """Run status: the report a snapshot holds is the earlier run's. The
    next run is asked for its report once, is not complete without one, and
    the exit floor lands in reports/, never in the snapshot."""
    from agent.loop import Agent
    from core.investigation_exit import classify_finish_status
    case = _case(tmp_path)
    out = _deliverable(case, monkeypatch, "write_projected_final_report")
    stub = types.SimpleNamespace(_tool_stats=[], case_dir=case)
    stub._report_written = lambda: Agent._report_written(stub)

    def status() -> str:
        return classify_finish_status("finished", case_dir=case, report_written=stub._report_written(),
                                      synthesize_ok=True, pre_report_ready=True)
    assert status() == "complete"              # the run that wrote the report
    snap = _frozen(case) / out.name
    frozen = snap.read_bytes()
    assert stub._report_written() is False and status() != "complete"
    assert "no official final report" in Agent._finish_report_check(stub, wall_expired=False)
    assert Agent._finish_report_check(stub, wall_expired=False) == ""
    _no_projection(monkeypatch)
    res = write_exit_report(case, "finished", allow_llm=False)
    floor = report_exit.exit_report_path(case)
    assert res["written"] is True and res["path"] == str(floor) and floor.parent == case / "reports"
    assert floor.is_file() and snap.read_bytes() == frozen
    man = load_manifest(case)
    assert man["last_assembled_path"] == man["report_stage_path"] == str(floor)
    assert _shown(case) == (floor.name, "deterministic", _BASIS)


def test_a_stale_deliverable_that_is_not_markdown_is_never_written_over(tmp_path, monkeypatch, capsys):
    from core.report_projection import save_manifest
    case = _case(tmp_path)
    _deliverable(case, monkeypatch, report_exit.CLOSE_OUT_SOURCE)
    html = case / "reports" / "T_report.html"
    html.write_text("<html><body>" + "x" * 128 + "</body></html>", encoding="utf-8")
    man = load_manifest(case)
    man["last_assembled_path"] = str(html)     # the record moved to a rendering, its source did not
    save_manifest(case, man)
    before = html.read_bytes()
    _no_projection(monkeypatch)
    assert report_exit.refresh_stale_report(case, "finished", allow_llm=True) == {}
    assert html.read_bytes() == before
    man = load_manifest(case)
    assert (man["report_stage"], man["report_stage_path"]) == ("stale", str(html))
    assert "the projection is Markdown and this file is not" in capsys.readouterr().err


def test_the_stage_and_the_snapshot_are_matched_through_a_linked_cases_folder(tmp_path, monkeypatch):
    """The record holds the path one process resolved; the dashboard lists
    the same file under a cases folder that is a link."""
    from core.report_projection import save_manifest
    from core.report_snapshots import is_snapshot_path
    (tmp_path / "real").mkdir()
    case = _case(tmp_path / "real")
    (tmp_path / "cases").symlink_to(tmp_path / "real", target_is_directory=True)
    linked = tmp_path / "cases" / "case"
    _no_projection(monkeypatch)
    write_exit_report(case, "turn_cap", allow_llm=False)
    name = report_exit.exit_report_path(case).name
    assert _shown(linked) == (name, "deterministic", _BASIS)
    snap = _frozen(linked, "migration")
    man = load_manifest(case)
    assert Path(man["report_stage_path"]) == Path(man["last_assembled_path"]) == snap / name
    assert is_snapshot_path(man["last_assembled_path"], linked)
    assert _shown(linked) == (name, "deterministic", _BASIS)       # the stage went with its file
    man["last_deliverable_source"] = "write_projected_final_report"
    save_manifest(case, man)
    assert (snap / name).stat().st_size > 64
    assert official_report_exists(linked) is False and official_report_exists(case) is False

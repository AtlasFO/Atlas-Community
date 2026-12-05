"""One per-call path (Agent._call_once) shared by the
conversation loop and the frontier's items; run() split into the shared
setup and the loop the mode names (ATLAS_LOOP); Toolbox.schemas_for and
budget_free."""
from __future__ import annotations

import json

import pytest

from agent import loop as loop_mod
from agent.loop import Agent
from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox


class _CountingBox(_StubToolbox):
    def __init__(self, replies=None):
        self.calls = []
        self.replies = list(replies or [])

    def call(self, name, arguments, budget_free=False):
        self.calls.append((name, dict(arguments), budget_free))
        if self.replies:
            return self.replies.pop(0), False
        return json.dumps({"success": True, "rows": [1, 2]}), False

    def resolve(self, name):
        return name


def _agent(box):
    a = Agent(_ScriptedClient([]), box, case_dir=None, quiet=True)
    a._run_setup("sys", "user")
    return a


def test_a_repeat_is_pointed_at_or_replayed_and_never_run_twice():
    box = _CountingBox()
    a = _agent(box)
    first = a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=1, tool_call_id="c1")
    assert first["kind"] == "ran" and first["ran_clean"]
    pointed = a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=2,
                           in_context=lambda _id: True)
    assert pointed["kind"] == "pointer" and '"gate": "identical_call"' in pointed["result"]
    replay = a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=3,
                          in_context=lambda _id: False)
    assert replay["kind"] == "replayed" and replay["result"].startswith("[replayed from turn 1")
    assert len(box.calls) == 1


def test_a_callers_gate_refuses_before_the_run_and_a_repeated_refusal_is_marked():
    refusal = json.dumps({"success": False, "gate": "some_gate", "error": "no"})
    box = _CountingBox([refusal, refusal])
    a = _agent(box)
    gated = a._call_once("misc_x", {"a": 1}, turn=1, before_run=lambda n, args: "refused by the caller")
    assert gated == {"result": "refused by the caller", "kind": "refused", "issue": None, "ran_clean": False}
    assert box.calls == []
    a._call_once("misc_x", {"a": 1}, turn=2)
    again = a._call_once("misc_x", {"a": 1}, turn=3)
    assert "REPEATED REFUSAL" in again["result"] and len(box.calls) == 2


def test_budget_free_reaches_the_toolbox():
    box = _CountingBox()
    a = _agent(box)
    a._call_once("table_table_grep", {"path": "z.csv", "pattern": "q"}, turn=1, budget_free=True)
    assert box.calls[0][2] is True


def test_the_loop_mode_dispatches_after_the_shared_setup(monkeypatch):
    a = Agent(_ScriptedClient([]), _CountingBox(), case_dir=None, quiet=True)
    events = []
    monkeypatch.setattr(a, "_log", events.append)
    monkeypatch.setattr(a, "_run_turns", lambda: "turns")
    monkeypatch.delenv("ATLAS_LOOP", raising=False)
    assert a.run("sys", "user") == "turns"
    assert next(e for e in events if e["event"] == "run_start")["loop_mode"] == "conversation"
    monkeypatch.setenv("ATLAS_LOOP", "frontier")
    monkeypatch.setenv("ATLAS_INCIDENT_MAP", "0")
    events.clear()
    out = a.run("sys", "user")
    assert "incident map" in out and a.stats["stopped_reason"] == "loop_mode_refused"
    assert not [e for e in events if e["event"] == "run_start"]          # refused before the setup
    assert loop_mod.loop_mode() == "frontier"
    monkeypatch.setenv("ATLAS_INCIDENT_MAP", "1")
    monkeypatch.setattr("agent.frontier.FrontierRun.run", lambda self: "frontier ran")
    events.clear()
    assert a.run("sys", "user") == "frontier ran"
    assert next(e for e in events if e["event"] == "run_start")["loop_mode"] == "frontier"


def test_schemas_for_lists_exactly_the_named_tools_in_order_and_budget_free_loads_nothing(monkeypatch):
    from agent.toolbox import Toolbox
    tb = Toolbox()
    names = ["strings.strings_grep", "table.table_grep", "no.such_tool"]
    out = [s["function"]["name"] for s in tb.schemas_for(names)]
    assert out == [tb.tools[tb.resolve(n)].listed or tb.resolve(n) for n in names[:2]]
    loaded = set(tb.loaded)
    monkeypatch.setattr(tb, "load_with_budget", lambda *a, **k: (_ for _ in ()).throw(AssertionError("loaded")))
    ns_tool = next(n for n, i in tb.tools.items() if i.namespace not in tb.loaded
                   and i.listed not in tb.control_names)
    text, auto = tb.call(ns_tool, {"_malformed_arguments": "x"}, budget_free=True)
    assert "not valid JSON" in text and auto is False and set(tb.loaded) == loaded


class _ShowingBox(_CountingBox):
    """A toolbox that, like agent.toolbox, notes the rows the call showed."""

    def call(self, name, arguments, budget_free=False):
        from agent import toolbox as T
        T._SHOWN.keys = ["k1", "k2"]
        return super().call(name, arguments, budget_free)


def test_a_clean_call_returns_the_rows_it_showed_and_a_refused_one_none():
    a = _agent(_ShowingBox([json.dumps({"success": True, "rows": [1]}),
                            json.dumps({"success": False, "error": "no such column"})]))
    ok = a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=1)
    bad = a._call_once("table_table_grep", {"path": "x.csv", "pattern": "z"}, turn=1)
    assert ok["shown_rows"] == ["k1", "k2"] and bad["shown_rows"] == []
    from agent.toolbox import take_shown_rows
    assert take_shown_rows() is None                               # taken once, by the call path


# ── the run's count of declined calls (run_status.json) ─────────────────────

_GATE = json.dumps({"_atlas_call_id": 7, "success": False, "gate": "reads_back_claim",
                    "error": "the claim names no read that backs it"}, indent=2)
_GATE_LINE = "refused by reads_back_claim: the claim names no read that backs it"
_SHAPE = "ERROR: unknown tool 'misc_nope'. Use atlas_list_namespaces to see the tools."
_INFO = "TOOL INFO:\n[ATLAS_PROTOCOL] blocked until the window is refreshed\n" + _GATE
_QUOTING = json.dumps({"success": True, "entries": [
    {"success": False, "gate": "reads_back_claim", "error": "x"}]})


def _status(a, tmp_path):
    a.case_dir = tmp_path
    a._persist_live_status()
    st = json.loads((tmp_path / ".atlas" / "run_status.json").read_text())
    return st, (st["tool_calls"], st["error_count"], st["refusal_count"], st["info_count"])


def test_the_live_record_names_its_process_by_pid_and_start_time(tmp_path):
    """The field the reader compares: with another start in it the record
    is no live run."""
    import os

    from core import run_state
    a = Agent(_ScriptedClient([]), _CountingBox(), case_dir=None, quiet=True)
    st, _ = _status(a, tmp_path)
    mine = run_state.proc_state(os.getpid())[0]
    assert mine and (st["pid"], st["pid_start"]) == (os.getpid(), mine)
    assert run_state.run_process_alive(tmp_path) is True
    (tmp_path / ".atlas" / "run_status.json").write_text(
        json.dumps(dict(st, pid_start=str(int(mine) + 1))))
    assert run_state.run_process_alive(tmp_path) is False


class _AutoLoadingBox(_CountingBox):
    """Every call's namespace was just loaded (the toolbox's second value)."""

    def call(self, name, arguments, budget_free=False):
        text, _ = super().call(name, arguments, budget_free)
        return text, True


def test_a_gate_refusal_is_a_refused_call_and_no_failure(tmp_path):
    a = _agent(_CountingBox([_GATE]))
    out = a._call_once("misc_record_finding", {"title": "t"}, turn=1, tool_call_id="c1")
    assert out["kind"] == "ran" and not out["ran_clean"]
    assert a._last_tool_flags("misc_record_finding") == {"error": False, "refusal": True}
    st, counts = _status(a, tmp_path)
    assert counts == (1, 0, 1, 0)
    assert st["recent_refusals"] == ["misc_record_finding " + _GATE_LINE]


def test_a_refusal_line_takes_the_gates_words_from_error_or_stderr():
    for key in ("error", "stderr"):
        gate = json.dumps({"success": False, "gate": "gate_x", key: "no volume of a known kind"})
        assert loop_mod._refusal_line("disk_x", gate) == "disk_x refused by gate_x: no volume of a known kind"


def test_the_loops_own_refusals_count_but_are_no_tool_calls(tmp_path):
    a = _agent(_CountingBox())
    a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=1, tool_call_id="c1")
    a._call_once("table_table_grep", {"path": "x.csv", "pattern": "y"}, turn=2,
                 in_context=lambda _id: True)
    before = json.dumps({"success": False, "gate": "wrapup_exploration_budget",
                         "error": "the ration is spent"})
    a._call_once("misc_x", {}, turn=2, before_run=lambda n, args: before)
    a._call_once("misc_y", {}, turn=2, before_run=lambda n, args: "refused by the caller")
    st, counts = _status(a, tmp_path)
    assert counts == (1, 0, 3, 0)
    assert st["recent_refusals"][0].startswith(
        "table_table_grep refused by identical_call: 'table_table_grep' with these arguments already")
    assert st["recent_refusals"][1:] == [
        "misc_x refused by wrapup_exploration_budget: the ration is spent", "refused by the caller"]


def test_a_refusal_behind_a_handle_note_or_a_tool_error_head_and_a_non_object_call(tmp_path):
    a = _agent(_CountingBox(["[h1 was read from its copy] " + _GATE, "TOOL ERROR:\n" + _GATE,
                             "ERROR: arguments for 'misc_z' must be a JSON object; got a list: [1, 2]"]))
    a._call_once("misc_x", {"a": 1}, turn=1, tool_call_id="c1")
    assert a._last_tool_flags("misc_x") == {"error": False, "refusal": True}
    a._call_once("misc_y", {"a": 1}, turn=1, tool_call_id="c2")
    assert a._last_tool_flags("misc_y") == {"error": True, "refusal": True}
    a._call_once("misc_z", {"a": 1}, turn=1, tool_call_id="c3")
    assert a._last_tool_flags("misc_z") == {"error": True, "refusal": True}
    st, counts = _status(a, tmp_path)
    assert counts == (3, 0, 3, 0)
    assert st["recent_refusals"][:2] == ["misc_x " + _GATE_LINE, "misc_y " + _GATE_LINE]
    assert st["recent_refusals"][2].startswith("ERROR: arguments for 'misc_z' must be a JSON object")


@pytest.mark.parametrize("result, flags, counts", [
    ("TOOL ERROR:\nboom", {"error": True, "refusal": False}, (1, 1, 0, 0)),
    (_INFO, {"error": False, "refusal": True}, (1, 0, 1, 1)),        # a protocol block declined the call
    (json.dumps({"success": False, "error": "no such column"}), {"error": False, "refusal": False}, (1, 0, 0, 0)),
    (json.dumps({"success": True, "gate": "artifact_ready"}), {"error": False, "refusal": False}, (1, 0, 0, 0)),
    (_QUOTING, {"error": False, "refusal": False}, (1, 0, 0, 0)),
    (_SHAPE, {"error": True, "refusal": True}, (1, 0, 1, 0)),
])
def test_the_boundaries_of_a_refused_call(result, flags, counts, tmp_path):
    a = _agent(_CountingBox([result]))
    a._call_once("misc_x", {"a": 1}, turn=1, tool_call_id="c1")
    assert a._last_tool_flags("misc_x") == flags
    assert _status(a, tmp_path)[1] == counts


@pytest.mark.parametrize("result, flags, counts", [
    (_SHAPE, {"error": True, "refusal": True}, (1, 0, 1, 0)),
    (_GATE, {"error": False, "refusal": True}, (1, 0, 1, 0)),
    (_INFO, {"error": False, "refusal": True}, (1, 0, 1, 1)),
])
def test_an_auto_loaded_call_is_classified_on_the_toolboxs_own_result(result, flags, counts, tmp_path):
    a = _agent(_AutoLoadingBox([result]))
    out = a._call_once("disk_x", {"a": 1}, turn=1, tool_call_id="c1")
    assert out["result"].startswith("[namespace auto-loaded]\n" + result[:40])   # the text is unchanged
    assert a._last_tool_flags("disk_x") == flags
    assert _status(a, tmp_path)[1] == counts


def test_the_deadlock_streak_counts_gate_refusals_and_not_a_listing_that_quotes_one(monkeypatch):
    from agent.llm import ChatResponse, ToolCall
    from tests.agent.test_loop_reliability import (
        _DoneAgent,
        _finish_response,
        _quiet_run,
    )
    monkeypatch.setattr(loop_mod, "DEADLOCK_REFUSALS", 3)

    def deadlocks(reply):
        events = []

        class _Replying(_DoneAgent):
            def _run_tool(self, tc):
                return reply

            def _log(self, record):
                events.append(record)

        script = [ChatResponse(content="", tool_calls=[
            ToolCall(id=f"c{i}", name="misc_x", arguments={"n": i})]) for i in range(3)]
        _quiet_run(_Replying, script + [_finish_response()], monkeypatch)
        return [e["gates"] for e in events if e.get("event") == "protocol_deadlock"]

    assert deadlocks(_GATE) == [["reads_back_claim"]]
    assert deadlocks(_QUOTING) == []


_LATE = json.dumps({"success": False, "error": "the claim quotes no text the cited reads show",
                    "description": "d" * 900, "confidence": "LIKELY", "gate": "evidence_strength"}, indent=2)
_LEFT_NOTHING = json.dumps({"success": False, "label": "event log", "state": "left", "hosts": [],
                            "refused": {"CORP-WS01": "no read backs it"},
                            "error": "'event log': refused on CORP-WS01: no read backs it",
                            "gate": "evidence_leave"}, indent=2)
_PARTIAL = json.dumps({"success": False, "label": "event log", "state": "left", "hosts": ["CORP-WS02"],
                       "refused": {"CORP-WS01": "no read backs it"},
                       "error": "'event log': left on CORP-WS02; refused on CORP-WS01: no read backs it"}, indent=2)
_BLOCK = "TOOL INFO:\nno active DAIR batch: call dair_assess first"


@pytest.mark.parametrize("result, flags, counts", [
    (_LATE, {"error": False, "refusal": True}, (1, 0, 1, 0)),                 # the gate key past 600 characters
    (_LEFT_NOTHING, {"error": False, "refusal": True}, (1, 0, 1, 0)),
    (_PARTIAL, {"error": False, "refusal": False}, (1, 0, 0, 0)),              # leaves were written
    ("[h1 was read from its copy] " + _BLOCK, {"error": False, "refusal": True}, (1, 0, 1, 1)),
    ("[h1 was read from its copy] TOOL ERROR:\nboom", {"error": True, "refusal": False}, (1, 1, 0, 0)),
])
def test_a_declined_call_is_read_whole_and_past_the_notes(result, flags, counts, tmp_path):
    a = _agent(_CountingBox([result]))
    a._call_once("misc_x", {"a": 1}, turn=1, tool_call_id="c1")
    assert a._last_tool_flags("misc_x") == flags
    assert _status(a, tmp_path)[1] == counts


def test_the_deadlock_streak_counts_what_it_counted_and_every_declined_call(monkeypatch):
    from agent.llm import ChatResponse, ToolCall
    from tests.agent.test_loop_reliability import (
        _DoneAgent,
        _finish_response,
        _quiet_run,
    )
    monkeypatch.setattr(loop_mod, "DEADLOCK_REFUSALS", 3)

    def deadlocks(reply):
        events = []

        class _Replying(_DoneAgent):
            def _run_tool(self, tc):
                return reply

            def _log(self, record):
                events.append(record)

        script = [ChatResponse(content="", tool_calls=[
            ToolCall(id=f"c{i}", name="misc_x", arguments={"n": i})]) for i in range(3)]
        _quiet_run(_Replying, script + [_finish_response()], monkeypatch)
        return [e["gates"] for e in events if e.get("event") == "protocol_deadlock"]

    assert deadlocks("TOOL ERROR:\nboom") == [[]]                              # failures still count
    assert deadlocks("ERROR: tool 'misc_x' raised: OSError") == [[]]
    assert deadlocks(_LATE) == [["evidence_strength"]]
    assert deadlocks(_LEFT_NOTHING) == [["evidence_leave"]]
    assert deadlocks("[namespace auto-loaded]\n" + _BLOCK) == [[]]
    assert deadlocks(_PARTIAL) == []


class _RecordsBox(_CountingBox):
    """A toolbox that, like agent.toolbox, notes the records the call showed."""

    def call(self, name, arguments, budget_free=False):
        from agent import toolbox as T
        T._SHOWN.records = ([{"Path": "C:\\x\\a.exe"}], [{"Path": "C:\\x\\a.exe"}, {"Path": "C:\\y\\a.exe"}])
        return super().call(name, arguments, budget_free)


def test_the_call_path_hands_the_shown_records_to_the_pivot_ledger(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr("core.ioc_pivots.observe_search", lambda case_dir, **kw: seen.append(kw) or [])
    a = _agent(_RecordsBox())
    a.case_dir = tmp_path
    a._call_once("table_table_grep", {"path": "x.csv", "pattern": "a"}, turn=1)
    assert [kw.get("shown") for kw in seen] == [
        ([{"Path": "C:\\x\\a.exe"}], [{"Path": "C:\\x\\a.exe"}, {"Path": "C:\\y\\a.exe"}])]
    from agent.toolbox import take_shown_records
    assert take_shown_records() is None                             # taken once, by the call path


def test_the_pivot_ledgers_notes_are_appended_to_the_result(tmp_path, monkeypatch):
    def observe(case_dir, **kw):
        kw["notes"].extend(["[ioc pivot] path c:/x/a.exe is still owed on x.raw: parse it"] * 2)
        return []
    monkeypatch.setattr("core.ioc_pivots.observe_search", observe)
    a = _agent(_RecordsBox())
    a.case_dir = tmp_path
    out = a._call_once("strings_strings_grep", {"file_path": "x.raw", "pattern": "a"}, turn=1)
    assert out["result"].endswith("\n[ioc pivot] path c:/x/a.exe is still owed on x.raw: parse it")
    assert out["result"].count("[ioc pivot]") == 1                  # one line per distinct note


_CLEAN = json.dumps({"success": True, "rows": [1, 2]})


@pytest.mark.parametrize("box, result, ran_clean, issue, observed", [
    (_AutoLoadingBox, "TOOL ERROR:\nboom", False, "tool_error", []),
    (_CountingBox, "[h1 was read from its copy] TOOL ERROR:\nboom", False, "tool_error", []),
    (_AutoLoadingBox, _BLOCK, False, None, []),                              # a protocol block ran nothing
    (_AutoLoadingBox, _CLEAN, True, None, [(True, _CLEAN)]),                 # control: still memoised, credited
])
def test_the_outcome_of_a_noted_call_is_read_on_the_toolboxs_own_text(box, result, ran_clean, issue, observed,
                                                                      tmp_path, monkeypatch):
    seen, derived = [], []
    monkeypatch.setattr("core.coverage_ledger.observe_tool_paths",
                        lambda case_dir, **kw: seen.append((kw["success"], kw["result_text"])))
    monkeypatch.setattr("core.coverage_ledger.register_derived_outputs",
                        lambda case_dir, **kw: derived.append(kw["result_text"]) or [])
    a = _agent(box([result]))
    a.case_dir = tmp_path
    args = {"path": "x.csv", "pattern": "y"}
    out = a._call_once("table_table_grep", args, turn=1, tool_call_id="c1")
    assert out["result"] == ("[namespace auto-loaded]\n" if box is _AutoLoadingBox else "") + result   # text unchanged
    assert out["ran_clean"] is ran_clean
    assert (a._call_memo.get(a._call_memo.key("table_table_grep", args)) is not None) is ran_clean
    assert (out["issue"] or {}).get("kind") == issue
    assert seen == observed
    assert derived == [_CLEAN] * len(observed)

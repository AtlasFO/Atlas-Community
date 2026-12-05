"""The system prompt follows the evidence frame: once a neutral brief's
frame is incident by the evidence, the turn loop replaces the neutral
owner block with the block the frame gives now, once, whatever the work
order switch says. Invented fixtures only (CASE-A, CORP-WS01, 203.0.113.x)."""
from __future__ import annotations

from agent import loop as loop_mod
from agent.llm import ChatResponse, ToolCall
from agent.loop import Agent
from core import claim_graph as cg
from core import indicators as I
from core.case_config import NEUTRAL_OWNER_BLOCK

BRIEF = "# Case\n\n## Case Metadata\n\n| Field | Value |\n|---|---|\n| **Case ID** | CASE-A |\n"
EVIDENCE_HEAD = "# SYSTEM OWNER: NOT NAMED, INCIDENT ESTABLISHED BY THE EVIDENCE"


class _StubToolbox:
    def openai_tools(self):
        return []

    def namespace_summary(self):
        return ""


class _ScriptedClient:
    model = "fake-model"
    base_url = "http://fake"
    total_input_tokens = 0
    total_output_tokens = 0

    def __init__(self, script):
        self.script = list(script)

    def chat(self, messages, tools=None, role=None):
        return self.script.pop(0) if self.script else ChatResponse(content="nothing more")


def _case(tmp_path, switched: bool):
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(BRIEF, encoding="utf-8")
    cg.upsert_claim_from_finding(
        str(case), statement="tool.exe on CORP-WS01 called 203.0.113.7.", host="CORP-WS01",
        confidence="CONFIRMED" if switched else "LIKELY", finding_call_id=5,
        indicators=[{"type": "ip", "value": "203.0.113.7", "side": "attacker"}],
        evaluate_call_id=41 if switched else 0)
    assert I.frame_for(case) == ("incident" if switched else "neutral")
    return case


def _agent(case, events):
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=case, quiet=True)
    agent.case_dir = str(case)
    agent._log = events.append
    agent.messages = [{"role": "system", "content": "head\n" + NEUTRAL_OWNER_BLOCK + "tail\n"}]
    return agent


def test_the_block_is_swapped_once(tmp_path):
    case, events = _case(tmp_path, True), []
    agent = _agent(case, events)
    agent._frame_turn(1)
    text = agent.messages[0]["content"]
    assert NEUTRAL_OWNER_BLOCK not in text and EVIDENCE_HEAD in text
    assert text.startswith("head\n") and text.endswith("tail\n")
    agent._frame_turn(2)
    assert agent.messages[0]["content"] == text
    assert [e["event"] for e in events] == ["frame_block_swapped"]


def test_no_marker_leaves_the_prompt_alone(tmp_path):
    case, events = _case(tmp_path, False), []
    agent = _agent(case, events)
    before = agent.messages[0]["content"]
    agent._frame_turn(1)
    assert agent.messages[0]["content"] == before and not events


def test_the_loop_swaps_with_the_work_order_off(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    case, events = _case(tmp_path, True), []

    class _Run(Agent):
        def _run_tool(self, tc):
            return '{"success": true}'

        def _dair_reengage_pending(self):
            return False

        def _report_written(self):
            return False

    for name, value in (("MAX_WALL_SECONDS", 0.0), ("MAX_TURNS", 0),
                        ("BLOCKER_EXTENSION_TURNS", 0), ("BLOCKER_EXTENSION_MAX", 0)):
        monkeypatch.setattr(loop_mod, name, value)
    call = ChatResponse(content="", tool_calls=[ToolCall(id="1", name="fs_listdir", arguments={"path": "."})])
    finish = ChatResponse(content="", tool_calls=[
        ToolCall(id="2", name="atlas_finish", arguments={"summary": "done"})])
    agent = _Run(_ScriptedClient([call, finish]), _StubToolbox(), case_dir=case, quiet=True)
    agent._log = events.append
    agent.run("sys\n" + NEUTRAL_OWNER_BLOCK, "user")
    assert EVIDENCE_HEAD in agent.messages[0]["content"]
    assert NEUTRAL_OWNER_BLOCK not in agent.messages[0]["content"]
    assert [e for e in events if e.get("event") == "frame_block_swapped"]

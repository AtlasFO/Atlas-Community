"""A chat reads the case, runs tools and records when the analyst asks. It
does not finish or close an investigation: the tools that do are neither in
a chat's tool list nor run when called, and the refusal says how the
analyst continues the run. A run keeps all of them."""
import hashlib
import json
import re
from pathlib import Path

import pytest

CLOSING = ("misc_write_projected_final_report", "misc_write_final_report", "misc_export_execution_log",
           "reason_pre_report_check", "monitor_end_investigation", "atlas_finish")
HOW_TO_RESUME = 'start mode "resume", button "Resume"; on the command line, `atlas run --resume`'


def _make_case(root: Path) -> Path:
    case = root / "CASE-A"
    for sub in ("evidence", "analysis", "exports", "reports", ".atlas"):
        (case / sub).mkdir(parents=True)
    (case / "CASE.md").write_text("# Case: CASE-A\n\n**Case ID:** CASE-A\n", encoding="utf-8")
    (case / "evidence" / "notes.txt").write_text("jane.doe logged on to CORP-DC01\n", encoding="utf-8")
    return case


def _enter(case: Path, monkeypatch) -> None:
    from agent.cli import _enter_case, _open_trace_before_plane_a
    monkeypatch.chdir(case)
    _enter_case(case)
    _open_trace_before_plane_a(case, save_session=False)


@pytest.fixture(scope="module")
def toolbox():
    from agent.toolbox import Toolbox
    return Toolbox()


@pytest.fixture
def case(tmp_path, monkeypatch):
    case = _make_case(tmp_path)
    _enter(case, monkeypatch)
    return case


def _session(tb, command: str):
    tb.allow_stable(command)
    tb.load(["monitor"], force=True)
    return tb


def _listed(tb) -> set[str]:
    return {t["function"]["name"] for t in tb.openai_tools()}


def _call(tb, name: str, args: dict) -> str:
    try:
        return tb.call(name, args)[0]
    except Exception as exc:  # noqa: BLE001 - a raised refusal is a refusal
        return f"TOOL ERROR: {exc}"


# ── the tool list ────────────────────────────────────────────────────────────

def test_a_chat_does_not_list_the_tools_that_close_an_investigation(toolbox, case):
    listed = _listed(_session(toolbox, "chat"))
    assert not listed & set(CLOSING)
    assert {"misc_record_finding", "misc_current_investigation_state", "misc_record_agent_message",
            "atlas_ask_analyst", "monitor_check_alerts"} <= listed
    named = set(re.findall(r"\w+", toolbox.namespace_summary()))
    assert not named & {"pre_report_check", "end_investigation", "write_projected_final_report",
                        "write_final_report", "export_execution_log", "atlas_finish"}
    assert "extend_investigation" in named


def test_a_run_lists_them(toolbox, case):
    assert set(CLOSING) <= _listed(_session(toolbox, "run"))


def test_a_toolbox_of_no_session_lists_them(case):
    from agent.toolbox import Toolbox
    tb = Toolbox()
    tb.load(["monitor"], force=True)
    assert set(CLOSING) <= _listed(tb)


# ── a call anyway ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("tool,args", [
    ("misc_write_projected_final_report", {}),
    ("misc_write_final_report", {"output_path": "reports/CASE-A_final_report.md", "content": "# Report\n"}),
    ("misc_export_execution_log", {"output_path": "exports/CASE-A_trace"}),
    ("reason_pre_report_check", {}),
    ("reason.pre_report_check", {}),
    ("monitor_end_investigation", {"case_id": "CASE-A"}),
])
def test_a_chat_refuses_a_closing_call_and_says_how_the_run_continues(toolbox, case, tool, args):
    out = _call(_session(toolbox, "chat"), tool, args)
    assert out.startswith(f"ERROR: '{tool}' finishes or closes an investigation, and a chat does not do that.")
    assert HOW_TO_RESUME in out
    assert "misc_current_investigation_state" in out
    assert list((case / "reports").iterdir()) == []
    assert list((case / "exports").iterdir()) == []


def test_a_chat_still_records_and_reads(toolbox, case):
    tb = _session(toolbox, "chat")
    out = _call(tb, "misc_record_agent_message", {"content": "the analyst asked for the logon of jane.doe"})
    assert "finishes or closes" not in out
    assert json.loads(out)["success"] is True
    assert json.loads(_call(tb, "misc_current_investigation_state", {}))["case_id"] == "CASE-A"
    assert "finishes or closes" not in _call(tb, "monitor_extend_investigation", {"case_id": "CASE-A"})


def test_a_run_reaches_the_export_and_its_own_gate(toolbox, case):
    out = _call(_session(toolbox, "run"), "misc_export_execution_log", {"output_path": "exports/CASE-A_trace"})
    assert "finishes or closes" not in out
    assert json.loads(out)["gate"] == "pre_report_check_required"


# ── the meta tools of a chat turn ────────────────────────────────────────────

class _Call:
    def __init__(self, cid, name, arguments):
        self.id, self.name, self.arguments = cid, name, arguments


class _Reply:
    def __init__(self, content=None, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls or []
        self.usage, self.finish_reason = {}, None

    def assistant_message(self):
        msg = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [{"id": c.id, "type": "function",
                                  "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                                 for c in self.tool_calls]
        return msg


class _Scripted:
    model = "scripted"

    def __init__(self, replies):
        self._replies = list(replies)

    def chat(self, messages, tools=None, role=None):
        return self._replies.pop(0)


def _turn(toolbox, command: str, name: str, args: dict, interactive: bool = False) -> str:
    """The tool message a chat turn answers ``name`` with."""
    from agent.loop import Agent
    from agent.tui import UI
    client = _Scripted([_Reply(tool_calls=[_Call("c1", name, args)]), _Reply(content="done")])
    agent = Agent(client=client, toolbox=_session(toolbox, command), case_dir=None, ui=UI(quiet=True),
                  command=command)
    agent.interactive = interactive
    agent.messages = [{"role": "system", "content": "sys"}]
    assert agent.run_chat_turn("go") == "done"
    return next(m["content"] for m in agent.messages if m.get("role") == "tool")


def test_a_finish_in_a_chat_is_answered_with_how_the_run_continues(toolbox, case):
    out = _turn(toolbox, "chat", "atlas_finish", {"summary": "all done"})
    assert out.startswith("ERROR: 'atlas_finish' finishes or closes an investigation, and a chat does not do that.")
    assert HOW_TO_RESUME in out


def test_a_question_in_a_chat_nobody_can_answer_at_a_console_goes_into_the_reply(toolbox, case):
    out = _turn(toolbox, "chat", "atlas_ask_analyst", {"question": "Which host first?"})
    assert out == ("[the analyst is reading this chat. Put your question in your reply and end the turn: they "
                   "answer in the chat. Do not assume an answer and do not record one.]")


def test_a_question_in_an_unattended_run_keeps_its_answer(toolbox, case):
    out = _turn(toolbox, "run", "atlas_ask_analyst", {"question": "Which host first?"})
    assert out.startswith("[interactive mode is off — no analyst is at the console. Proceed autonomously")


# ── the system prompt ────────────────────────────────────────────────────────

RUN_ONLY = ("and write the final report", "never\nask the user questions", "call `atlas_finish` with a summary")


def test_a_chat_prompt_leaves_out_the_runs_closing_instructions(case, monkeypatch):
    monkeypatch.setenv("ATLAS_NO_BRAIN", "1")
    from agent.prompts import build_system_prompt
    text = build_system_prompt(case, chat=True)
    for line in RUN_ONLY:
        assert line not in text
    assert ("A chat does not write the final report, export the trace or finish the run; the analyst continues "
            "or\nfinishes a run in the dashboard") in text
    assert "ask in your reply and end the turn" in text


def test_a_run_prompt_keeps_its_header(case, monkeypatch):
    monkeypatch.setenv("ATLAS_NO_BRAIN", "1")
    from agent import prompts
    assert hashlib.sha256(prompts.ADAPTER_HEADER.encode()).hexdigest() == (
        "4a84c91839ac66fcf16f178c6ee482391085ea7666444d9311ac6c9f275ea88b")
    text = prompts.build_system_prompt(case, chat=False)
    assert text.startswith(prompts.ADAPTER_HEADER)
    for line in RUN_ONLY:
        assert line in text


# ── how far the run got, without running the report gate ─────────────────────

def test_the_state_shows_the_verdict_the_run_recorded(toolbox, tmp_path, monkeypatch):
    case = _make_case(tmp_path)
    entry = {"type": "reason_call", "tool": "reason_pre_report_check", "call_id": 7, "ts": "2031-03-01T08:12:00+00:00",
             "conclusion": "READY_TO_REPORT: false\nBLOCKING_ISSUES (2): two findings cite no evidence"}
    trace = case / "analysis" / "CASE-A_trace.json"
    trace.write_text(json.dumps({"case_id": "CASE-A", "entries": [entry]}), encoding="utf-8")
    _enter(case, monkeypatch)
    state = json.loads(_call(_session(toolbox, "chat"), "misc_current_investigation_state", {}))
    assert state["report_readiness"] == {"checked": True, "ready_to_report": False, "blocking_issues": 2,
                                         "call_id": 7}
    checks = [e for e in json.loads(trace.read_text(encoding="utf-8"))["entries"]
              if e.get("tool") == "reason_pre_report_check"]
    assert len(checks) == 1


def test_the_state_says_when_no_verdict_was_recorded(toolbox, case):
    state = json.loads(_call(_session(toolbox, "chat"), "misc_current_investigation_state", {}))
    assert state["report_readiness"] == {"checked": False}


def test_the_dashboard_has_the_labels_the_texts_name():
    page = (Path(__file__).resolve().parents[2] / "dashboard" / "overview.html").read_text(encoding="utf-8")
    assert "Run options" in page and "startMode.value === 'resume' ? 'Resume'" in page

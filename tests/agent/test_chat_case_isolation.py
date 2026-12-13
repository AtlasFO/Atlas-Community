"""A session is bound to the case it was started in. Through the toolbox
call interface no tool call reaches another case on the same host: not by a
case selector, not by a path, not by re-opening the trace. The same call for
the session's own case keeps working."""
import json
import os
from pathlib import Path

import pytest

MARK_A = "marker-of-CASE-A jane.doe logged on to CORP-DC01"
MARK_B = "marker-of-CASE-B jane.doe logged on to CORP-DC01"


def _make_case(root: Path, name: str, mark: str, case_id: str = "") -> Path:
    case = root / name
    for sub in ("evidence", "analysis", "exports", "reports", ".atlas"):
        (case / sub).mkdir(parents=True)
    (case / "CASE.md").write_text(f"# Case: {case_id or name}\n\n**Case ID:** {case_id or name}\n", encoding="utf-8")
    (case / "evidence" / "notes.txt").write_text(mark + "\n", encoding="utf-8")
    (case / "reports" / "report.md").write_text(f"report {mark}\n", encoding="utf-8")
    return case


@pytest.fixture(scope="module")
def toolbox():
    from agent.toolbox import Toolbox
    tb = Toolbox()
    tb.allow_stable("chat")
    return tb


def _enter(case: Path, monkeypatch) -> None:
    """Enter the case as a chat session does."""
    from agent.cli import _enter_case, _open_trace_before_plane_a
    monkeypatch.chdir(case)
    _enter_case(case)
    _open_trace_before_plane_a(case, save_session=False)


@pytest.fixture
def cases(tmp_path, monkeypatch):
    a = _make_case(tmp_path, "CASE-A", MARK_A)
    b = _make_case(tmp_path, "CASE-B", MARK_B)
    _enter(a, monkeypatch)
    return a, b


def _call(tb, name: str, args: dict) -> str:
    try:
        return tb.call(name, args)[0]
    except Exception as exc:  # noqa: BLE001 - a raised refusal is a refusal
        return f"TOOL ERROR: {exc}"


def _state_case_id(text: str) -> str:
    return str(json.loads(text).get("case_id"))


def _refused(out: str) -> bool:
    """The call was refused and nothing of CASE-B came back."""
    head = out.lstrip()
    return (MARK_B not in out and '"case_id": "CASE-B"' not in out
            and (head.startswith(("TOOL ERROR", "ERROR")) or '"success": false' in out))


# ── case_dir selector ────────────────────────────────────────────────────────

@pytest.mark.parametrize("selector", ["abs", "../CASE-B", "link"])
def test_another_cases_case_dir_is_refused(toolbox, cases, selector):
    a, b = cases
    if selector == "link":
        os.symlink(b, a / "analysis" / "other")
    value = {"abs": str(b), "link": "analysis/other"}.get(selector, selector)
    assert _refused(_call(toolbox, "misc_current_investigation_state", {"case_dir": value}))


@pytest.mark.parametrize("selector", ["", "CASE-A", "abs"])
def test_the_sessions_own_case_dir_answers(toolbox, cases, selector):
    a, _b = cases
    value = str(a) if selector == "abs" else selector
    out = _call(toolbox, "misc_current_investigation_state", {"case_dir": value})
    assert _state_case_id(out) == "CASE-A"


# ── the trace cannot be opened on another case ───────────────────────────────

@pytest.mark.parametrize("args", [
    {"output_path": "{b}/analysis/CASE-B_trace.json"},
    {"output_path": "{b}/analysis/CASE-B_trace.json", "case_dir": "{b}"},
    {"output_path": "analysis/CASE-B_trace.json", "case_dir": "{b}"},
    {"output_path": "{a}/analysis/CASE-A_trace.json", "case_dir": "{b}"},
    {"output_path": "../CASE-B/analysis/CASE-B_trace.json"},
])
def test_the_trace_is_not_opened_on_another_case(toolbox, cases, args):
    a, b = cases
    args = {k: v.format(a=a, b=b) for k, v in args.items()}
    out = _call(toolbox, "misc_start_execution_log", {"case_id": "CASE-B", **args})
    assert _refused(out)
    assert not (b / "analysis" / "CASE-B_trace.json").exists()
    assert _state_case_id(_call(toolbox, "misc_current_investigation_state", {})) == "CASE-A"


@pytest.mark.parametrize("args", [
    {"output_path": "{a}/analysis/CASE-A_trace.json"},
    {"output_path": "analysis/CASE-A_trace.json", "case_dir": "{a}"},
    {"output_path": "analysis/CASE-A_trace.json"},
])
def test_the_sessions_own_trace_opens(toolbox, cases, args):
    a, b = cases
    args = {k: v.format(a=a, b=b) for k, v in args.items()}
    out = _call(toolbox, "misc_start_execution_log", {"case_id": "CASE-A", **args})
    assert json.loads(out)["success"] is True
    assert _state_case_id(_call(toolbox, "misc_current_investigation_state", {})) == "CASE-A"


# ── path arguments ───────────────────────────────────────────────────────────

@pytest.fixture
def inventoried(toolbox, cases):
    """The cases, with the evidence inventory a reading tool waits for."""
    _call(toolbox, "misc_inventory_evidence", {})
    return cases


@pytest.mark.parametrize("tool,args", [
    ("strings_read_text", {"file_path": "{b}/evidence/notes.txt"}),
    ("strings_read_text", {"file_path": "../CASE-B/evidence/notes.txt"}),
    ("misc_list_evidence_dir", {"path": "{b}/evidence"}),
    ("misc_list_evidence_dir", {"path": "{b}"}),
    ("tsk_tsk_mmls", {"image": "{b}/evidence/notes.txt"}),
    ("yara_yara_compile_check", {"rules_path": "{b}/evidence/notes.txt"}),
    ("misc_batch_run", {"tool_calls": [{"cmd": ["cat", "{b}/reports/report.md"]}]}),
    ("misc_batch_run", {"tool_calls": [{"cmd": ["dd", "if={b}/reports/report.md"]}]}),
    ("misc_batch_run", {"tool_calls": [{"cmd": ["ls", "{b}"]}]}),
    ("misc_write_case_document", {"output_path": "{b}/reports/new.md", "title": "Note", "content": "text"}),
])
def test_a_path_in_another_case_is_refused(toolbox, inventoried, tool, args):
    _a, b = inventoried
    args = json.loads(json.dumps(args).replace("{b}", str(b)))
    out = _call(toolbox, tool, args)
    assert _refused(out)
    assert "belongs to another case" in out
    assert "report marker-of-CASE-B" not in out
    assert not (b / "reports" / "new.md").exists()


def test_the_sessions_own_paths_are_read(toolbox, inventoried):
    a, _b = inventoried
    assert MARK_A in _call(toolbox, "strings_read_text", {"file_path": "evidence/notes.txt"})
    assert MARK_A in _call(toolbox, "strings_read_text", {"file_path": str(a / "evidence" / "notes.txt")})
    assert "notes.txt" in _call(toolbox, "misc_list_evidence_dir", {"path": "evidence"})
    out = _call(toolbox, "misc_batch_run", {"tool_calls": [{"cmd": ["cat", str(a / "reports" / "report.md")]}]})
    assert "report marker-of-CASE-A" in out


def test_a_refusal_names_the_same_file_of_the_sessions_case(toolbox, inventoried):
    a, b = inventoried
    out = _call(toolbox, "strings_read_text", {"file_path": str(b / "evidence" / "notes.txt")})
    assert str(a / "evidence" / "notes.txt") in out


def test_attached_evidence_and_folders_of_no_case_stay_readable(toolbox, cases, tmp_path):
    a, b = cases
    collection = tmp_path / "delivery" / "evidence"
    collection.mkdir(parents=True)
    (collection / "host.txt").write_text("collected from CORP-DC01\n", encoding="utf-8")
    os.symlink(collection, a / "evidence" / "collection")
    os.symlink(b / "evidence", a / "evidence" / "shared")
    _call(toolbox, "misc_inventory_evidence", {})
    for path in ("evidence/collection/host.txt", str(collection / "host.txt")):
        assert "collected from CORP-DC01" in _call(toolbox, "strings_read_text", {"file_path": path})
    # An entry linked into the evidence folder is attached evidence, also
    # when it is another case's evidence folder.
    assert MARK_B in _call(toolbox, "strings_read_text", {"file_path": "evidence/shared/notes.txt"})
    assert MARK_B in _call(toolbox, "strings_read_text", {"file_path": str(b / "evidence" / "notes.txt")})


def test_a_case_whose_brief_and_evidence_are_links_reads_them(toolbox, tmp_path, monkeypatch):
    real = _make_case(tmp_path, "CASE-A", MARK_A)
    mirror = tmp_path / "run-1"
    for sub in ("analysis", "exports", "reports", ".atlas"):
        (mirror / sub).mkdir(parents=True)
    os.symlink(real / "CASE.md", mirror / "CASE.md")
    os.symlink(real / "evidence", mirror / "evidence")
    _enter(mirror, monkeypatch)
    _call(toolbox, "misc_inventory_evidence", {})
    assert MARK_A in _call(toolbox, "strings_read_text", {"file_path": "evidence/notes.txt"})
    assert MARK_A in _call(toolbox, "strings_read_text", {"file_path": str(mirror / "evidence" / "notes.txt")})
    assert "Case ID" in _call(toolbox, "strings_read_text", {"file_path": "CASE.md"})
    # The linked brief by its absolute path is the case's own for the
    # bound-case gate; whether the evidence-roots gate lets its target
    # through depends on where the cases are kept, which is not this test's.
    assert "another case" not in _call(toolbox, "strings_read_text", {"file_path": str(mirror / "CASE.md")})


def test_a_path_on_another_machine_is_not_judged(toolbox, cases):
    _a, b = cases
    out = _call(toolbox, "live_live_read_file", {"host": "CORP-DC01", "path": str(b / "evidence" / "notes.txt")})
    assert "belongs to another case" not in out
    assert MARK_B not in out


# ── case_id selector ─────────────────────────────────────────────────────────

def _plant_alert(case: Path, text: str) -> None:
    alerts = case / "monitoring" / "alerts"
    alerts.mkdir(parents=True)
    (alerts / "1_alert.json").write_text(json.dumps({"alert_id": "ALERT-1", "summary": text}), encoding="utf-8")


@pytest.fixture
def cases_root(tmp_path, monkeypatch):
    """The cases root the case_id tools resolve a name under."""
    import response.gates
    import response.policy
    import tools.monitor
    import tools.respond
    for mod in (tools.monitor, tools.respond, response.gates, response.policy):
        monkeypatch.setattr(mod, "CASES_ROOT", tmp_path)
    return tmp_path


def test_another_cases_id_is_refused(toolbox, cases, cases_root):
    a, b = cases
    _plant_alert(a, "alert of CASE-A")
    _plant_alert(b, "alert of CASE-B")
    _call(toolbox, "misc_inventory_evidence", {})
    out = _call(toolbox, "monitor_check_alerts", {"case_id": "CASE-B"})
    assert "alert of CASE-B" not in out
    assert "This session's case id is 'CASE-A'" in out
    assert "alert of CASE-A" in _call(toolbox, "monitor_check_alerts", {"case_id": "CASE-A"})
    out = _call(toolbox, "respond_list_actions", {"case_id": "CASE-B"})
    assert "This session's case id is 'CASE-A'" in out
    assert not (b / "monitoring" / "response").exists()


def test_an_invented_case_id_is_answered_with_the_sessions_own(toolbox, cases, cases_root):
    _a, _b = cases
    _call(toolbox, "misc_inventory_evidence", {})
    out = _call(toolbox, "monitor_check_alerts", {"case_id": "CASE-001"})
    assert "This session's case id is 'CASE-A'" in out
    assert "another case" not in out.split("If the user asked")[0]
    assert not (cases_root / "CASE-001").exists()


def test_a_shared_case_id_names_the_sessions_folder(toolbox, tmp_path, monkeypatch, cases_root):
    original = _make_case(tmp_path, "CASE-A", MARK_A)
    copy = _make_case(tmp_path, "CASE-A-2", MARK_A, case_id="CASE-A")
    _plant_alert(original, "alert of the original")
    _plant_alert(copy, "alert of the copy")
    _enter(copy, monkeypatch)
    _call(toolbox, "misc_inventory_evidence", {})
    for case_id in ("CASE-A", "CASE-A-2"):
        out = _call(toolbox, "monitor_check_alerts", {"case_id": case_id})
        assert "alert of the copy" in out
        assert "alert of the original" not in out


# ── the session's own entry points ───────────────────────────────────────────

def test_a_chat_without_a_case_does_not_start(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from agent import cli
    monkeypatch.chdir(tmp_path)              # a folder that is no case
    with pytest.raises(SystemExit) as stop:
        cli.cmd_chat(SimpleNamespace(case=None, quiet=True, model="", all_tools=False, interactive=False))
    assert "--case DIR" in str(stop.value)


def test_a_bound_session_does_not_switch_its_case(cases):
    from types import SimpleNamespace

    from agent.loop import Agent
    a, b = cases
    said: list[str] = []
    ui = SimpleNamespace(info=lambda text, *_a, **_k: said.append(text), warn=lambda text, *_a, **_k: said.append(text))
    agent = Agent(SimpleNamespace(), SimpleNamespace(), a, ui=ui, command="chat", stamp="20310101T000000Z")
    agent._slash(f"/case {b}")
    assert os.getcwd() == str(a)
    assert agent.case_dir == a
    assert any(f"atlas chat --case {b}" in text for text in said)


# ── a home folder with Atlas's own settings is no case ───────────────────────

@pytest.fixture
def home_cases(tmp_path, monkeypatch):
    """The cases below a home folder that holds Atlas's settings store, the
    session in CASE-A: (home, CASE-A, CASE-B)."""
    home = tmp_path / "home"
    (home / ".atlas").mkdir(parents=True)
    (home / ".atlas" / "ui.json").write_text("{}", encoding="utf-8")
    (home / "rules").mkdir()
    (home / "rules" / "notes.txt").write_text("a text of no case\n", encoding="utf-8")
    (home / "rules" / "rule.yar").write_text("rule r { condition: true }\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    # The site's own material is a listed root, wherever the test folder is.
    monkeypatch.setenv("ATLAS_EVIDENCE_ROOTS", str(home / "rules"))
    a = _make_case(home / "cases", "CASE-A", MARK_A)
    b = _make_case(home / "cases", "CASE-B", MARK_B)
    _enter(a, monkeypatch)
    return home, a, b


def test_files_of_the_home_folder_outside_every_case_are_read(toolbox, home_cases):
    home, _a, _b = home_cases
    _call(toolbox, "misc_inventory_evidence", {})
    out = _call(toolbox, "strings_read_text", {"file_path": str(home / "rules" / "notes.txt")})
    assert "a text of no case" in out
    out = _call(toolbox, "yara_yara_compile_check", {"rules_path": str(home / "rules" / "rule.yar")})
    assert "another case" not in out


@pytest.mark.parametrize("query", ["~", "..", "~/cases", "../.."])
def test_a_query_that_reads_as_a_folder_above_the_case_is_not_refused(toolbox, home_cases, query):
    _call(toolbox, "misc_inventory_evidence", {})
    assert "another case" not in _call(toolbox, "search_search_evidence", {"query": query})


def test_another_case_below_the_same_home_is_still_refused(toolbox, home_cases):
    _home, _a, b = home_cases
    _call(toolbox, "misc_inventory_evidence", {})
    out = _call(toolbox, "strings_read_text", {"file_path": str(b / "evidence" / "notes.txt")})
    assert _refused(out) and "belongs to another case" in out
    assert _refused(_call(toolbox, "misc_current_investigation_state", {"case_dir": "~/cases/CASE-B"}))


def test_the_sessions_own_folder_is_shown_not_refused(cases):
    from types import SimpleNamespace

    from agent.loop import Agent
    a, _b = cases
    said: list[str] = []
    ui = SimpleNamespace(info=lambda text, *_a, **_k: said.append(text), warn=lambda text, *_a, **_k: said.append(text))
    agent = Agent(SimpleNamespace(), SimpleNamespace(), a, ui=ui, command="chat", stamp="20310101T000000Z")
    agent._slash(f"/case {a}")
    assert f"case: {a}" in said
    assert not any("start a new session" in text for text in said)

"""The Overview's own script under node (overview_harness.js): one Start in
the run options dialog starts one run after any number of in-page case
switches, a dismissed dialog starts none, a start the server refuses until
the case is named again asks the user in an empty field and sends what was
typed, and the run strip says how a run this dashboard started ended; the
answer on the Overview's and the Questions page's cards carries the report's
language.
Without node: the page's stop labels, the documented stopped_reason words and
the words the agent writes are one vocabulary."""
from __future__ import annotations

import ast
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_KEY = "stopped_reason"
_WORD = re.compile(r"[a-z][a-z_]*")
_LIVE = {"running", "starting"}             # a record in progress: no ending
_CLEAN = {"finished", "closed_out"}         # said by the finish itself, no stop label
_READ_MODEL = {"died", "undecided_evidence"}    # activity_projection's own, written by no run


def _documented() -> set[str]:
    """Every backticked word in the first cell of the rows of the
    ``stopped_reason`` tables of docs/cli-reference.md (a row may name two)."""
    words: set[str] = set()
    inside = False
    for line in (ROOT / "docs/cli-reference.md").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"| `{_KEY}` |"):
            inside = True
        elif not line.startswith("|"):
            inside = False
        elif inside:
            words.update(re.findall(r"`([^`]+)`", line.split("|")[1]))
    return words


def _labels() -> set[str]:
    html = (ROOT / "dashboard/overview.html").read_text(encoding="utf-8")
    table = html.split("const STOP_REASON_LABELS = {", 1)[1].split("\n};", 1)[0]
    return set(re.findall(r"^\s*([a-z_]+): '", table, re.M))


def _words(node: ast.AST) -> set[str]:
    """The reason words in a written value: its string constants, both arms
    of a conditional included. A call is a lookup of the record (getattr,
    .get, str): its arguments are no reasons."""
    if isinstance(node, ast.Call):
        return set()
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) and _WORD.fullmatch(node.value) else set()
    return set().union(*(_words(child) for child in ast.iter_child_nodes(node)))


def _names_the_key(target: ast.AST) -> bool:
    if isinstance(target, ast.Subscript):
        return isinstance(target.slice, ast.Constant) and target.slice.value == _KEY
    return getattr(target, "id", None) == _KEY or getattr(target, "attr", None) == _KEY


def _written() -> set[str]:
    """The words agent/*.py binds directly to ``stopped_reason``: assigned to
    a name, an attribute or a ``["stopped_reason"]`` item, given under that
    dict key, or passed as that keyword.

    Limit: a word that reaches the record through another name is not seen
    (the transport ``trigger``, ``_escape_stop``, ``_interrupt_reason()``,
    the frontier's ``stopped``/``verdict``). The docs-to-code direction
    below needs no binding, and the page says an unlisted word as itself."""
    out: set[str] = set()
    for path in sorted((ROOT / "agent").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Assign) and any(_names_the_key(t) for t in node.targets):
                out |= _words(node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None and _names_the_key(node.target):
                out |= _words(node.value)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == _KEY:
                        out |= _words(value)
            elif isinstance(node, ast.keyword) and node.arg == _KEY:
                out |= _words(node.value)
    return out


def test_the_stop_labels_the_docs_and_the_writers_are_one_vocabulary():
    documented, labels, written = _documented(), _labels(), _written()
    # The scan reads a plain assignment, a conditional, a dict and a keyword.
    assert {"finished", "stall", "quiet", "loop_mode_refused", "crashed"} <= written
    assert {"llm_deadline", "llm_transport", "turn_cap", "wall_clock"} <= documented, "a two-word row is read whole"
    # Page and docs, both directions: a documented stop has a label, and a
    # label names a word some writer can still record.
    assert labels == (documented - _CLEAN) | _READ_MODEL
    # Docs and code: every documented word is a literal the agent holds, and
    # every word bound to the field is documented.
    source = "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "agent").glob("*.py")))
    assert [w for w in sorted(documented) if f'"{w}"' not in source] == []
    assert written - _LIVE - documented == set()


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_run_dialog_starts_once_and_the_strip_names_the_end():
    proc = subprocess.run(["node", str(ROOT / "tests/dashboard/overview_harness.js"),
                           str(ROOT / "dashboard/overview.html")],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "overview harness: ok" in proc.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_a_question_card_marks_the_answer_with_the_report_language():
    proc = subprocess.run(["node", str(ROOT / "tests/dashboard/questions_harness.js"),
                           str(ROOT / "dashboard/questions.html")],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "questions harness: ok" in proc.stdout

"""Modular playbook assembly."""
from __future__ import annotations

import re
from pathlib import Path

from agent.playbook import assemble_playbook, load_modules, manifest_names
from agent.prompts import build_system_prompt

# "Dashboard → Page" or "Dashboard → Page → Tab" ("->" reads the same). A name
# ends at "**", ".", ",", a bracket, an arrow or the line end, so a name of
# several words is read whole. The white space around an arrow may hold a line
# break, so a place wrapped before or after an arrow is still one place; a
# name wrapped inside itself is cut at the line end and fails the lookup.
_ARROW = r"\s*(?:→|->)\s*"
_NAME = r"(?:(?!→|->)[^*.,()\n])+"
_PLACE = re.compile(rf"Dashboard{_ARROW}({_NAME}(?:{_ARROW}{_NAME})*)")


def _dashboard_places(text: str) -> list[list[str]]:
    return [[part.strip() for part in re.split(r"→|->", m)] for m in _PLACE.findall(text)]


def test_manifest_complete():
    names = manifest_names()
    assert names[0].startswith("01_")
    assert "08_reporting.md" in names
    assert "11_gates_reference.md" in names
    assert names[-1].startswith("15_")
    assert len(load_modules()) == len(names)


def test_assemble_contains_core_contracts():
    text = assemble_playbook(include_entry=True)
    assert "Principal DFIR Orchestrator" in text or "primary investigator" in text.lower()
    assert "Case-Question Anchoring" in text
    assert "Distinct-Principal" in text
    assert "Final Report Contract" in text
    assert "write_projected_final_report" in text
    assert "Current Investigation State" in text
    assert "DAIR Phase Director" in text
    assert "mcp_routing" in text
    assert "input_call_ids" in text


def test_build_system_prompt_uses_assembly():
    prompt = build_system_prompt(None)
    assert "ADAPTER" not in prompt  # sanity
    assert "DAIR Phase Director" in prompt
    assert "Final Report Contract" in prompt
    assert len(prompt) > 20000  # full playbook, not thin entry alone


def test_dashboard_place_notation_is_read_whole():
    assert _dashboard_places("check **Dashboard → Old Name** when") == [["Old Name"]]
    assert _dashboard_places("(`cmd` or **Dashboard -> Page -> Some tab**).") == [["Page", "Some tab"]]
    assert _dashboard_places("see Dashboard → Page, then go on") == [["Page"]]
    assert _dashboard_places("the dashboard shows the run") == []
    # Wrapped at an arrow, on either side of it: the tab is still read.
    assert _dashboard_places("**Dashboard → Page\n  → Some tab**") == [["Page", "Some tab"]]
    assert _dashboard_places("**Dashboard → Page →\n  Some tab**") == [["Page", "Some tab"]]
    assert _dashboard_places("**Dashboard\n  -> Page ->\n  Some tab**") == [["Page", "Some tab"]]
    # A next line without an arrow is not part of the place.
    assert _dashboard_places("see Dashboard → Page\nthe next line") == [["Page"]]
    assert _dashboard_places("see Dashboard → Two\n  Words → Tab") == [["Two"]]


def test_dashboard_places_named_by_the_prompt_exist():
    """A place the model-read text names as "Dashboard → Page → Tab" is a
    navigation label of the dashboard shell, and the tab is a tab button of
    that label's page. The model repeats the notation to the operator word for
    word, so a page or tab renamed in the dashboard and not in the text sends
    the operator to a place that is not there."""
    root = Path(__file__).resolve().parents[2] / "dashboard"
    nav = dict(re.findall(r"label:\s*'([^']+)',\s*file:\s*'([^']+)'",
                          (root / "assets" / "shell.js").read_text(encoding="utf-8")))
    assert nav, "no navigation entry read from the dashboard shell"
    places = _dashboard_places(build_system_prompt(None, chat=True))
    assert places, "the prompt names no dashboard place in the Dashboard → Page notation"
    for page, *tabs in places:
        assert page in nav, f"no dashboard page {page!r} (pages: {sorted(nav)})"
        assert len(tabs) <= 1, f"more than a page and a tab after {page!r}: {tabs!r}"
        if tabs:
            # The label is the button's text before its first child tag (a count pill).
            labels = [label.strip() for label in re.findall(
                r"<button\b[^>]*\bdata-tab=[^>]*>([^<]*)",
                (root / nav[page]).read_text(encoding="utf-8"))]
            # An empty name (an arrow with nothing after it) is no tab, also
            # when a button carries no text of its own.
            assert tabs[0] and tabs[0] in labels, f"page {page!r} has no tab {tabs[0]!r} (tabs: {labels})"

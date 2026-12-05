"""The DIRECTIVES and EVIDENCE_AUDIT blocks are cut from a reason reply at
the block's own marker, never at the word in the reply's prose."""
from unittest.mock import MagicMock, patch

import pytest

from tools.reasoning import _strip_directives, _strip_evidence_audit

_JSON = '{"priority_tools": ["vol.psscan"], "skip_tools": []}'
_BLOCKERS = "BLOCKERS:\n- WORDING | C0002 | executed is not shown: the rows show an installation"


@pytest.mark.parametrize("head", [
    "DIRECTIVES:\n", "**DIRECTIVES:**\n", "**DIRECTIVES**\n", "### DIRECTIVES\n", "8. DIRECTIVES:\n",
    "- DIRECTIVES:\n", "DIRECTIVES\n", "DIRECTIVES: ", "DIRECTIVES:\n```json\n",
])
def test_the_block_is_cut_at_its_marker(head):
    assert _strip_directives(f"Analysis.\n{_BLOCKERS}\n\n{head}{_JSON}") == f"Analysis.\n{_BLOCKERS}"


def test_a_marker_after_text_on_its_line_cuts_when_the_json_follows():
    assert _strip_directives(f"Analysis done. DIRECTIVES: {_JSON}") == "Analysis done."


@pytest.mark.parametrize("prose", [
    "No STATEMENTS list was supplied, so only the BLOCKERS section and DIRECTIVES are emitted.",
    "Directives are not needed for this check.",
    "The DIRECTIVES below name the next reads.",
    "Note on DIRECTIVES: `skip_tools` stays empty, the read is done.",
    "Scope: the DIRECTIVES: [see the end] list the reads.",
])
def test_the_word_in_prose_keeps_the_analysis_after_it(prose):
    text = f"Scope.\n{prose}\n\n1. Tier violations\n- C0002 overclaims.\n\n{_BLOCKERS}\n\nDIRECTIVES:\n{_JSON}"
    assert _strip_directives(text) == text.split("\n\nDIRECTIVES:\n")[0]


@pytest.mark.parametrize("block", [
    f"DIRECTIVES:\n{_JSON}", f"**DIRECTIVES:**\n```json\n{_JSON}\n```", f"Below are the DIRECTIVES\n```json\n{_JSON}\n```",
    f"DIRECTIVES {_JSON}", f"## DIRECTIVES Block\n```json\n{_JSON}\n```", f"DIRECTIVES (JSON):\n{_JSON}",
    f"**DIRECTIVES block:**\n{_JSON}", f"DIRECTIVES:\n```\n{_JSON}\n```", f"> DIRECTIVES:\n{_JSON}",
])
def test_a_block_the_parser_reads_is_cut_from_the_conclusion(block):
    from tools.reasoning import _parse_directives
    text = f"Analysis.\n{_BLOCKERS}\n{block}"
    assert _parse_directives(text)["priority_tools"] == ["vol.psscan"]
    cut = _strip_directives(text)
    assert cut.startswith(f"Analysis.\n{_BLOCKERS}") and "priority_tools" not in cut


def test_an_audit_the_parser_reads_is_cut_and_a_nested_directive_object_parses():
    from tools.reasoning import _parse_directives, _parse_evidence_audit
    nested = '{"priority_tools": [{"tool": "vol.psscan", "why": "the pid list"}], "focus_pids": [4120]}'
    text = (f"7. VERDICT: CHALLENGED\n**EVIDENCE_AUDIT:**\n```json\n[{{\"claim\": \"x\", \"tool\": \"NOT PROVIDED\"}}]\n"
            f"```\n**DIRECTIVES:**\n{nested}")
    assert _parse_evidence_audit(text) == [{"claim": "x", "tool": "NOT PROVIDED"}]
    assert _parse_directives(text)["focus_pids"] == [4120]
    assert _strip_evidence_audit(_strip_directives(text)) == "7. VERDICT: CHALLENGED"


def test_evidence_audit_is_cut_at_its_marker_not_at_its_mention():
    text = (f"VERDICT: CHALLENGED\nThe EVIDENCE_AUDIT block lists each claim.\n7. VERDICT: CHALLENGED\n"
            f"EVIDENCE_AUDIT:\n[{{\"claim\": \"x\"}}]\nDIRECTIVES:\n{_JSON}")
    assert _strip_evidence_audit(_strip_directives(text)) == (
        "VERDICT: CHALLENGED\nThe EVIDENCE_AUDIT block lists each claim.\n7. VERDICT: CHALLENGED")


def test_a_directives_only_reply_still_strips_to_nothing():
    assert _strip_directives(f"DIRECTIVES:\n{_JSON}") == ""


def _http(content: str):
    m = MagicMock()
    m.raise_for_status = MagicMock()
    m.json.return_value = {"choices": [{"message": {"content": content, "reasoning": ""}}]}
    return m


def test_a_reply_that_names_the_block_in_prose_keeps_its_verdict_and_parses_its_directives():
    from tools.reasoning import reason_evaluate_finding
    reply = ("Only the verdict and DIRECTIVES are emitted, no audit.\n"
             "1. EVIDENCE SUPPORT - call 2 shows the Run value Updater on CORP-WS01.\n"
             "7. VERDICT: SUPPORTED - the row shows the value as stated.\n\n"
             f"DIRECTIVES:\n{_JSON}")
    with patch("httpx.post", return_value=_http(reply)), \
         patch("tools.reasoning.REASON_URL", "http://localhost:8000"), \
         patch("tools.reasoning.REASON_BACKEND", "openai-compat"):
        r = reason_evaluate_finding("The Run key of CORP-WS01 holds Updater.", "call 2: the Run key rows")
    assert r["success"] is True
    assert r["conclusion"].endswith("7. VERDICT: SUPPORTED - the row shows the value as stated.")
    assert "priority_tools" not in r["conclusion"]
    assert r["directives"]["priority_tools"] == ["vol.psscan"]

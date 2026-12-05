"""Tier words where a text is printed beside a tier (core.tier_words): the
composer's wording reason and its repair round, the pill and the belief
that limits it, the wording line under an answer and a finding, and the
datum the narrative sections get. Invented fixtures only (CORP-WS01,
CORP-WS02, jane.doe, 203.0.113.x, dates in 2031); no model is called."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from core import answer_synthesis as A


def _node(nid, statement, *, kind="claim", tier="LIKELY", host="CORP-WS01", status="new", **extra):
    return {"id": nid, "kind": kind, "status": status, "confidence": tier, "host": host,
            "statement": statement, "evidence": [], **extra}


def _graph(*nodes):
    return {"nodes": {n["id"]: n for n in nodes}}


RAN = _node("C0001", "jane.doe ran tool.exe on CORP-WS01 at 2031-03-02 10:15 UTC.")
CONNECT = _node("C0002", "tool.exe on CORP-WS01 connected to 203.0.113.7 at 2031-03-02 10:20 UTC.", tier="SUSPECTED")
LOGON = _node("C0003", "jane.doe logged on to CORP-WS02 at 2031-03-02 09:50 UTC.", tier="CONFIRMED", host="CORP-WS02")
# A conclusion asked at LIKELY whose stored bound names the basis that set it.
BOUND = _node("N0001", "tool.exe on CORP-WS01 likely connected to 203.0.113.7.", kind="conclusion", tier="SUSPECTED",
              basis_ids=["C0002"], requested_confidence="LIKELY", tier_bound={"by": "C0002", "tier": "SUSPECTED"})
GRAPH = _graph(RAN, CONNECT, LOGON, BOUND)
LEX = frozenset({"jane.doe", "corp-ws01", "corp-ws02"})

SOFT = "Yes, tool.exe on CORP-WS01 likely connected to 203.0.113.7 [C0002]."
CLEAN = "Yes, a connection of tool.exe on CORP-WS01 to 203.0.113.7 is suspected [C0002]."
HARD = "Yes, tool.exe on CORP-WS02 connected to 203.0.113.7 [C0002]."
REASON = 'says "likely" (LIKELY), above C0002 (SUSPECTED) that it cites: say the point is suspected, or drop the word'
BOTH = "Yes, tool.exe on CORP-WS02 likely connected to 203.0.113.7 [C0002]."
MIXED = ("Correct or drop the sentences that break the rules; reword the sentences under Wording, "
         "never drop one for its wording; keep every sentence that was right.")


def _task(**over):
    task = {"id": "task-0001", "text": "Did tool.exe on CORP-WS01 connect to 203.0.113.7?", "status": "answered",
            "related_claim_ids": ["C0002", "C0001"], "parts": []}
    task.update(over)
    return task


PARTS = [{"id": "p1", "text": "who ran tool.exe", "status": "answered", "closed_by": "analyst",
          "claim_ids": ["C0001"]},
         {"id": "p2", "text": "where it connected", "status": "answered", "closed_by": "analyst",
          "claim_ids": ["C0002"]}]


# ── the tier a cited belief counts at ────────────────────────────────────

def test_a_cited_belief_counts_at_its_tier_and_a_conclusion_at_its_lowest_basis():
    nodes = _graph(
        CONNECT, LOGON,
        _node("N0002", "x", kind="conclusion", tier="CONFIRMED", basis_ids=["C0002"]),
        # A superseded basis is read at its own stored tier, not its successor's.
        _node("C0005", "x", status="superseded", superseded_by="C0003"),
        _node("N0003", "x", kind="conclusion", tier="CONFIRMED", basis_ids=["C0005"]),
        # A withdrawn basis is read at its stored tier.
        _node("C0007", "x", status="withdrawn"),
        _node("N0004", "x", kind="conclusion", tier="CONFIRMED", basis_ids=["C0007"]),
        _node("N0005", "x", kind="conclusion", tier="CONFIRMED", basis_ids=["C0099"]),
        _node("N0006", "x", kind="conclusion", tier="CONFIRMED", promoted_from_claim_id="C0002"))["nodes"]
    assert A._cited_rank("C0003", nodes) == (4, "C0003")
    assert A._cited_rank("N0002", nodes) == (2, "C0002")
    assert A._cited_rank("N0003", nodes) == (3, "C0005")
    assert A._cited_rank("N0004", nodes) == (3, "C0007")
    assert A._cited_rank("N0005", nodes) == (4, "N0005")            # an unknown basis lowers nothing
    assert A._cited_rank("N0006", nodes) == (2, "C0002")
    assert A._cited_rank("C0099", nodes) == (0, "C0099")


def test_the_pill_names_the_belief_its_tier_comes_from():
    lead = A.parse_composed
    assert A.lead_limit(lead("It ran and connected [C0001, C0002]."), GRAPH) == ("SUSPECTED", "C0002")
    assert A.lead_limit(lead("It likely connected [N0001]."), GRAPH) == ("SUSPECTED", "C0002")
    # A chain of bounds is followed to its end; a cycle ends; a review cap names no belief.
    chain = _graph(CONNECT, BOUND, _node("N0002", "x", kind="conclusion", tier="SUSPECTED", basis_ids=["N0001"],
                                         tier_bound={"by": "N0001", "tier": "SUSPECTED"}))
    assert A.lead_limit(lead("x [N0002]."), chain) == ("SUSPECTED", "C0002")
    cycle = _graph(_node("N0010", "x", kind="conclusion", tier_bound={"by": "N0011", "tier": "LIKELY"}),
                   _node("N0011", "x", kind="conclusion", tier_bound={"by": "N0010", "tier": "LIKELY"}))
    assert A.lead_limit(lead("x [N0010]."), cycle)[0] == "LIKELY"
    capped = _graph(_node("N0020", "x", kind="conclusion", tier_bound={"by": "review", "tier": "LIKELY"}))
    assert A.lead_limit(lead("x [N0020]."), capped) == ("LIKELY", "")
    assert A.lead_limit(lead("Nothing answers this [none]."), GRAPH) == (None, "")
    assert A.lead_limit(lead("It is not established [p2]."), GRAPH) == (None, "")
    for text in ("It ran and connected [p1, C0001, C0002].", "Yes [C0003, C0001].", "x [N0001]."):
        assert A.lead_tier(lead(text), GRAPH) == A.lead_limit(lead(text), GRAPH)[0]


# ── the wording check ────────────────────────────────────────────────────

def test_the_lead_is_held_to_its_lowest_tier_and_another_sentence_to_its_highest():
    mixed = "tool.exe likely connected to 203.0.113.7 after jane.doe ran it [C0001, C0002]."
    sents = A.parse_composed(mixed + "\n" + mixed + "\nThe logon and the run are confirmed [C0001, C0002]."
                             "\nA connection is suspected [C0002].\nNothing more is established [none].")
    assert A.composed_tier_words(sents, GRAPH) == [
        {"n": 1, "words": ["likely"], "tier": "SUSPECTED", "id": "C0002"},      # the lead sets the pill
        {"n": 3, "words": ["confirmed"], "tier": "LIKELY", "id": "C0001"}]      # no cited belief carries it
    low = _graph(_node("C0008", "A beacon on CORP-WS01 is suspected.", tier="UNCONFIRMED"))
    assert A.composed_tier_words(A.parse_composed("A beacon on CORP-WS01 is suspected [C0008]."), low) == []


def test_a_wording_reason_is_soft_and_never_suggests_another_lead():
    sheet = A.answer_sheet(_task(), GRAPH, [])
    sents = A.parse_composed(SOFT + "\njane.doe ran tool.exe and it likely connected [C0001, C0002].")
    results, unaddressed = A.check_composed(sents, sheet, GRAPH, LEX)
    assert [r["ok"] for r in results] == [True, True] and unaddressed == []
    assert results[0]["soft"] == [REASON] and results[1]["soft"] == []
    assert "lead" not in REASON and "sentence of its own" not in REASON
    clean, _ = A.check_composed(A.parse_composed(CLEAN), sheet, GRAPH, LEX)
    assert clean[0]["ok"] and clean[0]["soft"] == []


def test_the_repair_message_puts_wording_after_the_hard_reasons():
    sheet = A.answer_sheet(_task(), GRAPH, [])
    sents = A.parse_composed(SOFT + "\njane.doe ran tool.exe on CORP-WS02 [C0001].")
    results, unaddressed = A.check_composed(sents, sheet, GRAPH, LEX)
    lines = A._repair_message(sents, results, sheet, unaddressed).splitlines()
    assert lines[0] == "Some sentences break the rules:" and lines[1].startswith("- Line 2 ")
    assert lines[2] == "Wording: a tier word above the beliefs a sentence cites:"
    assert lines[3] == f'- Line 1 ("{SOFT[:-9]}"): {REASON}.'
    # "Drop" is said of the rule-breaking sentences only, never of a wording line.
    assert lines[4].endswith(MIXED)
    # A name reason before the wording reason, or in the same sentence:
    # the name reason's values never shadow the wording reason's words.
    for text, hard_n, soft_n in ((HARD + "\n" + SOFT, 1, 2), (BOTH, 1, 1)):
        sents = A.parse_composed(text)
        results, unaddressed = A.check_composed(sents, sheet, GRAPH, LEX)
        assert results[hard_n - 1]["reasons"][0].startswith("names CORP-WS02")
        assert results[soft_n - 1]["soft"] == [REASON]
        lines = A._repair_message(sents, results, sheet, unaddressed).splitlines()
        assert lines[1].startswith(f"- Line {hard_n} ") and lines[2].startswith("Wording:")
        assert lines[3].startswith(f"- Line {soft_n} ") and lines[4].endswith(MIXED)
    hard = A.parse_composed(HARD)
    results, unaddressed = A.check_composed(hard, sheet, GRAPH, LEX)
    assert A._repair_message(hard, results, sheet, unaddressed).endswith(
        "Correct or drop these sentences; keep every sentence that was right.")
    only = A.parse_composed(SOFT)
    results, unaddressed = A.check_composed(only, sheet, GRAPH, LEX)
    lines = A._repair_message(only, results, sheet, unaddressed).splitlines()
    assert lines[0].startswith("Wording:") and "break the rules" not in "\n".join(lines)
    # A wording reason alone never asks to drop a sentence: the lead is the answer.
    assert lines[-1].endswith("Reword these sentences; keep every other sentence as it is.")


# ── the call ladder ──────────────────────────────────────────────────────

class _Client:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls: list[list[dict]] = []

    def chat(self, messages, **_kw):
        self.calls.append(messages)
        return SimpleNamespace(content=self.replies.pop(0), finish_reason="stop", cut_reason="",
                               input_tokens=100, output_tokens=50, reasoning_tokens=10)


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "1")
    (tmp_path / ".atlas").mkdir()
    return tmp_path


def _compose(case, monkeypatch, client, task=None, breaker=None):
    monkeypatch.setattr(A, "_compose_client", lambda: client)
    return A.compose_answer(case, task or _task(), GRAPH, [], breaker=breaker, lexicon=LEX)


def test_a_wording_reason_is_repaired_once_and_the_clean_reply_is_kept(case, monkeypatch):
    client, breaker = _Client(SOFT, CLEAN), A.ComposeBreaker()
    res = _compose(case, monkeypatch, client, breaker=breaker)
    assert res["outcome"] == "composed" and res["rounds"] == 2 and res["text"].startswith("Yes, a connection")
    assert res["tier_words"] == [] and res["lead_tier"] == "SUSPECTED" and res["lead_by"] == "C0002"
    assert "Wording:" in client.calls[1][-1]["content"]
    assert [(f["round"], f["soft"], f["sentences"][0]["reasons"]) for f in res["failures"]] == [(1, True, [REASON])]
    assert breaker.failures == 0 and not breaker.tripped()
    again = _compose(case, monkeypatch, _Client())
    assert again["outcome"] == "cached" and again["tier_words"] == [] and again["lead_by"] == "C0002"


def test_a_wording_reason_that_survives_the_repair_is_kept_with_its_words(case, monkeypatch):
    res = _compose(case, monkeypatch, _Client(SOFT, SOFT))
    assert res["outcome"] == "composed" and res["rounds"] == 2
    assert res["tier_words"] == [{"n": 1, "words": ["likely"], "tier": "SUSPECTED", "id": "C0002"}]
    assert [f["round"] for f in res["failures"]] == [1, 2]
    again = _compose(case, monkeypatch, _Client())                  # read again from the graph, never cached
    assert again["outcome"] == "cached" and again["tier_words"] == res["tier_words"]


def test_a_repair_that_fails_the_check_keeps_the_first_reply(case, monkeypatch):
    res = _compose(case, monkeypatch, _Client(SOFT, HARD))
    assert res["outcome"] == "composed" and res["text"].startswith("Yes, tool.exe on CORP-WS01 likely")
    assert res["tier_words"][0]["words"] == ["likely"]


@pytest.mark.parametrize("first", [HARD + "\n" + SOFT, BOTH])
def test_a_name_reason_beside_a_wording_reason_is_repaired_never_an_error(case, monkeypatch, first):
    res = _compose(case, monkeypatch, _Client(first, CLEAN))
    assert res["outcome"] == "composed" and res["rounds"] == 2 and res["text"].startswith("Yes, a connection")
    assert "error" not in str(res.get("reason") or "") and res["tier_words"] == []


def test_a_repair_for_wording_alone_never_costs_a_part_or_the_lead(case, monkeypatch):
    task = _task(text="Who ran tool.exe on CORP-WS01, and where was it connected?", parts=PARTS)
    first = ("jane.doe ran tool.exe on CORP-WS01 [p1, C0001]. "
             "It was confirmed that tool.exe connected to 203.0.113.7 [p2, C0002].")
    drops_part = "jane.doe ran tool.exe on CORP-WS01 [p1, C0001]."
    res = _compose(case, monkeypatch, _Client(first, drops_part), task=task)
    assert res["outcome"] == "composed" and res["parts_unaddressed"] == [] and "[p2, C0002]" in res["text"]
    (case / ".atlas" / "answer_text_cache.json").unlink()
    none_lead = "No belief settles whether tool.exe on CORP-WS01 connected to 203.0.113.7 [none]."
    res = _compose(case, monkeypatch, _Client(SOFT, none_lead))
    assert res["outcome"] == "composed" and res["text"].startswith("Yes, tool.exe on CORP-WS01 likely")


# ── what the report prints ───────────────────────────────────────────────

FINDINGS = [{"id": "C0001", "finding_id": "F-001"}, {"id": "C0002", "finding_id": "F-002"},
            {"id": "C0003", "finding_id": "F-003"}, {"id": "N0001", "finding_id": "F-004"}]


def _answers(case, monkeypatch, client, tasks, language="en", compose=True, findings=FINDINGS, graph=GRAPH):
    from core.claim_graph import save_graph
    from core.investigation_tasks import empty_tasks, save_tasks
    from core.report_assemble import _answers_section
    monkeypatch.setattr(A, "_compose_client", lambda: client)
    save_graph(case, {**graph, "schema_version": 1})
    store = empty_tasks("CASE-A")
    store["tasks"] = tasks
    save_tasks(case, store)
    return "\n".join(_answers_section(case, findings, language, {}, compose=compose))


def test_a_surviving_wording_reason_prints_the_line_under_the_answer(case, monkeypatch):
    text = _answers(case, monkeypatch, _Client(SOFT, SOFT), [_task()])
    assert "### Q1 · Did tool.exe on CORP-WS01 connect to 203.0.113.7? [SUSPECTED]" in text
    assert '*Wording: the text says "likely"; the recorded confidence is SUSPECTED.*' in text
    (case / ".atlas" / "answer_text_cache.json").unlink()
    text = _answers(case, monkeypatch, _Client(SOFT, CLEAN), [_task()])
    assert "Wording:" not in text
    (case / ".atlas" / "answer_text_cache.json").unlink()
    text = _answers(case, monkeypatch, _Client(SOFT, SOFT), [_task()], language="de")
    assert '*Wortlaut: der Text sagt "likely"; die erfasste Konfidenz ist SUSPECTED.*' in text


def test_the_pill_names_a_limiting_finding_the_lead_does_not_show(case, monkeypatch):
    task = _task(related_claim_ids=["N0001", "C0002", "C0001"])
    lead = "Yes, a connection of tool.exe on CORP-WS01 to 203.0.113.7 is suspected [N0001]."
    text = _answers(case, monkeypatch, _Client(lead), [task])
    assert "[SUSPECTED, limited by F-002]" in text
    (case / ".atlas" / "answer_text_cache.json").unlink()
    text = _answers(case, monkeypatch, _Client(lead), [task], language="de")
    assert "[SUSPECTED, begrenzt durch F-002]" in text
    # A basis folded under its conclusion, or one with no F-id, is never named.
    for findings in ([FINDINGS[0], {"id": "N0001", "finding_id": "F-004", "also_recorded_as": ["F-002"]},
                      FINDINGS[1]],
                     [FINDINGS[0], FINDINGS[3]]):
        (case / ".atlas" / "answer_text_cache.json").unlink()
        text = _answers(case, monkeypatch, _Client(lead), [task], findings=findings)
        assert "? [SUSPECTED]" in text and "limited by" not in text and "C0002]" not in text.split("\n")[0]
    # The lead that cites the limiting belief itself shows it already.
    (case / ".atlas" / "answer_text_cache.json").unlink()
    assert "limited by" not in _answers(case, monkeypatch, _Client(CLEAN), [_task()])


def test_the_scaffold_pill_under_a_leading_conclusion_is_the_tier_of_what_is_printed(case, monkeypatch):
    task = _task(related_claim_ids=["N0001", "C0001"])
    ans = A.answer_for_task(task, GRAPH, questions=[task["text"]])
    assert ans["conclusion_lead"] and ans["text"] == BOUND["statement"]
    assert (ans["confidence"], ans["confidence_by"], ans["lead_ids"]) == ("SUSPECTED", "C0002", ["N0001"])
    # A conclusion whose bound is not stored yet counts at its lowest basis.
    raw = dict(BOUND, confidence="LIKELY")
    raw.pop("tier_bound")
    ans = A.answer_for_task(task, _graph(RAN, CONNECT, raw), questions=[task["text"]])
    assert (ans["confidence"], ans["confidence_by"]) == ("SUSPECTED", "C0002")
    # No conclusion leads: the strongest finding's tier, as before, and no limit named.
    ans = A.answer_for_task(_task(), GRAPH, questions=[task["text"]])
    assert not ans["conclusion_lead"] and (ans["confidence"], ans["confidence_by"], ans["lead_ids"]) == \
        ("LIKELY", "", [])
    # The fallback prints the conclusion's own words under that pill, with the line.
    text = _answers(case, monkeypatch, None, [task], compose=False)
    assert "[SUSPECTED, limited by F-002]" in text and BOUND["statement"] in text
    assert '*Wording: the text says "likely"; the recorded confidence is SUSPECTED.*' in text


def test_a_scaffold_built_from_findings_holds_only_its_lead_to_the_pill(case, monkeypatch):
    """The pill of a finding-built scaffold is its lead finding's tier: a
    later point is another finding's, with its own tier."""
    def scaffold(lead, rest):
        return lambda *_a, **_k: {
            "has_answer": True, "verdict": "Related findings", "text": f"{lead} {rest}", "lead": lead,
            "conclusion_lead": False, "confidence": "SUSPECTED", "confidence_by": "", "lead_ids": [],
            "supporting": [], "gaps": [], "by_relevance": True}
    monkeypatch.setattr(A, "answer_for_task", scaffold(
        "A connection of tool.exe to 203.0.113.7 is suspected.", "The logon of jane.doe is confirmed."))
    assert "Wording:" not in _answers(case, monkeypatch, None, [_task()], compose=False)
    monkeypatch.setattr(A, "answer_for_task", scaffold(
        "tool.exe likely connected to 203.0.113.7.", "The logon of jane.doe is confirmed."))
    text = _answers(case, monkeypatch, None, [_task()], compose=False)
    assert '*Wording: the text says "likely"; the recorded confidence is SUSPECTED.*' in text


def test_a_closed_scaffold_holds_its_lead_to_the_lead_findings_tier_below_the_pill(case, monkeypatch):
    """A closed question's pill is its strongest finding's tier; its lead is
    the finding that addresses it best, which can sit below the pill."""
    led = _node("C0004", "tool.exe on CORP-WS01 is confirmed to have connected to 203.0.113.7 at 2031-03-02 10:20 UTC.")
    graph, task = _graph(RAN, led, LOGON), _task(related_claim_ids=["C0004", "C0003"])
    ans = A.answer_for_task(task, graph, questions=[task["text"]])
    assert not ans["conclusion_lead"] and ans["lead"].startswith("Yes — Tool.exe on CORP-WS01 is confirmed")
    assert (ans["confidence"], ans["hold_tier"], ans["hold_by"]) == ("CONFIRMED", "LIKELY", "C0004")
    findings = FINDINGS[:3] + [{"id": "C0004", "finding_id": "F-005"}]
    text = _answers(case, monkeypatch, None, [task], compose=False, findings=findings, graph=graph)
    assert "? [CONFIRMED]" in text                                   # the pill as before
    assert '*Wording: the text says "confirmed"; the recorded confidence is LIKELY, limited by F-005.*' in text
    # The lead finding at the pill's tier: held to the pill, no finding named.
    ans = A.answer_for_task(task, _graph(RAN, dict(led, confidence="CONFIRMED"), LOGON), questions=[task["text"]])
    assert (ans["hold_tier"], ans["hold_by"]) == ("CONFIRMED", "")


def test_a_finding_body_worded_above_its_tier_gets_the_line(tmp_path):
    from core.claim_graph import add_claim
    from core.incremental import plane_a_scan
    from core.report_assemble import assemble_client_report
    from core.report_projection import _save_section_body
    root = tmp_path / "case"
    for d in ("evidence", "analysis", "reports"):
        (root / d).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID** CASE-A\n**System owner:** example.com\n", encoding="utf-8")
    (root / "evidence" / "a.txt").write_bytes(b"x")
    plane_a_scan(root, persist=True)
    add_claim(root, "jane.doe logged on to CORP-WS01 at 09:50", confidence="CONFIRMED", host="CORP-WS01",
              reasoning="A logon record shows it.")
    add_claim(root, "tool.exe on CORP-WS01 connected to 203.0.113.7 at 10:20", confidence="SUSPECTED",
              host="CORP-WS01", reasoning="One netflow record shows the connection.")
    add_claim(root, "jane.doe ran tool.exe on CORP-WS01 at 10:15", confidence="LIKELY", host="CORP-WS01",
              reasoning="A Prefetch record shows the run.")
    # The same narrative under each finding: only the tier beside it differs.
    _save_section_body(root, "detailed_findings", "## Detailed Findings\n\n" + "".join(
        f"### F-00{i} — Finding {i}\n\n**Summary**\n\nThe event of finding {i} is likely.\n\n"
        "**Assessment**\n\nIt is not confirmed by a second source.\n\n" for i in (1, 2, 3)))
    text = assemble_client_report(root, report_scope="estate", compose=False)
    blocks = {b[:5]: b.split("\n## ", 1)[0] for b in text.split("\n### ")[1:] if b.startswith("F-00")}
    assert "[CONFIRMED]" in blocks["F-001"] and "[SUSPECTED]" in blocks["F-002"] and "[LIKELY]" in blocks["F-003"]
    assert "The event of finding 2 is likely." in blocks["F-002"]
    assert '*Wording: the text says "likely"; the recorded confidence is SUSPECTED.*' in blocks["F-002"]
    assert "Wording:" not in blocks["F-001"] and "Wording:" not in blocks["F-003"]


# ── what the narrative sections are given ────────────────────────────────

def _section_prompt(monkeypatch, sid, nodes):
    """The user prompt core.report_projection sends for a section, the model
    call replaced by a scripted reply."""
    import agent.llm
    from core import providers
    from core import report_projection as P
    seen: list[str] = []

    def answer(_client, messages, **_kw):
        seen.append(messages[-1]["content"])
        return SimpleNamespace(content="Text.", finish_reason="stop", starved_reason=lambda: "")
    monkeypatch.setattr(providers, "resolve", lambda _name: SimpleNamespace(
        key_missing=False, model="scripted", name="scripted", base_url="", api_key="k"))
    monkeypatch.setattr(agent.llm, "LLMHubClient", lambda **_kw: object())
    monkeypatch.setattr(agent.llm, "one_answer_chat", answer)
    P.default_llm_section_generator({"section_id": sid, "report_language": "en", "claims": nodes,
                                     "conclusions": [], "conflicts": [], "report_scope": "case"}, {})
    return seen[0]


@pytest.mark.parametrize("sid", ["exec_summary", "detailed_findings", "gaps"])
def test_a_statement_worded_above_its_tier_reaches_the_sections_with_a_note(monkeypatch, sid):
    worded = _node("C0010", "An upload from CORP-WS01 to 203.0.113.7 is likely.", tier="SUSPECTED")
    prompt = _section_prompt(monkeypatch, sid, [worded, RAN, LOGON])
    note = '"tier_note": "its statement says \\"likely\\" (LIKELY); its confidence field, SUSPECTED, is its grade"'
    assert prompt.count('"tier_note"') == 1 and note in prompt
    if sid == "exec_summary":
        # One word a tier in every section: the answers and the findings say
        # "suspected" for SUSPECTED, so the summary does.
        assert ("by each belief's confidence field (CONFIRMED: confirmed; LIKELY: likely; SUSPECTED: "
                "suspected; UNCONFIRMED: unconfirmed), never by a tier word in its statement") in prompt
    if sid == "detailed_findings":
        assert "Grade each finding by its confidence field" in prompt
    assert '"tier_note"' not in _section_prompt(monkeypatch, sid, [RAN, LOGON, CONNECT])


def test_a_word_tied_to_another_findings_bracket_draws_no_tier_note(monkeypatch):
    """The tier_note reads the tie as tier_words.above does: "the confirmed
    logon (F-001)" grades that finding, "... is confirmed (F-001)" grades
    the statement."""
    tied = _node("C0010", "The confirmed logon (F-001) preceded the upload from CORP-WS01 to 203.0.113.7.",
                 tier="SUSPECTED")
    assert '"tier_note"' not in _section_prompt(monkeypatch, "exec_summary", [tied, RAN])
    cited = _node("C0010", "The upload from CORP-WS01 to 203.0.113.7 is confirmed (F-001).", tier="SUSPECTED")
    assert _section_prompt(monkeypatch, "exec_summary", [cited, RAN]).count('"tier_note"') == 1


# ── the question's verdict: the lead never out-grades its conclusion ─────

# A question closed with a conclusion its weakest basis holds at SUSPECTED,
# beside a LIKELY basis that states one leg of it.
POSTED = _node("C0021", "A browser on CORP-WS01 uploaded the archive staff.zip to https://files.example.com at "
                        "2031-03-02 09:12 UTC.")
REMOTE = _node("C0022", "A mail forwarding rule on CORP-WS02 sends mail to an address at example.net; no "
                        "forwarded message is recorded.", tier="SUSPECTED", host="CORP-WS02")
LEAK = _node("N0021", "Data left the estate: staff.zip was uploaded from CORP-WS01 and a forwarding rule on "
                      "CORP-WS02 was set up to send mail to example.net.", kind="conclusion", tier="SUSPECTED",
             basis_ids=["C0021", "C0022"], requested_confidence="LIKELY",
             tier_bound={"by": "C0022", "tier": "SUSPECTED"})
VGRAPH = _graph(POSTED, REMOTE, LEAK)
VLEX = frozenset({"corp-ws01", "corp-ws02"})
VPART = {"id": "p1", "text": "Did data leave the estate", "status": "answered", "closed_by": "analyst",
         "claim_ids": ["N0021"]}
VTASK = {"id": "task-0002", "text": "Did data leave the estate?", "status": "answered",
         "related_claim_ids": ["N0021", "C0022"], "parts": [VPART]}
# The lead states the conclusion's point and cites its one strong basis.
AROUND = ("Yes, data likely left the estate: a browser on CORP-WS01 uploaded the archive staff.zip to "
          "https://files.example.com [C0021].")
VREASON = ('says "likely" (LIKELY), above N0021 (SUSPECTED), the conclusion on this question (ANSWER TIER): '
           "say the point is suspected, or drop the word")
VLINE = "ANSWER TIER: SUSPECTED (N0021, the investigation's conclusion on this question)"


def test_the_sheet_names_the_questions_verdict_and_its_tier():
    sheet = A.answer_sheet(VTASK, VGRAPH, [])
    assert sheet["verdict"] == ["N0021"] and ("C0021", "related") in sheet["beliefs"]
    assert sheet["text"].splitlines()[2] == VLINE
    # The rule is numbered on after the sheet's other rules, and absent without the line.
    rule = A.COMPOSE_VERDICT_RULE.split(".", 1)[1]
    assert re.search(r"^\d+\." + re.escape(rule), A.compose_prompt(sheet), re.M)
    plain = A.answer_sheet(_task(), GRAPH, [])
    assert plain["verdict"] == [] and "ANSWER TIER" not in plain["text"]
    assert "ANSWER TIER" not in A.compose_prompt(plain)
    listed = A.answer_sheet({**VTASK, "parts": [VPART, {"id": "p2", "text": "when", "status": "open"}]}, VGRAPH, [])
    assert listed["shown_parts"] and A.COMPOSE_VERDICT_RULE in A.compose_prompt(listed)


# A narrow question closed with a conclusion about another question: the
# scaffold does not lead with it (its ownership test), so it is no verdict.
UNOWNED_RIVAL = "Did data leave the estate?"
UNOWNED_GRAPH = _graph(POSTED, REMOTE, LEAK, LOGON)
UNOWNED = {"id": "task-0003", "text": "Who logged on to CORP-WS02?", "status": "answered",
           "related_claim_ids": ["N0021", "C0003"],
           "parts": [{**VPART, "text": "who logged on to CORP-WS02"}]}


def test_the_verdict_is_the_scaffolds_leading_conclusion_and_no_other():
    """One selection for both answer paths: a conclusion bound to the
    question that the scaffold does not lead with holds nothing."""
    assert A.answer_for_task(UNOWNED, UNOWNED_GRAPH, questions=[UNOWNED_RIVAL])["lead_ids"] == []
    sheet = A.answer_sheet(UNOWNED, UNOWNED_GRAPH, [UNOWNED_RIVAL])
    assert sheet["verdict"] == [] and "N0021" in dict(sheet["beliefs"])
    assert "ANSWER TIER" not in sheet["text"] and "ANSWER TIER" not in A.compose_prompt(sheet)
    listed = [{"id": "p1", "text": "who logged on", "status": "answered", "closed_by": "analyst",
               "claim_ids": ["C0003"]}, {**UNOWNED["parts"][0], "id": "p2", "text": "from where"}]
    assert A.answer_sheet({**UNOWNED, "parts": listed}, UNOWNED_GRAPH, [UNOWNED_RIVAL])["verdict"] == []
    assert A.answer_sheet({**UNOWNED, "parts": []}, UNOWNED_GRAPH, [UNOWNED_RIVAL])["verdict"] == []
    # A question the scaffold leads with a conclusion for carries it, parts or none.
    for parts in ([VPART], []):
        task = {**VTASK, "parts": parts}
        assert A.answer_sheet(task, VGRAPH, [])["verdict"] == A.answer_for_task(task, VGRAPH)["lead_ids"] == ["N0021"]
    # A claim the question was closed with is no verdict: it grades itself where it is cited.
    assert A.answer_sheet(_task(parts=[{**VPART, "claim_ids": ["C0002"]}]), GRAPH, [])["verdict"] == []


def test_the_answer_tier_line_is_shown_only_where_it_can_hold_the_lead():
    """The line and its rule are text for the one case the hold changes the
    pill: a shown belief ranked above the verdict. Elsewhere the lead's own
    citations keep it at or below the verdict and the sheet stays as it was."""
    def sheet_for(posted, remote, leak, *more, links=()):
        graph = _graph({**POSTED, "confidence": posted}, {**REMOTE, "confidence": remote},
                       {**LEAK, "confidence": leak, "requested_confidence": "CONFIRMED",
                        "tier_bound": {"by": "C0022", "tier": leak} if leak != "CONFIRMED" else None}, *more)
        task = {**VTASK, "related_claim_ids": [*VTASK["related_claim_ids"], *links]}
        return A.answer_sheet(task, graph, []), graph

    # A CONFIRMED verdict, also beside a weaker belief the sheet shows.
    for more, links in (((), ()), ((CONNECT,), ("C0002",))):
        sheet, _ = sheet_for("CONFIRMED", "CONFIRMED", "CONFIRMED", *more, links=links)
        assert sheet["verdict"] == ["N0021"] and set(links) <= set(dict(sheet["beliefs"]))
        assert "ANSWER TIER" not in sheet["text"] and "ANSWER TIER" not in A.compose_prompt(sheet)
    # One tier on the whole sheet.
    sheet, graph = sheet_for("LIKELY", "LIKELY", "LIKELY")
    assert sheet["verdict"] == ["N0021"] and "C0021" in dict(sheet["beliefs"])
    assert "ANSWER TIER" not in sheet["text"] and "ANSWER TIER" not in A.compose_prompt(sheet)
    assert A.lead_tier(A.parse_composed("Yes, data likely left the estate [C0021]."), graph, sheet["verdict"]) == "LIKELY"
    # A LIKELY verdict beside a CONFIRMED basis: the line, the rule, and the hold.
    sheet, graph = sheet_for("CONFIRMED", "LIKELY", "LIKELY")
    line = "ANSWER TIER: LIKELY (N0021, the investigation's conclusion on this question)"
    assert sheet["text"].splitlines()[2] == line == sheet["verdict_line"]
    assert A.COMPOSE_VERDICT_RULE.split(".", 1)[1] in A.compose_prompt(sheet)
    sents = A.parse_composed("Yes, it is confirmed that data left the estate: a browser on CORP-WS01 uploaded "
                             "the archive staff.zip to https://files.example.com [C0021].")
    assert A.lead_limit(sents, graph) == ("CONFIRMED", "C0021")
    assert A.lead_limit(sents, graph, sheet["verdict"]) == ("LIKELY", "C0022")
    results, _ = A.check_composed(sents, sheet, graph, VLEX)
    assert results[0]["ok"] and results[0]["soft"] == [(
        'says "confirmed" (CONFIRMED), above N0021 (LIKELY), the conclusion on this question (ANSWER TIER): '
        "say the point is likely, or drop the word")]


def test_a_lead_citing_one_strong_basis_is_held_to_the_verdict():
    sheet = A.answer_sheet(VTASK, VGRAPH, [])
    sents = A.parse_composed(AROUND + "\nThe archive was likely uploaded from CORP-WS01 [C0021].")
    assert A.lead_limit(sents, VGRAPH) == ("LIKELY", "C0021")                   # by its citations alone
    assert A.lead_limit(sents, VGRAPH, sheet["verdict"]) == ("SUSPECTED", "C0022")
    assert A.lead_tier(sents, VGRAPH, sheet["verdict"]) == "SUSPECTED"
    # Only the lead: another sentence grades the belief it cites.
    assert A.composed_tier_words(sents, VGRAPH, sheet["verdict"]) == [
        {"n": 1, "words": ["likely"], "tier": "SUSPECTED", "id": "N0021"}]
    results, _ = A.check_composed(sents, sheet, VGRAPH, VLEX)
    assert [r["ok"] for r in results] == [True, True]
    assert results[0]["soft"] == [VREASON] and results[1]["soft"] == []
    # A lead that cites the verdict is named the belief it cites, as before.
    cited, _ = A.check_composed(A.parse_composed("Yes, data likely left the estate [N0021]."), sheet, VGRAPH, VLEX)
    assert cited[0]["soft"] == ['says "likely" (LIKELY), above N0021 (SUSPECTED) that it cites: '
                                "say the point is suspected, or drop the word"]
    # A lead that establishes nothing stays unheld.
    assert A.lead_limit(A.parse_composed("Nothing answers this [none]."), VGRAPH, sheet["verdict"]) == (None, "")


def test_the_composed_answer_and_the_scaffold_carry_one_pill(case, monkeypatch):
    # A conclusion the scaffold does not lead with grades no lead down: the
    # confirmed fact the lead cites keeps the scaffold's pill.
    scaffold = A.answer_for_task(UNOWNED, UNOWNED_GRAPH, questions=[UNOWNED_RIVAL])
    sheet = A.answer_sheet(UNOWNED, UNOWNED_GRAPH, [UNOWNED_RIVAL])
    sents = A.parse_composed("jane.doe logged on to CORP-WS02 at 2031-03-02 09:50 UTC [C0003].")
    assert A.lead_limit(sents, UNOWNED_GRAPH, sheet["verdict"])[0] == scaffold["confidence"] == "CONFIRMED"
    results, _ = A.check_composed(sents, sheet, UNOWNED_GRAPH, VLEX | {"jane.doe"})
    assert results[0]["ok"] and results[0]["soft"] == []
    scaffold = A.answer_for_task(VTASK, VGRAPH, questions=[])
    assert (scaffold["confidence"], scaffold["confidence_by"]) == ("SUSPECTED", "C0022")
    client = _Client(AROUND, AROUND)
    monkeypatch.setattr(A, "_compose_client", lambda: client)
    res = A.compose_answer(case, VTASK, VGRAPH, [], lexicon=VLEX)
    assert res["outcome"] == "composed" and res["rounds"] == 2
    assert (res["lead_tier"], res["lead_by"]) == ("SUSPECTED", "C0022")
    assert res["tier_words"] == [{"n": 1, "words": ["likely"], "tier": "SUSPECTED", "id": "N0021"}]
    assert VLINE in client.calls[0][-1]["content"] and VREASON in client.calls[1][-1]["content"]
    # The cached answer is read against the graph again.
    again = A.compose_answer(case, VTASK, VGRAPH, [], lexicon=VLEX)
    assert again["outcome"] == "cached" and again["lead_tier"] == "SUSPECTED" and again["tier_words"] == res["tier_words"]
    # A repair that words the lead at the verdict's tier leaves no reason.
    (case / ".atlas" / "answer_text_cache.json").unlink()
    fixed = "Yes, a data leak is suspected: a browser on CORP-WS01 uploaded the archive staff.zip [C0021]."
    client = _Client(AROUND, fixed)
    res = A.compose_answer(case, VTASK, VGRAPH, [], lexicon=VLEX)
    assert res["text"].startswith("Yes, a data leak is suspected") and res["tier_words"] == []
    assert res["lead_tier"] == "SUSPECTED"


def test_the_report_prints_the_verdicts_pill_over_a_lead_that_cites_around_it(case, monkeypatch):
    findings = [{"id": "C0021", "finding_id": "F-001"}, {"id": "C0022", "finding_id": "F-002"},
                {"id": "N0021", "finding_id": "F-003"}]
    text = _answers(case, monkeypatch, _Client(AROUND, AROUND), [VTASK], findings=findings, graph=VGRAPH)
    assert "### Q1 · Did data leave the estate? [SUSPECTED, limited by F-002]" in text
    assert '*Wording: the text says "likely"; the recorded confidence is SUSPECTED.*' in text


def test_the_fingerprint_follows_a_basis_the_sheet_does_not_show():
    ran = _node("C0023", "A scheduled task ran on CORP-DC01 at 2031-03-01 08:00 UTC.", host="CORP-DC01")
    leak = {**LEAK, "id": "N0022", "confidence": "LIKELY", "basis_ids": ["C0021", "C0023"], "tier_bound": None}
    task = {**VTASK, "related_claim_ids": ["N0022"], "parts": [{**VPART, "claim_ids": ["N0022"]}]}
    prints = []
    for tier in ("LIKELY", "SUSPECTED"):
        graph = _graph(POSTED, leak, {**ran, "confidence": tier})
        sheet = A.answer_sheet(task, graph, [])
        assert "C0023" not in dict(sheet["beliefs"]) and sheet["verdict"] == ["N0022"]
        # The line comes with the basis that puts the verdict under a shown belief.
        assert ("ANSWER TIER: SUSPECTED (N0022" in sheet["text"]) == (tier == "SUSPECTED")
        assert ("ANSWER TIER" in sheet["text"]) == (tier == "SUSPECTED")
        prints.append(A.sheet_fingerprint(sheet, graph))
    assert prints[0] != prints[1]

"""A narrative the report role did not write: named with why, said in the
report, stored as incomplete and asked for again, the finding being the unit
of asking and of failing. Invented fixtures only."""
from __future__ import annotations

import json
import re
import threading
import time

import pytest

import core.report_projection as rp
from agent import llm
from core import messages_api as ma
from core import providers
from core.claim_graph import add_claim, promote_conclusion
from core.execution_log import ExecutionLog
from core.incremental import plane_a_scan
from core.investigation_state import project_report_from_state
from core.report_assemble import (
    _narrative_gap_line,
    _narrative_section,
    parse_finding_narratives,
    printed_findings,
)

FINDINGS = (
    ("Remote logon to CORP-DC01 from 203.0.113.7 as jane.doe", "The logon record names the address and the account."),
    ("A scheduled task named updsvc was created on CORP-DC01", "The task registration record names the task."),
    ("An archive named out.7z was written under C:\\Temp on CORP-DC01", "A file listing shows the archive."),
)
FIDS = ("F-001", "F-002", "F-003")
PLACEHOLDER = "assessment not separately recorded"


class _Provider:
    name = "stub"
    model = "stub-model"
    api_key = "k"
    key_missing = False
    base_url = "http://stub.invalid/v1"


def block(fid: str, title: str = "A title the model wrote") -> str:
    return (f"### {fid} — {title}\n\n**Summary**\n\nSummary written for {fid}.\n\n"
            f"**Assessment**\n\nAssessment written for {fid}.\n\n**Confidence:** LIKELY\n")


def declined(category="cyber", explanation=None) -> llm.ChatResponse:
    """A Messages reply the provider declined, read by the transport's own parse."""
    return llm.parse_response(ma.to_chat_body({
        "type": "message", "id": "m", "content": [], "stop_reason": "refusal",
        "stop_details": {"type": "refusal", "category": category, "explanation": explanation},
        "usage": {"input_tokens": 400, "output_tokens": 0}}))


def filtered() -> llm.ChatResponse:
    """A chat completion the endpoint's filter ended, partial text and all."""
    return llm.parse_response({"choices": [{"message": {"content": "half a sen"},
                                            "finish_reason": "content_filter"}]})


class Role:
    """The report role, scripted: ``answer(section, fids)`` gives the reply
    text, a parsed reply, or an exception to raise. ``fids`` are the
    findings the call was asked to write."""

    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def __call__(self, client, messages, **kw):
        user = messages[-1]["content"]
        section = ("detailed" if user.startswith("Section: Detailed Findings") else
                   "exec" if user.startswith("Write the Executive Summary") else
                   "gaps" if user.startswith("Write the Evidence Gaps") else "other")
        fids = tuple(re.findall(r'"finding_id": "(F-\d+)"', user))
        self.asked.append((section, fids))
        out = self.answer(section, fids)
        if isinstance(out, BaseException):
            raise out
        return out if isinstance(out, llm.ChatResponse) else llm.ChatResponse(
            content=out, finish_reason="stop", output_tokens=9)

    @property
    def detailed(self) -> list[tuple]:
        return [fids for section, fids in self.asked if section == "detailed"]


def answers(detailed):
    """A role whose summary and gaps calls answer; ``detailed(fids)`` scripts the rest."""
    return Role(lambda section, fids: detailed(fids) if section == "detailed" else "Plain prose for the section.")


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    for d in ("evidence", "reports", "analysis"):
        (root / d).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID** CASE-A\n", encoding="utf-8")
    (root / "evidence" / "a.txt").write_bytes(b"x")
    plane_a_scan(root, persist=True)
    for statement, reasoning in FINDINGS:
        add_claim(root, statement, confidence="LIKELY", host="CORP-DC01", reasoning=reasoning,
                  enforce_validation=False)
    monkeypatch.setattr(providers, "resolve", lambda name="": _Provider())
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"))
    monkeypatch.setattr("core.execution_log.log", log)
    assert [f["finding_id"] for f in printed_findings(root)[0]] == list(FIDS)
    return root


def project(case, role, monkeypatch, **kw):
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    r = project_report_from_state(case, regenerate_stale=True, **kw)
    assert r["success"], r
    return r, rp.load_manifest(case)["sections"]


def head_line(md: str, heading: str = "Detailed Findings") -> str:
    """The italic line right under a section head, "" when the section starts with something else."""
    m = re.search(r"^## [^\n]*" + re.escape(heading) + r"[^\n]*\n\n(\*[^\n]+\*)\n", md, re.M)
    return m.group(1) if m else ""


# ── the decline is named, said and recorded ─────────────────────────────────

@pytest.mark.parametrize("reply,detail", [
    (lambda: declined("cyber", "line one\nline two"), "the provider declined the request (category: cyber; "
                                                       "explanation: line one line two)"),
    (filtered, "the provider declined the request"),
])
def test_a_declined_section_is_named_declined_in_the_trace_the_manifest_and_the_report(case, monkeypatch, reply,
                                                                                    detail):
    role = answers(lambda fids: reply())
    r, man = project(case, role, monkeypatch)
    sec = man["detailed_findings"]
    assert sec["status"] == "incomplete" and sec["generator"] == "deterministic_fallback"
    assert sec["unwritten"] == {fid: {"why": "declined", "detail": detail} for fid in FIDS}
    # The whole section, then each finding alone, once; a decline arms no
    # cooldown, so the section after it is asked.
    assert role.detailed == [FIDS, ("F-001",), ("F-002",), ("F-003",)]
    assert ("gaps", FIDS) in role.asked and man["gaps"]["status"] == "current"
    from core.execution_log import log
    abandoned = [e["reason"] for e in log._entries if e.get("type") == "call_abandoned"]
    assert len(abandoned) == 4 and all(a == f"NarrativeNotWritten: {detail}" for a in abandoned)
    md = r["markdown"]
    assert head_line(md) == ("*No narrative from the model for any of the 3 findings (the provider declined the "
                             "request); each is shown with its recorded statement and reasoning.*")
    # The provider's own words stay out of the client report; the recorded
    # statement and reasoning are printed, never a placeholder.
    assert "cyber" not in md and "line one" not in md and PLACEHOLDER not in md
    for statement, reasoning in FINDINGS:
        assert f"**What happened.** {statement}" in md and f"**Why it matters.** {reasoning}" in md
    fb = r["regenerate"]["fallbacks"]
    assert [(f["section_id"], f.get("unwritten")) for f in fb] == [("detailed_findings", list(FIDS))]
    assert "3 of 3 finding narratives not written" in fb[0]["error"]


def test_an_empty_or_cut_reply_arms_no_cooldown_and_a_transport_failure_still_does(case, monkeypatch):
    cut = llm.ChatResponse(content="Half a sen", finish_reason="length", output_tokens=9)
    empty = llm.ChatResponse(content="", finish_reason="stop", output_tokens=0)
    for reply, why in ((empty, "no_reply"), (cut, "not_completed")):
        role = Role(lambda section, fids, reply=reply: reply if section == "exec" else "Plain prose.")
        _, man = project(case, role, monkeypatch, force_regenerate_all=True)
        assert man["exec_summary"]["unwritten"]["*"]["why"] == why and man["exec_summary"]["status"] == "incomplete"
        assert ("gaps", FIDS) in role.asked and rp._PROVIDER_DOWN_UNTIL[0] == 0.0
    role = Role(lambda section, fids: ConnectionError("no route to the endpoint") if section == "exec" else "Plain.")
    r, man = project(case, role, monkeypatch, force_regenerate_all=True)
    assert rp._PROVIDER_DOWN_UNTIL[0] > time.monotonic()
    assert [section for section, _ in role.asked] == ["exec"]
    assert man["exec_summary"]["unwritten"]["*"] == {
        "why": "provider_unavailable", "detail": "ConnectionError: no route to the endpoint"}
    assert {fid: g["why"] for fid, g in man["detailed_findings"]["unwritten"].items()} == dict.fromkeys(
        FIDS, "provider_unavailable")
    assert man["gaps"]["unwritten"]["*"]["detail"] == "provider unavailable (cooldown)"
    md = r["markdown"]
    line = "*This section was not written by the model (the provider was not available); it is compiled from the " \
           "recorded findings.*"
    assert head_line(md, "Executive Summary") == line and head_line(md, "Evidence Gaps") == line
    assert "ConnectionError" not in md and "no route" not in md


# ── the finding is the unit ─────────────────────────────────────────────────

def test_one_declined_finding_keeps_the_others_and_is_the_only_one_asked_next_time(case, monkeypatch):
    role = answers(lambda fids: declined() if len(fids) > 1 or fids == ("F-002",) else block(fids[0]))
    r, man = project(case, role, monkeypatch)
    sec = man["detailed_findings"]
    assert sec["status"] == "incomplete" and sec["generator"] == "llm" and list(sec["unwritten"]) == ["F-002"]
    assert role.detailed == [FIDS, ("F-001",), ("F-002",), ("F-003",)]
    md = r["markdown"]
    assert head_line(md) == ("*No narrative from the model for 1 of 3 findings (F-002: the provider declined the "
                             "request); each is shown with its recorded statement and reasoning.*")
    assert "Summary written for F-001." in md and "Assessment written for F-003." in md
    assert f"**What happened.** {FINDINGS[1][0]}" in md and f"**Why it matters.** {FINDINGS[1][1]}" in md
    record = rp.narrative_record(case)
    assert (record["scope"], record["host"], record["of"], list(record["unwritten"])) == ("case", "", 3, ["F-002"])
    # The same deliverable again: only the missing finding is asked, no
    # written section is.
    again = answers(lambda fids: block(fids[0], "Scheduled task updsvc"))
    r, man = project(case, again, monkeypatch)
    assert again.asked == [("detailed", ("F-002",))]
    sec = man["detailed_findings"]
    assert sec["status"] == "current" and "unwritten" not in sec and "generator_error" not in sec
    md = r["markdown"]
    assert head_line(md) == "" and "Summary written for F-002." in md and "Summary written for F-001." in md
    assert rp.narrative_record(case)["unwritten"] == {} and r["regenerate"]["fallbacks"] == []
    # Current: a third projection asks nothing.
    idle = answers(lambda fids: block(fids[0]))
    project(case, idle, monkeypatch)
    assert idle.asked == []


@pytest.mark.parametrize("lead", ["", "## 4. Detailed Findings\n\n"])
def test_a_reply_with_every_finding_is_one_call_stored_as_written_first_block_included(case, monkeypatch, lead):
    whole = lead + "\n".join(block(fid) for fid in FIDS)
    role = answers(lambda fids: whole)
    r, man = project(case, role, monkeypatch)
    assert role.detailed == [FIDS] and man["detailed_findings"]["status"] == "current"
    assert rp._load_section_body(case, "detailed_findings")["prose"] == whole.strip()
    # The assembler's own read of the stored body: a first line that heads
    # a finding is that finding's narrative, not a section heading.
    assert set(parse_finding_narratives(_narrative_section(case, "detailed_findings"))) == set(FIDS)
    assert all(f"Summary written for {fid}." in r["markdown"] for fid in FIDS)
    assert head_line(r["markdown"]) == ""


def test_a_finding_the_whole_reply_left_without_a_narrative_is_asked_alone(case, monkeypatch):
    # F-002 has a heading and a line but no Summary or Assessment: a title
    # alone is not a narrative.
    whole = block("F-001") + "\n### F-002 — Scheduled task\n\nA line under the heading, no label.\n\n" + block("F-003")
    alone = "**Summary**\n\nWritten alone, no header line.\n\n**Assessment**\n\nIts assessment.\n"
    role = answers(lambda fids: whole if len(fids) > 1 else alone)
    r, man = project(case, role, monkeypatch)
    assert role.detailed == [FIDS, ("F-002",)] and man["detailed_findings"]["status"] == "current"
    stored = rp._load_section_body(case, "detailed_findings")["prose"]
    # The whole reply is kept as written; the block asked alone follows it
    # under a header written for the finding it was asked for. That header
    # carries no title (the reply gave none, and code writes none into the
    # model's section): the title the whole reply gave the finding stands.
    assert stored.startswith(whole.rstrip()) and stored.count("### F-002 — ") == 1
    assert len(re.findall(r"(?m)^### F-002$", stored)) == 1
    nar = parse_finding_narratives(stored)["F-002"]
    assert nar["summary"] == "Written alone, no header line." and nar["assessment"] == "Its assessment."
    assert nar["title"] == "Scheduled task"
    assert "Written alone, no header line." in r["markdown"]


def test_a_reply_that_heads_another_finding_is_not_stored_and_the_asking_goes_on(case, monkeypatch):
    def detailed(fids):
        if len(fids) > 1:
            return block("F-001")
        return block("F-003", "Written for another finding") if fids == ("F-002",) else block(fids[0], "Its own")
    role = answers(detailed)
    r, man = project(case, role, monkeypatch)
    assert role.detailed == [FIDS, ("F-002",), ("F-003",)]
    sec = man["detailed_findings"]
    # A finished reply that cannot be stored is its own class, not a cut one.
    assert sec["unwritten"] == {"F-002": {"why": "unusable",
                                          "detail": "the reply heads F-003, asked for F-002 alone"}}
    stored = rp._load_section_body(case, "detailed_findings")["prose"]
    assert "Written for another finding" not in stored and parse_finding_narratives(stored)["F-003"]["title"] == "Its own"
    assert "the reply could not be used" in head_line(r["markdown"])


# ── the label shapes the parser reads ───────────────────────────────────────

@pytest.mark.parametrize("text,summary,assessment", [
    ("**Summary**\n\nS text.\n\n**Assessment**\n\nA text.\n", "S text.", "A text."),
    ("**Summary:** S text.\n\n**Assessment:** A text.\n", "S text.", "A text."),
    ("**Summary**:\nS text.\n\n**Assessment**:\nA text.\n", "S text.", "A text."),
    ("**Summary:**\n\nS text.\n\n**Assessment:**\n\nA text.\n", "S text.", "A text."),
    ("**Zusammenfassung:** S.\n\n**Bewertung:** A.\n", "S.", "A."),
    # Text that starts bold is the text; a label right before the next is empty.
    ("**Summary**\n\n**jane.doe** logged on.\n\n**Assessment**\n\nA text.\n", "**jane.doe** logged on.", "A text."),
    ("**Summary**\n\n**Assessment**\n\nA text.\n", "", "A text."),
    ("**Summary:**  \n**Assessment:** A text.\n", "", "A text."),
    ("**Summary:** **Assessment:** A.\n", "", "A."),
    # A label as a list item is that item; the next label ends a text in any shape.
    ("- **Summary:** S.\n- **Assessment:** A.\n- **Confidence:** LIKELY\n", "S.", "A."),
    ("- **Summary:**\n- **Assessment:** A.\n", "", "A."),
    ("  * **Summary:** S.\n  * **Assessment:** A.\n", "S.", "A."),
    ("**Summary:** S.\n- **Assessment:** A.\n", "S.", "A."),
    ("1. **Summary:** S.\n2. **Assessment:** A.\n3. **Confidence:** LIKELY\n", "S.", "A."),
    ("1) **Summary:** S.\n2) **Assessment:** A.\n", "S.", "A."),
    ("1. **Summary:**\n2. **Assessment:** A.\n", "", "A."),
    ("**Summary:** S. **Assessment:** A.\n", "S.", "A."),
    # Four digits at a line start are no list item (a year): the label keeps
    # the extent of an unlisted label.
    ("**Summary:** S.\n2031. **Assessment:** A.\n- **What happened:** x.\n",
     "S.\n2031.", "A.\n- **What happened:** x."),
    # A list of bold-led items under a label stays its text, nested or not.
    ("**Summary**\n\nS.\n\n**Assessment**\n\n- **What happened:** x.\n- **Why:** y.\n\n**Confidence:** LIKELY\n",
     "S.", "- **What happened:** x.\n- **Why:** y."),
    ("**Assessment**\n\n1. **What happened:** x.\n2. **Why:** y.\n",
     "", "1. **What happened:** x.\n2. **Why:** y."),
    ("- **Summary:** S.\n- **Assessment:** A.\n  - **CORP-DC01:** x.\n- **Confidence:** LIKELY\n",
     "S.", "A.\n  - **CORP-DC01:** x."),
    ("1. **Summary:** S.\n2. **Assessment:** A.\n   1. **CORP-DC01:** x.\n3. **Confidence:** LIKELY\n",
     "S.", "A.\n   1. **CORP-DC01:** x."),
    # CRLF line endings.
    ("**Summary**\r\nS.\r\n\r\n**Assessment**\r\nA.\r\n", "S.", "A."),
    ("**Summary:** S.\r\n\r\n**Assessment:** A.\r\n", "S.", "A."),
])
def test_the_parser_reads_a_label_with_the_colon_inside_or_after_the_bold(text, summary, assessment):
    nar = parse_finding_narratives("### F-001 — A title\n\n" + text)["F-001"]
    assert (nar["summary"], nar["assessment"]) == (summary, assessment)


def test_a_whole_reply_in_the_inline_shape_is_one_call_and_written(case, monkeypatch):
    whole = "\n".join(f"### {fid} — T\n\n**Summary:** Summary written for {fid}.\n\n"
                      f"**Assessment:** Assessment written for {fid}.\n" for fid in FIDS)
    role = answers(lambda fids: whole)
    r, man = project(case, role, monkeypatch)
    assert role.detailed == [FIDS] and man["detailed_findings"]["status"] == "current"
    assert "unwritten" not in man["detailed_findings"] and head_line(r["markdown"]) == ""
    assert all(f"Assessment written for {fid}." in r["markdown"] for fid in FIDS)


def test_a_one_finding_section_is_not_asked_twice(case, monkeypatch):
    role = answers(lambda fids: declined())
    rp.bind_claims_to_sections(case)
    ctx = rp.section_context(case, "detailed_findings")
    ctx["claims"], ctx["case_dir"] = ctx["claims"][:1], ""
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    sec: dict = {}
    assert rp.resilient_section_generator(ctx, sec).strip()
    assert role.detailed == [("F-001",)] and sec["unwritten"]["F-001"]["why"] == "declined"
    # Answered without its header line: the reply is that finding's own.
    role = answers(lambda fids: "**Summary**\n\nThe one finding.\n")
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    sec = {}
    prose = rp.resilient_section_generator(ctx, sec)
    assert role.detailed == [("F-001",)] and "unwritten" not in sec and sec["generator"] == "llm"
    assert parse_finding_narratives(prose)["F-001"]["summary"] == "The one finding."


def test_no_narrative_is_asked_for_a_finding_the_report_does_not_print(case, monkeypatch):
    # A conclusion restating its claim folds the claim; an undecided
    # UNCONFIRMED belief reads under Evidence Gaps.
    from core.claim_graph import load_graph
    first = next(i for i, n in load_graph(case)["nodes"].items() if n.get("statement") == FINDINGS[0][0])
    promote_conclusion(case, first)
    add_claim(case, "It could not be determined whether data left CORP-DC01", confidence="UNCONFIRMED",
              host="CORP-DC01", enforce_validation=False)
    printed = [f["finding_id"] for f in printed_findings(case)[0]]
    role = answers(lambda fids: declined() if len(fids) > 1 else block(fids[0]))
    _, man = project(case, role, monkeypatch)
    assert sorted(fids[0] for fids in role.detailed[1:]) == sorted(printed) and len(role.detailed[0]) > len(printed)
    assert man["detailed_findings"]["status"] == "current"


# ── where the asking ends ───────────────────────────────────────────────────

@pytest.mark.parametrize("reply,why,cooldown", [
    (llm.ChatResponse(content="", finish_reason="stop", output_tokens=0), "no_reply", False),
    (llm.ChatResponse(content="Half a sen", finish_reason="length", output_tokens=9), "not_completed", False),
    (ConnectionError("no route to the endpoint"), "provider_unavailable", True),
])
def test_only_a_declined_finding_lets_the_asking_go_on(case, monkeypatch, reply, why, cooldown):
    role = answers(lambda fids: declined() if len(fids) > 1 or fids == ("F-001",) else reply)
    r, man = project(case, role, monkeypatch)
    # F-001 declined: F-002 is asked. F-002 did not complete: F-003 is not asked.
    assert role.detailed == [FIDS, ("F-001",), ("F-002",)]
    left = man["detailed_findings"]["unwritten"]
    assert [left[fid]["why"] for fid in FIDS] == ["declined", why, "not_asked"]
    assert left["F-003"]["detail"].startswith("the asking ended at F-002: ")
    assert (rp._PROVIDER_DOWN_UNTIL[0] > 0) is cooldown and (("gaps", FIDS) in role.asked) is not cooldown
    assert "F-003: not asked" in head_line(r["markdown"])


def test_a_whole_call_that_outran_its_budget_is_followed_by_the_findings_alone(case, monkeypatch):
    monkeypatch.setattr("core.paths.REPORT_SECTION_TIMEOUT", 1)
    release = threading.Event()

    def detailed(fids):
        if len(fids) > 1 or fids == ("F-002",):
            release.wait(8)
        return block(fids[0])
    role = answers(detailed)
    try:
        _, man = project(case, role, monkeypatch)
    finally:
        # The abandoned calls end here, not inside a later test.
        release.set()
        for worker in threading.enumerate():
            if worker.name.startswith("atlas-timeout:report_section"):
                worker.join(5)
    assert role.detailed == [FIDS, ("F-001",), ("F-002",)]
    left = man["detailed_findings"]["unwritten"]
    assert [left[fid]["why"] for fid in ("F-002", "F-003")] == ["not_completed", "not_asked"] and "F-001" not in left
    assert rp._PROVIDER_DOWN_UNTIL[0] == 0.0 and ("gaps", FIDS) in role.asked


def test_a_stopping_run_and_a_provider_in_cooldown_ask_for_no_finding(case, monkeypatch):
    role = answers(lambda fids: block(fids[0]))
    rp.HURRY.set()
    try:
        r, man = project(case, role, monkeypatch)
    finally:
        rp.HURRY.clear()
    assert role.asked == []
    assert {g["why"] for g in man["detailed_findings"]["unwritten"].values()} == {"stop_requested"}
    assert "a stop was requested" in head_line(r["markdown"])
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [time.monotonic() + 60])
    r, man = project(case, role, monkeypatch)
    assert role.asked == []
    assert {g["why"] for g in man["detailed_findings"]["unwritten"].values()} == {"provider_unavailable"}
    # Incomplete, so the provider back in reach is asked without any change to the case.
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    role = answers(lambda fids: "\n".join(block(fid) for fid in fids))
    _, man = project(case, role, monkeypatch)
    assert role.detailed == [FIDS] and {s for s, _ in role.asked} == {"exec", "detailed", "gaps"}
    assert all(man[sid]["status"] == "current" and "unwritten" not in man[sid]
               for sid in ("exec_summary", "detailed_findings", "gaps"))


# ── the stored prose belongs to one deliverable ─────────────────────────────

def _partly_written(case, monkeypatch, **kw):
    role = answers(lambda fids: declined() if len(fids) > 1 or fids == ("F-002",) else block(fids[0]))
    return project(case, role, monkeypatch, **kw)


def test_prose_stored_incomplete_for_a_host_is_not_completed_for_the_case(case, monkeypatch):
    _, man = _partly_written(case, monkeypatch, report_scope="host", report_host="CORP-DC01")
    assert (man["detailed_findings"]["status"], man["detailed_findings"]["report_scope"]) == ("incomplete", "host")
    # The repair commands regenerate with the default scope and mark nothing stale first.
    role = answers(lambda fids: "\n".join(block(fid) for fid in fids))
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    rp.regenerate_sections(case, only_stale=True)
    assert role.detailed == [FIDS]
    # A projection of another deliverable makes the incomplete section
    # stale; one of the same deliverable does not.
    _partly_written(case, monkeypatch, report_scope="host", report_host="CORP-DC01", force_regenerate_all=True)
    assert rp.mark_stale_sections(case, report_scope="host", report_host="CORP-DC01")["stale_sections"] == []
    assert "detailed_findings" in rp.mark_stale_sections(case, report_scope="case")["stale_sections"]


def test_the_repair_commands_pick_an_incomplete_section_up_and_name_what_is_left(case, monkeypatch):
    from agent.cli import _sections_left
    _partly_written(case, monkeypatch)
    still = answers(lambda fids: declined())
    monkeypatch.setattr("agent.llm.one_answer_chat", still)
    gen = rp.regenerate_sections(case, only_stale=True)
    assert still.asked == [("detailed", ("F-002",))] and gen["regenerated"] == ["detailed_findings"]
    asm = rp.assemble_report(case)
    assert asm["stale_sections"] == [] and asm["incomplete_sections"] == ["detailed_findings"]
    assert _sections_left(asm) == "stale left: none; not written in full by the model: detailed_findings"
    assert _sections_left({"stale_sections": ["gaps"]}, "stale") == "stale: gaps"


# ── what the analyst model and the run records are told ─────────────────────

def test_the_record_the_run_status_and_the_note_carry_the_counts(case, monkeypatch):
    from agent.cli import _persist_run_status
    role = Role(lambda section, fids: declined("cyber", "x" * 400 + "\nsecond line"))
    project(case, role, monkeypatch)
    record = rp.narrative_record(case)
    assert record["of"] == 3 and list(record["unwritten"]) == list(FIDS)
    assert set(record["sections"]) == {"exec_summary", "gaps"}
    _persist_run_status(case, {"finish_status": "complete"})
    status = json.loads((case / ".atlas" / "run_status.json").read_text(encoding="utf-8"))
    assert status["answers"]["narratives"] == record and status["answers"]["assembled_at"]
    note = rp.narrative_gap_note(record)
    assert note.startswith("Not written by the report role in the case report: the narratives of 3 of 3 findings "
                           "(F-001, F-002, F-003: the provider declined the request (category: cyber; explanation: ")
    assert "the section exec_summary (" in note and "the section gaps (" in note
    assert note.endswith("The report stands: it prints the recorded statement and reasoning in their place and "
                         "says so. Nothing is required for it: a later write of this report asks the report role "
                         "again for what is missing, on its own. Change no finding for it.")
    # One line, the provider's words bounded.
    assert "\n" not in note and len(note) < 1400
    assert rp.narrative_gap_note({"scope": "host", "host": "CORP-DC01", "of": 20, "unwritten": {
        f"F-{i:03d}": {"why": "not_asked", "detail": ""} for i in range(1, 15)}}).startswith(
        "Not written by the report role in the report of host CORP-DC01: the narratives of 14 of 20 findings "
        "(F-001, F-002, F-003, F-004, F-005, F-006, F-007, F-008, F-009, F-010, F-011, F-012 and 2 more: not asked).")
    assert rp.narrative_gap_note({"scope": "case", "host": "", "of": 3, "unwritten": {}, "sections": {}}) == ""
    assert rp.narrative_gap_note({}) == "" and rp.narrative_record(case.parent / "no-such-case") == {}


def test_the_note_is_one_group_per_class_whatever_the_number_of_findings():
    def rec(n):
        left = {f"F-{i:03d}": {"why": "unusable", "detail": f"the reply heads F-{i + 500:03d}, asked for F-{i:03d} alone"}
                for i in range(1, n + 1)}
        left.update({f"F-{i:03d}": {"why": "declined", "detail": f"the provider declined the request (explanation: {i})"}
                     for i in range(n + 1, 2 * n + 1)})
        return {"scope": "case", "host": "", "of": 2 * n, "unwritten": left, "sections": {}}
    small, big = rp.narrative_gap_note(rec(40)), rp.narrative_gap_note(rec(400))
    assert "and 28 more: the reply could not be used (first, F-001: the reply heads F-501, asked for F-001 alone)" in small
    assert "and 28 more: the provider declined the request (first, F-041: the provider declined the request " \
           "(explanation: 41))" in small
    assert len(big) - len(small) < 10 and len(big) < 1000


def test_a_case_report_over_a_hosts_stored_sections_is_credited_no_gap_of_that_host(case, monkeypatch):
    _partly_written(case, monkeypatch, report_scope="host", report_host="CORP-DC01")
    assert rp.narrative_record(case)["unwritten"]["F-002"]["why"] == "declined"
    rp.assemble_report(case)
    rec = rp.narrative_record(case)
    assert (rec["scope"], rec["host"], rec["of"]) == ("case", "", 3)
    assert rec["unwritten"] == {"F-002": {"why": "not_asked",
                                          "detail": "the stored narratives were written for the report of host CORP-DC01"}}
    assert "declined" not in rp.narrative_gap_note(rec)


def test_a_case_report_over_a_hosts_stub_names_every_stubbed_finding_not_asked(case, monkeypatch):
    # The stub prints each finding's reasoning as its Assessment, so only the
    # stored ``unwritten`` tells it from model text.
    project(case, answers(lambda fids: declined()), monkeypatch, report_scope="host", report_host="CORP-DC01")
    sec = rp.load_manifest(case)["sections"]["detailed_findings"]
    assert (sec["generator"], sorted(sec["unwritten"])) == ("deterministic_fallback", list(FIDS))
    rp.assemble_report(case)
    rec = rp.narrative_record(case)
    assert (rec["scope"], rec["of"]) == ("case", 3)
    assert rec["unwritten"] == {fid: {"why": "not_asked",
                                      "detail": "the stored narratives were written for the report of host CORP-DC01"}
                                for fid in FIDS}
    assert "CORP-DC01" in rp.narrative_gap_note(rec)


def test_the_status_view_names_an_incomplete_section(case, monkeypatch):
    from core.investigation_cli import format_status, investigation_status
    _partly_written(case, monkeypatch)
    result = investigation_status(case)
    assert result["incomplete_sections"] == ["detailed_findings"]
    assert "Not written in full by the model (asked again on the next write): detailed_findings" in format_status(result)


def test_the_record_is_written_for_a_case_with_no_question_and_names_its_deliverable(case, monkeypatch):
    role = answers(lambda fids: "\n".join(block(fid) for fid in fids))
    project(case, role, monkeypatch, report_scope="host", report_host="CORP-DC01")
    answers_file = rp.projection_dir(case) / "answers.json"
    stored = json.loads(answers_file.read_text(encoding="utf-8"))
    assert stored["narratives"] == {"scope": "host", "host": "CORP-DC01", "of": 3, "unwritten": {}, "sections": {}}
    assert stored["assembled_at"]


def test_the_write_tool_says_it_in_one_line_after_the_outcome_and_the_check_repeats_it(case, monkeypatch):
    from tools.misc import write_projected_final_report
    from tools.reasoning import _pre_report_check
    from core.execution_log import log
    log._case_dir = str(case)
    log.record_dair_call("Report", "", False, "", "", "stay", "")
    log.record_reason_call("reason_pre_report_check", True, "READY_TO_REPORT: true\nBLOCKING_ISSUES (0): none", {})
    role = answers(lambda fids: declined() if len(fids) > 1 or fids == ("F-002",) else block(fids[0]))
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    r = write_projected_final_report(str(case / "reports" / "out.md"), case_dir=str(case))
    assert r["success"] is True, r
    assert list(r)[:2] == ["success", "narratives"]
    assert r["narratives"] == rp.narrative_gap_note(rp.narrative_record(case))
    assert r["narratives"].startswith("Not written by the report role in the case report: the narratives of 1 of 3 "
                                      "findings (F-002: the provider declined the request (category: cyber)).")
    # One entry per section in the per-section record, the ids and no per-finding text.
    fb = r["projection"]["regenerate"]["fallbacks"]
    assert [(f["section_id"], f["unwritten"]) for f in fb] == [("detailed_findings", ["F-002"])]
    checked = _pre_report_check(apply_remedies=False)
    assert r["narratives"] in checked["warnings"]
    assert not any("Not written by" in str(b) for b in checked["blocking_issues"])
    # Written in full: no line, no advisory.
    whole = answers(lambda fids: "\n".join(block(fid) for fid in fids))
    monkeypatch.setattr("agent.llm.one_answer_chat", whole)
    r = write_projected_final_report(str(case / "reports" / "out.md"), case_dir=str(case), force_regenerate_all=True)
    assert r["success"] is True and "narratives" not in r
    assert not any("Not written by" in w for w in _pre_report_check(apply_remedies=False)["warnings"])


def test_the_report_line_is_in_the_report_language():
    gaps = {"of": 3, "unwritten": {"F-002": {"why": "declined", "detail": "x"}, "F-003": {"why": "not_asked"}},
            "sections": {"gaps": {"why": "stop_requested", "detail": "x"}, "exec_summary": {"why": "new_class"}}}
    assert _narrative_gap_line(gaps, "detailed_findings", "de") == [
        "*Für 2 von 3 Feststellungen liegt kein Text des Modells vor (F-002: der Anbieter hat die Anfrage "
        "abgelehnt; F-003: nicht angefragt); sie erscheinen mit ihrer aufgezeichneten Aussage und Begründung.*", ""]
    assert _narrative_gap_line(gaps, "gaps", "de") == [
        "*Dieser Abschnitt wurde nicht vom Modell geschrieben (ein Stopp wurde angefordert); er ist aus den "
        "aufgezeichneten Feststellungen zusammengestellt.*", ""]
    # A class this version does not know reads as not completed, never as a key.
    assert "the reply was not completed" in _narrative_gap_line(gaps, "exec_summary", "en")[0]
    assert _narrative_gap_line({"of": 3, "unwritten": {}, "sections": {}}, "detailed_findings", "en") == []
    from core.report_i18n import GLOSSARY
    assert {k for k in GLOSSARY["en"] if k.startswith("narr_")} == {k for k in GLOSSARY["de"] if k.startswith("narr_")}
    assert {f"narr_why_{w}" for w in rp.NARRATIVE_WHYS} <= set(GLOSSARY["en"])


# ── the summary's rewrite, the stub, the prompt ─────────────────────────────

TECHNICAL = "The host CORP-DC01 was reached from 203.0.113.7 and 203.0.113.8, and updsvc.exe ran from C:\\Temp."


@pytest.mark.parametrize("failure,cooldown", [(None, False), (ConnectionError("no route to the endpoint"), True)])
def test_a_rewrite_that_was_not_written_leaves_the_first_draft(case, monkeypatch, failure, cooldown):
    drafts = []

    def answer(section, fids):
        if section != "exec":
            return "\n".join(block(fid) for fid in fids)
        drafts.append(1)
        return TECHNICAL if len(drafts) == 1 else (failure or declined())
    _, man = project(case, Role(answer), monkeypatch)
    sec = man["exec_summary"]
    assert len(drafts) == 2 and rp._load_section_body(case, "exec_summary")["prose"] == TECHNICAL
    assert sec["status"] == "current" and sec["generator"] == "llm" and "unwritten" not in sec
    assert sec["generator_error"].startswith("plain-language rewrite not written, the first draft stands: ")
    assert ("declined" in sec["generator_error"]) is not cooldown
    assert (rp._PROVIDER_DOWN_UNTIL[0] > 0) is cooldown


def test_the_stub_covers_conclusions_and_claims_with_the_whole_reasoning_and_no_placeholder(case):
    from core.claim_graph import load_graph
    long_reasoning = "The record shows it. " * 80
    add_claim(case, "A service named winupd was installed on CORP-DC01", confidence="LIKELY", host="CORP-DC01",
              reasoning=long_reasoning.strip(), enforce_validation=False)
    add_claim(case, "The share \\\\CORP-DC01\\staging was read by jane.doe", confidence="LIKELY", host="CORP-DC01",
              enforce_validation=False)
    first = next(i for i, n in load_graph(case)["nodes"].items() if n.get("statement") == FINDINGS[0][0])
    promote_conclusion(case, first, statement="jane.doe's account was used from outside on CORP-DC01")
    rp.bind_claims_to_sections(case)
    ctx = rp.section_context(case, "detailed_findings")
    assert ctx["conclusions"] and len(ctx["claims"]) >= 4
    stub = rp.deterministic_section_generator(ctx, {})
    nar = parse_finding_narratives(stub)
    assert set(nar) == {n["finding_id"] for n in ctx["conclusions"] + ctx["claims"]}
    by_statement = {n["statement"]: nar[n["finding_id"]] for n in ctx["claims"]}
    assert by_statement["A service named winupd was installed on CORP-DC01"]["assessment"] == long_reasoning.strip()
    assert by_statement["The share \\\\CORP-DC01\\staging was read by jane.doe"]["assessment"] == ""
    assert PLACEHOLDER not in stub


def _node(i, fid, kind, tier, statement, reasoning):
    return {"id": i, "finding_id": fid, "kind": kind, "status": "current", "confidence": tier,
            "statement": statement, "reasoning": reasoning, "gaps": [], "evidence": [], "temporal_qualifier": None,
            "host": "CORP-DC01", "scope": "host", "tactics": []}


def _slim(node):
    return {k: node[k] for k in ("id", "finding_id", "kind", "confidence", "statement", "reasoning", "host",
                                 "scope", "temporal_qualifier", "tactics", "gaps")}


def test_every_section_request_names_the_tier_datum_as_instruction_not_content():
    """The shared system text tells the writer that the confidence field and
    the tier_note are instructions, so no section writes about a statement's
    wording or a grading rule; the sentence is pinned for every section."""
    claim = _node("C-1", "F-001", "claim", "SUSPECTED", "An archive was staged under C:\\Temp on CORP-DC01, which is likely",
                  "A file listing shows the archive.")
    for sid in ("exec_summary", "detailed_findings", "gaps", "attack_narrative"):
        ctx = {"section_id": sid, "title": sid, "case_dir": "", "report_scope": "case", "report_host": "",
               "report_language": "en", "engagement": {}, "conflicts": [], "style": "notes", "conclusions": [],
               "claims": [claim]}
        system, user, _claims, _conclusions = rp._section_request(ctx)
        assert ("A belief's confidence field and its tier_note are instructions to you, never report content: "
                "write each point at the belief's tier, and say nothing about how a statement is worded, about a "
                "tier_note or about a grading rule.") in system, sid
        assert '"tier_note"' in user, sid


def test_the_whole_call_and_the_one_finding_call_send_the_section_prompt_unchanged(monkeypatch):
    """The text of the whole call is pinned byte for byte; the call for one
    finding is the same text over that finding alone."""
    conclusion = _node("K-1", "F-001", "conclusion", "LIKELY", "jane.doe's account was used from outside on CORP-DC01",
                       "The logon came from 203.0.113.7, an address outside the site's ranges.")
    claims = [_node("C-1", "F-002", "claim", "CONFIRMED", "A scheduled task named updsvc was created on CORP-DC01",
                    "The task registration event names the task and its author."),
              _node("C-2", "F-003", "claim", "SUSPECTED", "An archive was staged under C:\\Temp on CORP-DC01",
                    "A file listing shows the archive; no record shows who wrote it.")]
    ctx = {"section_id": "detailed_findings", "title": "4. Detailed Findings", "case_dir": "", "report_scope": "case",
           "report_host": "", "report_language": "en", "engagement": {}, "conflicts": [],
           "style": "DFIR investigation notes.", "conclusions": [conclusion], "claims": claims}

    def text(conclusions, nodes):
        return (
            "Section: Detailed Findings narratives only\nLanguage: en\nReport scope: case host=(n/a)\n\n"
            "For EACH finding below, write Markdown of this exact shape:\n\n### F-NNN — short title\n\n"
            "**Summary**\n\n<2-4 sentence narrative>\n\n**Assessment**\n\n<forensic analysis: what happened, why "
            "relevant, how evidence supports the conclusion, relation to attack progression, uncertainty>\n\n"
            "**Confidence:** <tier>\n\nDo NOT include Supporting Evidence, Trace, MITRE tables, or raw events. Do "
            "NOT invent facts beyond the provided statements and reasoning. Grade each finding by its confidence "
            "field and word its Summary and Assessment at that tier (LIKELY: likely, not confirmed; SUSPECTED: "
            "suspected or possible, not likely): a tier word in its statement (a tier_note marks one) does not "
            "raise it.\n\n"
            f"Conclusions:\n{json.dumps([_slim(n) for n in conclusions], indent=2)}\n\n"
            f"Claims:\n{json.dumps([_slim(n) for n in nodes], indent=2)}\n")

    sent = []

    def chat(client, messages, **kw):
        sent.append(messages[-1]["content"])
        whole = len(sent) == 1
        return llm.ChatResponse(content=block("F-001") + block("F-003") if whole else block("F-002"),
                                finish_reason="stop", output_tokens=9)
    monkeypatch.setattr(providers, "resolve", lambda name="": _Provider())
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    monkeypatch.setattr("agent.llm.one_answer_chat", chat)
    sec: dict = {}
    prose = rp.resilient_section_generator(ctx, sec)
    assert sent == [text([conclusion], claims), text([], claims[:1])]
    assert set(parse_finding_narratives(prose)) == set(FIDS) and sec == {"generator": "llm"}

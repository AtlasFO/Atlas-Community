"""One evidence tier standard for the confidence scorer and the final
review, the evaluator's observable-core clause shared with it, and the
repeated-challenge guidance as one text on every path."""
import pytest

import tools.reasoning as R

OLD_LINES = ("physical artifact", "live memory structure", "multiple independent", "single high-quality",
             "does not literally contain is UNCONFIRMED", "drop to SUSPECTED", "is SUSPECTED or UNCONFIRMED tier",
             "passed Atlas's row and evaluation checks", "that refusal decides",
             "never allows one this standard refuses", "or the evidence is indirect",
             "YARA hit ALONE is NEVER above SUSPECTED")
REVIEWER_LINE = ("You see statements, not rows: judge a tier only by the basis a statement's own words name; "
                 "naming none is no violation by itself.")
HOST_CLAUSE = "the host and the source a cited call read are that call's own, not values its rows must print"


def _review_prompts(monkeypatch) -> list[str]:
    out = []
    for on in ("1", "0"):
        monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", on)
        out.append(R._synthesize_sys())
    return out


def test_the_scorer_and_both_review_variants_carry_the_one_standard(monkeypatch):
    for text in (R._SYNTHESIZE_SYS, R._CONFIDENCE_SCORE_SYS, *_review_prompts(monkeypatch)):
        assert R.TIER_STANDARD in text
        for old in OLD_LINES:
            assert old not in text, old
    for old in OLD_LINES:
        assert old not in R.TIER_STANDARD, old


def test_the_standard_has_no_counts_and_asks_no_row_to_print_the_host():
    s = R.TIER_STANDARD
    assert "One row suffices for what it literally shows" in s
    assert f"stands in a cited row ({HOST_CLAUSE})" in s
    assert "a value no cited row shows, other than that host and source, is the analyst's word, never CONFIRMED" in s
    assert "record_finding" not in s

def test_indirect_evidence_holds_down_the_added_reading_not_the_match():
    assert ("SUSPECTED   - the added reading has a plausible benign alternative, or rests on indirect evidence "
            "alone (a rule match, a pattern, timing).") in R.TIER_STANDARD
    assert ("A YARA or rule hit alone never puts the tool, technique, family or actor it names above SUSPECTED; "
            "the match itself is what its row shows (CONFIRMED-eligible).") in " ".join(R._CONFIDENCE_SCORE_SYS.split())


def test_the_observable_core_clause_is_one_constant_in_the_standard_and_the_evaluator():
    clause = "the observable core, narrowed to exactly what the output shows, is CONFIRMED-eligible on its own"
    assert R._OBSERVABLE_CORE == clause
    assert clause in R.TIER_STANDARD and clause in R._EVALUATE_SYS


def test_the_evaluator_recommends_the_tier_the_alternatives_leave():
    e = R._EVALUATE_SYS
    assert "CAPABILITY VS ACT" in e
    assert ("the tier the alternatives leave: LIKELY while they are weak, SUSPECTED while one is plausible, and "
            "SUSPECTED where the act is a transfer off the host or a named person's act") in " ".join(e.split())
    assert "recommend LIKELY until" not in e


def test_the_review_judges_statements_by_their_own_words(monkeypatch):
    for text in _review_prompts(monkeypatch):
        assert REVIEWER_LINE in text
        assert "3. TIER VIOLATIONS — a statement whose own words name an evidence basis below its tier" in text


def test_the_scorer_never_waits_for_an_evaluation_it_is_not_shown():
    s = R._CONFIDENCE_SCORE_SYS
    assert "never lower a tier because none is shown" in s
    assert ("the excerpts do not contain, other than the host and the source a cited call read, is the analyst's "
            "word: the statement is never CONFIRMED") in " ".join(s.split())


def test_the_scorer_reply_format_is_unchanged():
    raw = ('CONFIDENCE_SCORE:\n{\n  "tier": "LIKELY",\n  "score": 0.7,\n'
           '  "rationale": "the Uninstall row shows the install, not a run",\n  "downgrade_reasons": ["no run row"]\n}')
    got = R._parse_confidence_score(raw)
    assert got == {"tier": "LIKELY", "score": 0.7, "rationale": "the Uninstall row shows the install, not a run",
                   "downgrade_reasons": ["no run row"]}
    assert '"tier": "CONFIRMED" | "LIKELY" | "SUSPECTED" | "UNCONFIRMED"' in R._CONFIDENCE_SCORE_SYS


SECTION_6 = "Read the SRUM network usage of CORP-WS01 for sync_helper.exe between 10:14 and 10:20."
CONCLUSION = ("VERDICT: CHALLENGED\n2. CONTRADICTING EVIDENCE - no transfer row is cited.\n"
              f"6. ADDITIONAL INVESTIGATION - {SECTION_6}\n7. VERDICT: CHALLENGED - recommend SUSPECTED")
FINDING = "sync_helper.exe in C:\\Users\\Public on CORP-WS01 copied the project files to 203.0.113.50"


def _challenged(monkeypatch, conclusion=CONCLUSION) -> dict:
    monkeypatch.setattr(R, "_ask", lambda *a, **k: {"success": True, "conclusion": conclusion})
    monkeypatch.setattr(R, "_prior_challenges", lambda finding: 2)
    return R.reason_evaluate_finding(FINDING, "the file listing row and the proxy row")


@pytest.mark.parametrize("flag", [None, "0", "1"])
def test_the_repeated_challenge_guidance_is_one_text_whatever_the_flag(monkeypatch, flag):
    monkeypatch.delenv("ATLAS_EXTERNAL_LOOKUP_FIRST", raising=False)
    base = _challenged(monkeypatch)["guidance"]
    if flag is not None:
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", flag)
    assert _challenged(monkeypatch)["guidance"] == base


def test_the_guidance_parks_the_inference_and_names_the_read_last(monkeypatch):
    g = _challenged(monkeypatch)["guidance"]
    assert g.startswith("This finding has been CHALLENGED 3 times. Record the observable core")
    assert "same wording." not in g.split("Do not")[0]
    order = [g.index(s) for s in ("at the tier its citations support",
                                  "the tier the evaluation recommends for it (SUSPECTED when it names none)",
                                  "Do not evaluate the same wording again.",
                                  f"The read that would settle it: {SECTION_6}")]
    assert order == sorted(order) and g.endswith(SECTION_6)
    assert ".." not in g and "CONFIRMED is not required" not in g and "separately at SUSPECTED," not in g


def test_without_a_section_6_the_guidance_asks_for_the_read(monkeypatch):
    g = _challenged(monkeypatch, "VERDICT: CHALLENGED\n2. CONTRADICTING EVIDENCE - no transfer row.")["guidance"]
    assert g.endswith("Do not evaluate the same wording again. Name the read that would settle it.")


def test_the_record_path_note_carries_the_read_with_the_switch_off(monkeypatch):
    import tools.misc as M
    monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", "0")
    monkeypatch.setattr(R, "reason_evaluate_finding", lambda **k: {"success": True, "conclusion": CONCLUSION})
    note = M._auto_evaluate(FINDING, "the file listing row", [1])
    assert note["verdict"] == "CHALLENGED" and note["additional_investigation"] == SECTION_6


def test_the_cut_guidance_keeps_the_instruction_before_a_long_read(monkeypatch):
    import tools.misc as M
    long_read = "Read the SRUM network usage of CORP-WS01 " + "and the proxy rows of 203.0.113.50 " * 17
    long_read = long_read[:600]
    conclusion = CONCLUSION.replace(SECTION_6, long_read)
    monkeypatch.setattr(R, "_ask", lambda *a, **k: {"success": True, "conclusion": conclusion})
    monkeypatch.setattr(R, "_prior_challenges", lambda finding: 2)
    note = M._auto_evaluate(FINDING, "the file listing row", [1])
    assert len(note["guidance"]) == 400 and "Do not evaluate the same wording again." in note["guidance"]
    assert note["additional_investigation"] == long_read.strip()


def test_the_note_reads_the_evaluators_own_section_6_without_a_verdict_heading(monkeypatch):
    import tools.misc as M
    conclusion = f"VERDICT: CHALLENGED\n2. CONTRADICTING EVIDENCE - no transfer row.\n6. ADDITIONAL INVESTIGATION - {SECTION_6}"
    monkeypatch.setattr(R, "_ask", lambda *a, **k: {"success": True, "conclusion": conclusion})
    monkeypatch.setattr(R, "_prior_challenges", lambda finding: 2)
    note = M._auto_evaluate(FINDING, "the file listing row", [1])
    assert note["guidance"].startswith("This finding has been CHALLENGED 3 times.")  # the guidance was appended
    assert note["additional_investigation"] == SECTION_6

"""Tier words in model text against the stored tier (core.tier_words): the
helper's sentence table, the note at the conclusion door and the
reason-tier refusal at claim.supersede. Invented sentences and fixtures only
(CORP-WS01, CORP-FS01, jane.doe, 203.0.113.x, example.com, dates in 2031)."""
from __future__ import annotations

import pytest

from core import claim_graph as G
from core.execution_log import ExecutionLog
from core.tier_words import above, beside, said, word_tier

# (text, stored tier, the finding's own F-id, the words above the tier)
ABOVE = [
    ("Exfiltration from CORP-FS01 is likely", "SUSPECTED", None, ["likely"]),
    ("Exfiltration from CORP-FS01 is likely", "UNCONFIRMED", None, ["likely"]),
    ("Exfiltration from CORP-FS01 is likely", "LIKELY", None, []),
    ("Exfiltration from CORP-FS01 is likely", "", None, []),
    ("The copy is not proven, but the review rates it likely", "SUSPECTED", None, ["likely"]),
    ("The account is most likely compromised", "SUSPECTED", None, ["likely"]),
    ("The likely origin is CORP-WS01", "SUSPECTED", None, ["likely"]),
    ("The likely origin is CORP-WS01", "LIKELY", None, []),
    ("Persistence confirmed: one Run key on CORP-WS01", "SUSPECTED", None, ["confirmed"]),
    ("CONFIRMED: loader.exe ran on CORP-WS01", "LIKELY", None, ["CONFIRMED"]),
    ("The session is confirmed by the proxy log", "LIKELY", None, ["confirmed"]),
    ("It is confirmed that jane.doe opened the share", "LIKELY", None, ["confirmed"]),
    ("The confirmed logon of jane.doe came from 10.0.0.7", "LIKELY", None, ["confirmed"]),
    ("Persistence confirmed: one Run key on CORP-WS01", "CONFIRMED", None, []),
    # one band below LIKELY: a suspected-word is never above a tier
    ("Lateral movement suspected on CORP-DC01", "UNCONFIRMED", None, []),
    ("The suspected account jane.doe opened the share", "UNCONFIRMED", None, []),
    # no scale word, or the word inside another word, a path or a quote
    ("loader.exe ran on CORP-WS01 at 10:40", "SUSPECTED", None, []),
    ("A second login is unlikely", "SUSPECTED", None, []),
    ("An unconfirmed login from 10.0.0.7", "SUSPECTED", None, []),
    ("A copy under /srv/confirmed/ was listed", "SUSPECTED", None, []),
    ("The memo reads \"delivery confirmed\" in C:/Users/jane.doe/memo.txt", "SUSPECTED", None, []),
    # the active verb with its object is evidence talk, not a grade
    ("The proxy log confirms the session of jane.doe", "LIKELY", None, []),
    ("The proxy log confirmed the session of jane.doe at 10:40", "LIKELY", None, []),
    ("None of the logs confirmed it", "LIKELY", None, []),
    # negation, condition, modality: anywhere earlier in the clause
    ("The upload could not be confirmed", "SUSPECTED", None, []),
    ("No outbound transfer was confirmed", "LIKELY", None, []),
    ("The upload has not yet been fully confirmed", "LIKELY", None, []),
    ("If confirmed, the finding moves the first access to 2031-04-01", "SUSPECTED", None, []),
    ("The owner of the account must be confirmed by the HR record", "LIKELY", None, []),
    ("No upload was seen, but staging is likely", "SUSPECTED", None, ["likely"]),
    # comparison and hedge
    ("Staging is more likely than an upload", "SUSPECTED", None, []),
    ("The session of jane.doe is likely rather than confirmed", "LIKELY", None, []),
    ("The session of jane.doe is likely rather than confirmed", "SUSPECTED", None, []),
    ("It is a LIKELY claim instead of a confirmed fact", "LIKELY", None, []),
    # the second of two words a comparison denies; a word joined by "and" is asserted
    ("The copy is a possibility rather than an established or likely conclusion", "SUSPECTED", None, []),
    ("The copy is possible rather than confirmed or likely", "SUSPECTED", None, []),
    ("The folder was moved rather than copied and likely uploaded", "SUSPECTED", None, ["likely"]),
    ("The timeline is partially confirmed by the router log", "SUSPECTED", None, []),
    ("The second logon is still to be confirmed", "SUSPECTED", None, []),
    # the second of two process verbs is a step that was done
    ("The hash list was compared and confirmed", "LIKELY", None, []),
    # a sentence that names the recorded tier has graded itself
    ("Rated SUSPECTED: the logon of jane.doe is confirmed, the upload is not shown", "SUSPECTED", None, []),
    ("The logon of jane.doe is confirmed. The upload is rated SUSPECTED", "SUSPECTED", None, ["confirmed"]),
    ("Rated LIKELY; the first run is confirmed", "SUSPECTED", None, ["LIKELY", "confirmed"]),
    # a clause naming another finding is said about that finding; the
    # finding's own id is not another finding
    ("The deletion is confirmed in F-004 and precedes the copy", "LIKELY", None, []),
    ("The deletion is confirmed in F-004 and precedes the copy", "LIKELY", "F-004", ["confirmed"]),
    ("The deletion (F-004) is confirmed", "LIKELY", "F-004", ["confirmed"]),
    # German, as a German-writing model words the tiers
    ("Ein Abfluss von CORP-FS01 ist wahrscheinlich", "SUSPECTED", None, ["wahrscheinlich"]),
    ("Der wahrscheinliche Ursprung ist CORP-WS01", "SUSPECTED", None, ["wahrscheinliche"]),
    ("Der Abfluss ist nicht bestätigt", "SUSPECTED", None, []),
    ("Keine Übertragung wurde bestätigt", "LIKELY", None, []),
    ("Das Protokoll bestätigt die Sitzung von jane.doe", "LIKELY", None, []),
    ("Das Protokoll bestätigt, dass jane.doe die Freigabe öffnete", "LIKELY", None, []),
    ("Das Protokoll hat die Sitzung bestätigt", "LIKELY", None, []),
    ("Der Verdacht hat sich bestätigt", "LIKELY", None, ["bestätigt"]),
    ("Es wurde bestätigt, dass jane.doe die Freigabe öffnete", "LIKELY", None, ["bestätigt"]),
    ("Die Sitzung ist bestätigt", "LIKELY", None, ["bestätigt"]),
    ("Die Sitzung ist bestaetigt", "LIKELY", None, ["bestaetigt"]),
    # "als" grades alone and compares only beside a comparative
    ("Der Zugriff gilt als bestätigt", "LIKELY", None, ["bestätigt"]),
    ("Der Zugriff gilt daher als bestätigt", "LIKELY", None, ["bestätigt"]),
    ("Der Abfluss wird als wahrscheinlich eingestuft", "SUSPECTED", None, ["wahrscheinlich"]),
    ("CORP-WS01 ist bestätigt als Ursprung", "LIKELY", None, ["bestätigt"]),
    ("Die Übertragung ist eher wahrscheinlich als bestätigt", "SUSPECTED", None, []),
    ("Die Übertragung ist wahrscheinlicher als bestätigt", "SUSPECTED", None, []),
    ("Der Zugriff ist stärker belegt als bestätigt", "LIKELY", None, []),

    # An F-id bracket tied to the noun the word grades is a cross-reference
    # (attributive, or the bracketed subject of a copula); a bracket after a
    # predicative word cites the text's source; the own F-id stays checked.
    ('Lateral movement to CORP-FS01 is confirmed (F-001).', 'SUSPECTED', 'F-004', ['confirmed']),
    ('The access that followed the logon (F-001) is confirmed.', 'SUSPECTED', 'F-004', ['confirmed']),
    ('The upload is likely (F-002).', 'SUSPECTED', None, ['likely']),
    ('The confirmed logon (F-001) preceded the upload', 'SUSPECTED', 'F-004', []),
    ('The confirmed user logon (F-001) preceded the upload', 'SUSPECTED', 'F-004', []),
    ('The logon (F-001) is confirmed', 'SUSPECTED', 'F-004', []),
    ('The user logon (F-001) is confirmed, and the upload followed', 'SUSPECTED', None, []),
    ('The confirmed logon (F-004) preceded the upload', 'SUSPECTED', 'F-004', ['confirmed']),
    ('The upload is likely and follows the logon (F-001)', 'SUSPECTED', 'F-004', ['likely']),
    ('The confirmed (F-001) logon preceded the upload', 'SUSPECTED', 'F-004', ['confirmed']),
    ('A likely upload to 203.0.113.7 (F-001) followed', 'SUSPECTED', 'F-004', ['likely']),
    ('The likely upload by jane.doe (F-001) followed', 'SUSPECTED', 'F-004', ['likely']),
    ('Since then the logon (F-001) is confirmed', 'SUSPECTED', 'F-004', ['confirmed']),
    ('Die Anmeldung (F-001) ist bestätigt', 'SUSPECTED', 'F-004', []),
]

TIERS = {"C0001": "LIKELY", "C0002": "CONFIRMED", "C0003": "LIKELY", "C0004": "SUSPECTED", "C0005": "UNCONFIRMED"}
# (text, [(id, tier named beside it, stored tier)])
BESIDE = [
    ("covered by C0001 (first run, CONFIRMED), C0002 (new account, CONFIRMED) and C0003 (upload).",
     [("C0001", "CONFIRMED", "LIKELY")]),
    ("C0001 (confirmed) states it", [("C0001", "CONFIRMED", "LIKELY")]),
    ("C0004 is LIKELY", [("C0004", "LIKELY", "SUSPECTED")]),
    ("covered by C0001 (LIKELY) and C0002", []),
    ("C0005 is SUSPECTED", []),
    ("C0001 confirmed the session; C0003 is weaker", []),
    ("C0001 is LIKELY, not CONFIRMED", []),
    ("C0001 is LIKELY and not CONFIRMED", []),
    ("shown wrong by C0009, which is CONFIRMED", []),
    ("C0001 restates it. It is CONFIRMED elsewhere", []),
    ("no id here, only CONFIRMED", []),
]


@pytest.mark.parametrize("text,tier,own_fid,want", ABOVE)
def test_the_words_a_text_asserts_above_a_tier(text, tier, own_fid, want):
    assert above(text, tier, own_fid) == want


@pytest.mark.parametrize("text,want", BESIDE)
def test_a_tier_named_beside_a_belief_id_above_its_stored_tier(text, want):
    assert beside(text, TIERS) == want


def test_a_word_is_named_with_the_tier_it_stands_for():
    assert word_tier("bestätigte") == "CONFIRMED" and word_tier("Likely") == "LIKELY" and word_tier("proven") == ""
    assert said(["likely", "CONFIRMED"]) == '"likely" (LIKELY), "CONFIRMED"'


def test_the_vocabulary_is_the_tier_names_and_grammar_words_only():
    """No case knowledge in the module: no host, account, address, date or
    file name in executable code."""
    import ast
    import re
    from pathlib import Path

    import core.tier_words as module
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    doc = ast.get_docstring(tree) or ""
    literals = " ".join(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                        and n.value != doc)
    assert not re.search(r"\d{1,3}(?:\.\d{1,3}){3}|\d{4}-\d{2}-\d{2}|\.(?:exe|dll|evtx|pcap)\b", literals)


# ── the conclusion door's note ───────────────────────────────────────────

@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    for d in (".atlas", "analysis", "evidence/disk"):
        (root / d).mkdir(parents=True)
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return root, log


def _claim(root, log, statement, tier="LIKELY"):
    call = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="row")
    r = G.upsert_claim_from_finding(root, statement=statement, confidence=tier, finding_call_id=call + 100_000,
                                    linked_call_id=call, input_call_ids=[call], analyst_call_ids=[call], fresh=True)
    return r["claim_id"]


def _promote(root, **kw):
    from tools.claim_tools import promote_conclusion
    return getattr(promote_conclusion, "fn", promote_conclusion)(case_dir=str(root), **kw)


def _supersede(root, *args, **kw):
    from tools.claim_tools import supersede
    return getattr(supersede, "fn", supersede)(*args, case_dir=str(root), **kw)


RAN = "loader.exe ran on CORP-WS01 at 09:12"
CONNECTED = "CORP-WS01 connected to 203.0.113.7 at 09:20"


def test_a_statement_worded_above_its_bound_is_noted_with_the_basis_that_set_it(case):
    root, log = case
    c1, c2 = _claim(root, log, RAN), _claim(root, log, CONNECTED, "SUSPECTED")
    r = _promote(root, basis_ids=f"{c1},{c2}", confidence="LIKELY",
                 statement=f"{RAN} and it is likely that the host connected to 203.0.113.7 at 09:20")
    assert r["success"] and r["confidence"] == "SUSPECTED"          # a note, never a refusal
    note = r["tier_language_warning"]
    assert note.startswith('The statement says "likely" (LIKELY), but it is recorded at SUSPECTED '
                           f"(its weakest basis {c2} is SUSPECTED).")
    assert f"claim.promote_conclusion(supersedes={r['node_id']}, ...)" in note


def test_the_note_names_the_tier_asked_when_nothing_lowered_it(case):
    root, log = case
    c2 = _claim(root, log, CONNECTED, "SUSPECTED")
    r = _promote(root, basis_ids=c2, confidence="SUSPECTED",
                 statement="It is likely that CORP-WS01 connected to 203.0.113.7 at 09:20")
    assert r["success"] and "recorded at SUSPECTED (the tier asked for)" in r["tier_language_warning"]


def test_the_note_names_the_missing_evaluation_when_the_review_cap_set_the_tier(case):
    root, log = case
    c1 = _claim(root, log, RAN, "CONFIRMED")
    r = _promote(root, basis_ids=c1, confidence="CONFIRMED",
                 statement="It is confirmed that loader.exe ran on CORP-WS01 at 09:12")
    assert r["success"] and r["confidence"] == "LIKELY"
    assert "recorded at LIKELY (no reason.evaluate_finding of this statement found it SUPPORTED)" in \
        r["tier_language_warning"]


def test_a_statement_at_or_under_its_tier_and_an_active_verb_get_no_note(case):
    root, log = case
    c1, c2 = _claim(root, log, RAN), _claim(root, log, CONNECTED, "SUSPECTED")
    for basis, statement in ((c1, f"It is likely that {RAN}"),
                             (c2, "A connection of CORP-WS01 to 203.0.113.7 at 09:20 is suspected"),
                             (c1, f"The basis confirmed that {RAN}"),
                             (c1, RAN)):
        r = _promote(root, basis_ids=basis, statement=statement)
        assert r["success"] and "tier_language_warning" not in r, statement


def test_a_word_tied_to_another_findings_bracket_gets_no_note_and_a_predicative_one_does(case):
    """The conclusion door reads the tie as tier_words.above does: a scale
    word tied to an F-id bracket of another finding grades that finding.
    The basis states the F-id: the door refuses an id no basis states."""
    root, log = case
    c2 = _claim(root, log, f"{CONNECTED} after the upload (F-001)", "SUSPECTED")
    tied = _promote(root, basis_ids=c2, confidence="SUSPECTED",
                    statement="The likely upload (F-001) came first, and CORP-WS01 connected to 203.0.113.7 at 09:20")
    assert tied["success"] and "tier_language_warning" not in tied, tied
    cited = _promote(root, basis_ids=c2, confidence="SUSPECTED",
                     statement="That CORP-WS01 connected to 203.0.113.7 at 09:20 is likely (F-001)")
    assert cited["success"] and 'says "likely" (LIKELY)' in cited["tier_language_warning"]


# ── the reason of a retirement ───────────────────────────────────────────

def _refused_as_logged(log, result):
    """The refused call's trace entry, written the way the middleware
    writes it (core.middleware: the failure text of the result)."""
    from core.middleware import _app_level_failure
    stderr, failure_class = _app_level_failure(result)
    log.record_tool_call("<py>:claim_supersede", False, False, 0, 1, stderr=stderr, failure_class=failure_class)


def test_a_reason_naming_a_belief_above_its_stored_tier_is_refused_once(case):
    root, log = case
    old, new = _claim(root, log, RAN), _claim(root, log, "loader.exe ran on CORP-WS01 at 09:12:40")
    reason = f"{new} (CONFIRMED) restates it with the second"
    r = _supersede(root, old, new, reason=reason)
    assert r["success"] is False and r["gate"] == "reason_tier"
    assert r["error"] == (f"Retiring {old}: the reason is not stored: it names {new} as CONFIRMED, the graph holds "
                          f"{new} at LIKELY. Send the call again with that tier in the reason, or with no tier.")
    assert G.load_graph(root)["nodes"][old]["status"] != "superseded"       # the graph is untouched
    # Sent again unchanged after the refusal: stored as written, with a
    # warning, so a model that cannot reword never loops at this door.
    _refused_as_logged(log, r)
    again = _supersede(root, old, new, reason=reason)
    assert again["success"] is True and f"it names {new} as CONFIRMED" in again["reason_tier_warning"]
    node = G.load_graph(root)["nodes"][old]
    assert node["status"] == "superseded" and node["superseded_by"] == new


@pytest.mark.parametrize("reason", [
    "{new} (LIKELY) restates it with the second",
    "the newer claim restates it with the second",
    "{new} is LIKELY, not CONFIRMED, and restates it with the second",
    "C9999 is CONFIRMED and restates it with the second",
])
def test_a_reason_with_the_stored_tier_no_tier_a_negated_tier_or_an_unknown_id_passes(case, reason):
    root, log = case
    old, new = _claim(root, log, RAN), _claim(root, log, "loader.exe ran on CORP-WS01 at 09:12:40")
    r = _supersede(root, old, new, reason=reason.format(new=new))
    assert r["success"] is True and "reason_tier_warning" not in r


def test_the_refusal_of_one_retired_id_does_not_open_the_door_for_another(case):
    root, log = case
    a, b, new = _claim(root, log, RAN), _claim(root, log, CONNECTED), _claim(root, log, f"{RAN}:40")
    reason = f"shown wrong by {new} (CONFIRMED): the run was later"
    _refused_as_logged(log, _supersede(root, a, "", reason=reason))
    assert _supersede(root, b, "", reason=reason)["gate"] == "reason_tier"
    assert _supersede(root, a, "", reason=reason)["success"] is True


def test_a_call_the_graph_refuses_gets_that_refusal_before_the_tier_gate(case):
    root, log = case
    old, new = _claim(root, log, RAN), _claim(root, log, CONNECTED)
    reason = f"shown wrong by {new} (CONFIRMED): the run was later"
    assert _supersede(root, "C9999", "", reason=reason)["error"] == "unknown old_id: C9999"
    assert _supersede(root, old, "C9999", reason=reason)["error"] == "unknown new_id: C9999"
    assert "needs a reason of at least" in _supersede(root, old, "", reason=f"{new} CONFIRMED")["error"]
    assert _supersede(root, old, "", reason=f"shown wrong by {new}: the run was later")["success"] is True
    assert _supersede(root, old, "", reason=reason)["error"] == f"{old} already withdrawn"
    assert _supersede(root, new, "", reason=reason)["gate"] == "reason_tier"     # a live node: the gate holds


def test_the_withdrawal_of_a_refused_finding_holds_its_reason_to_the_same_rule(case):
    root, log = case
    c1 = _claim(root, log, RAN)
    cid = log.record_tool_call("<py>:misc_record_finding", False, False, 0, 1, stderr="[gate] refused")
    log.annotate_tool_call(cid, refused_description="loader.exe ran on CORP-WS01 from a USB drive")
    r = _supersede(root, f"call {cid}", reason=f"the refused text restated {c1} (CONFIRMED) and added a drive")
    assert r["success"] is False and r["gate"] == "reason_tier" and r["error"].startswith(f"Retiring call {cid}:")
    ok = _supersede(root, f"call {cid}", reason=f"the refused text restated {c1} (LIKELY) and added a drive")
    assert ok["success"] is True and ok["withdrawn_refused_finding"] == cid
    # Another wrapper refusal comes first: one corrected call clears it.
    assert _supersede(root, f"call {cid}", reason=f"{c1} (CONFIRMED)")["gate"] == "withdraw_reason"

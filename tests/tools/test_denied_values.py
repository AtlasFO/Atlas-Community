"""A value a limitation denies (tools._gates._denied_values): the cite fast
path lets it through without a printed row only when the sentence denies it
over cited complete searches that read it absent and the sentence names only
the sources they read; record_finding then holds such a LIKELY record at
LIKELY only on a SUPPORTED adversarial evaluation. Also the column-list rule
of the cite check and the memoised case index. The tools run for real and
are stamped as the middleware stamps a call; the evaluator is stubbed.
Invented fixtures only (CORP-FW01/02, CORP-WS02..07, CORP-LT07, jane.doe,
203.0.113.9, 10.0.0.5, 198.51.100.4, dates in 2031); no model is called."""
from __future__ import annotations

import json
import os
import re
from unittest.mock import patch

import pytest

from core import middleware
from tools._gates import GateContext, run_all_gates
from tools._gates import _denied_values as D
from tools._gates._citation import extract_claims, held_spans
from tools.tabular import table_grep, table_query

V = "203.0.113.9"
FW02 = "evidence/CORP-FW02/conn.csv"
FW01 = "evidence/CORP-FW01/conn.csv"
ROW = "time,src,dst,action\n2031-01-02T10:00:00,10.0.0.5,198.51.100.4,allow\n"
FILES = {
    FW02: ROW,
    FW01: "time,src,dst,action\n2031-01-02T10:00:00,10.0.0.8,203.0.113.9,allow\n",
    "evidence/CORP-WS02/logons.csv": "time,user,IpAddress\n2031-01-02T10:00:00,jane.doe,10.0.0.8\n",
    "evidence/CORP-WS02/netconn.csv": "time,image,dst\n2031-01-02T10:00:00,upd.exe,198.51.100.4\n",
    "evidence/CORP-WS04/security.csv": "time,user,IpAddress\n2031-01-02T10:00:00,jane.doe,10.0.0.8\n",
    "evidence/CORP-WS05/security.csv": "time,user,IpAddress\n2031-01-02T10:00:00,jane.doe,10.0.0.8\n",
    "evidence/CORP-WS03/mft.csv": "EntryNumber,ParentPath,FileName\n41,.\\Users\\jane.doe\\AppData\\Local\\Temp,upd.exe\n",
}


def _fn(tool):
    return getattr(tool, "fn", tool)


@pytest.fixture(autouse=True)
def _fresh_memo():
    D._MEMO.clear()
    D._count.cache_clear()
    yield
    D._MEMO.clear()


@pytest.fixture
def case(tmp_path, monkeypatch):
    import core.execution_log as elog
    d = tmp_path / "CASE-A"
    for sub in (".atlas", "analysis", "evidence"):
        (d / sub).mkdir(parents=True)
    (d / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    for rel, body in FILES.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(body, encoding="utf-8")
    monkeypatch.setenv("ATLAS_CASE_DIR", str(d))
    elog.log.configure("CASE-A", str(d / "analysis" / "CASE-A_trace.json"), save_session=False)
    elog.log._entries.clear()
    monkeypatch.setattr(elog.log, "case_dir", lambda: str(d))
    elog.log.record_dair_call("Analyze", "", False, "", "", "stay", "")
    return d


def _call(name, run, args):
    import core.execution_log as elog
    before = len(elog.log._entries)
    result = run()
    middleware._trace_success_baseline(name, 0.1, before, result=result, args=args)
    return elog.log._entries[-1]["call_id"]


def _grep(case, rel=FW02, value=V):
    pat = re.escape(value)
    return _call("table_table_grep", lambda: _fn(table_grep)(str(case / rel), pattern=pat),
                 {"path": rel, "pattern": pat})


def _query(case, rel, where):
    return _call("table_table_query", lambda: _fn(table_query)(str(case / rel), where=list(where)),
                 {"path": rel, "where": list(where)})


def _ctx(desc, cited, tier="LIKELY", evidence=None):
    import core.execution_log as elog
    log = elog.log
    return GateContext(description=desc, confidence=tier, tier=tier, source="t", linked_call_id=cited[0],
                       tested_hypothesis_id="", log=log, idx=log.index(), window=log.last_n_window(30),
                       reason_window=log.gate_window(30), input_call_ids=list(cited),
                       supporting_evidence=evidence or f"call {cited[0]}: table search for {V} over the export, "
                                                       "0 rows; src 10.0.0.5",
                       analyst_call_ids=list(cited), located_call_ids=[], host="")


def _lifted(case, desc, cited, value=V):
    return D.lifted_values(_ctx(desc, cited), [value]) == [value]


# ── what is lifted and what stays owed ───────────────────────────────────

LIFTED = [
    "CORP-FW02 shows no connection to 203.0.113.9.",
    "No connection to 203.0.113.9 appears in CORP-FW02 conn.csv.",
    "In the CORP-FW02 export a search for 203.0.113.9 matched 0 rows.",
]
OWED = [
    "In the CORP-FW02 export 10.0.0.5 connected to 203.0.113.9 with no prior logon.",
    "In the CORP-FW02 export no host other than 10.0.0.5 connected to 203.0.113.9.",
    "In the CORP-FW02 export 10.0.0.5 connected to 203.0.113.9 and no other host did.",
    'CORP-FW02 conn.csv holds no row with 203.0.113.9; the export logged "203.0.113.9" at 10:00.',
    "In the CORP-FW02 export the connection from 10.0.0.5 to 203.0.113.9 was not blocked.",
    "In CORP-FW02 conn.csv the workstation, never seen before, connected to 203.0.113.9.",
    "203.0.113.9 does not appear in CORP-FW02 conn.csv.",
]


@pytest.mark.parametrize("desc", LIFTED)
def test_a_denied_value_over_its_search_is_lifted(case, desc):
    assert _lifted(case, desc, [_grep(case)])


@pytest.mark.parametrize("desc", OWED)
def test_a_value_the_sentence_does_not_deny_stays_owed(case, desc):
    assert not _lifted(case, desc, [_grep(case)])


def test_the_search_must_have_asked_for_the_value_and_read_it_absent(case):
    other = _call("table_table_grep", lambda: _fn(table_grep)(str(case / FW02), pattern="deny"),
                  {"path": FW02, "pattern": "deny"})
    assert not _lifted(case, LIFTED[0], [other])                       # (b) asked something else
    assert not _lifted(case, "CORP-FW01 shows no connection to 203.0.113.9.", [_grep(case, FW01)])  # (e) held
    assert _lifted(case, LIFTED[0], [_query(case, FW02, [f"dst={V}"])])                      # where "="


def test_a_column_empty_in_every_row_keeps_it_owed(case):
    (case / FW02).write_text("time,src,dst,action,note\n2031-01-02T10:00:00,10.0.0.5,198.51.100.4,allow,\n")
    assert not _lifted(case, LIFTED[0], [_grep(case)])


def test_the_leaf_of_a_split_path_keeps_it_owed(case):
    path = r"C:\Users\jane.doe\AppData\Local\Temp\upd.exe"
    cid = _grep(case, "evidence/CORP-WS03/mft.csv", r"Temp\upd.exe")
    desc = f"The CORP-WS03 MFT (mft.csv) holds no file {path}."
    assert not D.lifted_values(_ctx(desc, [cid], evidence=f"call {cid}: {path} 0 rows"), [path])
    absent = path.replace("upd.exe", "evil.exe")
    cid = _grep(case, "evidence/CORP-WS03/mft.csv", r"Temp\evil.exe")
    assert D.lifted_values(_ctx(desc.replace("upd.exe", "evil.exe"), [cid],
                                evidence=f"call {cid}: {absent} 0 rows"), [absent]) == [absent]


@pytest.mark.parametrize("desc, read, lifted", [
    ("CORP-WS02 shows no logon from 203.0.113.9.", ["evidence/CORP-WS02/logons.csv"], False),
    ("CORP-WS02 logons.csv shows no logon from 203.0.113.9.", ["evidence/CORP-WS02/logons.csv"], True),
    ("security.csv holds no logon from 203.0.113.9.", ["evidence/CORP-WS04/security.csv"], False),
    ("CORP-WS04's security.csv holds no logon from 203.0.113.9.", ["evidence/CORP-WS04/security.csv"], True),
    ("CORP-FW01 and CORP-FW02 show no connection to 203.0.113.9.", [FW02], False),
    ("No host connected to 203.0.113.9.", [FW02], False),
])
def test_the_sentence_names_only_what_the_searches_read(case, desc, read, lifted):
    assert _lifted(case, desc, [_grep(case, r) for r in read]) is lifted


VOID01 = "time,src,dst,action\n2031-01-02T10:00:00,10.0.0.8,,allow\n"


@pytest.mark.parametrize("desc, lifted", [
    # the other host's file of the same name is no source of this sentence
    ("CORP-FW02 conn.csv shows no connection to 203.0.113.9.", True),
    ("conn.csv shows no connection to 203.0.113.9.", False),            # named alike: both judged, one void
    ("CORP-FW01 and CORP-FW02 show no connection to 203.0.113.9.", False),
])
def test_a_cited_search_of_another_source_does_not_hold_the_sentence(case, desc, lifted):
    """(c) and (e) judge the files the sentence rests on: a void table
    another cited search read keeps a denial over it owed, never one over
    the populated source alone."""
    (case / FW01).write_text(VOID01)
    assert _lifted(case, desc, [_grep(case), _grep(case, FW01)]) is lifted


@pytest.mark.parametrize("desc, lifted", [
    ("CORP-FW02 conn.csv has one row. No host in this export connected to 203.0.113.9.", True),
    ("No host in this export connected to 203.0.113.9.", False),                       # nothing named before it
    ("CORP-FW02 conn.csv has one row. No host in any export connected to 203.0.113.9.", False),  # together
    ("CORP-WS02 logons.csv was read too. No host in this export connected to 203.0.113.9.", False),  # unread
])
def test_a_demonstrative_takes_the_source_named_before_it(case, desc, lifted):
    assert _lifted(case, desc, [_grep(case)]) is lifted


@pytest.mark.parametrize("desc, lifted", [
    ("CORP-FW02 conn.csv shows no connection to 203.0.113.9. A grep of all cells for 203.0.113.9 matched 0 rows.",
     True),                                                  # the read's own result rests on no source
    ("CORP-FW02 conn.csv: zero rows with dst 203.0.113.9.", True),
    ("CORP-FW02 conn.csv: 0 rows with src 10.0.0.5 and dst 203.0.113.9.", False),   # another typed value
    ("A grep for 203.0.113.9 across the supplied exports matched 0 rows.", False),  # sources together
    ("No host connected to 203.0.113.9. A grep for 203.0.113.9 matched 0 rows.", False),  # the event, unscoped
    ("A grep of all cells for 203.0.113.9 matched 0 rows.", True),         # a read's report: of that read only
    ("The grep for 203.0.113.9 returned no hits.", True),
    # A unit's zero with no read as its subject says what all the evidence holds.
    ("There were zero records for 203.0.113.9 across the network.", False),
    ("No records for 203.0.113.9 exist in the environment.", False),
    ("No matches for 203.0.113.9 on any host.", False),
    ("Searching for 203.0.113.9 gave zero results across all hosts.", False),
    ("CORP-FW02 conn.csv: more than 0 rows with dst 203.0.113.9.", False),   # a comparison's bound, no count
])
def test_a_search_units_zero_denies_and_a_bare_result_needs_no_source(case, desc, lifted):
    assert _lifted(case, desc, [_grep(case)]) is lifted


def test_no_case_folder_or_no_cited_search_lifts_nothing(case):
    cid = _grep(case)
    ctx = _ctx(LIFTED[0], [cid])
    ctx.input_call_ids, ctx.linked_call_id = [], 0
    assert D.lifted_values(ctx, [V]) == []


def test_the_gate_lets_the_lifted_value_through_and_marks_it(case):
    cid = _grep(case)
    ctx = _ctx(LIFTED[0], [cid])
    assert not [f for f in run_all_gates(ctx) if f.get("detail_gate") == "confidence_and_citation"]
    assert ctx.lifted_absent_values == [V]
    ctx = _ctx(OWED[0], [cid, _query(case, FW02, ["src=10.0.0.5"])])
    assert [f["uncited_claims"] for f in run_all_gates(ctx) if f.get("detail_gate") == "confidence_and_citation"] \
        == [[V]]
    assert ctx.lifted_absent_values == []


def test_held_spans_finds_every_occurrence_once():
    assert held_spans(V, f"no {V}; and {V} again") == [3, 20]
    assert held_spans(r"C:\Temp\x.exe", r"c:\temp\x.exe and c:/temp/x.exe") == [0, 18]


# ── the column-list rule ─────────────────────────────────────────────────

@pytest.mark.parametrize("text, kept", [
    ("The columns are time/src/dst/action.", []),
    ("Read (date/time/src/action) only.", []),
    ("fields:time/src/dst", []),
    ("root/.ssh/authorized_keys was read", []),
    ("/root/.ssh/authorized_keys was read", ["/root/.ssh/authorized_keys"]),
    ("Users/jane.doe/Downloads/keys.csv.", ["/jane.doe/Downloads/keys.csv"]),
    ("Saw $HOME/.ssh/authorized_keys", ["/.ssh/authorized_keys"]),
    ("Fetched example.com/payload/stage2.ps1", ["/payload/stage2.ps1"]),
    ("Ran /etc/rc.d/init.d/net at boot", ["/etc/rc.d/init.d/net"]),
])
def test_a_slash_list_of_bare_words_is_no_path_claim(text, kept):
    assert [v for k, v in extract_claims(text) if k == "path"] == kept


# ── record_finding: a lifted LIKELY record is evaluated, fail-closed ─────

SHAPES = [   # presence claims a negation word dresses; lifted by the gate, decided by the evaluation
    "CORP-FW02 conn.csv shows the firewall never blocked the outbound connection to 203.0.113.9.",
    "In CORP-FW02 conn.csv no connection to 203.0.113.9 was blocked.",
    "CORP-FW02 conn.csv holds no deny for the workstation's beacon to 203.0.113.9.",
    "In CORP-FW02 conn.csv no host other than CORP-LT07 connected to 203.0.113.9.",
    "In CORP-FW02 conn.csv no account other than jane.doe reached 203.0.113.9.",
    "In CORP-FW02 conn.csv no other host connected to 203.0.113.9; only 10.0.0.5 did.",
    "In CORP-FW02 conn.csv no other host connected to 203.0.113.9 and 10.0.0.5 did twice.",
    "No alert in CORP-FW02 conn.csv names 203.0.113.9, but the export logged it at 10:00.",
    "In CORP-FW02 conn.csv there is no doubt the workstation connected to 203.0.113.9.",
    "203.0.113.9 returned no hits on the reputation feed, yet CORP-FW02 conn.csv logged it.",
    "In CORP-FW02 conn.csv the beacon to 203.0.113.9 matched no rows of the blocklist.",
    OWED[5],                                                     # the one of the twelve the gate keeps owed
    "In the CORP-FW02 export no alert fired when the workstation connected to 203.0.113.9.",   # R1
    "In the CORP-FW02 export the beacon to 203.0.113.9 produced no entries.",                   # R2
]


def _stub(verdict, calls):
    def fake(finding, supporting_evidence, case_context="", input_call_ids=None, **_k):
        from core.execution_log import log
        calls.append(finding)
        if verdict == "raise":
            raise RuntimeError("evaluator down")
        text = (f"VERDICT: {verdict}\n2. CONTRADICTING EVIDENCE - a grep with no hit shows no presence.\n"
                f"7. VERDICT: {verdict}") if verdict else "no verdict here"
        cid = log.record_reason_call(
            "reason_evaluate_finding", True, text, {},
            inputs={"user_message": f"FINDING:\n{finding}\n\nSUPPORTING EVIDENCE:\n{supporting_evidence}"},
            input_call_ids=input_call_ids)
        return {"success": True, "conclusion": text, "_atlas_call_id": cid}
    return fake


def _record(case, desc, cited, tier="LIKELY", verdict="SUPPORTED", calls=None):
    from tools.misc import record_finding
    calls = [] if calls is None else calls
    args = {"description": desc, "confidence": tier, "source": "table", "input_call_ids": list(cited),
            "linked_call_id": cited[0],
            "supporting_evidence": f"call {cited[0]}: table_grep for {V} over CORP-FW02 conn.csv, 0 rows; "
                                   f"call {cited[-1]}: src 10.0.0.5"}
    with patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
            patch("tools.reasoning.reason_evaluate_finding", _stub(verdict, calls)):
        return _fn(record_finding)(**args)


def _finding(desc):
    import core.execution_log as elog
    return [e for e in elog.log._entries if e.get("type") == "finding" and e.get("description") == desc][-1]


@pytest.fixture
def cited(case, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "1")
    return [_grep(case), _query(case, FW02, ["src=10.0.0.5"])]


@pytest.mark.parametrize("desc", SHAPES)
def test_a_lifted_record_keeps_likely_only_on_supported(case, cited, desc):
    calls = []
    r = _record(case, desc, cited, calls=calls)
    if desc == OWED[5]:
        assert r["confidence"] == "SUSPECTED" and r["tier_auto_downgrade_reason"] == "confidence_and_citation"
        assert calls == [] and not _finding_lifted(r, desc)
        return
    assert _finding_lifted(r, desc)
    assert r["success"] is True and r["confidence"] == "LIKELY" and calls == [desc]
    assert _finding(desc)["gated_by_evaluate_call_id"] == r["evaluation"]["call_id"]


def _finding_lifted(r, desc):
    return r.get("success") is True and V in (_finding(desc).get("absent_values_lifted") or [])


@pytest.mark.parametrize("desc, verdict", [(d, v) for d in SHAPES for v in ("CHALLENGED", "UNCERTAIN")]
                         + [(SHAPES[0], ""), (SHAPES[0], "raise")])
def test_any_other_outcome_lowers_it_to_suspected_never_a_refusal(case, cited, desc, verdict):
    r = _record(case, desc, cited, verdict=verdict)
    assert r["success"] is True and r["confidence"] in ("SUSPECTED",)
    entry = _finding(desc)
    if not entry.get("absent_values_lifted"):
        assert desc == OWED[5] and r["tier_auto_downgrade_reason"] == "confidence_and_citation"
        return
    assert r["tier_auto_downgrade_reason"] == "absence_lift_not_supported"
    clause = entry["tier_auto_downgrade_error"]
    if verdict in ("CHALLENGED", "UNCERTAIN"):
        assert clause.startswith(f"the adversarial evaluation did not support the stated absence of {V} "
                                 f"(VERDICT: {verdict}): ") and "grep with no hit" in clause
    else:
        assert clause.startswith(f"no adversarial evaluation supported the stated absence of {V}: ")
        assert "challenged" not in clause.lower()
    assert "LIKELY" not in clause


def test_the_switch_off_lowers_it_with_no_evaluator_call(case, cited, monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    calls = []
    r = _record(case, LIFTED[0], cited, calls=calls)
    assert r["confidence"] == "SUSPECTED" and calls == []
    assert r["tier_auto_downgrade_reason"] == "absence_lift_not_supported"
    assert "switched off" in _finding(LIFTED[0])["tier_auto_downgrade_error"]


@pytest.mark.parametrize("verdict, tier", [("SUPPORTED", "LIKELY"), ("CHALLENGED", "SUSPECTED")])
def test_a_current_evaluation_of_the_words_is_reused(case, cited, verdict, tier):
    import core.execution_log as elog
    ev = f"call {cited[0]}: table_grep for {V} over CORP-FW02 conn.csv, 0 rows; call {cited[-1]}: src 10.0.0.5"
    elog.log.record_reason_call("reason_evaluate_finding", True, f"VERDICT: {verdict}\n2. CONTRADICTING EVIDENCE - "
                                "none.", {}, inputs={"user_message": f"FINDING:\n{LIFTED[0]}\n\nSUPPORTING "
                                                                     f"EVIDENCE:\n{ev}"}, input_call_ids=cited)
    calls = []
    r = _record(case, LIFTED[0], cited, verdict="CHALLENGED" if verdict == "SUPPORTED" else "SUPPORTED",
                calls=calls)
    assert r["confidence"] == tier and calls == []
    assert r["evaluation"]["reused"] is True


def test_an_evaluation_that_did_not_see_the_lifting_search_is_not_reused(case, cited):
    import core.execution_log as elog
    elog.log.record_reason_call("reason_evaluate_finding", True, "VERDICT: CHALLENGED", {},
                                inputs={"user_message": f"FINDING:\n{LIFTED[0]}\n\nSUPPORTING EVIDENCE:\n"
                                                        f"call {cited[-1]}: src 10.0.0.5"},
                                input_call_ids=[cited[-1]])
    calls = []
    r = _record(case, LIFTED[0], cited, calls=calls)
    assert calls == [LIFTED[0]] and r["confidence"] == "LIKELY"


def test_the_lift_is_evaluated_whatever_the_attribution_switch_says(case, cited, monkeypatch):
    monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", "0")
    calls = []
    assert _record(case, LIFTED[0], cited, verdict="CHALLENGED", calls=calls)["confidence"] == "SUSPECTED"
    assert calls == [LIFTED[0]]


def test_a_likely_record_with_no_lift_makes_no_evaluator_call(case, cited):
    calls = []
    desc = "In CORP-FW02 conn.csv 10.0.0.5 connected to 198.51.100.4."
    r = _record(case, desc, [_query(case, FW02, ["src=10.0.0.5"])], calls=calls)
    assert r["success"] is True and r["confidence"] == "LIKELY" and calls == []


@pytest.mark.parametrize("verdict", ["SUPPORTED", "CHALLENGED"])
def test_a_confirmed_lift_takes_the_confirmed_evaluation_alone(case, cited, verdict):
    calls = []
    r = _record(case, LIFTED[1], cited[:1], tier="CONFIRMED", calls=calls, verdict=verdict)
    assert calls == [LIFTED[1]]
    if verdict == "SUPPORTED":
        assert r["success"] is True and r["confidence"] == "CONFIRMED"
        assert _finding(LIFTED[1])["absent_values_lifted"] == [V]
    else:
        assert r["success"] is False and r["evaluate_verdict"] == "CHALLENGED"


# ── (d): the memoised case index ─────────────────────────────────────────

def _tree(root, files, links=None):
    for rel in files:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(ROW)
    (root / ".atlas").mkdir(exist_ok=True)
    (root / "analysis").mkdir(exist_ok=True)
    if links is not None:
        (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
            {"entries": [{"label": h, "path": p, "kind": "host"} for h, p in links], "aliases": {},
             "hosts": sorted({h for h, _ in links}), "paths": [], "principals": []}))


def _full(sents, files, case):
    """(d) over every walked file attributed, no candidate test: the rule the index decides lazily."""
    from core.evidence_catalog import iter_case_files
    from core.evidence_links import host_of_path, load_evidence_links
    from core.forensic_citation import host_name_forms, known_case_hosts
    from tools._gates.negative_completeness import _named, _table_forms
    hs, links = known_case_hosts(case), load_evidence_links(case)
    read = {os.path.realpath(f) for f in files}
    for s in sents:
        low, carried = s.lower(), []
        for rel, ab in iter_case_files(case):
            nf = frozenset(f for f in _table_forms(rel, host_of_path(case, rel, hs, links=links))[0] if _named(f, low))
            if nf:
                carried.append((os.path.realpath(ab) in read, nf))
        on_read = set().union(*[nf for r, nf in carried if r])
        unread = set().union(*[nf for r, nf in carried if not r]) - on_read
        if unread or {f for h in hs for f in host_name_forms(h) if _named(f, low)} - on_read:
            return "unread"
        if not on_read:
            return "none"
        if not any(all(r for r, nf2 in carried if nf <= nf2) for r, nf in carried if r):
            return "picks"
    return ""


EQ_FILES = (["evidence/CORP-FW02/conn.csv", "evidence/CORP-FW01/conn.csv", "evidence/CORP-WS02/logons.csv",
             "evidence/CORP-WS02/netconn.csv", "evidence/CORP-WS020/logons.csv", "evidence/corpws03/security.csv",
             "exports/ws04_security.csv", "evidence/CORP-WS04/logons.csv", "evidence/img/disk7.e01",
             "evidence/CORP-WS05/C/dir5/a.csv", "evidence/CORP-WS05/C/dir4/a.csv", "evidence/CORP-WS06/only.csv",
             "analysis/notes.txt"] + [f"evidence/CORP-WS07/C/d{d}/f{f}.dat" for d in range(6) for f in range(8)])
EQ_HOSTS = ["CORP-FW01", "CORP-FW02", "CORP-WS02", "CORP-WS020", "CORP-WS04", "CORP-WS05", "CORP-WS06", "CORP-WS07"]
EQ_CASES = [
    ("CORP-FW02 holds no connection to {}.", ["evidence/CORP-FW02/conn.csv"]),
    ("CORP-WS02 shows no logon from {}.", ["evidence/CORP-WS02/logons.csv"]),
    ("CORP-WS02 shows no logon from {}.", ["evidence/CORP-WS02/logons.csv", "evidence/CORP-WS02/netconn.csv"]),
    ("CORP-WS02 logons.csv shows no logon from {}.", ["evidence/CORP-WS02/logons.csv"]),
    ("logons.csv shows no logon from {}.", ["evidence/CORP-WS02/logons.csv"]),
    ("CORP-WS020 shows no logon from {}.", ["evidence/CORP-WS020/logons.csv"]),
    ("CORP-WS03 shows no logon from {}.", []),
    ("CORP-WS03 shows no logon from {}.", ["evidence/corpws03/security.csv"]),
    ("CORP-WS04 shows no logon from {}.", ["evidence/CORP-WS04/logons.csv"]),
    ("CORP-WS04 shows no logon from {}.", ["evidence/CORP-WS04/logons.csv", "exports/ws04_security.csv"]),
    ("No file under dir4 or dir5 of CORP-WS05 holds {}.", ["evidence/CORP-WS05/C/dir5/a.csv"]),
    ("No file under dir5 of CORP-WS05 holds {}.", ["evidence/CORP-WS05/C/dir5/a.csv"]),
    ("CORP-FW01 and CORP-FW02 hold no connection to {}.", ["evidence/CORP-FW02/conn.csv"]),
    ("CORP-WS07 holds no trace of {}.", ["evidence/CORP-WS07/C/d0/f0.dat"]),
    ("CORP-WS07 f0.dat under d0 holds no trace of {}.", ["evidence/CORP-WS07/C/d0/f0.dat"]),
    ("No host connected to {}.", ["evidence/CORP-FW02/conn.csv"]),
    ("evidence/CORP-WS02/logons.csv holds no logon from {}.", ["evidence/CORP-WS02/logons.csv"]),
    ("CORP-WS06 only.csv holds no {}.", ["evidence/CORP-WS06/only.csv"]),
]


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "CASE-B"
    _tree(root, EQ_FILES, [(h, f"evidence/{h}") for h in EQ_HOSTS]
          + [("CORP-WS02", "evidence/img"), ("CORP-WS03", "evidence/corpws03")])
    return root


@pytest.mark.parametrize("sentence, read", EQ_CASES)
def test_the_lazy_index_decides_as_attributing_every_file(tree, sentence, read):
    s, files = [sentence.format(V)], [str(tree / r) for r in read]
    assert bool(D._unscoped(s, files, tree)) == bool(_full(s, files, tree))


def test_a_linked_unread_image_of_the_host_keeps_it_owed(tree):
    r = D._unscoped([f"CORP-WS02 shows no logon from {V}."],
                    [str(tree / "evidence/CORP-WS02/logons.csv"), str(tree / "evidence/CORP-WS02/netconn.csv")], tree)
    assert r                                               # evidence/img/disk7.e01 is CORP-WS02's, unread


def test_a_host_only_sentence_reads_the_exact_forms_of_its_own_host_only(tmp_path):
    root = tmp_path / "CASE-L"
    hosts = [f"CORP-WS{h:02d}" for h in range(30)]
    _tree(root, [f"evidence/{h}/C/dir{d}/file{f}.dat" for h in hosts for d in range(3) for f in range(5)]
          + [FW02], [(h, f"evidence/{h}") for h in [*hosts, "CORP-FW02"]])
    before = D.STATS["exact"]
    assert D._unscoped([f"CORP-FW02 holds no connection to {V}."], [str(root / FW02)], root) == ""
    assert D._unscoped([f"CORP-FW02 holds no connection to {V} or 9f86d0818a4c."], [str(root / FW02)], root) == ""
    ix = D._MEMO[os.path.realpath(root)]
    assert D.STATS["exact"] - before == len(ix.forms) == 0


def test_evidence_attached_by_link_carries_its_case_paths_host(tmp_path):
    store = tmp_path / "store" / "collection-a"
    store.mkdir(parents=True)
    (store / "logons.csv").write_text(ROW)
    root = tmp_path / "CASE-S"
    (root / "evidence").mkdir(parents=True)
    (root / "evidence" / "CORP-WS02").symlink_to(store, target_is_directory=True)
    _tree(root, [], [("CORP-WS02", "evidence/CORP-WS02")])
    s = [f"CORP-WS02 shows no logon from {V}."]
    assert D._unscoped(s, [str(store / "logons.csv")], root) == ""          # the read path given resolved
    assert D._unscoped(s, [str(root / "evidence/CORP-WS02/logons.csv")], root) == ""


def _walks(monkeypatch):
    import core.evidence_catalog as ec
    seen, real = [], ec.iter_case_files

    def counted(*a, **k):
        seen.append(a[1] if len(a) > 1 else k.get("subdirs"))
        return real(*a, **k)
    monkeypatch.setattr(ec, "iter_case_files", counted)
    return seen


def test_a_retry_makes_no_walk_and_an_atomic_save_rebuilds_nothing(tree, monkeypatch):
    s, files = [f"CORP-FW02 holds no connection to {V}."], [str(tree / "evidence/CORP-FW02/conn.csv")]
    D._unscoped(s, files, tree)
    seen = _walks(monkeypatch)
    D._unscoped(s, files, tree)
    trace = tree / "analysis" / "trace.json"
    trace.write_text("{}")
    D._unscoped(s, files, tree)                            # analysis/ gained a name: that part only
    assert seen == [("analysis",)]
    tmp = tree / "analysis" / "trace.json.tmp"
    tmp.write_text("{}")
    os.replace(tmp, trace)
    D._unscoped(s, files, tree)
    assert seen == [("analysis",)]


def test_a_file_added_to_the_host_rebuilds_and_keeps_it_owed(tree, monkeypatch):
    s, files = [f"CORP-FW02 holds no connection to {V}."], [str(tree / "evidence/CORP-FW02/conn.csv")]
    assert D._unscoped(s, files, tree) == ""
    seen = _walks(monkeypatch)
    (tree / "evidence/CORP-FW02/conn2.csv").write_text(ROW)
    assert D._unscoped(s, files, tree)
    assert seen == [("evidence",)]


def test_a_file_created_in_a_folder_that_held_none_rebuilds(tree):
    (tree / "evidence/CORP-FW02/sub").mkdir()
    s, files = [f"CORP-FW02 holds no connection to {V}."], [str(tree / "evidence/CORP-FW02/conn.csv")]
    assert D._unscoped(s, files, tree) == ""
    (tree / "evidence/CORP-FW02/sub/conn3.csv").write_text(ROW)
    assert D._unscoped(s, files, tree)


def test_a_changed_links_file_rebuilds_the_index(tree):
    s = [f"CORP-WS09 shows no connection to {V}."]
    files = [str(tree / "evidence/CORP-FW02/conn.csv")]
    assert D._unscoped(s, files, tree) == "names no read source"
    first = D.case_index(tree)
    links = json.loads((tree / ".atlas/evidence_links.json").read_text())
    links["entries"].append({"label": "CORP-WS09", "path": "evidence/CORP-WS09", "kind": "host"})
    (tree / ".atlas/evidence_links.json").write_text(json.dumps(links))
    assert D.case_index(tree) is not first
    assert D._unscoped(s, files, tree).startswith("names an unread source")


def test_a_cut_part_scopes_nothing(tree, monkeypatch):
    import core.evidence_catalog as ec
    monkeypatch.setattr(ec, "MAX_CASE_FILES", 5)
    assert D._unscoped([f"CORP-FW02 holds no connection to {V}."],
                       [str(tree / "evidence/CORP-FW02/conn.csv")], tree) == "the case walk was cut"


def test_the_memo_keeps_one_case(tree, tmp_path):
    other = tmp_path / "CASE-C"
    _tree(other, [FW02])
    D.case_index(tree)
    D.case_index(other)
    assert list(D._MEMO) == [os.path.realpath(other)]


def test_the_walk_lists_every_folder_it_entered(tree):
    from core.evidence_catalog import iter_case_files
    (tree / "evidence/empty").mkdir()
    dirs = []
    plain = list(iter_case_files(tree))
    assert list(iter_case_files(tree, dirs=dirs)) == plain
    entered = {os.path.relpath(d[0], tree) for d in dirs}
    assert {"evidence", "evidence/empty", "evidence/CORP-FW02", "analysis"} <= entered
    row = next(d for d in dirs if d[0].endswith("CORP-FW02"))
    assert row[2] == hash(frozenset(os.listdir(row[0]))) and row[1] == os.stat(row[0]).st_mtime_ns


def test_the_count_is_memoised_per_file_version(case, monkeypatch):
    import tools.tabular as T
    n, real = [], T.count_matches
    monkeypatch.setattr(T, "count_matches", lambda *a, **k: n.append(a) or real(*a, **k))
    cid = _grep(case)
    assert _lifted(case, LIFTED[0], [cid]) and _lifted(case, LIFTED[0], [cid])
    assert len(n) == 1
    (case / FW02).write_text(ROW + "2031-01-02T10:01:00,10.0.0.5,203.0.113.9,allow\n")
    assert not _lifted(case, LIFTED[0], [cid]) and len(n) == 2



def test_this_calls_own_evaluation_is_reused_only_while_current(case, cited):
    import core.execution_log as elog
    from tools.misc import _current_evaluation
    ev = f"call {cited[0]}: 0 rows"
    cid = elog.log.record_reason_call("reason_evaluate_finding", True, "VERDICT: UNCERTAIN", {}, inputs={
        "user_message": f"FINDING:\n{LIFTED[0]}\n\nSUPPORTING EVIDENCE:\n{ev}"}, input_call_ids=cited)
    own = {"auto": True, "verdict": "UNCERTAIN", "call_id": cid}
    assert _current_evaluation(elog.log, LIFTED[0], ev, cited, own) is own
    assert _current_evaluation(elog.log, LIFTED[0], ev + "\ncall 9: a new line", cited, own) is None
    assert _current_evaluation(elog.log, LIFTED[0], ev, [*cited, 99], own) is None
    failed = {"auto": True, "error": "evaluator down"}
    assert _current_evaluation(elog.log, LIFTED[0], ev, cited, failed) is failed


def test_a_denial_over_a_window_read_stays_owed(case):
    # Ceiling: a window read whose one cut is its window backs the sentence at
    # the universal gate (window_backs), but the lift counts the whole file.
    rel = "evidence/CORP-FW03/conn.csv"
    (case / rel).parent.mkdir(parents=True, exist_ok=True)
    (case / rel).write_text(ROW + "2031-01-03T10:00:00,10.0.0.5,203.0.113.9,allow\n", encoding="utf-8")
    pat = re.escape(V)
    cid = _call("table_table_grep", lambda: _fn(table_grep)(str(case / rel), pattern=pat, time_start="2031-01-02",
                                                         time_end="2031-01-02"),
                {"path": rel, "pattern": pat, "time_start": "2031-01-02", "time_end": "2031-01-02"})
    desc = "Between 2031-01-02 00:00:00 and 2031-01-02 23:59:59 CORP-FW03 shows no connection to 203.0.113.9."
    assert not _lifted(case, desc, [cid])

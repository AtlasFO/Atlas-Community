"""The frame a neutral brief takes from the evidence: a belief at CONFIRMED
with a supported evaluation and a value typed as the attacker's makes the
run an incident, through the one hook every graph write passes; the marker
is append-only within a run and dropped at a fresh start once no listed
belief qualifies. Invented fixtures only (CASE-A, CORP-WS01, jane.doe,
203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json
import os

import pytest

from core import claim_graph as cg
from core import indicators as I

BRIEF = "# Case\n\n## Case Metadata\n\n| Field | Value |\n|---|---|\n| **Case ID** | CASE-A |\n"
VICTIM = "| **System owner** | victim organisation |\n"
SUBJECT = '| **Subject** | "Jane Doe" |\n'
EXAM = "| **Engagement** | examination |\n"
HOST = "CORP-WS01"
OUTSIDE = {"type": "ip", "value": "203.0.113.7", "side": "attacker"}
EVENT = ("Service UpdaterSvc (SHA1 5d41402abc4b2a76b9719d911017c592aa11bb22) was "
         "installed on CORP-WS01 at 2031-02-04 12:06:28 UTC")


def _case(tmp_path, rows: str = "") -> str:
    root = tmp_path / "CASE-A"
    (root / ".atlas").mkdir(parents=True)
    (root / "CASE.md").write_text(BRIEF + rows, encoding="utf-8")
    return str(root)


def _record(case, statement="tool.exe on CORP-WS01 called 203.0.113.7.", tier="CONFIRMED",
            rows=(OUTSIDE,), stamp=41, call=5, **kw) -> str:
    out = cg.upsert_claim_from_finding(
        case, statement=statement, confidence=tier, host=HOST, finding_call_id=call,
        indicators=[dict(r) for r in rows] or None, evaluate_call_id=stamp, **kw)
    assert out["success"], out
    return out["claim_id"]


def _marker(case):
    path = os.path.join(case, I.FRAME_FILE)
    return json.loads(open(path, encoding="utf-8").read()) if os.path.isfile(path) else None


def _node(case, nid):
    return cg.load_graph(case)["nodes"][nid]


# ── the frame and the rule ───────────────────────────────────────────────────

def test_the_marker_is_read_under_a_neutral_brief_only(tmp_path):
    marker = json.dumps({"frame": "incident", "basis": "evidence", "claims": ["C0001"]})
    for name, rows, expected in (("n", "", "incident"), ("v", VICTIM, "incident"), ("s", SUBJECT, "subject")):
        case = _case(tmp_path / name, rows)
        before = I.frame_for(case)
        open(os.path.join(case, I.FRAME_FILE), "w", encoding="utf-8").write(marker)
        assert I.frame_for(case) == expected
        assert before == ("neutral" if not rows else expected)
        # Only the neutral brief's incident rests on the evidence.
        assert (I.evidence_frame_basis(case) is not None) is (not rows)


@pytest.mark.parametrize("text", ["{not json", "[]", '{"frame": "incident", "claims": []}',
                                  '{"frame": "neutral", "claims": ["C0001"]}'])
def test_an_unreadable_or_empty_marker_is_none(tmp_path, text):
    case = _case(tmp_path)
    open(os.path.join(case, I.FRAME_FILE), "w", encoding="utf-8").write(text)
    assert I.frame_for(case) == "neutral" and I.evidence_frame_basis(case) is None


BASIS = {"id": "C0001", "kind": "claim", "status": "new", "confidence": "CONFIRMED",
         "evaluate_call_id": 41, "indicators": [dict(OUTSIDE)]}


@pytest.mark.parametrize("change, expected", [
    ({}, True),
    ({"status": "updated"}, True),
    ({"kind": "conclusion"}, True),
    # The side stated where no side was taken counts as the side.
    ({"indicators": [{"type": "host", "value": HOST, "side": "undetermined", "stated_side": "attacker"}]}, True),
    ({"confidence": "LIKELY"}, False),
    ({"evaluate_call_id": None}, False),
    ({"indicators": [{"type": "host", "value": HOST, "side": "victim"}]}, False),
    ({"indicators": []}, False),
    ({"status": "superseded"}, False),
    ({"status": "withdrawn"}, False),
    ({"status": "needs_review"}, False),
    ({"kind": "observation"}, False),
])
def test_the_rule_with_each_condition_negated_once(change, expected):
    assert I.evidence_frame_qualifies({**BASIS, **change}) is expected
    assert I.evidence_frame_qualifies(None) is False


def test_a_row_keeps_the_stated_side_where_no_side_is_taken(tmp_path):
    """Typed attacker on an asset the brief lists: no side under a neutral
    brief, with the statement kept; the same rule sides it the victim's,
    used by the attacker, once the frame is an incident."""
    hit = {"host": HOST, "value": HOST}
    row = {"type": "account", "value": "jane.doe", "side": "attacker"}
    assert I.reside(row, "neutral", hit, set) is True
    assert (row["side"], row["stated_side"]) == (I.UNDETERMINED, "attacker")
    assert "no owner is named" in row["note"] and "compromised" not in row
    assert I.use_for("neutral", row["side"], "account", "jane.doe") == ["review"]
    I.reside(row, "incident", hit, set)
    assert (row["side"], row["compromised"]) == ("victim", True)
    assert I.use_for("incident", "victim", "account", "jane.doe", compromised=True) == ["scope", "contain", "hunt"]
    # A row with no stated attacker side is left as stated.
    plain = {"type": "host", "value": HOST, "side": "victim"}
    assert I.reside(plain, "incident", hit, set) is False and plain["side"] == "victim"


# ── the hook: every graph write ──────────────────────────────────────────────

@pytest.mark.parametrize("rows, switched", [("", True), (VICTIM, False), (SUBJECT, False)])
def test_the_hook_writes_under_a_neutral_brief_only(tmp_path, rows, switched):
    case = _case(tmp_path, rows)
    before = I.frame_for(case)
    cid = _record(case)
    assert _node(case, cid)["evaluate_call_id"] == 41
    if switched:
        marker = _marker(case)
        assert (marker["frame"], marker["basis"], marker["claims"]) == ("incident", "evidence", [cid])
        assert marker["evaluations"] == {cid: 41}
        assert (before, I.frame_for(case)) == ("neutral", "incident")
    else:
        assert _marker(case) is None and I.frame_for(case) == before
    assert not [f for f in os.listdir(os.path.join(case, ".atlas")) if f.endswith(".tmp")]


def test_a_confirmed_re_record_merging_into_the_rows_switches(tmp_path):
    case = _case(tmp_path)
    a = _record(case, EVENT + ", probably the start of lateral movement.", "LIKELY", stamp=0, call=1)
    assert _marker(case) is None
    b = _record(case, EVENT + ".", "CONFIRMED", rows=(), stamp=52, call=2)
    assert a == b and _marker(case)["claims"] == [a] and _marker(case)["evaluations"] == {a: 52}


def test_rows_added_to_a_confirmed_claim_switch(tmp_path):
    case = _case(tmp_path)
    cid = _record(case, rows=({"type": "host", "value": HOST, "side": "victim"},))
    assert _marker(case) is None
    assert cg.set_claim_indicators(case, cid, [dict(OUTSIDE)])["success"]
    assert _marker(case)["claims"] == [cid]


def test_a_supersession_carrying_an_attacker_row_into_a_confirmed_successor_switches(tmp_path):
    case = _case(tmp_path)
    old = _record(case, "tool.exe on CORP-WS01 may have called 203.0.113.7.", "LIKELY", stamp=0, call=1)
    new = _record(case, "tool.exe on CORP-WS01 opened a session to an outside address.", "CONFIRMED",
                  rows=(), stamp=52, call=2, fresh=True)
    assert old != new and _marker(case) is None
    assert cg.supersede(case, old, new, reason="sharper statement")["success"]
    assert _marker(case)["claims"] == [new]


@pytest.mark.parametrize("tier, stamp", [
    ("LIKELY", 41),        # a review below CONFIRMED stamps any verdict, a CHALLENGED one too
    ("LIKELY", 0),         # a CONFIRMED request lowered on the way
    ("SUSPECTED", 41),
    ("CONFIRMED", 0),      # no evaluation behind the tier
])
def test_a_belief_without_a_supported_evaluation_at_confirmed_does_not_switch(tmp_path, tier, stamp):
    case = _case(tmp_path)
    cid = _record(case, tier=tier, stamp=stamp)
    assert "evaluate_call_id" not in _node(case, cid)
    assert _marker(case) is None and I.frame_for(case) == "neutral"


def test_a_weaker_twin_keeps_the_stamp_and_a_lowering_re_record_drops_it(tmp_path):
    case = _case(tmp_path)
    a = _record(case, EVENT + ".", "CONFIRMED", stamp=41, call=1)
    b = _record(case, EVENT + ", a remote execution service.", "LIKELY", rows=(), stamp=0, call=2)
    assert a == b and _node(case, a)["confidence"] == "CONFIRMED" and _node(case, a)["evaluate_call_id"] == 41
    # The same statement recorded lower: the tier and its evaluation go together.
    _record(case, EVENT + ".", "LIKELY", rows=(), stamp=0, call=3)
    node = _node(case, a)
    assert node["confidence"] == "LIKELY" and "evaluate_call_id" not in node


def test_the_marker_is_append_only_within_a_run(tmp_path):
    case = _case(tmp_path)
    first = _record(case, call=1)
    second = _record(case, "A second tool on CORP-WS01 called 203.0.113.9.", call=2, stamp=52, fresh=True,
                     rows=({"type": "ip", "value": "203.0.113.9", "side": "attacker"},))
    assert _marker(case)["claims"] == [first, second]
    assert cg.supersede(case, first, "", reason="withdrawn: the cited rows show another host")["success"]
    marker = _marker(case)
    assert marker["claims"] == [first, second] and I.frame_for(case) == "incident"
    basis = I.evidence_frame_basis(case)
    assert basis["node_ids"] == [first, second] and basis["standing_ids"] == [second]


def test_a_save_with_no_new_basis_leaves_the_marker_untouched(tmp_path):
    case = _case(tmp_path)
    cid = _record(case)
    path = os.path.join(case, I.FRAME_FILE)
    os.utime(path, (1, 1))
    cg.save_graph(case, cg.load_graph(case))
    assert cg.set_claim_indicators(case, cid, [{"type": "host", "value": HOST, "side": "victim"}])["success"]
    assert os.path.getmtime(path) == 1


def test_the_graph_is_written_when_the_hook_raises(tmp_path, monkeypatch):
    case = _case(tmp_path)

    def boom(*_a, **_k):
        raise RuntimeError("marker store unavailable")
    monkeypatch.setattr(I, "note_evidence_frame", boom)
    cid = _record(case)
    assert _node(case, cid)["confidence"] == "CONFIRMED" and _marker(case) is None


# ── conclusions ──────────────────────────────────────────────────────────────

def test_a_promoted_conclusion_carries_the_evaluation_and_can_stand_as_the_basis(tmp_path):
    """Through the door and through the plain promotion: a CONFIRMED
    conclusion of a CONFIRMED claim carries the claim's evaluation, so the
    conclusion a belief is superseded into still establishes the frame."""
    from core.conclusion_door import promote
    case = _case(tmp_path)
    plain = _record(case, "tool.exe on CORP-WS01 opened a session to an outside address.",
                    rows=(), stamp=52, call=1)
    door = promote(case, basis_ids=plain, confidence="CONFIRMED")
    assert door["success"] and door["confidence"] == "CONFIRMED", door
    legacy = cg.promote_conclusion(case, plain)
    for nid in (door["node_id"], legacy["node_id"]):
        assert _node(case, nid)["evaluate_call_id"] == 52
    assert _marker(case) is None
    # A lower conclusion of the same claim carries none.
    low = cg.promote_conclusion(case, plain, confidence="LIKELY")
    assert "evaluate_call_id" not in _node(case, low["node_id"])
    # The rows of a superseded belief move onto the conclusion: it qualifies.
    old = _record(case, "tool.exe on CORP-WS01 may have called 203.0.113.7.", "LIKELY", stamp=0, call=2, fresh=True)
    assert cg.supersede(case, old, legacy["node_id"], reason="stated by the conclusion")["success"]
    assert _marker(case)["claims"] == [legacy["node_id"]]
    assert I.evidence_frame_qualifies(_node(case, legacy["node_id"]))
    # Rows typed on a promoted conclusion qualify it too.
    assert cg.set_claim_indicators(case, door["node_id"], [dict(OUTSIDE)])["success"]
    assert _marker(case)["claims"] == [legacy["node_id"], door["node_id"]]


# ── the start that is not a resume ───────────────────────────────────────────

def test_the_start_drops_a_marker_no_listed_belief_supports(tmp_path):
    case = _case(tmp_path)
    cid = _record(case)
    assert I.drop_lapsed_evidence_frame(case) is False and I.frame_for(case) == "incident"
    assert cg.supersede(case, cid, "", reason="withdrawn: the cited rows show another host")["success"]
    # Within the run the frame holds; the start returns to the brief's.
    assert I.frame_for(case) == "incident"
    assert I.drop_lapsed_evidence_frame(case) is True
    assert _marker(case) is None and I.frame_for(case) == "neutral"
    assert I.drop_lapsed_evidence_frame(case) is False


def test_an_invalidated_basis_reads_as_lapsed(tmp_path):
    """A belief under review (a cited dependency invalidated) is no basis:
    not standing in the frame line, and not kept by the start."""
    from core.ioc_catalog import build_catalog, frame_line_key
    case = _case(tmp_path)
    cid = _record(case)
    graph = cg.load_graph(case)
    graph["nodes"][cid]["status"] = "needs_review"
    cg.save_graph(case, graph)
    cat = build_catalog(case)
    assert cat["frame"] == "incident" and cat["frame_basis"]["standing"] == []
    assert frame_line_key(cat) == "ind_frame_evidence_lapsed"
    assert I.drop_lapsed_evidence_frame(case) is True


# ── the prompt block ─────────────────────────────────────────────────────────

def test_the_prompt_block_names_the_basis_and_no_owner(tmp_path):
    from core.case_config import NEUTRAL_OWNER_BLOCK, engagement_prompt_note
    case = _case(tmp_path)
    assert engagement_prompt_note(case) == NEUTRAL_OWNER_BLOCK
    assert NEUTRAL_OWNER_BLOCK.startswith("# SYSTEM OWNER: NOT NAMED\nThe brief names no system owner. Assume no side")
    cid = _record(case)
    note = engagement_prompt_note(case)
    assert note.startswith("# SYSTEM OWNER: NOT NAMED, INCIDENT ESTABLISHED BY THE EVIDENCE\n")
    assert f"(basis: {cid}, CONFIRMED with a supported evaluation" in note
    assert "containment, eradication, recovery and hardening steps" in note
    assert "Name no owner, organisation or person the brief does not name" in note
    assert "never a containment" not in note and "ENGAGEMENT: EXAMINATION" not in note


def test_an_examination_keeps_its_note_after_the_evidence_block(tmp_path):
    from core.case_config import engagement_prompt_note
    case = _case(tmp_path, EXAM)
    _record(case)
    head, _, tail = engagement_prompt_note(case).partition("\n\n")
    assert head.startswith("# SYSTEM OWNER: NOT NAMED, INCIDENT ESTABLISHED BY THE EVIDENCE")
    assert tail.startswith("# ENGAGEMENT: EXAMINATION AFTER THE FACT\n")


def test_a_resumed_prompt_carries_the_evidence_block(tmp_path):
    from agent.prompts import build_system_prompt
    case = _case(tmp_path)
    _record(case)
    from pathlib import Path
    prompt = build_system_prompt(case_dir=Path(case))
    assert "# SYSTEM OWNER: NOT NAMED, INCIDENT ESTABLISHED BY THE EVIDENCE" in prompt
    assert "There is no owner to remediate for" not in prompt


# ── the catalogue, the report line and the plan note ─────────────────────────

def test_the_frame_line_names_the_standing_beliefs_by_their_finding_reference(tmp_path):
    from core.finding_index import f_id_for
    from core.ioc_catalog import build_catalog, frame_line, frame_line_key, render_markdown
    from core.report_i18n import t
    case = _case(tmp_path)
    first = _record(case, call=1)
    second = _record(case, "A second tool on CORP-WS01 called 203.0.113.9.", call=2, stamp=52, fresh=True,
                     rows=({"type": "ip", "value": "203.0.113.9", "side": "attacker"},))
    refs = [f_id_for(case, first), f_id_for(case, second)]
    assert all(refs)
    cat = build_catalog(case)
    assert cat["frame_basis"] == {"claims": refs, "standing": refs,
                                  "node_ids": [first, second], "standing_ids": [first, second]}
    assert frame_line_key(cat) == "ind_frame_evidence"
    for lang in ("en", "de"):
        line = frame_line(cat, lang)
        assert line == t("ind_frame_evidence", lang).replace("{claims}", ", ".join(refs))
        assert first not in line and "{" not in line
    assert frame_line(cat) in render_markdown(cat, case_id="CASE-A")
    # One belief withdrawn: the line names the one that stands.
    assert cg.supersede(case, first, "", reason="withdrawn: the cited rows show another host")["success"]
    cat = build_catalog(case)
    assert cat["frame_basis"]["standing"] == [refs[1]] and f"basis: {refs[1]}," in frame_line(cat)
    # None stands: the lapsed line names every listed belief.
    assert cg.supersede(case, second, "", reason="withdrawn: the cited rows show another host")["success"]
    cat = build_catalog(case)
    assert frame_line_key(cat) == "ind_frame_evidence_lapsed"
    for lang in ("en", "de"):
        assert frame_line(cat, lang) == t("ind_frame_evidence_lapsed", lang).replace("{claims}", ", ".join(refs))
    assert "no longer stands" in render_markdown(cat, case_id="CASE-A")


def test_a_belief_without_a_finding_reference_is_named_by_its_node_id(tmp_path):
    case = _case(tmp_path)
    cid = _record(case)
    os.remove(os.path.join(case, ".atlas", "finding_index.json"))
    assert I.evidence_frame_basis(case)["claims"] == [cid]


def test_a_brief_frame_keeps_its_line_and_carries_no_basis(tmp_path):
    from core.ioc_catalog import _FRAME_LINES, build_catalog, frame_line, frame_line_key, render_markdown
    from core.report_i18n import t
    for name, rows, frame in (("n", "", "neutral"), ("v", VICTIM, "incident"), ("s", SUBJECT, "subject")):
        case = _case(tmp_path / name, rows)
        _record(case, tier="LIKELY", stamp=0)
        cat = build_catalog(case)
        assert cat["frame"] == frame and "frame_basis" not in cat
        assert frame_line_key(cat) == f"ind_frame_{frame}" and frame_line(cat, "de") == t(f"ind_frame_{frame}", "de")
        assert _FRAME_LINES[frame] in render_markdown(cat, case_id="CASE-A")


def test_a_row_typed_before_the_switch_is_the_victims_after_it(tmp_path):
    """An account on a host of the case, typed attacker while no owner was
    named: undetermined then, and scoped and contained as the owner's
    compromised account once the evidence switched the frame."""
    from core.ioc_catalog import build_catalog
    case = _case(tmp_path)
    # The row as the record-time check leaves it under a neutral brief.
    _record(case, "CORP-WS01 was used to stage the tool.", tier="LIKELY", stamp=0, call=1,
            rows=({"type": "host", "value": HOST, "side": "undetermined", "stated_side": "attacker",
                   "note": "stated attacker, matches an asset the brief lists"},))

    def host_row():
        cat = build_catalog(case)
        return next(r for key in ("iocs", "affected_assets", "review") for r in cat[key] if r["value"] == HOST)
    assert I.frame_for(case) == "neutral" and host_row()["side"] == "undetermined"
    _record(case, call=7, fresh=True)
    assert I.frame_for(case) == "incident"
    row = host_row()
    assert row["side"] == "victim" and "scope" in row["use"] and "hunt" in row["use"] and "block" not in row["use"]


def test_the_plan_note_of_the_evidence_frame(tmp_path):
    from core.recommendations import build_catalog, response_note_key
    from core.report_i18n import GLOSSARY
    case = _case(tmp_path, EXAM)
    assert response_note_key(build_catalog(case)) == "response_neutral_note"
    _record(case)
    cat = build_catalog(case)
    assert cat["frame"] == "incident" and cat["frame_basis"]["standing_ids"]
    assert response_note_key(cat) == "response_evidence_note"
    assert "names no system owner" in GLOSSARY["en"]["response_evidence_note"]
    assert "nennt keinen Eigentümer" in GLOSSARY["de"]["response_evidence_note"]
    # A brief that names the victim keeps its own note, marker or not.
    stated = _case(tmp_path / "v", VICTIM + EXAM)
    _record(stated)
    assert response_note_key(build_catalog(stated)) == "response_examination_note"


def test_the_report_states_the_evidence_frame(tmp_path):
    from core.report_assemble import assemble_client_report
    case = _case(tmp_path)
    _record(case)
    text = assemble_client_report(case, compose=False)
    assert "Frame: incident, established by the evidence (basis: F-" in text


def test_the_new_texts_name_no_case(tmp_path):
    """The texts the switch adds carry no host, account, address or date."""
    import re
    from core.case_config import _evidence_owner_block
    from core.report_i18n import GLOSSARY
    texts = [_evidence_owner_block({"node_ids": ["C0001"]})]
    texts += [GLOSSARY[lang][key] for lang in ("en", "de")
              for key in ("ind_frame_evidence", "ind_frame_evidence_lapsed", "response_evidence_note")]
    for text in texts:
        assert not re.search(r"\d{1,3}(?:\.\d{1,3}){3}|\b20\d\d\b|\\\\|@|\b[A-Z]{2,}-[A-Z]{2,}\d+\b", text), text


def test_the_new_texts_name_every_own_system_and_no_process():
    """The owner's systems are every own asset (core.own_assets: the
    evidence's systems and the brief's), so the block and the report lines
    name both; the lapsed line states what the report holds, not a rule of
    a later start."""
    from core.case_config import _evidence_owner_block
    from core.report_i18n import GLOSSARY
    assert "systems the case's evidence comes from and those the brief lists" in _evidence_owner_block({})
    for key in ("ind_frame_evidence", "response_evidence_note"):
        assert "the case's evidence comes from" in GLOSSARY["en"][key], key
        assert "aus denen die Beweise des Falls stammen" in GLOSSARY["de"][key], key
    for lang in ("en", "de"):
        lapsed = GLOSSARY[lang]["ind_frame_evidence_lapsed"]
        assert lapsed.endswith(("remain in this report.", "bleiben in diesem Bericht.")), lapsed

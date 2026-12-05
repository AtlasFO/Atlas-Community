"""The frontier's model-read texts in the words of the case's frame
(core.incident_window.frame_words): the map's summary, each kind's system
text, the item text's map header and the brief-conflict advice. The
incident frame keeps its text, pinned here as literals and digests; outside
it no text presumes an intrusion, states a missing start as a fact or
names an organisation. Invented fixtures only (CORP-WS01, CORP-WS02,
CORP-SRV01, jane.doe, svc_kit.exe, dates in 2031)."""
from __future__ import annotations

import hashlib

import pytest

from core import frontier_prompts as P
from core import incident_map as IM
from core.incident_window import frame_words
from tests.core.test_incident_map import _KIT, _anchor, _case, _claim, _sighted_kit, _trace

INCIDENT = "# Case: A\n\n**Case ID:** A\n**System owner:** victim\n"
SUBJECT = "# Case: A\n\n**Case ID:** A\n**Engagement:** examination\n**System owner:** suspect\n"
NEUTRAL = "# Case: A\n\n**Case ID:** A\n"

# The incident frame's text of the two fixture maps below, as literals: a
# change of the summary's incident wording has to change these lines.
FULL = (
    "estate start: 2031-03-10 00:00:00 (C0001)\n"
    "host CORP-WS01: first attacker event 2031-03-10 14:02:00 (v:1); start 2031-03-10 00:00:00 via row (C0001); "
    "inbound edge: open\n"
    "host CORP-WS02: first attacker event 2031-03-11 09:00:00 (v:2); start from the estate start "
    "2031-03-10 00:00:00; inbound edge: open\n"
    "host CORP-SRV01: no attacker event; start from the estate start 2031-03-10 00:00:00; inbound edge: open\n"
    "attacker file e:2 svc_kit.exe (hosts: CORP-SRV01, CORP-WS01)\n"
    "attacker file e:4 svc_kit.exe (hosts: CORP-WS02)\n"
    "event v:1 2031-03-10 14:02:00 CORP-WS01 other belief: attacker\n"
    "pending evidence item-1 on CORP-WS01: corp-ws01.raw")
NO_START = (
    "estate start: no anchor stated\n"
    "host CORP-WS02: first attacker event 2031-03-11 09:00:00 (v:1); no anchor stated; inbound edge: open\n"
    "host CORP-SRV01: no attacker event; no anchor stated; inbound edge: open\n"
    "host CORP-WS01: no attacker event; no anchor stated; inbound edge: open\n"
    "attacker file e:1 svc_kit.exe (hosts: CORP-WS02)\n"
    "attacker file e:2 svc_kit.exe (hosts: CORP-SRV01, CORP-WS01)\n"
    "event v:1 2031-03-11 09:00:00 CORP-WS02 other belief: attacker")
# sha256 of each kind's incident system text.
SYSTEM = {
    "host_pass": "a8271f2384d5e7615b015abad201bde2ddf6e8f235d327a6ec95d046c48df89c",
    "join_hit": "d489a7b4e8b8b9b43a45ad75e4bbf4b9d71d4618344191b0a1126d6984de0148",
    "view_row_opened": "8a188bc39ed8e2330ce166e588940e89bf6b5328560edb0192904b44df3ee1cd",
    "plan": "108d4ec037dd00d8bd7e643f9b74c87396aaa66bcfa9082270377e091af71b14",
    "followup": "a2c6c7fc94db2e515b7364e1bccfce3a8a7b5e36385a9d4fae1b1b2011660e5b",
    "synthesis": "1d119cd9fa71a2b52d77dea07190edd872611e567947a46b75ae0744a6907135",
}
_CONFLICT = ("The case brief, the user's own statement, calls e:1 benign, and a belief from the evidence labels it "
             "attacker. The brief is not evidence: never supersede a label the evidence holds to agree with the "
             "brief. ")
ADVICE = {
    "account": (
        "An account or host the brief names as the organisation's that the attacker used is labelled attacker with "
        "attacker_from at the attacker's first action with it: its earlier activity stays the organisation's, and "
        "the brief's label stays beside it as the user's statement. Record the attacker's actions with it as "
        "events."),
    "file": (
        "A file or address the brief names as the organisation's that the attacker used keeps the evidence's label "
        "where the attacker used it (on that host, in that action), and the brief's label stays beside it as the "
        "user's statement. Record the attacker's actions with it as events."),
}
# What the incident wording becomes outside the incident frame, phrase by phrase.
SWAPS = (("ties to the intrusion", "ties to an intrusion"), ("used by the attacker", "used by an attacker"),
         ("the organisation's", "the owner's"), ("incident map", "case map"))


def _briefed(tmp_path, brief):
    case = _case(tmp_path)
    (case / "CASE.md").write_text(brief, encoding="utf-8")
    return case


def _pending(case, host="CORP-WS01"):
    from core.coverage_ledger import save_ledger
    save_ledger(case, {"units": {}, "items": {"item-1": {"path": f"evidence/{host.lower()}.raw", "host": host,
                                                         "state": "pending"}}})


def _full_map(case):
    """An estate start that is CORP-WS01's own, an attacker event on a host
    with no start (CORP-WS02), a host that only holds an attacker value
    (CORP-SRV01), the focus host's event and one pending evidence item."""
    _anchor(case, "CORP-WS01", "2031-03-10 00:00:00")
    _claim(case, "svc_kit.exe ran on CORP-WS01 at 2031-03-10 14:02:00.", _KIT)
    _claim(case, "svc_kit.exe ran on CORP-WS02 at 2031-03-11 09:00:00.", _KIT[:1], host="CORP-WS02")
    _sighted_kit(case, "CORP-SRV01", "2031-03-12 10:00:00")
    _pending(case)
    return IM.open(case)


def _no_start_map(case):
    """An attacker event on CORP-WS02, the value seen on CORP-SRV01, no start stated anywhere."""
    _claim(case, "svc_kit.exe ran on CORP-WS02 at 2031-03-11 09:00:00.", _KIT[:1], host="CORP-WS02")
    _sighted_kit(case, "CORP-SRV01", "2031-03-12 10:00:00")
    return IM.open(case)


def _swapped(text):
    for old, new in SWAPS:
        text = text.replace(old, new)
    return text


# -- the map's summary ----------------------------------------------------------------------------

def test_the_incident_frame_keeps_the_summary(tmp_path):
    assert _full_map(_briefed(tmp_path / "a", INCIDENT)).summary({"host": "CORP-WS01"}) == FULL
    m = _no_start_map(_briefed(tmp_path / "b", INCIDENT))
    assert m.summary({"host": "CORP-WS02"}) == NO_START
    assert IM.open(_briefed(tmp_path / "c", INCIDENT)).summary() == "estate start: no anchor stated"


@pytest.mark.parametrize("brief", [NEUTRAL, SUBJECT])
def test_a_stated_start_reads_the_same_in_every_frame(tmp_path, brief):
    m = _full_map(_briefed(tmp_path, brief))
    assert m.summary({"host": "CORP-WS01"}) == FULL == m.summary({"host": "CORP-WS01"}, frame="incident")


@pytest.mark.parametrize("brief", [NEUTRAL, SUBJECT])
def test_outside_the_incident_frame_a_missing_start_is_no_line(tmp_path, brief):
    m = _no_start_map(_briefed(tmp_path, brief))
    text = m.summary({"host": "CORP-WS02"})
    assert "no anchor stated" not in text and "estate start" not in text
    lines = text.splitlines()
    # the host with an attacker event keeps its line, without a start clause
    assert lines[0] == "host CORP-WS02: first attacker event 2031-03-11 09:00:00 (v:1); inbound edge: open"
    # a host that only holds the value gets no host line; the value's line still names it
    assert [ln for ln in lines if ln.startswith("host ")] == lines[:1]
    assert "attacker file e:2 svc_kit.exe (hosts: CORP-SRV01, CORP-WS01)" in lines
    assert lines[-1] == "event v:1 2031-03-11 09:00:00 CORP-WS02 other belief: attacker"
    # the frame is the case's own unless one is passed
    assert m.summary({"host": "CORP-WS02"}, frame="incident") == NO_START


def test_an_account_start_keeps_the_hosts_without_one_in_view(tmp_path):
    """A stated start of any kind is attacker data in every frame: the hosts
    with attacker labels and no start are then named as such."""
    case = _briefed(tmp_path, NEUTRAL)
    _claim(case, "jane.doe was the attacker's from 2031-03-10 14:00:00.",
           [{"type": "account", "value": "jane.doe", "side": "victim", "attacker_from": "2031-03-10 14:00:00"}])
    text = _no_start_map(case).summary()
    assert "estate start" not in text
    assert "host CORP-SRV01: no attacker event; no anchor stated; inbound edge: open" in text.splitlines()


def test_a_map_with_no_attacker_data_states_nothing_outside_the_incident_frame(tmp_path, monkeypatch):
    case = _briefed(tmp_path / "n", NEUTRAL)
    _trace(case, monkeypatch)
    m = IM.open(case)
    item = {"call_id": 5, "origin": "plan", "why": "read the logons", "target": {"host": "CORP-WS01"}}
    assert m.summary() == "" and "MAP NOW" not in P.item_text(case, item, m)
    _pending(case)
    assert m.summary({"host": "CORP-WS01"}) == "pending evidence item-1 on CORP-WS01: corp-ws01.raw"
    text = P.item_text(case, item, m)
    assert "\nTHE CASE MAP NOW:\npending evidence item-1 on CORP-WS01: corp-ws01.raw" in text
    assert "estate start" not in text and "\nhost " not in text and "INCIDENT MAP" not in text
    victim = _briefed(tmp_path / "v", INCIDENT)
    _pending(victim)
    assert ("\nTHE INCIDENT MAP NOW:\nestate start: no anchor stated\npending evidence item-1 on CORP-WS01: "
            "corp-ws01.raw") in P.item_text(victim, item, IM.open(victim))


# -- the system texts -----------------------------------------------------------------------------

@pytest.mark.parametrize("kind", P.KINDS)
def test_the_incident_frame_keeps_each_kinds_system_text(kind):
    text = P.system_text(kind, "incident")
    assert hashlib.sha256(text.encode()).hexdigest() == SYSTEM[kind]
    with pytest.raises(TypeError):                # no default frame: a caller never given one gets no text
        P.system_text(kind)
    # every phrase the frame rewords is in the incident text as often as the wording holds it
    counts = [text.count(old) for old, _new in SWAPS]
    assert counts == [1, 1, 2, 1 if kind == "synthesis" else 0]


@pytest.mark.parametrize("kind", P.KINDS)
def test_outside_the_incident_frame_no_system_text_presumes_an_intrusion(kind):
    neutral = P.system_text(kind, "neutral")
    assert neutral == P.system_text(kind, "subject")
    for word in ("organisation", "the intrusion", "used by the attacker", "incident map"):
        assert word not in neutral
    assert neutral == _swapped(P.system_text(kind, "incident"))
    assert "the brief calls the owner's can still be used by an attacker" in neutral
    assert "attacker_from at the attacker's first action with it (its earlier activity stays the owner's)" in neutral


def test_one_word_table_serves_every_frame_but_the_incident():
    assert frame_words("neutral") is frame_words("subject") is not frame_words("incident")
    assert set(frame_words("neutral")) == set(frame_words("incident"))
    assert frame_words("incident")["owners"] == "the organisation's"
    assert frame_words("neutral")["owners"] == "the owner's"


@pytest.mark.parametrize("brief, frame, header", [(INCIDENT, "incident", "THE INCIDENT MAP NOW:"),
                                                  (NEUTRAL, "neutral", "THE CASE MAP NOW:"),
                                                  (SUBJECT, "subject", "THE CASE MAP NOW:")])
def test_an_items_texts_follow_the_briefs_frame(tmp_path, monkeypatch, brief, frame, header):
    case = _briefed(tmp_path, brief)
    _trace(case, monkeypatch)
    m = _full_map(case)
    plan = {"call_id": 7, "origin": "plan", "why": "read the logons", "target": {"host": "CORP-WS01"}}
    spec = P.item_spec(case, plan, m, readers="")
    assert spec.system == P.system_text("plan", frame)
    assert f"\n{header}\n{FULL}" in spec.user
    syn = P.item_spec(case, {"call_id": 8, "origin": "synthesis", "why": "s"}, m, readers="")
    assert syn.system == P.system_text("synthesis", frame)
    name = "incident map" if frame == "incident" else "case map"
    assert f"PURPOSE: the whole {name}: what cannot both hold, and what no item has read yet" in syn.user
    assert f"This item reads the whole {name} at once." in syn.system
    assert (frame == "incident") == ("incident map" in (syn.system + syn.user).lower())


# -- the brief-conflict advice --------------------------------------------------------------------

def _advice(case, kind):
    m = IM.open(case)
    eid = m.upsert_entity(kind, "jane.doe" if kind == "account" else "svc_kit.exe")
    return m.note_text({"kind": "label_conflict", "fields": {"ref": f"e:{eid}", "brief_label": "benign",
                                                            "labels": ["attacker", "benign"]}})


@pytest.mark.parametrize("kind", ["account", "file"])
def test_the_incident_frame_keeps_the_brief_conflict_advice(tmp_path, kind):
    assert _advice(_briefed(tmp_path, INCIDENT), kind) == _CONFLICT + ADVICE[kind]
    assert ADVICE[kind].count("the organisation's") == (2 if kind == "account" else 1)


@pytest.mark.parametrize("brief", [NEUTRAL, SUBJECT])
@pytest.mark.parametrize("kind", ["account", "file"])
def test_outside_the_incident_frame_the_advice_names_the_owner(tmp_path, brief, kind):
    note = _advice(_briefed(tmp_path, brief), kind)
    assert note == _CONFLICT + ADVICE[kind].replace("the organisation's", "the owner's")
    assert "organisation" not in note and "the brief names as the owner's that the attacker used" in note


def test_a_brief_that_names_the_attacker_gets_the_same_advice_in_every_frame(tmp_path):
    notes = set()
    for name, brief in (("i", INCIDENT), ("n", NEUTRAL)):
        m = IM.open(_briefed(tmp_path / name, brief))
        eid = m.upsert_entity("account", "jane.doe")
        notes.add(m.note_text({"kind": "label_conflict", "fields": {"ref": f"e:{eid}", "brief_label": "attacker",
                                                                   "labels": ["attacker", "benign"]}}))
    (note,) = notes
    assert note.endswith("Record what the evidence shows of it; the disagreement stays stated in the report.")


@pytest.mark.parametrize("brief, own", [(NEUTRAL, "the owner's"), (INCIDENT, "the organisation's")])
def test_a_recorded_findings_map_notes_carry_the_advice_in_the_cases_frame(tmp_path, brief, own):
    """The notes a record_finding result shows (incident_map.record_notes)."""
    case = _briefed(tmp_path, brief)
    m = IM.open(case)
    eid = m.upsert_entity("account", "jane.doe")
    m.label(f"e:{eid}", "benign", [], note="stated by the brief: jane.doe is the administrators' account.",
            claim_id=IM.BRIEF, _by=IM.BRIEF)
    IM.record_notes(case)
    _claim(case, "jane.doe logged on to CORP-WS01 from 203.0.113.7 at 2031-03-10 14:00:00.",
           [{"type": "account", "value": "jane.doe", "side": "attacker"}])
    (note,) = [n for n in IM.record_notes(case) if "the user's own statement" in n]
    assert f"the brief names as {own} that the attacker used" in note
    assert f"attacker_from at the attacker's first action with it: its earlier activity stays {own}" in note
    assert ("organisation" in note) == (own == "the organisation's")

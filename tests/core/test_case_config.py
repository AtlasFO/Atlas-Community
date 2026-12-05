"""The engagement type a case brief states: read from CASE.md in the
forms the template and a metadata table use, in English and German,
never from a comment, never across a line; absent, the case is an
incident, as every case was before the field existed; an unknown value
is reported, not guessed."""
from __future__ import annotations

import pytest

from core.case_config import (DEFAULT_ENGAGEMENT, engagement_field, engagement_status,
                              get_engagement, is_examination, parse_engagement,
                              unrecognized_engagement)


@pytest.mark.parametrize("text, expected", [
    ("**Engagement:** examination", "examination"),
    ("**Engagement:** incident-response", "incident-response"),
    ("| **Engagement** | examination |", "examination"),
    ("| **Engagement** | examination — seized devices examined after the fact |", "examination"),
    ("| Engagement | examination |", "examination"),
    ("engagement: post-mortem", "examination"),
    ("Engagement type: dead-box examination", "examination"),
    ("**Engagement:** *examination*", "examination"),
    ("**Engagement:** `incident-response`", "incident-response"),
    ("**Engagement:** live forensic examination", "examination"),
    ("**Engagement:** IR", "incident-response"),
    ("**Engagement:** live response", "incident-response"),
    ("**Engagement:** Untersuchung", "examination"),
    ("**Engagement:** nachträgliche Untersuchung", "examination"),
    ("**Engagement:** Vorfallsreaktion", "incident-response"),
    ("**Engagement:** examination of the seized laptop", "examination"),
])
def test_the_forms_and_words_a_brief_uses(text, expected):
    assert parse_engagement("# Case: X\n\n" + text + "\n\n## Investigation Requests\n") == expected


@pytest.mark.parametrize("text", [
    "Rules of engagement: examination only of the images provided.",
    "The engagement letter was signed on 2026-01-02.",
    "Engagement of external counsel was approved for the examination of the laptop.",
    "Engagement letter signed; the images arrived on 2026-01-02.",
    "",
])
def test_prose_about_engagements_is_not_the_field(text):
    assert not engagement_field(text)[0]


def test_a_prose_line_does_not_shadow_the_field():
    text = ("Engagement of external counsel was approved for the examination of the laptop.\n"
            "**Engagement:** incident-response\n")
    assert parse_engagement(text) == "incident-response"


def test_an_empty_field_does_not_swallow_the_next_line():
    present, raw, canonical = engagement_field(
        "**Engagement:**\nExamination requests are listed below.\n")
    assert present and raw == "" and canonical is None


def test_a_commented_out_line_is_not_read():
    text = "<!-- **Engagement:** examination -->\n**Engagement:** incident-response\n"
    assert parse_engagement(text) == "incident-response"


def test_an_unknown_value_is_reported_not_guessed(tmp_path):
    case = tmp_path / "CASE"
    case.mkdir()
    (case / "CASE.md").write_text("**Case ID:** CASE\n**Engagement:** examniation\n", encoding="utf-8")
    assert get_engagement(case) == DEFAULT_ENGAGEMENT
    warning = unrecognized_engagement(case)
    assert warning and "examniation" in warning and "incident-response" in warning
    status = engagement_status(case)
    assert status["stated"] and status["unrecognized"] and status["raw"] == "examniation"


def test_a_case_without_the_field_is_an_incident(tmp_path):
    case = tmp_path / "CASE"
    case.mkdir()
    assert get_engagement(case) == "incident-response" and not is_examination(case)
    (case / "CASE.md").write_text("**Case ID:** CASE\n", encoding="utf-8")
    assert get_engagement(case) == "incident-response"
    assert unrecognized_engagement(case) is None
    status = engagement_status(case)
    assert status["system_owner"]["value"] == "unknown"
    assert {k: v for k, v in status.items() if k != "system_owner"} == {
        "value": "incident-response", "stated": False, "raw": "", "unrecognized": False}


def test_claude_md_is_read_as_the_brief_too(tmp_path):
    case = tmp_path / "CASE"
    case.mkdir()
    (case / "CLAUDE.md").write_text("**Case ID:** CASE\n**Engagement:** examination\n", encoding="utf-8")
    assert is_examination(case)


class TestSystemOwner:
    """Whose system the evidence comes from is read from its own field: the
    first word decides, a possessive included; a bare "Owner:" line names
    the case owner and is not the field; absent or unrecognised, the owner
    is unknown and the report will state the assumption."""

    @pytest.mark.parametrize("text, expected", [
        ("**System owner:** victim", "victim"),
        ("**System owner:** victim organisation", "victim"),
        ("| **System owner** | suspect's own laptop |", "suspect"),
        ("| System owner | Suspect |", "suspect"),
        ("**Device owner:** suspect (seized)", "suspect"),
        ("**System owner:** unknown", "unknown"),
        ("**Systeminhaber:** Opfer (Unternehmen)", "victim"),
        ("**Geräteeigentümer:** Beschuldigter", "suspect"),
        ("**Geraeteeigentuemer:** Tatverdächtige", "suspect"),
        ("**System owner:** *victim*", "victim"),
        ("**System owner:** victims and suspects", "victim"),
    ])
    def test_the_forms_and_words_a_brief_uses(self, text, expected):
        from core.case_config import parse_system_owner
        assert parse_system_owner("# Case: X\n\n" + text + "\n") == expected

    def test_the_first_word_decides_when_both_classes_appear(self):
        from core.case_config import system_owner_field
        present, raw, canonical = system_owner_field(
            "**System owner:** the suspect's employer's laptop\n")
        assert present and canonical is None
        assert system_owner_field("**System owner:** suspect's employer's laptop\n")[2] == "suspect"

    def test_a_bare_owner_line_is_not_the_field(self):
        from core.case_config import system_owner_field
        assert not system_owner_field("**Owner:** suspect\n")[0]
        assert not system_owner_field("Owner: victim organisation\n")[0]

    def test_absent_or_unrecognised_is_unknown_and_reported(self, tmp_path):
        from core.case_config import (engagement_status, get_system_owner, is_suspect_device,
                                      unrecognized_system_owner)
        case = tmp_path / "CASE"
        case.mkdir()
        (case / "CASE.md").write_text("**Case ID:** CASE\n", encoding="utf-8")
        assert get_system_owner(case) == "unknown" and not is_suspect_device(case)
        assert unrecognized_system_owner(case) is None
        status = engagement_status(case)["system_owner"]
        assert status == {"value": "unknown", "stated": False, "raw": "", "unrecognized": False}
        (case / "CASE.md").write_text("**Case ID:** CASE\n**System owner:** the company\n",
                                      encoding="utf-8")
        assert get_system_owner(case) == "unknown"
        warning = unrecognized_system_owner(case)
        assert warning and "the company" in warning and "victim" in warning
        assert engagement_status(case)["system_owner"]["unrecognized"]
        (case / "CASE.md").write_text("**Case ID:** CASE\n**System owner:** suspect\n",
                                      encoding="utf-8")
        assert is_suspect_device(case) and unrecognized_system_owner(case) is None

    def test_the_prompt_note_follows_owner_and_engagement(self, tmp_path):
        from core.case_config import engagement_prompt_note
        case = tmp_path / "CASE"
        case.mkdir()
        (case / "CASE.md").write_text("**Case ID:** CASE\n**System owner:** victim\n",
                                      encoding="utf-8")
        assert engagement_prompt_note(case) == ""
        (case / "CASE.md").write_text(
            "**Case ID:** CASE\n**Engagement:** examination\n**System owner:** victim\n",
            encoding="utf-8")
        note = engagement_prompt_note(case)
        assert "owner's duties remain" in note and "assume" not in note
        (case / "CASE.md").write_text("**Case ID:** CASE\n**Engagement:** examination\n",
                                      encoding="utf-8")
        # No owner named: the neutral frame's note, whatever the engagement.
        note = engagement_prompt_note(case)
        assert "SYSTEM OWNER: NOT NAMED" in note and "Assume no side" in note
        assert "assume the owner is the victim" not in note
        (case / "CASE.md").write_text(
            "**Case ID:** CASE\n**Engagement:** examination\n**System owner:** suspect\n",
            encoding="utf-8")
        note = engagement_prompt_note(case)
        assert "person under investigation" in note and "seized running" not in note
        (case / "CASE.md").write_text("**Case ID:** CASE\n**System owner:** suspect\n",
                                      encoding="utf-8")
        # Not an examination, yet no live evidence entry: an image, so the
        # note states no seizure (the intake's rule for the seizure steps).
        assert "seized running" not in engagement_prompt_note(case)
        _live_entry(case)
        assert "seized running" in engagement_prompt_note(case)

    def test_the_examination_note_is_the_stated_victims_and_a_named_subject_gets_the_subject_note(self, tmp_path):
        """An examination's remediation template reaches the owner's own
        estate, so only a brief that states a victim owner gets it: what a
        finding still has to recover from a system is kept until secured.
        A brief that names a subject and no owner is the subject frame: its
        note assumes no victim and carries no remediation template. A bare
        brief gets the neutral frame's note."""
        from core.case_config import engagement_prompt_note
        case = tmp_path / "CASE"
        case.mkdir()
        (case / "CASE.md").write_text("**Case ID:** CASE\n**Engagement:** examination\n"
                                      "**Subject:** \"Jane Roe\" — an insider\n", encoding="utf-8")
        note = engagement_prompt_note(case)
        assert note == _SUBJECT_HEAD + _NO_OWNER_BODY + "\n"
        assert "assume" not in note and "owner's own live estate" not in note
        assert "system's operator" not in note and "legal-process request" in note
        (case / "CASE.md").write_text(
            "**Case ID:** CASE\n**Engagement:** examination\n**System owner:** victim\n", encoding="utf-8")
        note = engagement_prompt_note(case)
        assert "kept until that is done" in note and "system's operator" not in note
        (case / "CASE.md").write_text("**Case ID:** CASE\n**System owner:** victim\n", encoding="utf-8")
        assert engagement_prompt_note(case) == ""
        # A brief naming no owner and no subject is the neutral frame's.
        (case / "CASE.md").write_text("**Case ID:** CASE\n", encoding="utf-8")
        assert engagement_prompt_note(case).startswith("# SYSTEM OWNER: NOT NAMED")


def _live_entry(case):
    """A live evidence entry: the device arrived running, not as an image."""
    from core.evidence_links import empty_links, save_evidence_links
    (case / ".atlas").mkdir(exist_ok=True)
    links = empty_links("CASE")
    links["entries"].append({"label": "CORP-WS01", "kind": "live", "path": "", "host": "CORP-WS01"})
    save_evidence_links(case, links)


# The analyst prompt's frame notes, whole: the model reads every byte, so a
# note changes only where a test here changes with it.
_NEUTRAL_NOTE = (
    "# SYSTEM OWNER: NOT NAMED\n"
    "The brief names no system owner. Assume no side: record what the "
    "evidence shows, and type a value's side (attacker, victim) only "
    "where the finding's cited output shows it. There is no owner to "
    "remediate for: a recommendation is an investigative next step, a "
    "preservation or legal-process request for a named account or "
    "provider, or an escalation, never a containment, blocking, "
    "eradication or hardening step for an owner.\n")
_SUSPECT_HEAD = ("# SYSTEM OWNER: THE PERSON UNDER INVESTIGATION\n"
                 "The device or image belongs to the person under investigation. ")
_SUBJECT_HEAD = ("# SYSTEM OWNER: NOT NAMED, SUBJECT NAMED\n"
                 "The brief names the person under investigation and does not say "
                 "whose device this is: it is examined as that person's. ")
_NO_OWNER_BODY = (
    "Record no containment, isolation, blocking, eradication, recovery "
    "or hardening step as a recommendation: there is no owner to "
    "remediate. A recommendation, where one is warranted, is an "
    "investigative next step, a preservation or legal-process request "
    "for a named account or provider, notification of an identified "
    "third party, or an escalation of ongoing harm.")
_SEIZED = (" The device was seized running: preserving memory before "
           "power-off and isolating it from networks without powering it "
           "off are the first-hour steps that apply.")
_EXAMINATION_NOTE = (
    "# ENGAGEMENT: EXAMINATION AFTER THE FACT\n"
    "This case examines a device or image after the event, but the "
    "owner's systems are still in service and the owner's duties remain. "
    "Record the containment, eradication, recovery and hardening steps "
    "the findings warrant for the owner's own live estate (the named "
    "accounts to reset, the named persistence to remove, the named "
    "addresses to block), each applying only if the owner has not already "
    "taken it. What a finding names as still to be recovered, hashed or "
    "preserved from a system is kept until that is done: the step that "
    "removes it comes after the step that secures it. A mitigation from "
    "the ATT&CK table is a lesson for the owner (phase harden, urgency "
    "later), not a first-hour step.\n")
_EXAM, _VICTIM, _SUSPECT, _SUBJECT = ("**Engagement:** examination\n", "**System owner:** victim\n",
                                      "**System owner:** suspect\n", "**Subject:** Jane Doe\n")


class TestFrameNote:
    """The owner-keyed readers ask the frame (core.indicators.frame_for),
    never the owner row alone: a brief that names a subject and no owner
    is the subject frame at every one of them, and a stated victim stays
    an incident whoever else the brief names."""

    @staticmethod
    def _case(tmp_path, rows, live=False):
        case = tmp_path / "CASE"
        case.mkdir(parents=True)
        (case / "CASE.md").write_text("**Case ID:** CASE\n" + rows, encoding="utf-8")
        if live:
            _live_entry(case)
        return case

    @pytest.mark.parametrize("rows, live, expected", [
        (_EXAM + _VICTIM, False, _EXAMINATION_NOTE),
        (_VICTIM, False, ""),
        # A stated victim is an incident whatever else the brief names.
        (_EXAM + _VICTIM + _SUBJECT, False, _EXAMINATION_NOTE),
        (_VICTIM + _SUBJECT, True, ""),
        ("", False, _NEUTRAL_NOTE),
        (_EXAM, False, _NEUTRAL_NOTE),
        (_EXAM + _SUSPECT, False, _SUSPECT_HEAD + _NO_OWNER_BODY + "\n"),
        (_SUSPECT, True, _SUSPECT_HEAD + _NO_OWNER_BODY + _SEIZED + "\n"),
        # The seizure sentence needs a live evidence entry, not merely a
        # brief that states no examination; an examination never has it.
        (_SUSPECT, False, _SUSPECT_HEAD + _NO_OWNER_BODY + "\n"),
        (_EXAM + _SUBJECT, False, _SUBJECT_HEAD + _NO_OWNER_BODY + "\n"),
        (_SUBJECT, False, _SUBJECT_HEAD + _NO_OWNER_BODY + "\n"),
        (_SUBJECT, True, _SUBJECT_HEAD + _NO_OWNER_BODY + _SEIZED + "\n"),
        (_EXAM + _SUBJECT, True, _SUBJECT_HEAD + _NO_OWNER_BODY + "\n"),
        # An owner Atlas cannot read is no owner: the subject decides.
        ("**System owner:** the company\n" + _SUBJECT, False, _SUBJECT_HEAD + _NO_OWNER_BODY + "\n"),
    ])
    def test_each_frame_has_one_note_pinned_whole(self, tmp_path, rows, live, expected):
        from core.case_config import engagement_prompt_note
        note = engagement_prompt_note(self._case(tmp_path, rows, live))
        assert note == expected
        assert "assume the owner" not in note

    @pytest.mark.parametrize("rows, expected", [
        (_SUBJECT, True), (_EXAM + _SUBJECT, True), (_SUSPECT, True),
        (_VICTIM + _SUBJECT, False), ("", False), (_EXAM, False),
    ])
    def test_the_suspect_device_is_the_subject_frame(self, tmp_path, rows, expected):
        from core.case_config import is_suspect_device
        from core.indicators import frame_for
        case = self._case(tmp_path, rows)
        assert is_suspect_device(case) is expected
        assert (frame_for(case) == "subject") is expected
        assert is_suspect_device(None) is False

    def test_the_unread_owner_warning_says_what_the_frame_is(self, tmp_path):
        """An owner Atlas cannot read leaves the neutral frame, or the
        subject frame when the brief names a subject: the warning's tail
        says which, so it never contradicts the prompt's note."""
        from core.case_config import unrecognized_system_owner
        head = ("CASE.md states a system owner Atlas does not recognise: 'the company' "
                "(the first word must be one of: victim, suspect, unknown); the owner is treated as unknown")
        neutral = unrecognized_system_owner(self._case(tmp_path / "n", "**System owner:** the company\n"))
        assert neutral == head + ", so no victim or suspect side is assumed"
        subject = unrecognized_system_owner(
            self._case(tmp_path / "s", "**System owner:** the company\n" + _SUBJECT))
        assert subject == head + (" and the brief names a subject, so the device is examined as that "
                                  "person's: no remediation is recommended to its owner")


class TestSubjectField:
    META = "# Case\n\n## Case Metadata\n\n| Field | Value |\n|---|---|\n| **Engagement** | examination |\n"

    def test_the_metadata_table_and_the_template_line_name_the_subject(self):
        from core.case_config import subject_field, subject_identifiers
        brief = (self.META + "| **Subject** | \"Jane Roe\" — analyst, Acme Ltd |\n"
                 "| **Subject username** | `jroe` (profile on the PC) |\n| **Subject mail** | jane.roe@mail.example.org |\n"
                 "| **Subject sophistication** | some knowledge of forensics |\n\n## Scenario\n\nSubject: Payment advice\n")
        assert subject_field(brief) == (True, "\"Jane Roe\" — analyst, Acme Ltd")
        ids = subject_identifiers(brief)
        assert {"jane roe", "jroe", "jane.roe@mail.example.org"} <= ids
        assert "some knowledge of forensics" not in ids
        assert subject_field("**Case ID:** X\n**Subject:** J. Doe\n") == (True, "J. Doe")
        assert subject_field("**Case ID:** X\n**Beschuldigter:** J. Doe\n") == (True, "J. Doe")

    def test_a_pasted_mail_header_or_a_tabulated_lure_is_not_the_subject(self):
        from core.case_config import subject_field
        assert subject_field("# Case\n\nThe lure read:\n\nSubject: Payment advice\nFrom: x@example.org\n")[0] is False
        assert subject_field("# Case\n\n## Lure\n\n| Header | Text |\n|---|---|\n| Subject | Invoice overdue |\n")[0] is False
        assert subject_field(self.META)[0] is False

    def test_a_lure_table_with_a_field_value_header_is_not_case_metadata(self):
        from core.case_config import subject_field, subject_identifiers
        lure = ("# Case\n\n## The lure\n\n| Field | Value |\n|---|---|\n| From | billing@example.org |\n"
                "| Subject | Invoice overdue |\n")
        assert subject_field(lure)[0] is False
        # the brief's first table counts when it carries a case field, and only that table
        first = ("# Case\n\n| Field | Value |\n|---|---|\n| Case ID | X |\n| Subject | J. Doe |\n\n"
                 "## The lure\n\n| Field | Value |\n|---|---|\n| Subject | Invoice overdue |\n")
        assert subject_field(first) == (True, "J. Doe")
        # a metadata heading wins over an earlier table without a case field
        headed = ("# Case\n\n| Field | Value |\n|---|---|\n| From | x@example.org |\n| Subject | Invoice overdue |\n\n"
                  "## Case Metadata\n\n| Field | Value |\n|---|---|\n| Subject | J. Doe |\n")
        assert subject_field(headed) == (True, "J. Doe")
        # a backticked artefact beside the name is not an identifier
        ids = subject_identifiers(self.META + "| **Subject** | J. Doe |\n| **Subject account** | `jdoe` (bound via `irun.ini`, `C:\\Users\\jdoe`) |\n")
        assert "jdoe" in ids and "irun.ini" not in ids and not any("users" in i for i in ids)

    def test_the_german_labels_leave_out_the_data_subject(self):
        from core.case_config import subject_field
        assert subject_field("## Metadaten\n\n| Feld | Wert |\n|---|---|\n| Tatverdächtiger | J. Doe |\n") == (True, "J. Doe")
        assert subject_field("## Metadaten\n\n| Feld | Wert |\n|---|---|\n| Betroffene Person | J. Doe |\n")[0] is False


# -- the consent switch "Vision descriptions" (tools.images) --

@pytest.mark.parametrize("text, present, on", [
    ("| **Vision descriptions** | on |", True, True),
    ("**Vision descriptions:** yes", True, True),
    ("Vision descriptions: TRUE", True, True),
    ("Vision: enabled", True, True),
    ("Bildbeschreibungen: ja", True, True),
    ("Modell-Bildbeschreibungen: ein", True, True),
    ("Vision descriptions: off", True, False),
    ("Vision descriptions: no", True, False),
    ("Vision descriptions: on.", True, True),
    ("**Vision descriptions:** *yes*", True, True),
    ("Vision descriptions: on, after legal review", True, False),
    ("Vision descriptions: on hold until the client agrees", True, False),
    ("Vision descriptions: an open question", True, False),
    ("Vision descriptions: enable only after legal review", True, False),
    ("Vision descriptions: allowed? ask the client", True, False),
    ("Vision descriptions: an", True, False),
    ("Vision descriptions: maybe", True, False),
    ("Vision descriptions:", True, False),
    ("Vision descriptions: on\n\nVision descriptions: off", True, False),
    ("Vision descriptions: off\n\nVision descriptions: on", True, False),
    ("<!-- Vision descriptions: on -->", False, False),
    ("The vision descriptions the model gave were unclear.", False, False),
    ("", False, False),
])
def test_the_vision_switch_is_on_only_for_an_explicit_agreeing_row(text, present, on):
    from core.case_config import vision_field
    got = vision_field("# Case\n\n" + text + "\n\n## Investigation Requests\n")
    assert (got[0], got[2]) == (present, on)


def test_the_switch_is_read_from_the_brief_at_call_time_and_by_its_name(tmp_path):
    from core.case_config import case_switch, model_vision
    case = tmp_path / "CASE-A"
    case.mkdir()
    assert model_vision(case) is False and model_vision(None) is False
    (case / "CASE.md").write_text("# Case\n\n| Vision descriptions | on |\n", encoding="utf-8")
    assert model_vision(case) is True and case_switch(case, "model_vision") is True
    (case / "CASE.md").write_text("# Case\n\n| Vision descriptions | off |\n", encoding="utf-8")
    assert model_vision(case) is False and case_switch(case, "model_vision") is False
    assert case_switch(case, "no_such_switch") is False

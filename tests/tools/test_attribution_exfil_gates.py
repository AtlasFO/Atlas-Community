"""Behaviour tests for the grounding gates that close two generic
reasoning-failure classes:

  principal_attribution_grounding — attributing an account's actions to a
    named person requires an authentication/session artifact, not assumption.
  exfil_channel_grounding — asserting data left the host over a channel
    requires a transfer artifact, not tool/folder presence.

These are synthetic (no scenario fixtures): the gates key on generic prose
patterns and inspect the evidence (supporting_evidence + linked/input_call_ids
entries), so a synthetic ctx exercises the real logic.
"""
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tools._gates import GateContext
from tools._gates import principal_attribution_grounding as pag
from tools._gates import named_actor_attribution_grounding as nag
from tools._gates import exfil_channel_grounding as ecg


@pytest.fixture(autouse=True)
def _session_vocabulary_path(monkeypatch):
    """These tests pin the session-vocabulary pass test, the path
    ATLAS_ATTRIBUTION_IDENTITY_ROWS off restores (the identity-row test:
    tests/tools/test_attribution_identity_rows.py)."""
    monkeypatch.setenv("ATLAS_ATTRIBUTION_IDENTITY_ROWS", "0")


def _ctx(description, *, tier="CONFIRMED", supporting_evidence="",
         linked_call_id=0, input_call_ids=None, by_call_id=None, by_type=None):
    return GateContext(
        description=description,
        confidence=tier.capitalize(),
        tier=tier,
        source="test",
        linked_call_id=linked_call_id,
        tested_hypothesis_id="",
        log=MagicMock(),
        idx=SimpleNamespace(by_call_id=by_call_id or {}, by_type=by_type or {}),
        window=[],
        input_call_ids=input_call_ids or [],
        supporting_evidence=supporting_evidence,
    )


# ── named_actor_attribution_grounding ────────────────────────────────────────

class TestNamedActorAttributionGrounding:
    """FIX 3a — closing the direct-naming dodge: a person named directly as the
    actor of the core act (no account token, no copula) still needs a session
    artifact."""

    def test_direct_name_core_act_without_session_refused(self):
        out = nag.check(_ctx("Dana exfiltrated the classified data"))
        assert out is not None
        assert out["gate"] == "named_actor_attribution_grounding"

    def test_the_subject_is_read_from_a_trace_whose_prose_came_as_lists(self):
        """A model may answer a prose field with a list or a mapping. The
        subject scan reads them as text instead of failing the claim."""
        by_type = {
            "dair_call": [{"inputs": {"case_context": {"brief": "Subject: Dana"}},
                           "investigation_focus": ["1. bound the claim", "2. move on"]}],
            "investigation_narration": [{"content": ["subject is Nora", "next"]}],
        }
        names = nag._case_subject_names(_ctx("x", by_type=by_type))
        assert names == {"Dana", "Nora"}

    def test_satisfied_by_cited_session(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("Security 4778 RDP session for Dana from 10.0.0.5")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert nag.check(_ctx('Dana exfiltrated the classified data', input_call_ids=[61], by_call_id=by_id)) is None
        assert nag.check(_ctx('Dana exfiltrated the classified data', supporting_evidence=marker)) is not None

    def test_satisfied_by_cited_ip_literal(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("RDP session from 203.0.113.249")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert nag.check(_ctx('Dana exfiltrated the classified data', input_call_ids=[61], by_call_id=by_id)) is None
        assert nag.check(_ctx('Dana exfiltrated the classified data', supporting_evidence=marker)) is not None

    def test_satisfied_by_session_in_lineage_entry(self):
        by_id = {61: {"cmd": "ez_evtxecmd Security.evtx",
                      "stdout_excerpt": "EventId 4624 logon type 10 source ip 10.0.0.7"}}
        ctx = _ctx("Mallory copied the classified research", input_call_ids=[61],
                   by_call_id=by_id)
        assert nag.check(ctx) is None

    def test_known_subject_named_generically_still_fires(self):
        # Actor name only resolvable via the trace subject, after the verb (so
        # not a prefix candidate) — the _case_subject_names path must catch it.
        by_type = {"dair_call": [
            {"inputs": {"case_context": "Subject Sam on host host-01"},
             "investigation_focus": ""}]}
        out = nag.check(_ctx(
            "The data was copied; the timeline places Sam at the host",
            by_type=by_type))
        assert out is not None
        assert out["gate"] == "named_actor_attribution_grounding"

    def test_account_plus_copula_defers_to_sibling(self):
        ctx = _ctx("account svc_x is operated by Dana who exfiltrated data")
        # Sibling owns the account+copula binding — this gate must not double-fire.
        assert nag.check(ctx) is None
        assert pag.check(ctx) is not None

    def test_no_core_act_does_not_fire(self):
        assert nag.check(_ctx("Dana logged into the workstation")) is None

    def test_suspected_tier_not_gated(self):
        assert nag.check(_ctx("Dana exfiltrated the data", tier="SUSPECTED")) is None

    def test_tool_name_not_human_no_fire(self):
        assert nag.check(_ctx("Dropbox.exe uploaded the archive")) is None

    def test_destination_after_verb_not_actor_no_fire(self):
        # 'China' is a destination after the verb, not an actor — excluded by
        # the subject-position (pre-verb) slice.
        assert nag.check(_ctx("Classified data was exfiltrated to China")) is None


# ── principal_attribution_grounding ──────────────────────────────────────────

class TestPrincipalAttributionGrounding:
    def test_account_to_person_without_session_refused(self):
        ctx = _ctx("Local admin account svc.backup01 is operated by Jane Doe")
        out = pag.check(ctx)
        assert out is not None
        assert out["gate"] == "principal_attribution_grounding"

    def test_satisfied_by_cited_session_marker(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("Security 4624 LogonType 10 SourceNetworkAddress 10.0.0.42 "
                "for svc.backup01 (ez.evtxecmd)")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert pag.check(_ctx('Local admin account svc.backup01 is operated by Jane Doe', input_call_ids=[61], by_call_id=by_id)) is None
        assert pag.check(_ctx('Local admin account svc.backup01 is operated by Jane Doe', supporting_evidence=marker)) is not None

    def test_satisfied_by_session_marker_in_lineage_entry(self):
        by_id = {50: {"cmd": "ez_evtxecmd Security.evtx",
                      "stdout_excerpt": "EventId 4624 logon type 3 source ip 192.168.1.9"}}
        ctx = _ctx(
            "account printer_svc belongs to Bob Smith",
            input_call_ids=[50], by_call_id=by_id,
        )
        assert pag.check(ctx) is None

    def test_satisfied_by_cited_ip_literal_evidence(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("RDP session from 203.0.113.249")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert pag.check(_ctx('account x_admin was used by Carol', input_call_ids=[61], by_call_id=by_id)) is None
        assert pag.check(_ctx('account x_admin was used by Carol', supporting_evidence=marker)) is not None

    def test_no_account_token_does_not_fire(self):
        # 'created by process' is an attribution copula but there is no
        # account/identity subject — must not fire.
        ctx = _ctx("temp.zip was created by process explorer.exe")
        assert pag.check(ctx) is None

    def test_suspected_tier_not_gated(self):
        ctx = _ctx("account svc.backup01 is operated by Jane Doe", tier="SUSPECTED")
        assert pag.check(ctx) is None

    def test_likely_tier_is_gated(self):
        ctx = _ctx("account svc.backup01 operated by Jane Doe", tier="LIKELY")
        out = pag.check(ctx)
        assert out is not None
        assert out["gate"] == "principal_attribution_grounding"


# ── exfil_channel_grounding ──────────────────────────────────────────────────

class TestExfilChannelGrounding:
    def test_presence_only_cloud_claim_refused(self):
        ctx = _ctx(
            "Classified data exfiltrated to cloud via Dropbox",
            supporting_evidence=(
                "archive present in the Dropbox sync folder with a "
                ":com.dropbox.attributes ADS"
            ),
        )
        out = ecg.check(ctx)
        assert out is not None
        assert out["gate"] == "exfil_channel_grounding"

    def test_satisfied_by_cited_ftp_transfer_log(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("transfers.log records 36864 bytes written to 203.0.113.249")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert ecg.check(_ctx('Data exfiltrated over FTP to the staging host', input_call_ids=[61], by_call_id=by_id)) is None
        assert ecg.check(_ctx('Data exfiltrated over FTP to the staging host', supporting_evidence=marker)) is not None

    def test_satisfied_by_cited_removable_volume_binding(self):
        """The marker in a cited call's rows grounds it; the same words only in
        supporting_evidence, the analyst's own text, do not."""
        marker = ("LNK shows the file resided on removable volume; MountedDevices binding present")
        by_id = {61: {"type": "tool_call", "cmd": "<py>:strings_read_text", "stdout_excerpt": marker}}
        assert ecg.check(_ctx('vacation.7z was copied to a USB removable drive for handoff', input_call_ids=[61], by_call_id=by_id)) is None
        assert ecg.check(_ctx('vacation.7z was copied to a USB removable drive for handoff', supporting_evidence=marker)) is not None

    def test_satisfied_by_usn_write_in_lineage(self):
        by_id = {77: {"cmd": "misc_usnparser_parse $J",
                      "stdout_excerpt": "USN rename + DataExtend of payload.bin on USBSTOR volume"}}
        ctx = _ctx("payload transferred to USB", input_call_ids=[77], by_call_id=by_id)
        assert ecg.check(ctx) is None

    def test_tool_execution_alone_refused(self):
        ctx = _ctx(
            "Research uploaded to cloud storage",
            supporting_evidence="Dropbox.exe present in Program Files; VeraCrypt executed",
        )
        out = ecg.check(ctx)
        assert out is not None
        assert out["gate"] == "exfil_channel_grounding"

    def test_no_channel_does_not_fire(self):
        ctx = _ctx("VeraCrypt executed to encrypt the staged archive")
        assert ecg.check(ctx) is None

    def test_no_egress_verb_does_not_fire(self):
        ctx = _ctx("A Dropbox client is installed on the host")
        assert ecg.check(ctx) is None

    def test_suspected_tier_not_gated(self):
        ctx = _ctx("data exfiltrated to cloud via Dropbox", tier="SUSPECTED",
                   supporting_evidence="file in sync folder")
        assert ecg.check(ctx) is None


class TestQuotedThingNames:
    """A quotation a thing-noun introduces names a job, a file or a field
    ("Blue Harbor" is a fabricated job title), not an accused person; a
    quoted person's name is still an accusation."""

    def test_a_quoted_job_title_before_the_act_is_not_a_person(self):
        desc = ('The sync job definition (job id 4f2a, "Blue Harbor") mapped the Desktop, '
                'and the planning files were uploaded to the bucket.')
        assert nag.check(_ctx(desc)) is None

    def test_a_by_phrase_naming_a_quoted_job_is_not_a_person(self):
        desc = 'The files were uploaded by Blue Harbor, the sync job "Blue Harbor", to the bucket.'
        assert nag.check(_ctx(desc)) is None

    def test_a_quoted_person_is_still_an_accusation(self):
        out = nag.check(_ctx('The user "Jane Roe" exfiltrated the classified data.'))
        assert out is not None and out["gate"] == "named_actor_attribution_grounding"

    def test_an_account_operated_by_a_quoted_job_binds_no_person(self):
        for quoted in ('"Nightly Sync"', "'Nightly Sync'"):
            desc = f"The account svc_backup is operated by the job {quoted}, which runs at 02:00."
            assert pag.check(_ctx(desc)) is None, quoted

    def test_a_single_quoted_job_title_is_not_a_person(self):
        desc = ("The sync job 'Blue Harbor' mapped the Desktop, and the planning files "
                "were uploaded to the bucket.")
        assert nag.check(_ctx(desc)) is None

    def test_a_quoted_name_after_a_people_noun_or_a_cue_is_still_an_accusation(self):
        """The words between a thing-noun and a quotation may not hold a
        noun for a person or an attribution cue: then the quotation names
        whom the finding accuses, not the thing."""
        for desc in (
                'The sync job ran, and the user "Jane Roe" exfiltrated the classified data.',
                "The sync job ran, and the user 'Jane Roe' exfiltrated the classified data.",
                'The task ran as "Jane Doe" and Jane Doe uploaded the planning files to the bucket.',
                'The scheduled task created by "Jane Doe" uploaded the planning files; '
                'Jane Doe staged them.',
                'The file of subject "Jane Doe" was uploaded by Jane Doe to the bucket.'):
            out = nag.check(_ctx(desc))
            assert out is not None and out["gate"] == "named_actor_attribution_grounding", desc
        for desc in (
                'The account svc_backup of the task owner "Jane Doe" is operated by Jane Doe.',
                'The account svc_backup is operated by the job created by "Jane Doe".',
                "The account svc_backup is operated by the job's owner 'Jane Doe'.",
                'The account svc_backup is operated by "Jane Doe".'):
            out = pag.check(_ctx(desc))
            assert out is not None and out["gate"] == "principal_attribution_grounding", desc

    def test_a_quoted_name_after_by_is_the_actor(self):
        for quoted in ('"Jane Doe"', "'Jane Doe'", "\u201cJane Doe\u201d"):
            desc = f"The planning files were uploaded by {quoted} to the bucket."
            out = nag.check(_ctx(desc))
            assert out is not None and out["gate"] == "named_actor_attribution_grounding", quoted

    def test_an_owners_folder_names_a_person_not_a_thing(self):
        """A profile, home or user folder is named after its owner: its
        quotation is no thing's label, also when a farther thing-noun
        stands before it."""
        descs = ['Jane Doe, whose profile folder "Jane Doe" holds the staged archive, uploaded the files.',
                 'Jane Doe uploaded the file from her profile folder "Jane Doe" to the bucket.',
                 'The file in the profile folder "Jane Doe" was staged; Jane Doe uploaded it.',
                 'The user\u2019s folder "Jane Doe" holds the archive that Jane Doe uploaded.',
                 'Jane Doe uploaded the file from her home directory "Jane Doe" to the bucket.',
                 'Jane Doe uploaded the file from her profile directory "Jane Doe" to the bucket.']
        descs += [f'The user whose {owner} folder "Jane Doe" holds the archive uploaded it.'
                  for owner in ("profile", "home", "user", "user's")]
        for desc in descs:
            out = nag.check(_ctx(desc))
            assert out is not None and out["gate"] == "named_actor_attribution_grounding", desc
        out = pag.check(_ctx('The account svc_backup of the profile folder "Jane Doe" is operated by Jane Doe.'))
        assert out is not None and out["gate"] == "principal_attribution_grounding"

    def test_a_things_quoted_name_stays_a_label(self):
        """The noun nearest a quotation governs it: a task, a job or a file
        inside an owner's folder keeps its label."""
        for desc in ('The task "Daily Upload" uploaded the archive daily.',
                     'The share "Finance Reports" held reports that were copied.',
                     'The folder "Project Falcon" was copied; project files were uploaded later.',
                     'The document "Jane Doe Resume" was copied; Jane reviewed it.',
                     'The user setting "Auto Upload" uploaded the files.',
                     'The directory "Project Falcon" was copied to the share.',
                     'The home folder holds the task "Daily Upload", which uploaded the archive.',
                     "The profile folder's sync job \"Blue Harbor\" uploaded the planning files to the bucket.",
                     'The user folder with the file "Finance Reports" was copied to the share.'):
            assert nag.check(_ctx(desc)) is None, desc
        for desc in ('The account svc_backup is used by the job "Blue Harbor"; Blue Harbor is the backup tool.',
                     "The account svc_backup of the profile folder's job \"Blue Harbor\" is operated by "
                     "Blue Harbor."):
            assert pag.check(_ctx(desc)) is None, desc

    def test_a_quoted_profile_path_names_its_owner(self):
        """A quoted path's segment under a profile root is its owner's
        directory, as in the bare path; the rest of the path stays a label."""
        for desc in ('Jane Doe uploaded the file "C:\\Users\\Jane Doe\\Documents\\Plan.docx" to the bucket.',
                     "Jane Doe uploaded the file 'C:\\Users\\Jane Doe\\Documents\\Plan.docx' to the bucket.",
                     'Jane Doe uploaded the file "/home/Jane Doe/plan.txt" to the bucket.',
                     'The files in "C:\\Users\\Jane Doe\\Documents" were uploaded by Jane Doe.'):
            out = nag.check(_ctx(desc))
            assert out is not None and out["gate"] == "named_actor_attribution_grounding", desc
        out = pag.check(_ctx('The account svc_backup of the folder "C:\\Users\\Jane Doe" is operated by Jane Doe.'))
        assert out is not None and out["gate"] == "principal_attribution_grounding"
        # A file titled with a person's name hides her (the stated ceiling).
        assert nag.check(_ctx('Jane Doe uploaded the file "C:\\Users\\jdoe\\Documents\\Jane Doe Plan.docx" '
                              'to the bucket.')) is None

    def test_a_thing_noun_appositive_labels_the_quotation(self):
        """'by "X", the scheduled task' says X is a thing; an appositive
        naming a person, a possessive or a role keeps X the actor."""
        for desc in ('The planning files were uploaded by "Nightly Sync", the scheduled task that runs up.exe.',
                     'The planning files were uploaded by "Cloud Backup", a scheduled task, to the bucket.',
                     'The planning files were uploaded by "Daily Upload" (scheduled task).',
                     'The planning files were uploaded by "Daily Upload" (a scheduled task).',
                     'The archive was uploaded by "Nightly Sync", the on-demand job.'):
            assert nag.check(_ctx(desc)) is None, desc
        assert pag.check(_ctx('The account svc_backup is operated by "Blue Harbor", the backup job.')) is None
        for desc in ('The planning files were uploaded by "Jane Doe", the file owner.',
                     'The planning files were uploaded by "Jane Doe", the share\'s owner.',
                     'The planning files were copied by "Jane Doe", the file server\'s admin, to the share.',
                     'The planning files were uploaded by "Jane Doe" (job owner).',
                     'The planning files were uploaded by "Jane Doe" (see the task file).',
                     'The planning files were uploaded by "Jane Doe", a contractor on the project.',
                     'The planning files were uploaded by "Jane Doe", the project lead.',
                     'The planning files were uploaded by "Jane Doe" to the bucket.',
                     'Jane Doe uploaded the "Jane Doe" folder to the bucket.',
                     'The archive was uploaded by "Jane Doe", the lead on projects.',
                     *(f'The archive was uploaded by "Jane Doe" ({tail}).' for tail in (
                         "from the share", "in the file", "on the share", "see the file", "per the task",
                         "via the share", "three files", "all files", "both files", "lead on project"))):
            out = nag.check(_ctx(desc))
            assert out is not None and out["gate"] == "named_actor_attribution_grounding", desc
        out = pag.check(_ctx('The account svc_backup is operated by "Jane Doe", the job owner.'))
        assert out is not None and out["gate"] == "principal_attribution_grounding"


# ── the cited call's retained output ─────────────────────────────────────────

_FTP_BANNER = "input: evidence/capture.log\nmatch (JIT): ^(USER|PASS|RETR|STOR|226)\n\nT 203.0.113.80:80 -> 10.0.0.5:1589 [A]\n"
_FTP_SPILL = _FTP_BANNER + ("  noise " * 40 + "\n") * 30 + (
    "T 10.0.0.5:1031 -> 203.0.113.40:21 [AP]\n  STOR report_2031.zip..\n"
    "T 203.0.113.40:21 -> 10.0.0.5:1031 [AP]\n  226 Transfer complete...\n")


class TestLineageReadsTheRetainedOutput:
    def _cited(self, tmp_path, spill_text):
        spill = tmp_path / "ngrep.stdout"
        spill.write_text(spill_text)
        entry = {"call_id": 65, "type": "tool_call", "success": True,
                 "cmd": "ngrep -q -I evidence/capture.log -i ^(USER|PASS|RETR|STOR|226) tcp",
                 "stdout_excerpt": _FTP_BANNER, "stdout_file": str(spill)}
        return _ctx("jane.doe uploaded report_2031.zip over FTP to 203.0.113.40 (exfiltrated)", tier="LIKELY",
                    linked_call_id=65, input_call_ids=[65], by_call_id={65: entry})

    def test_a_transfer_past_the_excerpt_satisfies_the_exfil_gate(self, tmp_path):
        assert ecg.check(self._cited(tmp_path, _FTP_SPILL)) is None

    def test_the_banner_and_the_pattern_echo_alone_still_refuse(self, tmp_path):
        out = ecg.check(self._cited(tmp_path, _FTP_BANNER + ("  noise " * 40 + "\n") * 30))
        assert out is not None and out["gate"] == "exfil_channel_grounding"

    def test_the_text_is_worked_out_once_per_record(self, tmp_path, monkeypatch):
        from tools._gates import _match
        ctx = self._cited(tmp_path, _FTP_SPILL)
        calls = []
        real = _match._spilled_rows
        monkeypatch.setattr(_match, "_spilled_rows", lambda e: calls.append(1) or real(e))
        _match.lineage_evidence_text(ctx)
        _match.lineage_evidence_text(ctx)
        assert len(calls) == 1

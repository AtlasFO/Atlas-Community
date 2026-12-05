"""An artifact inside an unopened disk image cannot be declared absent.

A run can open with the inventory reporting no EVTX — true of the evidence
*folder*, false of the disks in it — and record "no Security.evtx, no
System.evtx, no Prefetch" as a SUSPECTED finding. The access guard must
refuse that at every tier, not only for UNCONFIRMED findings inside a
manifest category, or the claim becomes the premise for the rest of the run.
"""
from __future__ import annotations

import json

import pytest

from tools._gates import negative_completeness as nc


def _case(tmp_path, *, status="planned"):
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "analysis").mkdir()
    (case / "evidence" / "FILESRV01.vmdk").write_bytes(b"x" * 1024)
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({
        "images": [{"path": "evidence/FILESRV01.vmdk", "status": status,
                    "role": "disk"}]}), encoding="utf-8")
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps({"present_classes": ["disk"]}), encoding="utf-8")
    return case


def _ctx(case, description, tier="SUSPECTED", supporting=""):
    class _Log:
        def case_dir(self):
            return str(case)

    class _Ctx:
        pass

    c = _Ctx()
    c.description = description
    c.tier = tier
    c.confidence = tier
    c.supporting_evidence = supporting
    c.log = _Log()
    c.entries = []
    return c


ABSENCE_CLAIM = ("Standard Windows forensic artifacts are absent from FILESRV01: "
        "no Security.evtx, no System.evtx, no Application.evtx, no Prefetch "
        "directory, no Amcache.")


class TestRefusesUnearnedAbsence:
    @pytest.mark.parametrize("tier", ["SUSPECTED", "LIKELY", "UNCONFIRMED",
                                      "CONFIRMED"])
    def test_confidence_does_not_repair_an_unopened_container(
            self, tmp_path, tier):
        """Every tier — asserting it more confidently does not make the
        unexamined image any more examined."""
        out = nc._absence_before_container_opened(_ctx(_case(tmp_path), ABSENCE_CLAIM, tier))
        assert out is not None
        assert out["gate"] == "negative_completeness"

    def test_the_refusal_says_what_to_do(self, tmp_path):
        out = nc._absence_before_container_opened(_ctx(_case(tmp_path), ABSENCE_CLAIM))
        assert "inside the image" in out["error"]
        assert "tsk_fls over the directory" in out["error"] and "tsk.fls" not in out["error"]

    def test_the_full_gate_refuses_it_too(self, tmp_path):
        """Reached through check(), not just the helper."""
        out = nc.check(_ctx(_case(tmp_path), ABSENCE_CLAIM, "SUSPECTED"))
        assert out is not None and out["gate"] == "negative_completeness"

    @pytest.mark.parametrize("text", [
        "No EVTX evidence is present in this case.",
        "The registry hives were not collected from this host.",
        "No $MFT is available for CORP-DC01.",
        "Prefetch is missing on this system.",
    ])
    def test_other_disk_resident_families(self, tmp_path, text):
        assert nc._absence_before_container_opened(_ctx(_case(tmp_path), text))


class TestLeavesLegitimateClaimsAlone:
    """Over-blocking here would stop real findings being recorded."""

    def test_absence_in_evidence_beside_the_image_is_fine(self, tmp_path):
        """Firewall logs sit next to the disk, not inside it."""
        out = nc._absence_before_container_opened(_ctx(
            _case(tmp_path),
            "Firewall logs show only internal traffic; no external "
            "destination was observed."))
        assert out is None

    def test_a_positive_finding_is_untouched(self, tmp_path):
        out = nc._absence_before_container_opened(_ctx(
            _case(tmp_path),
            "Security.evtx shows event 4624 for jane.doe at 12:00 UTC.",
            "LIKELY"))
        assert out is None

    def test_once_the_image_is_opened_the_claim_is_allowed(self, tmp_path):
        """The whole point: examine it, then you may conclude absence."""
        out = nc._absence_before_container_opened(
            _ctx(_case(tmp_path, status="opened"), ABSENCE_CLAIM))
        assert out is None

    def test_access_failed_collection_still_excuses_it(self, tmp_path):
        """A genuinely unreadable image must not trap the run forever."""
        out = nc._absence_before_container_opened(
            _ctx(_case(tmp_path, status="access_failed"), ABSENCE_CLAIM))
        assert out is None

    def test_a_case_with_no_disk_media_is_untouched(self, tmp_path):
        case = tmp_path / "nodisk"
        (case / ".atlas").mkdir(parents=True)
        (case / "evidence").mkdir()
        assert nc._absence_before_container_opened(_ctx(case, ABSENCE_CLAIM)) is None


# -- a host-bound absence, whatever its source ------------------------------

from types import SimpleNamespace  # noqa: E402

from tests.core.test_contents_index import _build, _image, _links, _plan, case  # noqa: E402,F401 - fixture

SRV01 = "evidence/CORP-SRV01/FILESRV01.vmdk"
WS02 = "evidence/CORP-WS02/ws02.E01"
HOSTLESS = "evidence/extra/disk2.raw"
WEB = "No web server logs were found on CORP-SRV01."
MALFIND = "No injected code was found in lsass.exe on CORP-WS02 (malfind)."
FIREWALL = "No external destination was observed in the firewall logs of CORP-WS02."

# Statements that assert no absence, each beside CORP-SRV01's pending image.
NOT_ABSENCES = [
    "The account was not disabled after the scheduled task was created on CORP-SRV01.",
    "Mimikatz was not renamed and was detected by Defender on CORP-SRV01.",
    "The logon was not interactive, evidence of a service account on CORP-SRV01.",
    "The service binary on CORP-SRV01 is not signed and was written to C:\\ProgramData at 02:14.",
    "No user interaction was required and the payload was found in Temp on CORP-SRV01.",
    "The dropper never ran from a user profile but was recovered from C:\\Windows\\Temp on CORP-SRV01.",
    "The attacker did not use RDP, the PsExec service was created on CORP-SRV01 at 02:14.",
    "The firewall on CORP-SRV01 did not block the connection to 203.0.113.7, which is listed in the threat feed.",
    "The password of jane.doe was not changed after the compromise was identified on CORP-SRV01.",
    "The beacon is not proxy-aware and its traffic was seen on CORP-SRV01 every 60 s.",
    "The archive was not encrypted and was listed in the Recent folder on CORP-SRV01.",
    "Der Angreifer meldete sich ohne MFA an und wurde auf CORP-SRV01 beobachtet.",
    "Defender raised no alert, but the hash matches the dropper on CORP-SRV01.",
    "The binary svch0st.exe on CORP-SRV01 is not signed.",
    "jane.doe was not a member of Domain Admins on CORP-SRV01.",
    "The implant on CORP-SRV01 beacons every 60 s with no jitter.",
    "The service was not restarted after the change on CORP-SRV01.",
    "CORP-SRV01 is not joined to a domain.",
    "The account has no password expiry set on CORP-SRV01.",
    "Defender was not running on CORP-SRV01 during the window.",
    "Security.evtx shows event 4624 for jane.doe at 12:00 UTC on CORP-SRV01.",
    "The missing patch for CVE-2031-0001 let the attacker in on CORP-SRV01.",
    "The attacker exploited a missing MFA requirement on CORP-SRV01.",
    # "with no <noun> was <predicate>": the predicate is the noun's before "with".
    "A binary with no digital signature was found in C:\\Temp on CORP-SRV01.",
    "A process with no parent was observed on CORP-SRV01 at 02:14.",
    "An account with no MFA was identified as the entry point on CORP-SRV01.",
    "A scheduled task with no author was created on CORP-SRV01 at 02:14.",
    # "with no <noun> <participle>" after a noun: the participle is that noun's too.
    "Unsigned binary with no publisher found in C:\\ProgramData on CORP-SRV01.",
    "A scheduled task with no author created on CORP-SRV01 at 02:14 runs payload.exe.",
    "A local account with no password created on CORP-SRV01 at 02:14.",
    "A service with no description recorded in the SYSTEM hive of CORP-SRV01 points to C:\\Temp\\x.exe.",
    "A DLL with no version info located in C:\\Windows\\Temp on CORP-SRV01 was loaded by svchost.exe.",
    "Process with no parent observed on CORP-SRV01 at 02:14.",
    "A file with no extension written to C:\\Users\\Public on CORP-SRV01 at 02:14.",
    "An LNK file with no target listed in the Recent folder of CORP-SRV01.",
    # The same closing a clause that has no verb before "with".
    "CORP-SRV01: process with no parent observed.",
    "A local account with no password created, then added to Administrators on CORP-SRV01.",
    # After an auxiliary, a participle that carries a complement is the noun's.
    "There is a scheduled task with no author created on CORP-SRV01 at 02:14.",
]

# Absences about sources no family list names, in the forms analysts write.
HOST_ABSENCES = [
    "We found no web server logs on CORP-SRV01.",
    "The scan detected no web shell on CORP-SRV01.",
    "Nothing was found in the web server logs of CORP-SRV01.",
    "None of the web server logs on CORP-SRV01 were recovered.",
    "The web server logs of CORP-SRV01 do not contain 203.0.113.7.",
    "The proxy logs on CORP-SRV01 did not show any request to example.com.",
    "Neither web server logs nor proxy logs were found on CORP-SRV01.",
    "Analysts observed no outbound transfer from CORP-SRV01.",
    "Auf CORP-SRV01 gibt es keine IIS-Logs.",
    # "with no <noun> <participle>" where the clause has its verb before "with":
    # after an -ed word or a comma, with a pronoun, after an auxiliary at the clause end.
    "The triage of CORP-SRV01 closed with no web server logs recovered.",
    "CORP-SRV01 was examined with no web shell located.",
    "The sweep finished with no web shell found on CORP-SRV01.",
    "Analysis of CORP-SRV01 completed with no persistence found in the Run keys.",
    "The search came back with nothing found on CORP-SRV01.",
    "The review of CORP-SRV01 is complete, with no web shell located in the web root.",
    "Triage of CORP-SRV01 ended with no web server logs recovered, so the entry vector stays open.",
    "The memory image of CORP-SRV01 is clean with no injected code found.",
    "The review of CORP-SRV01 ended with no signs of lateral movement.",
]

# Absences that state what was read: a pending image has no rows that were searched.
READ_SCOPED = [
    "No Security.evtx was found on CORP-SRV01 (not in the rows searched).",
    "No Security.evtx in the exports searched on CORP-SRV01.",
    "No Prefetch files were found on CORP-SRV01 in the rows searched.",
    "No web server logs were found in the exports searched on CORP-SRV01.",
]


def _linked(tmp_path, srv01="planned", *, hostless=None, links=True):
    """CORP-SRV01's image (``srv01``) and CORP-WS02's, opened, under the
    Evidence Links; ``hostless``: the stage of a third image no link gives
    to a host."""
    case = tmp_path / "linked"
    stages = {SRV01: srv01, WS02: "opened", **({HOSTLESS: hostless} if hostless else {})}
    for rel in stages:
        (case / rel).parent.mkdir(parents=True, exist_ok=True)
        (case / rel).write_bytes(b"\0" * 512)
    (case / ".atlas").mkdir()
    (case / "analysis").mkdir()
    if links:
        (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
            {"label": "CORP-SRV01", "path": "evidence/CORP-SRV01"},
            {"label": "CORP-WS02", "path": "evidence/CORP-WS02"}]}), encoding="utf-8")
    (case / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(case / rel), "media_role": "disk", "image_type": "raw_or_container", "action": "plan_only",
         **({} if stage == "planned" else {"status": stage})} for rel, stage in stages.items()]}), encoding="utf-8")
    (case / ".atlas" / "evidence_profile.json").write_text(
        json.dumps({"present_classes": ["disk"]}), encoding="utf-8")
    return case


def _hctx(case, description, tier="SUSPECTED", supporting="", host="", calls=(), cited=()):
    c = _ctx(case, description, tier, supporting)
    c.host = host
    c.input_call_ids = list(cited)
    c.idx = SimpleNamespace(by_type={"tool_call": list(calls)}, by_call_id={e["call_id"]: e for e in calls})
    return c


class TestHostBoundAbsence:
    """An absence bound to a host (named, else the finding's host) waits
    for the images that host's statements rest on, whatever its source."""

    @pytest.mark.parametrize("tier", ["SUSPECTED", "LIKELY", "CONFIRMED"])
    def test_any_source_waits_for_the_hosts_image(self, tmp_path, tier):
        out = nc.check(_hctx(_linked(tmp_path), WEB, tier))
        assert out["gate"] == "negative_completeness" and out["detail_gate"] == "access_not_opened"
        err = out["error"]
        assert err.startswith(f"Refusing this {tier} absence claim about CORP-SRV01: '{SRV01}' was never opened "
                              "(access_stage=planned)")
        assert f'Open it: tsk_mmls(image="{SRV01}")' in err and "tsk_fls over its directory" in err
        assert err.endswith("Or leave the absence out.") and "rows searched" not in err
        assert "<" not in err and "give it no host" not in err
        assert out["objected_sentences"] == [WEB]

    @pytest.mark.parametrize("stage", ["opened", "access_failed"])
    def test_an_opened_or_failed_image_lets_it_pass(self, tmp_path, stage):
        assert nc.check(_hctx(_linked(tmp_path, stage), WEB)) is None

    @pytest.mark.parametrize("text", READ_SCOPED)
    def test_a_read_scope_does_not_excuse_a_pending_image(self, tmp_path, text):
        """The family sentences were refused before host binding too: the
        event-log search on another host does not let them through."""
        searched = {"type": "tool_call", "call_id": 3, "cmd": f"tsk_fls -o 2048 {WS02} Windows/System32/winevt/Logs",
                    "success": True}
        out = nc.check(_hctx(_linked(tmp_path), text, calls=[searched]))
        assert out["detail_gate"] == "access_not_opened" and out["objected_sentences"] == [text]
        assert nc.check(_hctx(_linked(tmp_path / "b", "opened"), text, calls=[searched])) is None

    def test_a_media_read_failure_leaves_the_family_test_on_the_media(self, tmp_path, monkeypatch):
        import core.evidence_access as ea

        def boom(case):
            raise OSError("mount plan unreadable")
        monkeypatch.setattr(ea, "media_hosts", boom)
        out = nc.check(_hctx(_linked(tmp_path), "No Security.evtx was found on CORP-SRV01."))
        assert out is not None and out["detail_gate"] == "access_not_opened"

    def test_only_the_sentences_on_a_pending_image_are_objected(self, tmp_path):
        text = WEB + " No Security.evtx in the exports searched on CORP-WS02."
        out = nc.check(_hctx(_linked(tmp_path), text))
        assert out["detail_gate"] == "access_not_opened" and out["objected_sentences"] == [WEB]

    def test_a_sentence_naming_no_host_is_bound_to_the_findings_host(self, tmp_path):
        out = nc.check(_hctx(_linked(tmp_path), "No web server logs were found.", host="CORP-SRV01"))
        assert out["detail_gate"] == "access_not_opened" and SRV01 in out["error"]

    @pytest.mark.parametrize("tier", ["CONFIRMED", "SUSPECTED"])
    @pytest.mark.parametrize("text", NOT_ABSENCES)
    def test_a_statement_that_asserts_no_absence_passes(self, tmp_path, tier, text):
        assert nc.check(_hctx(_linked(tmp_path), text, tier)) is None

    @pytest.mark.parametrize("text", HOST_ABSENCES)
    def test_the_forms_of_an_absence_are_held(self, tmp_path, text):
        out = nc.check(_hctx(_linked(tmp_path), text))
        assert out["detail_gate"] == "access_not_opened" and out["objected_sentences"] == [text]

    def test_the_cited_calls_do_not_bind_a_pending_image(self, tmp_path):
        """A claim about CORP-WS02 is judged on CORP-WS02's images, though a
        call it cites read CORP-SRV01's."""
        call = {"type": "tool_call", "call_id": 5, "cmd": "<py>:tsk_fls", "args": json.dumps({"image": SRV01})}
        ctx = _hctx(_linked(tmp_path), "No web server logs were found on CORP-WS02.", calls=[call], cited=[5])
        assert nc.check(ctx) is None

    def test_a_family_absence_on_an_opened_host_passes(self, tmp_path):
        assert nc.check(_hctx(_linked(tmp_path), "No Security.evtx was found on CORP-WS02.")) is None

    def test_each_sentence_is_bound_to_its_own_host(self, tmp_path):
        held = "CORP-SRV01's image lacks Security.evtx."
        out = nc.check(_hctx(_linked(tmp_path), "No web server logs were found on CORP-WS02. " + held,
                             host="CORP-SRV01"))
        assert out["objected_sentences"] == [held] and SRV01 in out["error"]

    def test_a_named_host_replaces_the_findings_host(self, tmp_path):
        assert nc.check(_hctx(_linked(tmp_path), WEB, host="CORP-WS02"))["detail_gate"] == "access_not_opened"
        assert nc.check(_hctx(_linked(tmp_path / "b"), "No web server logs were found on CORP-WS02.",
                              host="CORP-SRV01")) is None

    def test_every_held_sentence_is_objected(self, tmp_path):
        second = "The scan detected no web shell on CORP-SRV01."
        out = nc.check(_hctx(_linked(tmp_path), f"{WEB} {second}"))
        assert out["objected_sentences"] == [WEB, second]

    def test_the_supporting_evidence_is_judged_too(self, tmp_path):
        """A premise is the defect class: the claim resting on it waits."""
        desc = "The attacker did not use the web server on CORP-SRV01."
        out = nc.check(_hctx(_linked(tmp_path), desc, supporting=WEB))
        assert out is not None and out["detail_gate"] == "access_not_opened"
        assert WEB not in (out.get("objected_sentences") or [])
        assert out["error"].startswith(f"Refusing this SUSPECTED absence claim about CORP-SRV01: the supporting "
                                       f"evidence states it ('{WEB}'), and '{SRV01}' was never opened")
        assert nc.check(_hctx(_linked(tmp_path / "b"), desc)) is None

    def test_a_hostless_image_stands_for_the_findings_host(self, tmp_path):
        case = _case(tmp_path)          # no Evidence Links: FILESRV01.vmdk names no host
        out = nc.check(_hctx(case, MALFIND, host="CORP-WS02"))
        assert out["detail_gate"] == "access_not_opened"
        assert "the Evidence Links give it no host, so it stands for CORP-WS02" in out["error"]
        scoped = "No injected code was found in the malfind rows searched on CORP-WS02."
        assert nc.check(_hctx(case, scoped, host="CORP-WS02"))["detail_gate"] == "access_not_opened"
        assert nc.check(_hctx(_case(tmp_path / "b", status="opened"), scoped, host="CORP-WS02")) is None

    def test_a_source_beside_the_image_waits_once_the_host_is_bound(self, tmp_path):
        """The firewall sentence about the finding's host waits; the same
        sentence bound to no host is left alone (the test above)."""
        case = _case(tmp_path)
        assert nc.check(_hctx(case, FIREWALL, host="CORP-WS02"))["detail_gate"] == "access_not_opened"
        assert nc.check(_hctx(case, FIREWALL)) is None

    def test_a_host_the_links_do_not_know_binds_the_image_it_names(self, tmp_path):
        out = nc.check(_hctx(_linked(tmp_path), "No Security.evtx on FILESRV01.", host="FILESRV01"))
        assert out["detail_gate"] == "access_not_opened" and SRV01 in out["error"]
        # The refusal is about the host the links give the held image.
        assert out["error"].startswith("Refusing this SUSPECTED absence claim about CORP-SRV01: ")

    def test_an_image_no_link_gives_a_host_holds_an_opened_host(self, tmp_path):
        """A ceiling of the host rule: CORP-WS02's own image opened, but an
        image of no host is still pending and stands for every host."""
        text = "No Security.evtx was found on CORP-WS02."
        searched = {"type": "tool_call", "call_id": 3, "cmd": f"tsk_fls -o 2048 {WS02} Windows/System32/winevt/Logs",
                    "success": True}
        out = nc.check(_hctx(_linked(tmp_path, "opened", hostless="planned"), text, calls=[searched]))
        assert out["detail_gate"] == "access_not_opened" and HOSTLESS in out["error"]
        assert "the Evidence Links give it no host, so it stands for CORP-WS02" in out["error"]
        assert nc.check(_hctx(_linked(tmp_path / "b", "opened", hostless="access_failed"), text, calls=[searched])) is None

    def test_a_failed_intake_listing_is_named(self, case, monkeypatch):  # noqa: F811
        _links(case, [("CORP-SRV01", "evidence/disk/corp-srv01.raw")])
        _plan(case, [_image(case, "corp-srv01.raw")])
        _build(case, monkeypatch, {})
        out = nc.check(_hctx(case, WEB))
        assert "'evidence/disk/corp-srv01.raw' was never opened (access_stage=planned; the intake listing " \
               "failed: " in out["error"]

"""Tests for generalized external_knowledge_grounding + enrich.oui_lookup."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tools._gates import GateContext
from tools._gates import external_knowledge_grounding as ekg

# enrich.oui_lookup reads the IEEE registry from disk (Debian/Ubuntu package
# "ieee-data"). It is deliberately offline — no API key, no internet — which
# also means the lookup cannot work where the package is absent. Skip instead
# of failing, so a missing OS package does not read as a code regression.
_OUI_PATHS = ("/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt")
_OUI_AVAILABLE = any(Path(p).is_file() for p in _OUI_PATHS)
_OUI_SKIP_REASON = (
    "IEEE OUI registry not present at "
    + " or ".join(_OUI_PATHS)
    + " — install the 'ieee-data' package to run this test"
)


def _ctx(description, *, tier="CONFIRMED", supporting_evidence="",
         cmds=None):
    tool_calls = []
    by_call_id = {}
    for i, (cmd, excerpt) in enumerate(cmds or []):
        e = {
            "type": "tool_call",
            "cmd": cmd,
            "success": True,
            "call_id": i + 1,
            "stdout_excerpt": excerpt,
        }
        tool_calls.append(e)
        by_call_id[i + 1] = e
    return GateContext(
        description=description,
        confidence=tier.capitalize(),
        tier=tier,
        source="test",
        linked_call_id=1 if tool_calls else 0,
        tested_hypothesis_id="",
        log=MagicMock(),
        idx=SimpleNamespace(by_call_id=by_call_id,
                            by_type={"tool_call": tool_calls}),
        window=[],
        input_call_ids=[1] if tool_calls else [],
        supporting_evidence=supporting_evidence,
    )


class TestMacOui:
    def test_refused_without_lookup(self):
        ctx = _ctx(
            "MAC prefix B8:27:EB belongs to ExampleNet based on the OUI.",
            cmds=[("strings dhcp.log",
                   "DHCPDISCOVER from b8:27:eb:00:00:01 via eth0")],
        )
        fail = ekg.check(ctx)
        assert fail is not None
        assert fail.get("detail_gate") == "mac_oui_vendor"

    def test_usb_string_does_not_ground_oui(self):
        ctx = _ctx(
            "The OUI B8:27:EB is assigned to ExampleNet.",
            supporting_evidence="ExampleNet Composite Device|ExampleNet|00000001",
        )
        assert ekg.check(ctx) is not None

    def test_passes_with_oui_lookup(self):
        """Grounded by a cited call's output; the same text only in
        supporting_evidence, the analyst's own words, is not."""
        out = '{"organization":"Raspberry Pi Foundation","registry":"IEEE MA-L","prefix_dashed":"B8-27-EB"}'
        assert ekg.check(_ctx('MAC prefix B8:27:EB belongs to Raspberry Pi Foundation per IEEE OUI.', cmds=[('<py>:enrich_oui_lookup', out)])) is None
        assert ekg.check(_ctx('MAC prefix B8:27:EB belongs to Raspberry Pi Foundation per IEEE OUI.', supporting_evidence='enrich_oui_lookup' + ' ' + out)) is not None


class TestTheVerifyingToolIsTheCallsOwnRecord:
    def test_the_cited_lookup_s_name_grounds_it_without_the_marker_fields(self):
        """The output names no registry field; that the cited call ran the
        OUI lookup is the trace's record of the call, not the analyst's words."""
        desc = "MAC prefix B8:27:EB belongs to Raspberry Pi Foundation per IEEE OUI."
        assert ekg.check(_ctx(desc, cmds=[("<py>:enrich_oui_lookup", '{"organization": "Raspberry Pi Foundation"}')])) is None

    def test_a_refusal_names_the_suspected_route(self):
        out = ekg.check(_ctx("The SHA256 hash abcdef0123456789abcdef0123456789abcdef0123456789"
                             "abcdef0123456789 is known malware identified as Emotet.",
                             supporting_evidence="vt_lookup_hash: Emotet"))
        assert out is not None and out.get("detail_gate") == "hash_malware_family"
        assert "SUSPECTED" in out["error"]


class TestOtherExternalClasses:
    def test_ip_geo_refused(self):
        ctx = _ctx("IP 8.8.8.8 is located in the United States (ASN 15169).")
        fail = ekg.check(ctx)
        assert fail is not None
        assert fail.get("detail_gate") == "ip_geo_asn_reputation"

    def test_ip_geo_passes_with_vt(self):
        """Grounded by a cited call's output; the same text only in
        supporting_evidence, the analyst's own words, is not."""
        out = '{"country":"US","asn":15169}'
        assert ekg.check(_ctx('IP 8.8.8.8 is located in the United States.', cmds=[('<py>:enrich_vt_lookup_ip', out)])) is None
        assert ekg.check(_ctx('IP 8.8.8.8 is located in the United States.', supporting_evidence='enrich_vt_lookup_ip' + ' ' + out)) is not None

    def test_hash_family_refused(self):
        ctx = _ctx(
            "SHA256 deadbeef… is known malware family Emotet."
        )
        # Need a pattern that matches — use clearer text
        ctx = _ctx(
            "The SHA256 hash abcdef0123456789abcdef0123456789abcdef0123456789"
            "abcdef0123456789 is known malware identified as Emotet."
        )
        fail = ekg.check(ctx)
        assert fail is not None
        assert fail.get("detail_gate") == "hash_malware_family"

    def test_cve_refused_without_evidence(self):
        ctx = _ctx(
            "The intrusion exploited CVE-2031-12345 as the root cause."
        )
        fail = ekg.check(ctx)
        assert fail is not None
        assert fail.get("detail_gate") == "cve_identity"

    def test_cve_passes_when_id_in_evidence(self):
        """Grounded by a cited call's output; the same text only in
        supporting_evidence, the analyst's own words, is not."""
        out = 'scanner hit: CVE-2031-12345 in httpd banner'
        assert ekg.check(_ctx('The intrusion exploited CVE-2031-12345 as the root cause.', cmds=[('<py>:yara_scan_file', out)])) is None
        assert ekg.check(_ctx('The intrusion exploited CVE-2031-12345 as the root cause.', supporting_evidence='yara_scan_file' + ' ' + out)) is not None


class TestParametricAndNegatives:
    def test_parametric_admission_refused(self):
        ctx = _ctx("Vendor is AcmeCorp from my training knowledge.")
        fail = ekg.check(ctx)
        assert fail is not None
        assert fail.get("detail_gate") == "parametric_source"

    def test_suspected_not_gated(self):
        ctx = _ctx(
            "MAC prefix B8:27:EB belongs to ExampleNet based on the OUI.",
            tier="SUSPECTED",
        )
        assert ekg.check(ctx) is None

    def test_plain_observation_ok(self):
        ctx = _ctx(
            "DHCPDISCOVER for MAC b8:27:eb:00:00:01 at 2031-02-04T12:00:00+01:00.",
            cmds=[("strings dhcp.log",
                   "DHCPDISCOVER from b8:27:eb:00:00:01")],
        )
        assert ekg.check(ctx) is None


@pytest.mark.skipif(not _OUI_AVAILABLE, reason=_OUI_SKIP_REASON)
class TestOuiLookupTool:
    def test_raspberry_pi_prefix(self):
        from tools.enrichment import oui_lookup
        r = oui_lookup("b8:27:eb:00:00:01")
        assert r["success"] is True
        assert r["found"] is True
        assert "RASPBERRY PI" in (r.get("organization") or "").upper()


class TestMalwareFamilyAttribution:
    """A family or tool name bound to a malware-class noun is the analyst's
    unless a cited tool printed it. Grammar only: no list of families."""

    def test_a_name_no_tool_printed_is_refused(self):
        out = ekg.check(_ctx(
            "A RedCurtain implant on the workstation beacons to 198.51.100.7 over 443",
            tier="LIKELY",
            cmds=[("<py>:vol_netscan", "svc_update.exe 4412 TCPv4 10.0.0.5:49812 198.51.100.7:443")]))
        assert out is not None
        assert out["detail_gate"] == "malware_family_attribution"
        assert out["unverified_name"] == "RedCurtain"

    def test_the_name_a_scanner_printed_passes(self):
        out = ekg.check(_ctx(
            "The beacon is Cobalt Strike, staged through svc_update.exe",
            tier="LIKELY",
            cmds=[("<py>:yara_scan_file", "rule CobaltStrike_Beacon matched: Cobalt Strike stager")]))
        assert out is None

    def test_a_sentence_opener_is_not_a_family_name(self):
        out = ekg.check(_ctx(
            "The implant persisted through a service; the Windows beacon ran at boot",
            tier="LIKELY", cmds=[("<py>:vol_svcscan", "svc_update running")]))
        assert out is None

    def test_a_hypothesis_tier_is_left_to_the_citation_readers(self):
        out = ekg.check(_ctx(
            "A RedCurtain implant on the workstation beacons to 198.51.100.7",
            tier="SUSPECTED", cmds=[("<py>:vol_netscan", "svc_update.exe 4412")]))
        assert out is None

    def test_the_analysts_own_supporting_evidence_does_not_verify_the_name(self):
        """Repeating the family name in supporting_evidence is the claim said
        twice; only a cited tool printing it counts."""
        out = ekg.check(_ctx(
            "svc_update.exe (pid 4412) is a Cobalt Strike beacon to 203.0.113.9:443",
            tier="LIKELY",
            supporting_evidence="netscan: svc_update.exe 4412 -> 203.0.113.9:443, consistent "
                                "with a Cobalt Strike beacon",
            cmds=[("<py>:vol_netscan", "svc_update.exe 4412 TCPv4 10.0.0.5:49812 203.0.113.9:443")]))
        assert out is not None and out["unverified_name"] == "Cobalt Strike"


class TestLookupFirst:
    """ATLAS_EXTERNAL_LOOKUP_FIRST: protocol words are plain words, a name
    is grounded only by printed output (a cited lookup counts, a rule the
    analyst wrote never does), and the refusal leads with a ready check."""

    @staticmethod
    def _yara(matches, args='{"file_path": "/case/export/svc_update.exe"}'):
        import json
        return {"type": "tool_call", "cmd": "<py>:yara_yara_scan_file", "success": True, "args": args,
                "stdout_excerpt": json.dumps({"success": True, "file": "/case/export/svc_update.exe",
                                              "match_count": len(matches), "matches": matches})}

    @staticmethod
    def _with(ctx, entries):
        ctx.idx.by_call_id.update(entries)
        ctx.input_call_ids = list(ctx.input_call_ids) + list(entries)
        return ctx

    def test_a_protocol_word_binds_the_name_before_it(self):
        out = ekg.check(_ctx("The RedCurtain SMB beacon contacted 198.51.100.7.", tier="LIKELY",
                             cmds=[("<py>:vol_netscan", "redcurtain.exe 4412 198.51.100.7:445")]))
        assert out is None   # "RedCurtain" is printed; "SMB" is not part of the name

    def test_a_capture_of_protocol_words_is_no_name(self):
        assert ekg.check(_ctx("An SMB beacon ran from the PowerShell loader.", tier="LIKELY",
                              cmds=[("<py>:vol_netscan", "x")])) is None

    def test_switch_off_keeps_the_protocol_word_in_the_name(self, monkeypatch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", "0")
        out = ekg.check(_ctx("The RedCurtain SMB beacon contacted 198.51.100.7.", tier="LIKELY",
                             cmds=[("<py>:vol_netscan", "redcurtain.exe 4412 198.51.100.7:445")]))
        assert out is not None and out["unverified_name"] == "RedCurtain SMB"

    def test_a_cited_lookup_grounds_the_name(self):
        ctx = _ctx("svc_update.exe is a RedCurtain loader.", tier="LIKELY",
                   cmds=[("<py>:enrich_vt_lookup_hash",
                          '{"popular_threat_label": "trojan.redcurtain/loader", "malicious": 41}')])
        assert ekg.check(ctx) is None

    def test_the_command_line_never_grounds_the_name(self):
        ctx = _ctx("svc_update.exe is a RedCurtain loader.", tier="LIKELY",
                   cmds=[("<py>:strings_strings_grep", "")])
        ctx.idx.by_call_id[1]["args"] = '{"pattern": "RedCurtain"}'
        out = ekg.check(ctx)
        assert out is not None and out["unverified_name"] == "RedCurtain"

    def test_a_shipped_rule_match_grounds_and_no_match_grounds_nothing(self):
        hit = self._yara([{"rule": "RedCurtain_Loader", "namespace": "apt.yar", "tags": [], "meta": {}}])
        miss = self._yara([])
        desc = "svc_update.exe is a RedCurtain loader."
        assert ekg.check(self._with(_ctx(desc, tier="LIKELY"), {7: hit})) is None
        out = ekg.check(self._with(_ctx(desc, tier="LIKELY"), {7: miss}))
        assert out is not None and out["unverified_name"] == "RedCurtain"

    def test_an_analyst_authored_rule_never_grounds(self, tmp_path):
        hit = [{"rule": "RedCurtain", "namespace": "default", "tags": [], "meta": {}}]
        desc = "svc_update.exe is a RedCurtain loader."
        inline = self._yara(hit, args='{"file_path": "/case/x.exe", "inline_rule": "rule RedCurtain {condition: true}"}')
        assert ekg.check(self._with(_ctx(desc, tier="LIKELY"), {7: inline})) is not None
        rules = tmp_path / "analysis" / "mine.yar"
        under_case = self._yara(hit, args='{"file_path": "/case/x.exe", "rules_path": "%s"}' % rules)
        ctx = self._with(_ctx(desc, tier="LIKELY"), {7: under_case})
        ctx.log.case_dir = lambda: str(tmp_path)
        assert ekg.check(ctx) is not None
        strings = {**self._yara(hit), "cmd": "<py>:yara_yara_scan_strings"}
        assert ekg.check(self._with(_ctx(desc, tier="LIKELY"), {7: strings})) is not None

    def test_a_rule_written_outside_the_case_during_the_run_never_grounds(self, tmp_path):
        """A rules file the analyst wrote to /tmp through a shell or a script
        is the analyst's word; one older than the run's first call is not."""
        hit = [{"rule": "RedCurtain", "namespace": "default", "tags": [], "meta": {}}]
        desc = "svc_update.exe is a RedCurtain loader."
        rules = tmp_path / "tmp" / "x.yar"
        rules.parent.mkdir()
        rules.write_text("rule RedCurtain { condition: true }")
        scan = self._yara(hit, args=json.dumps({"file_path": "/case/x.exe", "rules_path": str(rules)}))

        def run(first_ts):
            ctx = self._with(_ctx(desc, tier="LIKELY"), {7: scan})
            ctx.log._entries = [{"type": "trace_opened", "ts": first_ts}]
            return ekg.check(ctx)
        assert run("2001-01-01T00:00:00+00:00") is not None     # written after the run began
        assert run("2031-01-01T00:00:00+00:00") is None         # present before the run began

    def test_the_refusal_leads_with_a_ready_call_built_from_the_cited_call(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")   # the hash look-up can run
        read = {"type": "tool_call", "cmd": "<py>:tsk_tsk_icat", "success": True,
                "args": '{"file_path": "/case/export/svc_update.exe"}', "stdout_excerpt": "wrote 81920 bytes"}
        desc = ("svc_update.exe (sha256 " + "ab" * 32 + ") is a RedCurtain loader.")
        out = ekg.check(self._with(_ctx(desc, tier="LIKELY"), {7: read}))
        assert out["ready_call"] == {"tool": "yara.scan_file",
                                     "args": {"file_path": "/case/export/svc_update.exe"}}
        err = out["error"]
        assert err.index("Check it: yara.scan_file") < err.index("SUSPECTED hypothesis")
        assert "enrich.vt_lookup_hash('" + "ab" * 32 + "')" in err
        assert "not by a rule you write" in err



# ── Family grammar table, availability marks and the brief (both switches) ──

_NETSCAN = ("<py>:vol_netscan", "svc_update.exe 4412 TCPv4 10.0.0.5:49812 203.0.113.9:443")
_SWITCHES = pytest.mark.parametrize("switch", ["1", "0"])


@pytest.fixture
def _available(monkeypatch):
    """Every tool a refusal names can run unless a test says otherwise."""
    def set_gone(gone=None):
        gone = dict(gone or {})
        monkeypatch.setattr("tools.tool_capabilities.unavailable_tools", lambda: dict(gone))
        monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set(gone))
    set_gone()
    return set_gone


# (sentence, name bound switched on, name bound switched off)
_FAMILY_ROWS = [
    ("The implant is identified as Zephyrline.", "Zephyrline", "Zephyrline"),
    ("The SMB beacon is Zephyrline", "Zephyrline", "Zephyrline"),
    ("This backdoor is Zephyrline and beacons to 203.0.113.9.", "Zephyrline", "Zephyrline"),
    ("The beacon is consistent with Zephyrline.", "Zephyrline", "Zephyrline"),
    ("The beacon is Cobalt Strike, staged through svc_update.exe", "Cobalt Strike", "Cobalt Strike"),
    ("Malware identified as Zephyrline ran from the temp folder.", "Zephyrline", "Zephyrline"),
    ("svc_update.exe is a RedCurtain loader.", "RedCurtain", "RedCurtain"),
    ("A RedCurtain loader was identified as Zephyrline by the EDR.", "RedCurtain", "RedCurtain"),
    ("The loader was classified as Agent Tesla.", "Agent Tesla", "Agent Tesla"),
    ("The ransomware is named LockBox.", "LockBox", "LockBox"),
    ("The implant was assessed to be Zephyrline.", "Zephyrline", "Zephyrline"),
    ("The trojan matches Emotet.", "Emotet", "Emotet"),
    ("The implant is Zephyrline beaconing to 203.0.113.9.", "Zephyrline", "Zephyrline"),
    ("The loader is a Zephyrline binary.", "Zephyrline", "Zephyrline"),
    ("The loader is a Zephyrline variant.", "Zephyrline", "Zephyrline"),
    ("The beacon is a Zephyrline-variant sample.", "Zephyrline", "Zephyrline"),
    ("The implant is Zephyrline-based and beacons out.", "Zephyrline", "Zephyrline"),
    ("A Zephyrline-derived loader was dropped.", "Zephyrline", "Zephyrline"),
    ("The implant matches the YARA rule Zephyrline_Loader.", "Zephyrline_Loader", "Zephyrline_Loader"),
    ("The loader matches yara rule ZL_Loader from the installed set.", "ZL_Loader", "ZL_Loader"),
    ("The implant was identified as Win.Trojan.Zephyrline-1 by ClamAV.",
     "Win.Trojan.Zephyrline-1", "Win.Trojan.Zephyrline-1"),
    ("The beacon is HTTP-based and the RAT is AsyncShell.", "AsyncShell", "AsyncShell"),
    ("The RedCurtain SMB beacon contacted 198.51.100.7.", "RedCurtain", "RedCurtain SMB"),
    ("The Red Curtain implant ran. The implant is Curtainfall.", "Red Curtain", "Red Curtain"),
    # an uppercase RAT is a class noun
    ("The Zephyrline RAT beaconed to 203.0.113.9.", "Zephyrline", "Zephyrline"),
    ("A Zephyrline RAT ran.", "Zephyrline", "Zephyrline"),
    # the detection noun in any case, the qualifier optional
    ("The implant matches the YARA Rule Zephyrline_Loader.", "Zephyrline_Loader", "Zephyrline_Loader"),
    ("The implant matches signature Zephyrline_Loader.", "Zephyrline_Loader", "Zephyrline_Loader"),
    # a negation binds nothing, a name later in the sentence still binds
    ("The implant is not Zephyrline; it is a RedCurtain loader.", "RedCurtain", "RedCurtain"),
    # plural class nouns and a scanner's verdict verbs
    ("Zephyrline loaders were found on three hosts.", "Zephyrline", "Zephyrline"),
    ("The implants are Zephyrline.", "Zephyrline", "Zephyrline"),
    ("The implant was flagged as Zephyrline by Defender.", "Zephyrline", "Zephyrline"),
    ("The implant was tagged as Zephyrline.", "Zephyrline", "Zephyrline"),
    # a scanner's action after the verdict verb binds nothing, the name before the noun still binds
    ("A Zephyrline loader was reported as Quarantined.", "Zephyrline", "Zephyrline"),
    ("The implant was reported as Quarantined Zephyrline.", "Zephyrline", "Zephyrline"),
    # a one-word name ending in -ed binds before the noun, away from a copula and a sentence opening
    ("Defender found a Shredded loader on CORP-WS01.", "Shredded", "Shredded"),
]

# Bound, and grounded once a cited output prints the word (sentence, bound
# switched on, bound switched off, a cited output that prints it).
_PRINTED_ROWS = [
    ("The implant was UPX-packed and beacons to 203.0.113.9.", "UPX", "UPX", "section UPX0 entropy 7.9"),
    ("The malware is UPX packed.", "UPX", "UPX", "section UPX0 entropy 7.9"),
    ("The loader was Microsoft-signed.", "Microsoft", "Microsoft", "signer: Microsoft Windows"),
    ("The implant was Microsoft Defender quarantined.", "Microsoft", "Microsoft Defender",
     "Microsoft Defender quarantined svc_update.exe"),
    # a dotted name is bound whole, a scanner's name and a file name alike
    ("The loader named WinUpdate.exe wrote a run key.", "WinUpdate.exe", "WinUpdate.exe",
     "WinUpdate.exe 3312 running"),
    ("The implant was identified as Zephyrline.exe in Prefetch.", "Zephyrline.exe", "Zephyrline.exe",
     "ZEPHYRLINE.EXE-1A2B3C4D.pf run count 3"),
    ("The loader was identified as Trojan.Win32.Zephyrline.gen by the scanner.",
     "Trojan.Win32.Zephyrline.gen", "Trojan.Win32.Zephyrline.gen", "x.exe: Trojan.Win32.Zephyrline.gen FOUND"),
    ("The implant was identified as Backdoor.Zephyrline.ab.", "Backdoor.Zephyrline.ab",
     "Backdoor.Zephyrline.ab", "x.exe: Backdoor.Zephyrline.ab FOUND"),
    ("The loader is the Zephyrline.dll payload.", "Zephyrline.dll", "Zephyrline.dll",
     "C:\\Users\\jane.doe\\AppData\\Zephyrline.dll 88064"),
    ("The beacon is Zephyrline.exe running as SYSTEM.", "Zephyrline.exe", "Zephyrline.exe",
     "Zephyrline.exe 4412 SYSTEM"),
    ("The implant is named Zephyrline.ps1.", "Zephyrline.ps1", "Zephyrline.ps1",
     "C:\\ProgramData\\Zephyrline.ps1 2031-03-10"),
    # a participle or a count opening the binding is grammar, not the name
    ("Recovered Zephyrline loader from the temp folder.", "Zephyrline", "Zephyrline",
     "/case/x.exe: Win.Trojan.Zephyrline-1 FOUND"),
    ("Observed Zephyrline implant beaconing to 203.0.113.9.", "Zephyrline", "Zephyrline",
     "/case/x.exe: Win.Trojan.Zephyrline-1 FOUND"),
    ("Two Zephyrline loaders ran on CORP-WS02.", "Zephyrline", "Zephyrline",
     "/case/x.exe: Win.Trojan.Zephyrline-1 FOUND"),
    ("The implant was detected as Win.Trojan.Zephyrline-1.", "Win.Trojan.Zephyrline-1",
     "Win.Trojan.Zephyrline-1", "/case/x.exe: Win.Trojan.Zephyrline-1 FOUND"),
]

# Attributes, verdicts, file names in lower case and grammar: nothing bound.
_PLAIN_ROWS = [
    "The beacon is PowerShell-based.", "The implant is TLS-encrypted.", "The backdoor was Base64-encoded.",
    "The loader is consistent with T1574.002.", "The implant was assessed as High.",
    "The malware is Not present on the second host.", "The loader is Signed.",
    "The implant was Signed by a revoked certificate.", "The beacon is HTTP over port 8080.",
    "The backdoor was Windows-resident.", "The loader is a DLL that sideloads.", "The implant is an ELF binary.",
    "The loader is a Rust binary.", "The backdoor is an IIS module.",
    "The loader is consistent with DLL search order hijacking.", "The implant is CONFIRMED malicious.",
    "The beacon is a Linux ELF executable.", "The loader was named svc.exe by the attacker.",
    "The implant is consistent with MITRE ATT&CK T1055 injection.",
    "The implant was identified as Suspicious by the EDR.", "The loader was classified as Benign by the sandbox.",
    "The beacon matches the Sigma rule for LSASS access.", "The implant is Shredded.",
    "Microsoft Malware Protection flagged the file.", "Windows Defender Malware was identified as benign.",
    "The loader is identified as the same binary seen on CORP-DC01.", "The implant was Confirmed on CORP-WS02.",
    "The beacon was Likely started by jane.doe.", "The malware is The same sample.",
    "The implant was identified as svc_update.exe in Prefetch.", "The trojan is known Windows malware.",
    "The file was identified as Zephyrline by ClamAV (Win.Trojan.Zephyrline-1).",
    # a negation opening the binding denies the name
    "The implant is NOT Zephyrline.", "The implant is Not Zephyrline; the scan matched nothing.",
    # ... and one directly before it
    "The implant is not a Zephyrline loader.", "No Zephyrline loader was found on CORP-WS02.",
    # a participle opening the sentence; plurals and verdict verbs with a plain word
    "Recovered loader from the temp folder.", "Observed beacon traffic to 203.0.113.9.",
    "The loaders were Signed.", "The implant was detected as Suspicious by Defender.",
    "The beacon was detected as HTTP traffic.", "The loader was flagged as Benign.",
    # a scanner's action or a state after the class noun's verb, and a state opening the sentence
    "The implant was reported as Quarantined by Defender.", "The loader was reported as Blocked by Defender.",
    "The beacon was flagged as Removed.", "The beacons are Active on two hosts.",
    "The loaders were Running at capture time.", "The implant was identified as Shredded.",
    "Active beacon traffic to 203.0.113.9 was seen.", "The backdoor is LISTENING on port 4444.",
    "The implant is Idle between check-ins.", "The implants are Offline since 2031-03-10.",
]


class TestFamilyTable:
    @_SWITCHES
    @pytest.mark.parametrize("desc, on, off", _FAMILY_ROWS)
    def test_a_family_row_is_refused_naming_the_family(self, monkeypatch, _available, switch, desc, on, off):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        out = ekg.check(_ctx(desc, tier="LIKELY", cmds=[_NETSCAN]))
        assert out is not None and out["detail_gate"] == "malware_family_attribution"
        assert out["unverified_name"] == (on if switch == "1" else off)

    @_SWITCHES
    @pytest.mark.parametrize("desc", _PLAIN_ROWS)
    def test_a_plain_row_binds_nothing(self, monkeypatch, _available, switch, desc):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        assert ekg.check(_ctx(desc, tier="LIKELY", cmds=[_NETSCAN])) is None

    @_SWITCHES
    @pytest.mark.parametrize("desc, on, off, printed", _PRINTED_ROWS)
    def test_a_printed_word_is_refused_until_a_cited_output_prints_it(self, monkeypatch, _available, switch,
                                                                      desc, on, off, printed):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        out = ekg.check(_ctx(desc, tier="LIKELY", cmds=[_NETSCAN]))
        assert out is not None and out["unverified_name"] == (on if switch == "1" else off)
        assert ekg.check(_ctx(desc, tier="LIKELY", cmds=[("<py>:misc_clamscan_file", printed)])) is None

    @_SWITCHES
    def test_a_rule_name_is_grounded_by_the_rule_that_matched(self, monkeypatch, _available, switch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        for desc in ("The implant matches the YARA rule Zephyrline_Loader.",
                     "The implant matches the YARA Rule Zephyrline_Loader."):
            hit = TestLookupFirst._yara([{"rule": "Zephyrline_Loader", "namespace": "apt.yar", "tags": [],
                                          "meta": {}}])
            other = TestLookupFirst._yara([{"rule": "Generic_Packer", "namespace": "apt.yar", "tags": [],
                                            "meta": {}}])
            assert ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: hit})) is None
            out = ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: other}))
            assert out is not None and out["unverified_name"] == "Zephyrline_Loader"

    @_SWITCHES
    def test_a_scanner_hit_grounds_the_name_though_its_exit_code_failed(self, monkeypatch, _available, switch):
        """clamscan exits 1 on a detection, so its hit is recorded as failed;
        the name it printed still grounds the family."""
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        ctx = _ctx("The implant was identified as Win.Trojan.Zephyrline-1 by ClamAV.", tier="LIKELY",
                   cmds=[("<py>:misc_clamscan_file", "/case/x.exe: Win.Trojan.Zephyrline-1 FOUND")])
        ctx.idx.by_call_id[1]["success"] = False
        assert ekg.check(ctx) is None


def _failed_lookup(cmd: str, service: str) -> dict:
    """A look-up recorded without its key: success False, the error as output."""
    return {"type": "tool_call", "cmd": cmd, "success": False, "call_id": 1, "args": "{}",
            "stdout_excerpt": json.dumps({"success": False, "error": f"{service} API key not configured. Set "
                                          f"{service.upper()}_API_KEY environment variable."})}


class TestFailedLookups:
    """A look-up that failed verified nothing: neither its tool name nor its
    error text grounds a rated claim."""

    HASH = ("The SHA256 hash " + "ab" * 32 + " is known malware identified as Emotet.")
    IP = "The IP 203.0.113.9 has a reputation score of 95, a malicious IP."

    @staticmethod
    def _cite(desc, entry):
        ctx = _ctx(desc, tier="LIKELY")
        ctx.idx.by_call_id[1] = entry
        ctx.input_call_ids, ctx.linked_call_id = [1], 1
        return ctx

    def test_a_failed_hash_lookup_grounds_nothing_and_a_successful_one_does(self, _available):
        failed = _failed_lookup("<py>:enrich_vt_lookup_hash", "VirusTotal")
        out = ekg.check(self._cite(self.HASH, failed))
        assert out is not None and out["detail_gate"] == "hash_malware_family"
        ok = {**failed, "success": True, "stdout_excerpt": '{"malicious": 41, "popular_threat_label": "emotet"}'}
        assert ekg.check(self._cite(self.HASH, ok)) is None

    def test_a_failed_ip_lookup_grounds_nothing_and_a_successful_one_does(self, _available):
        failed = _failed_lookup("<py>:enrich_vt_lookup_ip", "VirusTotal")
        out = ekg.check(self._cite(self.IP, failed))
        assert out is not None and out["detail_gate"] == "ip_geo_asn_reputation"
        ok = {**failed, "success": True, "stdout_excerpt": '{"as_owner": "EXAMPLE-NET", "malicious": 9}'}
        assert ekg.check(self._cite(self.IP, ok)) is None

    KNOWN = "The SHA256 hash " + "ab" * 32 + " is known malware."

    def test_only_a_verdict_grounds_the_hash_rating(self, _available):
        """A look-up that found nothing and a scan that matched nothing ran a
        check, not a verdict."""
        def vt(out):
            return {"type": "tool_call", "cmd": "<py>:enrich_vt_lookup_hash", "success": True, "call_id": 1,
                    "args": "{}", "stdout_excerpt": json.dumps(out)}
        empty = {"success": True, "found": False, "hash": "ab" * 32, "message": "Not found in VirusTotal."}
        for entry in (vt(empty), vt({"success": True, "found": True, "malicious": 0, "undetected": 70}),
                      TestLookupFirst._yara([])):
            out = ekg.check(self._cite(self.KNOWN, entry))
            assert out is not None and out["detail_gate"] == "hash_malware_family", entry["stdout_excerpt"]
        hit = TestLookupFirst._yara([{"rule": "Generic_Packer", "namespace": "apt.yar", "tags": [], "meta": {}}])
        for entry in (vt({"success": True, "found": True, "malicious": 41, "full_stats": {"malicious": 41}}), hit):
            assert ekg.check(self._cite(self.KNOWN, entry)) is None, entry["stdout_excerpt"]

    def test_rows_another_gate_kept_on_the_context_do_not_ground_the_rating(self, _available):
        ctx = self._cite(self.HASH, _failed_lookup("<py>:enrich_vt_lookup_hash", "VirusTotal"))
        ctx._lineage_text = "VirusTotal API key not configured. Set VIRUSTOTAL_API_KEY environment variable."
        out = ekg.check(ctx)
        assert out is not None and out["detail_gate"] == "hash_malware_family"
        assert ctx._lineage_text.startswith("VirusTotal")   # the kept text is left as it was


_BRIEF = ("**Case ID** CASE-A\n\n## What you already know\n\n"
          "- The EDR named the implant Zephyrline on CORP-WS02.\n\n"
          "## Questions\n\n- Is the loader LockBox?\n")


def _brief_case(tmp_path, entries=True):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(_BRIEF, encoding="utf-8")
    if entries:
        from core.analyst_context import list_context, reconcile_case_knowledge
        reconcile_case_knowledge(case)
        assert [e["id"] for e in list_context(case, active_only=True)] == ["ac-0001"]
    return case


def _in_case(case, desc, cmds=None):
    ctx = _ctx(desc, tier="LIKELY", cmds=cmds or [_NETSCAN])
    ctx.log.case_dir = lambda: str(case)
    return ctx


class TestBriefAndAvailability:
    """A family the brief names stays refused at LIKELY; the refusal names
    the entry and the SUSPECTED route. A check this run cannot call is
    marked once and never offered."""

    @_SWITCHES
    def test_the_refusal_names_the_brief_entry(self, monkeypatch, tmp_path, _available, switch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        out = ekg.check(_in_case(_brief_case(tmp_path), "The implant is identified as Zephyrline."))
        assert out is not None and out["unverified_name"] == "Zephyrline"
        assert "The brief names it (ac-0001): the analyst's word, not evidence" in out["error"]
        assert "SUSPECTED" in out["error"]
        if switch == "1":
            assert "SUSPECTED hypothesis citing ac-0001 in the text" in out["error"]

    @_SWITCHES
    def test_a_name_only_the_questions_hold_gets_no_brief_sentence(self, monkeypatch, tmp_path, _available,
                                                                  switch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        out = ekg.check(_in_case(_brief_case(tmp_path), "The ransomware is named LockBox."))
        assert out is not None and out["unverified_name"] == "LockBox"
        assert "brief names it" not in out["error"]

    @_SWITCHES
    def test_a_bullet_without_an_entry_is_named_without_an_id(self, monkeypatch, tmp_path, _available, switch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        out = ekg.check(_in_case(_brief_case(tmp_path, entries=False), "The implant is identified as Zephyrline."))
        assert "The brief names it: the analyst's word" in out["error"] and "ac-" not in out["error"]

    def _read(self, path="/case/export/svc_update.exe"):
        return {"type": "tool_call", "cmd": "<py>:tsk_tsk_icat", "success": True,
                "args": json.dumps({"file_path": path}), "stdout_excerpt": "wrote 81920 bytes"}

    def test_a_keyless_lookup_is_marked_and_the_scan_is_the_ready_call(self, monkeypatch, _available):
        monkeypatch.setattr("core.deferred_intents.work_order_on", lambda: True)
        added = []
        monkeypatch.setattr("core.execution_log.log.add_work_item",
                            lambda *a, **k: added.append(a) or {"call_id": 91})
        _available({"enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"})
        desc = "svc_update.exe (sha256 " + "ab" * 32 + ") is a RedCurtain loader."
        out = ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: self._read()}))
        assert out["ready_call"]["tool"] == "yara.scan_file"
        err = out["error"]
        assert ("Do not call enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY "
                "configured). Check it: yara.scan_file(file_path='/case/export/svc_update.exe') with") in err
        assert "enrich.vt_lookup_hash('" not in err and err.count("unavailable in this run") == 1
        assert [a[2] for a in added] == ["yara.scan_file"]

    def test_with_no_check_left_no_call_is_offered(self, monkeypatch, _available):
        monkeypatch.setattr("core.deferred_intents.work_order_on", lambda: True)
        added = []
        monkeypatch.setattr("core.execution_log.log.add_work_item",
                            lambda *a, **k: added.append(a) or {"call_id": 91})
        _available({t: "not installed on this host" for t in ekg._SCAN_TOOLS}
                   | {"enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"})
        desc = "svc_update.exe (sha256 " + "ab" * 32 + ") is a RedCurtain loader."
        out = ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: self._read()}))
        assert "ready_call" not in out and "work_item" not in out and not added
        err = out["error"]
        assert "Check it:" not in err and "No check can run in this run: yara.scan_file (unavailable" in err
        assert err.count("unavailable in this run") == 4
        assert err.index("SUSPECTED hypothesis") < err.index("not by a rule you write")

    def test_with_the_scanners_gone_the_file_goes_to_the_hash_lookup(self, monkeypatch, _available):
        """A file and no hash, no scanner runnable, vt keyed: vt on the
        file's SHA-256, no ready call; with vt gone too, no check."""
        monkeypatch.setattr("core.deferred_intents.work_order_on", lambda: True)
        added = []
        monkeypatch.setattr("core.execution_log.log.add_work_item",
                            lambda *a, **k: added.append(a) or {"call_id": 91})
        scanners = {t: "not installed on this host" for t in ekg._SCAN_TOOLS}
        _available(scanners)
        desc = "svc_update.exe is a RedCurtain loader."
        out = ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: self._read()}))
        err = out["error"]
        assert "ready_call" not in out and "work_item" not in out and not added
        assert ("Check it: enrich.vt_lookup_hash on the SHA-256 of '/case/export/svc_update.exe' "
                "(hash.hash_file prints it). Cite that call") in err
        assert "No check can run" not in err and err.count("unavailable in this run") == 3
        assert err.index("Do not call yara.scan_file (unavailable") < err.index("Check it:")
        _available(scanners | {"enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"})
        err = ekg.check(TestLookupFirst._with(_ctx(desc, tier="LIKELY"), {7: self._read()}))["error"]
        assert "Check it:" not in err and "No check can run in this run: yara.scan_file (unavailable" in err
        assert ("misc.clamscan_file (unavailable in this run: not installed on this host), "
                "enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY configured).") in err

    def test_with_vt_gone_a_hash_goes_to_the_scanners(self, monkeypatch, _available):
        """A hash and no file, vt gone, scanners runnable: the scanners on
        the file that carries it, no ready call."""
        _available({"enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"})
        out = ekg.check(_ctx("The loader (sha256 " + "ab" * 32 + ") is a RedCurtain loader.", tier="LIKELY",
                             cmds=[_NETSCAN]))
        err = out["error"]
        assert "ready_call" not in out and "No check can run" not in err
        assert ("Do not call enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY configured). "
                "Check it: yara.scan_file or misc.capa_analyze or misc.clamscan_file on the file that "
                "carries it.") in err

    def test_the_mark_follows_the_whole_call_expression(self):
        gone = {"yara.scan_file": "module yara not installed",
                "enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"}
        text = ("Check it: yara.scan_file(file_path='/case/a (1).exe') with the installed rule set; "
                "enrich.vt_lookup_hash('" + "ab" * 32 + "'). Or yara.scan_file again.")
        assert ekg._mark_unavailable(text, gone) == (
            "Check it: yara.scan_file(file_path='/case/a (1).exe') (unavailable in this run: module yara not "
            "installed) with the installed rule set; enrich.vt_lookup_hash('" + "ab" * 32 + "') (unavailable "
            "in this run: no VIRUSTOTAL_API_KEY configured). Or yara.scan_file again.")

    def test_the_head_a_second_gate_keeps_carries_the_name_the_id_the_marks_and_the_route(
            self, monkeypatch, tmp_path, _available):
        _available({"yara.scan_file": "module yara not installed",
                    "enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured"})
        path = "/case/export/" + "x" * 93 + ".exe"
        assert len(path) == 110
        desc = f"{path} (sha256 {'ab' * 32}) is a Zephyrline loader."
        ctx = TestLookupFirst._with(_in_case(_brief_case(tmp_path), desc, cmds=[_NETSCAN]), {7: self._read(path)})
        out = ekg.check(ctx)
        head = out["error"][:600]
        for part in ("'Zephyrline'", "ac-0001", "SUSPECTED",
                     "yara.scan_file (unavailable in this run: module yara not installed)",
                     "enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY configured)"):
            assert part in head, part
        assert out["error"].count("unavailable in this run") == 2
        assert f"misc.capa_analyze or misc.clamscan_file on {path!r}" in out["error"]

    @_SWITCHES
    def test_the_rated_and_switched_off_remediations_mark_their_tools(self, monkeypatch, _available, switch):
        monkeypatch.setenv("ATLAS_EXTERNAL_LOOKUP_FIRST", switch)
        _available({"yara.scan_file": "module yara not installed",
                    "enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured",
                    "enrich.vt_lookup_ip": "no VIRUSTOTAL_API_KEY configured"})
        rated = ekg.check(_ctx(TestFailedLookups.HASH, tier="LIKELY", cmds=[_NETSCAN]))["error"]
        assert ("Cite enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY configured) "
                "(or a yara.scan_file (unavailable in this run: module yara not installed) hit") in rated
        ip = ekg.check(_ctx(TestFailedLookups.IP, tier="LIKELY", cmds=[_NETSCAN]))["error"]
        assert "enrich.vt_lookup_ip (unavailable in this run: no VIRUSTOTAL_API_KEY configured)" in ip
        assert "enrich.abuseipdb_check / whois" in ip
        if switch == "0":
            fam = ekg.check(_ctx("svc_update.exe is a RedCurtain loader.", tier="LIKELY", cmds=[_NETSCAN]))
            assert ("(yara.scan_file (unavailable in this run: module yara not installed), misc.capa_analyze, "
                    "misc.clamscan_file, enrich.vt_lookup_hash (unavailable in this run: no VIRUSTOTAL_API_KEY "
                    "configured)) printed that name") in fam["error"]

"""Tests for the negative_completeness gate and its coverage-window instrumentation.

A negative/absence finding (UNCONFIRMED) is refused unless the trace searched the
claim category's COMPLETE source manifest AND a searched log covers the claim's
time window. Synthetic GateContexts exercise the real gate logic.
"""
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tools._gates import GateContext
from tools._gates import negative_completeness as nc


def _ctx(description, cmds=None, *, tier="UNCONFIRMED", supporting_evidence=""):
    """cmds: list of (cmd_str, coverage_window_dict_or_None) → tool_call entries."""
    tool_calls = []
    for cmd, cw in (cmds or []):
        e = {"type": "tool_call", "cmd": cmd}
        if cw is not None:
            e["coverage_window"] = cw
        tool_calls.append(e)
    by_type = {"tool_call": tool_calls}
    return GateContext(
        description=description,
        confidence=tier.capitalize(),
        tier=tier,
        source="test",
        linked_call_id=0,
        tested_hypothesis_id="",
        log=MagicMock(**{"case_dir.return_value": None}),
        idx=SimpleNamespace(by_call_id={}, by_type=by_type),
        window=[],
        input_call_ids=[],
        supporting_evidence=supporting_evidence,
    )


class TestNegativeCompletenessManifest:
    def test_logon_negative_only_security_refused(self):
        out = nc.check(_ctx(
            "No RDP (logon type 10) and no external network logons appear for user01",
            [("dotnet EvtxECmd.dll -f Security.evtx --inc 4624,4625", None)]))
        assert out is not None
        assert out["gate"] == "negative_completeness"
        assert "TerminalServices" in out["error"]

    def test_logon_negative_with_terminalservices_passes(self):
        out = nc.check(_ctx(
            "No RDP logon for user01; controller unknown",
            [("EvtxECmd -f Security.evtx", None),
             ("EvtxECmd -f Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx", None)]))
        assert out is None

    def test_linux_session_tools_waive_windows_manifest(self):
        out = nc.check(_ctx(
            "No remote logon or SSH session for the svc account",
            [("last -f /var/log/wtmp", None)]))
        assert out is None

    def test_absent_from_evidence_escape(self):
        out = nc.check(_ctx(
            "No RDP logon for svc_x — TerminalServices logs not present in evidence",
            [("EvtxECmd -f Security.evtx", None)],
            supporting_evidence="TerminalServices RemoteConnectionManager channel absent from evidence"))
        assert out is None

    def test_identity_negative_incomplete_refused(self):
        out = nc.check(_ctx(
            "Operator identity is unknown — requires a subpoena",
            [("recmd -f SAM", None)]))  # SAM only; ntuser/browser/comms missing
        assert out is not None and out["gate"] == "negative_completeness"

    def test_persistence_negative_incomplete_refused(self):
        out = nc.check(_ctx(
            "No persistence via Run keys was found",
            [("recmd -f SOFTWARE --bn run", None)]))  # services/tasks/startup missing
        assert out is not None

    def test_exfil_negative_incomplete_refused(self):
        out = nc.check(_ctx(
            "No exfiltration off the host could be established",
            [("lecmd -d removable", None)]))  # cloud/mail_web/srum_ftp missing
        assert out is not None

    def test_unclassified_negative_passes(self):
        # An UNCONFIRMED finding that is not an absence-claim in a gated category.
        assert nc.check(_ctx("Possibly user01 ran toolx.exe (low confidence)",
                             [("x", None)])) is None

    def test_non_unconfirmed_tier_not_gated(self):
        assert nc.check(_ctx("No RDP logon for user01", [("EvtxECmd -f Security.evtx", None)],
                             tier="LIKELY")) is None


_LOGON_PAD = ("The workstation CORP-WS01 was examined for the account jane.doe across the period of "
              "interest; the user profile, the registry hives and the browser history were reviewed. ") * 3
_LOGON_CLAIM = ("No RDP (logon type 10) and no external network logon appear for jane.doe on CORP-WS01. "
                + _LOGON_PAD + "Security.evtx and Microsoft-Windows-TerminalServices-LocalSessionManager"
                "%4Operational.evtx hold none.")
_PERSISTENCE_CLAIM = ("No persistence mechanism was found on CORP-WS01: services, scheduled tasks, Startup "
                      "and WMI show nothing.")


def _refused_finding(description):
    from core.execution_log import args_record
    return {"type": "tool_call", "call_id": 7, "cmd": "<py>:misc_record_finding", "success": False,
            "failure_class": "gate_refusal",
            "args": args_record({"confidence": "UNCONFIRMED", "description": description})}


def _search_naming_the_sources():
    from core.execution_log import args_record
    return {"type": "tool_call", "call_id": 8, "cmd": "<py>:search_grep", "success": True,
            "args": args_record({"path": "evidence/CORP-WS01/" + "b" * 380 + "/notes.txt",
                                 "pattern": "services|scheduled task|startup|wmi"})}


class TestTheArgumentRecordIsReadToItsHead:
    """The gate takes a call's arguments as what it searched, every word of
    them, the analyst's own included. Past the head of the record
    (core.execution_log.SEARCHED_ARGS_CHARS) a refused finding's own
    description or a search's pattern satisfies no source."""

    @pytest.mark.parametrize("claim, entries, named", [
        (_LOGON_CLAIM, lambda: [_refused_finding(_LOGON_CLAIM)], "Security.evtx"),
        (_PERSISTENCE_CLAIM, lambda: [{"type": "tool_call", "cmd": "recmd -f SOFTWARE --bn run", "success": True},
                                      _search_naming_the_sources()], "services"),
    ], ids=["refused_finding_retried_verbatim", "search_pattern_names_the_sources"])
    def test_words_past_the_head_satisfy_no_source(self, claim, entries, named):
        from core.execution_log import SEARCHED_ARGS_CHARS
        calls = entries()
        assert calls[-1]["args"].find(named) > SEARCHED_ARGS_CHARS
        first = nc.check(_ctx(claim))
        retry = nc.check(GateContext(
            description=claim, confidence="Unconfirmed", tier="UNCONFIRMED", source="test", linked_call_id=0,
            tested_hypothesis_id="", log=MagicMock(**{"case_dir.return_value": None}),
            idx=SimpleNamespace(by_call_id={}, by_type={"tool_call": calls}), window=[], input_call_ids=[],
            supporting_evidence=""))
        assert first is not None and first["gate"] == "negative_completeness"
        assert retry is not None and retry["gate"] == "negative_completeness"


class TestNegativeCompletenessCoverage:
    _MANIFEST_OK = [
        ("EvtxECmd -f Security.evtx", {"start": "2031-02-05 12:00:00", "end": "2031-02-07 12:00:00"}),
        ("EvtxECmd -f TerminalServices-LocalSessionManager%4Operational.evtx",
         {"start": "2031-02-05 00:00:00", "end": "2031-02-07 00:00:00"}),
    ]

    def test_claim_window_outside_coverage_refused(self):
        # Manifest complete, but both logs start 02-05 while the claim is about 02-04.
        out = nc.check(_ctx("No RDP logon for user01 on 2031-02-04", self._MANIFEST_OK))
        assert out is not None
        assert "outside that coverage" in out["error"].lower() or "OUTSIDE" in out["error"]

    def test_claim_window_within_coverage_passes(self):
        cmds = [
            ("EvtxECmd -f Security.evtx", {"start": "2031-02-05", "end": "2031-02-07"}),
            ("EvtxECmd -f TerminalServices-LocalSessionManager%4Operational.evtx",
             {"start": "2031-02-03", "end": "2031-02-07"}),  # covers 02-04
        ]
        assert nc.check(_ctx("No RDP logon for user01 on 2031-02-04", cmds)) is None

    def test_no_claim_date_skips_coverage(self):
        # Manifest complete, no parseable date → manifest-only, passes.
        assert nc.check(_ctx("No RDP logon for user01; controller unknown",
                             self._MANIFEST_OK)) is None

    def test_unresolved_principal_regression(self):
        # Only Security parsed (from 02-05), claim 'no RDP type 10' on 02-04.
        out = nc.check(_ctx(
            "No RDP (logon type 10) for user01 on 2031-02-04; user01 is local-console only",
            [("EvtxECmd -f Security.evtx", {"start": "2031-02-05", "end": "2031-02-07"})]))
        assert out is not None and out["gate"] == "negative_completeness"
        # Manifest is checked first → fails on the missing TerminalServices source.
        assert "TerminalServices" in out["error"]


class TestEvtxCoverageCapture:
    def test_annotate_tool_call(self, tmp_path):
        from core.execution_log import ExecutionLog
        l = ExecutionLog()
        l.configure("TEST-COV", str(tmp_path / "t.json"))
        cid = l.record_tool_call("EvtxECmd -f Security.evtx", True, False, 0, 0)
        assert l.annotate_tool_call(cid, coverage_window={"start": "a", "end": "b"})
        entry = l.index().by_call_id[cid]
        assert entry["coverage_window"] == {"start": "a", "end": "b"}
        assert l.annotate_tool_call(999999, coverage_window={"x": 1}) is False

    def test_attach_evtx_coverage_from_csv(self, tmp_path):
        from core.execution_log import ExecutionLog
        from tools.eztools import _attach_evtx_coverage
        l = ExecutionLog()
        l.configure("TEST-COV2", str(tmp_path / "t.json"))
        cid = l.record_tool_call("EvtxECmd -f Security.evtx", True, False, 0, 0)
        csv_path = tmp_path / "evtx.csv"
        csv_path.write_text(
            "RecordNumber,TimeCreated,EventId\n"
            "1,2031-02-05 12:00:00.1000000,4624\n"
            "2,2031-02-07 12:00:00.2000000,4634\n"
            "3,2031-02-06 00:00:00.0000000,4624\n")
        with patch("core.execution_log.log", l):
            _attach_evtx_coverage({"_atlas_call_id": cid}, str(tmp_path), "evtx.csv")
        cw = l.index().by_call_id[cid].get("coverage_window")
        assert cw == {"start": "2031-02-05 12:00:00.1000000", "end": "2031-02-07 12:00:00.2000000"}

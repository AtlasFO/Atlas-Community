"""The report gate holds the report while a finding or a conclusion is
under review: the status is a state the run leaves, not only a mark the
report prints. One issue names each review, what a settling read reads and
the ways out; a conclusion whose basis was withdrawn or reworded is
recorded again, never re-validated. Nothing but the wrap-up relaxes the
issue, the gate writes nothing, and a case with no review reads as before.
Invented fixtures only (CORP-WS01, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core import claim_graph as G
from core.dependency_index import mark_needs_review, reviews_open
from core.execution_log import ExecutionLog

pytestmark = pytest.mark.usefixtures("todays_report_check")

STATEMENT = ("The scheduled task Updater ran C:\\Windows\\Temp\\ps.exe as SYSTEM "
             "at 2031-02-04 10:54:25")
ROW = "Updater | C:\\Windows\\Temp\\ps.exe | SYSTEM | 2031-02-04 10:54:25 | Ready"
OTHER = "The service svc_update on CORP-WS01 was installed at 2031-02-04 11:02:10"
TASKS = "analysis/ws01_tasks.csv"
IMAGE = "evidence/hosts/CORP-WS01/disk.raw"
DIFF = "upstream evidence added/changed/removed"
LOGS = ".\\Windows\\System32\\winevt\\Logs"
NO_READ = "the evidence the review names cannot be read by any tool available in this case"


def _head(nid, statement=STATEMENT):
    """A row's head: the id, its host and its words, what a settling read is
    compared with and a re-record names."""
    return f'{nid} on CORP-WS01 "{statement}"'


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    for d in (".atlas", "analysis"):
        (root / d).mkdir(parents=True)
    (root / ".atlas" / "evidence_inventory.json").write_text(
        json.dumps({"complete": True, "summary": {}}), encoding="utf-8")
    log = ExecutionLog()
    log.configure("GATE", str(root / "analysis" / "GATE_trace.json"), save_session=False)
    log._entries.clear()
    log.record_tool_call("vol.psscan", True, False, 0, 0)
    log.record_tool_call("coverage.coverage_report", True, False, 0, 0)
    log.record_reason_call("reason_plan", True, "plan", {})
    log.record_reason_call("reason_hypothesize", True, "hyp", {})
    log.record_reason_call("reason_synthesize", True, "ok", {})
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(log, "case_dir", lambda: str(root))
    return root, log


def _check(apply=True):
    from tools.reasoning import _pre_report_check
    return _pre_report_check(apply_remedies=apply)


def _rv(verdict):
    return [i for i in verdict["blocking_issues"] if i.startswith("Findings under review")]


def _plain(root, statement=STATEMENT):
    return G.add_claim(root, statement=statement, confidence="LIKELY", host="CORP-WS01")["node_id"]


def _reviewed(root, statement=STATEMENT, **by):
    c = _plain(root, statement)
    mark_needs_review(root, [c], reason=DIFF, hits={c: by or {"changed": [TASKS]}})
    return c


def _read(log, excerpt=ROW, ref=TASKS):
    return log.record_tool_call("<py>:table_table_query", True, False, 0, 0, evidence_ref=ref,
                                stdout_excerpt=excerpt)


def _recorded(root, log, statement):
    """A claim recorded as a finding: what a conclusion may rest on."""
    call = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0, stdout_excerpt="row")
    return G.upsert_claim_from_finding(root, statement=statement, confidence="LIKELY",
                                       finding_call_id=call + 100_000, linked_call_id=call,
                                       input_call_ids=[call], analyst_call_ids=[call],
                                       fresh=True)["claim_id"]


def _promote(root, **kw):
    from tools.claim_tools import promote_conclusion
    return getattr(promote_conclusion, "fn", promote_conclusion)(case_dir=str(root), **kw)


def _revalidate(root, nid, ids):
    from tools.claim_tools import revalidate
    return getattr(revalidate, "fn", revalidate)(nid, ids, note="re-read", case_dir=str(root))


def _withdraw(root, nid):
    return G.supersede(root, nid, "", reason="the re-read of the export no longer shows this task")


def _record(root, log, monkeypatch, **kw):
    """misc.record_finding itself, on the fixture's case."""
    from tools.misc import record_finding
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setattr("core.claim_graph.resolve_case_dir", lambda *_a, **_k: str(root))
    monkeypatch.setattr("tools.misc.tool_program", lambda name, *_rest: f"/usr/local/bin/{name}")
    log.record_dair_call("Analyze", "", False, "", "", "stay", "")
    return record_finding(host="CORP-WS01", confidence="LIKELY", source="table.query", **kw)


class TestTheIssue:
    def test_a_finding_under_review_blocks_and_is_named_with_what_to_read(self, case):
        root, _log = case
        c = _reviewed(root, added=["evidence/z_new.evtx"], changed=[TASKS, "analysis/a_tasks.csv"],
                      removed=["evidence/old.evtx"])
        v = _check()
        assert not v["ready_to_report"] and v["blocking_issues"] == _rv(v)
        issue, = _rv(v)
        assert issue.startswith("Findings under review (1), ")
        assert f"{_head(c)}: {DIFF}; to read (3): analysis/a_tasks.csv, {TASKS}" in issue
        assert "z_new.evtx" not in issue and "old.evtx" not in issue

    def test_a_row_names_its_host_and_its_words_cut_at_a_word(self, case):
        root, _log = case
        long = STATEMENT + " and " + " ".join(f"word{i}" for i in range(60))
        c = _reviewed(root, long)
        n = G.add_claim(root, statement=OTHER, confidence="LIKELY", host="")["node_id"]
        mark_needs_review(root, [n], reason=DIFF, hits={n: {"changed": [TASKS]}})
        issue, = _rv(_check())
        said = long[:200].rsplit(" ", 1)[0]
        assert f'{c} on CORP-WS01 "{said} ...": {DIFF}' in issue and long not in issue
        assert f'{n} "{OTHER}": {DIFF}' in issue

    def test_the_ways_out_are_read_then_revalidate_then_revised_or_refuted(self, case):
        root, _log = case
        _reviewed(root)
        issue, = _rv(_check())
        # A re-record only for the finding's own identifiers with a detail
        # changed; a read that shows it wrong is a withdrawal naming that
        # read, and what it shows is recorded without supersedes=.
        order = [issue.index(s) for s in (
            "read the evidence its row names", "claim.revalidate(claim_id=<id>",
            "identifiers the finding names", "with a detail changed",
            "misc.record_finding(supersedes=<id>, host=<its host>)",
            "keeps its indicators and question links", "the read shows it wrong",
            'claim.supersede(old_id="<id>", reason="shown wrong by call <that read>',
            "without supersedes=")]
        assert order == sorted(order)
        assert "coverage.mark_blocked" not in issue and "promote_conclusion" not in issue

    def test_a_quoted_table_row_does_not_split_the_row_list(self, case):
        root, _log = case
        c = _reviewed(root, "Updater | C:\\Windows\\Temp\\ps.exe | SYSTEM ran on CORP-WS01")
        issue, = _rv(_check())
        assert f'{c} on CORP-WS01 "Updater / C:\\Windows\\Temp\\ps.exe / SYSTEM ran on CORP-WS01"' in issue

    def test_a_recounted_image_is_named_first_with_the_way_of_a_failed_read(self, case):
        root, _log = case
        c = _reviewed(root, recounted=[IMAGE], changed=[TASKS, "analysis/a_tasks.csv"])
        issue, = _rv(_check())
        assert f"{_head(c)}: {DIFF}; to read (3): {IMAGE}, analysis/a_tasks.csv" in issue
        assert "coverage.mark_blocked" in issue

    def test_removed_evidence_and_a_review_with_no_path_name_nothing_to_read(self, case):
        root, _log = case
        a = _reviewed(root, removed=["evidence/old.evtx"])
        b = _plain(root, OTHER)
        mark_needs_review(root, [b], reason="analyst context changed interpretation")
        issue, = _rv(_check())
        assert f"{_head(a)}: {DIFF}; its evidence was removed (1): evidence/old.evtx" in issue
        assert f"{_head(b, OTHER)}: analyst context changed interpretation. Settle each" in issue
        assert "to read" not in issue
        # Both ways are named: the read of what the finding cites, and the
        # removed row's own.
        assert "claim.revalidate(" in issue and "whose row says its evidence was removed" in issue

    def test_a_finding_whose_evidence_was_removed_is_settled_from_what_carries_it_now(self, case):
        root, _log = case
        a = _reviewed(root, removed=["evidence/old.evtx"])
        issue, = _rv(_check())
        assert f"{_head(a)}: {DIFF}; its evidence was removed (1): evidence/old.evtx. A finding" in issue
        # No read of a file that is gone, and no withdrawal held to one.
        for absent in ("read the evidence its row names", "claim.revalidate",
                       "the read shows it wrong"):
            assert absent not in issue
        at = [issue.index(w) for w in (
            "is settled from the evidence that carries it now",
            "misc.record_finding(supersedes=<id>, host=<its host>) citing the read",
            "claim.supersede(old_id=<id>", "when nothing in the case carries it any more")]
        assert at == sorted(at)

    def test_more_than_eight_are_counted_by_id(self, case):
        root, _log = case
        ids = [_reviewed(root, f"The task Updater{n} ran on CORP-WS01 at 2031-02-04 10:5{n}:00")
               for n in range(10)]
        issue, = _rv(_check())
        assert issue.startswith("Findings under review (10), ")
        assert f"| and 2 more: {', '.join(sorted(ids)[8:])}." in issue

    def test_two_unchanged_checks_say_the_same(self, case):
        from core.investigation_exit import (
            blocker_fingerprint,
            unchanged_blocker_verdicts,
        )

        root, log = case
        _reviewed(root, added=["evidence/b.evtx", "evidence/a.evtx"], changed=[TASKS])
        first, second = _check(), _check()
        assert first["blocking_issues"] == second["blocking_issues"]
        said = [e["conclusion"] for e in log._entries if e.get("tool") == "reason_pre_report_check"]
        assert blocker_fingerprint(said[0]) == blocker_fingerprint(said[1])
        assert unchanged_blocker_verdicts() == 2


class TestSettling:
    def test_a_re_validation_drops_it(self, case):
        root, log = case
        c = _reviewed(root)
        assert _rv(_check())
        r = _revalidate(root, c, [_read(log)])
        assert r["success"], r
        v = _check()
        assert v["ready_to_report"] and not _rv(v)

    def test_a_re_record_that_replaces_it_drops_it(self, case):
        root, _log = case
        c = _reviewed(root)
        new = _plain(root, STATEMENT.replace("10:54:25", "10:56:00"))
        assert G.supersede(root, c, new, reason="the export shows another time")["success"]
        assert not _rv(_check())

    def test_a_withdrawal_drops_it(self, case):
        root, _log = case
        c = _reviewed(root)
        assert _withdraw(root, c)["success"]
        assert not _rv(_check())

    def test_the_gate_writes_nothing(self, case):
        root, _log = case
        _reviewed(root)
        before = G.claim_graph_path(root).read_bytes()
        assert _rv(_check(apply=False))
        assert G.claim_graph_path(root).read_bytes() == before


class TestFollowers:
    def test_a_follower_is_counted_then_listed_once_its_base_is_replaced(self, case):
        root, log = case
        base = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        n = _promote(root, basis_ids=base)["node_id"]
        mark_needs_review(root, [base], reason=DIFF, hits={base: {"changed": [TASKS]}})
        assert reviews_open(root)["followers"] == [n]
        issue, = _rv(_check())
        assert issue.startswith("Findings under review (1), ")
        assert f"{n}:" not in issue and f"{n} " not in issue
        assert "1 more rest on these and return with them" in issue
        new = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:14")
        G.supersede(root, base, new, reason="the time was misread")
        issue, = _rv(_check())
        assert (f"{n}: basis {base} revised, now {new}; record it again: "
                f"claim.promote_conclusion(basis_ids={new}, supersedes={n})") in issue
        assert "return with them" not in issue

    def test_a_follower_whose_base_was_replaced_in_the_same_words_is_its_own_row(self, case):
        root, log = case
        base = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        n = _promote(root, basis_ids=base)["node_id"]
        mark_needs_review(root, [base], reason=DIFF, hits={base: {"changed": [TASKS]}})
        same = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        G.supersede(root, base, same, reason="recorded again with its citation")
        row, = reviews_open(root)["rows"]
        assert (row["id"], row["basis"], row["changed"]) == (n, [], [TASKS])
        assert row["reason"] == f"its basis {base} was replaced or withdrawn"
        assert "claim.revalidate(" in _rv(_check())[0]


class TestAConclusionWhoseBasisMoved:
    def test_a_withdrawn_basis_is_named_and_the_conclusion_is_promoted_again(self, case):
        root, log = case
        base = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        n = _promote(root, basis_ids=base)["node_id"]
        _withdraw(root, base)
        v = _check()
        issue, = _rv(v)
        assert (f"{n}: basis {base} withdrawn; record it again: claim.promote_conclusion("
                f"basis_ids=<the finding that carries it now>, supersedes={n})") in issue
        assert "claim.supersede(old_id=<id>" in issue and "revalidate" not in issue
        r = _revalidate(root, n, [_read(log, "dropper.exe 09:12")])
        assert not r["success"] and r["gate"] == "revalidation_basis"
        assert f"its basis {base} was withdrawn" in r["error"]
        assert f"supersedes={n})" in r["error"] and "claim.supersede(" in r["error"]
        assert G.load_graph(root)["nodes"][n]["status"] == "needs_review"
        new = _recorded(root, log, "dropper.exe was written to CORP-WS01 at 09:10")
        assert _promote(root, basis_ids=new, supersedes=n)["success"]
        assert not _rv(_check())

    def test_a_basis_left_standing_is_named_in_the_call(self, case):
        root, log = case
        a = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        b = _recorded(root, log, "CORP-WS01 connected to 203.0.113.7 at 09:20")
        n = _promote(root, basis_ids=f"{a},{b}", statement=(
            "dropper.exe ran on CORP-WS01 at 09:12 and the host connected to 203.0.113.7 at 09:20"))["node_id"]
        _withdraw(root, a)
        issue, = _rv(_check())
        assert (f"{n}: basis {a} withdrawn; record it again: "
                f"claim.promote_conclusion(basis_ids={b}, supersedes={n})") in issue

    def test_kept_words_whose_basis_was_reworded_are_not_re_validated(self, case):
        from agent.loop import Agent
        root, log = case
        base = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        n = _promote(root, basis_ids=base)["node_id"]
        new = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:14")
        G.supersede(root, base, new, reason="the time was misread")
        issue, = _rv(_check())
        assert f"{n}: basis {base} revised, now {new}; record it again" in issue
        r = _revalidate(root, n, [_read(log, "dropper.exe 09:12")])
        assert not r["success"] and r["gate"] == "revalidation_basis"
        assert f"it keeps the words of {base}, which {new} replaced with other words" in r["error"]
        assert f"claim.promote_conclusion(basis_ids={new}, supersedes={n})" in r["error"]
        # The report-phase ladder: a review the door raised, settled by a
        # re-promotion, is a move the first time.
        agent = SimpleNamespace(case_dir=root)
        before = Agent._report_done(agent)
        assert _promote(root, basis_ids=new, supersedes=n)["success"]
        assert Agent._report_done(agent) - before == {("review", n)}
        assert not _rv(_check())

    def test_a_conclusion_whose_basis_stands_is_re_validated_as_before(self, case):
        root, log = case
        base = _recorded(root, log, STATEMENT)
        n = _promote(root, basis_ids=base)["node_id"]
        mark_needs_review(root, [n], reason=DIFF, hits={n: {"changed": [TASKS]}})
        r = _revalidate(root, n, [_read(log)])
        assert r["success"], r


    def test_it_does_not_return_with_a_basis_that_stands(self, case):
        """A conclusion over two bases under review, one then withdrawn: the
        re-validation of the other does not bring it back."""
        root, log = case
        a = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        b = _recorded(root, log, "CORP-WS01 connected to 203.0.113.7 at 09:20")
        n = _promote(root, basis_ids=f"{a},{b}",
                     statement=("dropper.exe ran on CORP-WS01 at 09:12 and the host connected "
                                "to 203.0.113.7 at 09:20"))["node_id"]
        mark_needs_review(root, [a, b], reason=DIFF,
                          hits={a: {"changed": [TASKS]}, b: {"changed": [TASKS]}})
        assert reviews_open(root)["followers"] == [n]
        assert _withdraw(root, b)["success"]
        r = _revalidate(root, a, [_read(log, "dropper.exe ran on CORP-WS01 at 09:12")])
        assert r["success"] and r["also_revalidated"] == [], r
        node = G.load_graph(root)["nodes"][n]
        assert node["status"] == "needs_review" and b in node["basis_ids"]
        row, = reviews_open(root)["rows"]
        assert (row["id"], row["basis"], row["standing"]) == (n, [(b, "withdrawn")], [a])
        assert f"claim.promote_conclusion(basis_ids={a}, supersedes={n})" in _rv(_check())[0]

    def test_a_follower_whose_bases_all_stand_returns_with_them(self, case):
        root, log = case
        a = _recorded(root, log, "dropper.exe ran on CORP-WS01 at 09:12")
        b = _recorded(root, log, "CORP-WS01 connected to 203.0.113.7 at 09:20")
        n = _promote(root, basis_ids=f"{a},{b}",
                     statement=("dropper.exe ran on CORP-WS01 at 09:12 and the host connected "
                                "to 203.0.113.7 at 09:20"))["node_id"]
        mark_needs_review(root, [a], reason=DIFF, hits={a: {"changed": [TASKS]}})
        r = _revalidate(root, a, [_read(log, "dropper.exe ran on CORP-WS01 at 09:12")])
        assert r["success"] and r["also_revalidated"] == [n], r
        assert not _rv(_check())


class TestAFindingOfAnEarlierRun:
    """The graph outlives a start that clears the trace, and the reviews a
    start raises are on beliefs of the run before: such a claim has no
    finding entry in this trace."""
    NOW = ("The scheduled task Updater ran C:\\Windows\\Temp\\updater.exe as jane.doe "
           "at 2031-02-04 10:56:00")
    NOW_ROW = "Updater | C:\\Windows\\Temp\\updater.exe | jane.doe | 2031-02-04 10:56:00 | Ready"

    @staticmethod
    def _earlier(root):
        return G.upsert_claim_from_finding(
            root, statement=STATEMENT, confidence="LIKELY", host="CORP-WS01",
            finding_call_id=900_123, linked_call_id=900_122, input_call_ids=[900_122],
            analyst_call_ids=[900_122], fresh=True)["claim_id"]

    REVISED = ("The scheduled task Updater ran C:\\Windows\\Temp\\ps.exe as SYSTEM "
               "at 2031-02-05 07:30:00")
    REVISED_ROW = "Updater | C:\\Windows\\Temp\\ps.exe | SYSTEM | 2031-02-05 07:30:00 | Ready"

    def test_under_review_it_is_replaced_by_a_re_record_of_its_items_revised(self, case, monkeypatch):
        root, log = case
        c = self._earlier(root)
        mark_needs_review(root, [c], reason=DIFF, hits={c: {"changed": [TASKS]}})
        assert "misc.record_finding(supersedes=<id>, host=<its host>)" in _rv(_check())[0]
        call = _read(log, self.REVISED_ROW)
        r = _record(root, log, monkeypatch, description=self.REVISED, linked_call_id=call,
                    input_call_ids=[call], supporting_evidence=self.REVISED_ROW, supersedes=c)
        assert r["success"] and r["superseded_claim_id"] == c, r
        # Named by its claim: its finding call is no call of this trace.
        assert r["replaces_claim_id"] == c and "replaces_call_id" not in r
        nodes = G.load_graph(root)["nodes"]
        assert (nodes[c]["status"], nodes[c]["superseded_by"]) == ("superseded", r["claim_id"])
        assert not _rv(_check())

    def test_a_read_that_shows_it_wrong_refuses_the_replacement_and_names_the_withdrawal(
            self, case, monkeypatch):
        """Other values where its identifiers stood: a replacement would hand
        the refuted finding's indicator to the belief that refutes it."""
        root, log = case
        c = self._earlier(root)
        g = G.load_graph(root)
        g["nodes"][c]["indicators"] = [{"type": "file", "value": "C:\\Windows\\Temp\\ps.exe"}]
        G.save_graph(root, g)
        mark_needs_review(root, [c], reason=DIFF, hits={c: {"changed": [TASKS]}})
        call = _read(log, self.NOW_ROW)
        r = _record(root, log, monkeypatch, description=self.NOW, linked_call_id=call,
                    input_call_ids=[call], supporting_evidence=self.NOW_ROW, supersedes=c)
        assert not r["success"] and r["gate"] == "supersedes_target", r
        assert f"none of the identifiers it names (ps.exe) is in the rows of call {call}" in r["error"]
        assert f'claim.supersede(old_id="{c}", reason="shown wrong by call {call}' in r["error"]
        assert "without supersedes=" in r["error"]
        assert G.load_graph(root)["nodes"][c]["status"] == "needs_review"
        _withdraw(root, c)
        r = _record(root, log, monkeypatch, description=self.NOW, linked_call_id=call,
                    input_call_ids=[call], supporting_evidence=self.NOW_ROW)
        assert r["success"], r
        nodes = G.load_graph(root)["nodes"]
        assert not any(G.is_current_belief(n) and "ps.exe" in json.dumps(n.get("indicators") or [])
                       for n in nodes.values() if n.get("kind") == "claim")
        assert not _rv(_check())

    def test_standing_it_is_not_replaced_by_name(self, case, monkeypatch):
        root, log = case
        c = self._earlier(root)
        call = _read(log, self.NOW_ROW)
        r = _record(root, log, monkeypatch, description=self.NOW, linked_call_id=call,
                    input_call_ids=[call], supporting_evidence=self.NOW_ROW, supersedes=c)
        assert not r["success"] and r["gate"] == "supersedes_target", r
        assert "names no standing finding of this run" in r["error"]
        assert G.load_graph(root)["nodes"][c]["status"] == "new"

    def test_on_another_host_it_is_another_finding(self, case, monkeypatch):
        root, log = case
        c = self._earlier(root)
        mark_needs_review(root, [c], reason=DIFF, hits={c: {"changed": [TASKS]}})
        from tools._gates import supersedes_target
        ctx = SimpleNamespace(supersedes=c, log=log, host="CORP-DC01", description=self.NOW,
                              confidence="LIKELY")
        refusal = supersedes_target.check(ctx)
        assert refusal["gate"] == "supersedes_target"
        assert "names a finding on host CORP-WS01" in refusal["error"]
        assert getattr(ctx, "supersedes_entry", None) is None


class TestOnlyTheWrapUpRelaxesIt:
    def test_an_unresolvable_line_does_not(self, case):
        root, log = case
        c = _reviewed(root)
        log.record_reason_call("reason_synthesize", True,
                               f"BLOCKERS: the review of {c} is open\n"
                               f"UNRESOLVABLE: the review of {c} — {NO_READ}", {})
        v = _check()
        assert _rv(v) and not v["ready_to_report"]
        assert any(NO_READ in d for d in v["documented_limitations"])

    def test_the_repeat_backstop_does_not(self, case):
        root, log = case
        c = _reviewed(root)
        log.record_reason_call("reason_synthesize", True,
                               f"BLOCKERS: the review of {c} is not settled", {})
        verdicts = [_check() for _ in range(7)]
        assert all(_rv(v) for v in verdicts)
        relaxed = [v for v in verdicts if any("unchanged across" in w for w in v["warnings"])]
        # The run's own blocker became a limitation; the review stands alone.
        assert relaxed and all(v["blocking_issues"] == _rv(v) for v in relaxed)
        assert not any(d.startswith("Findings under review")
                       for v in verdicts for d in v["documented_limitations"])

    def test_the_wrap_up_turns_it_into_a_documented_limitation(self, case):
        root, log = case
        _reviewed(root)
        log.record_budget_wrapup("report_stall", 40, allow_synthesize_escape=True)
        v = _check()
        assert v["ready_to_report"] and not _rv(v)
        assert any(d.startswith("Findings under review (1)") for d in v["documented_limitations"])
        assert G.load_graph(root)["nodes"]  # the review stands for the report's mark
        assert reviews_open(root)["rows"]


def _shed(verdict):
    return [w for w in verdict["warnings"] if "withdrawn since the previous report check" in w]


class TestAWithdrawalWhileUnderReview:
    def test_with_no_read_of_the_named_evidence_it_is_named_as_shedding(self, case):
        root, _log = case
        a, _b = _reviewed(root), _reviewed(root, OTHER)
        _check()
        _withdraw(root, a)
        v = _check()
        warn, = _shed(v)
        assert _rv(v) and f"({a})" in warn
        assert f"{a} was under review, and no call read the evidence the review named" in warn

    def test_a_read_of_other_evidence_does_not_change_that(self, case):
        root, log = case
        a, _b = _reviewed(root), _reviewed(root, OTHER)
        _check()
        _read(log, ROW, ref="analysis/ws02_tasks.csv")
        _withdraw(root, a)
        assert f"{a} was under review" in _shed(_check())[0]

    def test_one_whose_evidence_was_removed_is_named_and_not_held_to_a_read(self, case):
        root, _log = case
        a, _b = _reviewed(root, removed=["evidence/old.evtx"]), _reviewed(root, OTHER)
        _check()
        _withdraw(root, a)
        warn, = _shed(_check())
        assert f"({a})" in warn and "under review" not in warn

    def test_after_a_read_of_the_named_evidence_it_is_the_reviews_own_exit(self, case):
        root, log = case
        a, _b = _reviewed(root), _reviewed(root, OTHER)
        _check()
        _read(log, "GoogleUpdateTaskMachineUA | GoogleUpdate.exe | SYSTEM | Ready")
        _withdraw(root, a)
        v = _check()
        assert _rv(v) and _shed(v) == []


    def test_a_recounted_image_counts_as_read_by_the_recounts_own_rule(self, case):
        from core import coverage_ledger as cl
        root, log = case
        (root / IMAGE).parent.mkdir(parents=True)
        (root / IMAGE).write_bytes(b"\0" * 4096)
        cl.build_coverage_ledger(root)
        a, b = (G.add_claim(root, text, host="CORP-WS01", enforce_validation=False)["node_id"]
                for text in ("CORP-WS01 disk image blocked: the filesystem does not open",
                             "CORP-WS01 disk image probed/blocked; no event log available"))
        mark_needs_review(root, [a, b], reason="coverage corrected",
                          hits={a: {"recounted": [IMAGE]}, b: {"recounted": [IMAGE]}})
        _check()
        log.record_tool_call("<py>:tsk_tsk_fsstat", False, False, 0, 1, evidence_ref=IMAGE,
                             stderr="Invalid magic value (offset 63)", failure_class="tool_error")
        _withdraw(root, a)
        assert f"{a} was under review" in _shed(_check())[0]
        log.record_tool_call("<py>:tsk_tsk_fls", True, False, 0, 0, evidence_ref=IMAGE,
                             stdout_excerpt="r/r 1290-128-1: Security.evtx\nd/d 64: Users")
        _withdraw(root, b)
        assert not any(b in w for w in _shed(_check()))


class TestACaseWithNoReview:
    @pytest.fixture
    def blocked(self, case):
        """A case another gate blocks: unread high-value artifacts."""
        from core.coverage_ledger import save_ledger
        root, log = case
        (root / ".atlas" / "evidence_links.json").write_text(json.dumps({
            "schema_version": "1.0", "entries": [{"label": "CORP-WS01"}]}), encoding="utf-8")
        (root / "analysis" / "listing.csv").write_text(
            "_host,ParentPath,FileName,FileSize\n"
            f"CORP-WS01,{LOGS},Security.evtx,20971520\n", encoding="utf-8")
        save_ledger(root, {"units": {"analysis/listing.csv": {
            "path": "analysis/listing.csv", "kind": "file", "status": "probed"}}})
        _plain(root)
        return root, log

    def test_the_verdict_is_the_one_the_gate_gives_without_the_reader(self, blocked, monkeypatch):
        def _never(*_a, **_k):
            raise AssertionError("no review stands: the issue is not built")
        monkeypatch.setattr("tools.reasoning._review_blocker", _never)
        with_reader = _check()
        monkeypatch.setattr("core.dependency_index.reviews_open",
                            lambda _case: {"rows": [], "followers": []})
        without = _check()
        assert len(with_reader["blocking_issues"]) == 1
        assert with_reader["blocking_issues"][0].startswith("High-value artifacts")
        for key in ("ready_to_report", "blocking_issues", "documented_limitations", "warnings"):
            assert with_reader[key] == without[key], key
        assert "under review" not in json.dumps(with_reader)

    def test_a_review_adds_one_issue_beside_the_other(self, blocked):
        root, _log = blocked
        before = _check()["blocking_issues"]
        c = G.add_claim(root, statement=OTHER, confidence="LIKELY", host="CORP-WS01")["node_id"]
        mark_needs_review(root, [c], reason=DIFF)
        after = _check()["blocking_issues"]
        assert [i for i in after if i not in _rv({"blocking_issues": after})] == before
        assert len(after) == len(before) + 1


def test_the_state_guidance_says_the_gate_holds(case):
    from core.investigation_state import build_current_investigation_state
    root, _log = case
    _reviewed(root)
    guidance = build_current_investigation_state(root)["report_writer_guidance"]
    line, = [g for g in guidance if "needs_review" in g]
    assert line.startswith("1 finding(s) or conclusion(s) are needs_review — the report gate "
                           "holds until each is settled: re-validate (claim.revalidate")
    assert "claim.promote_conclusion with supersedes=" in line and "limitation" not in line


def test_the_state_guidance_counts_what_the_gate_holds_on(case):
    """An observation under review is no finding the gate holds on: it is
    counted in the state and named in no gate sentence."""
    from core.investigation_state import build_current_investigation_state
    root, _log = case
    o = G.add_observation(root, "The task list export holds 41 rows", host="CORP-WS01")["node_id"]
    mark_needs_review(root, [o], reason=DIFF, hits={o: {"changed": [TASKS]}})
    state = build_current_investigation_state(root)
    assert [n["id"] for n in state["needs_review"]] == [o]
    assert not [g for g in state["report_writer_guidance"] if "needs_review" in g]
    assert not _rv(_check())
    _reviewed(root)
    line, = [g for g in build_current_investigation_state(root)["report_writer_guidance"]
             if "needs_review" in g]
    assert line.startswith("1 finding(s) or conclusion(s) are needs_review")

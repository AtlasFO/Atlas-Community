"""What a finding leaves unexplained is tracked: a review (reason.synthesize
under the point contract) is shown the claims, the analyst's statements and
each host's dated claims by code; it rules each statement by its id, names
a gap between two claims as a point, and closes a point only with a line
naming the claim that settles it. A point closed by a claim that left is
open again, a finish with open points or unruled statements and new
findings runs one review in-process, and the contents index answers what
changed on a host inside a window. Invented fixtures only (CORP-WS01,
CORP-DC01, CORP-FS01, jane.doe, svc-backup, dates in 2031)."""
from __future__ import annotations

import re
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import core.execution_log as elog
import tools.reasoning as R
from core import claim_graph as cg
from core import contents_index as ci
from core import review_rulings as RR
from core import work_order as W
from core.analyst_context import add_context, report_lines
from core.evidence_links import load_evidence_links, save_evidence_links
from tests.core.test_parsed_state import case  # noqa: F401 - the fixture
from tests.core.test_review_points import _label_id, _points, _review, three  # noqa: F401 - the fixture

T1, T2, T3 = "2031-03-04 10:22:00", "2031-03-04 12:40:00", "2031-03-04 12:55:00"


def _claim(root, statement, host="CORP-FS01", tier="LIKELY"):
    return cg.add_claim(root, statement, confidence=tier, host=host)["node_id"]


def _notes(root, rows):
    data = load_evidence_links(root)
    data["entries"] = [{"label": lab, "kind": "disk", "path": "", "alias_of": "", "notes": note} for lab, note in rows]
    save_evidence_links(root, data)


def _entry(cid):
    return next(e for e in elog.log._entries if e.get("call_id") == cid)


@pytest.fixture
def dated(three):
    """Two dated claims on CORP-FS01 with a span between them, one on CORP-DC01."""
    root, label = three
    a = _claim(root, f"At {T1} jane.doe logged on to CORP-FS01 from 10.0.0.7.")
    b = _claim(root, f"At {T2} an archive of the finance share was written on CORP-FS01.")
    c = _claim(root, "At 2031-03-04 09:00:00 svc-backup ran its nightly job on CORP-DC01.", host="CORP-DC01")
    return root, label, a, b, c


# ── the input the code builds ─────────────────────────────────────────────

def test_the_review_is_shown_the_claims_the_statements_and_each_hosts_spans(dated):
    root, _label, a, b, c = dated
    d = _claim(root, f"At {T3} the archive left CORP-FS01 for 203.0.113.9; its copy was made 2031-01-01 00:00:00.")
    ac = add_context(root, "An alert named 203.0.113.9 as a staging address.")["id"]
    _notes(root, [("CORP-FS01", "file server of the finance team"), ("CORP-DC01", "")])
    _r, seen = _review("BLOCKERS: None")
    user = seen["user"]
    en = next(s["id"] for s in RR.statements(root) if s["id"].startswith("en-"))
    assert f"{a} (-) [LIKELY] CORP-FS01 {T1}: At {T1} jane.doe logged on" in user
    assert f"{ac} (-): An alert named 203.0.113.9 as a staging address." in user
    assert f"{en} (CORP-FS01): CORP-FS01: file server of the finance team" in user
    # HOSTS is the names alone; the spans between a host's consecutive dated claims are a list of their own,
    # each with an id, longest first, one time per claim (the one it leads with).
    assert "HOSTS:\nCORP-DC01\nCORP-FS01\nCORP-WS01\n\n" in user
    spans = user.split("SPANS (", 1)[1].split("\n\n", 1)[0].splitlines()
    assert spans[0].endswith("S-id | host | earlier claim and its time .. later claim and its time | duration "
                             "[standing ruling]):")
    assert spans[1:] == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m", f"S2 | CORP-FS01 | {b} {T2} .. {d} {T3} | 15m"]
    assert (user.index("CLAIMS (") < user.index("STATEMENTS (") < user.index("HOSTS:")
            < user.index("EVIDENCE CLASSES") < user.index("SPANS (") < user.index("FINDINGS:\n"))
    assert "FINDING IDS" not in user
    assert _entry(seen["cid"])["review_input"]["statements"] == {
        s["id"]: s["digest"] for s in RR.statements(root)}


def test_each_block_is_cut_inside_its_share_with_a_notice_and_the_message_holds_the_bound(dated):
    root, *_ = dated
    for n in range(200):
        _claim(root, f"At 2031-03-05 {n % 24:02d}:{n % 60:02d}:00 host CORP-H{n % 30:02d} wrote file number {n} "
                     + "to its staging folder " * 4, host=f"CORP-H{n % 30:02d}")
    for n in range(40):
        add_context(root, f"Statement {n}: the account svc-{n} is thought to be used by the intruder " + "x" * 80)
    _r, seen = _review("BLOCKERS: None")
    seen.clear()

    def fake(system, user, **_kw):
        seen["user"] = user
        return {"success": True, "conclusion": "BLOCKERS: None"}
    with patch("core.execution_log.log", elog.log), patch("tools.reasoning._ask", side_effect=fake):
        R.reason_synthesize("F" * 30000, investigation_summary="S" * 20000)
    user = seen["user"]
    assert len(user) <= R._SYNTHESIZE_INPUT_CHARS
    assert "more claims not shown: the input bound" in user and "more statements not shown: the input bound" in user
    assert "more not listed: the input bound" in user
    blocks = user.split("\n\n")
    claims = next(b for b in blocks if b.startswith("CLAIMS ("))
    stmts = next(b for b in blocks if b.startswith("STATEMENTS ("))
    lists = user[user.index("HOSTS:"):user.index("\n\nFINDINGS:\n")]
    assert len(claims) <= R._synth_bound("claims") and len(stmts) <= R._synth_bound("statements")
    assert len(lists) <= R._synth_bound("review_lists")
    assert user.endswith("S" * R._synth_bound("coverage"))                 # the full summary share is kept
    assert user.split("FINDINGS:\n", 1)[1].count("F") >= int(R._SYNTHESIZE_INPUT_CHARS * R._SYNTHESIZE_FINDINGS_FLOOR)


def test_claims_a_point_or_ruling_names_are_kept_first_when_the_bound_cuts(three):
    root, _label = three
    ids = [_claim(root, f"Weak claim number {n} about CORP-FS01 " + "y" * 150, tier="SUSPECTED") for n in range(30)]
    rows = RR.claim_rows(cg.load_graph(root))
    text, listed = RR.claims_block(rows, 1200, first={ids[3]})
    assert ids[3] in listed and len(listed) < 30 and len(text) <= 1200
    assert f"{30 - len(listed)} more claims not shown" in text


# ── gaps ──────────────────────────────────────────────────────────────────

def test_a_gap_line_is_one_point_on_its_host_with_the_window_of_its_claim_pair(dated):
    root, _label, a, b, c = dated
    _r, seen = _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {b}..{a} | how the archive was built is not evidenced\n"
                       f"- GAP | corp-fs01 | {a}..{b} | nothing explains the two hours before the archive\n"
                       f"- GAP | - | - | how the intruder got the password is not evidenced\n"
                       f"- GAP | CORP-FS01 | {a}..{c} | a pair on two hosts\n"
                       f"- GAP | CORP-FS01 | {a}..{a} | a pair of one claim")
    pts = _points()
    assert [p["status"] for p in pts] == ["proposed"] * 4 and all(not p.get("tool") for p in pts)
    first = pts[0]["source_ref"]
    # The pair in time order whatever order the line wrote it in; the reworded repeat is the same point.
    assert first["point"] == "gap" and first["host"] == "CORP-FS01"
    assert {k: first["window"][k] for k in ("a", "b", "from", "to")} == {"a": a, "b": b, "from": T1, "to": T2}
    assert pts[1]["source_ref"]["host"] == "" and "window" not in pts[1]["source_ref"]
    assert "window" not in pts[2]["source_ref"] and "window" not in pts[3]["source_ref"]
    # The same lines again make no new point.
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | reworded once more\n"
            f"- GAP | - | - | how the intruder got the password is not evidenced")
    assert len(_points()) == 4


def test_a_window_needs_two_different_times(three):
    root, _label = three
    a = _claim(root, f"At {T1} jane.doe logged on to CORP-FS01.")
    b = _claim(root, f"At {T1} a service was installed on CORP-FS01.")
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | what ran in between")
    assert "window" not in _points()[0]["source_ref"]


def test_a_gap_window_is_counted_once_from_the_index_and_shown_as_data(dated):
    root, _label, a, b, _c = dated
    con = ci._connect(root, create=True)
    ci._insert_entries(con, "CORP-FS01", "evidence/disk/corp-fs01.raw", [
        {"path": "Users/jane.doe/a.zip", "name": "a.zip", "inode": "301-128-1", "volume": 0, "size": 10,
         "mtime": "2031-03-04T11:00:00Z", "crtime": "2031-03-04T11:00:00Z"},
        {"path": "Users/jane.doe/old.txt", "name": "old.txt", "inode": "302-128-1", "volume": 0, "size": 10,
         "mtime": "2031-02-01T08:00:00Z", "crtime": "2031-02-01T08:00:00Z"}], "image")
    con.commit()
    con.close()
    with patch("core.contents_index.window_counts", wraps=ci.window_counts) as counted:
        _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | nothing explains the two hours before the archive")
        _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | the same gap in other words")
        row = W.open_points(elog.log, str(root))[0]
        line = W.point_line(row)
        W.open_work_lines(W.open_work(elog.log, str(root)))
    assert counted.call_count == 1                                  # at creation, never per render or repeat
    call = ('tsk.index_find(host="CORP-FS01", changed_from="2031-03-04T10:22:00Z", '
            'changed_to="2031-03-04T12:40:00Z", state="unread")')
    assert line.startswith(f"P{row['id']} CORP-FS01 {T1}..{T2} between {a} and {b}, 1 index entries created or "
                           f"modified in it, 1 unread at the review ({call} lists them): ")
    assert line.endswith(f"; next: {W.GAP_STEP}")
    # A host the index lists no file of gets the window alone.
    assert ci.window_counts(root, "CORP-DC01", "2031-03-04", "2031-03-05") is None


def test_a_gap_line_lists_the_claims_that_state_a_moment_inside_its_window_and_closes_by_none(three):
    root, _label = three
    a = _claim(root, f"At {T1} jane.doe logged on to CORP-FS01 and at 2031-03-04 11:15:00 mapped the finance share.")
    b = _claim(root, f"At {T2} an archive of the finance share was written on CORP-FS01 after the {T1} logon.")
    inner = [_claim(root, f"At 2031-03-04 {t} jane.doe listed the finance share on CORP-FS01.")
             for t in ("10:40:00", "11:00:00", "11:30:00")]
    _claim(root, "At 2031-03-04 11:05:00 svc-backup ran its job on CORP-DC01.", host="CORP-DC01")
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | what jane.doe did between the logon and the archive")
    row = W.open_points(elog.log, str(root))[0]
    # Every moment a claim on the host states in the window, by moment, the bounds' own marked; not another host.
    assert row["inside"] == [(a, T1, True), (b, T1, True), (inner[0], "2031-03-04 10:40:00", False),
                             (inner[1], "2031-03-04 11:00:00", False), (a, "2031-03-04 11:15:00", False),
                             (inner[2], "2031-03-04 11:30:00", False), (b, T2, True)]
    line = W.point_line(row)
    # One claim per bound (b's mention of T1 is counted); the latest inner moment is counted.
    assert (f"; stated in it: {a} at {T1}, {inner[0]} at 2031-03-04 10:40:00, {inner[1]} at "
            f"2031-03-04 11:00:00, {a} at 2031-03-04 11:15:00, {b} at {T2} +2 (already stated: no finding restates "
            "them); next: ") in line
    assert "can close" not in line.split("; next: ")[0]
    # The report names only the moments strictly inside: its line names the bounds.
    report = "\n".join(W.report_lines(elog.log, str(root)))
    assert (f"; moments inside it that claims state: {inner[0]} at 2031-03-04 10:40:00, {inner[1]} at "
            f"2031-03-04 11:00:00, {a} at 2031-03-04 11:15:00 +1") in report
    # Listed, the bound still closes nothing: the review naming it leaves the point open.
    _review(f"POINTS:\n- P{row['id']} | closed | {a}\nBLOCKERS: None")
    assert [r["id"] for r in W.open_points(elog.log, str(root))] == [row["id"]]


def test_claims_sharing_one_bounds_second_never_push_the_other_bound_off_the_gap_line(three):
    # A logon and its privilege event recorded apart sit at one second; spans skip same-second pairs, so such
    # claims gather at a bound. The line shows one claim per bound, the window's own first, the rest counted.
    root, _label = three
    x = _claim(root, f"At {T1} special privileges were assigned to the new logon of jane.doe on CORP-FS01.")
    a = _claim(root, f"At {T1} jane.doe logged on to CORP-FS01 from 10.0.0.7.")
    for what in ("used NTLM", "was a network logon"):
        _claim(root, f"At {T1} the logon of jane.doe on CORP-FS01 {what}.")
    b = _claim(root, f"At {T2} an archive of the finance share was written on CORP-FS01.")
    i = _claim(root, "At 2031-03-04 11:10:00 jane.doe listed the finance share on CORP-FS01.")
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | what jane.doe did between the logon and the archive")
    row = W.open_points(elog.log, str(root))[0]
    assert row["inside"][0] == (a, T1, True) and (x, T1, True) in row["inside"] and row["inside"][-1] == (b, T2, True)
    assert (f"; stated in it: {a} at {T1}, {i} at 2031-03-04 11:10:00, {b} at {T2} +3 (already stated: no finding "
            "restates them); next: ") in W.point_line(row)


def test_a_gap_line_names_the_bounds_own_moments_as_stated_and_the_report_does_not(dated):
    # A read of the window returns the rows at its bounds too; the bound claims state those events, so the
    # analyst's line lists them as stated (else they read as unstated events inside the window).
    root, _label, a, b, _c = dated
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | what jane.doe did between the logon and the archive")
    row = W.open_points(elog.log, str(root))[0]
    assert row["inside"] == [(a, T1, True), (b, T2, True)]
    assert f"; stated in it: {a} at {T1}, {b} at {T2} (already stated: no finding restates them); next: " in (
        W.point_line(row))
    report = "\n".join(ln for ln in W.report_lines(elog.log, str(root)) if "Not determined" in ln)
    assert "between" in report and "moments inside it" not in report
    # A superseded bound states nothing any more: its moment is not listed.
    nb = _claim(root, "An archive of the finance share was written on CORP-FS01.")
    assert cg.supersede(root, b, nb, reason="re-recorded")["success"]
    assert W.open_points(elog.log, str(root))[0]["inside"] == [(a, T1, True)]


def test_a_moment_joined_to_its_date_by_at_closes_the_gap(dated):
    # Prose writes "on <date> at <time>": the gap's one close test (moment_inside) reads it as the joined form.
    root, _label, a, b, _c = dated
    lo, hi = T1, T2
    for said in ("On 2031-03-04 at 11:40:00 UTC jane.doe created a task on CORP-FS01.",
                 "On 2031-03-04 at 11:40 jane.doe created a task on CORP-FS01.",
                 "At 2031-03-04 11:40:00 jane.doe created a task on CORP-FS01."):
        assert RR.moment_inside(said, lo, hi), said
    for said in ("On 2031-03-04 at 10:22:00 jane.doe logged on to CORP-FS01.", "At 11:40 a task was created."):
        assert not RR.moment_inside(said, lo, hi), said
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | what jane.doe did between the logon and the archive")
    pid = W.open_points(elog.log, str(root))[0]["id"]
    c = _claim(root, "On 2031-03-04 at 11:40:00 UTC jane.doe created the scheduled task upd on CORP-FS01.")
    _review(f"POINTS:\n- P{pid} | closed | {c}\nBLOCKERS: None")
    assert W.open_points(elog.log, str(root)) == []


def test_a_gap_step_owes_nothing_and_asks_a_finding_only_for_an_unstated_event(dated):
    root, _label, a, b, _c = dated
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | nothing explains the two hours\n"
            "- GAP | CORP-FS01 | - | how the archive was built is not evidenced\n"
            "- GAP | - | - | how the intruder got the password is not evidenced")
    steps = {r["text"]: r["step"] for r in W.open_points(elog.log, str(root))}
    assert steps == {"nothing explains the two hours": W.GAP_STEP,
                     "how the archive was built is not evidenced": W.GAP_STEP_OPEN,
                     "how the intruder got the password is not evidenced": W.GAP_STEP_OPEN}
    for step in (W.GAP_STEP, W.GAP_STEP_OPEN):
        assert step.startswith("nothing is owed.") and "a finding that explains it" not in step
        assert "its host" not in step and "A read that shows nothing needs no finding" in step
    assert "with its time inside the window" in W.GAP_STEP and "window" not in W.GAP_STEP_OPEN


def test_a_gap_point_defers_the_finish_once_and_never_goes_moot(dated, monkeypatch):
    from core.investigation_tasks import load_tasks, save_tasks
    root, _label, a, b, _c = dated
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    save_tasks(root, {"tasks": [{"id": "T1", "text": "What happened on CORP-FS01?", "status": "open"}]})
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | nothing explains the two hours before the archive")
    pid = _points()[0]["call_id"]
    work = W.open_work(elog.log, str(root))
    assert ("point", pid) in W.open_work_keys(work)
    assert any(f"P{pid} CORP-FS01" in ln for ln in W.open_work_lines(work))
    data = load_tasks(root)
    data["tasks"][0]["status"] = "answered"
    save_tasks(root, data)
    W.moot_items(elog.log, str(root))
    assert _points()[0]["status"] == "proposed"


def test_the_per_turn_block_names_the_open_gap_and_statement_points_and_counts_the_rest(dated):
    root, label, a, b, _c = dated
    _r, seen = _review("BLOCKERS: None")
    assert W.point_header_lines(elog.log, str(root)) == []
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated\n"
            + "\n".join(f"- GAP | CORP-FS01 | - | gap number {n} is not evidenced" for n in range(5)))
    lines = W.point_header_lines(elog.log, str(root))
    assert lines[0] == W.POINTS_OPEN_HEAD and len(lines) == 1 + W.POINTS_OPEN_SHOWN + 1
    assert all("gap number" in ln for ln in lines[1:4]) and lines[-1] == "- +2 more review points"
    assert not any("the logon is not dated" in ln for ln in lines)            # a class point is in its class's line
    loop = _loop()
    loop.case_dir = str(root)
    with patch("core.execution_log.log", elog.log), \
            patch.object(W, "point_header_lines", wraps=W.point_header_lines) as read:
        assert loop._open_point_lines() == lines
        _review("BLOCKERS:\n- GAP | CORP-FS01 | - | gap number 9 is not evidenced")
        assert loop._open_point_lines()[-1] == "- +3 more review points"     # the next turn sees the new point


# ── one close rule ────────────────────────────────────────────────────────

def test_a_close_line_may_name_the_trace_id_of_the_finding_behind_the_claim(dated):
    root, _label, a, b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    fid = elog.log.record_finding("7z.exe built the archive on CORP-FS01", "LIKELY", source="test")
    built = cg.add_claim(root, "At 2031-03-04 12:30:00 7z.exe built the archive on CORP-FS01.", confidence="LIKELY",
                         host="CORP-FS01", enforce_validation=False)["node_id"]
    graph = cg.load_graph(root)
    graph["nodes"][built]["source_finding_call_id"] = fid
    cg.save_graph(root, graph)
    _r, seen = _review(f"BLOCKERS:\n- P{pid} | closed | [999]")           # an id CLAIMS does not hold
    assert f"{built} ({fid}) [LIKELY] CORP-FS01" in seen["user"] and _points()[0]["status"] == "proposed"
    _review(f"BLOCKERS:\n- P{pid} | closed | not yet: {fid} logons are still unexplained")
    assert _points()[0]["status"] == "proposed"                             # a number in prose names no finding
    _review(f"BLOCKERS:\n- P{pid} | closed | [{fid}]")
    assert _points()[0]["status"] == "resolved" and _points()[0]["source_ref"]["closed_by"] == [built]


def test_a_point_is_closed_from_the_points_section_and_one_ruled_open_stays_open(dated):
    root, _label, _a, _b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced\n"
            "- GAP | CORP-FS01 | - | where the archive went is not evidenced")
    made, went = (next(p["call_id"] for p in _points() if word in p["why"]) for word in ("built", "went"))
    built = cg.add_claim(root, "At 2031-03-04 12:30:00 7z.exe built the archive on CORP-FS01.", confidence="LIKELY",
                         host="CORP-FS01", enforce_validation=False)["node_id"]
    _r, seen = _review(f"POINTS:\n- P{made} | closed | {built}\n- P{went} | open | -\nBLOCKERS: None")
    assert "rule each by its id in the POINTS section" in seen["user"]
    state = {p["call_id"]: p["status"] for p in _points()}
    assert state == {made: "resolved", went: "proposed"}, state


def test_a_point_closed_by_a_claim_that_left_is_open_again_until_a_standing_claim_closes_it(dated):
    root, _label, a, b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    _review(f"BLOCKERS:\n- P{pid} | closed | {b}")
    assert not W.open_points(elog.log, str(root))
    cg.supersede(root, b, reason="the archive time was read from the wrong column")
    rows = W.open_points(elog.log, str(root))
    assert [r["id"] for r in rows] == [pid] and _points()[0]["status"] == "resolved"      # status untouched
    assert any(ln.startswith("- Not determined (review, call ") for ln in W.report_lines(elog.log, str(root)))
    with patch("core.execution_log.log", elog.log):
        assert f"P{pid} CORP-FS01" in R._blocker_items_warning(list(elog.log._entries))
    _r, seen = _review(f"BLOCKERS:\n- P{pid} | closed | {a}")
    assert f"P{pid} | GAP | CORP-FS01 | - | " in seen["user"]               # shown again, so it can be closed
    assert not W.open_points(elog.log, str(root)) and _points()[0]["source_ref"]["closed_by"] == [a]


def test_a_gap_does_not_close_by_the_two_claims_that_bound_it(dated):
    root, _label, a, b, _c = dated
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | nothing explains the two hours before the archive")
    pid = _points()[0]["call_id"]
    _review(f"BLOCKERS:\n- P{pid} | closed | {a}, {b}")
    assert _points()[0]["status"] == "proposed"
    mid = _claim(root, "At 2031-03-04 11:30:00 7z.exe ran under jane.doe on CORP-FS01.")
    _review(f"BLOCKERS:\n- P{pid} | closed | {b}, {mid}")
    assert _points()[0]["status"] == "resolved" and _points()[0]["source_ref"]["closed_by"] == [mid]


def test_a_claim_folded_into_its_twin_keeps_its_close_and_its_ruling_until_the_twin_leaves(stated):
    s = stated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    _review(_rule(s).replace("BLOCKERS: None", f"BLOCKERS:\n- P{pid} | closed | {s.a}"))

    def gap_open():
        return pid in [r["id"] for r in W.open_points(elog.log, str(s.root))]
    assert not gap_open()
    twin = _claim(s.root, f"At {T1} jane.doe logged on to CORP-FS01 over RDP from 10.0.0.7.")
    third = _claim(s.root, f"At {T1} jane.doe logged on to CORP-FS01 with a service ticket.")
    graph = cg.load_graph(s.root)
    graph["nodes"][s.a]["source_finding_call_id"] = 41
    graph["nodes"][twin].update(source_finding_call_id=42, merged_finding_call_ids=[41])
    cg.save_graph(s.root, graph)
    cg.supersede(s.root, s.a, twin, reason=f"the same finding as {twin}: they share the identifiers of one event")
    assert not gap_open()                                                   # the content stands in the twin
    ruled = RR.standing(elog.log, s.root)[s.alert]
    assert ruled["verdict"] == "supported" and ruled["claims"] == [twin]
    assert s.alert not in RR.unruled(elog.log, s.root)
    # A successor that does not carry the finding (a revision) leaves the close and the ruling.
    cg.supersede(s.root, twin, third, reason="the logon type was misread")
    assert gap_open() and RR.standing(elog.log, s.root)[s.alert]["verdict"] == "not determined"


def test_a_number_in_prose_names_no_claim_and_a_field_of_ids_alone_names_trace_ids():
    rows = [{"id": "C0001", "findings": [4624]}, {"id": "C0002", "findings": [3]}, {"id": "C0003", "findings": [15]},
            {"id": "C0004", "findings": [7]}]
    assert RR.claim_refs("no claim yet; still open after 3 reviews", rows) == []
    assert RR.claim_refs("event 4624 at 10:42 shows 3 logons", rows) == []
    assert RR.claim_refs("4624 logon in C0003 explains it", rows) == ["C0003"]
    assert RR.claim_refs("3, 15", rows) == ["C0002", "C0003"] and RR.claim_refs("[3] and 15.", rows) == ["C0002", "C0003"]
    assert RR.claim_refs("[3] shows the build; finding 15 and F-7 too, #4624 as well", rows) == [
        "C0002", "C0003", "C0004", "C0001"]
    assert RR.claim_refs("by C0003, call 7", rows) == ["C0003"]
    shown = {"ac-0001": "d1"}
    assert RR.rule("STATEMENTS:\n- ac-0001 | contradicted | 4624 logon in C0003 shows 3 sessions", shown, rows)[0][
        "claims"] == ["C0003"]


def test_a_point_of_an_earlier_review_is_in_the_next_reviews_input_warning_and_stands_note(dated, monkeypatch):
    root, _label, a, b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    _r, second = _review("BLOCKERS: None")
    assert f"P{pid} | GAP | CORP-FS01" in second["user"] and _points()[0]["status"] == "proposed"
    with patch("core.execution_log.log", elog.log):
        w = R._blocker_items_warning(list(elog.log._entries))
    assert f"P{pid} CORP-FS01" in w and R.POINT_SETTLES in w
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "1")
    r, _s = _review("BLOCKERS: None")
    assert r.get("synthesis_stands") == second["cid"] and f"P{pid} CORP-FS01" in r["note"]


# ── statements ────────────────────────────────────────────────────────────

@pytest.fixture
def stated(dated):
    root, label, a, b, c = dated
    hunch = add_context(root, "The service desk suspects jane.doe's password was phished in February.")["id"]
    alert = add_context(root, "An alert named 10.0.0.7 as the source of the first logon.")["id"]
    role = add_context(root, "svc-backup is the backup service account and runs nightly.")["id"]
    _notes(root, [("CORP-FS01", "file server of the finance team"),
                  ("CORP-DC01", "the intruder is thought to have reached it first")])
    en = {s["label"]: s["id"] for s in RR.statements(root) if s["id"].startswith("en-")}
    return SimpleNamespace(root=root, a=a, b=b, c=c, hunch=hunch, alert=alert, role=role, en=en)


def _rule(s, hunch="not determined | -", alert=None, extra=""):
    alert = alert or f"supported | {s.a}"
    return (f"STATEMENTS:\n- {s.hunch} | {hunch}\n- {s.alert} | {alert}\n- {s.role} | context | -\n"
            f"- {s.en['CORP-FS01']} | context | -\n- {s.en['CORP-DC01']} | not determined | -\n"
            f"- ac-9999 | supported | {s.a}\n{extra}BLOCKERS: None")


def test_each_statement_is_ruled_by_its_id_and_a_not_determined_one_is_a_point(stated):
    s = stated
    _r, seen = _review(_rule(s))
    rulings = {r["id"]: r for r in _entry(seen["cid"])["statement_rulings"]}
    assert set(rulings) == {s.hunch, s.alert, s.role, *s.en.values()}       # an id it was not shown is dropped
    assert rulings[s.alert]["verdict"] == "supported" and rulings[s.alert]["claims"] == [s.a]
    pts = {p["source_ref"]["statement"]: p for p in _points()}
    assert set(pts) == {s.hunch, s.en["CORP-DC01"]}                          # context makes no point
    assert pts[s.en["CORP-DC01"]]["source_ref"]["host"] == "CORP-DC01"
    row = next(p for p in W.open_points(elog.log, str(s.root)) if p["statement"] == s.hunch)
    assert W.point_line(row).startswith(f"P{row['id']} statement {s.hunch}, not determined: ")
    assert W.point_line(row).endswith(f"; next: {W.STATEMENT_STEP}")
    # The next review is shown each statement with its standing ruling, and no statement point among the points.
    _r, again = _review("BLOCKERS: None")
    assert f" [supported by {s.a}, call {seen['cid']}]" in again["user"]
    assert f" [not determined, call {seen['cid']}]" in again["user"] and "| STATEMENT |" not in again["user"]
    assert _entry(again["cid"])["review_input"]["points"] == []
    # A review that leaves a statement out changes no ruling and closes no point.
    assert RR.standing(elog.log, s.root)[s.alert]["call_id"] == seen["cid"]
    assert {p["status"] for p in _points()} == {"proposed"}


def test_a_verdict_naming_no_current_claim_is_stored_as_not_determined(stated):
    s = stated
    _r, seen = _review(_rule(s, alert="supported | C9999"))
    r = next(r for r in _entry(seen["cid"])["statement_rulings"] if r["id"] == s.alert)
    assert r["verdict"] == "not determined" and r["unnamed"] == "supported" and r["claims"] == []
    assert s.alert in {p["source_ref"]["statement"] for p in _points()}


def test_a_statement_point_closes_by_a_later_ruling_and_a_flip_back_is_open_again(stated):
    s = stated
    _review(_rule(s))
    first = next(p for p in _points() if p["source_ref"]["statement"] == s.hunch)
    _r, seen = _review(_rule(s, hunch=f"contradicted | {s.b}"))
    closed = next(p for p in _points() if p["call_id"] == first["call_id"])
    assert closed["status"] == "resolved" and closed["source_ref"]["closed_by"] == [s.b]
    assert f"ruled it contradicted by {s.b}" in closed["outcome"]
    # A close line never closes a statement point: its ruling does.
    other = next(p for p in _points() if p["source_ref"]["statement"] == s.en["CORP-DC01"])
    _review(f"BLOCKERS:\n- P{other['call_id']} | closed | {s.a}")
    assert next(p for p in _points() if p["call_id"] == other["call_id"])["status"] == "proposed"
    # Back to not determined: a new point of the statement, the old one stays closed.
    _review(_rule(s))
    mine = [p for p in _points() if p["source_ref"]["statement"] == s.hunch]
    assert [p["status"] for p in mine] == ["resolved", "proposed"]
    assert [r["statement"] for r in W.open_points(elog.log, str(s.root))].count(s.hunch) == 1


def test_a_ruling_whose_claims_all_left_reads_as_not_determined_and_is_owed_again(stated):
    s = stated
    _r, seen = _review(_rule(s))
    assert s.alert not in RR.unruled(elog.log, s.root)
    cg.supersede(s.root, s.a, reason="the logon row belongs to another day")
    got = RR.standing(elog.log, s.root)[s.alert]
    assert got["verdict"] == "not determined" and got["stale"] == [s.a] and got["claims"] == []
    assert s.alert in RR.unruled(elog.log, s.root)
    _r, again = _review("BLOCKERS: None")
    assert f" [not determined: {s.a} no longer stands, call {seen['cid']}]" in again["user"]


def test_a_table_note_keeps_its_id_through_a_reorder_and_an_edited_note_takes_no_old_ruling(stated):
    s = stated
    _review(_rule(s))
    assert RR.standing(elog.log, s.root)[s.en["CORP-DC01"]]["verdict"] == "not determined"
    _notes(s.root, [("CORP-DC01", "the intruder is thought to have reached it first"),
                    ("CORP-FS01", "file server of the finance team, rebuilt in January")])
    now = {st["label"]: st["id"] for st in RR.statements(s.root) if st["id"].startswith("en-")}
    assert now["CORP-DC01"] == s.en["CORP-DC01"] and now["CORP-FS01"] != s.en["CORP-FS01"]
    standing = RR.standing(elog.log, s.root)
    assert s.en["CORP-DC01"] in standing and now["CORP-FS01"] not in standing
    assert now["CORP-FS01"] in RR.unruled(elog.log, s.root)
    # A statement that left: its point is no longer open.
    _notes(s.root, [("CORP-FS01", "file server of the finance team")])
    assert s.en["CORP-DC01"] not in {r["statement"] for r in W.open_points(elog.log, str(s.root))}


def test_a_statement_added_or_changed_makes_a_new_review_due(three, monkeypatch):
    root, _label = three
    before = R._findings_fingerprint(elog.log)
    add_context(root, "The service desk suspects jane.doe's password was phished in February.")
    after = R._findings_fingerprint(elog.log)
    assert after != before
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    assert R._findings_fingerprint(elog.log) == before


def test_the_ruling_lines_parse_in_the_forms_a_model_writes(three):
    text = ("Punch list ...\n**STATEMENTS:**\n- ac-0001 | Supported | C0003, C0007\n* `ac-0002` | NOT DETERMINED | -\n"
            "ac-0003 | context\n- ac-0004 | plausible | C0001\n- prose with no field\n"
            "BLOCKERS:\n- EVIDENCE | CORP-FS01 | L1 | not established\n- ac-0005 | supported | C0001")
    assert RR.parse_rulings(text) == [
        {"id": "ac-0001", "verdict": "supported", "claims": "C0003, C0007"},
        {"id": "ac-0002", "verdict": "not determined", "claims": "-"},
        {"id": "ac-0003", "verdict": "context", "claims": ""}]
    assert RR.parse_rulings("BLOCKERS: None") == []
    # The input's (host) beside the id, the standing-ruling form echoed, a prose line inside the section,
    # ``:`` after a bare id; the input's own line (id (host): text) is no ruling.
    echoed = ("STATEMENTS:\n- ac-0001 (CORP-DC01) | supported | C0003\n- ac-0002 | supported by C0003, call 7 |\n"
              "Reason: the logon shows it\n- en-0a1b2c3d: not determined\n"
              "- ac-0006 (CORP-FS01): Supported by the service desk ticket\n- ac-0007 | contradicted by C0002\n"
              "BLOCKERS: None")
    assert RR.parse_rulings(echoed) == [
        {"id": "ac-0001", "verdict": "supported", "claims": "C0003"},
        {"id": "ac-0002", "verdict": "supported", "claims": "by C0003, call 7"},
        {"id": "en-0a1b2c3d", "verdict": "not determined", "claims": ""},
        {"id": "ac-0007", "verdict": "contradicted", "claims": "by C0002"}]


# ── the review a finish owes ──────────────────────────────────────────────

def _loop():
    from agent.loop import Agent
    loop = Agent.__new__(Agent)
    loop.events = []
    loop._log = loop.events.append
    loop._spine_summary = lambda entries: "summary"
    return loop


def _run(loop, conclusion):
    seen: dict = {}

    def fake(system, user, **_kw):
        seen["user"] = user
        cid = elog.log.record_reason_call("reason_synthesize", True, conclusion, {})
        return {"success": True, "conclusion": conclusion, "_atlas_call_id": cid}
    with patch("core.execution_log.log", elog.log), patch("tools.reasoning._ask", side_effect=fake) as asked:
        loop._maybe_rereview()
    return asked.call_count, seen


def test_a_finding_after_a_point_makes_the_finish_run_one_review_that_can_close_it(dated):
    root, _label, a, b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    loop = _loop()
    assert _run(loop, "BLOCKERS: None")[0] == 0                              # nothing recorded since: no call
    fid = elog.log.record_finding("7z.exe built the archive on CORP-FS01", "LIKELY", source="test")
    calls, seen = _run(loop, f"BLOCKERS:\n- P{pid} | closed | {b}")
    assert calls == 1 and f"[{fid}] LIKELY: 7z.exe built the archive" in seen["user"]
    assert _points()[0]["status"] == "resolved"
    review = next(e for e in reversed(elog.log._entries) if e.get("type") == "reason_call")
    assert review["source"] == "loop" and loop.events[-1]["event"] == "rereview"
    assert _run(loop, "BLOCKERS: None")[0] == 0                              # the same findings: no second call


def test_an_unruled_statement_alone_makes_the_review_due_and_an_unruling_review_is_not_repeated(dated):
    root, *_ = dated
    _review("BLOCKERS: None")
    loop = _loop()
    assert _run(loop, "BLOCKERS: None")[0] == 0
    sid = add_context(root, "The service desk suspects jane.doe's password was phished in February.")["id"]
    with patch("core.execution_log.log", elog.log):
        assert R.rereview_due(elog.log)[0]
    assert _run(loop, "BLOCKERS: None")[0] == 1                              # it rules nothing
    assert sid in RR.unruled(elog.log, root)
    assert _run(loop, "BLOCKERS: None")[0] == 0                              # once per findings


def test_in_a_phase_the_review_refuses_in_nothing_is_called_and_no_refusal_is_recorded(dated):
    root, *_ = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    elog.log.record_finding("7z.exe built the archive on CORP-FS01", "LIKELY", source="test")
    # Back to Collect as the log enters a phase (a stay names none it holds).
    elog.log.record_dair_call("Report", "", True, "Collect", "", "push", "")
    before = len(elog.log._entries)
    loop = _loop()
    assert _run(loop, "BLOCKERS: None")[0] == 0
    assert len(elog.log._entries) == before                                 # no call, no abandon entry
    assert loop.events == [{"event": "rereview_skipped", "reason": "phase Collect"}]
    assert _run(loop, "BLOCKERS: None")[0] == 0 and len(loop.events) == 1    # the skip is logged once


def test_the_close_out_hold_reads_its_keys_after_the_review(dated, monkeypatch):
    """A review inside the hold's turn opens a point: the key set stored for
    the next turn holds it, so the next turn, which closes another point
    and opens none, is still a turn that closed work (held)."""
    root, _label, a, b, _c = dated
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    p0 = _points()[0]["call_id"]
    loop = _loop()
    loop.case_dir = str(root)
    loop._nudge = lambda *a, **k: None
    loop._load_leave_tool = lambda: None
    loop._load_namespaces_for = lambda refs, turn=None: []
    script = [f"BLOCKERS:\n- P{p0}\n- GAP | CORP-FS01 | - | where the archive went is not evidenced",
              f"BLOCKERS:\n- P{p0} | closed | {b}"]

    def fake(system, user, **_kw):
        conclusion = script.pop(0)
        cid = elog.log.record_reason_call("reason_synthesize", True, conclusion, {})
        return {"success": True, "conclusion": conclusion, "_atlas_call_id": cid}
    with patch("core.execution_log.log", elog.log), patch("tools.reasoning._ask", side_effect=fake):
        elog.log.record_finding("7z.exe built the archive on CORP-FS01", "LIKELY", source="test")
        # each simulated turn is an answered reply with calls (both counters)
        loop._model_calls = loop._model_replies = 1
        assert loop._close_out_held(1, wall_expired=False) is True          # the review opened a second point
        p1 = next(p["call_id"] for p in _points() if p["call_id"] != p0)
        assert {("point", p0), ("point", p1)} <= loop._close_hold[0]
        elog.log.record_finding("the archive was copied to a USB disk from CORP-FS01", "LIKELY", source="test")
        loop._model_calls = loop._model_replies = 2
        assert loop._close_out_held(2, wall_expired=False) is True          # one closed, none new: still held
        assert ("point", p0) not in loop._close_hold[0] and not script
        loop._model_calls = loop._model_replies = 3
        assert loop._close_out_held(3, wall_expired=False) is False         # a turn that closed nothing ends it


# ── the index window ──────────────────────────────────────────────────────

@pytest.fixture
def indexed(case):
    root, _eid, _label = case
    con = ci._connect(root, create=True)
    rows = [("lo.txt", "2031-03-04T10:22:00Z", "2031-01-01T00:00:00Z"),      # modified at the lower bound
            ("hi.txt", "2031-01-01T00:00:00Z", "2031-03-04T12:40:00Z"),      # created at the upper bound
            ("before.txt", "2031-03-04T10:21:59Z", "2031-03-04T10:21:59Z"),
            ("after.txt", "2031-03-04T12:40:01Z", "2031-03-04T12:40:01Z"),
            ("night.txt", "2031-03-04T23:59:59Z", ""),
            ("undated.txt", "", "")]
    ci._insert_entries(con, "CORP-WS01", "evidence/disk/corp-ws01.raw", [
        {"path": f"Users/jane.doe/{n}", "name": n, "inode": f"{400 + i}-128-1", "volume": 0, "size": 10,
         "mtime": m, "crtime": c} for i, (n, m, c) in enumerate(rows)], "image")
    con.commit()
    con.close()
    return root


def _names(res):
    return sorted(r["path"].rsplit("/", 1)[-1] for r in res["rows"])


def test_the_window_is_inclusive_on_the_modified_and_the_created_time(indexed):
    root = indexed
    both = ci.find(root, host="CORP-WS01", changed_from="2031-03-04T10:22:00Z", changed_to="2031-03-04T12:40:00Z")
    assert _names(both) == ["hi.txt", "lo.txt"] and both["total"] == 2
    assert _names(ci.find(root, host="CORP-WS01", changed_from="2031-03-04T12:40:01Z")) == ["after.txt", "night.txt"]
    upto = ci.find(root, host="CORP-WS01", changed_to="2031-03-04T10:21:59Z")
    assert "undated.txt" not in _names(upto) and "before.txt" in _names(upto)
    # A date is its whole day; an offset is converted; no zone is read as UTC.
    assert "night.txt" in _names(ci.find(root, host="CORP-WS01", changed_from="2031-03-04", changed_to="2031-03-04"))
    assert _names(ci.find(root, host="CORP-WS01", changed_from="2031-03-04T12:22:00+02:00",
                          changed_to="2031-03-04 12:40")) == ["hi.txt", "lo.txt"]
    shape = ci.find_summary(root, host="CORP-WS01", changed_from="2031-03-04T10:22:00Z",
                            changed_to="2031-03-04T12:40:00Z")
    assert shape["total_files"] == 2
    assert ci._public_row(both["rows"][0])["created"] in ("2031-01-01T00:00:00Z", "2031-03-04T12:40:00Z")
    # With no window the clause is as it was.
    assert ci._find_where("x", "CORP-WS01", "Users") == ci._find_where("x", "CORP-WS01", "Users", "", "", "")
    assert "mtime" not in ci._find_where("x", "CORP-WS01")[0]


def test_a_window_is_counted_by_the_database_and_annotated_one_chunk_at_a_time(indexed, monkeypatch):
    import core.artifact_value as AV
    root = indexed
    monkeypatch.setattr(ci, "_WINDOW_CHUNK", 2)
    with patch.object(ci, "_annotate", wraps=ci._annotate) as annotated, \
            patch.object(AV, "read_calls", wraps=AV.read_calls) as reads, \
            patch.object(AV, "_first_reads", wraps=AV._first_reads) as first:
        assert ci.window_counts(root, "CORP-WS01", "2031-03-04", "2031-03-04") == {"changed": 5, "unread": 5}
    # Five entries in chunks of two; the trace's reads and what is derived from them taken once.
    assert annotated.call_count == 3 and reads.call_count == 1 and first.call_count == 1
    assert max(len(c.args[2]) for c in annotated.call_args_list) == 2
    assert ci.window_counts(root, "CORP-WS01", "2031-05-01", "2031-05-02") == {"changed": 0, "unread": 0}


def test_a_bound_in_no_form_is_refused_naming_the_form(indexed, monkeypatch):
    import tools.sleuthkit as sk
    with pytest.raises(ValueError, match="ISO time"):
        ci.window_bound("last tuesday")
    assert ci.window_bound("") == "" and ci.window_bound("2031-03-04", end=True) == "2031-03-04T23:59:59Z"
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(indexed))
    r = sk.tsk_index_find(host="CORP-WS01", changed_from="yesterday")
    assert r == {"success": False, "gate": "window_form", "error": ci.WINDOW_FORM}
    ok = sk.tsk_index_find(host="CORP-WS01", changed_from="2031-03-04T10:22:00Z", changed_to="2031-03-04T12:40:00Z",
                           summary=False)
    assert ok["success"] and ok["total"] == 2 and {"modified", "created"} <= set(ok["rows"][0])


# ── the report ────────────────────────────────────────────────────────────

def test_the_report_states_gaps_and_ruled_statements(stated):
    s = stated
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {s.a}..{s.b} | nothing explains the two hours before the archive")
    _r, seen = _review(_rule(s, hunch=f"contradicted | {s.b}"))
    lines = W.report_lines(elog.log, str(s.root))
    gap = next(ln for ln in lines if "nothing explains the two hours" in ln)
    assert gap.startswith("- Not determined (review, call ") and f"; CORP-FS01 {T1}..{T2} between {s.a} and {s.b}" in gap
    assert gap.endswith("; 0 tool call(s) followed, 1 later review(s) were shown it")
    assert any(ln.startswith("- Not determined (review, call ") and f"statement {s.en['CORP-DC01']} " in ln
               and "; CORP-DC01; " in ln for ln in lines)
    host = W.report_lines(elog.log, str(s.root), host="CORP-DC01")
    assert any(s.en["CORP-DC01"] in ln for ln in host) and not any("two hours" in ln for ln in host)
    verdicts = RR.standing(elog.log, s.root)
    findings = [{"id": s.a, "finding_id": "F-001"}]                          # the report shows one of the two claims
    said = f"(review, call {seen['cid']})"
    en = report_lines(s.root, findings, "en", verdicts=verdicts)
    assert en[0].endswith("or context (a statement about the environment no finding bears on).")
    body = en[2:]
    assert body[0].startswith(f"- `{s.hunch}`: ") and body[0].endswith(f" — contradicted {said}")   # claim not shown
    assert body[1].startswith(f"- `{s.en['CORP-DC01']}` (CORP-DC01): ") and body[1].endswith(f" — not determined {said}")
    assert any(ln.startswith(f"- `{s.alert}`: ") and ln.endswith(f" — supported by F-001 {said}") for ln in body)
    assert any(ln.startswith(f"- `{s.role}`: ") and "context: describes the environment" in ln for ln in body)
    assert not any(s.en["CORP-FS01"] in ln for ln in body)                   # a context note is not listed
    de = report_lines(s.root, findings, "de", verdicts=verdicts)
    assert any(ln.endswith(f" — gestützt durch F-001 (Review, Aufruf {seen['cid']})") for ln in de)
    assert any(ln.endswith(f" — nicht geklärt (Review, Aufruf {seen['cid']})") for ln in de)
    # A statement no review ruled says so: on its line when a finding links to it (here by citing its id),
    # else under the lead of the statements nothing links to. With no review at all the block is the join.
    new = add_context(s.root, "The vendor's laptop CORP-WS01 was on site that week.")["id"]
    cited = add_context(s.root, "The night shift saw nothing unusual.")["id"]
    cg.add_claim(s.root, f"No operator session falls in the window ({cited}).", confidence="LIKELY", host="CORP-FS01")
    shown = findings + [{"id": n, "finding_id": "F-009"} for n, node in cg.load_graph(s.root)["nodes"].items()
                        if cited in str(node.get("statement"))]
    after = report_lines(s.root, shown, "en", verdicts=RR.standing(elog.log, s.root))
    assert any(ln.startswith(f"- `{cited}`: ") and ln.endswith(" — cited in F-009; not ruled by a review") for ln in after)
    lead = after.index("No finding in this report cites or names, and no review ruled:")
    assert after.index(f"- `{new}`: The vendor's laptop CORP-WS01 was on site that week.") > lead
    assert all(" — " in ln for ln in after[2:lead] if ln)                     # every ruled statement stands above it
    plain = report_lines(s.root, shown, "en")
    assert "review" not in "\n".join(plain) and len([ln for ln in plain if ln.startswith("- `")]) == 5
    assert "No finding in this report cites or names:" in plain


def test_the_assembled_report_block_carries_the_rulings_only_once_a_review_ruled(stated):
    from core.report_assemble import assemble_client_report
    s = stated
    assert not RR.reviewed(elog.log)
    with patch("core.execution_log.log", elog.log):
        before = assemble_client_report(s.root, compose=False)
    assert f"`{s.hunch}`" in before and "(review, call " not in before.split("Analyst's prior knowledge", 1)[1][:1500]
    _r, seen = _review(_rule(s))
    assert RR.reviewed(elog.log)
    with patch("core.execution_log.log", elog.log):
        block = assemble_client_report(s.root, compose=False).split("Analyst's prior knowledge", 1)[1]
    assert f" — not determined (review, call {seen['cid']})" in block
    assert f"`{s.en['CORP-DC01']}` (CORP-DC01): " in block and "Not determined (review, call " in block


# ── the texts a model reads ───────────────────────────────────────────────

def test_the_texts_the_models_read_say_the_contract(monkeypatch):
    import inspect

    import tools.dair as dair
    import tools.sleuthkit as sk
    on = R._synthesize_sys()
    for line in ("  - <statement id> | supported | <claim ids from CLAIMS>\n",
                 "  - <statement id> | not determined | -\n", "  - <statement id> | context | -\n",
                 ("Rule every statement by its id: supported or contradicted with the claim ids that do it; not "
                  "determined when it is a suspicion about this incident that no claim settles; context when it "
                  "describes the environment and no claim bears on it."),
                 "A statement shown with a standing ruling keeps that ruling unless a claim listed since bears on it.",
                 "The line SPANS: and then one line per span of the input's SPANS list, by its id:\n",
                 "  - S<id> | shown | <its two claim ids> | <one value both of those claims name, copied from them>\n",
                 "  - S<id> | shown | <the id of another claim from CLAIMS that states a moment inside the span>\n",
                 "  - S<id> | reference | <the one of its two claims whose time is a reference time>\n",
                 "  - S<id> | gap | <the step that happened between its two moments and that no claim states>\n",
                 "  - S<id> | gap | P<id>   (when that step is already an OPEN REVIEW POINT: name the point, add "
                 "nothing)\n",
                 # A span is shown only on a ground code checks: the review names the value its two claims
                 # share (an account too), which shows a short span only, or a claim with a moment inside it;
                 # a reference time is declared; that the later claim follows is no ground; the check of the
                 # value and of the span's length among the case's spans is code's.
                 ("shown needs a ground the claims themselves hold: a value that both of its claims name (the "
                  "account, session, process, file, task or other object the two events share, written as a "
                  "name, an id or a path; never the host, a time, a bare number or an ordinary word), which "
                  "shows a short span only; or another claim that states a moment inside the span, which a long "
                  "span needs. reference: one of the two is a reference "
                  "time (a moment such as an install or an account creation that is no step of the incident). "
                  "gap: anything else: a step happened in it that no claim states, or nothing the two claims "
                  "name ties the later one to the earlier one (that it plausibly follows is no ground). Code "
                  "checks the ground of every shown line against the dated claims of that host and the lengths "
                  "of the case's spans: a line that names no ground, a value that does not hold there, or a "
                  "value alone on a span that is long beside the case's other spans, is filed as a gap with the "
                  "span's window."),
                 "  - WORDING | <claim id from CLAIMS> | <what to correct>\n",
                 "  - P<id> | closed | <claim id from CLAIMS that settles it>",
                 "An open case question is already work; never write it as a blocker.",
                 ("Rule every listed point by its id: closed with the claim id that settles it, open while no claim does; a point you leave out stays open. A listed point is ruled only here, never written again under "
                  "BLOCKERS.\n"),
                 # A step outside every listed span has one place: the class that could show it.
                 ("A step the claims leave unexplained is ruled in SPANS when it lies in a listed span; one "
                  "outside every listed span is an EVIDENCE line on the class that could show it, and an ADVISORY "
                  "when no class of the case could."),
                 ("1. LOGICAL GAPS — steps in the attack chain that aren't evidenced: one that must be explained "
                  "before the report is written is a gap ruling of the SPANS section or an EVIDENCE line of the "
                  "BLOCKERS section, not prose here\n"),
                 # The base prompt's blocker/advisory split, kept under the forms: a check
                 # that only adds confidence to a standing claim is no blocker line.
                 "A blocker is what must be fixed before the report is written: one evidence class on one host",
                 ("A check that would only add confidence to a claim that stands as written is an ADVISORY, never "
                  "a blocker line."),
                 ("A blocking logical gap (1) is a gap ruling in SPANS or an EVIDENCE line and a blocking "
                  "artifact category not exhausted (6)")):
        assert line in on, line
    # No text the review reads offers a GAP line: a gap is a ruling of a listed span.
    for mandate in ("GAP |", "GAP line", "(GAP)", "as a GAP", "HOSTS line"):
        assert mandate not in on, mandate
    assert "leave out one they now settle" not in on and "FINDING IDS" not in on
    # Nor a shown ruling on the review's word that the later claim follows the earlier one.
    assert "no step in between needs evidence" not in on and "account for the time between" not in on
    # Nor a kind of value the review is to rule out by itself: which shared value is the pair's own on its
    # host is code's check (span_tie), and an exclusion stated here is read as "an account never ties".
    for bar in ("never an account", "no other dated claim", "at other moments", "next step of the earlier"):
        assert bar not in on, bar
    # Nor a length: which span is long is measured from the case's spans (long_from), and the text names
    # no number of minutes or hours for it.
    rule = on.split("A span is the time between", 1)[1].split("BLOCKERS.", 1)[0]
    assert not re.search(r"\d", rule) and "minute" not in rule and "hour" not in rule
    for text in (R.POINT_SETTLES, W.POINTS_HEAD, W.DIRECTOR_POINTS_HEAD, W.POINT_RULING, dair._DIRECTOR_SWAP_POINTS[1]):
        assert "no longer names" not in text and "the claim that settles it" in text
    doc = inspect.getdoc(sk.tsk_index_find)
    assert "changed_from, changed_to: only files created or modified inside this" in doc
    assert "a time without a zone is read as UTC" in doc and "the modified and\ncreated times" in doc
    assert "Callable from the Analyze phase on" in inspect.getdoc(R.reason_synthesize)
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    assert R._synthesize_sys() is R._SYNTHESIZE_SYS


def test_no_case_identifiers_are_baked_into_the_module():
    import inspect
    src = inspect.getsource(RR)
    for token in ("CORP-", "jane.doe", "10.0.0.", "203.0.113.", "2031-"):
        assert token not in src


# ── the count claims' rank (COUNT SCOPES) ─────────────────────────────────

def _rows(n: int) -> list[dict]:
    return [{"id": f"C{i:04d}", "findings": [], "tier": "SUSPECTED", "host": "CORP-FS01", "time": "",
             "statement": f"claim {i:03d} about CORP-FS01 " + "y" * 150} for i in range(n)]


def _cost(rows) -> tuple[int, int]:
    """(head and notice, one line with its newline)."""
    text, _ = RR.claims_block(rows[:1], 10_000)
    return len(text.split("\n")[0]) + RR._NOTICE, len(text.split("\n")[1]) + 1


def test_count_claims_follow_every_claim_a_point_names_and_take_half_the_room_left():
    rows = _rows(20)
    head, line = _cost(rows)
    # A WORDING point's claim and the claim that replaced it (a stale
    # point's live end): first. Six count claims: second. Room after the
    # first two: four lines, so the count claims take two.
    first, second = {"C0010", "C0011"}, ["C0001", "C0002", "C0003", "C0004", "C0005", "C0006"]
    text, listed = RR.claims_block(rows, head + 6 * line, first=first, second=second)
    assert {"C0010", "C0011"} <= set(listed) and len(listed) == 6
    assert [c for c in listed if c in second] == ["C0001", "C0002"]
    # Too tight for every first claim: no count claim is taken.
    _text, listed = RR.claims_block(rows, head + line, first=first, second=second)
    assert not set(listed) & set(second)
    # No second: the order as before.
    assert RR.claims_block(rows, head + 6 * line, first=first)[1] == \
        RR.claims_block(rows, head + 6 * line, first=first, second=())[1]


def test_a_span_pair_stays_listed_when_count_claims_fill_their_half():
    rows = _rows(30)
    head, line = _cost(rows)
    second = [f"C{i:04d}" for i in range(10, 30)]
    _text, listed = RR.claims_block(rows, head + 6 * line, first={"C0000"}, pairs=[("C0005", "C0006")],
                                    second=second)
    # Half of the five lines left: two count claims; the pair, then one
    # line of the tail (the newest), take the rest.
    assert set(listed) == {"C0000", "C0010", "C0011", "C0005", "C0006", "C0029"}

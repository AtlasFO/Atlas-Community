"""The time between two consecutive dated claims on one host is a span the
review is listed by an id and rules by that id: shown on a ground code
checks (a value its two claims alone state on that host, on a span that
is not long among the case's own spans; a claim with a moment inside it;
a declared reference time), or a gap (a review point with the span's
window); a shown line with no such ground is filed as a gap, whatever the
span's length. Which spans are long is measured from the case's spans,
never a fixed length. A span with no ruling
stays owed: it is listed again, makes a review due once the findings
change, and the report says so. Which spans are owed comes from the data
(the lower median of a host's spans no ruling covers). A gap closes only
by a claim on its host inside its window, never by its bounds. Invented
fixtures only (CORP-WS01, CORP-DC01, CORP-FS01, CORP-H01.., jane.doe,
svc-backup, dates in 2031, a reference date in 2029)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

import core.execution_log as elog
import tools.reasoning as R
from core import claim_graph as cg
from core import review_rulings as RR
from core import work_order as W
from core.coverage_ledger import load_ledger, save_ledger
from tests.core.test_parsed_state import case  # noqa: F401 - the fixture
from tests.core.test_review_points import _points, _review, three  # noqa: F401 - the fixture
from tests.core.test_review_rulings import T1, T2, _claim, _entry, _loop, _run, dated  # noqa: F401 - the fixture

DAY = "2031-03-04 "
GAP = "nothing explains the two hours before the archive"


def _rows(host: str, *times: str, start: int = 1) -> list[dict]:
    """Claim rows as core.review_rulings.claim_rows gives them."""
    return [{"id": f"C{start + n:04d}", "findings": [], "tier": "LIKELY", "host": host, "time": t, "statement": ""}
            for n, t in enumerate(times)]


def _owed(view: dict) -> list[str]:
    return [RR.duration(s["secs"]) for s in view["unruled"]]


def _span_lines(user: str) -> list[str]:
    return [ln for ln in user.split("SPANS (", 1)[1].split("\n\n", 1)[0].splitlines()[1:]] if "SPANS (" in user else []


# ── which spans are owed a ruling ─────────────────────────────────────────

def test_a_span_is_owed_a_ruling_from_the_lower_median_of_the_spans_no_ruling_covers():
    def view(*times, states=None):
        return RR.review_spans(RR.span_rows(_rows("CORP-FS01", *times)), states or {})
    logon, archive, copy = DAY + "10:05:00", DAY + "12:23:00", DAY + "12:25:00"
    assert _owed(view(logon, archive, copy)) == ["2h18m", "2m"]               # two spans: the lower middle is the shorter
    assert _owed(view(logon, archive)) == ["2h18m"]                            # one span is always owed
    install = "2029-06-01 09:00:00"
    assert len(_owed(view(install, logon, archive))) == 2                      # a reference span hides no incident span
    three_spans = _owed(view(install, logon, archive, copy))
    assert len(three_spans) == 2 and "2h18m" in three_spans and "2m" not in three_spans
    even = view(*(DAY + f"10:{m:02d}:00" for m in range(0, 60, 10)))            # five equal spans: all owed,
    assert _owed(even) == ["10m"] * 5 and len(even["list"]) == RR.SPANS_PER_HOST and even["more"] == 2  # three listed


def test_once_the_longer_spans_are_ruled_the_next_ones_are_owed():
    times = ("2029-01-01 09:00:00", "2029-06-01 09:00:00", "2030-01-01 09:00:00",
             DAY + "10:05:00", DAY + "12:23:00", DAY + "12:25:00")
    by_host = RR.span_rows(_rows("CORP-FS01", *times))
    first = RR.review_spans(by_host, {})
    refs = first["unruled"]
    assert len(refs) == 3 and all(s["secs"] > 86400 for s in refs)             # the three reference spans alone
    ruled = {RR.span_key(s): {"verdict": "shown", "claims": [s["a"]], "call_id": 7} for s in refs}
    after = RR.review_spans(by_host, ruled)
    assert _owed(after) == ["2h18m", "2m"]
    # The unruled ones are listed before the standing ones, inside the per-host bound.
    assert [("standing" in s) for s in after["list"]] == [False, False, True] and after["more"] == 2
    assert RR.span_line("S3", after["list"][2]).endswith(f" [shown by {refs[0]['a']}, call 7]")
    # A span with an open point is that point's: neither owed nor listed.
    pointed = {**ruled, RR.span_key(after["unruled"][0]): {"verdict": "open", "claims": [], "call_id": 9, "point": 4}}
    last = RR.review_spans(by_host, pointed)
    assert _owed(last) == ["2m"] and all(RR.duration(s["secs"]) != "2h18m" for s in last["list"])


def test_two_forms_of_one_host_are_one_chain_and_hosts_take_turns_by_rank_then_duration():
    rows = (_rows("CORP-FS01", DAY + "10:00:00") + _rows("corp-fs01.example.com", DAY + "13:00:00", start=2)
            + _rows("CORP-FS01", DAY + "14:00:00", start=3)
            + _rows("CORP-WS01", DAY + "08:00:00", DAY + "10:00:00", DAY + "10:30:00", start=4))
    by_host = RR.span_rows(rows, lambda h: "CORP-FS01" if "fs01" in h.casefold() else h)
    assert sorted(by_host) == ["CORP-FS01", "CORP-WS01"]
    got = [(s["host"], RR.duration(s["secs"])) for s in RR.review_spans(by_host, {})["list"]]
    assert got == [("CORP-FS01", "3h00m"), ("CORP-WS01", "2h00m"), ("CORP-FS01", "1h00m"), ("CORP-WS01", "30m")]
    assert "corp-fs01.example.com" not in RR.span_rows(rows)             # with no name a lone claim has no span


# ── the list, the ruling, the point ───────────────────────────────────────

def test_a_span_ruled_gap_is_a_windowed_point_under_the_key_of_a_gap_line_on_that_pair(dated):
    root, _label, a, b, _c = dated
    _r, seen = _review("BLOCKERS: None")
    assert _span_lines(seen["user"]) == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"]
    assert _entry(seen["cid"])["review_input"]["spans"] == {
        "S1": {"host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2}}
    assert _points() == []                                                  # an unruled span makes no point
    _r, seen = _review(f"SPANS:\n- S1 | gap | {GAP}\nBLOCKERS: None")
    (p,) = _points()
    ref = p["source_ref"]
    assert ref["point"] == "gap" and ref["host"] == "CORP-FS01" and p["why"] == GAP
    assert {k: ref["window"][k] for k in ("a", "b", "from", "to")} == {"a": a, "b": b, "from": T1, "to": T2}
    assert ref["key"] == f"gap|corp-fs01|{a}..{b}"
    assert _entry(seen["cid"])["span_rulings"][0]["verdict"] == "gap"
    # A GAP line on the pair is the same point, and a span with an open point is not listed again.
    _r, seen = _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | reworded")
    assert len(_points()) == 1 and _span_lines(seen["user"]) == []
    assert f"P{p['call_id']} | GAP | CORP-FS01 | {a}..{b} | {GAP}" in seen["user"]
    with patch("core.execution_log.log", elog.log):
        assert R.unruled_spans(elog.log) == []


def test_a_span_ruled_shown_is_stored_listed_with_its_ruling_and_owed_again_when_its_claims_left(dated):
    root, _label, a, b, _c = dated
    # A claim of no one host that names this host and states a moment inside the span: it neither bounds nor
    # splits the span (the spans are per host), and it is what would close a gap on it.
    pushed = _claim(root, "At 2031-03-04 11:10:00 the backup console pushed the archive job to CORP-FS01.", host="")
    _r, seen = _review(f"SPANS:\n- S1 | shown | {pushed}\nBLOCKERS: None")
    assert _points() == []
    assert _entry(seen["cid"])["span_rulings"] == [
        {"id": "S1", "host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2, "verdict": "shown",
         "claims": [pushed], "ground": "claim"}]
    with patch("core.execution_log.log", elog.log):
        assert R.unruled_spans(elog.log) == []
    _r, again = _review("BLOCKERS: None")                                   # listed with its ruling: it can be ruled again
    assert _span_lines(again["user"]) == [
        f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m [shown by {pushed}, call {seen['cid']}]"]
    # A shown line that names no ground of its own keeps the standing ruling, claims and ground.
    _r, kept = _review(f"SPANS:\n- S1 | shown | {a}, {b}\nBLOCKERS: None")
    assert _points() == [] and [(r["verdict"], r["claims"], r["ground"]) for r in _entry(kept["cid"])["span_rulings"]] == [
        ("shown", [pushed], "claim")]
    cg.supersede(root, pushed, reason="the job row belongs to another night")
    with patch("core.execution_log.log", elog.log):
        assert [RR.span_key(s) for s in R.unruled_spans(elog.log)] == [("corp-fs01", a, b)]
    gaps = [ln for ln in W.report_lines(elog.log, str(root)) if ln.startswith("- Span ")]
    assert gaps == [f"- Span whose ruling no longer stands: CORP-FS01 {a} {T1} .. {b} {T2} (2h18m)"]
    _r, later = _review("BLOCKERS: None")
    assert _span_lines(later["user"]) == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"]


def test_a_ruling_that_names_nothing_or_a_span_the_review_was_not_shown_makes_nothing(dated):
    root, _label, a, b, _c = dated
    for reply in ("SPANS:\n- S9 | gap | the two hours are not explained\nBLOCKERS: None",    # no such id in the list
                  "SPANS:\n- S1 | gap | -\nBLOCKERS: None",
                  "SPANS:\n- S1 | gap | <the step that happened between its two moments>\nBLOCKERS: None",
                  "SPANS:\n- S1 | shown | -\nBLOCKERS: None",
                  "SPANS:\n- S1 | reference | <the one of its two claims whose time is a reference time>\n"
                  "BLOCKERS: None",
                  "SPANS:\n- S1 | gap | P999\nBLOCKERS: None",                                # no point it was shown
                  "POINTS:\n- P0 | open | -\nBLOCKERS:\n- EVIDENCE | CORP-DC01 | L1 | -\n- GAP | - | - | <what the "
                  "claims leave unexplained>\n- WORDING | " + a + " | -"):
        _r, seen = _review(reply)
        assert _points() == [] and not _entry(seen["cid"]).get("span_rulings"), reply
    with patch("core.execution_log.log", elog.log):
        assert len(R.unruled_spans(elog.log)) == 1                          # still owed


# The two claims of ``dated`` share nothing but their host: a logon, then an archive written.
NO_GROUND_LINES = ("{a}, {b}",                         # its two claims: "the later one is the next step"
                   "{b}",                              # one of them
                   "{c}",                              # a CORP-DC01 claim that names no CORP-FS01
                   "C9999",                            # no current claim
                   "{a}, {b} | jane.doe",              # a value only the earlier claim states
                   "{a}, {b} | CORP-FS01",             # the host: every claim of the span names it
                   "{a}, {b} | corp-fs01.example.com",  # another form of the host
                   "{a}, {b} | 2031-03-04",            # the day both moments share
                   "{a}, {b} | the archive follows the logon on CORP-FS01")


def test_a_span_ruled_shown_on_no_ground_code_can_check_is_filed_as_a_gap_with_its_window(dated):
    root, _label, a, b, c = dated
    for line in NO_GROUND_LINES:
        reply = "SPANS:\n- S1 | shown | " + line.format(a=a, b=b, c=c) + "\nBLOCKERS: None"
        with patch("core.execution_log.log", elog.log):
            adm = R.admitted(reply, R._point_context(str(root), {}), {"spans": {"S1": {
                "host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2}}})
        assert [(r["verdict"], r.get("filed"), r["text"]) for r in adm["spans"]] == [("gap", True, RR.NO_GROUND)], line
        assert [ref["window"] for _p, ref in adm["points"]] == [{"a": a, "b": b, "from": T1, "to": T2}], line
    _r, seen = _review(f"SPANS:\n- S1 | shown | {a}, {b}\nBLOCKERS: None")     # through the hook: the point is made
    point = _points()[0]
    assert point["source_ref"]["point"] == "gap" and point["source_ref"]["window"]["from"] == T1
    assert point["why"] == RR.NO_GROUND and not any(
        r["verdict"] == "shown" for r in _entry(seen["cid"])["span_rulings"])
    report = [ln for ln in W.report_lines(elog.log, str(root)) if "Not determined" in ln]
    assert len(report) == 1 and report[0].startswith(
        f'- Not determined (review, call {seen["cid"]}): "what happened between the two claims is not established"; '
        f"CORP-FS01 {T1}..{T2} between {a} and {b};")
    assert RR.NO_GROUND == "what happened between the two claims is not established"


def test_a_stored_shown_ruling_with_no_ground_does_not_stand(dated):
    root, _label, a, b, _c = dated
    _r, seen = _review("BLOCKERS: None")
    elog.log.update_reason_call(seen["cid"], span_rulings=[
        {"id": "S1", "host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2, "verdict": "shown", "claims": [a, b]}])
    with patch("core.execution_log.log", elog.log):
        assert [RR.span_key(s) for s in R.unruled_spans(elog.log)] == [("corp-fs01", a, b)]
    _r, again = _review("BLOCKERS: None")
    assert _span_lines(again["user"]) == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"]      # listed as unruled


def _admit(root, spans: dict, reply: str) -> dict:
    with patch("core.execution_log.log", elog.log):
        return R.admitted(reply, R._point_context(str(root), {}), {"spans": spans})


def _listed(host: str, day: str, *bounds: tuple[str, str]) -> dict:
    """The consecutive spans of ``bounds`` ((claim id, clock time), ...) as a review's record lists them."""
    return {f"S{n}": {"host": host, "a": a, "b": b, "from": day + t1, "to": day + t2}
            for n, ((a, t1), (b, t2)) in enumerate(zip(bounds, bounds[1:]), 1)}


def test_a_value_both_claims_state_shows_a_short_span_when_it_is_the_pairs_own(three):
    """Both directions on one rule: a value ties a span when its two claims
    state it, no other dated claim of the host does and the span is not
    long among the case's spans. The account every claim of a host names
    ties none of its spans, hours or minutes; a task's creation and its
    run a minute later are tied by the task; the account's only two claims
    on another host, a minute apart, by it; and the account's only two
    claims on a host 3h30m apart are a gap all the same."""
    root, _label = three
    day = "2031-03-05 "
    on = _claim(root, f"At {day}08:00:00 jane.doe logged on to CORP-FS01 over the network.")
    task = _claim(root, f"At {day}11:30:00 jane.doe created the scheduled task sync0 on CORP-FS01.")
    ran = _claim(root, f"At {day}11:31:00 the task sync0 ran rclone.exe on CORP-FS01.")
    wiped = _claim(root, f"At {day}11:32:00 jane.doe cleared the Security log of CORP-FS01.")
    sat = _claim(root, f"At {day}10:01:00 jane.doe logged on interactively to CORP-WS01.", host="CORP-WS01")
    run = _claim(root, f"At {day}10:02:00 jane.doe ran tool.exe on CORP-WS01.", host="CORP-WS01")
    # A claim of another host that names the workstation and the account at another moment is no claim of
    # the workstation's chain: it bounds none of its spans.
    _claim(root, f"At {day}10:05:00 jane.doe logged on to CORP-DC01 from CORP-WS01.", host="CORP-DC01")
    spans = _listed("CORP-FS01", day, (on, "08:00:00"), (task, "11:30:00"), (ran, "11:31:00"), (wiped, "11:32:00"))
    spans["S4"] = _listed("CORP-WS01", day, (sat, "10:01:00"), (run, "10:02:00"))["S1"]
    adm = _admit(root, spans, f"SPANS:\n- S1 | shown | {on}, {task} | jane.doe\n- S2 | shown | {task}, {ran} | the "
                              f"task sync0\n- S3 | shown | {ran}, {wiped} | CORP-FS01\n- S4 | shown | {sat}, {run} | "
                              "jane.doe\nBLOCKERS: None")
    assert [(r["id"], r["verdict"], r.get("ground"), r.get("tie"), r.get("filed")) for r in adm["spans"]] == [
        ("S1", "gap", None, None, True), ("S2", "shown", "tie", "sync0", None), ("S3", "gap", None, None, True),
        ("S4", "shown", "tie", "jane.doe", None)]
    assert [ref["window"]["from"] for _p, ref in adm["points"]] == [day + "08:00:00", day + "11:31:00"]
    # The same line once the host's later claim no longer names the account: the value is the pair's own,
    # and the span is long beside the case's two of one minute: filed with its window, no value shows it.
    cg.supersede(root, wiped, reason="the clear row names no account")
    again = _admit(root, {"S1": spans["S1"]}, f"SPANS:\n- S1 | shown | {on}, {task} | jane.doe\nBLOCKERS: None")
    assert [(r["verdict"], r.get("tie"), r.get("filed")) for r in again["spans"]] == [("gap", None, True)]
    assert [ref["window"]["to"] for _p, ref in again["points"]] == [day + "11:30:00"]


def test_each_ground_the_span_text_names_is_one_code_stores_and_what_it_rules_out_is_filed(three):
    """The text the review reads and the check behind it, both ways. Each
    kind of value the SPANS rule names as a ground ties a pair that alone
    states it on its host, the account too; each thing the rule says never
    ties is filed; and a value another dated claim of the host states,
    which the text leaves to code's check, is filed as the text says."""
    root, _label = three
    day = "2031-03-05 "
    text = R._synthesize_sys()
    assert text.split("a value that both of its claims name (", 1)[1].split(")", 1)[0] == (
        "the account, session, process, file, task or other object the two events share, written as a name, an id "
        "or a path; never the host, a time, a bare number or an ordinary word")
    assert ("Code checks the ground of every shown line against the dated claims of that host and the lengths of "
            "the case's spans: a line that names no ground, a value that does not hold there, or a value alone on "
            "a span that is long beside the case's other spans, is filed as a gap with the span's window.") in text
    sat = _claim(root, f"At {day}10:01:00 jane.doe logged on to CORP-WS01 in the session 0x3e7a1 and created the "
                       "task sync0 for C:\\Tools\\tool.exe (Security rows 4624 and 4698 shown).", host="CORP-WS01")
    run = _claim(root, f"At {day}10:02:00 the task sync0 started tool.exe under jane.doe in the session 0x3e7a1 on "
                       "CORP-WS01 (Security row 4688 shown; 4698 names the task).", host="CORP-WS01")
    spans = _listed("CORP-WS01", day, (sat, "10:01:00"), (run, "10:02:00"))

    def ruled(value: str) -> list:
        adm = _admit(root, spans, f"SPANS:\n- S1 | shown | {sat}, {run} | {value}\nBLOCKERS: None")
        return [(r["verdict"], r.get("tie"), r.get("filed")) for r in adm["spans"]]
    for value, tie in (("jane.doe", "jane.doe"), ("0x3e7a1", "0x3e7a1"), ("tool.exe", "tool.exe"),
                       ("C:\\Tools\\tool.exe", "tool.exe"), ("sync0", "sync0")):
        assert ruled(value) == [("shown", tie, None)], value
    # A third dated claim of the host states the account: it is no longer the pair's own, the task still is.
    _claim(root, f"At {day}10:30:00 jane.doe opened a share of CORP-FS01 from CORP-WS01.", host="CORP-WS01")
    assert ruled("sync0") == [("shown", "sync0", None)]
    # The form asks for one value. A line that names the account and the task is read by the first that holds.
    assert ruled("jane.doe, sync0") == [("shown", "sync0", None)]
    for value in ("jane.doe", "CORP-WS01", "10:02", "4698", "Security"):
        assert ruled(value) == [("gap", None, True)], value


def test_a_long_span_whose_two_claims_alone_name_the_account_is_not_stored_shown(three):
    """A logon and a task created 3h30m later, the account in those two
    claims only: the line cites what a line on two consecutive steps
    cites, and the span is long beside the minute between the task's
    creation and its run, so it is filed; that minute stays shown."""
    root, _label = three
    day = "2031-03-05 "
    on = _claim(root, f"At {day}08:00:00 jane.doe logged on to CORP-FS01 over the network.")
    task = _claim(root, f"At {day}11:30:00 jane.doe created the scheduled task sync0 on CORP-FS01.")
    ran = _claim(root, f"At {day}11:31:00 the task sync0 ran rclone.exe on CORP-FS01.")
    spans = _listed("CORP-FS01", day, (on, "08:00:00"), (task, "11:30:00"), (ran, "11:31:00"))
    adm = _admit(root, spans, f"SPANS:\n- S1 | shown | {on}, {task} | jane.doe\n- S2 | shown | {task}, {ran} | "
                              "sync0\nBLOCKERS: None")
    assert [(r["verdict"], r.get("tie"), r.get("filed")) for r in adm["spans"]] == [
        ("gap", None, True), ("shown", "sync0", None)]
    assert [ref["window"] for _p, ref in adm["points"]] == [
        {"a": on, "b": task, "from": day + "08:00:00", "to": day + "11:30:00"}]
    # A claim of the host with a moment inside it, or the bound declared a reference time, shows the long span.
    inside = _claim(root, f"At {day}09:15:00 jane.doe opened the finance share on CORP-FS01.")
    for line, ground in ((inside, "claim"), (f"{on} | reference", "reference")):
        adm = _admit(root, {"S1": spans["S1"]}, f"SPANS:\n- S1 | shown | {line}\nBLOCKERS: None")
        assert [(r["verdict"], r["ground"]) for r in adm["spans"]] == [("shown", ground)], line


def _lengths(*secs: int, per_host: int = 1) -> dict:
    """Spans of the given lengths as span_rows gives them, ``per_host`` to a host."""
    return {f"CORP-H{n // per_host:02d}": [{"secs": x} for x in secs[n:n + per_host]]
            for n in range(0, len(secs), per_host)}


def test_which_spans_are_long_is_measured_from_the_cases_own_spans():
    """long_from: the length a span of the case is long from, 0 for none.
    The population is the case's spans over all hosts: the same span is
    long in one case and short in another, and no fixed length enters."""
    m, h, d = 60, 3600, 86400
    assert RR.long_from({}) == 0
    # The data cannot tell: one span, or every span one length. No span is long.
    assert RR.long_from(_lengths(m)) == RR.long_from(_lengths(210 * m)) == RR.long_from(_lengths(4 * m, 4 * m)) == 0
    # Two spans: the longer is long, the shortest of a case never is.
    assert RR.long_from(_lengths(m, 210 * m)) == 210 * m and RR.long_from(_lengths(3 * h, 210 * m)) == 210 * m
    # Most spans long (eight hosts with one span of 3h30m, two pairs of a minute): the lower median is a long
    # span, and a span at the measure is long.
    assert RR.long_from(_lengths(*[210 * m] * 8, m, m)) == 210 * m
    # The same with the eight long spans of different lengths: the lower median alone lies among them and
    # would leave the two shortest under it; the geometric mean, pulled down by the two minutes, does not.
    varied = [x * m for x in range(190, 226, 5)]
    assert sorted([*varied, m, m])[(10 - 1) // 2] == 200 * m and RR.long_from(_lengths(*varied, m, m)) == 190 * m
    # Most spans short: the minute is the case's shortest and stays short, the hours are long.
    assert RR.long_from(_lengths(*[m] * 8, 210 * m, 210 * m)) == 210 * m
    # A span bounded by a reference time, two years long, moves the measure by no more than a rank.
    assert RR.long_from(_lengths(m, 2 * m, 138 * m)) == RR.long_from(_lengths(m, 2 * m, 138 * m, 730 * d)) == 2 * m
    # Hosts are no populations of their own: the measure is the same however the spans lie on hosts.
    assert RR.long_from(_lengths(*[210 * m] * 8, m, m, per_host=5)) == 210 * m
    # No fixed length: the same shape in seconds and in days gives the same split.
    assert RR.long_from(_lengths(1, 1, *[10] * 8)) == 10 and RR.long_from(_lengths(d, d, *[10 * d] * 8)) == 10 * d
    assert RR.long_from(_lengths(20, 40, 60, 120, 300, 3 * h, 2 * d)) == 120          # the lower median


@pytest.mark.xfail(strict=True, reason="the measure ranks the case's spans and has no scale: in a case whose spans "
                                       "are all long the shorter half lies under it, and a value its two claims "
                                       "alone share still shows such a span")
def test_in_a_case_of_long_spans_only_no_span_is_short():
    assert RR.long_from(_lengths(*[x * 60 for x in range(190, 226, 5)])) == 190 * 60


@pytest.mark.xfail(strict=True, reason="a value ties only when written as a name by its shape (_name): an account "
                                       "written as a plain word, which the SPANS rule names as a ground, ties "
                                       "nothing, and the shown line on it is filed as a gap (a commission)")
def test_a_pair_whose_two_claims_alone_name_an_account_written_as_a_plain_word_is_stored_shown(three):
    root, _label = three
    day = "2031-03-05 "
    sat = _claim(root, f"At {day}10:01:00 Administrator logged on interactively to CORP-WS01.", host="CORP-WS01")
    run = _claim(root, f"At {day}10:02:00 Administrator ran tool.exe on CORP-WS01.", host="CORP-WS01")
    spans = _listed("CORP-WS01", day, (sat, "10:01:00"), (run, "10:02:00"))
    adm = _admit(root, spans, f"SPANS:\n- S1 | shown | {sat}, {run} | Administrator\nBLOCKERS: None")
    assert [(r["verdict"], r.get("tie")) for r in adm["spans"]] == [("shown", "Administrator")]


def _listing(seen: dict) -> dict[str, str]:
    """{the line behind its S-id: the S-id} of a review's SPANS list."""
    return {ln.split(" | ", 1)[1]: ln.split(" | ", 1)[0] for ln in _span_lines(seen["user"])}


def _owed_keys() -> list[tuple]:
    with patch("core.execution_log.log", elog.log):
        return [RR.span_key(s) for s in R.unruled_spans(elog.log)]


def test_a_stored_tie_stands_only_while_the_value_is_still_the_pairs_own(three):
    """The value's bar reads the host's other dated claims, and those are
    recorded after a ruling as well as before it: a stored tie is read
    again over the current claims wherever its standing is decided, so
    what is stored does not depend on whether the review ran before or
    after the claim that bars the value. A tie whose value stays the
    pair's own keeps standing."""
    root, _label = three
    day = "2031-03-05 "
    sat = _claim(root, f"At {day}10:01:00 jane.doe logged on interactively to CORP-WS01.", host="CORP-WS01")
    run = _claim(root, f"At {day}10:02:00 jane.doe ran tool.exe on CORP-WS01.", host="CORP-WS01")
    task = _claim(root, f"At {day}11:30:00 a scheduled task named sync0 was created on CORP-FS01.")
    ran = _claim(root, f"At {day}11:31:00 the task sync0 ran rclone.exe on CORP-FS01.")
    pair, step = ("corp-ws01", sat, run), ("corp-fs01", task, ran)
    head = f"CORP-WS01 | {sat} {day}10:01:00 .. {run} {day}10:02:00 | 1m"
    _r, first = _review("BLOCKERS: None")
    ids = _listing(first)
    _r, tied = _review(f"SPANS:\n- {ids[head]} | shown | {sat}, {run} | jane.doe\n- "
                       f"{ids[f'CORP-FS01 | {task} {day}11:30:00 .. {ran} {day}11:31:00 | 1m']} | shown | {task}, {ran} | "
                       "sync0\nBLOCKERS: None")
    assert sorted((r["verdict"], r["tie"]) for r in _entry(tied["cid"])["span_rulings"]) == [
        ("shown", "jane.doe"), ("shown", "sync0")]
    assert _owed_keys() == [] and _points() == []
    # A later claim of the host states the account at another moment: the account is no longer the pair's own.
    share = _claim(root, f"At {day}10:03:00 jane.doe opened a share of CORP-FS01 from CORP-WS01.", host="CORP-WS01")
    assert pair in _owed_keys() and step not in _owed_keys()
    assert [ln for ln in W.report_lines(elog.log, str(root)) if ln.startswith("- Span ")] == [
        f"- Span whose ruling no longer stands: CORP-WS01 {sat} {day}10:01:00 .. {run} {day}10:02:00 (1m)"]
    cg.supersede(root, share, reason="the share row names no account")       # the bar follows the claims both ways
    assert _owed_keys() == []
    _claim(root, f"At {day}10:04:00 jane.doe opened a share of CORP-FS01 from CORP-WS01.", host="CORP-WS01")
    assert pair in _owed_keys()
    _r, again = _review("BLOCKERS: None")
    ids = _listing(again)
    assert head in ids                                                       # listed with no standing ruling
    assert f"CORP-FS01 | {task} {day}11:30:00 .. {ran} {day}11:31:00 | 1m [shown by {task}, {ran} (both name sync0), " \
           f"call {tied['cid']}]" in ids
    # The same line again is judged as on a span never ruled: filed with the window.
    _r, filed = _review(f"SPANS:\n- {ids[head]} | shown | {sat}, {run} | jane.doe\nBLOCKERS: None")
    assert [(r["verdict"], r.get("filed"), r["from"], r["to"]) for r in _entry(filed["cid"])["span_rulings"]] == [
        ("gap", True, day + "10:01:00", day + "10:02:00")]
    assert [(i["source_ref"]["point"], {k: i["source_ref"]["window"][k] for k in ("a", "b", "from", "to")}, i["why"])
            for i in _points()] == [
        ("gap", {"a": sat, "b": run, "from": day + "10:01:00", "to": day + "10:02:00"}, RR.NO_GROUND)]
    assert pair not in _owed_keys() and step not in _owed_keys()             # the point's now; the step still shown


def test_a_stored_tie_falls_when_the_cases_spans_leave_its_span_long(three):
    """The measure reads the case's spans, and those change with every
    dated claim: a tie stored while the data could not tell (the case's
    only span) is read again by the measure wherever its standing is
    decided, and falls once the case holds a shorter span. Stored and read
    by one measure: what is stored does not depend on when the review ran."""
    root, _label = three
    day = "2031-03-05 "
    on = _claim(root, f"At {day}08:00:00 jane.doe logged on to CORP-FS01 over the network.")
    task = _claim(root, f"At {day}11:30:00 jane.doe created the scheduled task sync0 on CORP-FS01.")
    long = ("corp-fs01", on, task)
    head = f"CORP-FS01 | {on} {day}08:00:00 .. {task} {day}11:30:00 | 3h30m"
    _r, tied = _review(f"SPANS:\n- S1 | shown | {on}, {task} | jane.doe\nBLOCKERS: None")
    assert [(r["verdict"], r["tie"]) for r in _entry(tied["cid"])["span_rulings"]] == [("shown", "jane.doe")]
    assert _owed_keys() == [] and _points() == []
    # Two claims a minute apart on another host: the case has a shorter span, and 3h30m is long beside it.
    sat = _claim(root, f"At {day}10:01:00 svc-backup logged on to CORP-DC01.", host="CORP-DC01")
    run = _claim(root, f"At {day}10:02:00 svc-backup started its nightly job on CORP-DC01.", host="CORP-DC01")
    assert long in _owed_keys()
    assert [ln for ln in W.report_lines(elog.log, str(root)) if ln.startswith("- Span ")] == [
        f"- Span whose ruling no longer stands: CORP-FS01 {on} {day}08:00:00 .. {task} {day}11:30:00 (3h30m)"]
    cg.supersede(root, run, reason="the job row belongs to another night")   # the measure follows the claims both ways
    assert _owed_keys() == []
    run = _claim(root, f"At {day}10:02:00 svc-backup started its nightly job on CORP-DC01.", host="CORP-DC01")
    _r, again = _review("BLOCKERS: None")
    ids = _listing(again)
    assert head in ids                                                       # listed with no standing ruling
    step = f"CORP-DC01 | {sat} {day}10:01:00 .. {run} {day}10:02:00 | 1m"
    _r, filed = _review(f"SPANS:\n- {ids[head]} | shown | {on}, {task} | jane.doe\n- {ids[step]} | shown | {sat}, "
                        f"{run} | svc-backup\nBLOCKERS: None")
    assert [(r["verdict"], r.get("tie"), r.get("filed")) for r in _entry(filed["cid"])["span_rulings"]] == [
        ("gap", None, True), ("shown", "svc-backup", None)]
    assert [(i["source_ref"]["window"], i["why"]) for i in _points()] == [
        ({"a": on, "b": task, "from": day + "08:00:00", "to": day + "11:30:00"}, RR.NO_GROUND)]
    assert _owed_keys() == []


def test_a_number_a_plain_word_and_a_phrase_of_plain_words_tie_nothing(three):
    """Two logons of different accounts six hours apart share an event id,
    a log's name and the words of their citations: none is a tie."""
    root, _label = three
    day = "2031-03-05 "
    one = _claim(root, f"At {day}08:00:00 jane.doe logged on to CORP-FS01 over the network (Security 4624 row shown).")
    two = _claim(root, f"At {day}14:00:00 john.roe logged on to CORP-FS01 over the network (Security 4624 row shown).")
    spans = _listed("CORP-FS01", day, (one, "08:00:00"), (two, "14:00:00"))
    for value in ("4624", "Security", "network", "row shown", "'logged on'", "Security 4624 row", '"4624"',
                  "the Security log", "shown"):
        adm = _admit(root, spans, f"SPANS:\n- S1 | shown | {one}, {two} | {value}\nBLOCKERS: None")
        assert [(r["verdict"], r.get("filed")) for r in adm["spans"]] == [("gap", True)], value


def test_a_span_is_shown_by_another_claim_only_when_it_is_on_the_host_and_states_a_moment_inside(dated):
    root, _label, a, b, c = dated
    early = _claim(root, "At 2031-03-04 09:10:00 svc-backup on CORP-DC01 pushed a job to CORP-FS01.", host="CORP-DC01")
    undated = _claim(root, "svc-backup on CORP-DC01 pushed a job to CORP-FS01 before the archive.", host="CORP-DC01")
    inside = _claim(root, "At 2031-03-04 11:10:00 svc-backup on CORP-DC01 pushed a job to CORP-FS01.", host="CORP-DC01")
    spans = {"spans": {"S1": {"host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2}}}

    def ruled(field: str) -> list:
        with patch("core.execution_log.log", elog.log):
            adm = R.admitted(f"SPANS:\n- S1 | shown | {field}\nBLOCKERS: None", R._point_context(str(root), {}), spans)
        return [(r["verdict"], r.get("claims")) for r in adm["spans"]]
    assert ruled(early) == ruled(undated) == ruled(c) == [("gap", None)]     # outside it, no moment, another host
    assert ruled(f"{c}, {early}, {inside}, {b}") == [("shown", [inside])]
    # What shows a span is what closes a gap on it (one test, core.review_rulings.moment_inside).
    ctx = R._point_context(str(root), {})
    rows = {r["id"]: r for r in ctx["claims"]}
    ref = {"host": "CORP-FS01", "window": spans["spans"]["S1"]}
    assert [R._in_gap(rows[x], ref, ctx) for x in (early, undated, inside, a, b)] == [False, False, True, False, False]


def test_the_value_a_shown_line_names_is_read_whole_quoted_or_as_a_word_written_as_a_name():
    earlier = "At 2031-03-04 10:01:00 jane.doe logged on to CORP-WS01 (the logon row of session 0x3e7a, both shown)."
    later = ("At 2031-03-04 10:02:00 Administrator ran C:\\Tools\\tool.exe on CORP-WS01 as jane.doe in session "
             "0x3e7a (both shown); 4688 rows: 2.")
    host = lambda v: v.casefold() in ("corp-ws01", "corp-ws01.example.com")  # noqa: E731

    def tie(text: str, a: str = earlier, b: str = later) -> str:
        return RR.tie_value(text, a, b, host)
    assert tie("C0001, C0002 | jane.doe") == tie("C0001, C0002 jane.doe") == "jane.doe"
    assert tie("C0001, C0002 | the same account, jane.doe, in one session") == "jane.doe"
    assert tie("C0001 | session 0x3E7A") == "session 0x3E7A" and tie("C0001 | their session id 0x3e7a") == "0x3e7a"
    # A value ties only when one of its words is written as a name: a plain word, a phrase of plain words and a
    # number both statements hold tie nothing, as a whole field or quoted too.
    for text in ("C0001 | 'session'", "C0001 | session", "C0001 | both shown", 'C0001 | "both shown"',
                 "C0001, C0002", "C0001 | logon and run, both shown",        # a phrase inside a field is not read
                 "C0001 | CORP-WS01", "C0001 | corp-ws01.example.com", "C0001 | 2031-03-04", "C0001 | 10:02",
                 "C0001 | Administrator",                                    # only the later claim states it
                 "C0001 | the logon then 4688 rows", "C0001 | -", "C0001 | x"):
        assert tie(text) == "", text
    assert tie("C0001 | tool.exe", "tool.exe was written to C:\\Tools.", later) == "tool.exe"      # the path's file
    # A path is read whole or by its file; its head, cut at a space, is in every statement naming that folder.
    wrote = "the agent wrote tool.exe to C:\\Program Files\\Inventory."
    began = "the job started C:\\Program Files\\Inventory\\tool.exe."
    assert tie("C0001 | C0002 | C:\\Program Files\\Inventory\\tool.exe", wrote, began) == "tool.exe"
    assert tie("C0001 | C:\\Program Files\\Other\\agent.exe", wrote, began) == ""
    assert tie("C0001 | the account CORP\\jane.doe", "CORP\\jane.doe logged on.", "CORP\\jane.doe ran it.") == "jane.doe"
    assert tie("C0001 | see C:\\Program Files, both", wrote, began) == ""                          # the cut head alone
    assert tie("C0001 | CORP\\jane.doe", "CORP\\jane.doe logged on.", "CORP\\jane.doe ran it.") == "CORP\\jane.doe"
    assert tie("C0001 | sync1", "the task sync1 was created.", "the task sync10 ran.") == ""        # never a part
    rows = ("a 4624 row of the Security log shows an RDP logon by Administrator, job InventoryRollout.",
            "a 4624 row of the Security log shows an RDP logon by Administrator, job InventoryRollout again.")
    for text in ("C0001 | 4624", "C0001 | '4624'", "C0001 | Security", "C0001 | RDP", "C0001 | Administrator",
                 "C0001 | Security 4624 row", "C0001 | a 4624 row of the Security log", "C0001 | RDP logon"):
        assert tie(text, *rows) == "", text
    # A capital behind the first letter is a name's shape; a field ties whole when one of its words is a name.
    assert tie("C0001 | InventoryRollout", *rows) == "InventoryRollout"
    assert tie("C0001 | job InventoryRollout", *rows) == "job InventoryRollout"
    assert [RR._name(w) for w in ("jane.doe", "sync0", "0x3e7a", "svc-backup", "InventoryRollout", "session",
                                  "Security", "RDP", "4624", "--")] == [True] * 5 + [False] * 5


def test_a_ruling_line_that_copies_the_input_fields_before_its_verdict_is_the_ruling(dated):
    _root, _label, a, b, _c = dated
    echo = f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"
    assert RR.parse_spans(f"- {echo} | gap | {GAP}") == [{"id": "S1", "verdict": "gap", "text": GAP}]
    # The claims a shown ruling names are those after its verdict, never the copied bounds.
    assert RR.parse_spans(f"- {echo} | shown | C0009") == [{"id": "S1", "verdict": "shown", "text": "C0009"}]
    assert RR.parse_spans(f"- {echo} [shown by {a}, call 7] | gap: {GAP}") == [
        {"id": "S1", "verdict": "gap", "text": GAP}]
    # A host whose name leads with the word is no verdict, and a copied line with no verdict rules nothing.
    for line in (f"- S1 | gap-01 | {a} {T1} .. {b} {T2} | 2h18m", "- S1 | shown.example.com | 2h18m", f"- {echo}"):
        assert RR.parse_spans(line) == [], line
    _review(f"SPANS:\n- {echo} | gap | {GAP}\nBLOCKERS: None")
    (p,) = _points()
    assert p["why"] == GAP and p["source_ref"]["window"]["a"] == a and p["source_ref"]["window"]["b"] == b


def test_a_span_line_is_a_ruling_wherever_it_stands_and_never_a_blocker(dated):
    root, _label, a, b, _c = dated
    _review(f"BLOCKERS:\n- S1 | gap | {GAP}")                               # under BLOCKERS, no typed line beside it
    (p,) = _points()
    assert p["source_ref"]["point"] == "gap" and p["source_ref"]["window"]["a"] == a
    assert R.review_points(f"BLOCKERS:\n- S1 | gap | {GAP}\n- S2 | unexplained | the copy to the share") == []
    # SPANS after BLOCKERS, and before it: the same rulings, no blocker from either.
    after = f"BLOCKERS: None\nSPANS:\n- S1 | shown | {a}\n"
    before = f"SPANS:\n- S1 | shown | {a}\nBLOCKERS: None"
    assert R.review_points(after) == R.review_points(before) == []
    assert RR.parse_spans(after) == RR.parse_spans(before) == [{"id": "S1", "verdict": "shown", "text": a}]


def test_a_review_whose_blocks_or_lists_failed_records_no_span_and_its_span_lines_make_nothing(dated):
    for broken in ("_ruling_blocks", "_review_input"):
        with patch.object(R, broken, side_effect=RuntimeError("no graph")):
            _r, seen = _review(f"SPANS:\n- S1 | gap | {GAP}\nBLOCKERS: None")
        assert _points() == [] and not (_entry(seen["cid"]).get("review_input") or {}).get("spans"), broken
        assert "SPANS (" not in seen["user"]


# ── a gap ruling that names an open point ─────────────────────────────────

def test_a_gap_ruling_may_name_an_open_point_and_makes_no_second_one(dated):
    root, _label, a, b, _c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | where the archive went is not evidenced")
    went = _points()[0]["call_id"]
    _r, seen = _review(f"POINTS:\n- P{went} | open | -\nSPANS:\n- S1 | gap | P{went}\nBLOCKERS: None")
    assert len(_points()) == 1 and "window" not in _points()[0]["source_ref"]      # the point keeps its own close rule
    assert _entry(seen["cid"])["span_rulings"][0] == {
        "id": "S1", "host": "CORP-FS01", "a": a, "b": b, "from": T1, "to": T2, "verdict": "point", "point": went}
    with patch("core.execution_log.log", elog.log):
        assert R.unruled_spans(elog.log) == []                              # ruled while that point is open
    _r, shown = _review("BLOCKERS: None")
    assert _span_lines(shown["user"]) == []
    # Closed by a claim: the span stands as closed, listed with that ruling.
    left = _claim(root, "The archive was copied from CORP-FS01 to 203.0.113.9 by 7z.exe's parent shell.")
    _r, closing = _review(f"POINTS:\n- P{went} | closed | {left}\nBLOCKERS: None")
    _r, shown = _review("BLOCKERS: None")
    listed = [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m [closed by {left}, call {closing['cid']}]"]
    assert _span_lines(shown["user"]) == listed
    assert _entry(shown["cid"])["review_input"]["spans"]["S1"]["standing"] == {"closed": went}
    # A shown line with no ground on that span rules nothing: the closing claim (it states no moment inside the
    # span) is no ground of a shown ruling, and the close stands with no point raised again.
    _r, bare = _review(f"SPANS:\n- S1 | shown | {a}, {b}\nBLOCKERS: None")
    assert not _entry(bare["cid"]).get("span_rulings") and [p["status"] for p in _points()] == ["resolved"]
    _r, shown = _review("BLOCKERS: None")
    assert _span_lines(shown["user"]) == listed


# ── the close rule of a gap ───────────────────────────────────────────────

def test_a_gap_closes_only_by_a_claim_on_its_host_inside_its_window(dated):
    from core.investigation_exit import _review_points
    root, _label, a, b, c = dated
    _review(f"SPANS:\n- S1 | gap | {GAP}\nBLOCKERS: None")
    pid = _points()[0]["call_id"]
    assert _review_points(str(root)) == ([], [pid])                        # stated beside the label, never owed
    late = _claim(root, "At 2031-03-04 13:10:00 the archive was deleted on CORP-FS01.")
    for by in (a, b, f"{a}, {b}", c, late):                                 # its bounds, another host, outside the window
        _review(f"POINTS:\n- P{pid} | closed | {by}\nBLOCKERS: None")
        assert _points()[0]["status"] == "proposed", by
    # A claim of another host's chain that names this host and states a moment inside the window closes it.
    pushed = _claim(root, "At 2031-03-04 11:30:00 svc-backup on CORP-DC01 pushed a job to CORP-FS01.", host="CORP-DC01")
    _r, closing = _review(f"POINTS:\n- P{pid} | closed | {late}, {pushed}\nBLOCKERS: None")
    assert _points()[0]["status"] == "resolved" and _points()[0]["source_ref"]["closed_by"] == [pushed]
    # The pair is listed again with that close, after the unruled spans, and a review may rule it once more: a
    # new point.
    _r, shown = _review("BLOCKERS: None")
    assert _span_lines(shown["user"]) == [
        f"S1 | CORP-DC01 | {c} 2031-03-04 09:00:00 .. {pushed} 2031-03-04 11:30:00 | 2h30m",
        f"S2 | CORP-FS01 | {b} {T2} .. {late} 2031-03-04 13:10:00 | 30m",
        f"S3 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m [closed by {pushed}, call {closing['cid']}]"]
    _review("SPANS:\n- S3 | gap | the job explains ten minutes of it\nBLOCKERS: None")
    assert [p["status"] for p in _points()] == ["resolved", "proposed"]
    assert _points()[1]["source_ref"]["key"] == f"gap|corp-fs01|{a}..{b}#r1"


def test_a_gap_with_no_window_closes_by_a_claim_on_its_host_only(dated):
    root, _label, a, _b, c = dated
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | how the archive was built is not evidenced")
    pid = _points()[0]["call_id"]
    _review(f"POINTS:\n- P{pid} | closed | {c}\nBLOCKERS: None")            # a claim on CORP-DC01
    assert _points()[0]["status"] == "proposed"
    _review(f"POINTS:\n- P{pid} | closed | {a}\nBLOCKERS: None")
    assert _points()[0]["status"] == "resolved"


def test_a_span_inside_an_open_gaps_window_is_that_points_and_a_restated_bound_closes_nothing(dated):
    root, _label, a, b, _c = dated
    _review(f"SPANS:\n- S1 | gap | {GAP}\nBLOCKERS: None")
    pid = _points()[0]["call_id"]
    # A claim dated inside the window splits the pair, one at a bound's moment renames it: the parts are the
    # open point's, neither listed nor owed beside it (a second gap ruling there would be a second point on
    # one step).
    mid = _claim(root, "At 2031-03-04 11:00:00 a scheduled task was registered on CORP-FS01.")
    again = _claim(root, f"At {T1} jane.doe opened an RDP session on CORP-FS01 from 10.0.0.7.")
    _r, seen = _review("BLOCKERS: None")
    assert _span_lines(seen["user"]) == [] and f"P{pid} | GAP | CORP-FS01 | {a}..{b} | {GAP}" in seen["user"]
    with patch("core.execution_log.log", elog.log):
        assert R.unruled_spans(elog.log) == []
    # A moment equal to a bound restates the bound: it says nothing of the time between the two.
    _review(f"POINTS:\n- P{pid} | closed | {again}\nBLOCKERS: None")
    assert _points()[0]["status"] == "proposed"
    _review(f"POINTS:\n- P{pid} | closed | {mid}\nBLOCKERS: None")
    assert _points()[0]["status"] == "resolved" and _points()[0]["source_ref"]["closed_by"] == [mid]
    # Closed: its parts are free, listed and owed like any span.
    _r, seen = _review("BLOCKERS: None")
    assert _span_lines(seen["user"]) == [
        f"S1 | CORP-FS01 | {mid} 2031-03-04 11:00:00 .. {b} {T2} | 1h40m",
        f"S2 | CORP-FS01 | {again} {T1} .. {mid} 2031-03-04 11:00:00 | 38m"]
    with patch("core.execution_log.log", elog.log):
        assert len(R.unruled_spans(elog.log)) == 2


def test_a_span_bounded_by_a_reference_time_is_ruled_shown_by_that_claim(dated):
    root, _label, a, b, c = dated
    install = _claim(root, "At 2029-06-01 09:00:00 the operating system of CORP-FS01 was installed.")
    _r, seen = _review("BLOCKERS: None")
    lines = _span_lines(seen["user"])
    ref = next(ln for ln in lines if ln.split(" | ")[2].startswith(f"{install} "))
    assert len(lines) == 2 and any(f"{a} {T1} .. {b} {T2}" in ln for ln in lines)   # the incident span is still listed
    sid = ref.split(" | ")[0]
    _r, first = _review(f"SPANS:\n- {sid} | reference | {install}\nBLOCKERS: None")
    assert _points() == []
    assert [(r["verdict"], r["claims"], r["ground"]) for r in _entry(first["cid"])["span_rulings"]] == [
        ("shown", [install], "reference")]
    # The same in the shown form with the word as its ground. A reference line names the bound it declares: one
    # that names neither (words, a claim that bounds another span) is no ruling, and the span is listed again.
    spans = _entry(first["cid"])["review_input"]["spans"]
    with patch("core.execution_log.log", elog.log):
        ctx = R._point_context(str(root), {})
        forms = [R.admitted(f"SPANS:\n- {sid} | {line}\nBLOCKERS: None", ctx, {"spans": spans})["spans"]
                 for line in (f"shown | {install} | reference", "reference | the install date", f"reference | {c}",
                              f"shown | {c} | reference", f"shown | {install}",
                              f"shown | {install} | the install is a reference point")]
    assert [[(r["verdict"], r.get("ground"), r.get("claims")) for r in rs] for rs in forms] == [
        [("shown", "reference", [install])], [], [], [], [("gap", None, None)], [("gap", None, None)]]
    # Ruled a gap (the standing span is listed after the unruled one): the model's error is a point with that window.
    _r, again = _review("SPANS:\n- S2 | gap | what the host did since its install\nBLOCKERS: None")
    assert _span_lines(again["user"])[1].startswith(f"S2 | CORP-FS01 | {install} 2029-06-01 09:00:00 .. {a} {T1} | ")
    assert _span_lines(again["user"])[1].endswith(f" [shown by {install} (a reference time), call {first['cid']}]")
    assert _points()[0]["source_ref"]["window"]["from"] == "2029-06-01 09:00:00"


def test_a_claim_on_another_form_of_its_host_keeps_the_window(three):
    root, _label = three
    a = _claim(root, f"At {T1} jane.doe logged on to the file server.", host="corp-fs01.example.com")
    b = _claim(root, f"At {T2} an archive of the finance share was written.", host="corp-fs01.example.com")
    _r, seen = _review("BLOCKERS: None")
    assert _span_lines(seen["user"]) == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"]
    assert "corp-fs01.example.com\n" not in seen["user"].split("HOSTS:", 1)[1].split("\n\n", 1)[0] + "\n"
    _review(f"SPANS:\n- S1 | gap | {GAP}\nBLOCKERS: None")
    assert _points()[0]["source_ref"]["window"]["a"] == a and _points()[0]["source_ref"]["host"] == "CORP-FS01"
    _review(f"BLOCKERS:\n- GAP | CORP-FS01 | {a}..{b} | the same pair, written as a line")    # the window is found
    assert len(_points()) == 1


# ── owed: the next review and the report ──────────────────────────────────

def test_an_unruled_span_makes_a_review_due_once_the_findings_change_and_the_report_says_so(dated):
    root, _label, a, b, _c = dated
    assert not any("Span no review" in ln for ln in W.report_lines(elog.log, str(root)))   # no review listed spans yet
    _review("BLOCKERS: None")                                               # it rules nothing
    loop = _loop()
    assert _run(loop, "BLOCKERS: None")[0] == 0                              # the same findings: no call
    elog.log.record_finding("7z.exe ran on CORP-FS01", "LIKELY", source="test")
    calls, seen = _run(loop, f"SPANS:\n- S1 | reference | {a}\nBLOCKERS: None")
    assert calls == 1 and _span_lines(seen["user"]) == [f"S1 | CORP-FS01 | {a} {T1} .. {b} {T2} | 2h18m"]
    assert not any("Span no review" in ln for ln in W.report_lines(elog.log, str(root)))
    elog.log.record_finding("the archive holds the finance share", "LIKELY", source="test")
    assert _run(loop, "BLOCKERS: None")[0] == 0                              # every span ruled: none owed


def test_the_report_names_one_unruled_span_per_host_and_counts_those_no_review_listed(three):
    root, _label = three
    for n, t in enumerate(("10:00", "10:10", "10:20", "10:30", "10:40", "10:50")):
        _claim(root, f"At {DAY}{t}:00 step {n} ran on CORP-FS01.")
    _claim(root, f"At {DAY}08:00:00 jane.doe logged on to CORP-WS01.", host="CORP-WS01")
    _claim(root, f"At {DAY}09:30:00 tool.exe ran on CORP-WS01.", host="CORP-WS01")
    _review("BLOCKERS: None")                                               # five equal spans on FS01: three listed
    lines = [ln for ln in W.report_lines(elog.log, str(root)) if "pan" in ln and "review" in ln]
    assert len(lines) == 3
    assert lines[0].startswith("- Span no review ruled: CORP-FS01 ") and lines[0].endswith(" (10m) (+2 more on this host)")
    assert lines[1].startswith("- Span no review ruled: CORP-WS01 ") and lines[1].endswith(" (1h30m)")
    assert lines[2].startswith("- 2 span(s) between consecutive dated claims of a host were listed to no review; "
                               "the longest: CORP-FS01 C") and lines[2].endswith(" (10m)")
    host = [ln for ln in W.report_lines(elog.log, str(root), host="CORP-WS01") if "pan" in ln and "review" in ln]
    assert host == [lines[1]]


# ── the bound ─────────────────────────────────────────────────────────────

def test_under_the_bound_the_point_claims_stay_the_classes_stay_and_the_spans_take_turns(three):
    root, _label = three
    led = load_ledger(root)
    for n in range(40):
        led["classes"][f"x{n}"] = {"id": f"x{n}", "item": "i2", "host": "CORP-DC01", "label": f"class label {n:02d}",
                                   "state": "pending", "files": 1, "empty": 0}
    save_ledger(root, led)
    weak = [_claim(root, f"Weak claim {n} about the staging folder " + "y" * 120, tier="SUSPECTED") for n in range(10)]
    for n in range(30):
        host = f"CORP-H{n + 1:02d}"
        _claim(root, f"At {DAY}08:00:00 jane.doe logged on to {host} " + "from the jump host " * 5, host=host)
        _claim(root, f"At {DAY}{9 + n % 10:02d}:{n:02d}:00 an archive was written on {host} " + "to staging " * 6,
               host=host)
    _review("BLOCKERS:\n" + "\n".join(f"- WORDING | {c} | the tier rests on one row" for c in weak))
    assert len(_points()) == 10
    _r, seen = _review("BLOCKERS: None")
    user = seen["user"]
    claims = user.split("CLAIMS (", 1)[1].split("\n\n", 1)[0]
    assert "more claims not shown" in claims and all(f"\n{c} (" in claims for c in weak)      # the points' claims first
    lines = _span_lines(user)
    spans = [ln for ln in lines if ln.startswith("S")]
    assert 0 < len(spans) < 30 and lines[-1].startswith(f"[… {30 - len(spans)} more not listed")
    assert len({ln.split(" | ")[1] for ln in spans}) == len(spans)           # one host each: its first span
    shown = _entry(seen["cid"])["review_input"]["spans"]
    secs = [RR.span_rows(RR.claim_rows(cg.load_graph(root)))[s["host"]][0]["secs"] for s in shown.values()]
    assert secs == sorted(secs, reverse=True)                               # at one rank the longer first
    assert all(f"\n{s['a']} (" in claims and f"\n{s['b']} (" in claims for s in shown.values())   # both bounds listed
    assert user.count("\nL") >= 40 + 3                                       # every class row kept
    lists = user[user.index("OPEN REVIEW POINTS"):user.index("\n\nFINDINGS:\n")]
    assert len(lists) <= R._synth_bound("review_lists")
    assert user.index("EVIDENCE CLASSES") < user.index("SPANS (")


def test_under_the_bound_the_span_bounds_and_the_stronger_claims_share_the_claims_room(three):
    root, _label = three
    led = load_ledger(root)
    for n in range(40):
        led["classes"][f"x{n}"] = {"id": f"x{n}", "item": "i2", "host": "CORP-DC01", "label": f"class label {n:02d}",
                                   "state": "pending", "files": 1, "empty": 0}
    save_ledger(root, led)
    strong = [_claim(root, f"Strong undated claim {n}: the dropper was signed by no publisher", tier="CONFIRMED")
              for n in range(10)]
    for n in range(30):                                                     # two owed spans a host, sixty in all
        host = f"CORP-H{n + 1:02d}"
        _claim(root, f"At {DAY}08:00:00 jane.doe logged on to {host}.", host=host)
        _claim(root, f"At {DAY}{9 + n % 10:02d}:{n:02d}:00 an archive was written on {host}.", host=host)
        _claim(root, f"At {DAY}{9 + n % 10:02d}:{n:02d}:30 the archive was copied on {host}.", host=host)
    _r, seen = _review("BLOCKERS: None")
    claims = seen["user"].split("CLAIMS (", 1)[1].split("\n\n", 1)[0]
    ids = {ln.split(" ", 1)[0] for ln in claims.splitlines()[1:] if ln.startswith("C")}
    assert "more claims not shown" in claims and set(strong) <= ids          # the claims a ruling rests on keep room
    shown = _entry(seen["cid"])["review_input"]["spans"]
    bounds = {x for s in shown.values() for x in (s["a"], s["b"])}
    assert len(shown) >= 5 and bounds <= ids                                 # the spans keep room, each with both bounds
    assert len(_span_lines(seen["user"])) == len(shown) + 1                  # those listed, and the count left out


def test_only_the_spans_the_lists_have_room_for_bid_for_claim_room(dated, monkeypatch):
    _root, _label, a, b, _c = dated
    # With no room for a span line in the lists, no pair is handed to the claims block.
    seen: dict = {}
    real = RR.claims_block
    monkeypatch.setattr(RR, "claims_block", lambda rows, bound, first=frozenset(), pairs=(): (
        seen.update(pairs=list(pairs)), real(rows, bound, first, pairs))[1])
    with patch("core.execution_log.log", elog.log):
        assert R._ruling_blocks(elog.log)[4][0] and seen["pairs"] == [(a, b)]
        monkeypatch.setattr(R, "_SYNTHESIZE_INPUT_CHARS", 400)
        assert R._ruling_blocks(elog.log)[4] == ([], 1) and seen["pairs"] == []


def test_span_bounds_are_kept_in_pairs_and_take_turns_with_the_stronger_claims():
    rows = _rows("CORP-FS01", *(DAY + f"10:{m:02d}:00" for m in range(10)))
    for r in rows:
        r["statement"] = "a step of the chain " * 4
    rows += [{**r, "id": f"C{n:04d}", "tier": "CONFIRMED", "time": ""} for n, r in enumerate(rows[:4], 11)]
    pairs = [("C0001", "C0002"), ("C0003", "C0004"), ("C0005", "C0006"), ("C0007", "C0008")]
    text, listed = RR.claims_block(rows, 1300, pairs=pairs)                  # room for eight lines
    assert listed == ["C0001", "C0002", "C0003", "C0004", "C0011", "C0012", "C0013", "C0014"] and len(text) <= 1300
    # With room for two lines the first pair is listed (never half a pair, never the tail alone).
    assert RR.claims_block(rows, 480, pairs=pairs)[1] == ["C0001", "C0002"]


def test_span_bounds_are_kept_in_pairs_after_the_first_claims():
    rows = _rows("CORP-FS01", *(DAY + f"10:{m:02d}:00" for m in range(10)))
    for r in rows:
        r["statement"] = "a step of the chain " * 4
    text, listed = RR.claims_block(rows, 760, first={"C0002"}, pairs=[("C0001", "C0003"), ("C0004", "C0005")])
    assert listed[:3] == ["C0001", "C0002", "C0003"] and "C0004" not in listed and "C0005" not in listed
    assert len(text) <= 760

"""A reviewer blocker is a review point: an open question about one class
label on one host (or one finding's wording), never a read with no target.
It is parsed from the point contract, identified by what it names, closed
only by a later review that was shown it, with a line naming the claim that
settles it (or its class, once read or left), reopens a class a model's
reason left,
takes no ruling, never goes moot, and is stated in the report in the
reviewer's words. Invented fixtures only (CORP-WS01, CORP-DC01, CORP-FS01,
jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

import core.execution_log as elog
import tools.reasoning as R
from core import work_order as W
from core.coverage_ledger import load_ledger, save_ledger
from tests.core.test_parsed_state import IMG, case  # noqa: F401 - the fixture

BROWSER = "browser history"
HIVES = "registry hives"


@pytest.fixture
def three(case, monkeypatch):
    """The parsed-state case with three hosts: the event-log class left by
    a model's reason on CORP-WS01, parsed on CORP-DC01; registry hives read
    on CORP-FS01; browser history on CORP-WS01 left with its item."""
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "0")
    root, _eid, label = case
    led = load_ledger(root)
    led["items"].update({
        "i2": {"path": "evidence/disk/corp-dc01.raw", "kind": "image", "host": "CORP-DC01", "state": "relevant"},
        "i3": {"path": "evidence/disk/corp-fs01.raw", "kind": "image", "host": "CORP-FS01", "state": "read"},
        "i4": {"path": "evidence/corp-ws01-browser", "kind": "tree", "host": "CORP-WS01", "state": "left",
               "reason_kind": "unlikely_to_help", "reason": "the profile holds no session of the window"}})
    led["classes"]["c1"].update(state="left", reason_kind="unlikely_to_help",
                                reason="its logs end before the window on this host", proof_call_ids=[1])
    led["classes"].update({
        "c2": {"id": "c2", "item": "i2", "host": "CORP-DC01", "label": label, "state": "parsed", "files": 1,
               "empty": 0, "outputs": ["analysis/evtx_csv/CORP-DC01.csv"],
               "reason": "parsed into analysis/evtx_csv/CORP-DC01.csv, no row looked at"},
        "c3": {"id": "c3", "item": "i3", "host": "CORP-FS01", "label": HIVES, "state": "read", "files": 4,
               "empty": 0, "reason": "a call read its content"},
        "c4": {"id": "c4", "item": "i4", "host": "CORP-WS01", "label": BROWSER, "state": "left", "files": 2,
               "empty": 0, "reason_kind": "unlikely_to_help",
               "reason": "with its item: the profile holds no session of the window"}})
    for iid, item in led["items"].items():
        item.setdefault("id", iid)
    save_ledger(root, led)                     # c1 names no host of its own: its item's stands
    elog.log.record_dair_call("Report", "", False, "", "", "stay", "")
    return root, label


def _review(conclusion: str) -> tuple[dict, dict]:
    seen: dict = {}

    def fake(system, user, **_kw):
        seen.update(system=system, user=user)
        cid = elog.log.record_reason_call("reason_synthesize", True, conclusion, {})
        return {"success": True, "conclusion": conclusion, "_atlas_call_id": cid}
    with patch("core.execution_log.log", elog.log), patch("tools.reasoning._ask", side_effect=fake):
        r = R.reason_synthesize("finding one")
    seen["cid"] = next(e["call_id"] for e in reversed(elog.log._entries) if e.get("type") == "reason_call")
    return r, seen


def _points() -> list[dict]:
    return [i for i in elog.log.work_items() if W.is_point(i)]


def _label_id(seen: dict, label: str) -> str:
    entry = next(e for e in elog.log._entries if e.get("call_id") == seen["cid"])
    return next(k for k, v in entry["review_input"]["labels"].items() if v == label)


# ── the contract and its parser ───────────────────────────────────────────

def test_the_point_lines_parse_in_every_form_the_contract_allows():
    text = ("Punch list ...\nADVISORIES: none\n**BLOCKERS:**\n"
            "- EVIDENCE | CORP-WS01 | L3 | the first logon of jane.doe is not dated\n"
            "EVIDENCE: CORP-DC01 | registry hives | nothing read there\n"
            "* WORDING | C0002 | written CONFIRMED on one log line\n"
            "- P14\nNone\n"
            "the outbound copy to the share is not shown by any read\n"
            "ADVISORIES:\n- the clock of CORP-FS01 drifts")
    got = R.review_points(text)
    assert got == [
        {"kind": "evidence", "host": "CORP-WS01", "label": "L3", "finding": "",
         "text": "the first logon of jane.doe is not dated"},
        {"kind": "evidence", "host": "CORP-DC01", "label": "registry hives", "finding": "",
         "text": "nothing read there"},
        {"kind": "wording", "host": "", "label": "", "finding": "C0002", "text": "written CONFIRMED on one log line"},
        {"ref": 14, "text": "P14"}]            # the line in no form is prose beside typed lines
    assert R.review_points("BLOCKERS: None") == []
    assert R.review_points("no section at all") == []


_TYPED = "BLOCKERS:\n- EVIDENCE | CORP-WS01 | L3 | the first logon of jane.doe is not dated\n"
_ONE = [{"kind": "evidence", "host": "CORP-WS01", "label": "L3", "finding": "",
         "text": "the first logon of jane.doe is not dated"}]
_PLAIN = {"kind": "evidence", "host": "", "label": "", "finding": ""}


def test_a_header_in_any_case_ends_the_section_and_a_labelled_prose_line_does_not():
    tails = ("Advisories:\n- the clock of CORP-FS01 drifts by two minutes",
             "**Advisories:**\n- the clock of CORP-FS01 drifts by two minutes",
             "## Recommendations\n- rotate the password of jane.doe today",
             "Next steps:\n- WORDING | C0002 | written CONFIRMED on one log line",
             "ADVISORIES: the clock of CORP-FS01 drifts\n- WORDING | C0002 | written CONFIRMED on one log line")
    for tail in tails:
        assert R.review_points(_TYPED + tail) == _ONE, tail
        # The one-line form's fallback ends at the header too.
        assert R.review_points("BLOCKERS:\n- the first logon of jane.doe is not dated\n" + tail) == [
            {**_PLAIN, "text": "the first logon of jane.doe is not dated"}], tail
    # A mixed-case label with text after it is prose, no header: the typed
    # line after it still counts, the prose line is no point.
    got = R.review_points(_TYPED + "Note: the L-id is the list's\n- WORDING | C0002 | written CONFIRMED on one line")
    assert [p["kind"] for p in got] == ["evidence", "wording"]


def test_prose_in_the_section_is_no_point():
    assert R.review_points("BLOCKERS: None\nThe findings are supported by the cited reads.") == []
    assert R.review_points("BLOCKERS:\n- None\n- EVIDENCE | CORP-WS01 | L3 | the logon is not dated") == []
    # After a first None only its close lines are read: a review that settles every point writes both.
    assert R.review_points("BLOCKERS: None\n- P4 | closed | C0001\n- P5\n- EVIDENCE | CORP-WS01 | L3 | not dated"
                           "\nthe copy to the share is not shown") == [
        {"ref": 4, "text": "P4 | closed | C0001", "closed": "C0001"}]
    assert R.review_points("BLOCKERS: None\n- P4") == []
    assert R.review_points(_TYPED + "\nOverall the report is close to ready.") == _ONE
    assert R.review_points(_TYPED + "- the report is close to ready otherwise") == _ONE
    # No typed line at all: the first item and the bulleted lines, no prose after them.
    assert R.review_points("BLOCKERS: the first logon of jane.doe is not dated\n\nOverall the report is close "
                           "to ready.") == [{**_PLAIN, "text": "the first logon of jane.doe is not dated"}]
    got = R.review_points("BLOCKERS:\n- the first logon of jane.doe is not dated\n\n- the copy to the share is "
                          "not shown\nOverall the report is close to ready.")
    assert [p["text"] for p in got] == ["the first logon of jane.doe is not dated",
                                        "the copy to the share is not shown"]


def test_the_swap_changes_the_canonical_line_and_the_gap_line_and_the_hatch_stays_byte_for_byte(monkeypatch):
    assert R._SYNTHESIZE_POINTS_SWAP[0] in R._SYNTHESIZE_SYS and R._SYNTHESIZE_GAP_SWAP[0] in R._SYNTHESIZE_SYS
    on = R._synthesize_sys()
    assert "- EVIDENCE | <host from HOSTS> | <L-id from EVIDENCE CLASSES> | <what is not established>" in on
    assert ("The line POINTS: and then one line per OPEN REVIEW POINT of the input, by its id:\n"
            "  - P<id> | open | -\n") in on
    assert "P<id>        (" not in on          # a point is ruled in POINTS, never repeated under BLOCKERS
    assert on.endswith(R._SYNTHESIZE_SYS.split(R._SYNTHESIZE_POINTS_SWAP[0], 1)[1])
    # Everything outside the two swapped texts is the hatch's, byte for byte.
    head = R._SYNTHESIZE_SYS.split(R._SYNTHESIZE_POINTS_SWAP[0], 1)[0]
    assert on.startswith(head.replace(*R._SYNTHESIZE_GAP_SWAP)) and R._SYNTHESIZE_GAP_SWAP[1] in on
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    assert R._synthesize_sys() is R._SYNTHESIZE_SYS


def test_the_hatch_review_input_is_the_findings_alone(case, monkeypatch):
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    elog.log.record_dair_call("Report", "", False, "", "", "stay", "")
    _r, seen = _review("BLOCKERS: None")
    assert seen["user"] == "FINDINGS:\nfinding one" and seen["system"] is R._SYNTHESIZE_SYS


def test_host_forms_resolve_uniquely_or_not_at_all():
    hosts = ["CORP-WS01", "CORP-DC01", "CORP-FS01"]
    assert R._resolve_host("corp-ws01", hosts) == "CORP-WS01"
    assert R._resolve_host("WS01", hosts) == "CORP-WS01"
    assert R._resolve_host("corp-dc01.example.com", hosts) == "CORP-DC01"
    assert R._resolve_host("CORP-FS01.corp.example.com", ["CORP-FS01.corp.example.com", "CORP-WS01"]) \
        == "CORP-FS01.corp.example.com"
    assert R._resolve_host("WS01", ["CORP-WS01", "LAB-WS01"]) == ""
    assert R._resolve_host("FS", hosts) == ""


# ── the review's input and what it records ────────────────────────────────

def test_the_review_is_shown_its_lists_and_records_the_map(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    user = seen["user"]
    assert user.index("HOSTS:") < user.index("EVIDENCE CLASSES") < user.index("FINDINGS:\nfinding one")
    assert "CORP-DC01\nCORP-FS01\nCORP-WS01" in user
    lid = _label_id(seen, label)
    assert f"{lid} | {label} | left 1, parsed 1" in user
    entry = next(e for e in elog.log._entries if e.get("call_id") == seen["cid"])
    assert entry["review_input"]["points"] == [] and set(entry["review_input"]["labels"].values()) == {
        label, HIVES, BROWSER}


def test_points_are_made_by_what_they_name_and_a_reworded_repeat_is_the_same_point(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    lid = _label_id(seen, label)
    graph = {"nodes": {"C0002": {"id": "C0002", "kind": "claim", "status": "new", "confidence": "CONFIRMED",
                                 "statement": "jane.doe ran tool.exe on CORP-WS01", "host": "CORP-WS01"}}}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps(graph), encoding="utf-8")
    first = (f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {lid} | the logon of jane.doe on CORP-DC01 is not dated\n"
             f"- EVIDENCE | ws01 | {BROWSER} | the download of tool.exe is not shown\n"
             "- WORDING | C0002 | the tier rests on one log line")
    r, _s = _review(first)
    pts = {(p["source_ref"]["point"], p["source_ref"].get("host"), p["source_ref"].get("label")): p for p in _points()}
    assert [w["status"] for w in r["work_items"]] == ["proposed"] * 3
    dc = pts[("evidence", "CORP-DC01", label)]
    assert dc["source_ref"]["classes"] == ["c2"] and dc["tool"] == "" and not W.has_target(dc["target"])
    assert pts[("evidence", "CORP-WS01", BROWSER)]["source_ref"]["classes"] == ["c4"]   # host alias, label by text
    assert pts[("wording", None, None)]["source_ref"]["finding"] == "C0002"
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {label} | when jane.doe first logged on is unknown\n"
            f"- P{pts[('wording', None, None)]['call_id']}")
    assert len(_points()) == 3


def test_typed_points_that_name_no_host_and_no_class_are_told_apart_by_their_text(three):
    _review("BLOCKERS:\n- EVIDENCE | - | - | the first logon is not dated\n"
            "- EVIDENCE | - | - | the copy to the share is not shown")
    assert len(_points()) == 2


def test_a_wording_line_whose_id_names_no_finding_is_a_note_only(three):
    root, _label = three
    _r, seen = _review("BLOCKERS:\n- WORDING | C0999 | the tier of the share copy is too high")
    assert _points() == []
    lines = W.report_lines(elog.log, str(root))
    assert f'- Reviewer\'s note (review, call {seen["cid"]}), untracked: "C0999: the tier of the share copy is ' \
           'too high"' in lines


def test_label_ids_resolve_only_from_the_map_the_review_was_shown(three):
    """The backfill of a review that stored no map resolves labels by their
    text, never an L-id against the ledger as it is now."""
    root, label = three
    cid = elog.log.record_reason_call("reason_synthesize", True,
                                      "BLOCKERS:\n- EVIDENCE | CORP-DC01 | L1 | the logon is not dated", {})
    made = R.blocker_work_items(next(e["conclusion"] for e in elog.log._entries if e.get("call_id") == cid), cid,
                                force=False)
    assert made[0]["source_ref"]["label"] == "" and made[0]["source_ref"]["classes"] == []


# ── force: a reopen, never by the backfill ────────────────────────────────

def test_a_point_on_a_left_class_reopens_it_once_and_the_backfill_never_does(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    lid = _label_id(seen, label)
    text = f"BLOCKERS:\n- EVIDENCE | CORP-WS01 | {lid} | the first logon of jane.doe is not dated"
    cid = elog.log.record_reason_call("reason_synthesize", True, text, {})
    R.blocker_work_items(text, cid, force=False)
    assert load_ledger(root)["classes"]["c1"]["state"] == "left"           # the backfill reopens nothing
    _r, seen = _review(text)
    c = load_ledger(root)["classes"]["c1"]
    assert c["state"] == "pending" and c["review_reopened"] == seen["cid"] and "reopened by review call" in c["reason"]
    assert any(i["origin"] == "triage" and i["status"] == "due" for i in elog.log.work_items())
    from core.evidence_disposition import disposition_complete
    assert disposition_complete(root)[0] is False
    # Left again with a reason: a later review states it, never forces it again.
    led = load_ledger(root)
    led["classes"]["c1"].update(state="left", reason_kind="unlikely_to_help", reason="read again: nothing in window")
    save_ledger(root, led)
    _review(text)
    assert load_ledger(root)["classes"]["c1"]["state"] == "left"


def test_a_class_left_with_its_item_reopens_alone_and_stays_pending_through_a_build(three):
    root, label = three
    from core.evidence_disposition import build_disposition, class_id
    led = load_ledger(root)
    cid = class_id("i1", label)                     # the id a ledger build gives the image's class
    led["classes"][cid] = {**led["classes"].pop("c1"), "id": cid,
                           "reason": "with its item: its logs end before the window on this host"}
    led["items"]["i1"].update(state="left", reason_kind="unlikely_to_help",
                              reason="its logs end before the window on this host")
    save_ledger(root, led)
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-WS01 | {_label_id(seen, label)} | the first logon is not dated")
    led = load_ledger(root)
    assert led["classes"][cid]["state"] == "pending" and led["items"]["i1"]["state"] == "left"
    fresh = {"units": {}, "items": {"i1": {"id": "i1", "path": IMG, "kind": "image", "host": "CORP-WS01"}}}
    build_disposition(root, fresh, led)
    assert fresh["classes"][cid]["state"] == "pending" and fresh["items"]["i1"]["state"] == "left"


def test_an_evidence_line_on_evidence_read_whole_is_the_reviews_note_and_no_point(three):
    """No read is left on a class read whole, so a line on it has no step
    and no close: it is quoted in the report as the review's note. A line
    with no class on a host every class of which is read whole is the
    same; a class parsed, read in part or left, a label no class of that
    host carries, and a host with no class stay points."""
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    before = load_ledger(root)["classes"]
    _r, seen = _review(f"BLOCKERS:\n- EVIDENCE | CORP-FS01 | {_label_id(seen, HIVES)} | the autostart key is not shown\n"
                       "- EVIDENCE | CORP-FS01 | - | where the intruder went from here is not shown")
    assert _points() == [] and load_ledger(root)["classes"] == before
    lines = W.report_lines(elog.log, str(root))
    said = f"- Reviewer's note (review, call {seen['cid']}), untracked: "
    assert said + f'"CORP-FS01, {HIVES} (read whole): the autostart key is not shown"' in lines
    assert said + '"CORP-FS01 (every class read whole): where the intruder went from here is not shown"' in lines
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {HIVES} | no hive of the domain controller was read\n"   # no such class there
            "- EVIDENCE | CORP-WS01 | - | what ran after the logon is not shown\n"                         # its classes are left
            "- EVIDENCE | CORP-DC01 | - | the first logon is not dated\n"                                   # its class is parsed
            "- EVIDENCE | CORP-PR09 | - | the print server was never looked at")                             # no class at all
    assert sorted((p["source_ref"]["host"], p["source_ref"]["classes"]) for p in _points()) == [
        ("", []), ("CORP-DC01", []), ("CORP-DC01", []), ("CORP-WS01", [])]


# ── closed only by a review's line, and a review is due when a point moved ──

def test_a_point_closes_only_by_a_close_line_of_a_review_shown_it_never_by_an_omission(three):
    from core import claim_graph as cg
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _r, first = _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
    pid = _points()[0]["call_id"]
    # A lazy "None" with no change on the host: the point stays and is shown again.
    _r, lazy = _review("BLOCKERS: None")
    assert _points()[0]["status"] == "proposed"
    entry = next(e for e in elog.log._entries if e.get("call_id") == lazy["cid"])
    assert entry["review_input"]["points"] == [pid] and f"P{pid} | EVIDENCE | CORP-DC01 | {label}" in lazy["user"]
    with patch("core.execution_log.log", elog.log):
        assert f"P{pid} CORP-DC01" in R._blocker_items_warning(list(elog.log._entries))   # still named
    # A finding on the host, then an omission, a bare repeat, a close naming
    # no claim of CLAIMS, or a close by its class not yet read: open.
    elog.log.record_finding("jane.doe logged on to CORP-DC01 at 2031-01-01 00:00:01", "LIKELY", source="test")
    claim = cg.add_claim(root, "jane.doe logged on to CORP-DC01 at 2031-01-01 00:00:01 from 10.0.0.7.",
                         confidence="LIKELY", host="CORP-DC01")["node_id"]
    lid = _label_id(lazy, label)
    stale = _points()[0]["source_ref"]["basis"]
    for lazy_form in ("BLOCKERS: None", f"BLOCKERS:\n- P{pid}", f"BLOCKERS:\n- P{pid} | closed | C9999",
                      f"BLOCKERS:\n- P{pid} | closed | {lid}", f"BLOCKERS:\n- P{pid} | closed"):
        _review(lazy_form)
        assert next(i for i in _points() if i["call_id"] == pid)["status"] == "proposed", lazy_form
        # The basis is the state the newest review shown the point read, named or not.
        assert _points()[0]["source_ref"]["basis"] not in ("", stale)
    # The close line naming the claim: closed, naming the review and the claim.
    _r, settled = _review(f"BLOCKERS:\n- P{pid} | closed | {claim}")
    assert f"{claim} (-) [LIKELY] CORP-DC01 2031-01-01 00:00:01: jane.doe logged on" in settled["user"]
    p = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert p["status"] == "resolved" and p["basis_call_id"] == settled["cid"]
    assert p["source_ref"]["closed_by"] == [claim] and claim in p["outcome"]
    assert f"- Review point (review, call {first['cid']}) settled by review call {settled['cid']}: " \
           '"the logon is not dated"' in W.report_lines(elog.log, str(root))
    assert not W.open_points(elog.log, str(root))


def test_an_evidence_point_also_closes_by_its_class_once_that_class_is_read_or_left(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    lid = _label_id(seen, label)
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {lid} | the logon is not dated")
    pid = _points()[0]["call_id"]
    led = load_ledger(root)
    led["classes"]["c2"].update(state="read", reason="a call read its content")
    save_ledger(root, led)
    _r, closed = _review(f"BLOCKERS:\n- P{pid} | closed | {lid}")
    p = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert p["status"] == "resolved" and p["source_ref"]["closed_by"] == [] and label in p["outcome"]


def test_a_point_the_input_bound_cut_is_not_shown_and_cannot_settle(three, monkeypatch):
    root, _label = three
    _review("BLOCKERS:\n" + "\n".join(f"- EVIDENCE | CORP-WS01 | class {n} | gap number {n} is open"
                                       for n in range(40)))
    monkeypatch.setattr(R, "_SYNTHESIZE_INPUT_CHARS", 1600)
    elog.log.record_finding("jane.doe ran tool.exe on CORP-WS01", "LIKELY", source="test")
    _r, seen = _review("BLOCKERS: None")
    entry = next(e for e in elog.log._entries if e.get("call_id") == seen["cid"])
    shown = entry["review_input"]["points"]
    assert 0 < len(shown) < 40 and "more not listed: the input bound" in seen["user"]
    # Only a point the review was shown can be closed by it.
    from core import claim_graph as cg
    claim = cg.add_claim(root, "jane.doe ran tool.exe on CORP-WS01 at 2031-01-01 00:00:02.", confidence="LIKELY",
                         host="CORP-WS01")["node_id"]
    cut = next(i["call_id"] for i in _points() if i["call_id"] not in shown)
    stamp = next(i for i in _points() if i["call_id"] == cut)["source_ref"]["seen_by"]
    _review(f"BLOCKERS:\n- P{cut} | closed | {claim}\n- P{shown[0]} | closed | {claim}\n- P{cut}")
    by_id = {i["call_id"]: i["status"] for i in _points()}
    assert by_id[cut] == "proposed" and by_id[shown[0]] == "resolved"
    # A point the review was not shown takes no stamp from it either: it was not read against that input.
    assert next(i for i in _points() if i["call_id"] == cut)["source_ref"]["seen_by"] == stamp


def test_a_none_beside_a_close_line_closes_it_and_none_alone_or_a_bare_repeat_does_not(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    lid = _label_id(seen, label)
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {lid} | the logon is not dated")
    pid = _points()[0]["call_id"]
    led = load_ledger(root)
    led["classes"]["c2"].update(state="left", reason_kind="unlikely_to_help", reason="its logs end before the window")
    save_ledger(root, led)
    for lazy in ("BLOCKERS: None", f"BLOCKERS: None\n- P{pid}"):
        _review(lazy)
        assert next(i for i in _points() if i["call_id"] == pid)["status"] == "proposed", lazy
    _r, closed = _review(f"BLOCKERS: None\n- P{pid} | closed | {lid}")
    p = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert p["status"] == "resolved" and f"review call {closed['cid']}" in p["outcome"]


def test_a_moved_point_is_listed_first_so_the_bound_never_keeps_it_moved(three, monkeypatch):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review("BLOCKERS:\n- GAP | CORP-FS01 | - | the copy to the share is not shown by any read of this host "
            + "x" * 150 + f"\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
    _gap, moved = sorted(i["call_id"] for i in _points())
    led = load_ledger(root)
    led["classes"]["c2"].update(state="read", reason="a call read its content")
    save_ledger(root, led)
    assert R.moved_points(elog.log) == [moved]                  # the later id: id order would cut it
    monkeypatch.setattr(R, "_SYNTHESIZE_INPUT_CHARS", 2200)     # room for one point line
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "1")
    r, s = _review("BLOCKERS: None")
    entry = next(e for e in elog.log._entries if e.get("call_id") == s["cid"])
    assert entry["review_input"]["points"] == [moved] and not r.get("synthesis_stands")
    assert R.moved_points(elog.log) == []
    assert _review("BLOCKERS: None")[0].get("synthesis_stands") == s["cid"]


# ── no ruling, no moot ────────────────────────────────────────────────────

def test_rulings_are_refused_on_a_point_and_the_director_sees_it_read_only(three, monkeypatch):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
    pid = _points()[0]["call_id"]
    for action, kw in (("promote", {"target": {"path": IMG, "inner_path": "/x"}}), ("keep", {"note": "later"}),
                       ("dismiss", {"basis_call_id": 1})):
        r = W.dispose_work_item(elog.log, pid, action, **kw)
        assert r["ok"] is False and r["error"] == f"{action} of #{pid} refused: #{pid} {W.POINT_RULING}"
    view = W.work_order_for_director(elog.log, str(root))
    assert W.DIRECTOR_POINTS_HEAD in view and f"P{pid} CORP-DC01, {label} (parsed" in view
    assert f"#{pid} blocker" not in view
    monkeypatch.setenv("ATLAS_DIRECTOR_REVIEW", "1")
    from tools import dair
    assert dair._DIRECTOR_SWAP_POINTS[1] in dair._dair_sys()


def test_a_point_never_goes_moot_when_its_question_closes(three):
    root, label = three
    tasks = {"tasks": [{"id": "task-0001", "text": "Who logged on to CORP-DC01?", "status": "answered"}]}
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps(tasks), encoding="utf-8")
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon on CORP-DC01 is not dated")
    W.moot_items(elog.log, str(root))
    assert [i["status"] for i in _points()] == ["proposed"]
    lines = W.report_lines(elog.log, str(root))
    assert any(ln.startswith("- Not determined (review, call ") for ln in lines)
    assert not any("Planned reads not done" in ln and "proposed by the reviewer" in ln for ln in lines)


# ── the open work, the finish, the class block ────────────────────────────

def test_a_point_on_a_parsed_class_defers_the_finish_once_naming_the_query(three):
    from agent.loop import Agent
    root, label = three
    a = Agent.__new__(Agent)
    a.case_dir = str(root)
    a._log = lambda _e: None
    a._load_namespaces_for = lambda refs, turn=None: []
    a._model_calls = 0
    with patch("core.execution_log.log", elog.log):
        a._finish_open_work_check()                      # the parsed output's own deferral, before any point
        a._model_calls += 1
        assert a._finish_open_work_check() == ""
        _r, seen = _review("BLOCKERS: None")
        _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
        a._model_calls += 1
        text = a._finish_open_work_check()
        assert W.POINTS_HEAD in text and 'table_query(path="analysis/evtx_csv/CORP-DC01.csv"' in text
        assert a._finish_open_work_check() == ""        # a second finish ends the run


def test_a_point_on_a_pending_class_is_named_once_inside_its_class_line(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-WS01 | {_label_id(seen, label)} | the first logon is not dated")
    work = W.open_work(elog.log, str(root))
    lines = W.open_work_lines(work)
    pid = _points()[0]["call_id"]
    assert sum(f"P{pid}" in ln for ln in lines) == 1 and W.POINTS_HEAD not in lines
    assert any(ln.startswith("- ") and f"review point P{pid} on CORP-WS01" in ln for ln in W.class_lines(work))
    assert ("point", pid) in W.open_work_keys(work)


def test_a_pending_points_step_names_the_files_its_reader_reads(three, monkeypatch):
    """The step names the reader and the class's files as a reader takes
    them (their handles): a reader named alone leaves the next call to
    guess a path. Only the class's own image is named: a file of another
    image of the host credits nothing on it. A class of more files is named
    by its count there and an example; with image handles off no handle
    resolves and none is named."""
    from core import contents_index as ci
    root, label = three
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "1")
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-WS01 | {_label_id(seen, label)} | the first logon is not dated")
    pid = _points()[0]["call_id"]

    def step() -> str:
        return next(p for p in W.open_points(elog.log, str(root)) if p["id"] == pid)["step"]

    def add(image: str, folders: tuple, inode: int) -> None:       # more members of the class (Security.evtx)
        with ci._connect(root) as con:
            ci._insert_entries(con, "CORP-WS01", image, [
                {"path": f"{d}/Security.evtx", "name": "Security.evtx", "inode": f"{inode + k}-128-1",
                 "volume": 0, "size": 100} for k, d in enumerate(folders)], "image")
            con.commit()
    handle = f'"{IMG}::Windows/System32/winevt/Logs/Security.evtx"'
    assert step().startswith("read it with ") and f" on {handle}, or leave it" in step(), step()
    other = "evidence/disk/corp-ws01-data.raw"
    add(other, ("Windows/System32/winevt/Logs", "Windows.old/Windows/System32/winevt/Logs"), 300)
    assert f" on {handle}, or leave it" in step() and other not in step(), step()
    add(IMG, ("Windows.old/Windows/System32/winevt/Logs", "Backup/Logs"), 400)
    assert f' (its 3 files, for example "{IMG}::' in step() and other not in step(), step()
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "0")
    assert step().startswith("read it with ") and "::" not in step(), step()


# ── what the report says ──────────────────────────────────────────────────

def test_the_report_states_each_point_in_the_reviewers_words_scoped_by_host(three):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _r, made = _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated\n"
                       "- the report is close to ready otherwise")           # prose beside a typed line: no point
    _r, plain = _review("BLOCKERS: the outbound copy to the share is not shown by any read")
    lines = W.report_lines(elog.log, str(root))
    assert f'- Not determined (review, call {made["cid"]}): "the logon is not dated"; CORP-DC01, {label}: ' \
           "parsed: parsed into analysis/evtx_csv/CORP-DC01.csv, no row looked at" in lines
    assert f'- Not determined (review, call {plain["cid"]}): "the outbound copy to the share is not shown by ' \
           'any read"' in lines
    assert len([ln for ln in lines if ln.startswith("- Not determined")]) == 2
    assert not any("keep" in ln or "not adopted" in ln for ln in lines)
    host_lines = W.report_lines(elog.log, str(root), host="CORP-DC01")
    assert len([ln for ln in host_lines if ln.startswith("- Not determined")]) == 1
    assert not [ln for ln in W.report_lines(elog.log, str(root), host="CORP-FS01") if "Not determined" in ln]
    from core.report_assemble import _exec_open_points
    from core.report_projection import _open_points_input
    with patch("core.execution_log.log", elog.log):
        summary = _exec_open_points(root, "en")
        prompt = _open_points_input({"case_dir": str(root), "report_scope": "case"})
        host_prompt = _open_points_input({"case_dir": str(root), "report_scope": "host", "report_host": "CORP-FS01"})
    assert summary[1] == "**Not established (open review points)**" and len(summary) == 5
    assert "never state one as a finding" in prompt and "- the logon is not dated" in prompt and host_prompt == ""


def test_the_report_check_warns_per_point_and_documents_each_limitation(three):
    from tests.tools.test_report_check_slice2 import _check
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
    r = _check(elog.log)
    w = next(w for w in r["warnings"] if w.startswith("Review points from reason.synthesize call"))
    assert "P" in w and "CORP-DC01" in w and R.POINT_SETTLES in w
    assert any(d.startswith("Not established (review, call ") and "[CORP-DC01, " in d
               for d in r["documented_limitations"])


def test_the_stands_note_names_the_points_and_how_they_settle(three, monkeypatch):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "1")
    r, _s = _review("BLOCKERS: None")
    assert r.get("synthesis_stands") and "Its review points stay open: P" in r["note"]
    assert R.POINT_SETTLES in r["note"] and "read each one or let the read fail" not in r["note"]


def test_a_class_read_with_no_finding_makes_a_review_due_and_an_unmoved_point_stands(three, monkeypatch):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    lid = _label_id(seen, label)
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {lid} | the logon is not dated")
    pid = _points()[0]["call_id"]
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "1")
    r, _s = _review("BLOCKERS: None")
    assert r.get("synthesis_stands") and R.moved_points(elog.log) == []          # nothing moved: it stands
    led = load_ledger(root)
    led["classes"]["c2"].update(state="read", reason="a call read its content")
    save_ledger(root, led)
    assert R.moved_points(elog.log) == [pid]
    with patch("core.execution_log.log", elog.log):
        warning = R._blocker_items_warning(list(elog.log._entries))
    assert R.moved_note([pid]) in warning and "a second reason.synthesize is not needed" not in warning
    r, kept = _review("BLOCKERS: None")                                          # a review runs and keeps it open
    assert not r.get("synthesis_stands") and _points()[0]["status"] == "proposed"
    assert R.moved_points(elog.log) == []                                        # its basis is that review's state
    assert _review("BLOCKERS: None")[0].get("synthesis_stands") == kept["cid"]
    led = load_ledger(root)
    led["classes"]["c2"].update(state="left", reason_kind="unlikely_to_help", reason="its logs end before the window")
    save_ledger(root, led)
    r, closed = _review(f"BLOCKERS:\n- P{pid} | closed | {lid}")                 # moved again: the close line runs
    p = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert not r.get("synthesis_stands") and p["status"] == "resolved"
    assert f"review call {closed['cid']}" in p["outcome"]


def test_a_reviews_own_reopen_is_no_move(three, monkeypatch):
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-WS01 | {_label_id(seen, label)} | the logon is not dated")
    assert load_ledger(root)["classes"]["c1"]["state"] == "pending"              # the point reopened its class
    assert R.moved_points(elog.log) == []
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "1")
    assert _review("BLOCKERS: None")[0].get("synthesis_stands")


# ── the review before Report ──────────────────────────────────────────────

def test_the_report_push_waits_once_for_a_review_of_a_moved_point(three, monkeypatch):
    from tools import dair
    monkeypatch.setattr(dair, "_report_review_named", "")
    root, label = three
    with patch("core.execution_log.log", elog.log):
        elog.log.record_finding("jane.doe ran tool.exe on CORP-WS01", "LIKELY", source="test")
        _r, seen = _review("BLOCKERS: None")
        _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")
        pid = _points()[0]["call_id"]
        assert dair._report_entry_review_gate() == ("", []) and R.rereview_due(elog.log) == ("", "")
        led = load_ledger(root)
        led["classes"]["c2"].update(state="read", reason="a call read its content")
        save_ledger(root, led)
        note, tools = dair._report_entry_review_gate()
        assert note.startswith(f"report_entry_review: Report deferred once. The class of P{pid} or the findings on ")
        assert tools == ["reason.synthesize"]
        assert dair._report_entry_review_gate() == ("", [])                      # the same moved point: passes
        key, skip = R.rereview_due(elog.log)                                     # the finish owes the same review
        assert key.endswith(f"|{pid}") and skip == ""
        _review("BLOCKERS: None")
        assert dair._report_entry_review_gate() == ("", []) and R.rereview_due(elog.log) == ("", "")


def test_the_report_push_waits_once_per_findings_for_a_review(three, monkeypatch):
    from tools import dair
    monkeypatch.setattr(dair, "_report_review_named", "")
    with patch("core.execution_log.log", elog.log):
        assert dair._report_entry_review_gate() == ("", [])          # no finding and no claim: no review owed
        elog.log.record_finding("jane.doe ran tool.exe on CORP-WS01", "LIKELY", source="test")
        note, tools = dair._report_entry_review_gate()
        assert note.startswith("report_entry_review: Report deferred once") and tools == ["reason.synthesize"]
        assert dair._report_entry_review_gate() == ("", [])          # the same findings: passes
        elog.log.record_finding("jane.doe copied a.zip on CORP-WS01", "LIKELY", source="test")
        _review("BLOCKERS: None")
        assert dair._report_entry_review_gate() == ("", [])          # a review of these findings stands


def test_the_frontier_synthesis_lists_points_in_their_own_form(three):
    from core.frontier_prompts import item_text
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | the logon is not dated")

    class _Map:
        def summary(self, *_a, **_k):
            return ""

        def views(self, **_k):
            return []
    with patch("core.execution_log.log", elog.log):
        text = item_text(str(root), {"call_id": 99, "origin": "synthesis", "why": "read the map"}, _Map())
    assert "REVIEW POINTS NOT ESTABLISHED (propose a read of the class a point names on its host" in text
    assert "GAPS A SYNTHESIS NAMED" not in text and '"the logon is not dated"' in text


def test_a_point_ruling_line_counts_in_its_own_section_or_piped_wherever_it_stands():
    # A closed point is no blocker: the POINTS section rules it, and a piped
    # line the model put after its blockers or under another header still
    # closes. Prose outside the section closes nothing, a colon form there
    # neither (it can be a question: "closed? no").
    text = ("- P8 (how jane.doe reached CORP-FS01): the type 3 row answers it.\n"
            "P9: closed? no, C0003 shows only the write\n"
            "BLOCKERS:\n- GAP | CORP-FS01 | C0005..C0003 | nothing explains the two hours\n- P9\n\n"
            "Closed: P8 | closed | C0005\n"
            "ADVISORIES:\n- **P7** | closed | C0004\n- P6: closed by C0002\n")
    got = R.review_points(text)
    assert [p.get("ref") for p in got] == [None, 9, 8, 7]
    assert {p["ref"]: p.get("closed") for p in got if "ref" in p} == {9: None, 8: "C0005", 7: "C0004"}
    points = "POINTS:\n- P8 | closed | C0005\n- P9 | open | -\n"
    want = [{"ref": 8, "text": "P8 | closed | C0005", "closed": "C0005"}, {"ref": 9, "text": "P9 | open | -"}]
    assert R.review_points("STATEMENTS:\n- ac-0001 | context | -\n" + points + "BLOCKERS: None") == want
    assert R.review_points("BLOCKERS: None\n" + points) == want
    assert R.review_points(points) == want                     # no BLOCKERS line at all
    # The same line inside and outside the section is one point.
    assert R.review_points(points + "BLOCKERS:\n- P8 | closed | C0005\n- P9 | open | -") == want


def test_in_the_points_section_a_point_closed_in_words_closes_and_a_hedged_one_stays_open():
    # A model that writes its POINTS section as prose: "settled by" or
    # "closed by" in the id's sentence closes; a negation or a hedge before
    # the verb, or another sentence, leaves the point open. The same words
    # outside the section close nothing.
    text = ("POINTS\n"
            "P6 is settled by C0001: the Security 5145 row and the $MFT row show the write.\n"
            "P5 remains open: no claim dates the first logon. It is not closed by C0002.\n"
            "P9 would be closed by C0003 once a destination row is read.\n"
            "P4 is not closed by C0002.\n"
            "ADVISORIES\n- P1 closed by C0009 in prose\n"
            "BLOCKERS:\n- EVIDENCE | CORP-DC01 | L1 | the logon rows are not examined\n")
    got = R.review_points(text)
    assert {p["ref"]: p.get("closed") for p in got if "ref" in p} == {
        6: "C0001: the Security 5145 row and the $MFT row show the write.", 5: None, 9: None, 4: None}
    assert [p["kind"] for p in got if "kind" in p] == ["evidence"]
    assert R.review_points("POINTS: none listed in the input.\nBLOCKERS: None") == []


def test_a_blockers_header_written_without_its_colon_still_opens_the_section():
    # A review writes its sections as headings ("ADVISORIES", "BLOCKERS");
    # without the colon its every point was lost. Prose naming the word is
    # no header.
    for head in ("BLOCKERS", "**BLOCKERS**", "7. BLOCKERS", "## BLOCKERS", "BLOCKERS (must fix)"):
        assert R.review_points(head + "\n\n- EVIDENCE | CORP-DC01 | L1 | the logon rows are not read") == [
            {"kind": "evidence", "host": "CORP-DC01", "label": "L1", "finding": "",
             "text": "the logon rows are not read"}], head
    assert R.review_points("BLOCKERS\nNone") == []
    assert R.review_points("Mark BLOCKERS apart from advisories.\n- EVIDENCE | CORP-DC01 | L1 | x") == []

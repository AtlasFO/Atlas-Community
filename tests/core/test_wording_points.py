"""A WORDING review point is tracked work: owed while its claim stands in
the words the review read, stated (not owed) once a re-record changed them,
closed only by a review naming the claim's chain, or by a withdrawal that
leaves nothing to word. A replacement in other words passes an evidence key
over the finding's own calls (never the record's); the hand revision meets
the same key; a decline keeps the wording on calls that show it. Invented
fixtures only (CORP-WS01, CORP-FS01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import core.execution_log as elog
import tools.reasoning as R
from core import claim_graph as cg
from core import work_order as W
from tests.core.test_parsed_state import IMG, case  # noqa: F401 - the fixture
from tests.core.test_review_points import _points, _review, three  # noqa: F401 - the fixtures

OLD = ("On CORP-WS01 the account jane.doe ran C:\\Users\\jane.doe\\AppData\\Local\\Temp\\upd.exe at 2031-03-04 "
       "10:02 and exfiltrated the archive data.7z to 203.0.113.9 over port 443.")
PF = ("SourceFilename,ExecutableName,RunCount,LastRun,Path\nUPD.EXE-1A2B3C4D.pf,UPD.EXE,1,2031-03-04 10:02:11,"
      "C:\\Users\\jane.doe\\AppData\\Local\\Temp\\upd.exe\n")
NET = "Time,Process,User,Local,Remote\n2031-03-04 10:02:40,upd.exe,jane.doe,10.0.0.21:49822,203.0.113.9:443\n"
NARROW = ("On CORP-WS01 upd.exe started under jane.doe at 2031-03-04 10:02 and opened a connection to "
          "203.0.113.9:443; no transfer of data.7z is shown.")
HEDGE = OLD.replace("and exfiltrated", "and possibly exfiltrated")
REWORDED = ("The process upd.exe in jane.doe's Temp folder was executed on 2031-03-04 10:02; the Prefetch entry "
            "shows one run. A network connection to 203.0.113.9 followed.")
RESIDUAL = "On CORP-WS01 upd.exe opened a connection from 10.0.0.21 to 203.0.113.9 at 2031-03-04 10:02."
DECOYS = {
    "K1": "On CORP-WS01 the account jane.doe logged on interactively at 2031-03-04 09:00 from 10.0.0.5.",
    "file": "On CORP-WS01 the scheduled task Updater was registered at 2031-03-04 09:40 and points to "
            "C:\\ProgramData\\svc\\run.ps1.",
    "sameart": "On CORP-WS01 data.7z was created in C:\\Users\\jane.doe\\Documents at 2031-03-04 09:55 by 7z.exe.",
    "negated": "On CORP-WS01 data.7z was created in C:\\Users\\jane.doe\\Documents by 7z.exe; no upload of it by "
               "rclone.exe is shown.",
    "K2": "On CORP-WS01 upd.exe connected to 203.0.113.9. The tool 7z.exe never stopped writing data.7z to the "
          "share of CORP-FS01.",
    "K4": "On CORP-WS01 no transfer of data.7z to 203.0.113.9 is shown.",
    "none": "On CORP-WS01 a program ran and data may have left the host.",
    "account": "On CORP-WS01 the account svc.backup logged on at 2031-03-04 10:05 and started upd.exe.",
    "host": "On CORP-WS01 upd.exe copied itself to CORP-FS01 over SMB.",
}


def _node(cid: str, statement: str, finding: int | None = None, tier: str = "LIKELY", **kw) -> dict:
    return {"id": cid, "kind": "claim", "status": "new", "confidence": tier, "statement": statement,
            "host": "CORP-WS01", "source_finding_call_id": finding, **kw}


def _add(root, node: dict) -> None:
    g = cg.load_graph(root)
    g.setdefault("nodes", {})[node["id"]] = node
    cg.save_graph(root, g)


def _rerecord(root, old: str, new: str, statement: str, tier: str = "LIKELY", **kw) -> None:
    _add(root, _node(new, statement, tier=tier, **kw))
    assert cg.supersede(root, old, new, reason="re-recorded by the test")["success"]


def _call(out: str, path: str) -> int:
    return elog.log.record_tool_call(f"table.grep -f {path}", True, False, 0, 0, stdout_excerpt=out)


@pytest.fixture
def pointed(three):
    """C0001 states OLD on two calls (a Prefetch row, a connection row,
    neither naming data.7z); a review points at its wording."""
    root, _label = three
    a, b = _call(PF, "analysis/ws01/prefetch.csv"), _call(NET, "analysis/ws01/net.csv")
    f = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=b, input_call_ids=[a, b],
                                host="CORP-WS01")
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node("C0001", OLD, f)},
                                                                  "edges": []}), encoding="utf-8")
    _r, seen = _review("BLOCKERS:\n- WORDING | C0001 | data.7z is in no cited row: the exfiltration is not shown")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    return root, pid, (a, b), seen


def _row(root, pid) -> dict:
    return next(p for p in W.open_points(elog.log, str(root)) if p["id"] == pid)


def _open(root) -> set[int]:
    return {i["call_id"] for i in W.open_point_items(elog.log, str(root))}


def _lines(root) -> list[str]:
    return W.report_lines(elog.log, str(root))


# ── the derived state ──────────────────────────────────────────────────────

def test_an_unchanged_claim_is_owed_with_its_re_record_step_on_the_finding_s_calls(pointed):
    root, pid, (a, b), _seen = pointed
    p = _row(root, pid)
    assert W.is_owed(p) and p["calls"] == [a, b] and p["live"] == "C0001" and not p["rerecorded"]
    assert p["step"].startswith(f"misc.record_finding(supersedes=C0001, host=CORP-WS01) stating only what calls {a}, "
                                f"{b} show") and "claim.revalidate(claim_id=C0001" in p["step"]
    assert "call_ids=[<the calls that show it>]" in p["step"]
    assert set(p["tools"]) == {"misc.record_finding", "claim.revalidate"}
    assert f"P{pid} finding C0001: " in W.point_line(p) and "; next: misc.record_finding" in W.point_line(p)


def test_a_decline_on_a_call_made_before_the_review_is_taken_and_the_step_never_offers_it_ready(three):
    """The decline takes any call of the trace whose rows hold every
    identifier the claim states, one made before the review too (no re-read
    is needed). The step keeps its calls a placeholder even then: the
    decline's gate passes an overstated verb over shown identifiers, so a
    ready decline would be offered exactly where it cannot be told wrong."""
    root, _label = three
    b = _call(NET, "analysis/ws01/net.csv")
    f = elog.log.record_finding(RESIDUAL, "LIKELY", source="test", linked_call_id=b, input_call_ids=[b],
                                host="CORP-WS01")
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node("C0001", RESIDUAL, f)},
                                                                  "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | 10.0.0.21 is in no cited row: the source is not shown")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    assert _row(root, pid)["step"].endswith("claim.revalidate(claim_id=C0001, call_ids=[<the calls that show it>], "
                                            "note=<why>)")
    from tools.claim_tools import revalidate
    with patch("core.execution_log.log", elog.log):
        ok = revalidate("C0001", [b], note="the connection row shows 10.0.0.21 as the local side", case_dir=str(root))
    assert ok["success"] and ok["declined"], ok


def test_a_changed_re_record_is_open_not_owed_and_owes_exactly_one_review(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    p = _row(root, pid)
    assert p["live"] == "C0002" and p["rerecorded"] and not p["step"] and not W.is_owed(p)
    assert "re-recorded as C0002: only reason.synthesize closes it" in W.point_line(p)
    assert R.moved_points(elog.log) == [pid]
    with patch("core.execution_log.log", elog.log):
        key, why = R.rereview_due(elog.log)
    assert key and not why
    line = next(x for x in _lines(root) if x.startswith("- Reviewer correction re-recorded as C0002"))
    assert "closed by no review" in line and "no review has read the re-record" in line and "now: " in line
    # The review input shows the live claim and the claim it re-records.
    text, _rec = R._review_input(elog.log)
    assert f"P{pid} | WORDING | C0002 (re-record of C0001) | " in text
    # A second changed re-record moves it once more.
    _review(f"BLOCKERS:\n- P{pid} | open | -")
    assert R.moved_points(elog.log) == []
    _rerecord(root, "C0002", "C0003", NARROW.replace("opened a connection", "connected"))
    assert R.moved_points(elog.log) == [pid] and _row(root, pid)["live"] == "C0003"


@pytest.mark.parametrize("keep", ["open", "left out", "wording"])
def test_a_review_that_keeps_a_re_recorded_point_restamps_it_and_owes_nothing_more(pointed, keep):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    reply = {"open": f"BLOCKERS:\n- P{pid} | open | -", "left out": "BLOCKERS: None",
             "wording": "BLOCKERS:\n- WORDING | C0002 | the connection alone shows no transfer"}[keep]
    _r, seen = _review(reply)
    assert R.moved_points(elog.log) == [] and not W.is_owed(_row(root, pid))
    assert [p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording"] == [pid]    # no twin
    with patch("core.execution_log.log", elog.log):
        assert R.rereview_due(elog.log) == ("", "")
    assert f"kept open by review call {seen['cid']}" in next(
        x for x in _lines(root) if x.startswith("- Reviewer correction re-recorded"))
    if keep == "wording":
        # The newest WORDING line on the live claim is what the point asks now.
        p = _row(root, pid)
        assert p["text"] == "the connection alone shows no transfer" and p["call_id"] == seen["cid"]
        text, _rec = R._review_input(elog.log)
        assert "| the connection alone shows no transfer" in text


def test_a_close_naming_the_chain_closes_by_the_live_claim_and_another_claim_does_not(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    _add(root, _node("C0009", "On CORP-WS01 upd.exe wrote C:\\Users\\jane.doe\\notes.txt at 2031-03-04 10:05."))
    _review(f"BLOCKERS:\n- P{pid} | closed | C0009")
    assert pid in _open(root)
    _r, closed = _review(f"BLOCKERS:\n- P{pid} | closed | C0001")      # the old id: its chain ends at C0002
    item = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert item["status"] == "resolved" and item["source_ref"]["closed_by"] == ["C0002"]
    assert any(x.startswith(f"- Review point (review, call ") and f"settled by review call {closed['cid']}" in x
               for x in _lines(root))
    # An identical re-record of the closing claim keeps it closed; a changed one reopens it.
    _rerecord(root, "C0002", "C0003", NARROW)
    assert pid not in _open(root)
    _rerecord(root, "C0003", "C0004", NARROW.replace("opened a connection", "connected"))
    assert pid in _open(root) and _row(root, pid)["rerecorded"]


def test_a_close_by_the_successor_resolves_it(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    _review(f"BLOCKERS:\n- P{pid} | closed | C0002")
    assert pid not in _open(root) and not W.open_points(elog.log, str(root))


def test_a_withdrawal_closes_it_with_no_line(pointed):
    root, pid, _calls, _seen = pointed
    assert cg.supersede(root, "C0001", reason="the archive transfer is not in any read of the trace")["success"]
    assert pid not in _open(root)
    assert not any("Reviewer correction" in x for x in _lines(root))
    with patch("core.execution_log.log", elog.log):
        assert W.point_after_supersede(elog.log, str(root), "C0001").startswith(f"P{pid} is closed")


def test_an_identical_re_record_is_still_owed_on_the_live_id_and_moves_nothing(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", OLD)
    p = _row(root, pid)
    assert p["live"] == "C0002" and not p["rerecorded"] and p["step"].startswith("misc.record_finding(supersedes=C0002")
    assert R.moved_points(elog.log) == []
    assert f"unchanged: P{pid} is still owed" in W.point_after_supersede(elog.log, str(root), "C0001")
    # A chain back to the pointed words is owed again.
    _rerecord(root, "C0002", "C0003", NARROW)
    _rerecord(root, "C0003", "C0004", OLD)
    assert W.is_owed(_row(root, pid)) and _row(root, pid)["live"] == "C0004"


@pytest.mark.parametrize("hedged", [
    HEDGE,
    # The hedge beside an absence clause, and the one that states the value as possible.
    RESIDUAL + " It likely sent data.7z there, though no row shows the transfer.",
    RESIDUAL + " Exfiltration of data.7z cannot be ruled out.",
])
def test_a_re_record_that_still_states_the_unshown_value_stays_owed(pointed, hedged):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", hedged)
    p = _row(root, pid)
    assert p["rerecorded"] and p["owed_values"] == ["file:data.7z"] and W.is_owed(p)
    assert p["step"].startswith("C0002 still states data.7z, which calls ")
    assert "P{} stays owed".format(pid) in W.point_after_supersede(elog.log, str(root), "C0001")
    # A change of confidence alone leaves every value it stated.
    _rerecord(root, "C0002", "C0003", hedged, tier="SUSPECTED")
    assert W.is_owed(_row(root, pid))
    _rerecord(root, "C0003", "C0004", NARROW)
    assert not W.is_owed(_row(root, pid))


# ── the evidence key: the finding's calls decide, the record's ids never ──

def _check(root, statement: str, name: str = "C0001", **ids):
    from tools._gates import supersedes_target as ST
    ctx = SimpleNamespace(supersedes=name, log=elog.log, host="CORP-WS01", description=statement,
                          confidence="LIKELY", analyst_call_ids=ids.get("cited", []),
                          input_call_ids=ids.get("cited", []), linked_call_id=0,
                          supersedes_entry=None, supersedes_beside=None, supersedes_weak=None,
                          supersedes_point=None)
    with patch("core.execution_log.log", elog.log):
        assert ST.check(ctx) is None
    return ctx


@pytest.mark.parametrize("statement", [NARROW, REWORDED, RESIDUAL])
def test_a_correction_on_the_finding_s_own_rows_replaces_whatever_it_cites(pointed, statement):
    root, pid, (a, b), _seen = pointed
    foreign = _call("2031-03-04 11:00 svchost.exe 10.0.0.99\n", "analysis/ws01/other.csv")
    for cited in ([], [foreign], [a, b]):
        ctx = _check(root, statement, cited=cited)
        assert ctx.supersedes_entry is not None and ctx.supersedes_point == pid, (statement, cited)


@pytest.mark.parametrize("which", sorted(set(DECOYS) - {"host"}))
def test_a_record_failing_the_key_stands_beside_with_the_key_named(pointed, which):
    root, pid, (a, b), _seen = pointed
    ctx = _check(root, DECOYS[which], cited=[a, b])
    assert ctx.supersedes_entry is None and ctx.supersedes_beside["point"]["id"] == pid
    want = {"K1": "K1", "file": "K1", "sameart": "K1", "negated": "K1", "K2": "K2", "K4": "K4", "none": "K4",
            "account": "K1"}[which]
    assert ctx.supersedes_beside["point"]["key"] == want
    from tools.misc import _supersedes_beside_note
    note = _supersedes_beside_note(ctx.supersedes_beside, None, "C0005")
    assert "cite" not in note.lower() and f"P{pid} is still owed" in note
    assert 'claim.supersede(old_id=C0001, reason="shown wrong by C0005: ...")' in note
    assert "claim.revalidate(claim_id=C0001" in note and "new_id" not in note


def test_the_key_reads_the_chain_s_pre_review_calls_so_a_cited_decoy_read_is_never_laundered(pointed):
    root, pid, (a, b), seen = pointed
    decoy = _call("2031-03-04 09:55 7z.exe C:\\Users\\jane.doe\\Documents\\data.7z created\n",
                  "analysis/ws01/mft.csv")
    # Step one: the claim again in its words, citing the decoy read (its finding is after the review).
    f2 = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=decoy, input_call_ids=[decoy],
                                 host="CORP-WS01")
    _rerecord(root, "C0001", "C0002", OLD, source_finding_call_id=f2)
    assert _row(root, pid)["calls"] == [a, b]
    # Step two: the decoy, held by the read the re-record cited, still stands beside.
    ctx = _check(root, DECOYS["sameart"], name="C0002", cited=[decoy])
    assert ctx.supersedes_entry is None and ctx.supersedes_beside["point"]["key"] == "K1"


def test_a_close_naming_a_correction_beside_with_the_claim_leaves_it_open(pointed):
    root, pid, _calls, _seen = pointed
    fid = cg.get_node(cg.load_graph(root), "C0001")["source_finding_call_id"]
    _add(root, _node("C0009", "On CORP-WS01 upd.exe wrote C:\\Users\\jane.doe\\notes.txt at 2031-03-04 10:05."))
    for line in ("C0009 corrects C0001", f"C0009 (replaces finding {fid})"):
        _review(f"BLOCKERS:\n- P{pid} | closed | {line}")
        assert pid in _open(root), line
    _review(f"BLOCKERS:\n- P{pid} | closed | C0001")
    assert pid not in _open(root)


def test_a_close_naming_the_re_record_and_its_pointed_id_closes_it(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    _add(root, _node("C0009", "On CORP-WS01 upd.exe wrote C:\\Users\\jane.doe\\notes.txt at 2031-03-04 10:05."))
    _review(f"BLOCKERS:\n- P{pid} | closed | C0002 (re-record of C0001)")
    item = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    assert item["status"] == "resolved" and item["source_ref"]["closed_by"] == ["C0002"]


def test_a_refining_re_record_never_widens_the_claim_the_key_reads(pointed):
    """An added sentence passes as a refinement without the key; its
    identifiers must not then tie a decoy to the claim (K3)."""
    root, pid, (a, b), _seen = pointed
    decoy = "On CORP-WS01 the address 10.0.0.21 was leased to the host by DHCP."
    wider = OLD + " Its connection left from 10.0.0.21."
    f2 = elog.log.record_finding(wider, "LIKELY", source="test", linked_call_id=b, input_call_ids=[a, b],
                                 host="CORP-WS01")
    _rerecord(root, "C0001", "C0002", wider, source_finding_call_id=f2)
    ref = next(i for i in elog.log.work_items() if i["call_id"] == pid)["source_ref"]
    assert W.chain_statements(cg.load_graph(root), ref) == [OLD]
    ctx = _check(root, decoy, name="C0002", cited=[a, b])
    assert ctx.supersedes_entry is None and ctx.supersedes_beside["point"]["key"] == "K3"
    # A keyed narrowing re-record leaves the claim's own identifiers to tie the next correction.
    f3 = elog.log.record_finding(NARROW, "LIKELY", source="test", linked_call_id=b, input_call_ids=[a, b],
                                 host="CORP-WS01")
    _rerecord(root, "C0002", "C0003", NARROW, source_finding_call_id=f3)
    ctx = _check(root, REWORDED, name="C0003", cited=[a, b])
    assert ctx.supersedes_entry is not None and ctx.supersedes_point == pid


def test_a_re_recorded_claim_is_never_narrowed_by_its_own_citations(pointed):
    """The host narrowing reads the named finding's citations, a
    re-record's own choice: it is no way past the key for a re-record; the
    claim the review read keeps it."""
    root, pid, (a, b), _seen = pointed
    decoy = _call("2031-03-04 09:55 7z.exe C:\\Users\\jane.doe\\Documents\\data.7z created\n",
                  "analysis/ws01/mft.csv")
    with patch("tools._gates.supersedes_target._host_narrowed", return_value=True):
        assert _check(root, DECOYS["sameart"], cited=[decoy]).supersedes_entry is not None
        f2 = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=decoy, input_call_ids=[decoy],
                                     host="CORP-WS01")
        _rerecord(root, "C0001", "C0002", OLD, source_finding_call_id=f2)
        ctx = _check(root, DECOYS["sameart"], name="C0002", cited=[decoy])
    assert ctx.supersedes_entry is None and ctx.supersedes_beside["point"]["key"] == "K1"


# ── a copy of the claim on its calls ──────────────────────────────────────

# The claim again in other words on its two calls: every value the rows show
# is OLD's, and what it adds no row shows (another host; a lower-case
# hyphenated word, which the key reads as a name).
COPIES = {
    "host": DECOYS["host"],
    "hyphen": "On CORP-WS01 upd.exe, run under jane.doe, was a host-based dropper that sent data.7z to 203.0.113.9.",
}


def _gate(root, statement: str, name: str = "C0001", **ids):
    """check() on a record naming ``name``: (its result, the context).
    ``cited``: the analyst's calls; ``inferred``: calls Atlas added."""
    from tools._gates import supersedes_target as ST
    ctx = SimpleNamespace(supersedes=name, log=elog.log, host="CORP-WS01", description=statement,
                          confidence=ids.get("tier", "LIKELY"), mitre_techniques=[],
                          analyst_call_ids=ids.get("cited", []),
                          input_call_ids=[*ids.get("cited", []), *ids.get("inferred", [])], linked_call_id=0,
                          supersedes_entry=None, supersedes_beside=None, supersedes_weak=None, supersedes_point=None)
    with patch("core.execution_log.log", elog.log):
        return ST.check(ctx), ctx


@pytest.mark.parametrize("which", sorted(COPIES))
def test_a_copy_of_the_claim_on_its_calls_is_refused_with_where_the_point_stands(pointed, which):
    from tools.misc import _relation
    root, pid, (a, b), _seen = pointed
    assert _relation(COPIES[which], OLD, elaborates=True, ignore_negation=True) is None   # it reaches the key
    empty = _call("Time,Process\n", "analysis/ws01/empty.csv")
    shows = _call("2031-03-04 10:02:11,upd.exe,jane.doe\n", "analysis/ws01/amcache.csv")
    for cited, inferred in (([], []), ([a, b], []), ([empty], []), ([a, empty], []), ([], [shows])):
        out, ctx = _gate(root, COPIES[which], cited=cited, inferred=inferred)
        assert out and out["gate"] == "supersedes_target" and out["detail_gate"] == "review_point_copy", (which, cited)
        assert out["point_id"] == pid and ctx.supersedes_beside is None and ctx.supersedes_entry is None
        err = out["error"]
        assert err.startswith(f"Not recorded: C0001 has an open reviewer correction (P{pid}), and on the rows of "
                              f"calls {a}, {b} this record names no value C0001 does not name; no row of those calls "
                              "shows "), err
        assert (f"If a read other than calls {a}, {b} shows {'it' if which == 'host' else 'them'}, record that fact "
                "citing that read, without supersedes=.") in err
        assert f"P{pid} is still owed: misc.record_finding(supersedes=C0001, host=CORP-WS01)" in err
        assert "withdraw" not in err and "claim.supersede" not in err and "Not applied" not in err
        assert (f"call {empty}, which it cites, shows none of its values" in err) == (empty in cited)
    assert ("host-based" if which == "hyphen" else "CORP-FS01".lower()) in err.lower()


@pytest.mark.parametrize("statement", [
    COPIES["hyphen"] + " It ran again at 2031-03-04 11:30.",                    # a new time
    COPIES["hyphen"] + " It wrote 3 more archives.",                            # a new number
    COPIES["hyphen"].replace("jane.doe", "CORP\\svc.backup"),                 # another (typed) account
    # a denial of a value the claim does not name: a new fact rides in it (K2's rule)
    "On CORP-WS01 upd.exe, run under jane.doe, was a host-based dropper; no row shows rclone.exe running.",
])
def test_a_record_that_adds_a_value_or_denies_one_the_claim_does_not_name_stands_beside(pointed, statement):
    root, pid, (a, b), _seen = pointed
    out, ctx = _gate(root, statement, cited=[a, b])
    assert out is None and ctx.supersedes_beside["point"]["key"] == "K1" and ctx.supersedes_beside["point"]["id"] == pid


# The keyed re-record states a time range and an address with its port.
RANGE = ("On CORP-WS01 upd.exe started under jane.doe at 2031-03-04 10:02:11-10:02:40 and opened a connection to "
         "203.0.113.9:443; no transfer of data.7z is shown.")


@pytest.mark.parametrize("when, where", [
    ("2031-03-04 10:02:11", "203.0.113.9:443"),                # a time inside the claim's range
    ("2031-03-04 10:02:11-10:02:40", "203.0.113.9"),            # the address without its port
    ("2031-03-04 10:02", "203.0.113.9:443"),                   # the time without its seconds
])
def test_a_copy_that_writes_the_claim_s_values_less_precisely_is_refused(pointed, when, where):
    """A value the claim's text holds as a run of whole parts is the claim's
    own, not a new time, address or number: the copy is refused; a time
    outside the claim's text still stands beside."""
    from tools.misc import _relation
    root, pid, (a, b), _seen = pointed
    f2 = elog.log.record_finding(RANGE, "LIKELY", source="test", linked_call_id=b, input_call_ids=[a, b],
                                 host="CORP-WS01")
    _rerecord(root, "C0001", "C0002", RANGE, source_finding_call_id=f2)
    copy = f"Under jane.doe the Temp binary upd.exe acted as a self-spreading loader at {when} and talked to {where}."
    assert _relation(copy, RANGE, elaborates=True, ignore_negation=True) is None
    out, _ctx = _gate(root, copy, name="C0002", cited=[a, b])
    assert out and out["detail_gate"] == "review_point_copy", out
    later = copy.replace(when, "2031-03-04 11:30")
    out, ctx = _gate(root, later, name="C0002", cited=[a, b])
    assert out is None and ctx.supersedes_beside["point"]["key"] == "K1"


_HASH = "c4e1a9f08b7d" + "e2f4a6c8b0d2" * 4 + "a1b3"    # a digit run "08" inside a SHA256
_DATED = "On 2031-03-04 upd.exe wrote 12 archives to 203.0.113.9 on port 443."


@pytest.mark.parametrize("live, statement, adds", [
    (_DATED, "upd.exe ran on 2031-03-12.", True),                          # a count as the day
    (_DATED, "upd.exe ran on 2031-03-04 at 12:12.", True),                 # two counts as a time
    ("At 2031-03-04 10:02 upd.exe wrote 12 archives.", "upd.exe ran at 2031-03-04 10:02:12.", True),
    (f"upd.exe (SHA256 {_HASH}) started at 2031-03-04 10:02:11.", "upd.exe ran on 2031-03-08.", True),
    (_DATED, "upd.exe wrote archives to 203.0.113.9:443 on 2031-03-04.", False),   # address and port named apart
    ("upd.exe ran from 2031-03-04 10:02:11 to 10:02:40.", "upd.exe ran at 2031-03-04 10:02:11-10:02:40.", False),
    (RANGE, "upd.exe ran at 2031-03-04 10:02:11 and reached 203.0.113.9.", False),
])
def test_a_join_takes_only_whole_numbers_of_the_claim_so_a_new_date_or_time_adds(live, statement, adds):
    """A record number is the claim's when it joins two numbers the claim
    states whole; two counts, or a count as one more part of the claim's
    date or time, make a new value, and the record that corrects the date
    is no copy."""
    from tools._gates.supersedes_target import _adds_to
    assert _adds_to(statement, live) is adds


def test_a_copy_whose_own_read_shows_what_it_adds_stands_beside(pointed):
    """Own evidence is a call the analyst cited outside the point's calls
    holding a value of the record; a call Atlas inferred is none."""
    root, pid, (a, b), _seen = pointed
    own = _call("2031-03-04 10:03:00,upd.exe,host-based,dropper\n", "analysis/ws01/notes.csv")
    out, ctx = _gate(root, COPIES["hyphen"], cited=[own])
    assert out is None and ctx.supersedes_beside["point"]["key"] == "K1"
    out, ctx = _gate(root, COPIES["hyphen"], cited=[], inferred=[own])
    assert out and out["detail_gate"] == "review_point_copy"


def test_a_copy_of_a_keyed_re_record_says_the_point_waits_for_the_review(pointed):
    """On a stated point (a keyed re-record stands) the copy is refused
    against the live claim, with the stated sentence and no step."""
    from tools.misc import _relation
    root, pid, (a, b), _seen = pointed
    f2 = elog.log.record_finding(NARROW, "LIKELY", source="test", linked_call_id=b, input_call_ids=[a, b],
                                 host="CORP-WS01")
    _rerecord(root, "C0001", "C0002", NARROW, source_finding_call_id=f2)
    assert not _row(root, pid)["step"]
    copy = "Under jane.doe the Temp binary upd.exe acted as a self-spreading loader and talked to 203.0.113.9:443."
    assert _relation(copy, NARROW, elaborates=True, ignore_negation=True) is None
    out, _ctx = _gate(root, copy, name="C0002", cited=[a, b])
    assert out and out["detail_gate"] == "review_point_copy", out
    assert out["error"].endswith(f"P{pid} stays open: the next reason.synthesize rules the re-record C0002, nothing "
                                 "more is owed on it.")
    assert "misc.record_finding(" not in out["error"] and "claim.revalidate" not in out["error"]
    out, _ctx = _gate(root, copy, name="C0002", cited=[a, b], tier="CONFIRMED")
    assert out["error"].endswith("Not applied: the tier CONFIRMED; a record in C0002's words with supersedes=C0002 "
                                 "carries it.")


def test_a_claim_no_call_stands_behind_is_offered_no_re_record(three):
    """A claim stated by hand (or of an earlier run) has no point calls: no
    record in other words can pass the key, so the step, the hand refusal
    and the exits name only the withdrawal and the revalidation."""
    from tools._gates.supersedes_target import point_key
    from tools.claim_tools import supersede
    from tools.misc import wording_exits
    root, _label = three
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node("C0001", OLD)},
                                                                  "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | data.7z is in no read: the exfiltration is not shown")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    p = _row(root, pid)
    assert p["calls"] == [] and W.is_owed(p) and set(p["tools"]) == {"claim.supersede", "claim.revalidate"}
    assert p["step"] == W.no_call_exits("C0001")
    item = next(i for i in elog.log.work_items() if i["call_id"] == pid)
    with patch("core.execution_log.log", elog.log):
        key = point_key(elog.log, item, NARROW, host="CORP-WS01")
    assert key["next"] == f"P{pid} is still owed: " + W.no_call_exits("C0001") == wording_exits(key, "C0001", "C0005")
    assert p["step"].startswith("no call of this run stands behind C0001") and "record_finding" not in p["step"]
    assert "claim.supersede(old_id=C0001, reason=" in p["step"] and "claim.revalidate(claim_id=C0001" in p["step"]
    _add(root, _node("C0005", NARROW))
    with patch("core.execution_log.log", elog.log):
        refused = supersede("C0001", "C0005", reason="narrowed to what the rows show", case_dir=str(root))
    assert refused["gate"] == "review_point_key" and W.no_call_exits("C0001") in refused["error"]
    assert "record C0001 again" not in refused["error"]


def test_a_twin_folded_into_the_claim_before_the_review_lends_its_calls(three):
    root, _label = three
    a = _call(PF, "analysis/ws01/prefetch.csv")
    c = _call("2031-03-04 09:55 7z.exe C:\\Users\\jane.doe\\Documents\\data.7z created\n", "analysis/ws01/mft.csv")
    f1 = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=a, input_call_ids=[a], host="CORP-WS01")
    f2 = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=c, input_call_ids=[c], host="CORP-WS01")
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node(
        "C0001", OLD, f1, merged_finding_call_ids=[f2])}, "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | the exfiltration is not shown")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    assert _row(root, pid)["calls"] == [a, c]


def test_the_hand_revision_meets_the_same_key(pointed):
    from tools.claim_tools import supersede
    root, pid, _calls, _seen = pointed
    _add(root, _node("C0005", DECOYS["sameart"]))
    with patch("core.execution_log.log", elog.log):
        refused = supersede("C0001", "C0005", reason="the archive was made by 7z.exe", case_dir=str(root))
    assert refused["success"] is False and refused["gate"] == "review_point_key" and refused["point_id"] == pid
    assert "data.7z" in refused["error"] and 'reason="shown wrong by C0005: ..."' in refused["error"]
    assert cg.get_node(cg.load_graph(root), "C0001")["status"] == "new"
    _add(root, _node("C0006", NARROW))
    with patch("core.execution_log.log", elog.log):
        applied = supersede("C0001", "C0006", reason="narrowed to what the rows show", case_dir=str(root))
    assert applied["success"] and "stays open" in applied["review_point"] and _row(root, pid)["rerecorded"]


def test_the_shown_wrong_withdrawal_closes_the_point(pointed):
    from tools.claim_tools import supersede
    root, pid, _calls, _seen = pointed
    _add(root, _node("C0005", DECOYS["sameart"]))
    with patch("core.execution_log.log", elog.log):
        out = supersede("C0001", "C0005", reason="shown wrong by C0005: the archive was made, not sent",
                        case_dir=str(root))
    assert out["success"] and cg.get_node(cg.load_graph(root), "C0001")["status"] == "withdrawn"
    assert pid not in _open(root)


# ── the decline ────────────────────────────────────────────────────────────

def test_a_decline_needs_calls_that_show_every_identifier_and_a_reason(pointed):
    from tools.claim_tools import revalidate
    root, pid, (a, b), _seen = pointed
    _rerecord(root, "C0001", "C0002", RESIDUAL.replace("opened", "made"))      # the live claim takes the decline
    _rerecord(root, "C0002", "C0003", HEDGE)                                     # still names data.7z: owed
    with patch("core.execution_log.log", elog.log):
        assert revalidate("C0003", [], note="x" * 30, case_dir=str(root))["gate"] == "review_point_decline"
        unshown = revalidate("C0003", [a, b], note="the archive name is in the share log", case_dir=str(root))
        assert unshown["success"] is False and "data.7z" in unshown["error"]
    _rerecord(root, "C0003", "C0004", RESIDUAL)
    _review("BLOCKERS: None")
    # Not owed now, but the analyst may still state why the wording stands.
    with patch("core.execution_log.log", elog.log):
        short = revalidate("C0004", [b], note="it holds", case_dir=str(root))
        assert short["success"] is False and "note required" in short["error"]
        ok = revalidate("C0004", [b], note="the connection row shows both addresses at 10:02", case_dir=str(root))
    assert ok["success"] and ok["declined"] and ok["point_id"] == pid
    p = _row(root, pid)
    assert p["declined"]["calls"] == [b] and not p["step"] and not W.is_owed(p)
    assert R.moved_points(elog.log) == [pid]
    text, _rec = R._review_input(elog.log)
    assert f'declined (calls {b}): "the connection row shows both addresses at 10:02"' in text
    assert any("the analyst's reason (calls" in x for x in _lines(root))
    _review(f"BLOCKERS:\n- P{pid} | open | -")
    assert R.moved_points(elog.log) == []


def test_revalidate_of_a_claim_with_no_point_is_refused_as_before(three):
    from tools.claim_tools import revalidate
    root, _label = three
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node("C0001", OLD)},
                                                                  "edges": []}), encoding="utf-8")
    with patch("core.execution_log.log", elog.log):
        out = revalidate("C0001", [1], note="the claim still holds as it stands", case_dir=str(root))
    assert out["success"] is False and out["gate"] == "revalidation_citation" and "needs_review" in out["error"]


# ── the rows a keyed replacement carries ───────────────────────────────────

def test_a_keyed_replacement_carries_the_rows_it_names_even_in_a_denial(three):
    root, _label = three
    rows = [{"type": "file", "value": "upd.exe"}, {"type": "file", "value": "data.7z"},
            {"type": "ip", "value": "203.0.113.9"}, {"type": "ip", "value": "10.0.0.5"}]
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {
        "C0001": _node("C0001", OLD, indicators=rows), "C0002": _node("C0002", NARROW)}, "edges": []}),
        encoding="utf-8")
    assert cg.supersede(root, "C0001", "C0002", reason="narrowed", named_only=True)["success"]
    new = cg.get_node(cg.load_graph(root), "C0002")
    assert sorted(r["value"] for r in new["indicators"]) == ["203.0.113.9", "data.7z", "upd.exe"]
    assert [(d["value"], d["refusal"]) for d in new["indicators_dropped"]] == [("10.0.0.5", "not_carried")]
    # Any other replacement carries every row as before.
    _add(root, _node("C0003", NARROW.replace("opened", "made")))
    assert cg.supersede(root, "C0002", "C0003", reason="sharper")["success"]
    assert len(cg.get_node(cg.load_graph(root), "C0003")["indicators"]) == 3


# ── the rows of the work order ─────────────────────────────────────────────

def test_an_owed_point_is_a_ranked_row_of_the_block_and_no_rows_leave_it_byte_equal(pointed):
    root, pid, _calls, _seen = pointed
    plain, shown0 = W.work_order_block(elog.log, str(root))
    rows = W.point_rows(W.open_points(elog.log, str(root)))
    assert [r["origin"] for r in rows] == ["review"]
    text, shown = W.work_order_block(elog.log, str(root), points=rows)
    assert shown == [pid] and f"1. P{pid} finding C0001: " in text
    assert "a review point as its line says:" in text
    assert W.work_order_block(elog.log, str(root), points=()) == (plain, shown0)
    # A due read picked by the finish deferral leaves the rows out.
    item = elog.log.add_work_item("director", [], "table_query", {"path": "analysis/evtx_csv/CORP-DC01.csv"},
                                  "the logons of CORP-DC01", status="due")
    text2, shown2 = W.work_order_block(elog.log, str(root), only=[item["call_id"]], points=rows)
    assert shown2 == [item["call_id"]] and f"P{pid}" not in text2
    # A row shown is counted on the point's own item.
    W.mark_presented(elog.log, [pid], {pid})
    assert next(i for i in elog.log.work_items() if i["call_id"] == pid)["presented"] == 1


def test_the_first_wording_row_quotes_the_claim_and_the_records_of_its_calls(pointed):
    """A compacted turn holds neither the claim's words nor its calls' rows:
    the block's first wording row quotes both before its step; a second row
    and every other reader of the point keep the short line."""
    root, pid, (a, b), _seen = pointed
    rows = W.point_rows(W.open_points(elog.log, str(root)))
    text, _shown = W.work_order_block(elog.log, str(root), points=rows)
    row = next(x for x in text.splitlines() if x.startswith(f"1. P{pid} "))
    assert 'C0001 states "On CORP-WS01 the account jane.doe ran' in row
    assert f'call {a} (table.grep -f analysis/ws01/prefetch.csv) prints "UPD.EXE-1A2B3C4D.pf,UPD.EXE,1,' in row
    assert f'call {b} (table.grep -f analysis/ws01/net.csv) prints "2031-03-04 10:02:40,upd.exe,jane.doe,' in row
    assert row.index(" prints ") < row.index("; next: misc.record_finding")
    assert "SourceFilename" not in row          # a line that holds no value of the claim is not quoted
    assert " states " not in W.point_line(_row(root, pid))
    twin = {**rows[0], "call_id": pid + 1000, "point": {**rows[0]["point"], "id": pid + 1000}}
    text2, _shown2 = W.work_order_block(elog.log, str(root), points=[*rows, twin])
    assert text2.count("C0001 states ") == 1 and f"2. P{pid + 1000} finding C0001: " in text2
    _rerecord(root, "C0001", "C0002", NARROW)    # stated, not owed: no step, nothing to quote
    assert W.point_material(elog.log, str(root), _row(root, pid)) == ""


# A parsed-table row whose only space is in its timestamp (203 characters).
WIDE = "Time,Process,User,Local,Remote,Image,Parent,Target\n" + "".join(
    f"2031-03-04 10:0{i}:40,upd.exe,jane.doe,10.0.0.21:4982{i},203.0.113.9:443,"
    + ",".join([r"C:\Users\jane.doe\AppData\Local\Temp\upd.exe"] * 3) + "\n" for i in range(4))


def test_the_quote_leaves_the_next_due_read_its_place_in_the_block(three):
    """Three calls of wide rows: the first row's quote leaves records out
    from the last call first and counts them, so the block stays within
    BLOCK_CHARS and the due read after the row is still shown. A record
    whose only space is in its timestamp is cut at a field delimiter, so
    its quote holds its fields, never the date alone."""
    root, _label = three
    calls = [_call(WIDE, f"analysis/ws01/{'connections_' * 5}{k}.csv") for k in range(3)]
    f = elog.log.record_finding(OLD, "LIKELY", source="test", linked_call_id=calls[-1], input_call_ids=calls,
                                host="CORP-WS01")
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {"C0001": _node("C0001", OLD, f)},
                                                                  "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | data.7z is in no cited row: the exfiltration is not shown")
    item = elog.log.add_work_item("director", [], "table_query", {"path": "analysis/ws01/evtx.csv"},
                                  "the logons of CORP-WS01", status="due")
    rows = W.point_rows(W.open_points(elog.log, str(root)))
    full = W.point_material(elog.log, str(root), rows[0]["point"])
    assert full.count('"2031-03-04 10:0') == 6 and len(full) > W.BLOCK_CHARS - 600
    text, shown = W.work_order_block(elog.log, str(root), points=rows)
    row = next(x for x in text.splitlines() if " states " in x)
    assert len(text) <= W.BLOCK_CHARS and shown[0] == rows[0]["call_id"] and item["call_id"] in shown
    first, last = row.split(f"call {calls[0]} ")[1].split("; call ")[0], row.split(f"call {calls[-1]} ")[1]
    assert first.count('"2031-03-04 10:0') == 2                  # the first call keeps its records
    assert first.count("upd.exe,jane.doe,10.0.0.21:4982") == 2 and first.count('upd.exe ..."') == 2
    assert "prints 2 records that hold a value C0001 states, not quoted here; next: " in last


def test_a_point_with_no_step_is_a_header_line_and_a_row_never(pointed):
    root, pid, _calls, _seen = pointed
    _rerecord(root, "C0001", "C0002", NARROW)
    pts = W.open_points(elog.log, str(root))
    assert W.point_rows(pts) == []
    lines = W.point_header_lines(elog.log, str(root), pts)
    assert lines[0] == W.POINTS_OPEN_HEAD and f"P{pid} finding C0002 (re-record of C0001)" in lines[1]


def test_window_queries_are_read_once_per_trace_version(three):
    root, _label = three
    seen: list = []
    real = __import__("core.indicators", fromlist=["_parsed_args"])._parsed_args

    def spy(entry):
        seen.append(entry.get("call_id"))
        return real(entry)

    def query(path: str, lo: str, hi: str) -> int:
        cid = elog.log.record_tool_call("<py>:table_table_query", True, False, 0, 0)
        elog.log.annotate_tool_call(cid, args=json.dumps({"path": path, "time_start": lo, "time_end": hi}))
        return cid
    query("analysis/a.csv", "2031-03-04 10:00", "2031-03-04 11:00")
    with patch("core.indicators._parsed_args", side_effect=spy):
        first = W._window_queries(elog.log)
        assert W._window_queries(elog.log) == first and len(seen) == 1
        query("analysis/b.csv", "2031-03-05", "2031-03-05")
        assert len(W._window_queries(elog.log)) == 2 and len(seen) == 3
    assert first[0][1:6] == ("analysis/a.csv", "2031-03-04 10:00:00", "2031-03-04 11:00:00", False, False)


def test_unshown_items_reads_non_absence_sentences_rows_and_read_files_only(three):
    from tools._gates.citation_support import key_values, unshown_items
    a = _call(PF, "analysis/ws01/prefetch.csv")
    failed = elog.log.record_tool_call("table.grep -f analysis/ws01/x.csv", False, False, 0, 1,
                                       stdout_excerpt="data.7z 10.0.0.5")
    empty = elog.log.record_tool_call("table.grep -f analysis/ws01/y.csv", True, False, 0, 0)
    by = elog.log.index().by_call_id
    calls = [by[a], by[failed], by[empty]]
    # The Prefetch row holds upd.exe and jane.doe; the address is in no row; data.7z is only denied.
    assert unshown_items(NARROW, calls, host="CORP-WS01") == ["ip:203.0.113.9"]
    assert "file:data.7z" in key_values(NARROW, host="CORP-WS01")[1]          # denied, never asked of a row
    assert unshown_items("On CORP-WS01 data.7z and 10.0.0.5 were seen.", calls, host="CORP-WS01") == [
        "file:data.7z", "ip:10.0.0.5"]                                          # the failed call holds nothing
    read = elog.log.record_tool_call("strings -a evidence/ws01/upd.exe", True, False, 0, 0, stdout_excerpt="MZ")
    assert "file:upd.exe" not in unshown_items("On CORP-WS01 upd.exe holds a packed section.",
                                               [elog.log.index().by_call_id[read]], host="CORP-WS01")


@pytest.mark.parametrize("statement, denied", [
    ("These rows do not show data.7z or any transferred content, so exfiltration is not established.", True),
    ("Neither row shows the archive data.7z.", True),
    ("The archive data.7z does not appear in these rows.", True),
    ("The rows show a connection, not a transfer of data.7z.", True),
    ("The exfiltration of data.7z is not established by the available evidence.", True),
    ("upd.exe sent data.7z to 203.0.113.9, which cannot be confirmed.", False),
    ("upd.exe sent data.7z to 203.0.113.9 but the rows do not show the volume.", False),
    # Whatever the verb: the negated auxiliary governs, no word list decides.
    ("The cited rows do not establish that data.7z left the host.", True),
    ("Neither read holds data.7z, so the finding does not prove a transfer of data.7z.", True),
    ("The calls don't link upd.exe to data.7z.", True),
    ("These rows cannot show whether data.7z left the host.", True),
    ("They do not show what was sent, nor any archive named data.7z.", True),
    ("The rows show a connection but not data.7z.", True),
    ("Not shown by these rows: the archive data.7z, its creation, or a transfer of it.", True),
    # A negation's scope runs over the coordinated list of one-word members behind it, which "or"/"nor" closes.
    ("They do not show any archive, data.7z, or data transfer, so the exfiltration is not claimed here.", True),
    ("They do not show any archive, data.7z or data transfer; the exfiltration is not claimed here.", True),
    ("No row shows any archive, data.7z, or a data transfer.", True),
    ("Neither call shows an archive, data.7z, or any upload.", True),
    ("The rows show a connection, not an archive, data.7z, or a transfer.", True),
    ("The rows do not show a transfer, or data.7z.", True),
    ("The rows do not show a transfer, nor any archive named data.7z.", True),          # "nor" denies its phrase
    # No such list: nothing closes it, "and" joins it, or the head's object ended before the comma.
    ("The rows do not show the volume, data.7z.", False),
    ("The rows do not show the volume, the destination, and data.7z.", False),
    ("The rows do not show when it ran, data.7z, or a transfer.", False),
    # No list: the colon follows a verb that has its object, and a contrasting word ends a list.
    ("The rows do not show the volume: upd.exe sent data.7z to 203.0.113.9.", False),
    ("Not shown by these rows: the volume, but upd.exe sent data.7z to 203.0.113.9.", False),
    ("Not shown by these rows: the volume; upd.exe sent data.7z to 203.0.113.9.", False),
    # An absence word denies its own clause: a joined subject with it, never the clause beside it.
    ("The archive data.7z and any transfer of it are not shown by these rows.", True),
    ("The rows show upd.exe and no row shows data.7z.", True),
    ("No row read so far ties data.7z to that connection.", True),
    ("upd.exe sent data.7z to 203.0.113.9, though no row shows the volume.", False),
    ("upd.exe sent data.7z to 203.0.113.9 and no row shows the volume.", False),
    ("upd.exe sent data.7z to 203.0.113.9 and was not seen again.", False),
    ("The rows show upd.exe and do not show data.7z.", True),
    ("data.7z and rclone.exe have not been found in any row.", True),
    # A universal word denies nothing.
    ("Only upd.exe sent data.7z to 203.0.113.9.", False),
    ("Every run of upd.exe sent data.7z to 203.0.113.9.", False),
    # A contraction reads as its written-out form.
    ("data.7z isn't in these rows.", True),
    ("The archive data.7z wasn't found in the rows.", True),
    # A negated verb of negative polarity states its object as possible; beside "or" a second participle parks it.
    ("Exfiltration of data.7z cannot be ruled out.", False),
    ("The rows do not rule out that upd.exe sent data.7z.", False),
    ("It cannot be confirmed or excluded that upd.exe sent data.7z.", True),
])
def test_the_key_reads_a_clause_that_says_the_rows_do_not_show_a_value_as_its_denial(three, statement, denied):
    """A correction says what its calls do not show in more words than the
    absence grammar has (a negated auxiliary with any verb, "neither",
    "nor", a hedge, a "Not ...:" head with its list); a value asserted
    beside such a clause, or beside the clause of an absence word, keeps
    its side."""
    from tools._gates.citation_support import key_values
    asserted, deny = key_values(statement, host="CORP-WS01")
    assert ("file:data.7z" in deny and "file:data.7z" not in asserted) is denied
    assert ("file:data.7z" in asserted) is (not denied)


SHOWN = "On CORP-WS01 the account jane.doe ran upd.exe at 2031-03-04 10:02 and it connected to 203.0.113.9:443. "
LAUNDERED = [
    "Not long after that it sent data.7z to 203.0.113.9.",
    "upd.exe does not appear to be signed and sent data.7z to 203.0.113.9.",
    "The rows do not show when upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not show who sent data.7z to 203.0.113.9.",
    "The rows do not show what account sent data.7z to 203.0.113.9.",
    "The rows do not show whose session sent data.7z to 203.0.113.9.",
    "jane.doe did not hold admin rights yet sent data.7z to 203.0.113.9 with upd.exe.",
    "upd.exe sent data.7z to 203.0.113.9 and its purpose is not known.",
    "upd.exe sent data.7z to 203.0.113.9 and the volume could not be determined.",
    "upd.exe sent data.7z to 203.0.113.9 and the operator cannot be attributed.",
    "upd.exe did not stop until it had sent data.7z to 203.0.113.9.",
    "upd.exe could not reach its first address and sent data.7z to 203.0.113.9.",
    # Beside the clause of an absence word.
    "upd.exe sent data.7z to 203.0.113.9, though no row shows the volume.",
    "upd.exe likely exfiltrated data.7z to 203.0.113.9, although no row of calls 2 and 3 shows the transfer.",
    "upd.exe sent data.7z to 203.0.113.9 and no row shows the volume.",
    "The transfer of data.7z to 203.0.113.9 is inferred, not directly observed.",
    "data.7z was likely sent to 203.0.113.9 but is not directly shown by any row.",
    # In front of "and"/"yet" with a negated auxiliary: that member shares the subject and is a clause of its own.
    "upd.exe sent data.7z to 203.0.113.9 and was never seen again.",
    "upd.exe sent data.7z to 203.0.113.9 and has not been seen since.",
    "upd.exe sent data.7z to 203.0.113.9 and has not been observed since.",
    "upd.exe sent data.7z to 203.0.113.9 and hasn't been seen since.",
    "upd.exe sent data.7z to 203.0.113.9 and is no longer present.",
    "upd.exe sent data.7z to 203.0.113.9 and could not be found afterwards.",
    "upd.exe sent data.7z to 203.0.113.9 and does not appear among the rows seen later.",
    "upd.exe sent data.7z to 203.0.113.9 yet would not be seen again.",
    "upd.exe sent data.7z to 203.0.113.9 and couldn't be tied to a user as no logon row exists.",
    # Absence words that lie across a comma deny nothing.
    "upd.exe sent data.7z to 203.0.113.9, not to the internal host, as observed in the firewall rows.",
    "upd.exe sent data.7z to 203.0.113.9, not via the proxy, as recorded at 10:05.",
    # In a universal sentence.
    "upd.exe sent all of data.7z to 203.0.113.9.",
    "Only upd.exe sent data.7z to 203.0.113.9.",
    # Under a negated verb of negative polarity.
    "The rows do not rule out that upd.exe sent data.7z to 203.0.113.9.",
    "We cannot exclude that upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not contradict that upd.exe sent data.7z to 203.0.113.9.",
    "Exfiltration of data.7z cannot be ruled out.",
    "No row rules out that upd.exe sent data.7z to 203.0.113.9.",
    # Behind a comma after a denial, where no coordinated list runs: nothing closes it, "and" or a contrasting
    # word opens the clause, a semicolon parts it, a word that ends an object stands before the fact, the
    # member holds a verb of negative polarity, or the list was closed before it.
    "The rows do not show the volume, upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not show the volume, and upd.exe sent data.7z to 203.0.113.9 or a copy of it.",
    "The rows do not show the volume, but upd.exe sent data.7z to 203.0.113.9 or a copy of it.",
    "The rows do not show the volume; upd.exe sent data.7z to 203.0.113.9 or a copy of it.",
    "The rows do not show the volume, the destination, or the tool after upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not show the volume, or when upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not show the volume, or rule out that upd.exe sent data.7z to 203.0.113.9.",
    "The rows do not show a transfer, or the volume, upd.exe sent data.7z to 203.0.113.9.",
    # A statement spliced on behind a denial is no member of a list, whatever "or" it holds: a clause before the
    # "or" (alone or as a middle member), a finite auxiliary behind it, a predicate behind the closed list, or a
    # clause behind the "or".
    "The rows do not show the volume, upd.exe sent data.7z or a copy of it to 203.0.113.9.",
    "The rows do not prove exfiltration, upd.exe most likely sent data.7z to 203.0.113.9 or a staging host.",
    "The rows do not show the volume, the archive data.7z was likely sent over 443 or 8443.",
    "upd.exe is not signed, it sent data.7z or a copy of it to 203.0.113.9.",
    "The rows do not show the volume, upd.exe sent data.7z to 203.0.113.9, or the destination.",
    "The rows do not prove exfiltration, upd.exe most likely sent data.7z to 203.0.113.9, or to a staging host.",
    "No row shows the volume, data.7z or part of it was uploaded to 203.0.113.9.",
    "No row shows the volume, data.7z, or a copy of it has probably left the host.",
    "No row shows the volume, data.7z, or at least part of it, went to 203.0.113.9.",
    "The rows do not show the transfer, or upd.exe sent data.7z to 203.0.113.9 another way.",
]


@pytest.mark.parametrize("statement, stated", [
    # Denied in the writer's sense, read as stated (the record is refused): a comma or a colon inside the denial.
    ("No row of calls 2 and 3, the prefetch read and the network read, shows data.7z.", True),
    ("The data sent, and any archive such as data.7z, is not shown by these rows.", True),
    ("The claim about data.7z is withdrawn: no row shows data.7z.", True),
    ("data.7z could not, in either call, be found.", True),
    ("data.7z was searched for and was not found in any row.", True),
    ("An archive, data.7z, or a data transfer is not shown by these rows.", True),      # a list before its negation
    ("The rows do not show the volume, the tool, or the port, or data.7z.", True),      # a list is closed once
    # A list behind a negation whose member is more than one word, with more than a word behind its "or", or
    # with a bare clause behind it.
    ("The rows do not show any archive, the file data.7z, or a transfer.", True),
    ("The rows do not show any archive, any upload, data.7z, or a transfer.", True),
    ("The rows do not show an archive, a transfer or data.7z.", True),
    ("The rows do not show a transfer, or any archive named data.7z.", True),
    ("The rows do not show any archive, data.7z, or a transfer, in either call.", True),
    # Stated, read as denied (not asked of a row): nothing parts the fact from the absence word's clause.
    ("upd.exe sent data.7z to 203.0.113.9 and the volume was not recorded.", False),
    ("upd.exe sent data.7z to 203.0.113.9 and then was never seen again.", False),
    ("upd.exe likely sent data.7z to 203.0.113.9 with no row showing the transfer.", False),
    ("upd.exe sent data.7z to 203.0.113.9 and left no trace.", False),
    ("The rows do not show the volume of data.7z sent to 203.0.113.9.", False),
    ("Not shown by these rows: the volume, upd.exe sent data.7z to 203.0.113.9.", False),
    # A one-word member of a negation's list whose predicate, a verb in a simple tense, stands behind the "or".
    ("The rows do not show the volume, data.7z or part of it went to 203.0.113.9.", False),
    ("The rows do not show the volume, data.7z, or a copy of it left the host.", False),
])
def test_the_key_s_written_limits_read_as_key_values_says(three, statement, stated):
    from tools._gates.citation_support import key_values
    assert ("file:data.7z" in key_values(statement, host="CORP-WS01")[0]) is stated


def test_the_key_s_absence_words_are_the_absence_grammar_s_negative_half(three):
    from tools._gates.citation_support import _denies, is_absence_claim
    for text in ("No row shows it.", "None is listed.", "It never ran.", "It was not found.", "It is not there."):
        assert _denies(text) and is_absence_claim(text)
    for text in ("Only upd.exe ran.", "Every row names it.", "All four ran.", "It always ran."):
        assert is_absence_claim(text) and not _denies(text)


@pytest.mark.parametrize("tail", LAUNDERED)
def test_a_negation_denies_only_the_span_it_governs_so_the_unshown_fact_beside_it_is_refused(pointed, tail):
    """A negated verb, a hedge or the clause of an absence word next to the
    unshown fact denies its own object, subject or clause, never the fact
    beside it, and a universal word or a negated verb of negative polarity
    denies nothing: the re-record fails K1 on data.7z and the point's value
    stays unshown (a decline is refused)."""
    from tools._gates.citation_support import unshown_items
    from tools._gates.supersedes_target import wording_key
    _root, _pid, (a, b), _seen = pointed
    by = elog.log.index().by_call_id
    got = wording_key(SHOWN + tail, [OLD], [by[a], by[b]], host="CORP-WS01")
    assert not got["ok"] and got["key"] == "K1" and "file:data.7z" in got["values"]
    assert "file:data.7z" in unshown_items(SHOWN + tail, [by[a], by[b]], host="CORP-WS01")


@pytest.mark.parametrize("statement, denied", [
    ("It cannot be confirmed that upd.exe sent data.7z to 203.0.113.9.", {"file:data.7z", "file:upd.exe"}),
    ("It is not established from these rows that upd.exe sent data.7z.", {"file:data.7z", "file:upd.exe"}),
    ("It cannot be confirmed by the cited rows whether upd.exe sent data.7z.", {"file:data.7z", "file:upd.exe"}),
    ("upd.exe ran and data.7z does not appear in the rows.", {"file:data.7z"}),
    ("Neither data.7z nor rclone.exe appears in the rows.", {"file:data.7z", "file:rclone.exe"}),
    # A list "or" closes is denied whole, with or without a comma before the "or".
    ("These rows do not show data.7z, 7z.exe or rclone.exe.", {"file:data.7z", "file:7z.exe", "file:rclone.exe"}),
    ("These rows do not show data.7z, 7z.exe, or rclone.exe.", {"file:data.7z", "file:7z.exe", "file:rclone.exe"}),
    # Limit (key_values): "and" ends a denial's list, so its later members stay asserted.
    ("These rows do not show data.7z and rclone.exe.", {"file:data.7z"}),
    ("These rows do not show data.7z, 7z.exe and rclone.exe.", {"file:data.7z"}),
    # A head that opens with "not" and ends at a colon denies its whole list.
    ("Not shown by these rows: data.7z, rclone.exe, or any upload.", {"file:data.7z", "file:rclone.exe"}),
])
def test_the_governed_span_reaches_a_subject_a_that_clause_and_a_list_that_or_closes(three, statement, denied):
    from tools._gates.citation_support import key_values
    asserted, deny = key_values(statement, host="CORP-WS01")
    files = {v for v in (*asserted, *deny) if v.startswith("file:")}
    assert set(deny) & files == denied and set(asserted) & files == files - denied


def test_a_correction_that_denies_the_value_inside_a_coordinated_list_replaces_the_claim(pointed):
    """"do not show any archive, data.7z, or data transfer" denies data.7z as
    "do not show data.7z or any data transfer" does: the re-record passes the
    key and the value is no longer held against it as stated."""
    _root, _pid, (a, b), _seen = pointed
    from tools._gates.citation_support import unshown_items
    from tools._gates.supersedes_target import wording_key
    by = elog.log.index().by_call_id
    text = SHOWN + "They do not show any archive, data.7z, or data transfer, so the exfiltration is not claimed here."
    assert wording_key(text, [OLD], [by[a], by[b]], host="CORP-WS01")["ok"]
    assert "file:data.7z" not in unshown_items(text, [by[a], by[b]], host="CORP-WS01")
    # A value the claim never stated cannot ride in the list (K2).
    got = wording_key(text.replace("any archive, data.7z", "any archive, data.7z, rclone.exe"), [OLD], [by[a], by[b]],
                      host="CORP-WS01")
    assert not got["ok"] and got["key"] == "K2" and got["values"] == ["file:rclone.exe"]


@pytest.mark.parametrize("text, names", [
    # A prose shape: an all-capital first part joined to lower-case words, or words joined through a joining word.
    ("These rows show an outbound HTTPS-session to external infrastructure.", set()),
    ("The traffic to that address is TLS-encrypted.", set()),
    ("The connection is a process-to-external-address link.", set()),
    ("It looks like command-and-control traffic.", set()),
    # Every other hyphenated word stays an identifier: the shape of accounts and tools, a capital in a later
    # part, a mark of its own, and a prose shape the piece also writes in another form.
    ("The account svc-backup started ssh-keygen.", {"name:svc-backup", "name:ssh-keygen"}),
    ("The task Updater-Sync ran.", {"name:updater-sync"}),
    ("The session RDP-Tcp opened.", {"name:rdp-tcp"}),
    ("The HTTPS-session entry (https-session) is new.", {"name:https-session"}),
    ("svc_backup ran x64dbg on web-srv01.", {"name:svc_backup", "name:x64dbg", "name:web-srv01"}),
    ("The file anti-virus.log holds it.", {"file:anti-virus.log"}),
    ("The user CORP\\svc-backup logged on.", {"account:corp/svc-backup"}),
    # Fails closed: two plain lower-case words have that shape too, a digit-led acronym is no prose shape.
    ("A well-known port and a last-run time appear in host-based rows.",
     {"name:well-known", "name:last-run", "name:host-based"}),
    ("The connection looks like a C2-channel.", {"name:c2-channel"}),
    # Limit: a name of a prose shape is not asked for.
    ("The account IT-admin started the task sync-to-cloud.", set()),
])
def test_only_a_hyphenated_word_of_a_prose_shape_is_no_identifier_of_the_key(three, text, names):
    from tools._gates.citation_support import key_values
    assert set(key_values(text, host="CORP-WS01")[0]) == names


def test_a_correction_worded_with_a_prose_compound_replaces_the_claim_and_a_hyphenated_name_does_not(pointed):
    """A re-record that calls the connection an "HTTPS-session" states no
    value its calls would have to show; one that names an account or a
    task in a hyphenated form the calls do not show is refused (K1), and
    that name stays unshown, so a decline cannot keep it either."""
    _root, _pid, (a, b), _seen = pointed
    from tools._gates.citation_support import unshown_items
    from tools._gates.supersedes_target import wording_key
    by = elog.log.index().by_call_id
    tail = "These two rows show execution plus an outbound HTTPS-session; neither row names any archive."
    assert wording_key(SHOWN + tail, [OLD], [by[a], by[b]], host="CORP-WS01")["ok"]
    for text, name in ((SHOWN + tail.replace("HTTPS-session", "Updater-Sync session"), "name:updater-sync"),
                       (SHOWN.replace("jane.doe", "svc-backup") + "No row shows data.7z.", "name:svc-backup")):
        got = wording_key(text, [OLD], [by[a], by[b]], host="CORP-WS01")
        assert not got["ok"] and got["key"] == "K1" and got["values"] == [name]
        assert name in unshown_items(text, [by[a], by[b]], host="CORP-WS01")


@pytest.mark.parametrize("statement", [
    RESIDUAL[:-1] + " (analysis/ws01/net.csv, table.grep output).",
    "On CORP-WS01 the ws01 network log lists upd.exe under jane.doe connecting to 203.0.113.9:443.",
    ("The row in analysis/ws01/net.csv lists upd.exe, jane.doe and 203.0.113.9:443; these rows do not establish "
     "that data.7z was sent."),
])
def test_a_record_that_names_where_its_rows_are_from_passes_the_key(pointed, statement):
    """A folder on the path a call read and the call's tool say where a row
    is from: no row has to hold them (items_held), so the record is no
    longer told it states a value its calls do not show."""
    _root, _pid, (a, b), _seen = pointed
    from tools._gates.supersedes_target import wording_key
    by = elog.log.index().by_call_id
    assert wording_key(statement, [OLD], [by[a], by[b]], host="CORP-WS01")["ok"]


def test_a_source_word_is_the_call_s_own_path_or_tool_never_another_s_or_what_it_was_asked_for(pointed):
    root, _pid, (a, b), _seen = pointed
    from tools._gates.citation_support import _source_words, items_held
    from tools._gates.supersedes_target import wording_key
    by = elog.log.index().by_call_id
    # Another folder and another tool name no call of the claim: K1, as any unshown value.
    got = wording_key(RESIDUAL[:-1] + " (analysis/ws02/net.csv, table.query output).", [OLD], [by[a], by[b]],
                      host="CORP-WS01")
    assert not got["ok"] and got["key"] == "K1" and set(got["values"]) == {"name:ws02", "name:table.query"}
    # A pattern the call was given and did not return is not shown by being asked for.
    asked = elog.log.record_tool_call("table.grep -f analysis/ws01/net.csv -e svc.backup", True, False, 0, 0,
                                      stdout_excerpt=NET)
    assert items_held(["name:svc.backup", "name:ws01"], [elog.log.index().by_call_id[asked]]) == {"name:ws01"}
    # An in-process call is named as the trace, the tool list and the texts write it.
    inproc = elog.log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt=NET,
                                       evidence_ref="analysis/ws01/net.csv")
    words = _source_words(elog.log.index().by_call_id[inproc], str(root))
    assert {"table_table_query", "table.query", "table_query", "analysis", "ws01", "net.csv"} <= words
    # A path outside the case names nothing (a folder of the analyst's own machine is no source word).
    away = elog.log.record_tool_call("strings -a /opt/jane.doe/tool.bin", True, False, 0, 0, stdout_excerpt="MZ")
    assert "jane.doe" not in _source_words(elog.log.index().by_call_id[away], str(root))


def test_a_correction_quoting_the_prefetch_name_its_row_prints_replaces_the_claim(pointed):
    """The Prefetch row prints UPD.EXE-1A2B3C4D.pf: a re-record that quotes
    it and says data.7z is not shown passes the key over the claim's calls."""
    _root, _pid, (a, b), _seen = pointed
    from tools._gates.supersedes_target import wording_key
    by = elog.log.index().by_call_id
    text = ("On CORP-WS01 the Prefetch entry UPD.EXE-1A2B3C4D.pf shows upd.exe run by jane.doe at 2031-03-04 10:02; "
            "it connected to 203.0.113.9:443. These rows do not show data.7z, so the exfiltration is not established.")
    assert wording_key(text, [OLD], [by[a], by[b]], host="CORP-WS01")["ok"]


def test_what_no_extractor_types_is_no_identifier_a_stated_ceiling(pointed):
    """A registry key, a service or a group tied to a shown file passes the
    key: nothing types them (citation_support.key_values' limit)."""
    root, pid, (a, b), _seen = pointed
    ctx = _check(root, "On CORP-WS01 upd.exe set HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Upd to "
                       "start at logon.", cited=[a, b])
    assert ctx.supersedes_point == pid


def test_record_finding_states_the_other_words_rule_of_a_review_point():
    from tools.misc import record_finding
    doc = " ".join((record_finding.__doc__ or "").split())
    assert ("A finding under review or one the citation check flagged is replaced in other words too. A finding a "
            "review point asks to reword is replaced in other words when the record names one of its identifiers "
            "and states no identifier that finding's own cited calls do not show; the point then waits for the "
            "next reason.synthesize.") in doc


# ── the evidence file behind a parsed table ────────────────────────────────
# A parser wrote analysis/dc/sys.csv from evidence/CORP-DC01/System.evtx;
# the reads below are column-restricted queries of that table, whose rows
# never print the log's name.

SVC = ("System.evtx on CORP-DC01 shows the service updsvc installed at 2031-03-04 10:16 from "
       "C:\\Windows\\Temp\\upd.exe by jane.doe.")
STANDING = ("System.evtx on CORP-DC01 records the service updsvc installed at 2031-03-04 10:16 with the image "
            "C:\\Windows\\Temp\\upd.exe, running as svc.backup.")


def _query(where: list[str], rows: list[dict], scanned: int = 212) -> int:
    out = json.dumps({"success": True, "path": "analysis/dc/sys.csv", "matched_rows": len(rows),
                      "returned_rows": len(rows), "rows": rows, "rows_scanned": scanned, "scan_capped": False})
    cid = elog.log.record_tool_call("<py>:table_table_query", True, False, 0, 0, stdout_excerpt=out)
    elog.log.annotate_tool_call(cid, args=json.dumps({"path": "analysis/dc/sys.csv", "where": where,
                                                      "columns": list(rows[0]) if rows else []}))
    return cid


def _dc_node(cid: str, statement: str, finding: int | None = None) -> dict:
    return _node(cid, statement, finding, host="CORP-DC01")


def _dc_finding(statement: str, calls: list[int]) -> int:
    return elog.log.record_finding(statement, "LIKELY", source="test", linked_call_id=calls[-1],
                                   input_call_ids=calls, host="CORP-DC01")


def _dc_parsed(root) -> None:
    """A parser wrote analysis/dc/sys.csv from evidence/CORP-DC01/System.evtx;
    the attribution ledger records it as derived."""
    from core import provenance as P
    (root / "evidence" / "CORP-DC01").mkdir(parents=True, exist_ok=True)
    (root / "evidence" / "CORP-DC01" / "System.evtx").write_bytes(b"ElfFile\x00synthetic")
    (root / "analysis" / "dc").mkdir(parents=True, exist_ok=True)
    before = P.output_snapshot(root)
    parse = elog.log.record_tool_call("dotnet /opt/tools/EvtxECmd.dll -f evidence/CORP-DC01/System.evtx "
                                      "--csv analysis/dc --csvf sys.csv", True, False, 0, 0,
                                      stdout_excerpt="Processed 1 file")
    (root / "analysis" / "dc" / "sys.csv").write_text(
        "TimeCreated,EventId,ServiceName,ImagePath,AccountName,SourceFile\n"
        "2031-03-04 10:16:00,9711,updsvc,C:\\Windows\\Temp\\upd.exe,svc.backup,"
        "C:\\Windows\\System32\\winevt\\Logs\\System.evtx\n")
    P.record_outputs(root, elog.log.index().by_call_id[parse], before, P.output_snapshot(root))
    assert P.load_ledger(root)["analysis/dc/sys.csv"]["class"] == "derived"


@pytest.fixture
def sourced(three):
    """C0001 states SVC on one query of the parsed table (q1: the service
    and its image, no account); C0002 (STANDING) and C0003 (STANDING with
    an address no row shows) and C0005 (another service of the same log)
    were recorded before the review on their own queries; a review points
    at C0001's wording."""
    root, _label = three
    _dc_parsed(root)
    q1 = _query(["EventId=9711"], [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": "updsvc",
                                    "ImagePath": "C:\\Windows\\Temp\\upd.exe"}])
    q2 = _query(["ServiceName=updsvc"], [{"ServiceName": "updsvc", "AccountName": "svc.backup"}])
    q4 = _query(["ServiceName=w32tm"], [{"TimeCreated": "2031-03-04 09:00:00", "ServiceName": "w32tm"}])
    f1 = _dc_finding(SVC, [q1])
    f2 = _dc_finding(STANDING, [q2])
    f3 = _dc_finding(STANDING.replace(", running as svc.backup", " from 203.0.113.50"), [q2])
    f5 = _dc_finding(UNRELATED, [q4])
    nodes = {"C0001": _dc_node("C0001", SVC, f1), "C0002": _dc_node("C0002", STANDING, f2),
             "C0003": _dc_node("C0003", STANDING.replace(", running as svc.backup", " from 203.0.113.50"), f3),
             "C0005": _dc_node("C0005", UNRELATED, f5)}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    _r, _seen = _review("BLOCKERS:\n- WORDING | C0001 | jane.doe is in no cited row: the account is not shown")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    return root, pid, q1


UNRELATED = "System.evtx on CORP-DC01 shows the service w32tm stopped at 2031-03-04 09:00."


def _hand(root, new: str, reason: str = "reworded to what the rows show") -> dict:
    from tools.claim_tools import supersede
    with patch("core.execution_log.log", elog.log):
        return supersede("C0001", new, reason=reason, case_dir=str(root))


def test_a_query_of_a_parsed_table_has_the_evidence_file_behind_it_as_a_source(sourced):
    from core.provenance import call_provenance
    root, _pid, q1 = sourced
    sources = call_provenance(elog.log.index().by_call_id[q1], str(root))["sources"]
    assert {s.rsplit("/", 1)[-1] for s in sources} == {"System.evtx", "sys.csv"}


def test_a_standing_claim_recorded_before_the_point_is_a_hand_revision_on_its_own_reads(sourced):
    """The standing claim names the log (only the table's
    source) and an account only its own pre-point read shows."""
    root, pid, _q1 = sourced
    out = _hand(root, "C0002")
    assert out["success"], out.get("error")
    assert cg.get_node(cg.load_graph(root), "C0001")["status"] != "new"


def test_a_standing_claim_naming_an_unshown_address_is_refused_on_that_address_only(sourced):
    """The log is shown through its table, the address by no row."""
    from tools._gates.supersedes_target import point_key
    root, pid, _q1 = sourced
    out = _hand(root, "C0003")
    assert out["success"] is False and out["gate"] == "review_point_key" and out["point_id"] == pid
    assert "203.0.113.50" in out["error"]
    point = next(p for p in elog.log.work_items() if p.get("call_id") == pid)
    with patch("core.execution_log.log", elog.log):
        key = point_key(elog.log, point, cg.get_node(cg.load_graph(root), "C0003")["statement"],
                        host="CORP-DC01", also="C0003")
    assert key["key"] == "K1" and key["values"] == ["ip:203.0.113.50"]
    assert cg.get_node(cg.load_graph(root), "C0001")["status"] == "new"


def test_a_claim_recorded_after_the_point_lends_no_read_to_the_key(sourced):
    root, pid, _q1 = sourced
    q3 = _query(["ServiceName=updsvc"], [{"ServiceName": "updsvc", "AccountName": "svc.backup"}])
    _add(root, _dc_node("C0004", STANDING, _dc_finding(STANDING, [q3])))
    out = _hand(root, "C0004")
    assert out["success"] is False and out["gate"] == "review_point_key" and "svc.backup" in out["error"]
    assert cg.get_node(cg.load_graph(root), "C0001")["status"] == "new"


def test_a_claim_sharing_only_the_log_name_is_no_revision_of_the_pointed_claim(sourced):
    """The log's name is shown through the table (K1) but ties nothing:
    every read of the table names it (K3)."""
    root, pid, _q1 = sourced
    out = _hand(root, "C0005")
    assert out["success"] is False and out["gate"] == "review_point_key"
    point = next(p for p in elog.log.work_items() if p.get("call_id") == pid)
    from tools._gates.supersedes_target import point_key
    with patch("core.execution_log.log", elog.log):
        assert point_key(elog.log, point, UNRELATED, host="CORP-DC01", also="C0005")["key"] == "K3"
    assert cg.get_node(cg.load_graph(root), "C0001")["status"] == "new"


TWO = "System.evtx on CORP-DC01 shows the services updsvc and syncsvc installed at 2031-03-04 10:16 by jane.doe."
TWO_STANDING = ("System.evtx on CORP-DC01 records the services updsvc and syncsvc installed at 2031-03-04 10:16, "
                "running as svc.backup.")


@pytest.mark.parametrize("why, named", [
    ("jane.doe is in no cited row: the account is not shown; contradicted by C0002/C0001's read, supersede", True),
    ("jane.doe is in no cited row: the account is not shown", False)])
def test_a_hand_revision_sharing_only_untyped_names_is_tied_when_the_point_names_it(three, why, named):
    """C0001 and C0002 (recorded before the review on its own read) share
    only the service names, which no extractor types, and the log, which
    ties nothing (K3). A point that names C0002 ties it by the review's own
    reading; one that does not leaves it refused on K3."""
    from tools._gates.supersedes_target import point_key
    root, _label = three
    _dc_parsed(root)
    rows = [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s} for s in ("updsvc", "syncsvc")]
    q1 = _query(["EventId=9711"], rows)
    q2 = _query(["EventId=9711"], [{**r, "AccountName": "svc.backup"} for r in rows])
    nodes = {"C0001": _dc_node("C0001", TWO, _dc_finding(TWO, [q1])),
             "C0002": _dc_node("C0002", TWO_STANDING, _dc_finding(TWO_STANDING, [q2]))}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    _review(f"BLOCKERS:\n- WORDING | C0001 | {why}")
    point = next(p for p in _points() if p["source_ref"]["point"] == "wording")
    with patch("core.execution_log.log", elog.log):
        key = point_key(elog.log, point, TWO_STANDING, host="CORP-DC01", also="C0002")
        bare = point_key(elog.log, {**point, "why": ""}, TWO_STANDING, host="CORP-DC01", also="C0002")
    assert bare["key"] == "K3" and bare["values"] == []      # the shape: K1, K2 and K4 pass, nothing typed ties
    out = _hand(root, "C0002")
    if named:
        assert key["ok"] and out["success"], out.get("error")
        assert cg.get_node(cg.load_graph(root), "C0001")["status"] != "new"
    else:
        assert key["key"] == "K3" and out["success"] is False and out["gate"] == "review_point_key"
        assert cg.get_node(cg.load_graph(root), "C0001")["status"] == "new"


@pytest.mark.parametrize("why, record, hand", [
    ("jane.doe is in no cited row; contradicted by C0002, supersede",
     "System.evtx on CORP-DC01 shows the services updsvc and syncsvc installed at 2031-03-04 10:16:00. The rows do "
     "not show which account installed them.", True),
    ("jane.doe is in no cited row; contradicted by C0002, supersede", TWO.replace(" by jane.doe.", "."), True),
    ("jane.doe is in no cited row; contradicted by C0002, supersede", TWO.replace("jane.doe", "svc.ops"), False),
    ("jane.doe is in no cited row; contradicted by C0002, supersede", TWO.replace("10:16", "11:40 by svc.backup"),
     False),
    ("jane.doe is in no cited row: the account is not shown", TWO.replace(" by jane.doe.", "."), False)])
def test_a_record_stating_no_value_beyond_the_named_standing_claim_is_its_hand(three, why, record, hand):
    """The untyped shape: the services are typed as nothing, so the record
    is read by its values (accounts, times, files, counts) against C0002's,
    and only a claim the point names takes the hand."""
    from tools._gates.supersedes_target import hand_target
    root, _label = three
    _dc_parsed(root)
    rows = [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s} for s in ("updsvc", "syncsvc")]
    q1 = _query(["EventId=9711"], rows)
    q2 = _query(["EventId=9711"], [{**r, "AccountName": "svc.backup"} for r in rows])
    f1 = _dc_finding(TWO, [q1])
    nodes = {"C0001": _dc_node("C0001", TWO, f1),
             "C0002": _dc_node("C0002", TWO_STANDING, _dc_finding(TWO_STANDING, [q2]))}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    _review(f"BLOCKERS:\n- WORDING | C0001 | {why}")
    entry = next(e for e in elog.log._entries if e.get("call_id") == f1)
    with patch("core.execution_log.log", elog.log):
        got = hand_target(elog.log, entry, record, host="CORP-DC01")
    assert (got is not None and (got["old"], got["new"]) == ("C0001", "C0002")) if hand else got is None, got


THREE = TWO.replace("updsvc and syncsvc", "updsvc, syncsvc and evilsvc")
KEYED = TWO.replace(" by jane.doe.", "; the rows do not show which account installed them.")


@pytest.mark.parametrize("old, record, own, hand", [
    # A third service a row of C0001's read shows is a value C0002 lacks.
    (THREE, THREE.replace(" by jane.doe.", "; the rows do not show which account installed them."), False, False),
    (THREE, KEYED, False, True),
    (THREE, KEYED.replace("10:16", "10:16:00"), False, True),
    # Words no row holds as a whole cell state no value.
    (TWO, KEYED.replace("installed", "installed by the service control manager"), False, True),
    # Where the rows are from (the table read, its folder, the parsed log) is no value.
    (TWO, KEYED.replace(" them.", " them, per analysis/dc/sys.csv."), False, True),
    (TWO, KEYED.replace(" them.", " them, per analysis/dc/sys.csv; svc.ops ran them."), False, False),
    # A service only the record's own read shows is a value too.
    (TWO, KEYED.replace("updsvc and syncsvc", "updsvc, syncsvc and timesvc"), True, False)])
def test_an_untyped_value_a_row_shows_or_a_named_source_decides_the_hand(three, old, record, own, hand):
    """A value no extractor types counts when a row of the point's calls,
    the standing claim's or the record's own shows it as a whole cell, so
    a correction keeping a third service is never folded into a claim
    naming two; naming the table read or its parsed log adds nothing."""
    from tools._gates.supersedes_target import hand_target
    root, _label = three
    _dc_parsed(root)
    shown = ("updsvc", "syncsvc", "evilsvc") if old == THREE else ("updsvc", "syncsvc")
    q1 = _query(["EventId=9711"], [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s} for s in shown])
    q2 = _query(["EventId=9711"], [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s,
                                    "AccountName": "svc.backup"} for s in ("updsvc", "syncsvc")])
    q5 = _query(["ServiceName=timesvc"], [{"TimeCreated": "2031-03-04 09:00:00", "ServiceName": "timesvc"}])
    f1 = _dc_finding(old, [q1])
    nodes = {"C0001": _dc_node("C0001", old, f1),
             "C0002": _dc_node("C0002", TWO_STANDING, _dc_finding(TWO_STANDING, [q2]))}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | jane.doe is in no cited row; contradicted by C0002, supersede")
    entry = next(e for e in elog.log._entries if e.get("call_id") == f1)
    with patch("core.execution_log.log", elog.log):
        got = hand_target(elog.log, entry, record, host="CORP-DC01", cited=[q5] if own else [])
    assert (got is not None and (got["old"], got["new"]) == ("C0001", "C0002")) if hand else got is None, got


_SYS_ROWS = ("2031-03-04 10:16:00,9711,updsvc,svc.backup", "2031-03-04 10:16:00,9711,syncsvc,svc.backup")
_EVIL_ROW = "2031-03-04 10:16:00,9711,evilsvc,svc.backup"
_KEYED3 = KEYED.replace("updsvc and syncsvc", "updsvc, syncsvc and evilsvc")


@pytest.mark.parametrize("printed, record, hand", [
    # A header line's labels are no value, however a column is spelled.
    (["TimeCreated,EventId,ServiceName,AccountName", *_SYS_ROWS], KEYED, True),
    (["TimeCreated,EventId,ServiceName,Account", *_SYS_ROWS], KEYED, True),
    (["TimeCreated\tEventId\tPayloadData1\tAccount", *(r.replace(",", "\t") for r in _SYS_ROWS)], KEYED, True),
    # A third service in a data row of that table, under or without a header.
    (["TimeCreated,EventId,ServiceName,Account", *_SYS_ROWS, _EVIL_ROW], _KEYED3, False),
    ([_EVIL_ROW, *_SYS_ROWS], _KEYED3, False),
    (["== analysis/dc/sys.csv ==", _EVIL_ROW, *_SYS_ROWS], _KEYED3, False)])
def test_a_text_tables_header_line_is_labels_not_values(three, printed, record, hand):
    """A delimited text table's header line (no time, object or count in
    it, one in the row below) holds column labels: a record naming a label
    states no value, while any data row's cells, the first of a headerless
    output included, stay values."""
    from tools._gates.supersedes_target import hand_target
    root, _label = three
    _dc_parsed(root)
    q1 = _query(["EventId=9711"], [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s}
                                   for s in ("updsvc", "syncsvc")])
    q2 = _query(["EventId=9711"], [{"TimeCreated": "2031-03-04 10:16:00", "ServiceName": s,
                                    "AccountName": "svc.backup"} for s in ("updsvc", "syncsvc")])
    with patch("core.execution_log.log", elog.log):
        read = elog.log.record_tool_call("head analysis/dc/sys.csv", True, False, 0, 0,
                                         stdout_excerpt="\n".join(printed) + "\n")
    f1 = _dc_finding(TWO, [q1])
    nodes = {"C0001": _dc_node("C0001", TWO, f1),
             "C0002": _dc_node("C0002", TWO_STANDING, _dc_finding(TWO_STANDING, [q2]))}
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes, "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | jane.doe is in no cited row; contradicted by C0002, supersede")
    entry = next(e for e in elog.log._entries if e.get("call_id") == f1)
    with patch("core.execution_log.log", elog.log):
        got = hand_target(elog.log, entry, record, host="CORP-DC01", cited=[read])
    assert (got is not None and (got["old"], got["new"]) == ("C0001", "C0002")) if hand else got is None, got


def _dc_gate(statement: str, cited: list[int]):
    from tools._gates import supersedes_target as ST
    ctx = SimpleNamespace(supersedes="C0001", log=elog.log, host="CORP-DC01", description=statement,
                          confidence="LIKELY", mitre_techniques=[], analyst_call_ids=cited, input_call_ids=cited,
                          linked_call_id=0, supersedes_entry=None, supersedes_beside=None, supersedes_weak=None,
                          supersedes_point=None)
    with patch("core.execution_log.log", elog.log):
        return ST.check(ctx), ctx


def test_a_re_record_naming_the_source_log_of_a_point_call_passes_the_key(sourced):
    """record_finding's key (the point's calls only): the log is shown
    through the table its call read."""
    from tools._gates.supersedes_target import point_key
    _root, pid, _q1 = sourced
    point = next(p for p in elog.log.work_items() if p.get("call_id") == pid)
    text = ("On CORP-DC01 the image C:\\Windows\\Temp\\upd.exe was installed as a service at 2031-03-04 10:16, "
            "as System.evtx records; the rows name no account.")
    with patch("core.execution_log.log", elog.log):
        key = point_key(elog.log, point, text, host="CORP-DC01")
    assert key["ok"] and "file:upd.exe" in key["values"]
    assert not any("system.evtx" in v for v in key["values"])     # the log ties nothing


def test_a_copy_whose_own_read_is_only_the_logs_table_is_still_a_copy(sourced):
    """The source credit never makes a record's own read its evidence: a
    re-read of the table that holds none of its values leaves it a copy."""
    from tools.misc import _relation
    _root, pid, _q1 = sourced
    copy = ("On CORP-DC01 jane.doe planted a host-based persistence dropper, C:\\Windows\\Temp\\upd.exe, "
            "per System.evtx.")
    assert _relation(copy, SVC, elaborates=True, ignore_negation=True) is None
    q5 = _query(["ServiceName=w32tm"], [{"TimeCreated": "2031-03-04 09:00:00", "ServiceName": "w32tm"}])
    out, ctx = _dc_gate(copy, [q5])
    assert out and out["detail_gate"] == "review_point_copy" and out["point_id"] == pid
    assert ctx.supersedes_entry is None and ctx.supersedes_beside is None

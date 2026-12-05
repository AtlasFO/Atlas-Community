"""record_finding with supersedes= on a claim an open WORDING review point
names: a correction stating what the finding's own calls show replaces it
in other words, whatever the record cites, and says the point waits for
the next review; a decoy stands beside with the key it failed and where
the point stands; the claim again in other words on its own calls (a copy)
is refused, never left standing beside it. Invented fixtures only
(CORP-WS01, jane.doe, dates in 2031)."""
from __future__ import annotations

from unittest.mock import patch

from tests.core.test_wording_points import COPIES, DECOYS, NARROW, NET, OLD, PF
from tests.tools.test_supersedes_beside import _nodes, _quiet, case, log  # noqa: F401 - the fixtures


def _rec(log, case, description, ids, **kw):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        return record_finding(description=description, confidence=kw.pop("confidence", "LIKELY"), source="table.grep",
                              host="CORP-WS01",
                              linked_call_id=ids[-1] if ids else 0, input_call_ids=list(ids),
                              supporting_evidence=kw.pop("evidence", ""), **kw)


def _point(log, claim: str) -> int:
    rc = log.record_reason_call("reason_synthesize", True, f"BLOCKERS:\n- WORDING | {claim} | data.7z is not shown", {})
    return log.add_work_item("blocker", [], "", None, "data.7z is in no cited row", status="proposed",
                             extra_key=f"point:wording|{claim.lower()}",
                             source_ref={"kind": "reason_call", "call_id": rc, "point": "wording", "finding": claim,
                                         "key": f"wording|{claim.lower()}", "seen_by": rc, "basis": "-"})["call_id"]


def _setup(log, case):
    a = log.record_tool_call("table.grep -f analysis/ws01/prefetch.csv", True, False, 0, 0, stdout_excerpt=PF)
    b = log.record_tool_call("table.grep -f analysis/ws01/net.csv", True, False, 0, 0, stdout_excerpt=NET)
    first = _rec(log, case, OLD, [a, b], evidence=PF + NET)
    assert first["success"], first
    return first["claim_id"], _point(log, first["claim_id"]), (a, b)


def test_a_keyed_correction_citing_another_read_replaces_and_the_point_waits_for_a_review(case, log):
    claim, pid, (a, b) = _setup(log, case)
    other = log.record_tool_call("table.grep -f analysis/ws01/net2.csv", True, False, 0, 0, stdout_excerpt=NET)
    out = _rec(log, case, NARROW, [other], evidence=NET, supersedes=claim)
    assert out["success"] and out.get("superseded_claim_id") == claim, out
    assert f"P{pid} stays open: the next reason.synthesize rules the re-record" in out["review_point"]
    assert _nodes(case)[claim]["status"] == "superseded"


def test_a_decoy_citing_the_finding_s_own_calls_stands_beside_with_the_key_and_the_exits(case, log):
    claim, pid, (a, b) = _setup(log, case)
    decoy = log.record_tool_call("table.grep -f analysis/ws01/mft.csv", True, False, 0, 0,
                                 stdout_excerpt="2031-03-04 09:55 7z.exe C:\\Users\\jane.doe\\Documents\\data.7z\n")
    out = _rec(log, case, DECOYS["sameart"], [decoy, a, b], evidence="7z.exe data.7z", supersedes=claim)
    assert out["success"] and "superseded_claim_id" not in out, out
    note = out["supersedes_not_applied"]
    assert f"has an open reviewer correction (P{pid})" in note and "7z.exe" in note and "cite" not in note.lower()
    assert f'claim.supersede(old_id={claim}, reason="shown wrong by {out["claim_id"]}: ...")' in note
    assert _nodes(case)[claim]["status"] != "superseded"


def test_an_uncited_decoy_whose_lineage_atlas_infers_from_the_finding_s_call_stands_beside(case, log):
    claim, pid, (a, b) = _setup(log, case)
    out = _rec(log, case, DECOYS["K1"], [], supersedes=claim)
    assert "superseded_claim_id" not in out and _nodes(case)[claim]["status"] != "superseded", out
    if out.get("success"):
        assert f"(P{pid})" in out["supersedes_not_applied"] and "10.0.0.5" in out["supersedes_not_applied"]


# ── a copy of the claim on its own calls ───────────────────────────────────

def _spied(log, case, description, ids, **kw):
    """record_finding's result and the context the supersedes gate read."""
    import tools._gates as G
    from tools._gates import supersedes_target as ST
    seen = []
    gates = [(n, (lambda ctx: seen.append(ctx) or ST.check(ctx)) if n == "supersedes_target" else f)
             for n, f in G.GATES]
    with patch.object(G, "GATES", gates):
        out = _rec(log, case, description, ids, **kw)
    return out, seen[-1]

def _refused(out, pid):
    assert out["success"] is False and out.get("detail_gate") == "review_point_copy", out
    assert out["gate"] == "supersedes_target" and out["point_id"] == pid
    return out["error"]

def _rekeyed(log, case, claim, ab):
    """The claim re-recorded by a keyed correction: the point is stated."""
    out = _rec(log, case, NARROW, list(ab), evidence=NET, supersedes=claim)
    assert out["success"] and out.get("superseded_claim_id") == claim, out
    return out["claim_id"]

def test_a_copy_is_refused_and_the_claim_stands_alone_with_its_step(case, log):
    claim, pid, (a, b) = _setup(log, case)
    before = dict(_nodes(case))
    err = _refused(_rec(log, case, COPIES["hyphen"], [a, b], evidence=PF + NET, supersedes=claim), pid)
    assert f"P{pid} is still owed: misc.record_finding(supersedes={claim}, host=CORP-WS01)" in err
    assert f"If a read other than calls {a}, {b} shows them" in err and "host-based" in err and "data.7z" in err
    assert "ALSO REFUSED BY" not in err and "withdraw" not in err
    assert _nodes(case) == before

def test_an_uncited_copy_is_read_on_the_point_s_calls_whatever_atlas_infers(case, log):
    """Own evidence is the analyst's citation: a later read that shows the
    claim's values, which Atlas infers for the uncited record, is none."""
    claim, pid, (a, b) = _setup(log, case)
    shows = log.record_tool_call("table.grep -f analysis/ws01/amcache.csv", True, False, 0, 0,
                                 stdout_excerpt="2031-03-04 10:02:11,upd.exe,jane.doe,203.0.113.9\n")
    out, ctx = _spied(log, case, COPIES["hyphen"], [], supersedes=claim)
    assert shows in ctx.input_call_ids and shows not in ctx.analyst_call_ids, (ctx.input_call_ids, ctx.analyst_call_ids)
    _refused(out, pid)

def test_a_copy_citing_an_empty_own_read_is_refused_and_the_read_named(case, log):
    claim, pid, (a, b) = _setup(log, case)
    empty = log.record_tool_call("table.grep -f analysis/ws01/empty.csv", True, False, 0, 0,
                                 stdout_excerpt="Time,Process,User\n")
    err = _refused(_rec(log, case, COPIES["hyphen"], [empty], supersedes=claim), pid)
    assert f"call {empty}, which it cites, shows none of its values" in err

def test_the_correction_with_a_word_no_row_shows_is_refused_and_the_keyed_one_then_stands_alone(case, log):
    """The point's correction (it denies the claim's flagged value) with a
    word no row shows is the correction again, not a finding beside it:
    refused, so the keyed re-record after it leaves one standing claim."""
    from tools.misc import _relation
    claim, pid, (a, b) = _setup(log, case)
    zone = NARROW.replace("opened a connection", "opened an internet-zone connection")
    assert _relation(zone, OLD, elaborates=True, ignore_negation=True) is None
    err = _refused(_rec(log, case, zone, [a, b], evidence=PF + NET, supersedes=claim), pid)
    assert f"this record names no value {claim} does not name" in err and "internet-zone" in err
    assert "shows it, record that fact" in err
    live = _rekeyed(log, case, claim, (a, b))
    assert [k for k, n in _nodes(case).items() if n.get("status") != "superseded"] == [live]

def test_a_copy_behind_an_earlier_gate_asks_no_joint_re_record(case, log):
    """A gate ordered before supersedes_target heads the refusal: its error
    stands alone, the copy rides in also_refused_by, and no sentence asks to
    re-record with every objection met."""
    import tools._gates as G
    claim, pid, (a, b) = _setup(log, case)
    first = ("mcp_routing", lambda ctx: {"success": False, "gate": "mcp_routing", "error": "Routed elsewhere."})
    with patch.object(G, "GATES", [first, *G.GATES]):
        out = _rec(log, case, COPIES["hyphen"], [a, b], evidence=PF + NET, supersedes=claim)
    assert out["success"] is False and out["error"] == "Routed elsewhere." and "repair_hint" not in out, out
    assert [o["detail_gate"] for o in out["also_refused_by"]][:1] == ["review_point_copy"]

def test_a_copy_beside_a_content_gate_is_refused_alone_and_never_open_work(case, log):
    """The content gate that objected beside stays in also_refused_by and
    refused_gates; the error is the copy text alone, with no repair hint;
    the open work never lists the refusal."""
    from core import work_order as W
    from core.middleware import _keep_refused_finding
    from tools.misc import _relation
    claim, pid, (a, b) = _setup(log, case)
    # A quoted command line no row holds: quoted_text_grounding objects too.
    quoted = COPIES["hyphen"] + ' It ran as "upd.exe --mode=silent".'
    assert _relation(quoted, OLD, elaborates=True, ignore_negation=True) is None
    out = _rec(log, case, quoted, [a, b], evidence=PF + NET, supersedes=claim)
    err = _refused(out, pid)
    assert "re-record" not in err and "ALSO REFUSED BY" not in err and "repair_hint" not in out
    others = [o["detail_gate"] for o in out.get("also_refused_by") or []]
    assert any(W._content_gate(g) for g in others), others
    cid = log.record_tool_call("misc.record_finding", False, False, 0, 0)
    _keep_refused_finding(log, cid, out, {"description": quoted})
    entry = next(e for e in log._entries if e.get("call_id") == cid)
    assert "review_point_copy" in entry["refused_gates"] and set(others) <= set(entry["refused_gates"])
    # Two refusals of one shape, each naming a fact no finding states: the
    # one the copy gate refused is no open work, the other is.
    fact = "On CORP-WS01 upd.exe dropped C:\\ProgramData\\svc\\{}.ps1."
    copy, ctrl = (log.record_tool_call("misc.record_finding", False, False, 0, 0) for _ in range(2))
    _keep_refused_finding(log, copy, {**out, "objected_sentences": []}, {"description": fact.format("run1")})
    _keep_refused_finding(log, ctrl, {**out, "detail_gate": others[0], "also_refused_by": [], "objected_sentences": []},
                          {"description": fact.format("run2")})
    listed = [r["call_id"] for r in W.refused_findings(log, str(case))[0]]
    assert cid not in listed and copy not in listed and ctrl in listed, listed

def test_a_copy_asking_a_higher_tier_names_it_not_applied(case, log):
    a = log.record_tool_call("table.grep -f analysis/ws01/prefetch.csv", True, False, 0, 0, stdout_excerpt=PF)
    b = log.record_tool_call("table.grep -f analysis/ws01/net.csv", True, False, 0, 0, stdout_excerpt=NET)
    claim = _rec(log, case, OLD, [a, b], evidence=PF + NET, confidence="SUSPECTED")["claim_id"]
    pid = _point(log, claim)
    err = _refused(_rec(log, case, COPIES["hyphen"], [a, b], evidence=PF + NET, supersedes=claim), pid)
    assert err.endswith("Not applied: the tier LIKELY."), err

def test_on_a_stated_point_the_copy_the_beside_note_and_the_hand_refusal_say_it_waits(case, log):
    from core.claim_graph import load_graph
    from tools import claim_tools as CT
    claim, pid, (a, b) = _setup(log, case)
    live = _rekeyed(log, case, claim, (a, b))
    waits = f"P{pid} stays open: the next reason.synthesize rules the re-record {live}, nothing more is owed on it"
    copy = "Under jane.doe the Temp binary upd.exe acted as a self-spreading loader and talked to 203.0.113.9:443."
    err = _refused(_rec(log, case, copy, [a, b], evidence=NET, supersedes=live), pid)
    assert err.endswith(waits + ".") and not any(
        t in err for t in ("misc.record_finding(", "claim.revalidate", "claim.supersede", "is still owed"))
    decoy = log.record_tool_call("table.grep -f analysis/ws01/mft.csv", True, False, 0, 0,
                                 stdout_excerpt="2031-03-04 09:55 7z.exe C:\\Users\\jane.doe\\Documents\\data.7z\n")
    out = _rec(log, case, DECOYS["sameart"], [decoy], evidence="7z.exe data.7z", supersedes=live)
    assert out["success"] and "superseded_claim_id" not in out, out
    note = out["supersedes_not_applied"]
    assert waits in note and "is still owed" not in note and "claim.revalidate" not in note
    assert f'if {out["claim_id"]} shows {live} wrong, withdraw it: claim.supersede(old_id={live}, reason="shown wrong ' \
           f'by {out["claim_id"]}: ...")' in note
    with patch("core.execution_log.log", log), patch.object(log, "case_dir", return_value=str(case)):
        hand = CT.supersede(live, out["claim_id"], reason="the archive was made", case_dir=str(case))
    assert hand["gate"] == "review_point_key" and waits in hand["error"] and "Instead" not in hand["error"], hand
    assert load_graph(str(case))["nodes"][live]["status"] != "superseded"

def test_the_claim_s_old_words_again_after_a_keyed_re_record_are_refused_not_replaced_or_folded(case, log):
    claim, pid, (a, b) = _setup(log, case)
    live = _rekeyed(log, case, claim, (a, b))
    # The pointed claim's unshown archive again, with a word no row shows.
    again = "Under jane.doe, the host-based upd.exe pushed data.7z out to 203.0.113.9:443."
    from tools.misc import _relation
    assert _relation(again, NARROW, elaborates=True, ignore_negation=True) is None
    findings = len([e for e in log._entries if e.get("type") == "finding"])
    before = dict(_nodes(case))
    _refused(_rec(log, case, again, [a, b], evidence=PF + NET, supersedes=live), pid)
    assert _nodes(case) == before and len([e for e in log._entries if e.get("type") == "finding"]) == findings


# ── a re-record that is the standing claim the point names ─────────────────
# C0002 stands before the review on a read of its own; the review names it
# as C0001's correction. A record naming C0001 that states no value C0002
# does not is C0002 again: C0001 is handed to it and nothing is minted.

STATED = "On CORP-WS01 upd.exe started under jane.doe at 2031-03-04 10:02 and connected to 203.0.113.9:443."


def _named(log, case, why: str):
    a = log.record_tool_call("table.grep -f analysis/ws01/prefetch.csv", True, False, 0, 0, stdout_excerpt=PF)
    b = log.record_tool_call("table.grep -f analysis/ws01/net.csv", True, False, 0, 0, stdout_excerpt=NET)
    old = _rec(log, case, OLD, [a, b], evidence=PF + NET)["claim_id"]
    # Its own node: recorded through the tool, the graph would fold it into C0001 as a twin.
    from core.claim_graph import load_graph, save_graph
    c = log.record_tool_call("table.grep -f analysis/ws01/net2.csv", True, False, 0, 0, stdout_excerpt=PF + NET)
    f = log.record_finding(NARROW, "LIKELY", source="test", linked_call_id=c, input_call_ids=[c], host="CORP-WS01")
    std = "C0002"
    g = load_graph(str(case))
    g["nodes"][std] = {"id": std, "kind": "claim", "status": "new", "confidence": "LIKELY", "statement": NARROW,
                       "host": "CORP-WS01", "source_finding_call_id": f}
    save_graph(str(case), g)
    why = why.format(std=std)
    rc = log.record_reason_call("reason_synthesize", True, f"BLOCKERS:\n- WORDING | {old} | {why}", {})
    pid = log.add_work_item("blocker", [], "", None, why, status="proposed",
                            extra_key=f"point:wording|{old.lower()}",
                            source_ref={"kind": "reason_call", "call_id": rc, "point": "wording", "finding": old,
                                        "key": f"wording|{old.lower()}", "seen_by": rc, "basis": "-"})["call_id"]
    return old, std, pid, (a, b)


def test_a_re_record_stating_only_the_named_standing_claim_s_values_hands_the_claim_to_it(case, log):
    old, std, pid, (a, b) = _named(log, case, "data.7z is in no cited row; contradicted by {std}, supersede")
    before = set(_nodes(case))
    out = _rec(log, case, STATED, [a, b], evidence=PF + NET, supersedes=old)
    assert out["success"] and out["handed_to"] == std and out["superseded_claim_id"] == old, out
    assert "claim_id" not in out and f"{old} is handed to {std}" in out["note"]
    nodes = _nodes(case)
    assert set(nodes) == before and nodes[old]["status"] != "new" and nodes[std]["status"] == "new"
    assert nodes[old].get("superseded_by") == std


def test_a_re_record_with_a_value_the_named_claim_lacks_is_not_handed(case, log):
    old, std, pid, (a, b) = _named(log, case, "data.7z is in no cited row; contradicted by {std}, supersede")
    out = _rec(log, case, STATED.replace("10:02", "10:02 under svc.ops"), [a, b], evidence=PF + NET,
               supersedes=old)
    assert "handed_to" not in out, out
    assert _nodes(case)[std]["status"] == "new"


def test_a_standing_claim_the_point_does_not_name_takes_no_hand(case, log):
    old, std, pid, (a, b) = _named(log, case, "data.7z is in no cited row")
    findings = len([e for e in log._entries if e.get("type") == "finding"])
    out = _rec(log, case, STATED, [a, b], evidence=PF + NET, supersedes=old)
    # Recorded as the keyed replacement (the graph may then fold it into a twin by its own rule).
    assert out["success"] and "handed_to" not in out and out.get("claim_id"), out
    assert len([e for e in log._entries if e.get("type") == "finding"]) == findings + 1
    assert _nodes(case)[old].get("superseded_by") == out["claim_id"]


def test_a_named_re_record_that_restates_another_finding_hands_the_name_to_it_not_drops_it(case, log):
    """No point: the record is the named claim's words again and restates
    a standing refinement of it; folded, its name was dropped and the named
    claim stood on beside the refinement."""
    a = log.record_tool_call("table.grep -f analysis/ws01/prefetch.csv", True, False, 0, 0, stdout_excerpt=PF)
    first = _rec(log, case, "On CORP-WS01 upd.exe ran at 2031-03-04 10:02.", [a], evidence=PF)["claim_id"]
    sharper = _rec(log, case, "On CORP-WS01 upd.exe ran at 2031-03-04 10:02 from the Temp folder of jane.doe.", [a],
                   evidence=PF)
    assert sharper.get("claim_id") and not sharper.get("duplicate"), sharper
    out = _rec(log, case, "On CORP-WS01 upd.exe ran from the Temp folder at 2031-03-04 10:02.", [a], evidence=PF,
               supersedes=first)
    assert out["success"] and out.get("handed_to") == sharper["claim_id"], out
    assert _nodes(case)[first].get("superseded_by") == sharper["claim_id"]


def test_a_re_record_keeping_a_name_its_own_read_shows_is_recorded_not_handed(case, log):
    """A task name is typed as nothing; the row of the record's own read
    that holds it as a whole cell makes it a value the standing claim
    lacks. Handed, the name would leave the current claims while the reply
    says every value is stated."""
    old, std, _pid, (a, b) = _named(log, case, "data.7z is in no cited row; contradicted by {std}, supersede")
    t = log.record_tool_call("table.grep -f analysis/ws01/tasks.csv", True, False, 0, 0,
                             stdout_excerpt="TaskName,Author,Created\nupdtask,jane.doe,2031-03-04 10:02:30\n")
    out = _rec(log, case, STATED.replace(" and connected", ", registered the task updtask and connected"),
               [a, b, t], evidence=PF + NET, supersedes=old)
    assert out["success"] and "handed_to" not in out and out.get("claim_id"), out
    assert _nodes(case)[std]["status"] == "new"
    assert "updtask" in _nodes(case)[out["claim_id"]]["statement"]

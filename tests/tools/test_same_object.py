"""A standing belief about an object a new record names is shown again when
it says something the new one does not restate: in the record reply (with
its exits), on the answer sheet (beside its pick) and in the pre-report
synthesis (SAME OBJECT groups), all inside their bounds. Review inputs keep
the whole statement; a drive path is held in its other spellings only where
it starts a path. Invented story: a scheduled task running
C:\\ProgramData\\VendorX\\vxupdate.exe first suspected as persistence, then
shown to be the vendor's signed updater; 203.0.113.40 first called the C2
server, then the site's update mirror update.example.com (CORP-WS01,
CORP-WS02, jane.doe, dates in 2031)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from core import claim_graph as cg
from core import same_object as S
from core.execution_log import ExecutionLog

C2 = "203.0.113.40 is the C2 server: the implant on CORP-WS01 beacons to it every 300 seconds."
MIRROR = "203.0.113.40 resolves to update.example.com, the site's own update mirror, serving signed packages."
SHARPER = "203.0.113.40 is the C2 server on port 8443: the implant on CORP-WS01 beacons to it every 300 seconds."
DNS = "CORP-WS02 asked for update.example.com at 2031-03-02 10:00 UTC and got 203.0.113.40 from the site resolver."
TASK = ("A scheduled task on CORP-WS01 runs C:\\ProgramData\\VendorX\\vxupdate.exe at every logon; "
        "it is suspected persistence.")
UPDATER = "vxupdate.exe on CORP-WS01 is the vendor's signed updater; VendorX publishes it."
SHA = "9f" * 32


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    (d / ".atlas").mkdir(parents=True)
    return d


def _claim(case, statement, tier="LIKELY", host="CORP-WS01"):
    return cg.add_claim(case, statement, confidence=tier, host=host)["node_id"]


def _nodes(case):
    return cg.load_graph(case).get("nodes") or {}


# ── the record reply ────────────────────────────────────────────────────

@pytest.mark.parametrize("exit_", ["revise", "withdraw", "withdraw_newer", "conflict"])
def test_a_second_record_quotes_the_first_and_each_exit_is_accepted_as_written(case, exit_):
    from tools import claim_tools as T
    old, new = _claim(case, C2), _claim(case, MIRROR)
    note = S.record_note(case, new)
    assert f"- {old} [LIKELY] CORP-WS01 names ip:203.0.113.40: \"{C2}\"" in note
    assert "  - both hold: nothing to do" in note
    if exit_ == "revise":
        m = re.search(r'claim\.supersede\(old_id="(C\d+)", new_id="(C\d+)", reason="<what changed>"\)', note)
        r = T.supersede(old_id=m[1], new_id=m[2], reason="the port is known now", case_dir=str(case))
        assert r["success"] and _nodes(case)[old]["superseded_by"] == new
    elif exit_ == "withdraw":
        m = re.search(r'claim\.supersede\(old_id="(C\d+)", reason="(shown wrong by C\d+: )<what it shows>"\)', note)
        r = T.supersede(old_id=m[1], reason=m[2] + "the DNS log resolves it to the update mirror",
                        case_dir=str(case))
        assert r["success"] and r["withdrawn"] and new in _nodes(case)[old]["withdraw_reason"]
    elif exit_ == "withdraw_newer":
        # The older shows the newer wrong: a re-guess beside a firmer belief.
        m = re.search(rf'  - {old} shows {new} wrong: claim\.supersede\(old_id="(C\d+)", '
                      r'reason="(shown wrong by C\d+: )<what it shows>"\)', note)
        r = T.supersede(old_id=m[1], reason=m[2] + "the implant's config names it", case_dir=str(case))
        assert r["success"] and _nodes(case)[new]["status"] == "withdrawn" and old in _nodes(case)[new]["withdraw_reason"]
        assert cg.is_current_belief(_nodes(case)[old])
    else:
        m = re.search(r'claim\.add_conflict\(statement="<what they disagree on>", claim_ids="(C\d+,C\d+)"\)', note)
        r = T.add_conflict(statement="Is 203.0.113.40 the C2 server or the mirror?", claim_ids=m[1],
                           case_dir=str(case))
        assert r["success"]
        assert sorted(_nodes(case)[r["node_id"]]["conflicting_claim_ids"]) == [old, new]


def test_no_row_for_a_refining_covered_retired_or_declined_pair(case):
    old = _claim(case, C2)
    assert S.record_note(case, _claim(case, SHARPER)) == ""          # a sharper version: refines
    mirror = _claim(case, MIRROR)
    k = cg.add_conflict(case, "C2 or mirror?", claim_ids=[old, mirror])["node_id"]
    g = cg.load_graph(case)
    for n in list(g["nodes"].values()):
        n.pop("beside_shown", None)
    cg.save_graph(case, g)
    assert old not in S.record_note(case, mirror)                    # an open conflict covers the pair
    g = cg.load_graph(case)
    g["nodes"][k].update(status="superseded", reconciliation_status="resolved")
    cg.save_graph(case, g)
    assert old not in S.record_note(case, mirror)                    # so does a resolved one
    cg.supersede(case, old, reason="withdrawn: the beacon interval was misread")
    assert S.record_note(case, _claim(case, DNS, host="CORP-WS02")).count(old) == 0     # retired older
    a, b = _claim(case, TASK), _claim(case, UPDATER)
    cg.mark_supersede_declined(case, b, a)
    assert a not in S.record_note(case, b)                           # the pair a declined supersedes= named


def test_beliefs_in_an_open_conflict_get_its_resolve_exit_once(case):
    # Their own exits would retire one member and leave the conflict open
    # between beliefs that are gone; the refusal of a non-member names them.
    from tools import claim_tools as T
    old, mirror = _claim(case, C2), _claim(case, MIRROR)
    k = cg.add_conflict(case, "Is 203.0.113.40 the C2 server or the mirror?", claim_ids=[old, mirror])["node_id"]
    new = _claim(case, DNS)
    note = S.record_note(case, new)
    assert f"- {old} [LIKELY]" in note and f"- {mirror} [LIKELY]" in note
    assert note.count(f'claim.resolve_conflict(conflict_id="{k}", winning_claim_id="<the one of {old} or '
                      f'{mirror} it bears out>", reason="<what {new} shows>")') == 1
    assert f"it stands in open conflict {k}: the exit above settles it" in note
    assert "claim.add_conflict" not in note and "claim.supersede" not in note
    r = T.resolve_conflict(conflict_id=k, winning_claim_id=new, reason="the resolver log", case_dir=str(case))
    assert not r["success"] and f"not in conflict {k}: name the one of {old} or {mirror}" in r["error"]
    r = T.resolve_conflict(conflict_id=k, winning_claim_id=mirror, reason="the resolver log", case_dir=str(case))
    assert r["success"] and _nodes(case)[old]["status"] == "withdrawn"


def test_a_row_is_quoted_again_only_beside_a_higher_tier(case):
    old = _claim(case, C2)
    assert old in S.record_note(case, _claim(case, MIRROR))
    assert f"- {old} " not in S.record_note(case, _claim(case, DNS, host="CORP-WS02"))     # LIKELY again
    confirmed = "203.0.113.40 serves the vendor's signed packages over HTTPS, the proxy log shows each download."
    assert f"- {old} " in S.record_note(case, _claim(case, confirmed, tier="CONFIRMED"))
    again = "203.0.113.40 holds a certificate for update.example.com issued to the vendor in 2031."
    assert f"- {old} " not in S.record_note(case, _claim(case, again, tier="CONFIRMED"))


def test_a_file_name_is_one_object_per_host_and_a_hash_ties_hosts(case):
    _claim(case, f"vxupdate.exe (sha256 {SHA}) on CORP-WS02 runs from a scheduled task at logon.", host="CORP-WS02")
    assert S.record_note(case, _claim(case, UPDATER)) == ""
    note = S.record_note(case, _claim(case, f"vxupdate.exe on CORP-WS01 has sha256 {SHA} and carries a valid "
                                            "VendorX code signature from the vendor's release build."))
    assert "C0001 [LIKELY] CORP-WS02 names " in note and f"sha256:{SHA}" in note


@pytest.mark.parametrize("door", [True, False])
def test_an_older_conclusion_gets_the_exit_its_door_takes(case, monkeypatch, door):
    monkeypatch.setenv("ATLAS_CONCLUSION_DOOR", "1" if door else "0")
    basis = _claim(case, TASK)
    g = cg.load_graph(case)
    g["nodes"]["C0002"] = {"id": "C0002", "kind": "conclusion", "status": "new", "confidence": "LIKELY",
                           "host": "CORP-WS01", "basis_ids": [basis],
                           "statement": "vxupdate.exe on CORP-WS01 is the attacker's persistence."}
    g["meta"]["next_seq"] = 3
    cg.save_graph(case, g)
    new = _claim(case, UPDATER)
    note = S.record_note(case, new)
    assert "- C0002 [LIKELY] CORP-WS01 names file:vxupdate.exe on CORP-WS01" in note
    from tools import claim_tools as T
    if door:
        assert f'claim.promote_conclusion(supersedes="C0002", basis_ids="{basis},{new}"' in note
    else:
        m = re.search(r'claim\.supersede\(old_id="(C0002)", new_id="(C\d+)"', note)
        assert m and T.supersede(old_id=m[1], new_id=m[2], reason="the updater", case_dir=str(case))["success"]
    m = re.search(r'claim\.supersede\(old_id="(C0002)", reason="(shown wrong by C\d+: )', note)
    r = T.supersede(old_id="C0002", reason=m[2] + "VendorX signed it", case_dir=str(case)) if door else {"success": 1}
    assert r["success"]


def test_the_claim_and_conclusion_doors_carry_the_note(case, monkeypatch):
    from tools import claim_tools as T
    monkeypatch.setenv("ATLAS_CONCLUSION_DOOR", "0")      # the door's basis needs a cited record_finding
    _claim(case, C2)
    r = T.add_claim(statement=MIRROR, confidence="LIKELY", host="CORP-WS01", case_dir=str(case))
    assert r["success"] and "C0001" in r["same_object"]
    basis = _claim(case, TASK)
    p = T.promote_conclusion(basis_ids=basis, statement="", case_dir=str(case))
    assert p["success"] and _nodes(case)[p["node_id"]]["kind"] == "conclusion"
    # A conclusion on one basis keeps its words: the basis is never its row.
    assert f"- {basis} " not in p.get("same_object", "")
    later = T.promote_conclusion(basis_ids=_claim(case, UPDATER), statement="", case_dir=str(case))
    assert later["success"] and f"- {basis} " in later["same_object"] and f"- {p['node_id']} " in later["same_object"]


def test_five_rows_show_three_and_count_the_rest_without_ids(case):
    olders = [_claim(case, s) for s in (
        "CORP\\jane.doe logged on to CORP-WS01 interactively at 2031-03-02 09:50 UTC.",
        "bob@example.com received the invoice attachment at 2031-03-02 09:31 UTC.",
        "vxupdate.exe on CORP-WS01 was written to disk at 2031-03-01 22:10 UTC.",
        C2,
        "update.example.com is listed in the site's proxy allow list since 2031-01-01.")]
    new = _claim(case, "CORP\\jane.doe forwarded a note to bob@example.com naming vxupdate.exe, 203.0.113.40 "
                       "and update.example.com as the vendor's updater and its mirror.")
    note = S.record_note(case, new)
    shown = [o for o in olders if f"- {o} " in note]
    assert len(shown) == 3 and note.splitlines()[-1] == "+2 more standing beliefs on these objects, shown at a later record"
    rest = set(olders) - set(shown)
    assert not any(o in note.splitlines()[-1] for o in olders)
    nodes = _nodes(case)
    assert all(not nodes[o].get("beside_shown") for o in rest) and all(nodes[o]["beside_shown"] for o in shown)


def test_a_label_conflict_of_the_same_reply_takes_the_object(case):
    _claim(case, C2)
    new = _claim(case, MIRROR)
    assert S.record_note(case, new, ["203.0.113.40"]) == ""
    a, b = _claim(case, TASK), _claim(case, UPDATER)
    assert S.record_note(case, b, ["c:/programdata/vendorx/vxupdate.exe"]) == "" and a


def test_an_account_label_conflict_takes_the_object_in_the_maps_key_form(case):
    _claim(case, "CORP\\jane.doe logged on to CORP-WS01 interactively at 2031-03-02 09:50 UTC.")
    new = _claim(case, "CORP\\jane.doe is the attacker's account: it ran the dropper on CORP-WS01.")
    assert "C0001" in S.record_note(case, new)
    g = cg.load_graph(case)
    g["nodes"]["C0001"].pop("beside_shown", None)
    cg.save_graph(case, g)
    assert S.record_note(case, new, ["jane.doe"]) == ""          # core.incident_map.account_key's form
    assert S._conflict_named("account:corp/jane.doe", ["jane.doe"])
    assert not S._conflict_named("account:corp/jane.doe", ["bob"])


def test_an_account_row_in_any_notation_types_the_account_object(case):
    """Account rows keep the notation they were written in: a bare name or a
    UPN types the DOMAIN\\name object of the same map key form, so a
    same-tier refutation is shown first whatever the stamp; another account
    types nothing, and a row qualified otherwise keeps its own object."""
    old = _claim(case, "CORP\\jane.doe is the attacker's account: it ran the dropper on CORP-WS01 "
                       "at 2031-03-02 09:50 UTC.")
    cg.set_claim_indicators(case, old, [{"type": "account", "value": "jane.doe", "side": "attacker"}])
    S.record_note(case, _claim(case, "CORP\\jane.doe logged on to CORP-WS01 interactively at 2031-03-02 09:40 UTC."))
    for value, shown in (("jane.doe", True), ("jane.doe@corp.example", True), ("bob", False)):
        new = _claim(case, "CORP\\jane.doe is the help desk's own account; the dropper ran under another session.")
        cg.set_claim_indicators(case, new, [{"type": "account", "value": value, "side": "victim"}])
        lines = S.record_note(case, new).splitlines()
        assert (len(lines) > 1 and lines[1].startswith(f"- {old} ")) is shown, value
    assert not S._about({"type": "account", "value": "WS02\\admin"}, "account:ws01/admin")
    assert not S._about({"type": "email", "value": "jane.doe@corp.example"}, "account:corp/jane.doe")


def test_a_typed_contradiction_is_quoted_again_whatever_the_stamp(case):
    """A compatible record at the same tier stamps the older row; a later
    record typing the object's value with another side shows it again,
    first, every time."""
    old = _claim(case, C2)
    cg.set_claim_indicators(case, old, [{"type": "ip", "value": "203.0.113.40", "side": "attacker"}])
    assert f"- {old} " in S.record_note(case, _claim(case, DNS, host="CORP-WS02"))        # both hold
    mirror = _claim(case, MIRROR)
    assert f"- {old} " not in S.record_note(case, mirror)                                 # untyped: stamped
    cg.set_claim_indicators(case, mirror, [{"type": "ip", "value": "203.0.113.40", "side": "victim"}])
    note = S.record_note(case, mirror)
    assert note.splitlines()[1].startswith(f"- {old} [LIKELY] CORP-WS01 names ip:203.0.113.40")
    same = _claim(case, "203.0.113.40 serves signed packages for update.example.com over HTTPS.")
    cg.set_claim_indicators(case, same, [{"type": "ip", "value": "203.0.113.40", "side": "attacker"}])
    assert f"- {old} " not in S.record_note(case, same)                                   # the same side
    last = _claim(case, "203.0.113.40 is the help desk's test host; no CORP-WS01 session to it carried the "
                        "implant.", tier="CONFIRMED")
    cg.set_claim_indicators(case, last, [{"type": "ip", "value": "203.0.113.40", "side": "victim"}])
    note = S.record_note(case, last)
    assert [f"- {i} " in note for i in (old, same)] == [True, True]                       # both typed, first


def test_the_switch_off_leaves_no_note(case, monkeypatch):
    monkeypatch.setenv("ATLAS_SAME_OBJECT", "0")
    _claim(case, C2)
    assert S.record_note(case, _claim(case, MIRROR)) == ""


@pytest.fixture
def quiet(monkeypatch, tmp_path):
    from tools.mitre import _load_json
    table = tmp_path / "mitre_techniques.json"
    table.write_text(json.dumps({"techniques": {}}), encoding="utf-8")
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    _load_json.cache_clear()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"), \
         patch("tools.correlate.DEFAULT_MITRE_PATH", str(table)):
        yield
    _load_json.cache_clear()


def _record(log, case, description, out):
    from tools.misc import record_finding
    cid = log.record_tool_call("table.grep -f analysis/ws01/dns.csv", True, False, 0, 0, stdout_excerpt=out)
    with patch("core.execution_log.log", log), \
         patch("core.claim_graph.resolve_case_dir", return_value=str(case)), \
         patch.object(log, "case_dir", return_value=str(case)):
        return record_finding(description=description, confidence="LIKELY", source="table.grep",
                              host="CORP-WS01", linked_call_id=cid, input_call_ids=[cid], supporting_evidence=out)


@pytest.mark.parametrize("on", [True, False])
def test_record_finding_carries_the_note_only_with_the_switch(case, quiet, monkeypatch, on):
    monkeypatch.setenv("ATLAS_SAME_OBJECT", "1" if on else "0")
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    log = ExecutionLog()
    log.configure("SAME", str(case / "trace.json"), save_session=False)
    log.record_dair_call("Analyze", "", False, "", "", "stay", "")
    first = _record(log, case, C2, "2031-03-02 10:00 CORP-WS01 -> 203.0.113.40 every 300 seconds beacon C2")
    second = _record(log, case, MIRROR, "203.0.113.40 update.example.com A record mirror signed packages")
    assert "same_object" not in first
    if on:
        assert f"- {first['claim_id']} [LIKELY] CORP-WS01" in second["same_object"]
        assert f'claim_ids="{first["claim_id"]},{second["claim_id"]}"' in second["same_object"]
    else:
        assert "same_object" not in second


# ── the answer sheet ─────────────────────────────────────────────────────

_BACK = ["The print spooler on CORP-WS02 restarted at 2031-03-02 07:40 UTC.",
         "A disk defragmentation ran on CORP-WS02 at 2031-03-02 02:00 UTC.",
         "Windows Update installed KB0000001 on CORP-WS02 at 2031-03-01 22:10 UTC."]


def _sheet_graph(case, *extra):
    ids = [_claim(case, C2), *[_claim(case, s, host="CORP-WS02") for s in _BACK], _claim(case, MIRROR)]
    ids += [_claim(case, s) for s in extra]
    return cg.load_graph(case), ids


def _sheet(graph, task, on, monkeypatch):
    from core.answer_synthesis import answer_sheet
    monkeypatch.setenv("ATLAS_SAME_OBJECT", "1" if on else "0")
    return answer_sheet(task, graph)["beliefs"]


def test_a_pick_brings_its_sibling_on_top_and_every_pick_stays(case, monkeypatch):
    import core.answer_synthesis as A
    monkeypatch.setattr(A, "COMPOSE_RELATED_K", 1)                  # the related slots are full
    graph, ids = _sheet_graph(case, "jane.doe ran vxupdate.exe on CORP-WS01 at 2031-03-02 10:15 UTC.")
    task = {"id": "task-0001", "text": "Which server does the implant on CORP-WS01 beacon to?",
            "status": "answered", "related_claim_ids": [ids[0]], "parts": []}
    off, on = _sheet(graph, task, False, monkeypatch), _sheet(graph, task, True, monkeypatch)
    assert on[:len(off)] == off and (ids[0], "linked") in off
    extra = on[len(off):]
    assert 1 <= len(extra) <= S.BESIDE_SHOWN and (ids[4], "related") in extra


def test_the_overview_branch_and_a_majority_object_bring_no_sibling(case, monkeypatch):
    graph, ids = _sheet_graph(case)
    general = {"id": "task-0002", "text": "What happened on CORP-WS01?", "status": "open",
               "related_claim_ids": [], "parts": []}
    assert _sheet(graph, general, True, monkeypatch) == _sheet(graph, general, False, monkeypatch)
    nodes = {n["id"]: n for n in (graph["nodes"][i] for i in (ids[0], ids[4]))}
    assert S.sheet_siblings(nodes, [ids[0]]) == []                   # two of two name it: the subject


# ── the synthesis message ────────────────────────────────────────────────

def _synth(case, monkeypatch, findings="finding one", summary=""):
    import tools.reasoning as R
    seen: dict = {}
    log = ExecutionLog()
    log.configure("SYNTH", str(case / "trace.json"), save_session=False)
    log.record_dair_call("Report", "", False, "", "", "stay", "")
    monkeypatch.setenv("ATLAS_BLOCKER_ITEMS", "0")
    monkeypatch.setenv("ATLAS_SYNTHESIS_STANDS", "0")

    def fake(system, user, **_kw):
        seen["user"] = user
        return {"success": True, "conclusion": "BLOCKERS: None"}
    with patch("core.execution_log.log", log), patch.object(log, "case_dir", return_value=str(case)), \
            patch("tools.reasoning._ask", side_effect=fake):
        R.reason_synthesize(findings, investigation_summary=summary)
    return seen["user"]


def test_the_synthesis_shows_both_statements_of_a_group_the_caller_left_out(case, monkeypatch):
    old, new = _claim(case, C2), _claim(case, MIRROR)
    user = _synth(case, monkeypatch)
    assert user.startswith(S.SYNTH_HEAD + ":\nip:203.0.113.40: " + f"{old} [LIKELY] CORP-WS01, {new} [LIKELY] CORP-WS01")
    assert f"{old} [LIKELY] CORP-WS01: {C2}" in user and f"{new} [LIKELY] CORP-WS01: {MIRROR}" in user
    assert user.endswith("FINDINGS:\nfinding one")
    ids_only = S.synthesis_block(_nodes(case), 6000, statements=False)
    assert C2 not in ids_only and f"{old} [LIKELY] CORP-WS01" in ids_only
    monkeypatch.setenv("ATLAS_SAME_OBJECT", "0")
    assert _synth(case, monkeypatch) == "FINDINGS:\nfinding one"


def test_one_bound_holds_the_whole_message_and_the_callers_text_is_cut_first(case, monkeypatch):
    import tools.reasoning as R
    bound = R._SYNTHESIZE_INPUT_CHARS
    lists = "OPEN REVIEW POINTS:\n" + "\n".join(f"P{i} | EVIDENCE | CORP-WS01 | L1 | gap {i:05d} open"
                                              for i in range(600))
    lists = lists[:R._synth_bound("review_lists")]
    for i in range(80):                                              # many groups: the block cuts itself
        _claim(case, f"198.51.100.{i} sent beacon number {i} to CORP-WS01 over port {1000 + i}.")
        _claim(case, f"198.51.100.{i} is a content delivery node the site's proxy allows for host {i}.")
    same = S.synthesis_block(_nodes(case), R._synth_bound("same_object"))
    assert len(same) <= R._synth_bound("same_object") and "groups not shown: the input bound" in same
    # Every block at its share (the claims and the statements too): the
    # shares and the findings floor fit the bound, so only FINDINGS is cut.
    claims, stmts = "C" * R._synth_bound("claims"), "T" * R._synth_bound("statements")
    assert sum(share for _b, share in R._SYNTHESIZE_BLOCKS) + R._SYNTHESIZE_FINDINGS_FLOOR <= 1
    full = R._fit_synthesis([claims, stmts, same, lists], "F" * 30000, "S" * 20000)
    assert len(full) <= bound and full.endswith("S" * R._synth_bound("coverage"))
    assert full.split("FINDINGS:\n", 1)[1].count("F") >= int(bound * R._SYNTHESIZE_FINDINGS_FLOOR)
    # Blocks over their shares: FINDINGS goes to its floor, then COVERAGE gives way.
    user = R._fit_synthesis([claims + "C" * 3000, stmts, same, lists], "F" * 30000, "S" * 20000)
    assert len(user) <= bound
    findings = user.split("FINDINGS:\n", 1)[1].split("\n\nINVESTIGATION COVERAGE:\n")[0]
    assert "findings list truncated" in findings and findings.count("F") == int(bound * R._SYNTHESIZE_FINDINGS_FLOOR)
    assert user.startswith(claims + "C" * 3000 + "\n\n" + stmts + "\n\n" + same + "\n\n" + lists + "\n\n")
    cov = user.split("\n\nINVESTIGATION COVERAGE:\n", 1)[1]
    assert 0 < len(cov) < R._synth_bound("coverage")
    small = R._fit_synthesis(["OPEN REVIEW POINTS:\nP1 | x"], "F" * 30000, "S" * 20000)
    assert len(small) <= bound and small.endswith("S" * R._synth_bound("coverage"))   # the caller's findings went first


def test_the_fingerprint_moves_on_a_conflict_only_with_the_switch(case, monkeypatch):
    import tools.reasoning as R
    old, new = _claim(case, C2), _claim(case, MIRROR)
    log = ExecutionLog()
    log.configure("FP", str(case / "trace.json"), save_session=False)
    with patch.object(log, "case_dir", return_value=str(case)):
        monkeypatch.setenv("ATLAS_SAME_OBJECT", "0")
        before_off = R._findings_fingerprint(log)
        monkeypatch.setenv("ATLAS_SAME_OBJECT", "1")
        before_on = R._findings_fingerprint(log)
        cg.add_conflict(case, "C2 or mirror?", claim_ids=[old, new])
        assert R._findings_fingerprint(log) != before_on
        monkeypatch.setenv("ATLAS_SAME_OBJECT", "0")
        assert R._findings_fingerprint(log) == before_off


# ── review inputs ────────────────────────────────────────────────────────

LONG = ("vxupdate.exe on CORP-WS01 was started by the scheduled task VxUpdate at every logon since 2031-03-01, "
        "wrote its log under C:\\ProgramData\\VendorX\\logs, opened outbound HTTPS sessions to 203.0.113.40 "
        "every 300 seconds and held a handle on the VendorX service key; the signature check, read last, "
        "shows the binary is VendorX's signed updater.")


def test_the_audit_and_the_director_read_the_whole_standing_statement(case):
    import tools.reasoning as R
    from tools import dair
    assert len(LONG) > 300
    log = ExecutionLog()
    log.configure("AUDIT", str(case / "trace.json"), save_session=False)
    tid = log.record_tool_call("table.grep", True, False, 0, 0, stdout_excerpt="vxupdate.exe")
    gone = log.record_finding("203.0.113.40 is the C2 server of the implant.", "LIKELY", "table.grep",
                              linked_call_id=tid, input_call_ids=[tid])
    kept = log.record_finding(LONG, "LIKELY", "table.grep", linked_call_id=tid, input_call_ids=[tid])
    log.record_agent_message("The updater question is open.", input_call_ids=[tid])
    g = cg.load_graph(case)
    a = cg.add_claim(case, "203.0.113.40 is the C2 server of the implant.", confidence="LIKELY")["node_id"]
    g = cg.load_graph(case)
    g["nodes"][a]["source_finding_call_id"] = gone
    cg.save_graph(case, g)
    cg.supersede(case, a, reason="shown wrong by C0009: the address is the update mirror")
    seen: dict = {}

    def fake(system, user, **_kw):
        seen["user"] = user
        return {"success": True, "conclusion": "[]"}
    with patch("core.execution_log.log", log), patch.object(log, "case_dir", return_value=str(case)), \
            patch("tools.reasoning._ask", side_effect=fake):
        R.reason_audit_findings()
    payload = json.loads(seen["user"].split("RECORDED_FINDINGS (2):\n", 1)[1])
    assert {"call_id": gone, "confidence": "LIKELY", "replaced": True} in payload
    assert next(p for p in payload if p["call_id"] == kept)["description"] == LONG
    with patch("core.execution_log.log", log):
        lines = dair._findings_since_last_review()
    assert any(line.endswith("shows the binary is VendorX's signed updater.") for line in lines)


# ── the loop's synthesis text ────────────────────────────────────────────

def test_the_loops_synthesis_text_leaves_out_a_finding_retired_on_the_graph(tmp_path, monkeypatch):
    from tests.agent.test_loop_reliability import TestCloseOutSpine as Spine
    monkeypatch.setenv("ATLAS_CLOSE_OUT_SPINE", "1")
    (tmp_path / ".atlas").mkdir(exist_ok=True)
    log = Spine._trace(tmp_path)
    fid = next(e["call_id"] for e in log._entries if e.get("type") == "finding")
    tid = log.record_tool_call("table.grep", True, False, 0, 0, stdout_excerpt="203.0.113.40 mirror")
    log.record_finding(MIRROR, "LIKELY", "table.grep", linked_call_id=tid, input_call_ids=[tid])
    cid = cg.add_claim(tmp_path, "svc_update.exe ran as PID 4412 on CORP-WS01", confidence="LIKELY")["node_id"]
    g = cg.load_graph(tmp_path)
    g["nodes"][cid]["source_finding_call_id"] = fid
    cg.save_graph(tmp_path, g)
    cg.supersede(tmp_path, cid, reason="shown wrong by C0009: the process list was of another host")
    events, calls = [], []
    agent = Spine()._agent(tmp_path, events, lambda: {"ready_to_report": True, "has_synthesize": True})
    with patch("core.execution_log.log", log), patch.object(log, "case_dir", return_value=str(tmp_path)), \
            patch("tools.reasoning.reason_synthesize", Spine._synth(calls)):
        agent._close_out_spine(9, {"ready_to_report": False, "has_synthesize": False})
    assert len(calls) == 1 and "svc_update.exe" not in calls[0][0] and MIRROR in calls[0][0]


# ── path forms ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,held", [
    ("C:\\Windows\\Temp\\vxupdate.exe", False),
    ("D:\\Temp\\vxupdate.exe", False),
    ('"d:\\\\temp\\\\vxupdate.exe"', False),
    ("Temp/vxupdate.exe 2031-03-02 10:15", True),
    ("written to /Temp/vxupdate.exe at 10:15", True),
    ("c:/temp/vxupdate.exe", True),
    ('{"path": "C:\\\\Temp\\\\vxupdate.exe"}', True),
    ('name="temp\\\\vxupdate.exe"', True),
])
def test_a_drive_path_is_held_in_its_other_spellings_only_where_a_path_starts(text, held):
    from tools._gates._citation import deterministic_cite_check, held_form
    value = "C:\\Temp\\vxupdate.exe"
    assert bool(held_form(value, text.lower())) is held
    verdict = deterministic_cite_check(f"jane.doe ran {value} at 10:15", text)["verdict"]
    assert (verdict == "ALL_CITED") is held


def test_a_bare_file_name_never_holds_a_drive_path():
    from tools._gates._citation import held_form
    assert held_form("C:\\vxupdate.exe", "vxupdate.exe ran") == ""


def test_the_auto_fill_writes_no_line_for_another_files_path(tmp_path):
    from tools.misc import _auto_fill_supporting_evidence
    log = ExecutionLog()
    log.configure("FILL", str(tmp_path / "trace.json"), save_session=False)
    for out, wrote in (("2031-03-02 C:\\Windows\\Temp\\vxupdate.exe created", False),
                       ("Temp/vxupdate.exe 2031-03-02 created", True)):
        cid = log.record_tool_call("table.grep -f analysis/ws01/mft.csv", True, False, 0, 0, stdout_excerpt=out)
        evidence, _ids = _auto_fill_supporting_evidence(
            description="C:\\Temp\\vxupdate.exe was created on CORP-WS01", supporting_evidence="",
            input_call_ids=[cid], linked_call_id=cid, log=log)
        assert ("vxupdate.exe" in evidence) is wrote


def test_a_likely_finding_citing_the_other_spelling_is_not_lowered(tmp_path):
    from tools._gates._citation import deterministic_cite_check
    out = "2031-03-02 10:15 c:/temp/vxupdate.exe created by jane.doe"
    assert deterministic_cite_check("C:\\Temp\\vxupdate.exe was created by jane.doe", out)["verdict"] == "ALL_CITED"
    assert Path(tmp_path).is_dir()

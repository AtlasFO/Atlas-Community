"""A part whose link was refused with a record again as the way on waits
for that record: the supersession that makes it links the new id to the
part through the update's own gates (one call, not a record and then a
link that needs the record's id), and every later line of the open part
names the step. Invented fixtures only (CASE-A, CORP-DC01, CORP-WS01,
jane.doe, 10.0.0.x, dates in 2031)."""
from __future__ import annotations

import pytest

import core.request_parts as rp
from tests.core.test_part_host_rule import NO_HOST, _case, _claim, _pid, _stored

LATERAL = "lateral movement to another host"


def _node_of(case, cid):
    from core.claim_graph import load_graph
    return load_graph(case)["nodes"][cid]


def _refused(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    loose = _claim(case, NO_HOST)
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", LATERAL): {"claim_ids": [loose]}})
    assert not r["success"] and r["gate"] == "task_part_host", r
    assert "_awaits" not in r
    return case, tid, loose


def test_the_refused_part_waits_and_its_later_lines_name_the_step(tmp_path):
    from core.investigation_tasks import format_tasks_for_prompt, load_tasks
    from core.request_parts import summary_lines
    case, _tid, loose = _refused(tmp_path)
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "open" and [a["id"] for a in part["awaits"]] == [loose]
    assert part["awaits"][0]["step"].endswith("replacing it links the new id to this part")
    note = f"(refused {loose}: if {loose} is about CORP-WS01, record {loose} again naming CORP-WS01"
    line = next(x for x in summary_lines(load_tasks(case)["tasks"][0]) if x.startswith(f"{part['id']} "))
    assert note in line
    assert note in format_tasks_for_prompt(case)


def test_the_superseding_record_answers_the_waiting_part_in_the_same_call(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import parts_answered_by
    case, tid, loose = _refused(tmp_path)
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    assert supersede(case, loose, named)["success"]
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "answered" and part["claim_ids"] == [named] and part.get("closed_by") == "analyst"
    assert "awaits" not in part
    assert parts_answered_by(case, named) == [f"{tid} {part['id']}"]


def test_a_successor_the_host_rule_refuses_leaves_the_part_open_waiting_for_it(tmp_path):
    from core.claim_graph import supersede
    case, _tid, loose = _refused(tmp_path)
    still = _claim(case, NO_HOST.replace("16:40:12", "16:40:13"))
    assert supersede(case, loose, still)["success"]
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "open" and part["claim_ids"] == []
    assert [a["id"] for a in part["awaits"]] == [still]


def test_another_hosts_successor_answers_nothing_here_and_the_supersession_says_why(tmp_path):
    from core.claim_graph import supersede
    case, tid, loose = _refused(tmp_path)
    other = _claim(case, NO_HOST, "CORP-DC01")
    r = supersede(case, loose, other)
    assert r["success"]
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "open" and "awaits" not in part
    # The step that asked for the record promised the link: its refusal is
    # named in the supersession's reply, whole.
    [line] = r["task_parts_not_answered"]
    assert line.startswith(f"{tid} {part['id']}: not answered by {other}, its link was refused: ")
    assert f"{other} is recorded on CORP-DC01 and does not name CORP-WS01" in line
    assert _stored(case, "CORP-DC01", LATERAL)["status"] == "open"


def test_a_settled_part_waits_for_no_record(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid, loose = _refused(tmp_path)
    pid = _pid(case, "CORP-WS01", LATERAL)
    own = _claim(case, "An outbound RDP session of jane.doe to 10.0.0.7 began at 2031-03-01 16:50:00 UTC.", "CORP-WS01")
    r = update_task(case, tid, parts={pid: {"claim_ids": [own]}})
    assert r["success"], r
    assert "awaits" not in _stored(case, "CORP-WS01", LATERAL)
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    assert supersede(case, loose, named)["success"]
    assert _stored(case, "CORP-WS01", LATERAL)["claim_ids"] == [own]


def test_a_belief_on_no_host_is_on_the_host_every_cited_call_read(tmp_path):
    """The hosts the record path stored for the cited calls (call_hosts):
    when every one read the part's host alone, the belief answers the part
    as a record naming the host would, with no record again asked; when
    they read another host alone it answers none of this host's parts and
    no record naming this host is offered; reads of two hosts leave it on
    none, and naming the host stays the analyst's."""
    from core.investigation_tasks import update_task
    from tests.core.test_part_host_rule import _stamp
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    pid = _pid(case, "CORP-WS01", LATERAL)
    read_dc = _claim(case, NO_HOST.replace("16:40:12", "16:39:00"))
    _stamp(case, read_dc, call_hosts={"2": ["CORP-DC01"], "3": ["CORP-DC01"]}, analyst_call_ids=[2, 3])
    r = update_task(case, tid, parts={pid: {"claim_ids": [read_dc]}})
    assert not r["success"] and r["gate"] == "task_part_host", r
    assert (f"{read_dc} is recorded on no host and names none, and the calls it cites (2, 3) read CORP-DC01's "
            "evidence only") in r["error"] and "again naming CORP-WS01" not in r["error"]
    assert _stored(case, "CORP-WS01", LATERAL)["status"] == "open" and "awaits" not in _stored(case, "CORP-WS01", LATERAL)
    both = _claim(case, NO_HOST.replace("16:40:12", "16:41:00"))
    _stamp(case, both, call_hosts={"2": ["CORP-DC01"], "6": ["CORP-WS01"]}, analyst_call_ids=[2, 6])
    r = update_task(case, tid, parts={pid: {"claim_ids": [both]}})
    assert f"{both} is recorded on no host and does not name CORP-WS01;" in r["error"]
    assert f"If {both} is about CORP-WS01, record {both} again naming CORP-WS01" in r["error"]
    # A cited call with no stamp leaves the belief on none: an evidence read of no case host, and (the
    # limit: the node does not hold a call's class) an external lookup cited beside a CORP-WS01 read,
    # which the record path's host= settling would skip; a located call the analyst did not cite counts
    # for nothing beside the cited ones.
    export = _claim(case, NO_HOST.replace("16:40:12", "16:42:00"))
    _stamp(case, export, call_hosts={"6": ["CORP-WS01"]}, analyst_call_ids=[6, 9])
    r = update_task(case, tid, parts={pid: {"claim_ids": [export]}})
    assert not r["success"] and f"If {export} is about CORP-WS01, record {export} again" in r["error"]
    # A node that names no analyst-cited call is read by its input_call_ids, never by every stamp it
    # holds (a call Atlas located); one with neither is on no host by its reads.
    by_input = _claim(case, NO_HOST.replace("16:40:12", "16:42:30"))
    _stamp(case, by_input, call_hosts={"6": ["CORP-WS01"], "8": ["CORP-DC01"]}, input_call_ids=[6])
    assert rp.read_host(_node_of(case, by_input)) == ("CORP-WS01", ["6"])
    _stamp(case, by_input, input_call_ids=[])
    assert rp.read_host(_node_of(case, by_input)) == ("", [])
    located = _claim(case, NO_HOST.replace("16:40:12", "16:43:00"))
    _stamp(case, located, call_hosts={"6": ["CORP-WS01"], "8": ["CORP-DC01"]}, analyst_call_ids=[6])
    r = update_task(case, tid, parts={pid: {"claim_ids": [located]}})
    assert r["success"] and _stored(case, "CORP-WS01", LATERAL)["claim_ids"] == [located], r
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", LATERAL): {"claim_ids": [located]}})
    assert not r["success"] and "the call it cites (6) read CORP-WS01's evidence only" in r["error"]
    loose = _claim(case, NO_HOST)
    _stamp(case, loose, call_hosts={"6": ["CORP-WS01"], "7": ["corp-ws01"]}, analyst_call_ids=[6, 7])
    r = update_task(case, tid, parts={pid: {"claim_ids": [loose]}})
    assert r["success"], r
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "answered" and part["claim_ids"] == [loose] and "awaits" not in part
    # The same belief answers no part of the host its calls did not read.
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", LATERAL): {"claim_ids": [loose]}})
    assert not r["success"] and "read CORP-WS01's evidence only" in r["error"]
    assert _stored(case, "CORP-DC01", LATERAL)["status"] == "open"


def test_a_part_refused_on_two_host_less_beliefs_waits_for_either_record(tmp_path):
    """Each record-again step of the refusal promises the link, so the part
    waits for each belief's successor, not only the first one's."""
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    pid = _pid(case, "CORP-WS01", LATERAL)
    first, second = _claim(case, NO_HOST), _claim(case, NO_HOST.replace("16:40:12", "16:42:00"))
    r = update_task(case, tid, parts={pid: {"claim_ids": [first, second]}})
    assert not r["success"] and r["error"].count("replacing it links the new id to this part") == 2, r
    assert [a["id"] for a in _stored(case, "CORP-WS01", LATERAL)["awaits"]] == [first, second]
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound").replace("16:40:12", "16:42:00"))
    assert supersede(case, second, named)["success"]
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "answered" and part["claim_ids"] == [named] and "awaits" not in part


def test_a_withdrawn_belief_is_awaited_no_more(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import format_tasks_for_prompt, load_tasks
    from core.request_parts import summary_lines
    case, _tid, loose = _refused(tmp_path)
    assert supersede(case, loose, "", reason="the session rests on a row the evidence does not hold at all")["success"]
    assert "awaits" not in _stored(case, "CORP-WS01", LATERAL)
    assert not any(f"(refused {loose}" in x for x in summary_lines(load_tasks(case)["tasks"][0]))
    assert f"(refused {loose}" not in format_tasks_for_prompt(case)


def test_no_record_naming_a_host_the_cited_reads_exclude_is_offered(tmp_path):
    """A belief on no host whose cited calls read one host beside a call
    that read none (so it is on no host by its reads): naming that host
    stays a step, naming another host is never one, and that part waits
    for nothing."""
    from core.investigation_tasks import update_task
    from tests.core.test_part_host_rule import _stamp
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    dc, ws = _pid(case, "CORP-DC01", LATERAL), _pid(case, "CORP-WS01", LATERAL)
    c = _claim(case, NO_HOST)
    _stamp(case, c, call_hosts={"2": ["CORP-DC01"]}, analyst_call_ids=[2, 9])
    r = update_task(case, tid, parts={ws: {"claim_ids": [c]}})
    assert not r["success"] and "again naming CORP-WS01" not in r["error"], r
    assert (f"{c} is recorded on no host and does not name CORP-WS01, and the calls behind it read the evidence "
            "of CORP-DC01 only") in r["error"]
    assert "awaits" not in _stored(case, "CORP-WS01", LATERAL)
    r = update_task(case, tid, parts={dc: {"claim_ids": [c]}})
    assert f"If {c} is about CORP-DC01, record {c} again naming CORP-DC01" in r["error"], r
    assert [a["id"] for a in _stored(case, "CORP-DC01", LATERAL)["awaits"]] == [c]


def test_parts_waiting_for_one_belief_show_its_step_once_and_take_its_record_in_one_update(tmp_path, monkeypatch):
    from core import investigation_tasks as it
    from core.claim_graph import supersede
    from tests.core.test_part_host_rule import _stamp
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    dc, ws = _pid(case, "CORP-DC01", LATERAL), _pid(case, "CORP-WS01", LATERAL)
    c = _claim(case, NO_HOST)
    _stamp(case, c, call_hosts={"2": ["CORP-DC01"], "6": ["CORP-WS01"]})
    r = it.update_task(case, tid, parts={dc: {"claim_ids": [c]}, ws: {"claim_ids": [c]}})
    assert not r["success"], r
    # Each host's step names its own host, so both stand in full.
    block = it.format_tasks_for_prompt(case)
    for host, pid in (("CORP-DC01", dc), ("CORP-WS01", ws)):
        assert f"{pid} {LATERAL} on {host} (host) (refused {c}: if {c} is about {host}," in block, block
    assert f"(refused {c}" not in it.format_tasks_for_prompt(case, how=False)
    calls = []
    real = it.update_task
    monkeypatch.setattr(it, "update_task", lambda *a, **k: calls.append(k.get("parts")) or real(*a, **k))
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    out = supersede(case, c, named)
    assert out["success"] and calls == [{dc: {"claim_ids": [named]}, ws: {"claim_ids": [named]}}]
    assert _stored(case, "CORP-WS01", LATERAL)["claim_ids"] == [named]
    assert _stored(case, "CORP-DC01", LATERAL)["status"] == "open"
    [line] = out["task_parts_not_answered"]
    assert line.startswith(f"{tid} {dc}: not answered by {named}, its link was refused: ") and "CORP-WS01" in line


def _three_hosts_waiting(tmp_path):
    """A case of three hosts and the id of each one's lateral-movement part,
    for a host-less belief linked to all three (each waits for its record
    again)."""
    hosts = ["CORP-DC01", "CORP-WS01", "CORP-FS01"]
    case, tid = _case(tmp_path, hosts)
    pids = {h: _pid(case, h, LATERAL) for h in hosts}
    return case, tid, pids


def _assert_one_line_per_reason(lines, tid, pids, new):
    """The successor names CORP-WS01: the other two parts are refused, each
    for its own host, and each reason reaches the reply whole. The part the
    same call answered with it is not offered to them as open."""
    from core.investigation_tasks import PARTS_HOW
    assert len(lines) == 2, lines
    for line, host in zip(lines, ("CORP-DC01", "CORP-FS01")):
        assert line.startswith(f"{tid} {pids[host]}: not answered by {new}, its link was refused: "), line
        # Named (no host recorded) or recorded on CORP-WS01 (the record path
        # files it under the host its description names): its own host either way.
        assert "CORP-WS01" in line and f"{host}; a part on one host takes a belief about that host" in line, line
        assert "under refused" not in line, line
        assert f"Link a belief from {host}'s evidence" in line and "which is open" not in line, line
    assert lines[-1].endswith("; " + PARTS_HOW) and PARTS_HOW not in lines[0]


def test_parts_refused_for_different_reasons_each_reach_the_supersession_whole(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid, pids = _three_hosts_waiting(tmp_path)
    c = _claim(case, NO_HOST)
    assert not update_task(case, tid, parts={p: {"claim_ids": [c]} for p in pids.values()})["success"]
    assert all([a["id"] for a in _stored(case, h, LATERAL)["awaits"]] == [c] for h in pids)
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    out = supersede(case, c, named)
    assert out["success"] and _stored(case, "CORP-WS01", LATERAL)["claim_ids"] == [named]
    _assert_one_line_per_reason(out["task_parts_not_answered"], tid, pids, named)


def test_parts_of_one_host_waiting_for_one_belief_state_its_step_once(tmp_path):
    from core.investigation_tasks import (
        format_tasks_for_prompt,
        load_tasks,
        update_task,
    )
    from core.request_parts import summary_lines
    from core.work_order import _part_label
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    loose = _claim(case, NO_HOST)
    ws = [p for p in load_tasks(case)["tasks"][0]["parts"] if p.get("host") == "CORP-WS01"]
    assert len(ws) > 2
    r = update_task(case, tid, parts={p["id"]: {"claim_ids": [loose]} for p in ws})
    assert not r["success"], r
    step = f"(refused {loose}: if {loose} is about CORP-WS01, record {loose} again naming CORP-WS01"
    first = next(p["id"] for p in load_tasks(case)["tasks"][0]["parts"] if p.get("awaits"))
    task = load_tasks(case)["tasks"][0]
    waiting = [p for p in task["parts"] if p.get("awaits")]
    assert len(waiting) == len(ws)
    said: dict[str, str] = {}
    for text in (format_tasks_for_prompt(case), "\n".join(summary_lines(task)),
                 "; ".join(_part_label(p, said) for p in waiting)):
        assert text.count(step) == 1, text
        assert text.count(f"(refused {loose}, as on {first})") == len(ws) - 1, text


def test_a_belief_placed_on_another_host_whose_cited_calls_read_this_one_is_asked_for_its_record(tmp_path):
    """Recorded on, or naming, another host while every call it cites read
    this part's host: the refusal says both, and its step is the record
    again naming this host beside the other (the part waits for it), never
    a link of a belief from this host's evidence, which it already is."""
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    from tests.core.test_part_host_rule import _stamp
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    dest = _claim(case, NO_HOST.replace("10.0.0.9", "CORP-DC01 (10.0.0.9)"))
    _stamp(case, dest, call_hosts={"6": ["CORP-WS01"]}, analyst_call_ids=[6])
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", LATERAL): {"claim_ids": [dest]}})
    assert not r["success"] and r["gate"] == "task_part_host", r
    assert (f"{dest} is recorded on no host and names CORP-DC01, not CORP-WS01, and the call it cites (6) read "
            "CORP-WS01's evidence only") in r["error"]
    assert f"If {dest} is about CORP-WS01, record {dest} again naming CORP-WS01 beside CORP-DC01" in r["error"]
    assert "belief from CORP-WS01's evidence" not in r["error"]
    # CORP-DC01's same part is open, but a belief with no read of CORP-DC01 is not pointed to it.
    assert _stored(case, "CORP-DC01", LATERAL)["status"] == "open" and f"{dest} may answer" not in r["error"]
    assert [a["id"] for a in _stored(case, "CORP-WS01", LATERAL)["awaits"]] == [dest]
    named = _claim(case, "From CORP-WS01 an outbound RDP session of jane.doe to CORP-DC01 (10.0.0.9) began at "
                         "2031-03-01 16:40:12 UTC.")
    assert supersede(case, dest, named)["success"]
    part = _stored(case, "CORP-WS01", LATERAL)
    assert part["status"] == "answered" and part["claim_ids"] == [named] and "awaits" not in part
    # Filed under the host its description names (the record path's rule), its reads CORP-WS01's.
    filed = _claim(case, NO_HOST.replace("10.0.0.9", "CORP-DC01 (10.0.0.9)").replace("16:40:12", "16:44:00"),
                   "CORP-DC01")
    _stamp(case, filed, call_hosts={"6": ["CORP-WS01"]}, analyst_call_ids=[6])
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "attacker actions"): {"claim_ids": [filed]}})
    assert (f"{filed} is recorded on CORP-DC01 and does not name CORP-WS01, and the call it cites (6) read "
            "CORP-WS01's evidence only") in r["error"], r
    assert f"record {filed} again naming CORP-WS01 beside CORP-DC01" in r["error"]
    # Reads of another host keep the plain step: the record is not what is off.
    away = _claim(case, NO_HOST.replace("16:40:12", "16:45:00"), "CORP-DC01")
    _stamp(case, away, call_hosts={"2": ["CORP-DC01"]}, analyst_call_ids=[2])
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "persistence"): {"claim_ids": [away]}})
    assert f"{away} is recorded on CORP-DC01 and does not name CORP-WS01;" in r["error"]
    assert "Link a belief from CORP-WS01's evidence" in r["error"] and f"record {away} again" not in r["error"]


def test_a_belief_on_one_host_by_its_reads_is_pointed_to_that_hosts_part(tmp_path):
    """The sibling of a refused part is asked of the host the belief is on:
    the one it was recorded on, else the one it names or its cited calls
    read (host_facts); a belief on no one host has none."""
    from core.investigation_tasks import load_tasks, update_task
    from tests.core.test_part_host_rule import _stamp
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    c = _claim(case, NO_HOST)
    _stamp(case, c, call_hosts={"6": ["CORP-WS01"]}, analyst_call_ids=[6])
    ws = _stored(case, "CORP-WS01", "persistence")
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "persistence"): {"claim_ids": [c]}})
    assert not r["success"] and f". {c} may answer {ws['id']} ('persistence on CORP-WS01'), which is open" in r["error"]
    task = load_tasks(case)["tasks"][0]
    hosts = rp.host_scope(task, ["CORP-DC01", "CORP-WS01"])[0]
    dc = _stored(case, "CORP-DC01", "persistence")
    assert rp.sibling_part(task, dc, _node_of(case, c), hosts)["id"] == ws["id"]
    named = rp.sibling_part(task, dc, {"statement": NO_HOST.replace("An outbound", "On CORP-WS01 an outbound")}, hosts)
    assert named["id"] == ws["id"]
    assert rp.sibling_part(task, dc, {"statement": NO_HOST, "call_hosts": {"2": ["CORP-DC01"], "6": ["CORP-WS01"]},
                                      "analyst_call_ids": [2, 6]}, hosts) is None
    # Recorded on CORP-WS01 while every cited call read CORP-DC01: no sibling for CORP-DC01's part.
    assert rp.sibling_part(task, dc, {"statement": NO_HOST, "host": "CORP-WS01", "call_hosts": {"2": ["CORP-DC01"]},
                                      "analyst_call_ids": [2]}, hosts) is None
    assert rp.sibling_part(task, dc, {"statement": NO_HOST, "host": "CORP-WS01"}, hosts)["id"] == ws["id"]


@pytest.mark.parametrize("by", ["id", "text"])
def test_a_sibling_the_same_call_answers_is_not_offered_by_id_or_by_text(tmp_path, by):
    """The refused part's reply does not point to the sibling the same call
    linked the belief to, whether the call keyed that sibling by its id or
    by its text: the sibling is answered, so "which is open" would be false."""
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    ws = _stored(case, "CORP-WS01", LATERAL)
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", LATERAL): {"claim_ids": [named]},
                                      ws[by]: {"claim_ids": [named]}})
    assert _stored(case, "CORP-WS01", LATERAL)["status"] == "answered", r
    assert "refused" in str(r) and "which is open" not in str(r), r

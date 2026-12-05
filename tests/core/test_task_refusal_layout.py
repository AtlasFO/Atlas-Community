"""The update_task refusal and the shared cut of a tool result: the
instructions of a refusal stay whole in what the model is shown at any
case size. ``error`` states each outcome once and carries no list that
grows with the case; the part lines stand once under ``parts`` (open
first, the umbrella last); refused parts are grouped by their reason
under ``refused``; the shared cut (agent.toolbox._truncate) shortens the
lists of a gate refusal and never its strings. Invented fixtures only
(CASE-A, CORP-DC01, CORP-WS01..WS29, CORP-FS01, C000x, jane.doe,
10.0.0.x, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

from pathlib import Path

import pytest

from core import request_parts as rp

REQUEST = "What happened on the hosts?"
ACCESS = "How did the attacker gain access?"
RDP = "The intrusion on CORP-WS01 began with an RDP logon of jane.doe from 203.0.113.7 at 2031-03-01 16:25:34 UTC."
GAP = "It could not be determined what ran."
ELSEWHERE = "No RDP logon from outside was found on CORP-WS01."
NO_VALUE = "The account jane.doe logged on over RDP."


def _hosts_case(tmp_path: Path, hosts) -> tuple[Path, str]:
    """A case whose links name one machine folder per host: the request
    gets its per-host standard parts as an intake gives them."""
    from core.evidence_links import sync_evidence_links
    from core.investigation_tasks import reconcile_case_md
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(f"**Case ID:** CASE-A\n\n## Investigation Requests\n- {REQUEST}\n", encoding="utf-8")
    for host in hosts:
        cfg = case / "evidence" / host / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        (cfg / "SYSTEM").write_bytes(b"regf" + b"\0" * 64)
    sync_evidence_links(case, persist=True)
    return case, reconcile_case_md(case, persist=True)["added"][0]


def _gate_case(tmp_path: Path, request: str) -> tuple[Path, str]:
    """A host-less request with its standard parts, every one open."""
    from core.investigation_tasks import empty_tasks, save_tasks
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    task = {"id": "task-0001", "text": request, "status": "open", "related_claim_ids": []}
    rp.ensure_parts(task, None)
    rp.ensure_standard_parts(task, [])
    store = empty_tasks("CASE-A")
    store["tasks"] = [task]
    save_tasks(case, store)
    return case, "task-0001"


def _claim(case: Path, statement: str, host: str = "") -> str:
    from core.claim_graph import add_claim
    return add_claim(case, statement, confidence="CONFIRMED", host=host, enforce_validation=False)["node_id"]


def _task(case: Path) -> dict:
    from core.investigation_tasks import load_tasks
    return load_tasks(case)["tasks"][0]


def _pid(case: Path, text: str, host: str = "") -> str:
    want = f"{text} on {host}" if host else text
    return next(p["id"] for p in _task(case)["parts"] if p["text"] == want)


# One refused part on a task whose other parts stay open, one scenario per
# per-part gate branch: (case, task id, parts of the call).

def _host(tmp_path, monkeypatch):
    case, tid = _hosts_case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    rdp = _claim(case, RDP, "CORP-WS01")
    return case, tid, {_pid(case, "attacker actions", "CORP-DC01"): {"claim_ids": [rdp]}}


def _scope(tmp_path, monkeypatch):
    case, tid = _hosts_case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    elsewhere = _claim(case, ELSEWHERE, "CORP-WS01")
    return case, tid, {_pid(case, "affected", "CORP-DC01"): {"claim_ids": [elsewhere]}}


def _statement(tmp_path, monkeypatch):
    case, tid = _hosts_case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    gap = _claim(case, GAP, "CORP-DC01")
    return case, tid, {_pid(case, "affected", "CORP-DC01"): {"claim_ids": [gap]}}


def _mixed(tmp_path, monkeypatch):
    case, tid = _hosts_case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    ids = [_claim(case, GAP, "CORP-DC01"), _claim(case, ELSEWHERE, "CORP-WS01"), _claim(case, RDP, "CORP-WS01")]
    return case, tid, {_pid(case, "affected", "CORP-DC01"): {"claim_ids": ids}}


def _printed(tmp_path, monkeypatch):
    from core.investigation_tasks import update_task
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    case, tid = _gate_case(tmp_path, ACCESS)
    pid = _pid(case, "the source address")
    held = _claim(case, "The RDP logon came from the source address 10.0.0.5.", "CORP-WS01")
    assert update_task(case, tid, parts={pid: {"claim_ids": [held]}})["success"]
    return case, tid, {pid: {"claim_ids": [_claim(case, NO_VALUE, "CORP-WS01")]}}


def _clock(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    case, tid = _gate_case(tmp_path, REQUEST)
    cid = _claim(case, "The activity stopped at 18:44:24 on CORP-FS01.", "CORP-WS01")
    return case, tid, {_pid(case, "last activity"): {"claim_ids": [cid]}}


def _several(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    case, tid = _gate_case(tmp_path, ACCESS)
    cid = _claim(case, "The RDP logon went from 10.0.0.5 to 10.0.0.9.", "CORP-WS01")
    return case, tid, {_pid(case, "the source address"): {"claim_ids": [cid]}}


def _refuted(tmp_path, monkeypatch):
    from core.investigation_tasks import load_tasks, save_tasks
    case, tid = _gate_case(tmp_path, ACCESS)
    pid = _pid(case, "the source address")
    store = load_tasks(case)
    part = next(p for p in store["tasks"][0]["parts"] if p["id"] == pid)
    part["refuted"] = [{"value": "10.0.0.5", "from": "C0009", "reason": "the address is the backup server"}]
    save_tasks(case, store)
    return case, tid, {pid: {"claim_ids": [_claim(case, NO_VALUE, "CORP-WS01")]}}


def _value_needed(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    case, tid = _gate_case(tmp_path, ACCESS)
    return case, tid, {_pid(case, "the source address"): {"claim_ids": [_claim(case, NO_VALUE, "CORP-WS01")]}}


def _words(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    case, tid = _gate_case(tmp_path, REQUEST)
    cid = _claim(case, "The volume shadow copies were listed.", "CORP-WS01")
    return case, tid, {_pid(case, "persistence"): {"claim_ids": [cid]}}


def _limitation(tmp_path, monkeypatch):
    case, tid = _gate_case(tmp_path, ACCESS)
    return case, tid, {_pid(case, "the source address"): {"limitation": {"basis": "nonsense",
                                                                          "reason": "the source was not read"}}}


def _args_flat(tmp_path, monkeypatch):
    case, tid = _gate_case(tmp_path, ACCESS)
    return case, tid, {_pid(case, "the source address"): {"part_claim_ids": ["C0001"]}}


def _args_value(tmp_path, monkeypatch):
    case, tid = _gate_case(tmp_path, ACCESS)
    return case, tid, {_pid(case, "the source address"): "C0001"}


ONE_PART = {"host": _host, "scope": _scope, "statement": _statement, "mixed": _mixed, "printed": _printed,
            "clock": _clock, "several": _several, "refuted": _refuted, "value_needed": _value_needed,
            "words": _words, "limitation": _limitation, "args_flat": _args_flat, "args_value": _args_value}


# Each per-part gate's refusal of one part, as the call that sends it alone
# was answered before the refusal layout changed (frozen from that code):
# the frontier, the trace's stderr and run_status read this text.
FROZEN = {
    'args_flat': ('task_part_args', (
        "s3 refused (stays open); saved by this call: nothing new. part 's3' carries part_claim_ids, the one-"
        'part parameters: pass them as parameters of the call (part=, limitation_basis=, ...) or write the '
        'part as {"claim_ids": [...]} or {"limitation": {"basis": ..., "reason": ..., "call_ids": [...]}}')),
    'args_value': ('task_part_args', (
        "s3 refused (stays open); saved by this call: nothing new. part 's3' takes an object, not str. A "
        'value written here is not evidence; <PARTS_HOW>')),
    'clock': ('task_part_unsupported', (
        "s6 refused (stays open); saved by this call: nothing new. part s6 ('last activity') is not answered "
        "by ['C0001']: the clause that names the part's words gives only a time with no date (18:44:24), and "
        "no date is guessed for it. Record a belief whose clause states the dated time beside the part's "
        'words and link it, or limit the part; <PARTS_HOW>')),
    'host': ('task_part_host', (
        "s5 refused (stays open); saved by this call: nothing new. part s5 ('attacker actions on CORP-DC01') "
        "is not answered by ['C0001']: C0001 is recorded on CORP-WS01 and does not name CORP-DC01; a part on "
        "one host takes a belief about that host. Link a belief from CORP-DC01's evidence, or limit the part."
        " C0001 may answer s6 ('attacker actions on CORP-WS01'), which is open; <PARTS_HOW>")),
    'limitation': ('task_part_limitation', (
        's3 refused (stays open); saved by this call: nothing new. s3: limitation basis must be one of '
        "source_absent, examined, unreadable, out_of_scope, not 'nonsense'")),
    'mixed': ('task_part_host', (
        "s1 refused (stays open); saved by this call: nothing new. part s1 ('affected on CORP-DC01') is not "
        "answered by ['C0001', 'C0002', 'C0003']: C0001 states a gap, which is no answer; C0002's absence "
        'covers fewer hosts than the part asks about (not CORP-DC01); C0003 is recorded on CORP-WS01 and does'
        ' not name CORP-DC01; a part on one host takes a belief about that host. Link the belief that states '
        "the answer; or link an absence about CORP-DC01; or link a belief from CORP-DC01's evidence, or limit"
        " the part. C0003 may answer s2 ('affected on CORP-WS01'), which is open; <PARTS_HOW>")),
    'printed': ('task_part_unsupported', (
        "s3 refused (stays answered); saved by this call: nothing new. part s3 ('the source address') is not "
        "answered by ['C0002']: it prints 10.0.0.5 from C0001, and the part's check reads no ip value for it "
        'in C0002, so the link would leave the part without its value. When C0002 shows 10.0.0.5 is the '
        'answer, record a belief that states 10.0.0.5 in a plain clause with what the part asks about, with '
        'supersedes=C0002 (a record of the same finding replaces it), and link the new id. When it shows '
        '10.0.0.5 is not the answer, withdraw C0001 with claim.supersede(old_id="C0001", reason="shown wrong '
        'by C0002: <what it shows>") (withdrawn; nothing it carried passes to C0002): the part then reopens, '
        'to be limited or answered by a belief that states another value. Else the part stays as it is; '
        '<PARTS_HOW>')),
    'refuted': ('task_part_refuted', (
        "s3 refused (stays open); saved by this call: nothing new. part s3 ('the source address') is not "
        "answered by ['C0001']: its earlier answer 10.0.0.5 came from C0009, which was withdrawn (the address"
        " is the backup server), and the part's check reads no other ip value for it in C0001. When the rows "
        'read show no answer, limit the part: parts={"s3": {"limitation": {"basis": "examined", "reason": '
        '"<what was read and what it held>", "call_ids": [<the calls that read it>]}}}. When they show '
        'another value, record a belief that states it in a plain clause with what the part asks about and '
        'link it. Only when a row you cite ties 10.0.0.5 to what the part asks about itself (a row that ties '
        'it only to another program, account or host does not), record a belief that states that and link it;'
        ' <PARTS_HOW>')),
    'scope': ('task_part_unsupported', (
        "s1 refused (stays open); saved by this call: nothing new. part s1 ('affected on CORP-DC01') is not "
        "answered by ['C0001']: its absence covers fewer hosts than the part asks about (not CORP-DC01). Link"
        ' an absence over those hosts too, or limit the part; <PARTS_HOW>')),
    'several': ('task_part_unsupported', (
        "s3 refused (stays open); saved by this call: nothing new. part s3 ('the source address') is not "
        "answered by ['C0001']: it states 2 ip values (10.0.0.5, 10.0.0.9) and no clause names the part's "
        'words, so which one it asks for is not stated: type the one meant on its belief with '
        'claim.add_indicators(claim_id, [{type, value, side}]) and link it again, record a belief whose '
        "clause states only the value meant beside the part's words and link it, or limit the part; "
        '<PARTS_HOW>')),
    'statement': ('task_part_unsupported', (
        "s1 refused (stays open); saved by this call: nothing new. part s1 ('affected on CORP-DC01') is not "
        "answered by ['C0001']: none of them is a current belief that states something (a gap is no answer). "
        'Link the belief that states the answer, or limit the part; <PARTS_HOW>')),
    'value_needed': ('task_part_unsupported', (
        "s3 refused (stays open); saved by this call: nothing new. part s3 ('the source address') is not "
        "answered by ['C0001']: none of them carries a ip value, which a link answers only through a belief "
        'that states it. Link the belief that does, limit the part, or record the belief that states it '
        "first; when that belief sharpens one of ['C0001'], record it with supersedes=<that id>, which "
        'replaces it when the record keeps its words (a record in other words stands beside it); <PARTS_HOW>')),
    'words': ('task_part_unsupported', (
        "s4 refused (stays open); saved by this call: nothing new. part s4 ('persistence') is not answered by"
        " ['C0001']: none of them carries what the part asks about (persistence) in a statement that is not a"
        ' gap or an absence, nor a path value. Link the belief that does, limit the part, or record the '
        "belief that states it first; when that belief sharpens one of ['C0001'], record it with "
        'supersedes=<that id>, which replaces it when the record keeps its words (a record in other words '
        'stands beside it); <PARTS_HOW>')),
}


@pytest.mark.parametrize("name", sorted(ONE_PART))
def test_a_one_part_refusal_keeps_its_text_and_lists_the_parts_once(name, tmp_path, monkeypatch):
    from core.investigation_tasks import PARTS_HOW, update_task
    case, tid, parts = ONE_PART[name](tmp_path, monkeypatch)
    r = update_task(case, tid, parts=parts)
    gate, error = FROZEN[name]
    assert not r["success"] and r["gate"] == gate
    assert r["error"] == error.replace("<PARTS_HOW>", PARTS_HOW)
    assert list(r)[:3] == ["success", "gate", "error"] and not {"verdicts", "saved", "refused"} & set(r)
    lines, task = r["parts"], _task(case)
    assert sorted(lines) == sorted(rp.summary_lines(task))     # each part once
    status = {p["id"]: p["status"] for p in task["parts"]}
    umbrella = {p["id"] for p in task["parts"] if p.get("kind") == "umbrella"}
    opened = [status[line.split()[0]] == "open" for line in lines if line.split()[0] not in umbrella]
    assert opened == sorted(opened, reverse=True)                # the open parts first
    assert not umbrella or lines[-1].split()[0] in umbrella      # the umbrella, which follows them, last


def test_parts_refused_alike_name_their_ids_with_one_reason(tmp_path):
    from core.investigation_tasks import PARTS_HOW, update_task
    case, tid = _gate_case(tmp_path, ACCESS)
    ids = [_pid(case, "the source address"), _pid(case, "when access was gained")]
    r = update_task(case, tid, parts={i: {"limitation": {"basis": "nonsense", "reason": "the source was not read"}}
                                      for i in ids})
    assert r["gate"] == "task_part_limitation" and "refused" not in r
    assert r["error"] == (f"{ids[0]} refused (stays open); {ids[1]} refused (stays open); saved by this call: nothing "
                          f"new. {ids[0]}, {ids[1]}: limitation basis must be one of source_absent, examined, "
                          "unreadable, out_of_scope, not 'nonsense'")
    assert PARTS_HOW not in r["error"]


def test_parts_refused_for_different_reasons_stand_under_refused_and_the_error_counts_them(tmp_path):
    from core.investigation_tasks import PARTS_HOW, update_task
    case, tid = _gate_case(tmp_path, ACCESS)
    a, b = _pid(case, "the source address"), _pid(case, "when access was gained")
    r = update_task(case, tid, parts={a: {"limitation": {"basis": "nonsense", "reason": "the source was not read"}},
                                      b: "C0001", "the attacker's shoe size": {"claim_ids": ["C0001"]}})
    assert r["gate"] == "task_part_limitation"
    assert ("3 parts were refused as sent and stay as they were, for 3 different reasons: each reason stands under "
            "refused with its parts, and a part sent alone is told its reason in the error") in r["error"] \
        and r["error"].endswith(PARTS_HOW)
    # A group of one part keeps the text it was refused with, its id first;
    # the shape line stands once, at the end of the error.
    groups = {tuple(g["part_ids"]): g["reason"] for g in r["refused"]}
    assert groups[(a,)].startswith(f"{a}: limitation basis must be one of")
    assert groups[(b,)] == f"part {b!r} takes an object, not str. A value written here is not evidence"
    assert not any(PARTS_HOW in x for x in groups.values())
    # Sent alone, the part is told the same reason in the error.
    alone = update_task(case, tid, parts={b: "C0001"})
    assert groups[(b,)] in alone["error"]
    unknown = groups[("the attacker's shoe size",)]
    assert unknown.startswith("unknown part \"the attacker's shoe size\": no part of this task has that id or text")
    assert unknown.endswith("every part is listed under parts") and PARTS_HOW not in unknown


def test_an_unknown_part_is_refused_by_its_gate_with_the_closest_ids(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _hosts_case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    r = update_task(case, tid, parts={"initial activty on CORP-WS01": {"claim_ids": ["C0001"]}})
    assert r["gate"] == "task_part_unknown"
    pid = _pid(case, "initial activity on CORP-WS01")
    assert ("unknown part 'initial activty on CORP-WS01': no part of this task has that id or text; closest: "
            f"{pid} ('initial activity on CORP-WS01')") in r["error"]
    assert "every part is listed under parts" in r["error"] and "persistence on" not in r["error"]


def test_the_links_a_refused_close_stored_are_named_up_to_eight(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _gate_case(tmp_path, ACCESS)
    ids = [_claim(case, f"How the attacker gained access is recorded in the event log export number {i}.") for i in range(12)]
    r = update_task(case, tid, status="answered", related_claim_ids=ids)
    assert r["gate"] == "task_parts_open" and _task(case)["related_claim_ids"] == ids
    assert f"saved by this call: links {', '.join(ids[:8])}, +4 more. " in r["error"] and ids[8] not in r["error"]


def test_the_open_count_names_the_first_lines_also_for_a_part_whose_answer_was_withdrawn(tmp_path):
    """The open parts are named by their place under parts, never by how a
    line ends: the line of an open part an answer was withdrawn from ends
    in its withdrawal note."""
    from core.investigation_tasks import load_tasks, save_tasks, update_task
    case, tid = _gate_case(tmp_path, ACCESS)
    store = load_tasks(case)
    src = next(p for p in store["tasks"][0]["parts"] if p["text"] == "the source address")
    src["refuted"] = [{"value": "10.0.0.5", "from": "C0009", "reason": "the address is the backup server"}]
    save_tasks(case, store)
    r = update_task(case, tid, status="answered", related_claim_ids=[_claim(case, NO_VALUE)])
    opened = [p["id"] for p in _task(case)["parts"] if p["status"] == "open" and p.get("kind") != "umbrella"]
    n = len(opened)
    assert r["gate"] == "task_parts_open" and f"and {n} are open (the first {n} lines under parts; " in r["error"]
    assert sorted(line.split()[0] for line in r["parts"][:n]) == sorted(opened)
    assert any(line.split()[0] == src["id"] and line.endswith("withdrawn: the address is the backup server)")
               for line in r["parts"][:n])


def test_an_umbrella_that_is_the_only_open_part_is_the_first_line(tmp_path):
    """The umbrella's line follows the other open parts, and leads when it
    is the one open part, so "the first line under parts" names it."""
    from core.investigation_tasks import empty_tasks, save_tasks, update_task
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    umbrella = rp._part("p1", "what happened", "narrative", "umbrella")
    value = rp._part("p2", "the source address", "ip", "value")
    value.update(status="limited", limitation={"basis": "source_absent", "reason": "no firewall log was collected"})
    store = empty_tasks("CASE-A")
    store["tasks"] = [{"id": "task-0001", "text": "What happened?", "status": "open", "related_claim_ids": [],
                       "parts": [value, umbrella]}]
    save_tasks(case, store)
    r = update_task(case, "task-0001", status="blocked_missing_evidence")
    assert r["gate"] == "task_parts_open" and "and 1 is open (the first line under parts; " in r["error"]
    assert r["parts"][0].startswith("p1 what happened") and r["parts"][0].endswith(" open")

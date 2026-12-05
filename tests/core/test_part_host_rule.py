"""A part on one host takes only a belief on that host, by one rule for
every way a belief comes to answer a part: the typed test (assign), the
analyst's structural close (update_task) and a supersession (carry). The
host a belief is on is its recorded host (by any name that host owns among
the case's hosts) or a host its statement names; an absence is on the hosts
the absence scope rule gives it. Invented fixtures only (CASE-A, CORP-DC01,
CORP-WS01, HQ-DC01, BR-DC01, WS1, WS10, 10.0.0.x, jane.doe, dates in 2031)."""
from __future__ import annotations

from pathlib import Path

import pytest

from core import request_parts as rp
from core.forensic_citation import host_form_owners, hosts_named, names_host

REQUEST = "What happened on the hosts?"
RDP = "The intrusion on CORP-WS01 began with an RDP logon of jane.doe from 203.0.113.7 at 2031-03-01 16:25:34 UTC."
RUN_KEY = ("A Run key value ExampleUpdate on CORP-WS01 starts "
           "C:\\Users\\jane.doe\\AppData\\Roaming\\ExampleUpdate.exe at each logon.")
NO_HOST = "An outbound RDP session of jane.doe to 10.0.0.9 began at 2031-03-01 16:40:12 UTC."
NO_HOST_ABSENCE = "No attacker activity was found in the Security event log or the service list."


def _node(nid, statement, host="", **kw):
    return {"id": nid, "kind": "claim", "status": "new", "statement": statement, "host": host,
            "confidence": "LIKELY", **kw}


def _task(hosts):
    task = {"text": REQUEST, "status": "open", "related_claim_ids": []}
    rp.ensure_parts(task)
    rp.ensure_standard_parts(task, hosts)
    return task


def _part(task, host, text):
    return next(p for p in task["parts"] if p.get("host") == host and p["text"] == f"{text} on {host}")


def _case(tmp_path: Path, hosts) -> tuple[Path, str]:
    """A case whose links name one machine folder per host, so the request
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


def _claim(case, statement, host="", **kw):
    from core.claim_graph import add_claim
    return add_claim(case, statement, confidence="CONFIRMED", host=host, enforce_validation=False, **kw)["node_id"]


def _stored(case, host, text):
    from core.investigation_tasks import load_tasks
    return _part(load_tasks(case)["tasks"][0], host, text)


def _pid(case, host, text):
    return _stored(case, host, text)["id"]


def _stamp(case, cid, **fields):
    """Fields the record path writes on a node (call_hosts, analyst_call_ids,
    source_finding_call_id), set on a claim made here."""
    from core.claim_graph import load_graph, save_graph
    graph = load_graph(case)
    graph["nodes"][cid].update(fields)
    save_graph(case, graph)


# ── which host a written name names ───────────────────────────────────

def test_a_name_inside_a_longer_name_is_another_name():
    hosts = ["WS1", "WS10", "10.0.0.5"]
    for text in ("WS10 logged on", "CORP-WS1 logged on", "WS1-OLD logged on", "seen on 10.0.0.50"):
        assert not names_host("WS1", text, hosts) and not names_host("10.0.0.5", text, hosts), text
    assert names_host("WS1", "a logon on WS1.", hosts) and names_host("10.0.0.5", "from 10.0.0.5, twice", hosts)
    assert hosts_named("WS10 and 10.0.0.5", hosts) == ["WS10", "10.0.0.5"]


def test_a_short_name_two_hosts_share_names_neither_and_a_whole_label_is_its_hosts():
    sites = ("HQ-DC01", "BR-DC01")
    assert "dc01" not in host_form_owners(sites)
    assert hosts_named("DC01 ran the task", sites) == [] and hosts_named("hq-dc01 ran the task", sites) == ["HQ-DC01"]
    beside = ("CORP-DC01", "DC01")
    assert host_form_owners(beside)["dc01"] == "DC01"
    assert hosts_named("dc01 ran the task", beside) == ["DC01"]
    assert hosts_named("ws01.example.local logged it", ["CORP-WS01", "CORP-DC01"]) == ["CORP-WS01"]


def test_own_assets_short_names_read_the_same_owner_map():
    from core import own_assets as oa
    assert oa._short_names(["CASE-WS01"]) == {"ws01": "CASE-WS01", "casews01": "CASE-WS01"}
    assert oa._short_names(["SITEA-WS01", "SITEB-WS01"]) == {"siteaws01": "SITEA-WS01", "sitebws01": "SITEB-WS01"}
    assert oa._short_names(["CORP-MAIL"]) == {}
    # A short name that is another host's whole label is that host's, so it
    # binds through that label and is no short name of the longer one.
    assert oa._short_names(["CORP-DC01", "DC01"]) == {"corpdc01": "CORP-DC01"}
    assert oa.bind_appositions("DC01 (10.0.0.5) answered.", ["CORP-DC01", "DC01"]) == [("DC01", "10.0.0.5")]


# ── the rule ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("hosts,part_host,node,want", [
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", RDP, "CORP-WS01"), ""),
    (["CORP-DC01", "CORP-WS01"], "CORP-DC01", _node("C1", RDP, "CORP-WS01"), "other"),
    # Recorded under a name the host owns; a name two hosts share is neither's.
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", "A Run key starts tool.exe.", "WS01"), ""),
    (["HQ-DC01", "BR-DC01"], "HQ-DC01", _node("C1", "A Run key starts tool.exe.", "DC01"), "other"),
    (["HQ-DC01", "BR-DC01"], "BR-DC01", _node("C1", "DC01 ran tool.exe at logon.", "BR-DC01"), ""),
    (["HQ-DC01", "BR-DC01"], "HQ-DC01", _node("C1", "DC01 ran tool.exe at logon.", "BR-DC01"), "other"),
    # A stated multi-host belief is on each host it names.
    (["CORP-DC01", "CORP-WS01"], "CORP-DC01",
     _node("C1", "jane.doe moved from CORP-WS01 to CORP-DC01 over RDP at 2031-03-01 17:02 UTC.", "CORP-WS01"), ""),
    # On no host by anything it says: the host's only when it is the one host with parts.
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", NO_HOST), "none"),
    (["CORP-WS01"], "CORP-WS01", _node("C1", NO_HOST), ""),
    (["CORP-DC01", "CORP-WS01"], "CORP-DC01", _node("C1", "CORP-WS01 ran tool.exe at logon."), "other"),
    # An absence: the hosts its sentences name, else its recorded host (by any of its names).
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01",
     _node("C1", "No attacker activity was found on CORP-DC01 or CORP-WS01.", scope="estate"), ""),
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", "No attacker activity was found.", "CORP-DC01"), "scope"),
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", "No attacker activity was found.", "WS01"), ""),
    (["CORP-DC01", "CORP-WS01"], "CORP-WS01", _node("C1", "No logon from CORP-WS01 was found.", "CORP-DC01"), ""),
    (["CORP-DC01", "CORP-WS01"], "CORP-DC01", _node("C1", NO_HOST_ABSENCE), "none"),
    (["CORP-DC01"], "CORP-DC01", _node("C1", NO_HOST_ABSENCE), ""),
])
def test_a_belief_is_on_a_parts_host_by_its_record_or_its_words(hosts, part_host, node, want):
    task = _task(hosts)
    scope, sole = rp.host_scope(task, hosts)
    part = _part(task, part_host, "affected")
    assert rp.host_objection(part, node, scope, sole) == want
    assert rp.on_part_host(part, node, scope, sole) is (want == "")


def test_a_part_with_no_host_takes_any_hosts_belief():
    task = _task([])
    scope, sole = rp.host_scope(task, ["CORP-DC01", "CORP-WS01"])
    assert not sole and all(rp.on_part_host(p, _node("C1", RDP, "CORP-WS01"), scope, sole) for p in task["parts"])


def test_the_one_host_of_a_task_is_read_from_its_parts_not_from_the_known_labels():
    task = _task(["CORP-WS01"])
    scope, sole = rp.host_scope(task, ["CORP-WS01", "NET-CAP"])
    assert sole and scope == ("CORP-WS01", "NET-CAP")
    part = _part(task, "CORP-WS01", "persistence")
    assert rp.on_part_host(part, _node("C1", NO_HOST), scope, sole)
    # It names another known label: not this host's by default.
    assert rp.host_objection(part, _node("C1", "NET-CAP holds an RDP session of jane.doe."), scope, sole) == "other"


# ── the typed test (assign) ───────────────────────────────────────────

def test_assign_gives_a_host_less_belief_to_the_one_host_and_to_neither_of_two():
    said = "Initial attacker activity began at 2031-03-01 16:25:34 UTC with an RDP logon from 203.0.113.7."
    one = _task(["CORP-WS01"])
    done = rp.assign(one, {"C1": _node("C1", said)}, ["C1"], known_hosts=["CORP-WS01"])
    assert [p["text"] for p in one["parts"] if p["id"] in done] == ["initial activity on CORP-WS01"]
    two = _task(["CORP-DC01", "CORP-WS01"])
    assert rp.assign(two, {"C1": _node("C1", said)}, ["C1"], known_hosts=["CORP-DC01", "CORP-WS01"]) == []


def test_assign_reads_a_host_name_whole():
    task = _task(["WS1", "WS10"])
    first = _node("C1", "Initial attacker activity on WS10 began at 2031-03-01 04:12 UTC with an RDP logon.", "WS10")
    done = rp.assign(task, {"C1": first}, ["C1"], known_hosts=["WS1", "WS10"])
    assert [p["text"] for p in task["parts"] if p["id"] in done] == ["initial activity on WS10"]


# ── the analyst's close (update_task) ─────────────────────────────────

def test_another_hosts_belief_is_refused_for_the_part_and_pointed_to_its_own_hosts_open_part(tmp_path):
    from core.investigation_tasks import PARTS_HOW, update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    rdp = _claim(case, RDP, "CORP-WS01")
    dc, ws = _pid(case, "CORP-DC01", "attacker actions"), _pid(case, "CORP-WS01", "attacker actions")
    r = update_task(case, tid, parts={dc: {"claim_ids": [rdp]}})
    assert not r["success"] and r["gate"] == "task_part_host"
    assert f"{rdp} is recorded on CORP-WS01 and does not name CORP-DC01" in r["error"]
    assert "Link a belief from CORP-DC01's evidence, or limit the part" in r["error"]
    assert f"{rdp} may answer {ws} ('attacker actions on CORP-WS01'), which is open" in r["error"]
    assert "host=" not in r["error"] and r["error"].count(PARTS_HOW) == 1
    assert _stored(case, "CORP-DC01", "attacker actions")["status"] == "open"
    # Once its own host's part is answered, the hint is gone: no rebind is invited.
    assert update_task(case, tid, parts={ws: {"claim_ids": [rdp]}})["success"]
    r = update_task(case, tid, parts={dc: {"claim_ids": [rdp]}})
    assert r["gate"] == "task_part_host" and "may answer" not in r["error"]


def test_a_belief_on_no_host_is_told_to_name_the_host_in_a_superseding_record(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    loose = _claim(case, NO_HOST)
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "lateral movement to another host"): {"claim_ids": [loose]}})
    assert not r["success"] and r["gate"] == "task_part_host"
    assert f"{loose} is recorded on no host and does not name CORP-WS01" in r["error"]
    # A claim's route: record_finding's supersedes= names only a standing finding.
    assert (f"If {loose} is about CORP-WS01, record {loose} again naming CORP-WS01 in its statement with "
            f"claim.add_claim and put the new id in its place with claim.supersede(old_id='{loose}', "
            "new_id=<the new id>); replacing it links the new id to this part") in r["error"]
    assert "host=" not in r["error"] and f"supersedes='{loose}'" not in r["error"]
    # The acts the refusal names are accepted, in its order: the supersession links the part.
    from core.claim_graph import load_graph, supersede
    named = _claim(case, NO_HOST.replace("An outbound", "On CORP-WS01 an outbound"))
    assert supersede(case, loose, named)["success"]
    assert _stored(case, "CORP-WS01", "lateral movement to another host")["claim_ids"] == [named]
    assert update_task(case, tid, parts={
        _pid(case, "CORP-WS01", "lateral movement to another host"): {"claim_ids": [named]}})["success"]
    assert load_graph(case)["nodes"][loose]["status"] == "superseded"


def test_the_record_again_takes_the_route_of_the_beliefs_origin(tmp_path):
    """A finding is recorded again through record_finding's supersedes=, a
    claim through claim.supersede, a conclusion through its promotion."""
    from core.investigation_tasks import _record_again, update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    loose = _claim(case, NO_HOST)
    _stamp(case, loose, source_finding_call_id=7)
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "lateral movement to another host"): {"claim_ids": [loose]}})
    assert r["gate"] == "task_part_host"
    assert (f"If {loose} is about CORP-WS01, record {loose} again naming CORP-WS01 in the description, with "
            f"supersedes='{loose}'; replacing it links the new id to this part") in r["error"]
    assert "claim.supersede(" not in r["error"]
    assert _record_again("C0003", {"merged_finding_call_ids": [9]}, "naming CORP-WS01").endswith(
        "with supersedes='C0003'; replacing it links the new id to this part")
    assert _record_again("N0002", {"kind": "conclusion", "basis_ids": ["C0001", "C0004"]}, "naming CORP-WS01") == (
        "promote N0002 again naming CORP-WS01 in its statement with claim.promote_conclusion("
        "basis_ids=C0001,C0004, supersedes='N0002'); replacing it links the new id to this part")


def test_an_absence_on_no_host_answers_no_hosts_gate_in_a_case_of_several_hosts(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    loose = _claim(case, NO_HOST_ABSENCE)
    for host in ("CORP-DC01", "CORP-WS01"):
        r = update_task(case, tid, parts={_pid(case, host, "affected"): {"claim_ids": [loose]}})
        assert not r["success"] and r["gate"] == "task_part_host", r
        assert f"{loose} states an absence that names no host and is recorded on none" in r["error"]
        assert (f"Record {loose} again naming the hosts it holds for (the ones its searches read) in its "
                f"statement with claim.add_claim and put the new id in its place with claim.supersede(old_id="
                f"'{loose}', new_id=<the new id>); replacing it links the new id to this part; or link an "
                f"absence about {host}, or limit the part") in r["error"]
    from core.investigation_tasks import load_tasks
    assert all(p["status"] == "open" for p in load_tasks(case)["tasks"][0]["parts"])
    # "on any host", naming none, is the same absence.
    anywhere = _claim(case, "No attacker activity was found on any host.")
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "affected"): {"claim_ids": [anywhere]}})
    assert not r["success"] and r["gate"] == "task_part_host"


def test_an_absence_that_names_its_hosts_answers_each_gate_and_one_recorded_under_an_alias_its_own(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    both = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01.")
    r = update_task(case, tid, parts={_pid(case, h, "affected"): {"claim_ids": [both]}
                                      for h in ("CORP-DC01", "CORP-WS01")})
    assert r["success"], r
    assert all(_stored(case, h, "affected")["claim_ids"] == [both] for h in ("CORP-DC01", "CORP-WS01"))


def test_an_absence_recorded_under_a_hosts_short_name_answers_that_hosts_gate_only(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    short = _claim(case, "No attacker activity was found in the Security event log.", "WS01")
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "affected"): {"claim_ids": [short]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported" and "fewer hosts" in r["error"]
    assert "(not CORP-DC01)" in r["error"]
    assert update_task(case, tid, parts={_pid(case, "CORP-WS01", "affected"): {"claim_ids": [short]}})["success"]


def test_a_hosts_own_gate_closes_its_parts_and_the_other_hosts_belief_never_answers_one(tmp_path):
    """The call that closes CORP-DC01 by its gate and names CORP-WS01's
    belief for a CORP-DC01 part: the part is limited by the gate, never
    answered by the other host's belief."""
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    rdp = _claim(case, RDP, "CORP-WS01")
    clean = _claim(case, "No attacker activity was found on CORP-DC01.", "CORP-DC01")
    dc = _pid(case, "CORP-DC01", "attacker actions")
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "affected"): {"claim_ids": [clean]},
                                      dc: {"claim_ids": [rdp]}})
    assert not r["success"] and r["gate"] == "task_part_host"
    assert f"{dc} refused as sent, and is limited: examined through another link of this call" in r["error"]
    part = _stored(case, "CORP-DC01", "attacker actions")
    assert part["status"] == "limited" and not part.get("claim_ids")


def test_a_belief_recorded_on_one_host_that_names_another_answers_the_others_part(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    moved = _claim(case, "jane.doe moved from CORP-WS01 to CORP-DC01 over RDP at 2031-03-01 17:02 UTC.", "CORP-WS01")
    assert update_task(case, tid, parts={_pid(case, "CORP-DC01", "attacker actions"): {"claim_ids": [moved]}})["success"]


def test_in_a_one_host_case_a_belief_on_no_host_answers_the_hosts_part(tmp_path):
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-WS01"])
    loose = _claim(case, "A Run key value ExampleUpdate starts ExampleUpdate.exe at each logon.")
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "persistence"): {"claim_ids": [loose]}})
    assert r["success"], r
    part = _stored(case, "CORP-WS01", "persistence")
    assert part["status"] == "answered" and part["claim_ids"] == [loose]


def test_beliefs_refused_for_different_reasons_are_each_named_with_their_own(tmp_path):
    from core.investigation_tasks import PARTS_HOW, update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    rdp = _claim(case, RDP, "CORP-WS01")
    elsewhere = _claim(case, "No RDP logon from outside was found on CORP-WS01.", "CORP-WS01")
    gap = _claim(case, "It could not be determined what ran.", "CORP-DC01")
    gate = _pid(case, "CORP-DC01", "affected")
    r = update_task(case, tid, parts={gate: {"claim_ids": [gap, elsewhere, rdp]}})
    assert not r["success"] and r["gate"] == "task_part_host"      # host before scope before statement
    for reason in (f"{gap} states a gap, which is no answer",
                   f"{elsewhere}'s absence covers fewer hosts than the part asks about (not CORP-DC01)",
                   f"{rdp} is recorded on CORP-WS01 and does not name CORP-DC01"):
        assert reason in r["error"], reason
    assert r["error"].count("or limit the part") == 1 and r["error"].count(PARTS_HOW) == 1
    r = update_task(case, tid, parts={gate: {"claim_ids": [gap, elsewhere]}})
    assert r["gate"] == "task_part_unsupported"
    assert f"{gap} states a gap" in r["error"] and f"{elsewhere}'s absence covers fewer hosts" in r["error"]
    # One class of reason keeps its own sentence.
    r = update_task(case, tid, parts={gate: {"claim_ids": [elsewhere]}})
    assert r["gate"] == "task_part_unsupported" and "its absence covers fewer hosts" in r["error"]
    r = update_task(case, tid, parts={gate: {"claim_ids": [gap]}})
    assert r["gate"] == "task_part_unsupported" and "none of them is a current belief that states something" in r["error"]
    assert _stored(case, "CORP-DC01", "affected")["status"] == "open"


@pytest.mark.parametrize("structural", ["1", "0"])
def test_the_host_is_judged_before_the_typed_refusals_in_both_gate_modes(tmp_path, monkeypatch, structural):
    """A belief of another host that states two addresses is told it is on
    the wrong host, never that it states several values; with one of the
    part's own host that states two beside it, the typed refusal speaks of
    that one and the other's host reason joins it."""
    from core.investigation_tasks import PARTS_HOW, update_task
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    two = "Sessions from CORP-WS02 and CORP-WS03 reached {} over RDP at 2031-03-01 17:02 UTC."
    off = _claim(case, two.format("CORP-WS01"), "CORP-WS01")
    part = _pid(case, "CORP-DC01", "lateral movement to another host")
    r = update_task(case, tid, parts={part: {"claim_ids": [off]}})
    assert not r["success"] and r["gate"] == "task_part_host", r
    assert f"{off} is recorded on CORP-WS01 and does not name CORP-DC01" in r["error"]
    assert "values" not in r["error"].split("; pass parts")[0]
    if structural == "0":
        own = _claim(case, two.format("CORP-DC01"), "CORP-DC01")
        r = update_task(case, tid, parts={part: {"claim_ids": [own, off]}})
        assert not r["success"] and r["gate"] == "task_part_unsupported", r
        assert f"is not answered by ['{own}']: it states 3 host values" in r["error"]
        assert f". {off} is recorded on CORP-WS01 and does not name CORP-DC01; {PARTS_HOW}" in r["error"]
    assert _stored(case, "CORP-DC01", "lateral movement to another host")["status"] == "open"


FIRST = "On CORP-DC01 the first logon of jane.doe from 10.0.0.7 was at 2031-03-01 16:25:34 UTC."


@pytest.mark.parametrize("structural", ["1", "0"])
def test_an_answered_part_named_with_another_hosts_belief_gets_the_host_refusal_and_keeps_its_answer(
        tmp_path, monkeypatch, structural):
    """The host comes before the check of the value an answered part
    prints: another host's belief is told it is on the wrong host, never to
    be restated with this part's value or to withdraw the part's own
    belief. With a belief of the part's own host beside it, the printed
    check speaks of that one and the other's host reason joins it."""
    from core.investigation_tasks import PARTS_HOW, update_task
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    own = _claim(case, FIRST, "CORP-DC01")
    off = _claim(case, "On CORP-WS01 the first logon of jane.doe was at 2031-03-02 10:11:12 UTC.", "CORP-WS01")
    part = _pid(case, "CORP-DC01", "initial activity")
    assert update_task(case, tid, parts={part: {"claim_ids": [own]}})["success"]
    held = {k: _stored(case, "CORP-DC01", "initial activity").get(k) for k in ("status", "value", "claim_ids")}
    assert held["status"] == "answered" and held["value"] and held["claim_ids"] == [own]
    r = update_task(case, tid, parts={part: {"claim_ids": [off]}})
    assert not r["success"] and r["gate"] == "task_part_host", r
    assert f"{off} is recorded on CORP-WS01 and does not name CORP-DC01" in r["error"]
    assert f"Link a belief from CORP-DC01's evidence; else the part stays answered by {own}" in r["error"]
    assert "it prints" not in r["error"] and "withdraw" not in r["error"] and "or limit the part" not in r["error"]
    assert {k: _stored(case, "CORP-DC01", "initial activity").get(k) for k in held} == held
    # Beside a belief of its own host that states no time, the printed check speaks of that one.
    blank = _claim(case, "The Security event log was cleared.", "CORP-DC01")
    r = update_task(case, tid, parts={part: {"claim_ids": [blank, off]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported", r
    assert f"is not answered by ['{blank}']: it prints" in r["error"]
    assert f". {off} is recorded on CORP-WS01 and does not name CORP-DC01; {PARTS_HOW}" in r["error"]
    assert {k: _stored(case, "CORP-DC01", "initial activity").get(k) for k in held} == held


# ── an absence counts where its searches read ─────────────────────────

def test_an_absence_holds_for_a_named_host_only_where_its_cited_searches_read():
    from core.conclusion_door import absence_cover, absence_unread
    hosts = ["CORP-DC01", "CORP-WS01"]
    named = _node("C1", "No outbound connection to CORP-DC01 was found in the firewall log.", "CORP-WS01")
    assert absence_cover(named, hosts) == ["CORP-DC01"]          # no stamp: what it names
    assert absence_cover({**named, "call_hosts": {"7": ["CORP-WS01"]}}, hosts) == []
    assert absence_unread({**named, "call_hosts": {"7": ["CORP-WS01"]}}, hosts) == (["CORP-DC01"], ["CORP-WS01"])
    assert absence_cover({**named, "call_hosts": {"7": ["CORP-WS01", "CORP-DC01"]}}, hosts) == ["CORP-DC01"]
    assert absence_unread({**named, "call_hosts": {"7": ["CORP-DC01"]}}, hosts) == ([], [])
    # A stamp on no host of the list leaves the naming rule.
    assert absence_cover({**named, "call_hosts": {"7": ["CORP-FS01"]}}, hosts) == ["CORP-DC01"]
    # Only the calls the analyst cited, when the node names them: a located call is no search.
    located = {**named, "call_hosts": {"7": ["CORP-WS01"], "9": ["CORP-DC01"]}, "analyst_call_ids": [7]}
    assert absence_cover(located, hosts) == []
    # The recorded host by the same rule, and an absence on no host stays the caller's.
    recorded = _node("C2", NO_HOST_ABSENCE, "CORP-WS01", call_hosts={"8": ["CORP-DC01"]})
    assert absence_cover(recorded, hosts) == [] and absence_unread(recorded, hosts) == (["CORP-WS01"], ["CORP-DC01"])
    assert absence_cover(_node("C3", NO_HOST_ABSENCE, call_hosts={"8": ["CORP-DC01"]}), hosts) is None


def test_an_absence_that_names_a_host_its_searches_did_not_read_answers_neither_gate(tmp_path):
    """Recorded on CORP-WS01 on CORP-WS01's search, naming CORP-DC01: the
    absence is no CORP-DC01 "no", so it never closes CORP-DC01's parts, and
    the refusal says what its searches read; for CORP-WS01's part the
    record again naming the host they read is offered."""
    from core.investigation_tasks import load_tasks, update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    fw = _claim(case, "No outbound connection to CORP-DC01 was found in the firewall log.", "CORP-WS01")
    _stamp(case, fw, call_hosts={"7": ["CORP-WS01"]}, analyst_call_ids=[7], source_finding_call_id=8)
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "affected"): {"claim_ids": [fw]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported", r
    assert f"{fw}'s absence names CORP-DC01, but its searches read CORP-WS01 only. Link an absence from a " \
           "search of CORP-DC01's evidence, or limit the part" in r["error"]
    assert all(p["status"] == "open" for p in load_tasks(case)["tasks"][0]["parts"] if p.get("host") == "CORP-DC01")
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "affected"): {"claim_ids": [fw]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported", r
    assert (f"Record {fw} again naming the hosts its searches read (CORP-WS01) in the description, with "
            f"supersedes='{fw}' and input_call_ids=[7]; replacing it links the new id to this part; or link an "
            "absence from a search of CORP-WS01's evidence") in r["error"]
    # Naming the host on another host's searches: refused for that host, the reads said.
    dc = _claim(case, NO_HOST_ABSENCE.replace("was found in", "was found on CORP-WS01 in"))
    _stamp(case, dc, call_hosts={"2": ["CORP-DC01"], "3": ["CORP-DC01"]}, analyst_call_ids=[2, 3])
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "affected"): {"claim_ids": [dc]}})
    assert not r["success"] and f"{dc}'s absence names CORP-WS01, but its searches read CORP-DC01 only" in r["error"]
    assert _stored(case, "CORP-WS01", "affected")["status"] == "open"
    # An absence on no host whose searches read the other host: no record again is offered for this one.
    loose = _claim(case, NO_HOST_ABSENCE)
    _stamp(case, loose, call_hosts={"2": ["CORP-DC01"]})
    r = update_task(case, tid, parts={_pid(case, "CORP-WS01", "affected"): {"claim_ids": [loose]}})
    assert r["gate"] == "task_part_host"
    assert (f"{loose} states an absence that names no host and is recorded on none, and its searches read "
            "CORP-DC01 only") in r["error"] and "again" not in r["error"].split("; pass parts")[0]
    r = update_task(case, tid, parts={_pid(case, "CORP-DC01", "affected"): {"claim_ids": [loose]}})
    assert (f"Record {loose} again naming the hosts its searches read (CORP-DC01) in its statement with "
            "claim.add_claim") in r["error"]


def test_an_absence_over_the_estate_counts_only_the_hosts_its_searches_read(tmp_path):
    """A yes/no question over every host, on no host itself: an absence
    naming both hosts answers it "no" only when its searches read both."""
    from core.investigation_tasks import load_tasks, reconcile_case_md, update_task
    case = tmp_path / "CASE-B"
    (case / ".atlas").mkdir(parents=True)
    (case / ".atlas" / "evidence_links.json").write_text(
        '{"entries": [{"label": "CORP-DC01", "path": "dc01.E01"}, {"label": "CORP-WS01", "path": "ws01.E01"}]}')
    (case / "CASE.md").write_text("**Case ID:** CASE-B\n\n## Investigation Requests\n- Was any host reached over RDP?\n",
                                  encoding="utf-8")
    reconcile_case_md(case)
    tid = load_tasks(case)["tasks"][0]["id"]
    both = _claim(case, "No RDP logon was found on CORP-DC01 or CORP-WS01.")
    _stamp(case, both, call_hosts={"7": ["CORP-WS01"]})
    r = update_task(case, tid, parts={"p1": {"claim_ids": [both]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported", r
    assert f"{both}'s absence names CORP-DC01, but its searches read CORP-WS01 only" in r["error"]
    _stamp(case, both, call_hosts={"7": ["CORP-WS01"], "8": ["CORP-DC01"]})
    assert update_task(case, tid, parts={"p1": {"claim_ids": [both]}})["success"]


# ── a supersession (carry) ────────────────────────────────────────────

def test_an_absence_that_names_its_hosts_keeps_both_gates_through_a_supersession(tmp_path):
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    both = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01.")
    assert update_task(case, tid, parts={_pid(case, h, "affected"): {"claim_ids": [both]}
                                         for h in ("CORP-DC01", "CORP-WS01")})["success"]
    again = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01 in the incident window: neither "
                         "Security event log holds a logon from outside.")
    assert supersede(case, both, again, reason="sharper")["success"]
    for host in ("CORP-DC01", "CORP-WS01"):
        gate = _stored(case, host, "affected")
        assert gate["status"] == "answered" and gate["claim_ids"] == [again], host


def test_an_absence_on_the_searches_of_both_hosts_keeps_both_gates_through_a_supersession(tmp_path):
    """Named and read on both hosts, both gates hold, and a successor read
    on both keeps them; one whose searches read one host keeps that host's
    gate only."""
    from core.claim_graph import supersede
    from core.investigation_tasks import update_task
    case, tid = _case(tmp_path, ["CORP-DC01", "CORP-WS01"])
    both = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01.")
    _stamp(case, both, call_hosts={"2": ["CORP-DC01"], "4": ["CORP-WS01"]})
    assert update_task(case, tid, parts={_pid(case, h, "affected"): {"claim_ids": [both]}
                                         for h in ("CORP-DC01", "CORP-WS01")})["success"]
    again = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01 in the incident window.")
    _stamp(case, again, call_hosts={"2": ["CORP-DC01"], "4": ["CORP-WS01"]})
    assert supersede(case, both, again, reason="sharper")["success"]
    assert all(_stored(case, h, "affected")["claim_ids"] == [again] for h in ("CORP-DC01", "CORP-WS01"))
    narrow = _claim(case, "No attacker activity was found on CORP-DC01 or CORP-WS01 in the incident window: "
                          "the Security event log holds no logon from outside.")
    _stamp(case, narrow, call_hosts={"2": ["CORP-DC01"]})
    assert supersede(case, again, narrow, reason="sharper")["success"]
    assert _stored(case, "CORP-DC01", "affected")["claim_ids"] == [narrow]
    assert narrow not in (_stored(case, "CORP-WS01", "affected").get("claim_ids") or [])


def test_a_successor_filed_under_another_host_does_not_keep_a_linked_part():
    """The analyst's link of a part of a kind only a read value answers, to
    a belief that states none, holds for a successor that is the same
    finding; not for one recorded on another host that does not name the
    part's. No standard per-host part has such a kind, so the part is
    written by hand."""
    task = _task(["CORP-DC01", "CORP-WS01"])
    part = {"id": "s90", "text": "the source address on CORP-DC01", "type": "ip", "kind": "standard",
            "typed_by": "table", "host": "CORP-DC01", "gate": False, "status": "answered", "claim_ids": ["C1"],
            "value": "", "bound_by": "analyst", "closed_by": "analyst"}
    task["parts"].append(part)
    said = "The RDP session of jane.doe came from an address the Security event log does not show."
    hosts = ["CORP-DC01", "CORP-WS01"]
    same = {"C1": _node("C1", said, "CORP-DC01", status="superseded"), "C2": _node("C2", said, "CORP-DC01")}
    rp.carry(task, "C1", "C2", same, known_hosts=hosts)
    assert part["status"] == "answered" and part["claim_ids"] == ["C2"] and part["bound_by"] == "analyst"
    moved = {"C2": _node("C2", said, "CORP-DC01", status="superseded"), "C3": _node("C3", said, "CORP-WS01")}
    rp.carry(task, "C2", "C3", moved, known_hosts=hosts)
    assert part["status"] == "open" and not part["claim_ids"]


def test_no_host_or_case_name_is_baked_into_the_rule():
    """The executable code of the rule (docstrings and comments left out)
    holds no host, account or address of any case."""
    import ast
    import inspect
    import textwrap

    from core import conclusion_door, forensic_citation, investigation_tasks
    code = ""
    for f in (rp.host_scope, rp.host_facts, rp.host_objection, rp.sibling_part, forensic_citation.host_form_owners,
              forensic_citation.names_host, conclusion_door.absence_cover, conclusion_door.absence_hosts_missing,
              conclusion_door._absence_named, conclusion_door.absence_reads, conclusion_door.absence_unread,
              investigation_tasks._link_objections, investigation_tasks._link_refusal,
              investigation_tasks._record_again):
        fn = ast.parse(textwrap.dedent(inspect.getsource(getattr(f, "__wrapped__", f)))).body[0]
        if ast.get_docstring(fn) is not None:
            fn.body = fn.body[1:]
        code += ast.unparse(fn).lower()
    for token in ("corp-", "ws0", "dc0", "jane", "example", "10.0.", "203.0.", "2031"):
        assert token not in code, token


def test_a_task_of_one_host_refuses_a_belief_its_reads_put_on_another_case_host():
    """A belief on no host by anything it says is the sole host's; one
    whose cited calls read another host of the case is that host's and is
    refused; a stamp of a host outside the scope places it nowhere."""
    task = _task(["CORP-WS01"])
    scope, sole = rp.host_scope(task, ["CORP-WS01", "CORP-DC01"])
    part = _part(task, "CORP-WS01", "persistence")
    assert sole
    assert rp.host_objection(part, _node("C1", NO_HOST), scope, sole) == ""
    read_dc = _node("C2", NO_HOST, call_hosts={"2": ["CORP-DC01"]}, analyst_call_ids=[2])
    assert rp.host_objection(part, read_dc, scope, sole) == "other"
    outside = _node("C3", NO_HOST, call_hosts={"2": ["CORP-FS09"]}, analyst_call_ids=[2])
    assert rp.host_objection(part, outside, scope, sole) == ""

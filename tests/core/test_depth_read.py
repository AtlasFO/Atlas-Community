"""Depth of analysis says how far the evidence was read, never how much of
it was decided (core.evidence_depth): six counts per host and cost tier,
one rule of what carries depth (read, or left on a checked fact), the hold
of a host-wide question on that rule, the texts that state it, and the one
change of a left unit (a leave on the model's judgement gives way to a
whole read). Invented fixtures only (CORP-WS01, CORP-WS02, corp-fw01.pcap,
counts and dates made up)."""
from __future__ import annotations

from pathlib import Path

import pytest

import core.execution_log as elog
import tools.tool_capabilities as TC
from core import contents_index as ci
from core import evidence_depth as D
from core import evidence_disposition as ED
from core import evidence_leave as L
from core import work_order as W
from core.coverage_ledger import load_ledger, save_ledger
from core.evidence_disposition import report_lines
from tests.core.test_contents_index import case  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
HOSTS = {"i1": ("CORP-WS01", "evidence/disk/corp-ws01.raw"), "i2": ("CORP-WS02", "evidence/disk/corp-ws02.raw")}
# A leave on the model's judgement, a class partly read, a leave on a fact.
JUDGED = {"state": "left", "reason_kind": "unlikely_to_help", "reason": "its rows list installer steps only",
          "proof_call_ids": [4], "acknowledged_entities": ["203.0.113.7"]}
PARTLY = {"state": "partial", "files": 40, "reason": "3 of 40 files read", "credited": "3 of 40 files read",
          "file_counts": {"read": 3, "partial": 0, "total": 40}}
FACT = {"state": "left", "reason_kind": "outside_window", "reason": "its data ends before the stated start"}
PCAP = {"id": "p1", "level": "item", "path": "evidence/net/corp-fw01.pcap", "kind": "capture", "host": ""}
# A host-wide question: one part per host, none of a typed value.
WIDE = {"parts": [{"id": "p1", "kind": "umbrella", "type": "narrative", "text": "What happened on the hosts?"},
                  *({"id": f"s{n}", "kind": "standard", "type": "yes_no", "text": "affected", "host": h}
                    for n, h in enumerate(("CORP-WS01", "CORP-WS02"), start=1))]}


def _cls(item: str, label: str, state: str = "read", tier: str = "cheap", files: int = 2, **more) -> dict:
    return {"id": f"{item}#{label}", "level": "class", "item": item, "host": HOSTS[item][0], "label": label,
            "files": files, "tier": tier, "state": state, "reason_kind": "", "reason": "", "proof_call_ids": [],
            **more}


def _save(case, classes: list[dict], *extra: dict) -> dict:
    items = {iid: {"id": iid, "level": "item", "path": path, "kind": "image", "host": host, "state": "partial"}
             for iid, (host, path) in HOSTS.items()}
    items.update({i["id"]: i for i in extra})
    save_ledger(case, {"items": items, "classes": {c["id"]: c for c in classes}, "units": {}})
    return load_ledger(case)


def _mixed(case) -> dict:
    """CORP-WS01 with one class of each kind that holds, a fact leave and a
    hard class; CORP-WS02 read."""
    return _save(case, [
        _cls("i1", "event log", **PARTLY), _cls("i1", "registry hive", **JUDGED), _cls("i1", "shortcut", **FACT),
        _cls("i1", "textual log", state="relevant", tier="medium", files=3),
        _cls("i1", "page file", state="pending", tier="hard", files=1),
        _cls("i2", "event log"), _cls("i2", "registry hive")])


def _depth(**tiers) -> dict:
    out = {}
    for t in D.TIERS:
        n = {**dict.fromkeys(D.HOW, 0), **(tiers.get(t) or {})}
        out[t] = {**n, "held": sum(v for k, v in n.items() if k not in ("read", "fact"))}
    return out


def _ask(case, hosts: tuple[str, ...] = ("CORP-WS01", "CORP-WS02")) -> str:
    """The case's one question with a part per host, every part open."""
    from core import request_parts as rp
    from core.investigation_tasks import load_tasks, reconcile_case_md, save_tasks
    (case / "CASE.md").write_text("## Investigation Requests\n\n- What happened on the hosts?\n", encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] \
        + rp.standard_parts(t["text"], list(hosts))
    save_tasks(case, store)
    return t["id"]


def _answer(case, tid: str, hosts: tuple[str, ...] = ("CORP-WS01", "CORP-WS02")) -> list[str]:
    """Each host's part answered by a belief about that host."""
    from core.claim_graph import add_claim
    from core.investigation_tasks import load_tasks, update_task
    cids = {h: add_claim(case, f"No attacker activity was found on {h}: its event logs show no intrusion.",
                         confidence="LIKELY", host=h)["node_id"] for h in hosts}
    gates = [p for p in load_tasks(case)["tasks"][0]["parts"] if p.get("gate")]
    r = update_task(case, tid, parts={p["id"]: {"claim_ids": [cids[p["host"]]]} for p in gates})
    assert r.get("success"), r
    return list(cids.values())


# ── the classifier and the counts ────────────────────────────────────────

def test_a_unit_is_taken_one_of_six_ways_and_only_a_read_or_a_checked_fact_carries_depth():
    states = {"read": "read", "partial": "partly", "walked": "partly", "swept": "partly", "parsed": "parsed",
              "pending": "open", "relevant": "open"}
    assert {s: D.how({"state": s}) for s in states} == states
    assert L.JUDGED_KINDS == ("unlikely_to_help",)
    for kind in L.KINDS:
        # A class left with its item carries the item's kind: no reason text is read.
        unit = {"state": "left", "reason_kind": kind, "reason": "with its item: stated for the item"}
        assert D.how(unit) == ("judged" if kind in L.JUDGED_KINDS else "fact"), kind
    assert D.how({"state": "left", "reason_kind": ""}) == "fact"            # a code fact stored with no kind
    carried = {w for w in D.HOW for u in ({"state": s} for s in states) if D.how(u) == w and D.reaches(u)}
    assert carried == {"read"} and D.reaches(FACT) and not D.reaches(JUDGED) and not D.reaches(PARTLY)
    assert not D.reaches({"state": "partial", "file_counts": {"read": 39, "partial": 1, "total": 40}})


def test_the_six_counts_per_host_and_tier_sum_to_the_total(case):
    classes = [
        _cls("i1", "event log"), _cls("i1", "browser history", **PARTLY), _cls("i1", "scheduled task", state="parsed"),
        _cls("i1", "registry hive", **JUDGED), _cls("i1", "shortcut", **FACT), _cls("i1", "textual log", state="relevant"),
        _cls("i1", "mail store", state="swept", tier="medium"),
        _cls("i1", "page file", state="pending", tier="hard"), _cls("i1", "crash dump", tier="hard", **JUDGED),
        _cls("i2", "event log"), _cls("i2", "registry hive")]
    depth = D.depth_by_host(case, _save(case, classes, {**PCAP, "state": "partial"}))
    assert depth["CORP-WS01"] == _depth(
        cheap={"read": 1, "partly": 1, "parsed": 1, "judged": 1, "fact": 1, "open": 1},
        medium={"partly": 1}, hard={"judged": 1, "open": 1})
    assert depth["CORP-WS01"]["cheap"]["held"] == 4 and depth["CORP-WS02"] == _depth(cheap={"read": 2})
    assert sum(d[t][k] for d in depth.values() for t in D.TIERS for k in D.HOW) == len(classes) + 1
    # Every tier in one count; the hosts that hold come first.
    assert D.depth_line(depth) == ("CORP-WS01: read 1, partly 2, parsed 1, left 2, fact 1, open 2; "
                                   "corp-fw01.pcap: partly 1; CORP-WS02: read 2")
    # The hold's tiers, the hard tier named apart.
    assert D.depth_line(depth, ["CORP-WS02", "CORP-WS01"], hard_apart=True) == (
        "CORP-WS01: read 1, partly 2, parsed 1, left 1, fact 1, open 1 (hard tier: left 1, open 1); CORP-WS02: read 2")


@pytest.mark.parametrize("unit, how, held", [
    ({"state": "partial", "reason": "a call read 120 of about 900 records"}, "partly", True),
    ({"state": "relevant"}, "open", True),
    (JUDGED, "judged", True),
    ({"state": "read", "reason": "a call read its content"}, "read", False),
    (FACT, "fact", False),
])
def test_an_item_with_no_class_counts_by_its_own_state_as_one_cheap_class(case, unit, how, held):
    depth = D.depth_by_host(case, _save(case, [_cls("i1", "event log"), _cls("i2", "event log")], {**PCAP, **unit}))
    assert depth["corp-fw01.pcap"] == _depth(cheap={how: 1})
    assert D.depth_reached(depth, ["corp-fw01.pcap"]) is not held
    listed = D.not_read(case)
    assert ("corp-fw01.pcap" in listed) is held and all(x.startswith('"corp-fw01.pcap" (cheap, ') for x in
                                                         listed.get("corp-fw01.pcap", []))


def test_the_line_keeps_its_host_limit_and_omits_zero_counts():
    depth = {f"CORP-WS{n:02d}": _depth(cheap={"read": 2}) for n in range(1, 11)}
    depth["CORP-WS10"] = _depth(cheap={"read": 1, "open": 1})
    line = D.depth_line(depth)
    assert line.startswith("CORP-WS10: read 1, open 1; CORP-WS01: read 2; ") and line.endswith("; +2 hosts")
    assert "CORP-WS09" not in line and "partly" not in line and " 0" not in line and "decided" not in line
    # The words of the host list follow the line's language too.
    german = D.depth_line({**depth, "": _depth(cheap={"open": 1})}, words=D.report_words("de"))
    assert german.startswith("CORP-WS10: 1 gelesen, 1 offen; kein Host: 1 offen; ")
    assert german.endswith("; +3 weitere Hosts") and "hosts" not in german and "no host" not in german
    # One host over the limit is counted in the singular.
    assert D.depth_line(depth, limit=9).endswith("; +1 host")
    assert D.depth_line(depth, limit=9, words=D.report_words("de")).endswith("; +1 weiterer Host")


# ── the hold ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("unit, held", [
    ({"state": "read"}, False),
    (FACT, False),
    ({"state": "left", "reason_kind": "empty", "reason": "by code: all its files appear empty"}, False),
    (JUDGED, True),
    (PARTLY, True),
    ({"state": "parsed", "reason": "2 of 2 files parsed into analysis/tasks.csv, no row looked at"}, True),
    ({"state": "relevant"}, True),
    ({**JUDGED, "tier": "hard"}, False),
    ({"state": "pending", "tier": "hard"}, False),
])
def test_the_hold_waits_on_reads_and_checked_facts_never_on_a_leave_by_judgement(case, unit, held):
    led = _save(case, [_cls("i1", "event log"), _cls("i1", "registry hive", **unit), _cls("i2", "event log")])
    assert D.depth_reached(D.depth_by_host(case, led), ["CORP-WS01", "CORP-WS02"]) is not held
    reached, line = D.task_depth(case, WIDE)
    assert reached is not held and line.startswith("CORP-WS01: ") and "decided" not in line
    assert bool(D.task_not_read(case, WIDE)) is held


@pytest.mark.parametrize("failure_class", ["", TC.CANNOT_RUN])
def test_a_class_its_readers_moved_to_hard_leaves_the_hold(case, monkeypatch, failure_class):
    for probe in ("missing_binaries", "missing_modules", "missing_probed"):
        monkeypatch.setattr(TC, probe, lambda: [])
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["ez.srumecmd"], True))
    _save(case, [_cls("i1", "usage database", state="relevant", files=1), _cls("i2", "event log")])
    assert not D.task_depth(case, WIDE)[0]
    # The class's one reader fails on the item, or says the host cannot run it.
    cid = elog.log.record_tool_call(
        "<py>:ez_ez_srumecmd evidence/disk/corp-ws01.raw::Windows/System32/sru/SRUDB.dat", False, False, 0, 1,
        stderr="failed")
    elog.log.annotate_tool_call(cid, mcp_tool="ez_ez_srumecmd", **({"failure_class": failure_class}
                                                                    if failure_class else {}))
    assert D.class_tiers(case)["i1#usage database"] == "hard"
    reached, line = D.task_depth(case, WIDE)
    # (A reader the host cannot run is one reader fewer for every host's class.)
    assert reached and line.startswith("CORP-WS01: hard tier: open 1; CORP-WS02: ")


def test_a_walked_memory_class_holds_and_its_scan_reaches_depth(case, monkeypatch):
    monkeypatch.setenv("ATLAS_MEMORY_BATCH", "0")          # credit from the trace
    led = {"items": {"m": {"id": "m", "path": "evidence/mem/corp-ws01.mem", "kind": "memory", "host": "CORP-WS01",
                           "state": "pending"}}, "units": {}}
    ED.build_disposition(case, led, led, [])
    for c in led["classes"].values():
        c.update(JUDGED if c["label"] == "network endpoints" else
                 {"state": "pending" if c["label"] == "processes" else "read"})
    save_ledger(case, led)
    ran = ["vol -f evidence/mem/corp-ws01.mem windows.pslist", "vol -f evidence/mem/corp-ws01.mem windows.netstat"]
    monkeypatch.setattr(ED, "_successful_calls", lambda c: ran)
    ED.credit_dispositions(case)
    by = {c["label"]: c for c in load_ledger(case)["classes"].values()}
    assert by["processes"]["state"] == "walked" and D.how(by["processes"]) == "partly"
    assert {k: by["network endpoints"][k] for k in JUDGED} == JUDGED        # a walk takes no leave off
    depth = D.depth_by_host(case)
    assert depth["CORP-WS01"]["cheap"]["partly"] == 1 and not D.depth_reached(depth, ["CORP-WS01"])
    assert '"processes" (cheap, walked only, its scan did not run)' in D.not_read(case)["CORP-WS01"]
    ran += ["vol -f evidence/mem/corp-ws01.mem windows.psscan", "vol -f evidence/mem/corp-ws01.mem windows.netscan"]
    ED.credit_dispositions(case)
    by = {c["label"]: c for c in load_ledger(case)["classes"].values()}
    assert by["processes"]["state"] == "read"
    net = by["network endpoints"]                                           # its scan ran: read, the leave off
    assert (net["state"], net["reason_kind"], net["proof_call_ids"], net["acknowledged_entities"]) == ("read", "", [], [])
    assert D.depth_reached(D.depth_by_host(case), ["CORP-WS01"]) and D.not_read(case) == {}


# ── the refusal, the note and the listing ────────────────────────────────

def test_the_refusal_names_the_classes_not_read_and_a_read_lifts_the_hold(case):
    from core.investigation_tasks import load_tasks, update_task
    _mixed(case)
    tid = _ask(case)
    cids = _answer(case, tid)
    assert load_tasks(case)["tasks"][0]["status"] == "partial"             # held live, at every load
    r = update_task(case, tid, status="answered", related_claim_ids=cids)
    err = r["error"]
    assert not r["success"] and r["gate"] == "task_depth_hold"
    assert (f"{D.DEPTH_LABEL}: CORP-WS01: partly 1, left 1, fact 1, open 1 (hard tier: open 1); "
            "CORP-WS02: read 2.") in err
    # Per host, the cheapest tier first; the hard tier and the host that reached depth are not listed.
    assert ('Not read: CORP-WS01: "registry hive" (cheap, 2 files, left on your judgement), '
            '"event log" (cheap, 3 of 40 files read), "textual log" (medium, 3 files, no read). '
            "Read these classes (coverage.ledger_status lists them under classes_not_read)") in err
    assert "page file" not in err and "shortcut" not in err and "CORP-WS02" not in err.split("Not read:")[1]
    # No leave is offered, 'partial' is the close that stands, and nothing is called decided.
    assert "status='partial' is its valid close" in err
    assert err.endswith("Leaving a class on your own judgement does not lift the hold.")
    # What a read has to be is said once: a class read in part stays on the list, so the close would be
    # refused again after one file of it.
    assert ("classes_not_read): depth needs every file of a class read whole; a page, a cut or some of its "
            "files leave it partly read. Once each class is read, the question closes by itself, no second "
            "close is needed. ") in err and err.count("read whole") == 1
    assert not any(w in err for w in ("decided", "leave the label", "unlikely_to_help", "reason_kind", "observation"))
    r = update_task(case, tid, status="partial", related_claim_ids=cids)
    # The note of the accepted close prints the short words under their label.
    assert r["success"] and any("host-wide" in n and f"'partial' is its valid close. {D.DEPTH_LABEL}: CORP-WS01: "
                                "partly 1, left 1, fact 1, open 1" in n and "decided" not in n for n in r["notes"])
    # A leave on judgement of the open class decides it for the finish and lifts nothing.
    led = load_ledger(case)
    led["classes"]["i1#textual log"].update(JUDGED)
    save_ledger(case, led)
    assert not ED.undecided_classes(load_ledger(case))[1:] and load_tasks(case)["tasks"][0]["status"] == "partial"
    # Read, with no task call: the question closes by itself.
    for c in led["classes"].values():
        if c["tier"] != "hard":
            c.update(state="read", reason_kind="", reason="all its files read")
    save_ledger(case, led)
    assert load_tasks(case)["tasks"][0]["status"] == "answered"


def test_the_listing_is_bound_for_display_and_the_ledger_status_lists_every_class(case, monkeypatch):
    import tools.coverage as cov
    _save(case, [_cls("i1", f"class {n:02d}", state="relevant") for n in range(1, 10)]
          + [_cls("i2", "event log", state="relevant", files=1)])
    rows = D.not_read(case)
    assert len(rows["CORP-WS01"]) == 9 and rows["CORP-WS02"] == ['"event log" (cheap, 1 file, no read)']
    line = D.not_read_line(rows, 10_000)
    assert line.count('"class ') == 6 and ', +3 more; CORP-WS02: "event log"' in line
    assert not D.task_depth(case, WIDE)[0]                                 # the bound cuts the text, never the rule
    monkeypatch.setattr(cov, "_ledger_case_dir", lambda: str(case))
    out = getattr(cov.ledger_status, "fn", cov.ledger_status)()
    assert out["classes_not_read"] == rows


def test_with_the_work_order_off_a_held_question_is_named_as_held_and_never_asked_for_answered(case, monkeypatch):
    from tools.reasoning import _task_disposition_for_report
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    _mixed(case)
    tid = _ask(case)
    issue, warning = _task_disposition_for_report(str(case))
    assert warning is None and "still actionable" in issue and "'answered'" in issue      # open parts: asked for
    _answer(case, tid)
    issue, warning = _task_disposition_for_report(str(case))
    assert issue is None                                                    # no close can do this work
    assert warning.startswith("1 host-wide question(s) held for depth: every part is closed, and 'partial' is the "
                              "valid close until the cheap and medium classes of the hosts are read")
    assert (f"state this depth with the answer. {D.DEPTH_LABEL}: {tid} What happened on the hosts? "
            "(CORP-WS01: partly 1, left 1, fact 1, open 1") in warning
    assert "'answered'" not in warning and "decided" not in warning
    # A long depth line is cut at a host's end, never inside a host's counts.
    long = "; ".join(f"CORP-WS{n:02d}: read 12, partly 3, left 2, open 1" for n in range(1, 9))
    monkeypatch.setattr("core.investigation_tasks.depth_hold", lambda _case, _task: (True, long))
    warning = _task_disposition_for_report(str(case))[1]
    assert "(CORP-WS01: read 12, " in warning and "CORP-WS04: read 12, partly 3, left 2, open 1; ...)" in warning
    assert "CORP-WS05" not in warning


# ── a leave on judgement gives way to a whole read ───────────────────────

def _counts(monkeypatch, by_label: dict) -> None:
    monkeypatch.setattr(ci, "read_state_by_class", lambda c, imgs, files=None: {img: by_label for img in imgs})


def test_a_class_left_on_judgement_becomes_read_only_when_read_whole(case, monkeypatch):
    _save(case, [_cls("i1", "registry hive", **JUDGED), _cls("i1", "prefetch", **JUDGED),
                 _cls("i1", "shortcut", **FACT), _cls("i2", "event log")])
    _counts(monkeypatch, {"registry hive": {"total": 2, "read": 2, "partial": 0},
                          "prefetch": {"total": 2, "read": 1, "partial": 1},
                          "shortcut": {"total": 2, "read": 2, "partial": 0}})
    changed = ED.credit_dispositions(case)
    after = load_ledger(case)["classes"]
    hive = after["i1#registry hive"]
    assert hive["id"] in changed and (hive["state"], hive["reason"]) == ("read", "all 2 files read")
    assert (hive["reason_kind"], hive["proof_call_ids"], hive["acknowledged_entities"]) == ("", [], [])
    assert {k: after["i1#prefetch"][k] for k in JUDGED} == JUDGED           # some files read change nothing
    assert {k: after["i1#shortcut"][k] for k in FACT} == FACT               # a checked fact stays
    assert "i1#prefetch" not in changed and "i1#shortcut" not in changed


def test_a_class_left_with_its_item_and_read_whole_takes_the_leave_off_the_item(case, monkeypatch):
    with_item = {**JUDGED, "reason": "with its item: " + JUDGED["reason"], "proof_call_ids": []}
    led = _save(case, [_cls("i1", "registry hive", **with_item), _cls("i1", "prefetch", **with_item),
                       _cls("i1", "event log", **PARTLY), _cls("i2", "event log")])
    led["items"]["i1"].update(JUDGED, scope_parts={"window": "2031-03-10"})
    save_ledger(case, led)
    left_item = "- evidence/disk/corp-ws01.raw (CORP-WS01): "
    assert any(ln.startswith(left_item) for ln in report_lines(case))
    _counts(monkeypatch, {"registry hive": {"total": 2, "read": 2, "partial": 0}})
    ED.credit_dispositions(case)
    after = load_ledger(case)
    assert after["classes"]["i1#registry hive"]["state"] == "read"
    item = after["items"]["i1"]
    assert (item["state"], item["reason"]) == ("partial", "some classes read")
    assert (item["reason_kind"], item["proof_call_ids"], item["acknowledged_entities"]) == ("", [], [])
    # The other class left with it stands on the item's leave as its own.
    other = after["classes"]["i1#prefetch"]
    assert {k: other[k] for k in JUDGED} == JUDGED and other["scope_parts"] == {"window": "2031-03-10"}
    # The report prints no left item over a read class: the left class has its own line.
    lines = report_lines(case)
    assert not any(ln.startswith(left_item) for ln in lines)
    assert any(ln.startswith("- evidence/disk/corp-ws01.raw: prefetch (2): ") and JUDGED["reason"] in ln for ln in lines)


def test_an_item_whose_classes_are_all_read_or_left_is_read_once_one_left_with_it_is_read(case, monkeypatch):
    with_item = {**JUDGED, "reason": "with its item: " + JUDGED["reason"], "proof_call_ids": []}
    led = _save(case, [_cls("i1", "registry hive", **with_item), _cls("i1", "prefetch", **with_item),
                       _cls("i2", "event log")])
    led["items"]["i1"].update(JUDGED)
    save_ledger(case, led)
    _counts(monkeypatch, {"registry hive": {"total": 2, "read": 2, "partial": 0}})
    ED.credit_dispositions(case)
    item = load_ledger(case)["items"]["i1"]
    assert (item["state"], item["reason"], item["reason_kind"]) == ("read", "every class read or left", "")


def test_an_item_with_no_class_left_on_judgement_gives_way_to_a_whole_read_only(case):
    page = {"call_id": 7, "scanned": True, "done": 120, "total": 900}
    _save(case, [_cls("i1", "event log"), _cls("i2", "event log")], {**PCAP, **JUDGED, "read_by": page})
    ED.credit_dispositions(case)
    assert {k: load_ledger(case)["items"]["p1"][k] for k in JUDGED} == JUDGED   # a page of it: the leave stands
    _save(case, [_cls("i1", "event log"), _cls("i2", "event log")], {**PCAP, **JUDGED, "read_by": {"call_id": 7}})
    assert "p1" in ED.credit_dispositions(case)
    item = load_ledger(case)["items"]["p1"]
    assert (item["state"], item["reason"], item["reason_kind"]) == ("read", "a call read its content", "")
    assert item["proof_call_ids"] == [7] and item["acknowledged_entities"] == [] and item["read_from"] == "relevant"
    _save(case, [_cls("i1", "event log"), _cls("i2", "event log")], {**PCAP, **FACT, "read_by": {"call_id": 7}})
    ED.credit_dispositions(case)
    assert load_ledger(case)["items"]["p1"]["state"] == "left"              # a checked fact stays


def test_a_partial_class_carries_its_counts_as_numbers(case, monkeypatch):
    _save(case, [_cls("i1", "event log", state="relevant", files=40), _cls("i2", "registry hive")])
    _counts(monkeypatch, {"event log": {"total": 40, "read": 3, "partial": 2}})
    ED.credit_dispositions(case)
    c = load_ledger(case)["classes"]["i1#event log"]
    assert c["file_counts"] == {"read": 3, "partial": 2, "total": 40} and c["credited"] == "3 of 40 files read, 2 partly"
    assert D.how_text(c) == "3 of 40 files read, 2 partly"
    assert D.not_read(case)["CORP-WS01"] == ['"event log" (cheap, 3 of 40 files read, 2 partly)']
    # A ledger written before the counts were stored gains them at the next credit.
    led = load_ledger(case)
    del led["classes"]["i1#event log"]["file_counts"]
    save_ledger(case, led)
    assert "i1#event log" in ED.credit_dispositions(case)
    assert load_ledger(case)["classes"]["i1#event log"]["file_counts"]["total"] == 40
    assert "i1#event log" not in ED.credit_dispositions(case)               # unchanged counts change nothing


# ── the texts that state the depth ───────────────────────────────────────

def test_the_report_states_the_depth_in_its_language(case):
    from core.report_i18n import t
    _mixed(case)
    en, de = report_lines(case), report_lines(case, "de")
    assert ("- CORP-WS01: cheap: 1 partly read, 1 left on the model's judgement, 1 left on a checked fact; "
            "medium: 1 open; hard: 1 open") in en and "- CORP-WS02: cheap: 2 read" in en
    assert ("- CORP-WS01: günstig: 1 teilweise gelesen, 1 nach Einschätzung des Modells zurückgelassen, "
            "1 nach geprüfter Tatsache zurückgelassen; mittel: 1 offen; aufwendig: 1 offen") in de
    for lines, title, stale in ((en, "### Depth of analysis per host", "decided"),
                                (de, "### Analysetiefe je Host", "entschieden")):
        section = "\n".join(lines[lines.index(title):])
        assert stale not in section and "/" not in section.split("\n- ", 1)[1]
    # The answer of a host-wide question: the hold's tiers, the hard tier named apart.
    assert D.task_depth(case, WIDE, D.report_words("en"))[1] == (
        "CORP-WS01: 1 partly read, 1 left on the model's judgement, 1 left on a checked fact, 1 open "
        "(hard tier: 1 open); CORP-WS02: 2 read")
    assert D.task_depth(case, WIDE, D.report_words("de"))[1] == (
        "CORP-WS01: 1 teilweise gelesen, 1 nach Einschätzung des Modells zurückgelassen, "
        "1 nach geprüfter Tatsache zurückgelassen, 1 offen (aufwendige Stufe: 1 offen); CORP-WS02: 2 gelesen")
    # The label names what the line prints: the hold's tiers, the hard tier apart.
    assert t("answer_depth", "en") == "Depth of analysis per host (cheap and medium tiers, the hard tier apart)"
    assert t("answer_depth", "de") == "Analysetiefe je Host (günstige und mittlere Stufe, die aufwendige Stufe gesondert)"
    assert "entschieden" not in t("answer_depth", "de") and "decided" not in t("ed_depth_lead", "en")
    # The lead names every kind of checked fact, the one whose ground is that no reader parses the content too.
    assert "unreadable, content no reader parses, empty, no reader of its format)" in t("ed_depth_lead", "en")
    assert "nicht lesbar, Inhalt, den kein Parser liest, leer, kein Leser für das Format)" in t("ed_depth_lead", "de")
    # Open is said in the words of the list of classes a person must decide, so the two read as one set.
    assert "or open (neither read nor ruled out)." in t("ed_depth_lead", "en") and "neither read nor ruled out" in \
        t("ed_undecided_lead", "en")
    assert "oder offen (weder gelesen noch mit Grund ausgeschlossen)." in t("ed_depth_lead", "de")


def test_the_answer_of_a_held_question_prints_the_depth_in_the_report_language(case):
    from core.report_assemble import _answers_section
    _mixed(case)
    _answer(case, _ask(case))
    text = "\n".join(_answers_section(case, [], "de", compose=False))
    assert ("*Analysetiefe je Host (günstige und mittlere Stufe, die aufwendige Stufe gesondert): "
            "CORP-WS01: 1 teilweise gelesen, "
            "1 nach Einschätzung des Modells zurückgelassen") in text
    assert "(aufwendige Stufe: 1 offen); CORP-WS02: 2 gelesen*" in text and "entschieden/gesamt" not in text


def test_the_block_line_counts_how_far_in_short_words(case):
    _mixed(case)
    line = W.class_count_line({"classes": W.open_classes(str(case))}, str(case))
    assert line.endswith(f"lists them. {D.DEPTH_LABEL}: CORP-WS01: partly 1, left 1, fact 1, open 2; CORP-WS02: read 2.")
    assert "decided" not in line and "/" not in line.split("lists them.")[1]


def test_the_coverage_tab_counts_depth_by_the_core_verdict(case):
    from dashboard import read_models
    _mixed(case)
    read_models._coverage_cache.clear()
    read_models._extracted_cache.clear()
    data = read_models.coverage(str(case))
    rows = {c["label"]: c["reached"] for it in data["items"] if it["host"] == "CORP-WS01" for c in it["classes"]}
    assert rows == {"event log": False, "registry hive": False, "shortcut": True, "textual log": False,
                    "page file": False}
    assert all(c["reached"] for it in data["items"] if it["host"] == "CORP-WS02" for c in it["classes"])
    # The page counts the row's verdict and holds no rule of its own.
    page = (ROOT / "dashboard" / "coverage.html").read_text(encoding="utf-8")
    assert "if (c.reached) tiers[c.tier][0] += 1;" in page and "c.state !== 'parsed') tiers" not in page
    words = (ROOT / "dashboard" / "assets" / "i18n.js").read_text(encoding="utf-8")
    assert "'cov.depth': 'depth (read or left on a checked fact / total)'," in words
    assert "'cov.depth': 'Tiefe (gelesen oder nach geprüfter Tatsache zurückgelassen / gesamt)'," in words
    assert "decided/total" not in words and "entschieden/gesamt" not in words


def test_each_class_not_read_names_its_files_not_read_whole_as_a_reader_takes_them(case, monkeypatch):
    from core.investigation_tasks import update_task
    _mixed(case)
    import json
    left = [f"{HOSTS['i1'][1]}::Windows/System32/winevt/Logs/log{n:02d}.evtx" for n in range(1, 4)]
    # A path holding the row's own separators: a comma, a semicolon, brackets.
    x86 = f"{HOSTS['i1'][1]}::Program Files (x86)/Example; Tools/setup, final.log"
    _counts(monkeypatch, {"event log": {"total": 40, "read": 3, "partial": 1, "not_read": left[1:],
                                        "partly_read": left[:1]},
                          "registry hive": {"total": 2, "read": 0, "partial": 0, "not_read": [x86, left[1]]}})
    rows = D.not_read(case)["CORP-WS01"]
    # Three named, the rest counted (total less read), each quoted whole; the files no read opened come
    # before a file read in part; a class the counts hold no file of names none.
    q = {f: json.dumps(f) for f in [*left, x86]}
    assert rows[0] == f'"registry hive" (cheap, 2 files, left on your judgement; to read: {q[x86]}, {q[left[1]]})'
    assert rows[1] == f'"event log" (cheap, 3 of 40 files read; to read: {q[left[1]]}, {q[left[2]]}, {q[left[0]]}, +34 more)'
    assert rows[2] == '"textual log" (medium, 3 files, no read)'
    # A reader of the row takes the path back whole, separators and all.
    after = rows[0].split("; to read: ", 1)[1]
    assert json.JSONDecoder().raw_decode(after)[0] == x86
    assert D.not_read(case, named=1)["CORP-WS01"][1] == f'"event log" (cheap, 3 of 40 files read; to read: {q[left[1]]}, +36 more)'
    # The refusal names the first file of each, so its next call can be the read.
    tid = _ask(case)
    err = update_task(case, tid, status="answered", related_claim_ids=_answer(case, tid))["error"]
    assert f'"event log" (cheap, 3 of 40 files read; to read: {q[left[1]]}, +36 more)' in err and left[2] not in err


def test_the_counts_keep_the_first_files_not_read_whole_of_a_class(case):
    rels = [f"evidence/kape/C/Windows/Prefetch/APP{n}.EXE-0000000{n}.pf" for n in range(1, 6)]
    counts = ci.read_state_by_class(case, [], {"evidence/kape": {"prefetch": rels}})["evidence/kape"]["prefetch"]
    assert counts["total"] == 5 and counts["read"] == 0 and counts["not_read"] == rels[:ci.NOT_READ_NAMED]
    # A file read in part is kept apart from the files no read opened, whatever their table order.
    acc: dict = {}
    for state, rel in (("partial", rels[0]), ("", rels[1]), ("read", rels[2]), ("", rels[3])):
        ci._tally(acc, "prefetch", state, None, "", "", rel)
    assert (acc["prefetch"]["not_read"], acc["prefetch"]["partly_read"]) == ([rels[1], rels[3]], [rels[0]])


def test_the_credit_saves_the_ledger_under_the_store_lock(case, monkeypatch):
    import core.coverage_ledger as cl
    from core.store_lock import STORE_LOCK
    _save(case, [_cls("i1", "registry hive", **JUDGED), _cls("i2", "event log")])
    _counts(monkeypatch, {"registry hive": {"total": 2, "read": 2, "partial": 0}})
    held, save = [], cl.save_ledger
    monkeypatch.setattr(cl, "save_ledger", lambda c, led: (held.append(STORE_LOCK._is_owned()), save(c, led))[1])
    # Its load and its save under one hold: a mark another thread writes between them is never lost.
    assert ED.credit_dispositions(case) and held and all(held)


# Long invented paths: a row with its file is about 200 characters.
DEEP = "Users/jane.doe/AppData/Local/Packages/Example.App_8wekyb3d8bbwe/LocalState/Cache/Profiles/Default"


def test_the_listing_fits_what_a_result_shows_whole_and_counts_the_rest(case, monkeypatch):
    import json
    import re

    import agent.toolbox as tb
    import tools.coverage as cov
    from core.investigation_tasks import update_task
    hosts = tuple(f"CORP-WS{n:02d}" for n in range(1, 9))
    labels = [f"class {n:02d}" for n in range(1, 7)]
    items = {f"i{n}": {"id": f"i{n}", "level": "item", "path": f"evidence/disk/{h.lower()}.raw", "kind": "image",
                       "host": h, "state": "partial"} for n, h in enumerate(hosts, start=1)}
    classes = {f"{i}#{lab}": {"id": f"{i}#{lab}", "level": "class", "item": i, "host": it["host"], "label": lab,
                              "files": 4, "tier": "cheap", "state": "relevant", "reason_kind": "", "reason": "",
                              "proof_call_ids": []} for i, it in items.items() for lab in labels}
    save_ledger(case, {"items": items, "classes": classes, "units": {}})
    monkeypatch.setattr(ci, "read_state_by_class", lambda c, imgs, files=None: {
        img: {lab: {"total": 4, "read": 0, "partial": 0, "not_read": [f"{img}::{DEEP}/{lab}-{k}.dat" for k in range(3)]}
              for lab in labels} for img in imgs})
    monkeypatch.setattr(tb, "tool_output_limit", lambda: 8000)
    tid = _ask(case, hosts)
    reply = update_task(case, tid, status="answered", related_claim_ids=_answer(case, tid, hosts))
    err = reply["error"]
    assert reply["gate"] == "task_depth_hold"
    # The model is shown the whole refusal, as the toolbox renders and cuts a result: its last sentence too.
    shown = tb._truncate(json.dumps(reply, indent=2, default=str, ensure_ascii=False), 8000)
    assert json.dumps(err, ensure_ascii=False) in shown
    assert err.endswith("Leaving a class on your own judgement does not lift the hold.")
    # The rows shown, the rest of a cut host and the hosts counted are every class not read.
    listing = err.split("Not read: ", 1)[1].split(". Read these classes", 1)[0]
    named = len(re.findall(r'"class \d\d" \(', listing))
    more = sum(int(n) for n in re.findall(r", \+(\d+) more(?=;|$)", listing))
    rest = re.search(r"\+(\d+) hosts? \((\d+) class", listing)
    assert named and rest and named + more + int(rest[2]) == 48 and listing.startswith("CORP-WS01: ")
    # The ledger status: the same room, one file of each where three do not fit, the rest counted.
    monkeypatch.setattr(cov, "_ledger_case_dir", lambda: str(case))
    out = getattr(cov.ledger_status, "fn", cov.ledger_status)()
    field = out["classes_not_read"]
    assert len(json.dumps(field, indent=2, ensure_ascii=False)) <= D.text_room()
    assert all(r.count(DEEP) == 1 for rows in field.values() for r in rows if not r.startswith("+"))
    counted = sum(int(r[1:].split()[0]) if r.startswith("+") else 1 for rows in field.values() for r in rows)
    m = re.match(r"\+(\d+) hosts? \((\d+) classes\)", out.get("classes_not_read_rest") or "+0 hosts (0 classes)")
    assert counted + int(m[2]) == 48
    # With room for every row, three files of each.
    monkeypatch.setattr(tb, "tool_output_limit", lambda: 400_000)
    out = getattr(cov.ledger_status, "fn", cov.ledger_status)()
    assert out["classes_not_read"] == D.not_read(case) and "classes_not_read_rest" not in out
    assert all(r.count(DEEP) == 3 for rows in out["classes_not_read"].values() for r in rows)

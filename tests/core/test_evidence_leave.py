"""Evidence disposition: the leave checks. Invented fixtures only
(CORP-WS01..03, jane.doe, john.roe, svc_kit.exe, dates in 2031)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from core.claim_graph import add_claim, set_claim_indicators
from core.coverage_ledger import build_coverage_ledger, load_ledger
from core import evidence_leave as L
from tests.core.test_contents_index import _build, _image, _links, _plan, case  # noqa: F401

T_OLD = "1924560000"        # 2030-12-27 in the bodyfile's epoch seconds
T_NEW = "1931000000"        # 2031-03-12


def _b(path, inode, t, size=4096, mode="r/rrwxrwxrwx"):
    return f"0|/{path}|{inode}|{mode}|0|0|{size}|{t}|{t}|{t}|{t}"


def _case(case, monkeypatch, ws03=None):
    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-WS02", "evidence/disk/corp-ws02.raw"),
                  ("CORP-WS03", "evidence/disk/corp-ws03.raw")])
    _plan(case, [_image(case, n) for n in ("corp-ws01.raw", "corp-ws02.raw", "corp-ws03.raw")])
    std = [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_NEW, 70000)]
    _build(case, monkeypatch, {
        "corp-ws01.raw": std + [_b("Users/jane.doe/a.txt", "210-128-1", T_NEW)],
        "corp-ws02.raw": std + [_b("Users/jane.doe/b.txt", "211-128-1", T_NEW),
                                _b("Users/Public/x.txt", "212-128-1", T_NEW)],
        "corp-ws03.raw": ws03 or [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_OLD, 70000),
                                  _b("Users/john.roe/c.txt", "213-128-1", T_OLD)]})
    c = add_claim(case, "The attacker reached CORP-WS01 at 2031-03-10 14:00:00.", confidence="LIKELY",
                  host="CORP-WS01", enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": "host", "value": "CORP-WS01", "side": "victim",
                                    "attacker_from": "2031-03-10 14:00:00"}])
    return build_coverage_ledger(case)


def _item(led, name):
    return next(i["path"] for i in led["items"].values() if i["path"].endswith(name))


def test_outside_window_is_one_sided(case, monkeypatch):
    led = _case(case, monkeypatch)
    ok = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "outside_window", "its data ends before the stated start of the incident")
    assert ok["ok"], ok
    no = L.check_leave(case, led, _item(led, "corp-ws02.raw"), "outside_window", "a stated reason of enough length for the writer")
    assert not no["ok"] and "after the window" in no["error"]
    mem = {"id": "m", "path": "evidence/mem/corp-ws03.mem", "kind": "memory", "host": "CORP-WS03"}
    led["items"]["m"] = mem
    assert "never outside" in L.check_leave(case, led, "m", "outside_window", "a stated reason of enough length for the writer")["error"]


def test_other_scope_needs_an_unnamed_host_sharing_no_account(case, monkeypatch):
    led = _case(case, monkeypatch)
    assert L.check_leave(case, led, _item(led, "corp-ws03.raw"), "other_scope", "its host is not among the hosts in scope")["ok"]
    shared = L.check_leave(case, led, _item(led, "corp-ws02.raw"), "other_scope", "a stated reason of enough length for the writer")
    assert not shared["ok"] and "jane.doe" in shared["error"]
    named = L.check_leave(case, led, _item(led, "corp-ws01.raw"), "other_scope", "a stated reason of enough length for the writer")
    assert not named["ok"] and "named by a current finding" in named["error"]


def test_a_leave_is_refused_while_the_sweep_finds_an_attacker_entity(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=[_b("Users/john.roe/svc_kit.exe", "300-128-1", T_OLD)])
    c = add_claim(case, "svc_kit.exe is the attacker's tool.", confidence="LIKELY", host="CORP-WS01",
                  enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": "file", "value": "svc_kit.exe", "side": "attacker"}])
    r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "outside_window", "its data is older than the stated start of the incident")
    assert not r["ok"] and "svc_kit.exe in evidence/disk/corp-ws03.raw::Users/john.roe/svc_kit.exe" in r["error"]


def test_unreadable_needs_reader_failures_or_no_reader(case, monkeypatch):
    led = _case(case, monkeypatch)
    with patch.object(L, "readers_for", lambda fmt: ["tsk.tsk_fls"]):
        r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "unreadable", "its filesystem does not open with any reader", ["1", "2"])
        assert not r["ok"] and "two failed calls" in r["error"]
    with patch.object(L, "readers_for", lambda fmt: []), patch.object(L, "unit_readers", lambda *a, **k: ([], True)):
        # An image is opened by Atlas's own readers: "no reader" never holds for it.
        no = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "unreadable", "no installed reader declares its format at all")
        assert not no["ok"] and "tools that open it" in no["error"]
        cid = next(c["id"] for c in led["classes"].values() if c["item"] == next(
            i["id"] for i in led["items"].values() if i["path"].endswith("corp-ws03.raw")))
        # A known format no reader declares is code's fact (no_reader): a
        # model's unreadable leave of it is refused and told so; the code
        # leave takes it.
        no_model = L.check_leave(case, led, cid, "unreadable", "no installed reader takes its format at all")
        assert not no_model["ok"] and "no_reader" in no_model["error"]
        assert L.check_leave(case, led, cid, "unreadable", "no installed reader takes its format at all",
                             by_code=True)["ok"]
        assert L.check_leave(case, led, _item(led, "corp-ws03.raw"), "unrelated_content", "no registered reader parses any of its classes")["ok"]
        led["items"]["m"] = {"id": "m", "path": "evidence/mem/x.mem", "kind": "memory", "host": "CORP-WS03"}
        assert "no content classes" in L.check_leave(case, led, "m", "unrelated_content", "a stated reason of enough length for the writer")["error"]
    with patch.object(L, "readers_for", lambda fmt: ["ez.evtxecmd"]):
        r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "unrelated_content", "a stated reason of enough length for the writer")
        assert not r["ok"] and "registered readers parse" in r["error"]


def test_a_class_of_a_container_the_7z_extractor_declares_is_never_unrelated(case, monkeypatch):
    """A class of cabinet files has a declared reader on the real registry
    (the 7-Zip extractor declares the containers it unpacks), so the leaves
    that rest on "no reader" are refused for it and the reader is named; a
    class of an extension no reader declares still passes that check."""
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    cls = next(c for c in led["classes"].values() if c["item"] == ws03["id"])
    cls["names"] = ["update-001.cab", "update-002.cab"]
    assert L.unit_readers(case, "class", cls, ws03) == (["archive.extract_7z"], True)
    r = L.check_leave(case, led, cls["id"], "unrelated_content", "the cabinets are vendor update packages")
    assert not r["ok"] and f"registered readers parse its classes ({cls['label']})" in r["error"]
    r = L.check_leave(case, led, cls["id"], "unreadable", "the readers that take its format cannot read it")
    assert not r["ok"] and "archive.extract_7z" in r["error"]
    cls["names"] = ["state-001.zzq", "state-002.zzq"]
    assert L.unit_readers(case, "class", cls, ws03) == ([], False)
    assert L.check_leave(case, led, cls["id"], "unrelated_content", "the files are an application's own state")["ok"]


def test_closed_kinds_and_the_item_leaves_its_classes(case, monkeypatch):
    led = _case(case, monkeypatch)
    assert "one of outside_window" in L.check_leave(case, led, _item(led, "corp-ws03.raw"), "questions_answered",
                                                     "done")["error"]
    with patch.object(L, "_named_hosts", lambda c: set()):
        r = L.set_disposition(case, _item(led, "corp-ws03.raw"), "left", "outside_window", "its data ends before the stated start of the incident")
    assert r["success"], r
    after = load_ledger(case)
    item = next(i for i in after["items"].values() if i["path"].endswith("corp-ws03.raw"))
    assert item["state"] == "left" and item["reason_kind"] == "outside_window" and item["scope_fingerprint"]
    assert all(c["state"] == "left" for c in after["classes"].values() if c["item"] == item["id"])
    bad = L.set_disposition(case, _item(led, "corp-ws02.raw"), "left", "outside_window", "a stated reason of enough length for the writer")
    assert bad["success"] is False and bad["gate"] == "evidence_leave"


def test_duplicate_of_needs_equal_content(case, monkeypatch):
    led = _case(case, monkeypatch)
    r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "duplicate_of", "a byte-for-byte copy of the other image", [_item(led, "corp-ws02.raw")])
    assert not r["ok"] and "differ" in r["error"]
    from core.hash_index import _save
    _save(str(case), {"ab" * 32: [{"path": _item(led, "corp-ws03.raw"), "source": "evidence"},
                                  {"path": _item(led, "corp-ws02.raw"), "source": "evidence"}]})
    assert L.check_leave(case, led, _item(led, "corp-ws03.raw"), "duplicate_of", "a byte-for-byte copy of the other image",
                         [_item(led, "corp-ws02.raw")])["ok"]


# ── triage as work items ─────────────────────────────────────────

def test_a_triage_reply_is_recorded_as_work_items_and_dispositions(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    led = _case(case, monkeypatch)
    ws01 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws01.raw"))
    cls = [c for c in led["classes"].values() if c["item"] == ws01["id"] and c["state"] == "pending"]
    assert len(cls) >= 2
    first, rest = cls[0], cls[1:]
    reply = TR.parse_triage("Here:\n" + __import__("json").dumps({"decisions": [
        {"decision": "read_now", "classes": [first["label"]], "reason": "logons"},
        {"decision": "left", "classes": [c["label"].upper() for c in rest], "kind": "outside_window",
         "reason": "old"}]}))
    out = TR.apply_triage(elog.log, case, led, ws01, reply)
    items = [i for i in elog.log.work_items() if i["origin"] == "triage"]
    assert len(items) == 2 and all(i["status"] == "due" for i in items)   # one read item, one after the rest
    items.sort(key=lambda i: bool(i["source_ref"].get("after")))
    assert set(items[0]["source_ref"]["classes"]) == {first["id"]}
    # the classes whose leave did not hold are read last, never left untouched
    assert set(items[1]["source_ref"]["classes"]) == {c["id"] for c in rest}
    from core import frontier_queue as Q
    elog.log.add_work_item("coverage", [], "", {"host": "CORP-WS09"}, "w", status="due", source_ref={},
                           extra_key="coverage:t")
    assert Q.due_items(elog.log)[-1]["call_id"] == items[1]["call_id"]
    after = load_ledger(case)
    assert after["classes"][first["id"]]["state"] == "relevant"
    assert len(out["refused"]) == len(rest)
    # a leave that does not hold after the send-back keeps its class pending,
    # with the refusal as its triage record (disclosed as pending)
    assert all(after["classes"][c["id"]]["state"] == "pending" and after["classes"][c["id"]]["triage_refused"]
               for c in rest)
    assert ws01["id"] in TR.triaged_items(elog.log, after)
    from core.evidence_disposition import report_lines
    assert sum("its leave did not hold" in ln for ln in report_lines(case)) == len(rest)


def test_sync_closes_an_item_only_when_its_classes_are_settled(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    TR.apply_triage(elog.log, case, led, ws03, {"item": {}, "decisions": []})
    assert TR.sync_triage(elog.log, case) == []                     # still to be read
    with patch.object(L, "_named_hosts", lambda c: set()):
        assert L.set_disposition(case, ws03["path"], "left", "other_scope", "its host is in no finding and shares no account with one")["success"]
    changed = TR.sync_triage(elog.log, case)
    assert changed and all(i["status"] == "dismissed" for i in elog.log.work_items() if i["origin"] == "triage")


def test_a_triage_item_never_merges_into_a_closed_read(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    plan = elog.log.add_work_item("plan", ["task-0001"], "", {"host": "CORP-WS03", "path": ws03["path"]}, "p")
    plan["status"] = "failed"
    first = TR.reopen_item(elog.log, case, ws03, None, "triage: reopened")
    assert first["call_id"] != plan["call_id"] and first["status"] == "due" and plan["status"] == "failed"
    first["status"] = "dismissed"
    second = TR.reopen_item(elog.log, case, ws03, None, "triage: reopened again")
    assert second["call_id"] not in (first["call_id"], plan["call_id"]) and first["status"] == "dismissed"


def test_triage_pending_asks_once_per_pending_item(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    _case(case, monkeypatch)
    asked = []

    def ask(system, user, _tool_name=""):
        asked.append(user.split("\n", 1)[0])
        return {"conclusion": "{\"item\": {}, \"classes\": {}}"}
    done = TR.triage_pending(elog.log, case, ask=ask)
    led = load_ledger(case)
    assert len(asked) == len(led["items"]) == len(done) and all(a.startswith("ITEM ID ") for a in asked)
    assert "SURVEY:" in TR.triage_message(case, led, next(iter(led["items"].values())), "s")
    assert "Windows" not in TR.TRIAGE_SYS and "evtx" not in TR.TRIAGE_SYS.lower()


# ── reopen ───────────────────────────────────────────────────────

def _left_ws03(case, monkeypatch, ws03):
    import core.execution_log as elog
    from core import evidence_triage as TR
    led = _case(case, monkeypatch, ws03=ws03)
    ws03_item = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    TR.apply_triage(elog.log, case, led, ws03_item, {"item": {}, "decisions": []})
    assert L.set_disposition(case, ws03_item["path"], "left", "outside_window", "its data ends before the stated start of the incident")["success"]
    return elog.log, ws03_item


def _attacker(case, value, kind="file"):
    c = add_claim(case, f"{value} is the attacker's.", confidence="LIKELY", host="CORP-WS01",
                  enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": kind, "value": value, "side": "attacker"}])


def test_a_new_attacker_entity_in_a_rare_path_reopens_once(case, monkeypatch):
    log, item = _left_ws03(case, monkeypatch, [_b("Users/john.roe/svc_kit.exe", "300-128-1", T_OLD)])
    assert L.reopen_left(log, case) == []                          # the scope did not change
    _attacker(case, "svc_kit.exe")
    assert L.reopen_left(log, case) == [item["id"]]
    unit = load_ledger(case)["items"][item["id"]]
    assert unit["state"] == "pending" and "svc_kit.exe" in unit["reason"]
    assert any(e["status"] == "due" and e["origin"] == "triage" for e in log.work_items())
    assert L.set_disposition(case, item["path"], "left", "outside_window", "its data is still older than the stated start",
                             ) ["success"] is False             # the entity is in it: no leave


def test_an_entity_in_paths_most_hosts_share_does_not_reopen(case, monkeypatch):
    log, item = _left_ws03(case, monkeypatch, [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1",
                                                  T_OLD, 70000)])
    _attacker(case, "Security.evtx")
    assert L.reopen_left(log, case) == []
    unit = load_ledger(case)["items"][item["id"]]
    assert unit["state"] == "left" and "Security.evtx" in unit["acknowledged_entities"]


def test_a_left_no_reader_class_reopens_when_a_reader_declares_its_format(case, monkeypatch):
    """The registry is a part of a leave's scope: a no_reader class left
    under one registry is judged again when the registry changes (an
    upgrade before a resume), reopened only when a reader now declares its
    format, with the reader named for the model; the next code pass keeps
    it pending."""
    import core.execution_log as elog
    import tools.tool_capabilities as TC
    from core import evidence_disposition as D
    led = _case(case, monkeypatch)
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-1")
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: ([], True))
    D.credit_dispositions(case)
    led = load_ledger(case)
    left = [c for c in led["classes"].values() if c["state"] == "left" and c["reason_kind"] == "no_reader"]
    assert left and all(c["scope_parts"]["readers"] for c in left)       # (d) the registry part is stored
    cls = left[0]
    fp, readers_part = cls["scope_fingerprint"], cls["scope_parts"]["readers"]
    # The registry cannot be read: no judgement, even where the tables in
    # hand would refuse the leave; the stored part is kept.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "")
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["x.reader"], True))
    assert L.reopen_left(elog.log, case) == []
    stored = load_ledger(case)["classes"][cls["id"]]
    assert stored["state"] == "left" and stored["scope_parts"]["readers"] == readers_part
    assert D.credit_dispositions(case) is not None
    assert load_ledger(case)["classes"][cls["id"]]["state"] == "left"
    # The registry changed, the verdict holds: no churn, the fingerprint rewritten.
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: ([], True))
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-2")
    assert L.reopen_left(elog.log, case) == []
    stored = load_ledger(case)["classes"][cls["id"]]
    assert stored["state"] == "left" and stored["scope_fingerprint"] != fp
    assert stored["scope_parts"]["readers"] != readers_part
    assert L.reopen_left(elog.log, case) == []                          # nothing changed since
    # A reader declares this class's format now: it alone is reopened, the reader named.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-3")
    monkeypatch.setattr(L, "unit_readers", lambda case_dir, level, unit, item, **k:
                        (["x.reader"], True) if unit["id"] == cls["id"] else ([], True))
    assert L.reopen_left(elog.log, case) == [cls["id"]]
    unit = load_ledger(case)["classes"][cls["id"]]
    assert unit["state"] == "pending" and "registered readers declare its format (x.reader)" in unit["reason"]
    assert "no_reader_key" not in unit
    due = [e for e in elog.log.work_items() if e["status"] == "due" and e["origin"] == "triage"]
    assert due and any("registered readers declare its format (x.reader)" in str(e.get("why") or e)
                       for e in due)
    # The next code pass judges it again and keeps it pending, keyed.
    D.credit_dispositions(case)
    unit = load_ledger(case)["classes"][cls["id"]]
    assert unit["state"] == "pending" and unit.get("no_reader_key")
    # The other left classes stay left: a reader is judged per class, and
    # the model leaves (outside_window, other_scope) read other parts.
    assert [c["id"] for c in load_ledger(case)["classes"].values()
            if c["state"] == "left" and c["reason_kind"] == "no_reader"] == [c["id"] for c in left[1:]]


def test_an_unrelated_content_leave_is_judged_again_when_the_registry_changes(case, monkeypatch):
    """unrelated_content rests on the registry as no_reader does (no reader
    parses a class of the unit): a registry change re-checks the leave,
    and it reopens only when a reader parses one of its classes now."""
    import core.execution_log as elog
    import tools.tool_capabilities as TC
    led = _case(case, monkeypatch)
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-1")
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: ([], True))
    cls = next(c for c in led["classes"].values() if c["state"] == "pending")
    assert L.set_disposition(case, cls["id"], "left", "unrelated_content",
                             "its files are sample data shipped with the installed software")["success"]
    readers_part = load_ledger(case)["classes"][cls["id"]]["scope_parts"]["readers"]
    # The registry changed, no reader parses the class: the leave holds.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-2")
    assert L.reopen_left(elog.log, case) == []
    stored = load_ledger(case)["classes"][cls["id"]]
    assert stored["state"] == "left" and stored["scope_parts"]["readers"] != readers_part
    # A reader parses it now: reopened, the class named for the model.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-3")
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["x.reader"], True))
    assert L.reopen_left(elog.log, case) == [cls["id"]]
    unit = load_ledger(case)["classes"][cls["id"]]
    assert unit["state"] == "pending" and f"registered readers parse its classes ({cls['label']})" in unit["reason"]
    assert [e["source_ref"]["classes"] for e in elog.log.work_items()
            if e["status"] == "due" and e["origin"] == "triage"] == [[cls["id"]]]


def test_a_reopen_gets_a_triage_item_of_its_own_and_an_open_item_keeps_its_classes(case, monkeypatch):
    """A registry change reopens every no_reader class a new reader
    declares in one pass. Each is carried by a due triage item of its own
    whose text names its readers whole (a reader's name is never cut), and
    the evidence item's open read item keeps its classes, its text and its
    questions: a later source of reads never takes an open item's classes."""
    import core.execution_log as elog
    import tools.tool_capabilities as TC
    from core import evidence_disposition as D
    from core import evidence_triage as TR
    led = _case(case, monkeypatch, ws03=[
        _b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_NEW, 70000),
        _b("Users/john.roe/c.txt", "213-128-1", T_NEW), _b("Users/john.roe/NTUSER.DAT", "214-128-1", T_NEW)])
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "text": "Who logged on to CORP-WS03?", "status": "open",
         "parts": [{"id": "p1", "text": "the accounts", "status": "open"}]}]}), encoding="utf-8")
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    own = [c for c in led["classes"].values() if c["item"] == ws03["id"] and c["state"] == "pending"]
    assert len(own) == 3
    keep, two = own[0], own[1:3]
    long_names = [f"x.reader_{i}_{'n' * 30}" for i in range(4)]
    readers = {keep["id"]: ["x.kept"]}
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-1")
    monkeypatch.setattr(L, "unit_readers", lambda case_dir, level, unit, item, **k:
                        (readers.get(unit["id"], []), True))
    D.credit_dispositions(case)                       # every class but the one with a reader is left no_reader
    led = load_ledger(case)
    assert all(led["classes"][c["id"]]["reason_kind"] == "no_reader" for c in two)
    read = TR.apply_triage(elog.log, case, led, led["items"][ws03["id"]], {"decisions": [
        {"decision": "read_now", "classes": [keep["label"]], "serves": ["task-0001/p1"]}]})["items"]
    assert len(read) == 1
    read_item = next(e for e in elog.log.work_items() if e["call_id"] == read[0])
    read_why = read_item["why"]
    assert read_item["source_ref"]["classes"] == [keep["id"]] and read_item["task_ids"] == ["task-0001"]
    # An upgrade registers readers for the two left classes.
    readers.update({two[0]["id"]: ["x.reader"], two[1]["id"]: long_names})
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-2")
    assert set(L.reopen_left(elog.log, case)) == {c["id"] for c in two}
    due = {tuple(e["source_ref"]["classes"]): e for e in elog.log.work_items()
           if e["status"] == "due" and e["origin"] == "triage"}
    assert set(due) == {(keep["id"],), (two[0]["id"],), (two[1]["id"],)}
    kept = due[(keep["id"],)]
    assert kept["call_id"] == read[0] and kept["why"] == read_why and kept["task_ids"] == ["task-0001"]
    first, second = due[(two[0]["id"],)], due[(two[1]["id"],)]
    assert two[0]["label"] in first["why"] and first["why"].endswith("registered readers declare its format (x.reader)")
    assert two[1]["label"] in second["why"] and second["why"].endswith(f"({', '.join(long_names)})")
    assert first["task_ids"] == [] and second["task_ids"] == []
    # The same reopen asked again finds its own item; nothing is added.
    assert TR.reopen_item(elog.log, case, led["items"][ws03["id"]], two[0], "again")["call_id"] == first["call_id"]
    assert len([e for e in elog.log.work_items() if e["origin"] == "triage"]) == 3


# ── the finish label and the report ──────────────────────────────

def test_a_reopened_item_hands_its_leave_to_the_classes_left_with_it(case, monkeypatch):
    """An item-level leave leaves the item's open classes with it. Once the
    item reopens, a class still left under it could be credited by no read
    (credit never changes a left unit) and the item only through its
    classes: each such class takes the item's leave as its own and is
    judged in the same pass. The class a reader parses now is pending with
    a read item of its own, the other stays left on the stated reason, and
    the item is read once the open class is."""
    import core.execution_log as elog
    import tools.tool_capabilities as TC
    from core import evidence_disposition as D
    from core.coverage_ledger import save_ledger
    led = _case(case, monkeypatch, ws03=[                   # inside the window: no code leave takes a class
        _b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_NEW, 70000),
        _b("Users/john.roe/c.txt", "213-128-1", T_NEW)])
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-1")
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: ([], True))
    path = _item(led, "corp-ws03.raw")
    item = next(i for i in led["items"].values() if i["path"] == path)
    why = "its files are sample data shipped with the installed software"
    assert L.set_disposition(case, path, "left", "unrelated_content", why)["success"]
    hit, kept = [c for c in load_ledger(case)["classes"].values() if c["item"] == item["id"]]
    assert hit["reason"].startswith("with its item:") and kept["reason"].startswith("with its item:")
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-2")
    monkeypatch.setattr(L, "unit_readers", lambda case_dir, level, unit, item, **k:
                        (["x.reader"], True) if unit["id"] == hit["id"] else ([], True))
    assert L.reopen_left(elog.log, case) == [item["id"], hit["id"]]
    led = load_ledger(case)
    assert led["items"][item["id"]]["state"] == "pending"
    now = led["classes"][hit["id"]]
    assert now["state"] == "pending" and f"registered readers parse its classes ({hit['label']})" in now["reason"]
    stays = led["classes"][kept["id"]]
    assert (stays["state"], stays["reason"], stays["reason_kind"]) == ("left", why, "unrelated_content")
    assert stays["scope_parts"]["readers"] == L.scope_parts(case)["readers"]
    assert sorted(e["source_ref"]["classes"] for e in elog.log.work_items()
                  if e["status"] == "due" and e["origin"] == "triage") == [[], [hit["id"]]]
    assert L.reopen_left(elog.log, case) == []                          # judged once
    D.credit_dispositions(case)
    assert load_ledger(case)["items"][item["id"]]["state"] == "pending"
    led = load_ledger(case)
    led["classes"][hit["id"]]["state"] = "read"                         # the open class's read, credited
    save_ledger(case, led)
    D.credit_dispositions(case)
    assert load_ledger(case)["items"][item["id"]]["state"] == "read"


def test_an_entity_reopen_of_an_item_reopens_the_class_that_holds_it(case, monkeypatch):
    """The same hand-over under the other trigger: a new attacker entity in
    a rare path reopens the item, the class whose listing holds it reopens
    beside it, and the class without it stays left on the item's reason."""
    import core.execution_log as elog
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    item = next(i for i in led["items"].values() if i["path"] == path)
    why = "its data ends before the stated start of the incident"
    assert L.set_disposition(case, path, "left", "outside_window", why)["success"]
    _attacker(case, "c.txt")
    out = L.reopen_left(elog.log, case)
    own = [c for c in load_ledger(case)["classes"].values() if c["item"] == item["id"]]
    holder = [c for c in own if c["state"] == "pending"]
    assert len(holder) == 1 and "c.txt" in holder[0]["reason"] and out == [item["id"], holder[0]["id"]]
    rest = [c for c in own if c["state"] == "left"]
    assert len(rest) == 1 and (rest[0]["reason"], rest[0]["reason_kind"]) == (why, "outside_window")
    assert L.reopen_left(elog.log, case) == []


def test_an_unreadable_leave_is_judged_again_when_the_registry_changes(case, monkeypatch):
    """unreadable reads the registry: a code leave of a class no reader
    declares rests on none existing and holds only while that is so; a
    leave proved by failed calls holds while those calls are by readers
    still registered for the format. A reader registered for the format
    reopens either, the reader named."""
    import core.execution_log as elog
    import tools.tool_capabilities as TC
    from core import evidence_disposition as D
    from core.coverage_ledger import save_ledger
    led = _case(case, monkeypatch)
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-1")
    readers: dict = {}
    monkeypatch.setattr(L, "unit_readers", lambda case_dir, level, unit, item, **k:
                        (readers.get(unit["id"], []), True))
    ws03, ws02 = _item(led, "corp-ws03.raw"), _item(led, "corp-ws02.raw")
    for _ in range(2):
        elog.log.record_tool_call(f"<py>:x_reader {ws03}", False, False, 0, 1, stderr="failed")
    by_code = D._code_unreadable(case, led)                 # no reader declares them, two failed reads of the image
    assert len(by_code) == 2 and all(led["classes"][c]["reason"].startswith("by code:") for c in by_code)
    save_ledger(case, led)
    stated = next(c for c in led["classes"].values() if c["state"] == "pending"
                  and led["items"][c["item"]]["path"] == ws02)
    readers[stated["id"]] = ["x.reader"]
    proof = [elog.log.record_tool_call(f"<py>:x_reader {ws02}", False, False, 0, 1, stderr="failed")
             for _ in range(2)]
    assert L.set_disposition(case, stated["id"], "left", "unreadable",
                             "its files do not open with the reader that takes their format", proof)["success"]
    part = load_ledger(case)["classes"][stated["id"]]["scope_parts"]["readers"]
    # The registry changed and each leave's ground stands: no reader for the
    # code leaves, the failing reader still registered for the stated one.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-2")
    assert L.reopen_left(elog.log, case) == []
    led = load_ledger(case)
    assert all(led["classes"][c]["state"] == "left" and led["classes"][c]["scope_parts"]["readers"] != part
               for c in [*by_code, stated["id"]])
    # A reader declares one code-left class's format, and another reader
    # replaces the one whose failures proved the stated leave.
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "registry-3")
    readers[by_code[0]] = readers[stated["id"]] = ["y.parser"]
    assert sorted(L.reopen_left(elog.log, case)) == sorted([by_code[0], stated["id"]])
    led = load_ledger(case)
    for cid in (by_code[0], stated["id"]):
        unit = led["classes"][cid]
        assert unit["state"] == "pending" and "by readers that take it (y.parser); the proof holds 0" in unit["reason"]
    assert led["classes"][by_code[1]]["state"] == "left"
    assert sum("by readers that take it (y.parser)" in str(e.get("why")) for e in elog.log.work_items()
               if e["status"] == "due" and e["origin"] == "triage") == 2


def test_complete_needs_no_pending_unit_and_holding_leaves(case, monkeypatch):
    from core.evidence_disposition import disposition_complete, report_lines
    led = _case(case, monkeypatch)
    ok, detail = disposition_complete(case)
    assert not ok and detail["pending_items"] == len(led["items"])
    with patch.object(L, "_named_hosts", lambda c: set()):
        for i in led["items"].values():
            if i["path"].endswith("corp-ws03.raw"):
                assert L.set_disposition(case, i["path"], "left", "outside_window", "its data ends before the stated start of the incident")["success"]
    after = load_ledger(case)
    for unit in [*after["items"].values(), *after["classes"].values()]:
        if unit["state"] == "pending":
            unit["state"] = "read"
    from core.coverage_ledger import save_ledger
    save_ledger(case, after)
    assert disposition_complete(case)[0] is True
    lines = report_lines(case)
    assert lines[0] == "### Evidence not analysed"
    assert any("corp-ws03.raw (CORP-WS03): left, its data ends before the incident's earliest stated start: "
               "its data ends before the stated start of the incident" in x for x in lines)
    # A new start before the item's data makes the leave fail under the final scope.
    c = add_claim(case, "The attacker reached CORP-WS02 at 2030-12-01 08:00:00.", confidence="LIKELY",
                  host="CORP-WS02", enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": "host", "value": "CORP-WS02", "side": "victim",
                                    "attacker_from": "2030-12-01 08:00:00"}])
    ok, detail = disposition_complete(case)
    assert not ok and detail["left_not_holding"]


def test_switch_off_keeps_todays_label_inputs(case, monkeypatch):
    from core.evidence_disposition import disposition_complete
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "0")
    _case(case, monkeypatch)
    assert disposition_complete(case) == (True, {})



def test_an_item_leaves_only_when_each_class_meets_the_reason(case, monkeypatch):
    led = _case(case, monkeypatch)
    item = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    own = [c for c in led["classes"].values() if c["item"] == item["id"]]
    assert len(own) >= 2
    real = L.check_leave

    def check(case_dir, ledger, ref, kind, reason, proof=None, ignore_entities=frozenset(), **kw):
        if ref == own[0]["id"]:
            return {"ok": False, "error": f"{ref} cannot be left as {kind}: a reader parses it"}
        return real(case_dir, ledger, ref, kind, reason, proof, ignore_entities, **kw)
    with patch.object(L, "check_leave", check), patch.object(L, "_named_hosts", lambda c: set()):
        r = L.set_disposition(case, item["path"], "left", "outside_window", "its data is older than the stated start of the incident")
    assert r["success"] is False and "cannot be left as a whole" in r["error"] and own[0]["label"] in r["error"]
    after = load_ledger(case)
    assert after["items"][item["id"]]["state"] == "pending"
    assert after["classes"][own[0]["id"]]["state"] == "pending" and after["classes"][own[1]["id"]]["state"] == "left"


def test_the_brief_and_questions_put_hosts_in_scope(case, monkeypatch):
    led = _case(case, monkeypatch)
    (case / "CASE.md").write_text("# Case\n\nCORP-WS03 was reached by the intruder.\n")
    r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "other_scope", "a stated reason of enough length for the writer")
    assert not r["ok"] and "named by a current finding" in r["error"]


def test_the_sweep_matches_an_entity_as_a_token(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=[_b("Users/john.roe/administrator_notes.txt", "300-128-1", T_OLD)])
    item = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    assert L.sweep(case, "item", item, item, ["admin"]) == []
    assert L.sweep(case, "item", item, item, ["administrator_notes.txt"])



def test_the_triage_message_carries_the_facts_a_leave_needs(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    led = _case(case, monkeypatch)
    ws01 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws01.raw"))
    msg = TR.triage_message(case, led, ws01, "survey text")
    assert "EARLIEST STATED START: 2031-03-10 14:00:00" in msg and "HOSTS IN SCOPE: CORP-WS01" in msg
    assert "reader: " in msg and "#" not in msg.split("CLASSES:")[1]          # labels, never hash ids
    # An item whose triage left no record is triaged again.
    assert ws01["id"] not in TR.triaged_items(elog.log, led)
    TR.apply_triage(elog.log, case, led, ws01, {"item": {}, "decisions": []})
    assert ws01["id"] in TR.triaged_items(elog.log, load_ledger(case))


def test_a_reopen_pass_rejudges_only_the_part_a_kind_reads_and_shares_its_inputs(case, monkeypatch):
    import core.execution_log as elog
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    assert L.set_disposition(case, ws03["path"], "left", "outside_window", "its data ends before the stated start of the incident")["success"]
    L.reopen_left(elog.log, case)        # the first pass applies the code leaves of the window once
    calls = {"check": 0, "scan": 0}
    real_check, real_scan = L.check_leave, L._scan_profiles
    monkeypatch.setattr(L, "check_leave", lambda *a, **k: calls.__setitem__("check", calls["check"] + 1)
                        or real_check(*a, **k))
    monkeypatch.setattr(L, "_scan_profiles", lambda c: calls.__setitem__("scan", calls["scan"] + 1)
                        or real_scan(c))
    L._PROFILES_CACHE.clear()
    # A new finding names another host: the hosts in scope change, the window does not.
    add_claim(case, "CORP-WS02 was examined.", confidence="LIKELY", host="CORP-WS02", enforce_validation=False)
    assert L.reopen_left(elog.log, case) == [] and calls["check"] == 0
    for _ in range(2):
        L._profiles(case)
    assert calls["scan"] == 1                               # cached by the listing generation



def test_a_class_marked_to_be_read_and_never_read_keeps_the_run_incomplete(case, monkeypatch):
    import core.execution_log as elog
    from core import evidence_triage as TR
    from core.coverage_ledger import save_ledger
    from core.evidence_disposition import disposition_complete, report_lines
    led = _case(case, monkeypatch)
    for unit in [*led["items"].values(), *led["classes"].values()]:
        unit["state"] = "read"
    one = next(iter(led["classes"].values()))
    one["state"] = "pending"
    save_ledger(case, led)
    item = led["items"][one["item"]]
    TR.apply_triage(elog.log, case, load_ledger(case), item, TR.parse_triage(__import__("json").dumps(
        {"decisions": [{"decision": "read_later", "classes": [one["label"]]}]})))
    ok, detail = disposition_complete(case)
    assert not ok and detail["relevant_not_read"] == 1
    lines = report_lines(case)
    assert any("Evidence not decided" in x for x in lines) and any("a person must decide" in x for x in lines)
    assert not any("no reason was recorded" in x or "marked to be read" in x for x in lines)
    de = report_lines(case, "de")
    assert de[0] == "### Nicht entschiedene Beweismittel"
    # The lead holds at any render time: a report rendered mid-run carries
    # it too, so it names the time of the report and claims no ending.
    lead, lead_de = lines[lines.index("### Evidence not decided") + 2], de[2]
    assert "when this report was written" in lead and "stopped" not in lead.lower()
    assert "beim Schreiben dieses Berichts" in lead_de and "ein Mensch muss entscheiden" in lead_de
    assert "beendet" not in lead_de.lower() and "{n}" not in lead + lead_de


def test_a_disposition_check_that_fails_never_says_complete(case, monkeypatch):
    from core import investigation_exit as X
    monkeypatch.setattr("core.evidence_disposition.disposition_complete",
                        lambda c: (_ for _ in ()).throw(RuntimeError("broken")))
    assert "could not be checked" in X.completion_disclosure(case)["evidence_disposition"]["error"]


def test_only_failures_of_tools_that_open_an_image_make_it_unreadable(case, monkeypatch):
    import core.execution_log as elog
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    ids = [elog.log.record_tool_call(f"<py>:{t} {path}", False, False, 0, 1, stderr="failed")
           for t in ("strings_strings_grep", "ez_ez_evtxecmd")]
    with patch.object(L, "readers_for", lambda fmt: []):
        r = L.check_leave(case, led, path, "unreadable", "its filesystem does not open with any reader", [str(i) for i in ids])
        assert not r["ok"] and "tools that open it (tsk" in r["error"]
        ids2 = [elog.log.record_tool_call(f"<py>:tsk_tsk_fls {path}", False, False, 0, 1, stderr="no fs")
                for _ in range(2)]
        assert L.check_leave(case, led, path, "unreadable", "its filesystem does not open with any reader", [str(i) for i in ids2])["ok"]


# Two volumes: the reserved partition holds no filesystem by design.
GPT_TWO = ("GUID Partition Table (EFI)\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
           "      Slot      Start        End          Length       Description\n"
           "000:  Meta      0000000000   0000000000   0000000001   Safety Table\n"
           "004:  000       0000002048   0000206847   0000204800   Microsoft reserved partition\n"
           "005:  001       0000206848   0004194270   0003987423   Basic data partition\n")
NO_OPEN = "its filesystem does not open with any reader"


def _tsk_at(path, ok, offset, tool="tsk_tsk_fls", **kw):
    """A Sleuth Kit tool's own record (a result its wrapper handed back) at
    a volume offset: the offset stands in the recorded arguments."""
    import core.execution_log as elog
    cid = elog.log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1,
                                    stderr="" if ok else "Cannot determine file system type", evidence_ref=path, **kw)
    elog.log._entries[-1]["args"] = json.dumps({"image": path, "offset_sectors": offset}, sort_keys=True)
    return str(cid)


def _partitioned(case, monkeypatch):
    """An image the intake could not list (no content classes) whose
    partition table the trace holds."""
    import core.execution_log as elog
    from core.coverage_ledger import save_ledger
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    item = next(k for k, i in led["items"].items() if i["path"] == path)
    led["classes"] = {k: c for k, c in led["classes"].items() if c.get("item") != item}
    save_ledger(case, led)
    elog.log.record_tool_call(f"mmls {case / path}", True, False, 0, 0, stdout_excerpt=GPT_TWO)
    return led, path


def test_an_unreadable_image_needs_a_failed_read_at_every_listed_volume(case, monkeypatch):
    """Unreadable is a verdict on the whole image, as blocked is: two
    failed calls at a place the partition table does not list leave every
    listed volume unasked."""
    led, path = _partitioned(case, monkeypatch)
    proof = [_tsk_at(path, False, 999) for _ in range(2)]
    r = L.set_disposition(case, path, "left", "unreadable", NO_OPEN, proof)
    assert r["success"] is False and r["gate"] == "evidence_leave" and "partition table" in r["error"]
    for start in (2048, 206848):
        assert f"no read failed at offset_sectors={start}: tsk.fsstat image={path} offset_sectors={start}." in r["error"]
    assert r["error"].endswith("leave it as unreadable with two of those failed calls as proof.")
    assert "blocked" not in r["error"]
    assert L.find_unit(load_ledger(case), path, case)[1].get("state") != "left"
    # a call that ran out of time says nothing about the volume: no failed read for the leave
    _tsk_at(path, False, 2048)
    _tsk_at(path, False, 206848, timed_out=True)
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, proof)
    assert not r["ok"] and "no read failed at offset_sectors=206848:" in r["error"]
    assert "no read failed at offset_sectors=2048:" not in r["error"]
    _tsk_at(path, False, 206848)
    r = L.set_disposition(case, path, "left", "unreadable", NO_OPEN, proof)
    assert r["success"] is True
    assert L.find_unit(load_ledger(case), path, case)[1]["reason_kind"] == "unreadable"


def test_a_volume_that_opens_or_was_read_keeps_an_image_from_unreadable(case, monkeypatch):
    led, path = _partitioned(case, monkeypatch)
    proof = [_tsk_at(path, False, 2048) for _ in range(2)]
    opened = _tsk_at(path, True, 206848, tool="tsk_tsk_fsstat")
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, proof)
    assert not r["ok"] and f"offset_sectors=206848 opens (call {opened}, tsk.fsstat): read it" in r["error"]
    assert "it counts as failed only when a read there fails" in r["error"]
    assert r["error"].endswith("leave it as unreadable with two of those failed calls as proof.")
    # a volume a call read is not failed by a later call that failed there
    read = _tsk_at(path, True, 206848)
    _tsk_at(path, False, 206848)
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, proof)
    assert not r["ok"] and f"offset_sectors=206848 was read by call {read}." in r["error"]
    assert "opens (call" not in r["error"]
    # a read volume settles the verdict: the text ends with the read to go on with, not with a way to the leave
    assert "leave it as unreadable" not in r["error"] and "as proof" not in r["error"]
    assert r["error"].endswith(
        "The image is readable at offset_sectors=206848, so it is not unreadable whatever fails elsewhere: read "
        f"its files there - tsk.fls image={path} offset_sectors=206848, or tsk.resolve_path with the same "
        "offset_sectors.")


def _tsk_program(image, program, offset=None, tool="", stderr="Cannot determine file system type"):
    """A failed Sleuth Kit program's record as the executor writes it under
    a tool's call: the command line, with the tool's name beside it."""
    import core.execution_log as elog
    token = elog.current_mcp_tool.set(tool or f"tsk_tsk_{program}")
    try:
        at = "" if offset is None else f" -o {offset}"
        return str(elog.log.record_tool_call(f"{program}{at} {image}", False, False, 0, 1, stderr=stderr,
                                             evidence_ref=str(image)))
    finally:
        elog.current_mcp_tool.reset(token)


def test_the_calls_a_refusal_names_are_the_proof_of_an_unreadable_image(case, monkeypatch):
    """The refusal names tsk.fsstat at each listed volume and asks for two
    of those failed calls as proof. A failed Sleuth Kit call leaves its
    program's record (no record of the tool's own), which the proof counts
    by the tool the record names; a failed tsk.fls there counts as well."""
    led, path = _partitioned(case, monkeypatch)
    wrong = [_tsk_at(path, False, 999) for _ in range(2)]
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, wrong)
    assert not r["ok"] and f"tsk.fsstat image={path} offset_sectors=2048." in r["error"]
    opened = [_tsk_program(case / path, "fsstat", start) for start in (2048, 206848)]
    assert L.check_leave(case, led, path, "unreadable", NO_OPEN, opened)["ok"]
    asked = [_tsk_program(case / path, "fls", start) for start in (2048, 206848)]
    assert L.check_leave(case, led, path, "unreadable", NO_OPEN, asked)["ok"]
    assert L.set_disposition(case, path, "left", "unreadable", NO_OPEN, asked)["success"] is True
    assert L.find_unit(load_ledger(case), path, case)[1]["reason_kind"] == "unreadable"


def _refused_verb(tool, result):
    """A refused verb's record as the middleware writes it: the tool's own
    entry with the text and the class core.middleware._app_level_failure
    takes from the result."""
    import core.execution_log as elog
    from core.middleware import _app_level_failure
    said, cls = _app_level_failure(result)
    return str(elog.log.record_tool_call(f"<py>:{tool}", False, False, 0, 1, stderr=said, failure_class=cls))


@pytest.mark.parametrize("verb", ["left", "blocked", ""])
def test_the_failure_that_fails_the_last_listed_volume_names_the_proof_the_leave_takes(case, monkeypatch, verb):
    """every_volume_failed: after a verb was turned back to the image's
    volumes (either one), the failure that completes them names two failed
    calls at listed starts, which the leave accepts as proof. Silent while
    a listed volume has no failed read, once one is read, and over the same
    trace with no refused verb on record (the verbs take it all the same)."""
    from core.coverage_ledger import every_volume_failed, mark_unit_blocked
    led, path = _partitioned(case, monkeypatch)
    wrong = [_tsk_at(path, False, 999) for _ in range(2)]
    if verb == "left":
        _refused_verb("coverage_set_evidence_disposition",
                      L.set_disposition(case, path, "left", "unreadable", NO_OPEN, wrong))
    elif verb == "blocked":
        _refused_verb("coverage_mark_blocked", mark_unit_blocked(case, path, reason=NO_OPEN))
    a = _tsk_program(case / path, "fsstat", 2048)
    assert every_volume_failed(case, path) == ""
    b = _tsk_program(case / path, "fsstat", 206848)
    line = every_volume_failed(case, path)
    assert L.check_leave(case, led, path, "unreadable", NO_OPEN, [a, b])["ok"]
    if not verb:
        assert line == ""
        return
    assert f"(calls {a}, {b})" in line and "Leave it as unreadable" in line
    _tsk_at(path, True, 2048)
    assert every_volume_failed(case, path) == ""


def test_no_verdict_line_once_a_filesystem_opened_on_the_image(case, monkeypatch):
    """A failed call at a volume tsk.fsstat opened (an inode the volume does
    not hold) is the call's failure, not the volume's: every_volume_failed
    stays silent, though a failure now stands at every listed start and the
    verbs' volume test names none."""
    from core.coverage_ledger import every_volume_failed, failed_read_attempt, mark_unit_blocked, unasked_volumes
    led, path = _partitioned(case, monkeypatch)
    _tsk_program(case / path, "fsstat", 2048)
    _refused_verb("coverage_mark_blocked", mark_unit_blocked(case, path, reason=NO_OPEN))
    _tsk_at(path, True, 206848, tool="tsk_tsk_fsstat")
    for _ in range(2):
        _tsk_program(case / path, "icat", 206848, stderr="Inode value is too large for image")
    assert unasked_volumes(case, [path], "-", failed_read_attempt) == ""
    assert every_volume_failed(case, path) == ""


def test_the_call_a_volume_refusal_names_is_one_the_listing_budget_passes(case, monkeypatch):
    """The call the refusal names at an unasked volume is no call a gate
    turns away: with an opened disk's event-log work order pending and the
    listing budget spent, tsk.fls is refused (a refused call is no attempt,
    so the verb would say the same text again) and the named tool is not."""
    import re
    import core.execution_log as elog
    from core.access_workflow import MAX_FLS_WHILE_WINEVT_PENDING, refuse_deep_disk_until_winevt
    from core.coverage_ledger import mark_unit_blocked
    led, path = _partitioned(case, monkeypatch)
    plan_file = case / ".atlas" / "mount_plan.json"
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    plan["images"][0].update(status="opened", opened_tool="tsk_tsk_fls",
                             next_work_order=["locate winevt/logs/Security.evtx"])
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    token = elog.current_mcp_tool.set("tsk_tsk_fls")
    try:
        for _ in range(MAX_FLS_WHILE_WINEVT_PENDING):
            elog.log.record_tool_call(f"fls -o 63 {case / plan['images'][0]['path']}", True, False, 0, 0)
    finally:
        elog.current_mcp_tool.reset(token)
    assert "access_disk_budget" in refuse_deep_disk_until_winevt(case, "tsk.fls")
    _tsk_program(case / path, "fsstat", 2048)
    r = mark_unit_blocked(case, path, reason=NO_OPEN)
    named = set(re.findall(r"no read failed at offset_sectors=\d+: (tsk\.\w+) ", r["error"]))
    assert named and all(refuse_deep_disk_until_winevt(case, tool) is None for tool in named)


def test_a_partition_table_that_is_not_found_is_no_failed_open_of_an_image(case, monkeypatch):
    """No table is a single volume's normal state: the table tool's failure
    is no proof. The filesystem probe it runs then is an open attempt, under
    whatever tool ran it."""
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    tables = [_tsk_program(case / path, "mmls", stderr="") for _ in range(2)]
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, tables)
    assert not r["ok"] and "the proof holds 0" in r["error"]
    opens = [_tsk_program(case / path, "fsstat", tool="tsk_tsk_mmls") for _ in range(2)]
    r = L.check_leave(case, led, path, "unreadable", NO_OPEN, [tables[0], opens[0]])
    assert not r["ok"] and "the proof holds 1" in r["error"]
    assert L.check_leave(case, led, path, "unreadable", NO_OPEN, opens)["ok"]


# ── the export checks through the native count (tools.tabular.count_values) ──

def _exports(case, monkeypatch, per_host: dict):
    """Invented export tables per host, as the contents index's sources
    would name them; the count reads the files themselves."""
    (case / "exports").mkdir(exist_ok=True)
    for host, (name, text) in per_host.items():
        (case / "exports" / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(L, "_host_exports", lambda c, h: [f"exports/{per_host[k][0]}" for k in per_host
                                                          if k.casefold() == str(h).casefold()])


def test_an_attacker_value_in_the_hosts_exports_blocks_a_leave(case, monkeypatch):
    led = _case(case, monkeypatch)
    _exports(case, monkeypatch, {"CORP-WS03": ("corp-ws03-procs.csv",
                                               "time,image\n2030-12-27 10:00:00,C:\\Users\\Public\\svc_kit.exe\n")})
    _attacker(case, "svc_kit.exe")
    r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "outside_window", "its data is older than the stated start of the incident")
    assert not r["ok"] and "svc_kit.exe in exports/corp-ws03-procs.csv" in r["error"]


def test_an_account_in_the_exports_of_a_host_in_scope_blocks_other_scope(case, monkeypatch):
    led = _case(case, monkeypatch)
    _exports(case, monkeypatch, {"CORP-WS01": ("corp-ws01-logons.csv",
                                               "time,user\n2031-03-10 14:01:00,CORP\\john.roe\n")})
    r = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "other_scope", "its host is not among the hosts in scope")
    assert not r["ok"] and "its account john.roe appears in the exports of a host in scope" in r["error"]


def test_a_reopen_pass_counts_the_accounts_over_the_exports_of_hosts_in_scope(case, monkeypatch):
    import core.execution_log as elog
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    _exports(case, monkeypatch, {"CORP-WS02": ("corp-ws02-logons.csv",
                                               "time,user\n2031-03-11 09:00:00,CORP\\john.roe\n")})
    assert L.set_disposition(case, ws03["path"], "left", "other_scope", "its host is not among the hosts in scope")["success"]
    # A finding names CORP-WS02: the hosts in scope change, and its exports
    # hold the left host's account.
    add_claim(case, "CORP-WS02 was reached at 2031-03-11 09:00:00.", confidence="LIKELY", host="CORP-WS02",
              enforce_validation=False)
    out = L.reopen_left(elog.log, case)
    led = load_ledger(case)
    unit = led["items"][ws03["id"]]
    assert unit["state"] == "pending" and "john.roe" in unit["reason"]
    # The classes left with the item fail the same check and reopen beside
    # it; none stays left under the pending item (here the pass's own code
    # leave then takes them: their data ends before the window).
    own = [c for c in led["classes"].values() if c["item"] == ws03["id"]]
    assert out[0] == ws03["id"] and sorted(out[1:]) == sorted(c["id"] for c in own)
    assert own and not any(str(c["reason"]).startswith("with its item:") for c in own)
    assert all(c["reopened"] == 1 for c in own)


def test_the_triage_message_states_the_scope_facts_the_checks_read(case, monkeypatch):
    from core import evidence_triage as TR
    led = _case(case, monkeypatch, ws03=[_b("Users/john.roe/svc_kit.exe", "300-128-1", T_OLD)])
    _exports(case, monkeypatch, {"CORP-WS01": ("corp-ws01-logons.csv", "time,user\n2031-03-10 14:01:00,john.roe\n")})
    _attacker(case, "svc_kit.exe")
    items = {i["path"].rsplit("/", 1)[-1]: i for i in led["items"].values()}
    ws02 = TR.triage_message(case, led, items["corp-ws02.raw"], "s")
    assert "- accounts its host shares with hosts in scope: 1 (jane.doe)" in ws02
    ws03 = TR.triage_message(case, led, items["corp-ws03.raw"], "s")
    assert "- its accounts in the exports of hosts in scope: 1 (john.roe)" in ws03
    assert "- current attacker values found in it: 1 (svc_kit.exe in" in ws03
    assert "- its host CORP-WS01 is in scope" in TR.triage_message(case, led, items["corp-ws01.raw"], "s")
    # the facts agree with the checks
    assert "john.roe" in L.check_leave(case, led, items["corp-ws03.raw"]["path"], "other_scope", "a stated reason of enough length for the writer")["error"]


def test_the_triage_is_one_call_without_tools_and_a_refusal_names_the_readers(case, monkeypatch):
    from core import evidence_triage as TR
    from core.evidence_leave import readers_for
    led = _case(case, monkeypatch)
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())   # availability is not this test's subject
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    spec = TR.triage_spec(case, led, ws02, "s")
    assert spec.core_tools == [] and spec.readers == [] and spec.menu == []
    assert "unreadable" not in TR.TRIAGE_ITEM_SYS.split("Unreadable is never")[0].split("Kinds:")[1]
    evtx = readers_for("evtx")
    cls = next(c for c in led["classes"].values() if c["item"] == ws02["id"]
               and any(r in evtx for r in readers_for(L.unit_format(case, "class", c, ws02))))
    r = L.set_disposition(case, cls["id"], "left", "outside_window", "its data is older than the stated start of the incident")
    assert not r["success"] and "; read it with " in r["error"] and any(x in r["error"] for x in evtx)

def test_a_text_class_has_readers_and_is_never_unreadable_without_two_failed_text_reads(case, monkeypatch):
    from core import evidence_triage as TR
    from core.frontier_prompts import reader_names
    led = _case(case, monkeypatch)
    ws01 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws01.raw"))
    text = next(c for c in led["classes"].values() if c["item"] == ws01["id"]
                and L.unit_format(case, "class", c, ws01) == "txt")
    readers = L.readers_for("txt")
    assert readers and all("strings" in r for r in readers) and set(readers) <= set(reader_names())
    assert f"- {text['label']} ({text['files']} files; reader: yes)" in TR.triage_message(case, led, ws01, "s")
    r = L.check_leave(case, led, text["id"], "unreadable", "the readers that take its format cannot read it")
    assert not r["ok"] and "two failed calls" in r["error"]


def test_a_synthesis_proposal_may_name_a_hosts_content_class(case, monkeypatch):
    from types import SimpleNamespace
    import core.execution_log as elog
    from agent.frontier import SubmitApplier
    from core.evidence_leave import readers_for
    led = _case(case, monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())   # availability is not this test's subject
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    label = next(c["label"] for c in led["classes"].values() if c["item"] == ws02["id"]
                 and L.unit_format(case, "class", c, ws02) == "evtx")
    item = elog.log.add_work_item("synthesis", [], "", None, "s", source_ref={"kind": "synthesis"},
                                  extra_key="synthesis:t")
    from core import incident_map
    ap = SubmitApplier(SimpleNamespace(), case, incident_map.open(case), item, "synthesis")
    tool = readers_for("evtx")[0]
    ap({"proposals": [{"tool": tool, "host": "CORP-WS02", "source": label, "why": "how did the logons go"},
                      {"tool": tool, "host": "CORP-WS02", "source": "a log nobody has", "why": "nothing"}]},
       SimpleNamespace(calls=[]), False)
    plans = [i for i in elog.log.work_items() if i["origin"] == "plan"]
    from core.contents_index import class_handles
    assert len(plans) == 1 and "Security.evtx" in json.dumps(plans[0]["target"])
    (dropped,) = ap.out["proposals_dropped"]
    assert "is neither a file the listing of CORP-WS02 holds nor one of its content classes" in dropped
    assert label in dropped and "(class " in plans[0]["why"] and "file 1 of 1" in plans[0]["why"]


def test_the_next_synthesis_reads_what_the_last_one_lost(case, monkeypatch):
    from core import frontier_prompts as P
    _case(case, monkeypatch)
    item = {"call_id": 3, "origin": "synthesis", "why": "s",
            "source_ref": {"dropped": ["proposal 'x': 'a log nobody has' is neither a file of CORP-WS02's evidence"]}}
    text = P.item_text(case, item, None, readers="")
    assert "PROPOSALS OF THE LAST SYNTHESIS THAT WERE DROPPED" in text and "a log nobody has" in text
    assert "CONTENT CLASSES BY HOST" in text and "- CORP-WS02: " in text


def test_every_planned_read_checks_its_inner_path_against_the_listing(case, monkeypatch):
    import core.execution_log as elog
    from core import question_plan as Q
    from core.evidence_leave import readers_for
    led = _case(case, monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())   # availability is not this test's subject
    tools = {t for t, _w in Q.reading_tools()}
    tool = readers_for("evtx")[0]
    bogus = {"tool": tool, "host": "CORP-WS02", "source": "a channel nobody wrote", "why": "w"}
    v, why = Q.check_read(str(case), bogus, tools)
    assert v is None and "neither a file the listing of CORP-WS02 holds" in why
    real = {**bogus, "source": "Windows/System32/winevt/Logs/Security.evtx"}
    assert Q.check_read(str(case), real, tools)[0]["target"]["inner_path"].endswith("Security.evtx")
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    label = next(c["label"] for c in led["classes"].values() if c["item"] == ws02["id"]
                 and L.unit_format(case, "class", c, ws02) == "evtx")
    reads, _w = Q.check_reads(str(case), {**bogus, "source": label}, tools)
    assert len(reads) == 1 and "file 1 of 1" in reads[0]["why"]
    # the director's reads go through the same check
    from tools import dair
    monkeypatch.setattr(dair, "_case_root", lambda: case)
    before = len(elog.log.work_items())
    dair._apply_director_review({"work_items": [bogus]}, {})
    assert len(elog.log.work_items()) == before


def test_the_directors_parsed_entries_keep_only_paths_the_listing_holds(case, monkeypatch):
    from core.work_order import parse_director_entries
    _case(case, monkeypatch)
    # The listing read every volume (the fake mmls fails, so the build
    # records volumes_all 0: absence would be undecidable).
    from core import contents_index as ci
    con = ci._connect(case)
    key = "image:evidence/disk/corp-ws02.raw"
    ci._meta_set(con, key, {**ci._meta_get(con, key), "volumes_all": 1})
    con.commit()
    con.close()
    data = {"priority_tools": ["ez.evtxecmd CORP-WS02 Windows/System32/winevt/Logs/Security.evtx",
                               "ez.evtxecmd CORP-WS02 Windows/Invented/Channel.evtx"]}
    out = parse_director_entries(data, str(case))
    assert [e["target"]["inner_path"] for e in out] == ["Windows/System32/winevt/Logs/Security.evtx"]


def test_check_reads_takes_a_unit_id_and_refuses_a_tool_its_input_cannot_feed(case, monkeypatch):
    from core import question_plan as Q
    from core.evidence_leave import readers_for
    from core.input_kind import reads_kind
    led = _case(case, monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    monkeypatch.setattr("tools.tool_capabilities._not_installed", lambda: set())   # availability is not this test's subject
    tools = {t for t, _w in Q.reading_tools()}
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    unit = next(c["id"] for c in led["classes"].values() if c["item"] == ws02["id"]
                and L.unit_format(case, "class", c, ws02) == "evtx")
    reads, why = Q.check_reads(str(case), {"tool": readers_for("evtx")[0], "source": unit, "why": "w"}, tools)
    assert len(reads) == 1 and reads[0]["target"]["host"] == "CORP-WS02" and "file 1 of 1" in reads[0]["why"]
    mem_tool = readers_for("memory")[0]
    reads, why = Q.check_reads(str(case), {"tool": mem_tool, "host": "CORP-WS02", "source": ws02["path"],
                                           "why": "w"}, tools)
    assert reads == [] and f"{mem_tool} cannot read {ws02['path']}" in why
    assert reads_kind(mem_tool, "evidence/mem/corp-ws02.mem") is True
    assert reads_kind(mem_tool, "evidence/other/corp-ws02.raw") is None       # a name alone says nothing


def test_serves_gives_the_read_item_its_questions_and_a_refused_leave_goes_back_once(case, monkeypatch):
    import core.execution_log as elog
    from agent.llm import ChatResponse, ToolCall
    from core import evidence_triage as TR
    from tests.agent.test_item_executor import _Client
    led = _case(case, monkeypatch)
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [
        {"id": "task-0001", "text": "Who logged on to CORP-WS02?", "status": "open",
         "parts": [{"id": "p1", "text": "the accounts", "status": "open"}]}]}), encoding="utf-8")
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    cls = [c for c in led["classes"].values() if c["item"] == ws02["id"]]
    first, rest = cls[0], cls[1:]

    def submit(i, decisions):
        return ChatResponse(content="", tool_calls=[ToolCall(id=f"t{i}", name="submit_triage",
                                                             arguments={"decisions": decisions})])
    client = _Client([
        submit(1, [{"decision": "read_now", "classes": [first["label"]], "serves": ["task-0001/p1"]},
                   {"decision": "left", "classes": [c["label"] for c in rest], "kind": "outside_window",
                    "reason": "old"}]),
        submit(2, [{"decision": "left", "classes": [c["label"] for c in rest], "kind": "outside_window",
                    "reason": "still old"}])])
    agent = type("A", (), {"client": client, "toolbox": type("B", (), {"schemas_for": lambda self, n: []})(),
                           "_log": lambda self, e: None, "_turn": 0})()
    out = TR._triage_as_items(elog.log, case, led, [ws02], {}, agent)
    assert len(client.asks) == 2 and client.asks[0]["tools"] == ["submit_triage"]      # sent back once
    read = [i for i in elog.log.work_items() if i["origin"] == "triage"]
    assert read and read[0]["task_ids"] == ["task-0001"]
    after = load_ledger(case)
    assert all(after["classes"][c["id"]]["triage_refused"] for c in rest) and out[0]["refused"]
    assert "QUESTION PARTS (what serves names):" in TR.triage_message(case, after, ws02, "s")


def test_the_triage_send_back_of_a_leave_with_no_kind_names_the_kinds_and_no_parameter(case, monkeypatch):
    import core.execution_log as elog
    from agent.item_executor import ItemRun
    from core import evidence_triage as TR
    led = _case(case, monkeypatch)
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    cls = next(c for c in led["classes"].values() if c["item"] == ws02["id"])
    said = []

    def run_item(agent, spec, **kw):
        # The triage model's reply field is "kind"; this decision gives none.
        said.append(kw["on_submit"]({"decisions": [{"decision": "left", "classes": [cls["label"]],
                                                    "reason": "nothing here bears on the incident"}]}, None, False))
        return ItemRun(submit=None, end="submitted")
    monkeypatch.setattr("agent.item_executor.run_item", run_item)
    agent = type("A", (), {"_log": lambda self, e: None, "_turn": 0})()
    TR._triage_as_items(elog.log, case, led, [ws02], {}, agent)
    text, = said                                       # the writer adds the class's own read after the refusal
    assert text.startswith(f"These leaves do not hold: {cls['label']}: {L.EMPTY_KIND}")
    assert text.endswith(". Decide again for those classes only: read_now, read_later, or left with a kind and "
                         "proof that hold.")
    assert "reason_kind" not in text and all(k in text for k in L.STATED_KINDS)


def test_the_coverage_path_parses_sweeps_classifies_and_credits_swept(case, monkeypatch):
    import core.execution_log as elog
    from agent.llm import ChatResponse, ToolCall
    from core import coverage_path as CP
    from core import evidence_triage as TR
    from tests.agent.test_item_executor import _Client
    led = _case(case, monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    classes = [c for c in led["classes"].values() if c["item"] == ws02["id"]]
    TR.apply_triage(elog.log, case, led, ws02, {"decisions": [
        {"decision": "read_now", "classes": [c["label"] for c in classes], "serves": ["coverage"]}]})
    coverage_item = next(i for i in elog.log.work_items() if i["origin"] == "triage")
    assert CP.held(elog.log, load_ledger(case)) == {coverage_item["call_id"]}       # not run as a read yet
    seen = []

    class _Box:
        def call(self, name, args, budget_free=False):
            seen.append((name, args))
            return json.dumps({"rows": [{"x": 1}, {"x": 2}], "_atlas_call_id": 70 + len(seen)}), False
    monkeypatch.setattr(CP, "sweep_calls", lambda values, calls: (["203.0.113.7"] if values and calls and
                        any(c == 71 for c in calls) else [], True))
    client = _Client([ChatResponse(content="", tool_calls=[ToolCall(id="c1", name="submit_coverage", arguments={
        "classes": [{"label": c["label"], "decision": "nothing"} for c in classes]})])])
    agent = type("A", (), {"client": client, "toolbox": _Box(), "_log": lambda self, e: None, "_turn": 0})()
    done = CP.run_pass(agent, case, ["203.0.113.7"])
    assert done["items"] == 1 and done["read"] == 1 and done["swept"] == len(classes) - 1
    after = load_ledger(case)
    hit = next(c for c in after["classes"].values() if c["item"] == ws02["id"]
               and 71 in ((c.get("coverage") or {}).get("calls") or []))
    assert hit["state"] == "relevant" and hit["coverage"]["hits"] == ["203.0.113.7"]
    swept = [c for c in after["classes"].values() if c["item"] == ws02["id"] and c["state"] == "swept"]
    assert swept and all("1 of 1 file(s) parsed and swept for the attacker values known at" in c["reason"]
                         for c in swept)
    assert coverage_item["status"] == "resolved"                                   # taken over
    reads = [i for i in elog.log.work_items() if i["origin"] == "triage" and i["status"] == "due"]
    assert len(reads) == 1 and "attacker values found: 203.0.113.7" in reads[0]["why"]
    from core.evidence_disposition import report_lines
    assert any("parsed and swept" in x for x in report_lines(case))
    # a later attacker value found in a swept class's outputs opens it again
    monkeypatch.setattr(CP, "sweep_calls", lambda values, calls: (["CORP\\\\jane.doe"] if values else [], True))
    opened = CP.reopen_swept(elog.log, case, ["203.0.113.7", "CORP\\\\jane.doe"])
    assert opened and load_ledger(case)["classes"][opened[0]]["state"] == "pending"
    # each class opened again has a read item of its own; the hit's read item keeps its class
    assert sorted(c for i in elog.log.work_items() if i["origin"] == "triage" and i["status"] == "due"
                  for c in i["source_ref"]["classes"]) == sorted([hit["id"], *opened])



def test_two_threads_writing_the_ledger_keep_both_writes_and_a_reader_never_sees_it_empty(case, monkeypatch):
    import threading
    from core.coverage_ledger import update_ledger
    led = _case(case, monkeypatch)
    ids = [c for c in led["classes"]][:2]
    stop, empty = threading.Event(), []

    def writer(cid):
        for n in range(60):
            update_ledger(case, lambda d: d["classes"][cid].update(count=n + 1))

    def reader():
        while not stop.is_set():
            if not (load_ledger(case).get("classes") or {}):
                empty.append(1)
    r = threading.Thread(target=reader)
    r.start()
    ws = [threading.Thread(target=writer, args=(cid,)) for cid in ids]
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    stop.set()
    r.join()
    after = load_ledger(case)
    assert [after["classes"][cid].get("count") for cid in ids] == [60, 60] and not empty


def test_the_beside_workers_are_one_named_setting(monkeypatch):
    from core import frontier_queue as Q
    assert Q.beside_workers() == Q.BESIDE_WORKERS
    monkeypatch.setenv("ATLAS_BESIDE_WORKERS", "2")
    assert Q.beside_workers() == 2



def test_a_class_with_nothing_parsed_or_not_searched_whole_is_never_swept(case, monkeypatch):
    import core.execution_log as elog
    from core import coverage_path as CP
    led = _case(case, monkeypatch)
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    a, b, *rest = [c for c in led["classes"].values() if c["item"] == ws02["id"]]
    parsed = {a["label"]: {"reader": "", "calls": [], "files": 0, "parsed": 0, "rows": 0, "hits": [], "whole": True,
                           "error": "no installed reader for x"},
              b["label"]: {"reader": "r", "calls": [7], "files": 2, "parsed": 2, "rows": 9, "hits": [], "whole": False}}
    out = CP.apply(elog.log, case, ws02, parsed, None, ["203.0.113.7"])
    after = load_ledger(case)
    assert out["swept"] == [] and set(out["unparsed"]) == {a["id"], b["id"]}
    assert after["classes"][a["id"]]["state"] == "pending" and after["classes"][b["id"]]["state"] == "pending"


def test_the_files_no_reader_parsed_are_recorded_apart_from_the_parse_errors(case, monkeypatch):
    import core.execution_log as elog
    from core import coverage_path as CP
    led = _case(case, monkeypatch)
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    a = next(c for c in led["classes"].values() if c["item"] == ws02["id"])
    summary = "2 file(s) no reader declares (e.g. a.xyz, b.xyz)"
    parsed = {a["label"]: {"reader": "r", "calls": [7], "files": 3, "parsed": 1, "rows": 1, "hits": [], "whole": True,
                           "error": "; ".join(["e" * 120] * 3 + [summary]), "unresolved": summary}}
    CP.apply(elog.log, case, ws02, parsed, None, [])
    cov = load_ledger(case)["classes"][a["id"]]["coverage"]
    assert summary not in cov["error"] and cov["unresolved"] == summary     # the cut never costs the summary


def test_a_swept_class_is_reopened_by_a_value_in_any_of_its_parses_however_many(case, monkeypatch):
    import core.execution_log as elog
    from core import coverage_path as CP
    led = _case(case, monkeypatch)
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    a, b, *_rest = [c for c in led["classes"].values() if c["item"] == ws02["id"]]
    n, entries = 201, {}
    for cid in range(1, n + 1):                             # one folder per parse, the value in the last alone
        folder = case / "analysis" / "coverage" / f"parse-{cid}"
        folder.mkdir(parents=True)
        (folder / "out.csv").write_text("Value\n" + ("203.0.113.9" if cid == n else "none") + "\n")
        entries[cid] = {"call_id": cid, "stdout_excerpt": '{"success": true}',
                        "args": json.dumps({"output_dir": str(folder)})}
    sweep = CP.sweep_calls

    def over_the_trace(values, calls):                      # the real sweep, over these parses' trace rows
        with monkeypatch.context() as m:
            m.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())
            return sweep(values, calls)
    monkeypatch.setattr(CP, "sweep_calls", over_the_trace)
    parsed = {a["label"]: {"reader": "r", "calls": list(entries), "files": n, "parsed": n, "rows": 0, "hits": [],
                           "whole": True},
              b["label"]: {"reader": "r", "calls": [1], "files": 1, "parsed": 1, "rows": 0, "hits": [],
                           "whole": True}}
    assert sorted(CP.apply(elog.log, case, ws02, parsed, None, [])["swept"]) == sorted([a["id"], b["id"]])
    assert load_ledger(case)["classes"][a["id"]]["coverage"]["calls"] == list(entries)
    # stored ids fewer than the parses (a ledger written with a cut list): not searched whole
    from core.coverage_ledger import update_ledger
    update_ledger(case, lambda led: led["classes"][b["id"]]["coverage"].update(parsed=2))
    assert sorted(CP.reopen_swept(elog.log, case, ["203.0.113.9"])) == sorted([a["id"], b["id"]])
    after = load_ledger(case)["classes"]
    assert after[a["id"]]["state"] == "pending" and "203.0.113.9 is in its parsed output" in after[a["id"]]["reason"]
    assert after[b["id"]]["state"] == "pending" and "could not be searched whole" in after[b["id"]]["reason"]


def test_the_sweep_searches_each_full_output_and_says_when_one_was_not(tmp_path, monkeypatch):
    from core import coverage_path as CP
    big = tmp_path / "out.txt"
    with open(big, "w") as fh:
        fh.write("x" * ((1 << 20) - 4))                        # the value straddles a chunk border
        fh.write("Jane.Doe logged on\n")
        fh.write("y" * (9 << 20))                                # past any index cap
        fh.write("203.0.113.9\n")
    entries = {1: {"call_id": 1, "stdout_file": str(big), "truncated": True},
               2: {"call_id": 2, "stdout_excerpt": "nothing here", "truncated": False},
               3: {"call_id": 3, "stdout_excerpt": "cut", "truncated": True}}
    monkeypatch.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())
    hits, whole = CP.sweep_calls(["jane.doe", "203.0.113.9", "corp-ws07"], [1, 2])
    assert hits == ["jane.doe", "203.0.113.9"] and whole
    assert CP.sweep_calls(["jane.doe"], [1, 3])[1] is False


def test_coverage_parses_are_stamped_and_earn_no_read_credit(case, monkeypatch):
    import core.execution_log as elog
    from core.artifact_value import _trace_calls
    from core.execution_log import call_source
    _case(case, monkeypatch)
    token = call_source.set("coverage")
    try:
        cid = elog.log.record_tool_call("<py>:ez_evtxecmd C:/Windows/System32/winevt/Logs/Security.evtx", True,
                                        False, 0, 0)
    finally:
        call_source.reset(token)
    plain = elog.log.record_tool_call("<py>:ez_evtxecmd C:/Windows/System32/winevt/Logs/System.evtx", True,
                                      False, 0, 0)
    entry = next(e for e in elog.log._entries if e.get("call_id") == cid)
    assert entry["source"] == "coverage"
    read = [c["call_id"] for c in _trace_calls(case)[0]]
    assert plain in read and cid not in read


def test_a_parse_whose_rows_are_in_its_csv_is_swept_in_the_csv_and_a_cut_excerpt_is_not_whole(tmp_path,
                                                                                               monkeypatch):
    from core import coverage_path as CP
    csv = tmp_path / "EvtxECmd.csv"
    csv.write_text("TimeCreated,UserName\n2031-03-10 14:02:00,jane.doe\n", encoding="utf-8")
    result = json.dumps({"success": True, "stdout": "parsed 1 file", "output_paths": [str(csv)]})
    entries = {1: {"call_id": 1, "stdout_excerpt": result, "truncated": False},
               2: {"call_id": 2, "stdout_excerpt": "x" * 4000, "truncated": False}}
    monkeypatch.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())
    assert CP.sweep_calls(["jane.doe"], [1]) == (["jane.doe"], True)
    assert CP.sweep_calls(["jane.doe"], [2])[1] is False


def test_held_coverage_reads_run_when_nothing_else_is_due(tmp_path, monkeypatch):
    from agent.frontier import FrontierRun
    from core import coverage_path as CP
    from tests.agent.test_frontier_run import Agent, _Box, _Client
    from tests.core.test_incident_map import _case as _icase, _trace
    case = _icase(tmp_path)
    log = _trace(case, monkeypatch)
    held = log.add_work_item("triage", [], "", {"host": "CORP-WS01", "path": "evidence/disk/corp-ws01.raw"}, "t",
                             status="due", source_ref={"kind": "evidence"}, extra_key="triage:held")
    other = log.add_work_item("followup", [], "", {"host": "CORP-WS01"}, "f", status="due",
                              source_ref={"kind": "followup"}, extra_key="followup:x")
    monkeypatch.setattr(CP, "coverage_on", lambda: True)
    monkeypatch.setattr(CP, "held", lambda log, led: {held["call_id"]})
    fr = FrontierRun(Agent(_Client([]), _Box(), case_dir=case, quiet=True))
    assert fr._next_item()["call_id"] == other["call_id"]
    other["status"] = "resolved"
    assert fr._next_item()["call_id"] == held["call_id"]


def test_the_sweep_fails_closed_on_outputs_it_cannot_search(tmp_path, monkeypatch):
    from core import coverage_path as CP
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    inp = case / "evidence" / "Security.evtx"
    inp.write_text("jane.doe")                                   # the input itself is never swept as output
    out_dir = case / "analysis" / "parsed"
    out_dir.mkdir(parents=True)
    other = out_dir / "rows.tsv"
    other.write_text("203.0.113.9\n")
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(case))
    unknown_field = json.dumps({"success": True, "input": str(inp), "result_file": str(other)})
    folder_only = json.dumps({"success": True, "output_dir": str(case / "analysis")})
    broken = '{"success": true, "rows": ['
    entries = {1: {"call_id": 1, "stdout_excerpt": unknown_field}, 2: {"call_id": 2, "stdout_excerpt": folder_only},
               3: {"call_id": 3, "stdout_excerpt": broken}}
    monkeypatch.setattr("core.execution_log.log.index", lambda: type("I", (), {"by_call_id": entries})())
    assert CP.sweep_calls(["203.0.113.9", "jane.doe"], [1]) == (["203.0.113.9"], True)
    assert CP.sweep_calls(["203.0.113.9"], [2])[1] is False
    assert CP.sweep_calls(["203.0.113.9"], [3])[1] is False


def test_the_coverage_path_never_closes_the_item_the_frontier_runs(case, monkeypatch):
    import core.execution_log as elog
    from core import coverage_path as CP
    from core import frontier_queue as Q
    led = _case(case, monkeypatch)
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    c = next(c for c in led["classes"].values() if c["item"] == ws02["id"])
    item = elog.log.add_work_item("triage", [], "", {"host": "CORP-WS02", "path": ws02["path"]}, "t", status="due",
                                  source_ref={"kind": "evidence", "item": ws02["id"], "classes": [c["id"]]},
                                  extra_key="triage:running")
    parsed = {c["label"]: {"reader": "r", "calls": [7], "files": 1, "parsed": 1, "rows": 1, "hits": [], "whole": True}}
    Q.RUNNING.add(item["call_id"])
    try:
        CP.apply(elog.log, case, ws02, parsed, None, [])
    finally:
        Q.RUNNING.discard(item["call_id"])
    assert item["status"] == "due"


# -- a class of a declared media type has readers, so it is never left for want of one --

def test_the_readers_of_an_extension_include_the_declared_readers_of_its_type():
    from core.evidence_leave import readers_for
    assert "misc.olevba_scan" in readers_for("doc") and "misc.olevba_scan" in readers_for("docx")
    assert readers_for("zip") == ["archive.zip_extract"]
    assert "steg.extract" in readers_for("jpg") and "strings.exiftool_metadata" in readers_for("jpg")
    assert "ez.evtxecmd" in readers_for("evtx")                      # the parameter route is untouched
    assert readers_for("txt") and all("strings" in r for r in readers_for("txt"))


def test_a_class_of_a_declared_media_type_needs_two_failed_reader_calls_and_is_never_unrelated(case, monkeypatch):
    """A ledger class is an artefact class; one whose member names are of a
    declared media type has readers (the class route resolves by member
    name), so the leaves that rest on "no reader" are refused for it as
    for an event log."""
    led = _case(case, monkeypatch)
    ws03 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    cls = next(c for c in led["classes"].values() if c["item"] == ws03["id"])
    cls["names"] = ["photo1.jpg", "photo2.jpg"]
    r = L.check_leave(case, led, cls["id"], "unreadable", "the readers that take its format cannot read it")
    assert not r["ok"] and "two failed calls" in r["error"] and "steg.extract" in r["error"]
    r = L.check_leave(case, led, ws03["id"], "unrelated_content", "it holds only photographs no reader parses")
    assert not r["ok"] and "registered readers parse its classes" in r["error"]
    from core import evidence_triage as TR
    assert f"- {cls['label']} ({cls['files']} files; reader: yes)" in TR.triage_message(case, led, ws03, "s")


def test_refused_calls_and_host_faults_never_make_an_item_unreadable(case, monkeypatch):
    import core.execution_log as elog
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    ids = []
    for fc in ("gate_refusal", "analyst_error", "expected_nonzero", "disk_floor", "sudo_auth"):
        cid = elog.log.record_tool_call(f"<py>:tsk_tsk_fls {path}", False, False, 0, 1, stderr="no fs")
        elog.log.annotate_tool_call(cid, failure_class=fc)
        ids.append(str(cid))
    ids.append(str(elog.log.record_tool_call(f"<py>:tsk_tsk_fls {path}", False, False, 0, 1, stderr="no fs",
                                             timed_out=True)))
    ids.append(str(elog.log.record_tool_call(f"<py>:tsk_tsk_fls {path}", False, False, 0, 1, stderr="stopped",
                                             interrupted=True)))
    with patch.object(L, "readers_for", lambda fmt: []):
        r = L.check_leave(case, led, path, "unreadable", "its filesystem does not open with any reader", ids)
        assert not r["ok"] and "the proof holds 0" in r["error"]


def test_a_question_answered_reason_is_refused_under_every_kind_and_a_duplicate_keeps_its_own_word(case, monkeypatch):
    """A reason resting on a question or a report is never why evidence
    cannot help, whatever kind names it. The phrase a kind's own vocabulary
    uses stays: a duplicate is the copy another supersedes. "not needed for"
    is a relevance claim and is refused under unreadable too."""
    led = _case(case, monkeypatch)
    ws03 = _item(led, "corp-ws03.raw")
    for kind in ("other_scope", "outside_window", "unreadable", "unrelated_content"):
        r = L.check_leave(case, led, ws03, kind, "the question is answered from the other hosts' logs already")
        assert not r["ok"] and "rests on a question or a report" in r["error"], kind
    r = L.check_leave(case, led, ws03, "unreadable", "the filesystem is not needed for the timeline we built")
    assert not r["ok"] and "rests on a question or a report" in r["error"]
    from core.hash_index import _save
    _save(str(case), {"ab" * 32: [{"path": ws03, "source": "evidence"},
                                  {"path": _item(led, "corp-ws02.raw"), "source": "evidence"}]})
    assert L.check_leave(case, led, ws03, "duplicate_of", "this raw copy is superseded by the other image of the same disk",
                         [_item(led, "corp-ws02.raw")])["ok"]


def test_other_scope_on_a_one_host_case_names_the_only_host(case, monkeypatch):
    """A case with one host has nothing outside its scope: other_scope is
    refused naming that host, also when the host comes from the evidence
    folders (no Evidence Links table)."""
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1",
                                                     T_NEW, 70000)]})
    (case / "CASE.md").write_text("# Case: CASE-A\n\n**Case ID:** CASE-A\n", encoding="utf-8")
    from core.evidence_links import sync_evidence_links
    sync_evidence_links(case, persist=True)                       # evidence/disk -> the one host "disk"
    led = build_coverage_ledger(case)
    r = L.check_leave(case, led, _item(led, "corp-ws01.raw"), "other_scope",
                      "the image belongs to a machine nobody asked about here")
    assert not r["ok"] and "disk is this case's only host" in r["error"]


def test_a_disposition_names_its_host_by_an_image_file_name(case, monkeypatch):
    """The hosts argument of a disposition takes any name a call may give
    the host (an image's file name, its stem): the class is found on that
    host instead of 'no class of this case'."""
    led = _case(case, monkeypatch)
    label = next(c["label"] for c in led["classes"].values() if c.get("host") == "CORP-WS03")
    by_name = L.classes_by_handle(led, label, ["corp-ws03.raw"], case)
    by_label = L.classes_by_handle(led, label, ["CORP-WS03"], case)
    assert by_name and [c["id"] for c in by_name] == [c["id"] for c in by_label]


# ── the format classes counted by suffix (a mail store, a capture) ───────

PST = "Users/john.roe/Documents/Outlook Files/archive.pst"
PCAP = "captures/trace.pcap"
EVTX = "Windows/System32/winevt/Logs/Security.evtx"


T_PST, T_PCAP = "1923696000", "1922832000"        # 2030-12-17, 2030-12-07: each member its own mtime


def _suffix_case(case, monkeypatch):
    """CORP-WS03 with a mail store and a capture, which the class column
    never labels: the ledger counts them by suffix."""
    led = _case(case, monkeypatch, ws03=[_b(EVTX, "200-128-1", T_OLD, 70000), _b(PST, "310-128-1", T_PST, 65536),
                                         _b(PCAP, "311-128-1", T_PCAP, 24576)])
    item = next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))
    units = {c["label"]: c for c in led["classes"].values() if c["item"] == item["id"]}
    assert {"email", "pcap"} <= set(units), sorted(units)
    return led, item, units


def test_class_member_where_and_suffix_label_state_the_one_member_rule():
    from core.evidence_disposition import NOT_REFUTED, class_member_where, suffix_classes, suffix_label
    sql, args = class_member_where("Email")
    sufs = suffix_classes()["email"]
    # The index folds the case on both sides (NOCASE, LIKE): no function per
    # row; a suffix member is one its head did not refute.
    assert sufs and sql == ("(class = ? COLLATE NOCASE OR class = ? COLLATE NOCASE OR (("
                            + " OR ".join(["name LIKE ?"] * len(sufs)) + f") AND {NOT_REFUTED}))")
    assert args == ["Email", "Email (appears empty)", *[f"%{s}" for s in sufs]]
    assert class_member_where("Registry Hive") == ("(class = ? COLLATE NOCASE OR class = ? COLLATE NOCASE)",
                                                   ["Registry Hive", "Registry Hive (appears empty)"])
    assert suffix_label("x.PST") == "email" and suffix_label("Captures/Trace.PCAPNG") == "pcap"
    assert suffix_label("a.txt") == "" and suffix_label("") == "" and suffix_label("x.pst", refuted=True) == ""


def test_a_suffix_class_is_seen_by_every_status_consumer(case, monkeypatch):
    from core.contents_index import class_handles
    led, item, units = _suffix_case(case, monkeypatch)
    for label, fmt, reader, path, end in (("email", "pst", "misc.pff_export", PST, "2030-12-17 00:00:00"),
                                          ("pcap", "pcap", "net.tcpdump_read", PCAP, "2030-12-07 00:00:00")):
        u = units[label]
        # The unit carries a member name per suffix present, so the per-turn
        # reader lookup names its readers without an index query.
        assert u["names"] == [path.rsplit("/", 1)[-1]]
        with patch.object(L, "_index", side_effect=AssertionError("an index query")):
            readers, known = L.unit_readers(case, "class", u, item)
        assert reader in readers and known, (label, readers, known)
        readers, known = L.unit_readers(case, "class", u, item, whole=True)
        assert reader in readers and known, (label, readers, known)
        assert L.unit_format(case, "class", u, item) == fmt
        assert L.data_end(case, "class", u, item) == end                        # its own member's mtime
        assert L._empty(case, "class", u, item) == "a live file of this class does not appear empty"
        handles, total = class_handles(case, "CORP-WS03", label)
        assert total == 1 and len(handles) == 1 and handles[0].endswith(path), handles
    # A model's unreadable leave of a readable mail store needs two failed
    # calls by its readers; it is no longer refused for an unknown format.
    no = L.check_leave(case, led, units["email"]["id"], "unreadable", "no installed reader opens its mail store at all")
    assert not no["ok"] and "two failed calls on this pst" in no["error"] and "the proof holds 0" in no["error"]


def test_class_members_keep_the_member_set_the_clause_had_before(case, monkeypatch):
    from contextlib import closing

    from core.evidence_disposition import suffix_classes
    _led, item, units = _suffix_case(case, monkeypatch)
    evtx_label = next(lab for lab in units if lab not in ("email", "pcap"))
    with closing(L._index(case)) as con:
        for label in ("email", evtx_label):
            # The clause as every consumer wrote it before it was shared.
            sufs = suffix_classes().get(label) or []
            where = ("origin = 'image' AND image = ? AND is_dir = 0 AND version_of IS NULL AND "
                     "(lower(class) = ? OR lower(class) = ?" + "".join(" OR lower(name) LIKE ?" for _ in sufs) + ")")
            args = [item["path"], label.casefold(), label.casefold() + " (appears empty)", *[f"%{s}" for s in sufs]]
            before = {("entry", int(r[0])) for r in con.execute(f"SELECT id FROM entries WHERE {where}", args)}
            assert before and L._class_members(case, units[label], item)["ids"] == before, label
            # A label in another case names the same members.
            assert L._class_members(case, {**units[label], "label": label.upper()}, item)["ids"] == before, label
    assert L._class_members(case, units["email"], item)["names"] == {"archive.pst"}


def test_an_entry_in_two_classes_is_swept_and_targeted_under_both(case, monkeypatch):
    """The member rule is an OR: a file a folder rule labels (the class
    column) whose name also ends in a format suffix is a member of both
    classes. The sweep files its path under both labels (a leave of either
    class meets an attacker entity in it), and a work item on it names both
    class units (it retires when both are decided)."""
    from core import work_order as W
    cap = "Windows/Prefetch/odd.cap"
    led = _case(case, monkeypatch, ws03=[_b(cap, "330-128-1", T_OLD, 24576), _b("captures/TRACE.PCAP", "331-128-1", T_OLD, 24576)])
    item = _ws03(led)
    units = {c["label"]: c for c in led["classes"].values() if c["item"] == item["id"]}
    column = next(lab for lab in units if lab != "pcap")
    assert L._class_members(case, units["pcap"], item)["names"] == {"odd.cap", "trace.pcap"}    # a suffix in any case
    assert L._class_members(case, units[column], item)["names"] == {"odd.cap"}
    _attacker(case, "odd.cap")
    L._ATTACKER_MEMO.clear()
    L._SWEEP_MEMO.clear()
    for label in ("pcap", column):
        r = L.check_leave(case, led, units[label]["id"], "outside_window", "its data is older than the stated start of the incident")
        assert not r["ok"] and f"odd.cap in evidence/disk/corp-ws03.raw::{cap}" in r["error"], (label, r)
    got = W._target_classes({"target": {"path": item["path"], "inner_path": cap}}, str(case), W._ledger_classes(case))
    assert got and {c["id"] for c in got} == {units["pcap"]["id"], units[column]["id"]}


def test_the_sweep_sees_an_attacker_entity_in_a_suffix_class_path(case, monkeypatch):
    led, _item, units = _suffix_case(case, monkeypatch)
    _attacker(case, "archive.pst")
    r = L.check_leave(case, led, units["email"]["id"], "outside_window", "its data is older than the stated start of the incident")
    assert not r["ok"] and f"archive.pst in evidence/disk/corp-ws03.raw::{PST}" in r["error"]
    ok = L.check_leave(case, led, units["pcap"]["id"], "outside_window", "its data is older than the stated start of the incident")
    assert ok["ok"], ok


def test_code_no_reader_judges_a_suffix_class_by_the_reader_table(case, monkeypatch):
    from core import evidence_disposition as D
    from core import evidence_triage as TR
    led, item, units = _suffix_case(case, monkeypatch)
    assert D._code_no_reader(case, led) == []                      # readers declare pst and pcap
    assert "- email (1 files; reader: yes)" in TR.triage_message(case, led, item, "s")
    for c in led["classes"].values():
        c.pop("no_reader_key", None)                               # judge again under another table
    with patch("tools.tool_capabilities.input_name_declarations", lambda tools=None: []), \
            patch("tools.tool_capabilities.readers_by_format", lambda tools: {"pst": []}):
        left = D._code_no_reader(case, led)
    assert units["email"]["id"] in left and units["pcap"]["id"] not in left, left   # pcap: declared by no channel


def test_a_work_item_on_a_suffix_member_maps_to_its_format_class(case, monkeypatch):
    from core import work_order as W
    _led, item, units = _suffix_case(case, monkeypatch)
    classes = W._ledger_classes(case)
    got = W._target_classes({"target": {"path": item["path"], "inner_path": PST}}, str(case), classes)
    assert got and [c["id"] for c in got] == [units["email"]["id"]]
    plain = W._target_classes({"target": {"path": item["path"], "inner_path": EVTX}}, str(case), classes)
    assert plain and all(c["label"] not in ("email", "pcap") for c in plain)


# ── the sweep's terms: a value by the shape of what it names ─────────────

_KIT_DC = "C:\\Users\\jane.doe\\AppData\\Roaming\\kit\\DC"
_DOWNLOAD = "C:\\Users\\jane.doe\\Downloads\\svc_kit.exe"
_RUN_KEY = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
_WS03_SHAPES = [_b("Users/john.roe/AppData/Local/Adobe/Color/DC/cache.bin", "300-128-1", T_OLD),
                _b("Users/john.roe/AppData/Roaming/kit/DC/run.bin", "301-128-1", T_OLD),
                _b("Windows/svc_kit.exe", "302-128-1", T_OLD),
                _b("Users/jane.doe/ntuser.dat", "303-128-1", T_OLD),
                _b("Program Files/x/DC/a.dll", "304-128-1", T_OLD),
                _b("DC/run.bin", "305-128-1", T_OLD),
                _b("Windows/System32/Tasks/Updater", "306-128-1", T_OLD)]
_HEAD = "time,host,image\n"


def _ws03(led):
    return next(i for i in led["items"].values() if i["path"].endswith("corp-ws03.raw"))


def _typed(case, rows):
    """A current belief typing ``rows`` ({type, value}) as the attacker's."""
    c = add_claim(case, "The attacker's artefacts were seen on CORP-WS01 at 2031-03-10 14:05:00.",
                  confidence="LIKELY", host="CORP-WS01", enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{**r, "side": "attacker"} for r in rows])
    L._ATTACKER_MEMO.clear()
    L._SWEEP_MEMO.clear()


def _row(i, cell):
    return f"2031-03-10 10:00:{i:02d},CORP-WS03,{cell}\n"


def _export_files(case, monkeypatch, files: dict):
    """Several invented exports of CORP-WS03 (name -> csv text)."""
    (case / "exports").mkdir(exist_ok=True)
    for name, text in files.items():
        (case / "exports" / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(L, "_host_exports",
                        lambda c, h: [f"exports/{n}" for n in files] if str(h).casefold() == "corp-ws03" else [])


def _by_value(hits):
    out: dict = {}
    for h in hits:
        v, _sep, where = h.rpartition(" in ")
        out.setdefault(v, set()).add(where)
    return out


def test_the_sweep_matches_a_folder_by_its_two_components_and_a_file_by_its_name(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=_WS03_SHAPES)
    item = _ws03(led)
    img = item["path"]
    L._SWEEP_MEMO.clear()
    L._FILE_SHAPE_MEMO.clear()

    def one(v):
        return L.sweep(case, "item", item, item, [v])
    # A folder: its parent and its name, never the name alone (not the
    # Adobe cache folder named DC, not Program Files/x/DC).
    assert one(_KIT_DC) == [f"{_KIT_DC} in {img}::Users/john.roe/AppData/Roaming/kit/DC/run.bin"]
    # A file: its name, wherever it lies.
    assert one(_DOWNLOAD) == [f"{_DOWNLOAD} in {img}::Windows/svc_kit.exe"]
    # A drive's root folder: the first component.
    assert one("C:\\DC") == [f"C:\\DC in {img}::DC/run.bin"]
    # Two folder values with the same two components: two hit lines.
    two = L.sweep(case, "item", item, item, ["C:\\A\\kit\\DC", "D:\\B\\kit\\DC"])
    assert [h.rpartition(" in ")[0] for h in two] == ["C:\\A\\kit\\DC", "D:\\B\\kit\\DC"]
    assert all(h.endswith("::Users/john.roe/AppData/Roaming/kit/DC/run.bin") for h in two)


def test_a_root_folder_is_found_behind_a_drive_letter_folder_too(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=[_b("C/DC/run.bin", "300-128-1", T_OLD), _b("C/x/DC/a.dll", "301-128-1", T_OLD)])
    item = _ws03(led)
    L._SWEEP_MEMO.clear()
    L._FILE_SHAPE_MEMO.clear()
    assert L.sweep(case, "item", item, item, ["C:\\DC"]) == [f"C:\\DC in {item['path']}::C/DC/run.bin"]
    assert L.listing_match(("root", ("dc",), "c:"), "c:/dc/run.bin")
    assert not L.listing_match(("root", ("dc",), "c:"), "d/dc/run.bin")


def test_an_account_matches_by_its_name_part_and_a_typed_value_by_its_last_component(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=_WS03_SHAPES)
    item = _ws03(led)
    _typed(case, [{"type": "account", "value": "CORP\\jane.doe"}, {"type": "task", "value": "\\Updater"},
                  {"type": "registry", "value": _RUN_KEY}])
    terms = L.terms_for(case, L.attacker_entities(case))
    assert terms["CORP\\jane.doe"] == ("name", ("jane.doe",), "")
    assert L.entity_term("corp/jane.doe", "account") == ("name", ("jane.doe",), "")       # either separator
    # A task and a registry key keep the name rule: the map's kind_as_typed
    # reaches the term, so no filesystem shape is read into them.
    assert terms["\\Updater"] == ("name", ("updater",), "")
    assert terms[_RUN_KEY] == ("name", ("updater",), "")
    hits = L.sweep(case, "item", item, item, L.attacker_entities(case))
    assert f"CORP\\jane.doe in {item['path']}::Users/jane.doe/ntuser.dat" in hits
    assert f"\\Updater in {item['path']}::Windows/System32/Tasks/Updater" in hits


def test_an_extensionless_path_is_a_file_when_a_listing_holds_it_as_one(case, monkeypatch):
    tool = "C:\\Users\\jane.doe\\tools\\svc_kit"
    led = _case(case, monkeypatch, ws03=[_b("Users/jane.doe/tools/svc_kit", "300-128-1", T_OLD),
                                         _b("Windows/svc_kit", "301-128-1", T_OLD)])
    item = _ws03(led)
    L._SWEEP_MEMO.clear()
    L._FILE_SHAPE_MEMO.clear()
    terms = L.terms_for(case, [tool, tool + "\\", "http://203.0.113.9/kit/DC", "svc_kit.exe", "C:\\x\\v1.2",
                               "C:\\DC", "\\opt", "C:\\"])
    assert terms[tool] == ("name", ("svc_kit",), "")                    # the listing holds it as a file
    assert terms[tool + "\\"] == ("folder", ("tools", "svc_kit"), "")   # a trailing separator says folder
    assert terms["http://203.0.113.9/kit/DC"] == ("name", ("http://203.0.113.9/kit/dc", "203.0.113.9"), "")   # by its host
    assert terms["svc_kit.exe"] == ("name", ("svc_kit.exe",), "")
    assert terms["C:\\x\\v1.2"] == ("name", ("v1.2",), "")              # a dotted name keeps the name rule
    assert terms["C:\\DC"] == ("root", ("dc",), "c:") and terms["\\opt"] == ("root", ("opt",), "")
    assert terms["C:\\"] == ("name", ("c:\\",), "")
    # Relocated under another parent, the file is still found by its name.
    assert L.listing_match(terms[tool], "windows/svc_kit")
    hits = L.sweep(case, "item", item, item, [tool])
    assert len(hits) == 1 and hits[0].startswith(f"{tool} in {item['path']}::")


def test_an_extensionless_path_no_listing_holds_as_a_file_is_a_folder(case, monkeypatch):
    tool = "C:\\Users\\jane.doe\\tools\\svc_kit"
    led = _case(case, monkeypatch, ws03=[_b("Windows/svc_kit", "301-128-1", T_OLD),
                                         _b("Windows/tools/svc_kit/a.dll", "302-128-1", T_OLD)])
    item = _ws03(led)
    L._SWEEP_MEMO.clear()
    L._FILE_SHAPE_MEMO.clear()
    queries: list = []
    real = L._listed_files
    monkeypatch.setattr(L, "_listed_files", lambda c, vals: (queries.append(list(vals)), real(c, vals))[1])
    assert L.terms_for(case, [tool])[tool] == ("folder", ("tools", "svc_kit"), "")
    assert L.terms_for(case, [tool, "C:\\x\\other"]) == {tool: ("folder", ("tools", "svc_kit"), ""),
                                                        "C:\\x\\other": ("folder", ("x", "other"), "")}
    assert queries == [[tool], ["C:\\x\\other"]]                         # one batch per set of new values
    assert L.sweep(case, "item", item, item, [tool]) == [f"{tool} in {item['path']}::Windows/tools/svc_kit/a.dll"]


def test_the_exports_are_read_by_the_terms_own_strings_and_a_bounded_re_check(case, monkeypatch):
    led = _case(case, monkeypatch)
    item = _ws03(led)
    _typed(case, [{"type": "path", "value": _KIT_DC}, {"type": "path", "value": _DOWNLOAD},
                  {"type": "path", "value": "C:\\DC"}, {"type": "account", "value": "CORP\\jane.doe"},
                  {"type": "registry", "value": _RUN_KEY}])
    vals = L.attacker_entities(case)
    assert set(vals) == {_KIT_DC, _DOWNLOAD, "C:\\DC", "CORP\\jane.doe", _RUN_KEY}
    _export_files(case, monkeypatch, {
        # The generic last component in a DN, a host cell, a role cell, a
        # product name, another folder named DC: no hit for the kit folder.
        "noise.csv": _HEAD + _row(0, "CN=jane.doe;OU=Users;DC=corp;DC=example") + _row(1, "CORP-DC") + _row(2, "DC")
                     + _row(3, "C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat.exe")
                     + _row(4, "C:\\Users\\john.roe\\AppData\\Local\\Adobe\\Color\\DC\\cache.bin")
                     + _row(5, "C:\\Program Files\\x\\DC\\a.dll"),
        "near.csv": _HEAD + _row(6, "C:\\Users\\jane.doe\\AppData\\Roaming\\kit\\DCOM\\x.dll"),   # the re-check
        "folder.csv": _HEAD + _row(7, _KIT_DC),
        "member.csv": _HEAD + _row(8, _KIT_DC + "\\run.bin"),
        "escaped.csv": _HEAD + _row(9, '"' + _KIT_DC.replace("\\", "\\\\") + '"'),
        "cmd.csv": _HEAD + _row(10, "cmd.exe /c svc_kit.exe -install"),
        "binpath.csv": _HEAD + _row(11, "binPath= svc_kit.exe"),
        "moved.csv": _HEAD + _row(12, "C:\\Windows\\svc_kit.exe"),
        "root.csv": _HEAD + _row(13, "C:\\DC\\run.bin"),
        # A collection keeps the volume under a drive-letter folder; a folder
        # whose name ends in the drive's letter is not that drive.
        "collected.csv": _HEAD + _row(16, "E:\\triage\\CORP-WS03\\C\\DC\\run.lnk"),
        "music.csv": _HEAD + _row(17, "D:\\Music\\DC\\a.mp3"),
        "account.csv": "time,domain,user\n2031-03-10 10:00:14,CORP,jane.doe\n",
        "runkey.csv": "time,key,value\n2031-03-10 10:00:15,HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,Updater\n",
    })

    def run():
        L._SWEEP_MEMO.clear()
        return sorted(L.sweep(case, "item", item, item, vals))
    hits = run()
    by = _by_value(hits)
    assert by[_KIT_DC] == {"exports/folder.csv", "exports/member.csv", "exports/escaped.csv"}
    assert by[_DOWNLOAD] == {"exports/cmd.csv", "exports/binpath.csv", "exports/moved.csv"}
    assert by["C:\\DC"] == {"exports/root.csv", "exports/collected.csv"}
    assert "exports/account.csv" in by["CORP\\jane.doe"]
    assert by[_RUN_KEY] == {"exports/runkey.csv"}          # key path and value name in separate cells
    # The same hits whichever engine counts: grep, the row loop, the regex count.
    import tools.tabular as TB
    with patch.object(TB, "_grep_ready", lambda *a, **k: None):
        assert run() == hits
        monkeypatch.setenv("ATLAS_ESTATE_COUNT_NATIVE", "0")
        assert run() == hits


def test_a_drives_root_folder_is_read_where_a_row_writes_the_volume_root_without_the_letter(case, monkeypatch):
    led = _case(case, monkeypatch)
    item = _ws03(led)
    root = "C:\\PerfLogs"
    _typed(case, [{"type": "path", "value": root}])
    term = ("root", ("perflogs",), "c:")
    assert L.terms_for(case, [root]) == {root: term}
    # The prefilter: the name behind a separator, which every spelling holds.
    assert L._export_strings(term) == [("\\perflogs", "folder"), ("/perflogs", "folder")]
    held = {
        "drive.csv": _row(0, "C:\\PerfLogs\\svc_kit.exe"),
        "collected.csv": _row(1, "E:\\triage\\CORP-WS03\\C\\PerfLogs\\run.lnk"),
        "share.csv": _row(2, "copy svc_kit.exe \\\\CORP-WS03\\C$\\PerfLogs\\"),
        "mft.csv": _row(3, ".\\PerfLogs,svc_kit.exe"),                       # parent path and name in two cells
        "prefetch.csv": _row(4, "\\VOLUME{01d7aa00bb11cc22-90ab12cd}\\PERFLOGS\\SVC_KIT.EXE"),
        "guid.csv": _row(5, "\\\\?\\Volume{6f1a2b3c-0000-4000-8000-00aa11bb22cc}\\PerfLogs\\a.dll"),
        "device.csv": _row(6, "\\Device\\HarddiskVolume3\\PerfLogs\\svc_kit.exe"),
        "shadow.csv": _row(7, "\\Device\\HarddiskVolumeShadowCopy2\\PerfLogs\\svc_kit.exe"),
        "variable.csv": _row(8, "%SystemDrive%\\PerfLogs\\svc_kit.exe"),
        "volrel.csv": _row(9, "\\PerfLogs\\svc_kit.exe"),                    # the cell starts at the root
        "token.csv": _row(10, "cmd.exe /c dir \\PerfLogs"),
        "option.csv": _row(11, "svc_kit.exe --out=/PerfLogs/a.bin"),
        "escaped.csv": _row(12, '"\\\\PerfLogs\\\\a.bin"'),
        "body.csv": "md5|name|inode\n0|/PerfLogs/svc_kit.exe|300\n",
    }
    dropped = {
        "nested.csv": _row(20, "C:\\Users\\jane.doe\\AppData\\Local\\PerfLogs\\a.txt"),
        "escnested.csv": _row(21, '"C:\\\\Users\\\\Local\\\\PerfLogs\\\\a"'),
        "otherdrive.csv": _row(22, "D:\\PerfLogs\\a.txt"),
        "othershare.csv": _row(23, "\\\\CORP-WS03\\D$\\PerfLogs\\a.txt"),
        "parens.csv": _row(24, "C:\\Program Files (x86)\\PerfLogs\\a"),
        "parent.csv": _row(25, "..\\PerfLogs\\a"),
        "url.csv": _row(26, "https://files.example.com/PerfLogs/a"),
        "namedshare.csv": _row(27, "\\\\CORP-FS01\\PerfLogs\\a"),
        "longer.csv": _row(28, "C:\\PerfLogs2\\a"),
        # The stated ceilings: the name alone in a cell (the folder's own
        # file-table row), a share-relative cell, another tool's prefix.
        "ownrow.csv": _row(29, ".,PerfLogs"),
        "sharerel.csv": _row(30, "PerfLogs\\svc_kit.exe"),
        "prefixed.csv": _row(31, "NTFS:\\PerfLogs\\a"),
    }
    _export_files(case, monkeypatch, {n: (t if n == "body.csv" else _HEAD + t) for n, t in {**held, **dropped}.items()})

    def run():
        L._SWEEP_MEMO.clear()
        return _by_value(L.sweep(case, "item", item, item, [root])).get(root, set())
    want = {f"exports/{n}" for n in held}
    assert run() == want
    # The same hits whichever engine counts: grep, grep under the regex
    # guard (the pattern holds a "$": the row loop), the row loop, the regex count.
    import tools.tabular as TB
    monkeypatch.setenv("ATLAS_GREP_GUARD_TOKENS", "0")
    assert run() == want
    monkeypatch.delenv("ATLAS_GREP_GUARD_TOKENS")
    with patch.object(TB, "_grep_ready", lambda *a, **k: None):
        assert run() == want
        monkeypatch.setenv("ATLAS_ESTATE_COUNT_NATIVE", "0")
        assert run() == want


def test_the_native_pass_gets_a_folders_two_components_never_its_name(case, monkeypatch):
    led = _case(case, monkeypatch)
    item = _ws03(led)
    _export_files(case, monkeypatch, {"a.csv": _HEAD + _row(0, "x")})
    import tools.tabular as TB
    seen: list = []
    real = TB.count_values
    monkeypatch.setattr(TB, "count_values", lambda cd, values, sources, kinds=None: (
        seen.append((list(values), dict(kinds or {}))), real(cd, values, sources, kinds))[1])
    L._SWEEP_MEMO.clear()
    L.sweep(case, "item", item, item, [_KIT_DC, _DOWNLOAD])
    ((values, kinds),) = seen
    assert values == ["kit\\dc", "kit/dc", "kit\\\\dc", "svc_kit.exe"]
    assert kinds == {"kit\\dc": "folder", "kit/dc": "folder", "kit\\\\dc": "folder", "svc_kit.exe": "value"}


def test_the_count_memo_is_keyed_by_the_term_so_a_kind_change_recounts(case, monkeypatch):
    tool = "C:\\Users\\jane.doe\\tools\\svc_kit"
    led = _case(case, monkeypatch)
    item = _ws03(led)
    _export_files(case, monkeypatch, {"svc.csv": "time,host,cmd\n2031-03-10 10:00:00,CORP-WS03,"
                                                 "sc create svc_kit binPath= C:\\x\\a.exe\n"})
    L._SWEEP_MEMO.clear()
    L._FILE_SHAPE_MEMO.clear()
    assert L.sweep(case, "item", item, item, [tool]) == []           # untyped: a folder; the row names none
    monkeypatch.setattr(L, "_attacker_entities", lambda c: ([tool], {tool: "service"}))
    L._ATTACKER_MEMO.clear()
    # A service keeps the name rule; the sweep memo was not cleared: the
    # count's key carries the term.
    assert L.sweep(case, "item", item, item, [tool]) == [f"{tool} in exports/svc.csv"]


def test_two_values_that_share_a_string_both_take_its_hit(case, monkeypatch):
    led = _case(case, monkeypatch)
    item = _ws03(led)
    _typed(case, [{"type": "account", "value": "CORP\\jane.doe"}, {"type": "path", "value": "C:\\Users\\x\\jane.doe"}])
    _export_files(case, monkeypatch, {"logons.csv": "time,domain,user\n2031-03-10 10:00:14,CORP,jane.doe\n"})
    hits = L.sweep(case, "item", item, item, L.attacker_entities(case))
    assert sorted(hits) == ["C:\\Users\\x\\jane.doe in exports/logons.csv", "CORP\\jane.doe in exports/logons.csv"]


def test_a_reopen_pass_reaches_a_folder_value_under_the_folder_rule(case, monkeypatch):
    log, item = _left_ws03(case, monkeypatch, [_b("Users/john.roe/AppData/Local/Adobe/Color/DC/cache.bin", "300-128-1", T_OLD),
                                               _b("Users/john.roe/AppData/Roaming/kit/DC/run.bin", "301-128-1", T_OLD)])
    assert L.reopen_left(log, case) == []
    _attacker(case, _KIT_DC, "path")
    L._SWEEP_MEMO.clear()
    assert L.reopen_left(log, case) == [item["id"]]
    unit = load_ledger(case)["items"][item["id"]]
    assert unit["state"] == "pending" and "kit/DC/run.bin" in unit["reason"] and "Adobe" not in unit["reason"]


def test_a_url_is_read_in_a_listing_by_its_host_never_by_the_file_it_names(case, monkeypatch):
    """A URL is read in export rows as written and in a listing path by its
    host (alone, or before the URL's path tail). The file or folder its path
    names matches nothing: a file of that name stands on any volume. A
    single-label host is a word any path can hold and matches nothing."""
    url, gate, site = "http://203.0.113.9/kit/svc_kit.exe?id=4", "http://203.0.113.9/gate/", "https://files.example.com/"
    short, mirror, lan = "http://dl.example.net/1.txt", "http://cdn.example.org:8080/a/1.txt", "http://intranet/1.txt"
    led = _case(case, monkeypatch, ws03=[_b("Users/jane.doe/Downloads/svc_kit.exe", "300-128-1", T_OLD),
                                         _b("Users/jane.doe/gate/notes.txt", "301-128-1", T_OLD),
                                         _b("Users/jane.doe/site/files.example.com/index.html", "302-128-1", T_OLD),
                                         _b("Program Files/pkg/package_data/1.txt", "303-128-1", T_OLD),
                                         _b("Users/jane.doe/mirror/cdn.example.org/a/1.txt", "304-128-1", T_OLD),
                                         _b("Users/jane.doe/intranet/1.txt", "305-128-1", T_OLD)])
    item = _ws03(led)
    _typed(case, [{"type": "url", "value": v} for v in (url, gate, site, short, mirror, lan)])
    _export_files(case, monkeypatch, {"proxy.csv": _HEAD + _row(0, "GET " + url),
                                      "files.csv": _HEAD + _row(1, "C:\\Windows\\svc_kit.exe")})
    vals = L.attacker_entities(case)
    terms = L.terms_for(case, vals)
    assert terms[url] == ("name", (url, "203.0.113.9"), "")
    assert terms[gate] == ("name", (gate, "203.0.113.9"), "")
    assert terms[site] == ("name", (site, "files.example.com"), "")
    assert terms[short] == ("name", (short, "dl.example.net"), "")
    assert terms[mirror] == ("name", (mirror, "cdn.example.org"), "")
    assert terms[lan] == ("name", (lan,), "")
    by = _by_value(L.sweep(case, "item", item, item, vals))
    img = item["path"]
    # The listing holds svc_kit.exe and three files named 1.txt: none is the URL's.
    assert by == {url: {"exports/proxy.csv"},
                  site: {f"{img}::Users/jane.doe/site/files.example.com/index.html"},
                  mirror: {f"{img}::Users/jane.doe/mirror/cdn.example.org/a/1.txt"}}


@pytest.mark.parametrize("listed,left", [("Program Files/pkg/package_data/1.txt", True),
                                         ("Users/jane.doe/mirror/dl.example.net/1.txt", False)])
def test_a_same_named_file_does_not_block_a_leave_through_a_url(case, monkeypatch, listed, left):
    """The leave of an item whose listing holds a file named as an attacker
    URL's last segment is not refused by the sweep; one whose listing holds
    the URL's host is."""
    led = _case(case, monkeypatch, ws03=[_b(listed, "303-128-1", T_OLD)])
    _typed(case, [{"type": "url", "value": "http://dl.example.net/1.txt"}])
    res = L.check_leave(case, led, _item(led, "corp-ws03.raw"), "outside_window",
                        "its data ends before the stated start of the incident")
    assert res["ok"] is left, res
    if not left:
        assert f"http://dl.example.net/1.txt in {_item(led, 'corp-ws03.raw')}::{listed}; read it" in res["error"]


@pytest.mark.parametrize("map_on", ["1", "0"])
def test_a_value_a_row_types_file_is_a_file_whatever_its_extension(case, monkeypatch, map_on):
    """Where the shape cannot say, the declared type does: an extensionless
    path a current row types file travels by its name (no listing holds it
    at its own path; its copy under another parent is found), typed path it
    keeps the folder rule, and a value typed twice takes the wider rule.
    The same with the map, which folds path and file rows into one kind, and
    from the rows alone."""
    from core.indicators import canonical_type
    assert {canonical_type(t) for t in ("tool", "process", "binary", "script")} == {"file"}    # the names that type a file
    monkeypatch.setenv("ATLAS_INCIDENT_MAP", map_on)
    tool, both = "/tmp/.x/kit", "C:\\ProgramData\\kit\\DC"
    led = _case(case, monkeypatch, ws03=[_b("var/tmp/kit", "300-128-1", T_OLD), _b("Windows/win.ini", "301-128-1", T_OLD)])
    item = _ws03(led)
    _export_files(case, monkeypatch, {"procs.csv": _HEAD + _row(0, "/var/tmp/kit -d")})
    L._FILE_SHAPE_MEMO.clear()
    _attacker(case, tool, "path")
    _attacker(case, both, "path")
    L._ATTACKER_MEMO.clear()
    terms = L.terms_for(case, L.attacker_entities(case))
    assert terms[tool] == ("folder", (".x", "kit"), "") and terms[both] == ("folder", ("kit", "dc"), "")
    assert L.sweep(case, "item", item, item, [tool]) == []
    c = add_claim(case, "The tool ran on CORP-WS02 at 2031-03-10 15:00:00.", confidence="LIKELY", host="CORP-WS02",
                  enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": "file", "value": tool, "side": "victim"},
                                   {"type": "registry", "value": both, "side": "attacker"}])
    L._ATTACKER_MEMO.clear()
    L._SWEEP_MEMO.clear()
    terms = L.terms_for(case, L.attacker_entities(case))
    assert terms[tool] == ("name", ("kit",), "") and terms[both] == ("name", ("dc",), "")
    assert set(L.sweep(case, "item", item, item, [tool])) == {f"{tool} in {item['path']}::var/tmp/kit",
                                                             f"{tool} in exports/procs.csv"}
    # A trailing separator says folder, whatever the row typed.
    assert L.entity_term(tool + "/", "file") == ("folder", (".x", "kit"), "")


def test_a_registry_key_typed_path_keeps_the_name_rule(case, monkeypatch):
    """A value that starts at a registry root is a key whatever a row typed
    it: its value name is found in a row that holds key and name in separate
    cells, which the folder rule (its last two components around one
    separator) cannot."""
    led = _case(case, monkeypatch, ws03=_WS03_SHAPES)
    item = _ws03(led)
    _typed(case, [{"type": "path", "value": _RUN_KEY}])
    _export_files(case, monkeypatch, {"runkey.csv": "time,key,value\n2031-03-10 10:00:15,"
                                                    "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,Updater\n"})
    assert L.terms_for(case, [_RUN_KEY])[_RUN_KEY] == ("name", ("updater",), "")
    assert set(L.sweep(case, "item", item, item, L.attacker_entities(case))) == {
        f"{_RUN_KEY} in exports/runkey.csv", f"{_RUN_KEY} in {item['path']}::Windows/System32/Tasks/Updater"}
    # The root's other spellings: PowerShell's drive, the long name with
    # either separator, the kernel's.
    for key in ("HKLM:\\Software\\Run\\Updater", "HKEY_USERS/S-1-5-18/Software/Run/Updater",
                "\\REGISTRY\\MACHINE\\SOFTWARE\\Run\\Updater"):
        assert L.entity_term(key, "path") == ("name", ("updater",), "")
        assert L._fs_parts(key, "path") is None                          # no listing is asked about a key
    # A folder that only carries a root's name is a folder.
    assert L.entity_term("C:\\HKLM\\Run\\Updater", "path") == ("folder", ("run", "updater"), "")
    assert L.entity_term("Registry\\Machine\\Updater", "path") == ("folder", ("machine", "updater"), "")


# ── the kinds a refused leave names (leave_kinds) ───────────────────────

REASON = "a stated reason of enough length for the writer"
# CORP-WS03 with a listing of its own shape (the default one matches
# CORP-WS01's volumes, entry count and size sum, which _duplicate takes for
# the same content).
WS03 = [_b("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", T_OLD, 70000),
        _b("Users/john.roe/c.txt", "213-128-1", T_OLD, 8192)]


def _cases(case, monkeypatch):
    return _case(case, monkeypatch, ws03=WS03)


def _tool():
    import asyncio
    import tools.coverage as C
    return asyncio.run(C.mcp.get_tool("set_evidence_disposition"))


def _dispatch(args):
    """A model's call as the toolbox makes it: the coercer on the
    registered schema, then the tool's own validation and body."""
    import asyncio
    from core.tool_arg_coerce import coerce_tool_arguments
    t = _tool()
    args, notes = coerce_tool_arguments(args, dict(t.parameters))
    return asyncio.run(t.run(args)).structured_content, notes


def _cls(led, image, word):
    item = next(i for i in led["items"].values() if i["path"].endswith(image))
    return next(c for c in led["classes"].values() if c["item"] == item["id"] and word in c["label"].lower())


def test_the_tool_schema_requires_a_stated_kind_or_null():
    params = _tool().parameters
    assert "reason_kind" in params["required"]
    prop = params["properties"]["reason_kind"]
    assert "default" not in prop
    assert [a.get("enum") for a in prop["anyOf"] if a.get("enum")] == [list(L.STATED_KINDS)]
    assert {"type": "null"} in prop["anyOf"]
    assert L.KINDS == L.STATED_KINDS + L.CODE_KINDS and not set(L.STATED_KINDS) & set(L.CODE_KINDS)


def test_a_kindless_leave_is_answered_with_the_kinds_that_hold_and_relevant_needs_none(case, monkeypatch):
    led = _cases(case, monkeypatch)
    ws03 = _item(led, "corp-ws03.raw")
    said, notes = _dispatch({"unit": ws03, "state": "left", "reason": REASON})
    assert "reason_kind not given, sent as null" in notes
    assert said["success"] is False and said["error"].startswith(L.EMPTY_KIND)
    # CORP-WS03's data ends before the window and no host in scope shares its account.
    assert set(said["kinds_that_hold"]) == {"outside_window", "other_scope"}
    assert "2031-03-10" in said["kinds_that_hold"]["outside_window"]
    assert "unlikely_to_help" in said["kinds_after_a_read"]
    for args in ({"unit": ws03, "state": "relevant", "reason": REASON},
                 {"unit": ws03, "state": "relevant", "reason": REASON, "reason_kind": "null"}):
        ok, _n = _dispatch(args)
        assert ok["success"] is True and ok["state"] == "relevant", ok


def test_every_kind_refused_on_a_parsed_class_in_scope_names_the_same_reads_and_no_fact(case, monkeypatch):
    led = _cases(case, monkeypatch)
    sec = _cls(led, "corp-ws01.raw", "authentication")
    seen = []
    for kind in ("", *L.STATED_KINDS):
        r = L.set_disposition(case, sec["id"], "left", kind, REASON, [], explain=True)
        assert r["success"] is False, (kind, r)
        seen.append((r["kinds_that_hold"], r["kinds_after_a_read"]))
    assert all(s == seen[0] for s in seen)
    hold, after = seen[0]
    assert hold == L._NONE_HOLDS.format(what="class")
    assert "unlikely_to_help" in after and after["unlikely_to_help"].endswith("; cite that call as proof")


def test_a_class_no_reader_declares_holds_unrelated_and_takes_no_unreadable(case, monkeypatch):
    led = _cases(case, monkeypatch)
    sec = _cls(led, "corp-ws01.raw", "authentication")
    with patch.object(L, "unit_readers", lambda *a, **k: ([], True)), patch.object(L, "readers_for", lambda f: []):
        r = L.set_disposition(case, sec["id"], "left", "", REASON, [], explain=True)
    assert "unrelated_content" in r["kinds_that_hold"] and "unreadable" not in r["kinds_after_a_read"]
    with patch.object(L, "readers_for", lambda f: ["ez.evtxecmd"]), \
            patch.object(L, "unit_readers", lambda *a, **k: (["ez.evtxecmd"], True)), \
            patch.object(L, "_runnable", lambda rs: list(rs)):
        r = L.set_disposition(case, sec["id"], "left", "", REASON, [], explain=True)
    assert r["kinds_after_a_read"]["unreadable"].startswith("after two failed calls on this")
    assert "ez.evtxecmd" in r["kinds_after_a_read"]["unreadable"]


def test_a_sweep_hit_leaves_no_kind_but_unreadable(case, monkeypatch):
    led = _case(case, monkeypatch, ws03=[_b("Users/john.roe/svc_kit.exe", "300-128-1", T_OLD)])
    c = add_claim(case, "svc_kit.exe is the attacker's tool.", confidence="LIKELY", host="CORP-WS01",
                  enforce_validation=False)["node_id"]
    set_claim_indicators(case, c, [{"type": "file", "value": "svc_kit.exe", "side": "attacker"}])
    r = L.set_disposition(case, _item(led, "corp-ws03.raw"), "left", "outside_window", REASON, [], explain=True)
    assert r["success"] is False and "sweep" in r["error"]
    assert r["kinds_that_hold"] == L._NONE_HOLDS.format(what="item")
    assert set(r["kinds_after_a_read"]) <= {"unreadable"}


def test_a_duplicate_is_listed_with_its_path_as_the_proof(case, monkeypatch):
    led = _cases(case, monkeypatch)
    ws02, ws03 = _item(led, "corp-ws02.raw"), _item(led, "corp-ws03.raw")
    r = L.set_disposition(case, ws02, "left", "", REASON, [], explain=True)
    assert "duplicate_of" not in r["kinds_that_hold"]                 # no listing of its shape, no hash
    from core.hash_index import _save
    _save(str(case), {"ab" * 32: [{"path": ws03, "source": "evidence"}, {"path": ws02, "source": "evidence"}]})
    r = L.set_disposition(case, ws02, "left", "", REASON, [], explain=True)
    assert r["kinds_that_hold"]["duplicate_of"] == L._HOLDS["duplicate_of"].format(other=ws03)
    assert L.set_disposition(case, ws02, "left", "duplicate_of", REASON, [ws03])["success"]


@pytest.mark.parametrize("ws03", [None, WS03], ids=["ws03-shaped-as-ws01", "ws03-own-shape"])
def test_the_listed_kinds_are_the_kinds_the_writer_accepts(case, monkeypatch, ws03):
    """The oracle: for every unit and every fact kind, listed as holding
    exactly when set_disposition (an item with each of its open classes)
    accepts it on a copy of the ledger; duplicate_of listed exactly when a
    leave citing some other item is accepted, and with that item; a proof
    kind listed under a read is still refused without its proof."""
    import copy
    from core.coverage_ledger import save_ledger
    led = _case(case, monkeypatch, ws03=ws03)
    paths = [i["path"] for i in led["items"].values()]
    units = paths + list(led["classes"])
    for ref in units:
        base = copy.deepcopy(load_ledger(case))
        level, unit = L.find_unit(base, ref, case)
        listed = L.leave_kinds(case, base, level, unit, L._item_of(base, level, unit))
        hold = listed["kinds_that_hold"] if isinstance(listed["kinds_that_hold"], dict) else {}
        for kind in ("outside_window", "other_scope", "unrelated_content"):
            took = L.set_disposition(case, ref, "left", kind, REASON, [])
            save_ledger(case, copy.deepcopy(base))
            assert (kind in hold) == bool(took["success"]), (ref, kind, took, listed)
        own = L._item_of(base, level, unit)["path"]
        taken = []
        for other in paths:
            if other != own and L.set_disposition(case, ref, "left", "duplicate_of", REASON, [other])["success"]:
                taken.append(other)
            save_ledger(case, copy.deepcopy(base))
        assert ("duplicate_of" in hold) == bool(taken), (ref, taken, listed)
        if taken:
            assert any(o in hold["duplicate_of"] for o in taken)
        for kind in listed["kinds_after_a_read"]:
            took = L.set_disposition(case, ref, "left", kind, REASON, [])
            save_ledger(case, copy.deepcopy(base))
            assert took["success"] is False, (ref, kind)


def test_the_read_an_unlikely_leave_takes_is_the_checks_own(case, monkeypatch):
    led = _cases(case, monkeypatch)
    text = _cls(led, "corp-ws02.raw", "textual")
    item = L._item_of(led, "class", text)
    members = L._class_members(case, text, item)
    assert len(members["rows"]) == 2
    act = L.leave_kinds(case, led, "class", text, item)["kinds_after_a_read"]["unlikely_to_help"]
    assert act == L._part_read(members, list(members["rows"]), case, item, head="") + "; cite that call as proof"
    assert len(act) <= L._WHY_CUT + len("; cite that call as proof")
    assert "in one call with" in act or all(row[3] in act for row in members["rows"])
    one = _cls(led, "corp-ws01.raw", "textual")
    act = L.leave_kinds(case, led, "class", one, L._item_of(led, "class", one))["kinds_after_a_read"]["unlikely_to_help"]
    assert act.startswith("read one of its files") and "a.txt" in act


def test_a_label_refusal_groups_its_hosts_by_their_kinds_and_keeps_its_words(case, monkeypatch):
    led = _cases(case, monkeypatch)
    label = L.label_handle(_cls(led, "corp-ws01.raw", "authentication")["label"])
    plain = L.set_disposition(case, label, "left", "unrelated_content", REASON, [])
    told = L.set_disposition(case, label, "left", "unrelated_content", REASON, [], explain=True)
    assert "leave_kinds" not in plain
    assert told["error"] == plain["error"] and told["refused"] == plain["refused"]
    assert list(told).index("leave_kinds") < list(told).index("refused")
    sets = {tuple(g["hosts"]): g for g in told["leave_kinds"]}
    assert set(sets) == {("CORP-WS01", "CORP-WS02"), ("CORP-WS03",)}, sets
    assert set(sets[("CORP-WS03",)]["kinds_that_hold"]) == {"outside_window", "other_scope"}
    assert sets[("CORP-WS01", "CORP-WS02")]["kinds_that_hold"] == L._NONE_HOLDS.format(what="class")
    assert sets[("CORP-WS01", "CORP-WS02")]["kinds_after_a_read"]["unlikely_to_help"].startswith("on CORP-WS01 ")
    # A label leave naming no kind is refused once, before any host.
    none = L.set_disposition(case, label, "left", "", REASON, [], explain=True)
    assert none["error"] == f"{label!r}: {L.EMPTY_KIND}" and "refused" not in none and none["leave_kinds"]


def test_a_thirty_host_label_refusal_still_shows_its_kinds_at_the_lean_output_limit(monkeypatch):
    import json as _json
    from agent.toolbox import _truncate
    items = {f"i{n}": {"id": f"i{n}", "path": f"evidence/disk/corp-ws{n:02d}.raw", "kind": "image",
                       "host": f"CORP-WS{n:02d}"} for n in range(30)}
    group = [{"id": f"c{n}", "item": f"i{n}", "label": "event log channel", "state": "pending",
              "host": f"CORP-WS{n:02d}"} for n in range(30)]
    ledger = {"items": items, "classes": {c["id"]: c for c in group}}
    why = "registered readers parse its classes (event log channel); " + "read it with ez.evtxecmd " * 12
    monkeypatch.setattr(L, "check_leave", lambda *a, **k: {"ok": False, "error": f"x cannot be left: {why}"})
    monkeypatch.setattr(L, "_reopen_context", lambda *a, **k: {})
    monkeypatch.setattr(L, "attacker_entities", lambda c: [])
    monkeypatch.setattr(L, "leave_kinds", lambda *a, **k: {
        "kinds_that_hold": L._NONE_HOLDS.format(what="class"),
        "kinds_after_a_read": {"unlikely_to_help": "parse the channel logs in one call with ez.evtxecmd"}})
    out = L._set_group("/nonexistent", ledger, group, "left", "unrelated_content", REASON, [], False, True)
    text = _json.dumps(out, ensure_ascii=False)
    assert len(text) > 8000
    shown = _truncate(text, 8000)
    assert '"leave_kinds"' in shown and "kinds_that_hold" in shown and "in one call with ez.evtxecmd" in shown


def test_the_triage_route_builds_no_kind_listing(case, monkeypatch):
    led = _cases(case, monkeypatch)
    monkeypatch.setattr(L, "leave_kinds", lambda *a, **k: pytest.fail("leave_kinds on the code route"))
    r = L.set_disposition(case, _item(led, "corp-ws02.raw"), "left", "", REASON, [])
    assert r == {"success": False, "gate": "evidence_leave", "error": r["error"]} and L.EMPTY_KIND in r["error"]
    label = L.label_handle(_cls(led, "corp-ws01.raw", "authentication")["label"])
    assert "leave_kinds" not in L.set_disposition(case, label, "left", "unrelated_content", REASON, [])


# ── a batch leave that left nothing is a gate refusal ─────────────────────

def _batch_stubs(monkeypatch, refuse):
    monkeypatch.setattr(L, "check_leave", lambda _c, _l, ref, *a, **k: (
        {"ok": False, "error": f"{ref} cannot be left: no read backs it"} if refuse(ref) else {"ok": True}))
    monkeypatch.setattr(L, "_leave", lambda *a, **k: None)
    monkeypatch.setattr(L, "attacker_entities", lambda c: [])
    monkeypatch.setattr(L, "readers_for", lambda fmt: [])
    monkeypatch.setattr("core.coverage_ledger.save_ledger", lambda *a, **k: None)
    monkeypatch.setattr("core.coverage_ledger.derived_members", lambda *a, **k: {})
    monkeypatch.setattr("core.coverage_ledger.extracted_outputs", lambda c: [
        {"path": "analysis/out", "open": ["event log", "prefetch"]}])


@pytest.mark.parametrize("route", ["label", "folder"])
def test_a_batch_leave_names_its_gate_only_when_it_left_nothing(monkeypatch, route):
    from agent.toolbox import declined_by
    from core.middleware import _app_level_failure
    items = {f"i{n}": {"id": f"i{n}", "path": f"evidence/disk/corp-ws0{n}.raw", "host": f"CORP-WS0{n}"}
             for n in (1, 2)}
    group = [{"id": f"c{n}", "item": f"i{n}", "label": "event log", "state": "pending", "host": f"CORP-WS0{n}"}
             for n in (1, 2)]

    def leave(refuse):
        _batch_stubs(monkeypatch, refuse)
        ledger = {"items": items, "classes": {c["id"]: dict(c) for c in group}}
        if route == "label":
            return L._set_group("/nonexistent", ledger, [dict(c) for c in group], "left", "unrelated_content",
                                REASON, [], False)
        return L._leave_derived("/nonexistent", ledger, "folder", {"id": "u1", "path": "analysis/out"},
                                "unrelated_content", REASON, [])
    nothing = leave(lambda ref: True)
    assert nothing["success"] is False and nothing["gate"] == "evidence_leave" and nothing["refused"]
    words = {k: v for k, v in nothing.items() if k != "gate"}
    assert json.dumps(words)                                    # the rest of the answer as it was
    assert _app_level_failure(nothing)[1] == "gate_refusal"
    assert declined_by(json.dumps(nothing, indent=2)) == "evidence_leave"
    # A partial result wrote leaves: it keeps its shape and is no refusal.
    partial = leave(lambda ref: "1" in ref or "event log" in ref)
    assert partial["success"] is False and partial["refused"] and "gate" not in partial
    assert declined_by(json.dumps(partial, indent=2)) == ""
    # All left: success, no gate.
    whole = leave(lambda ref: False)
    assert whole["success"] is True and "gate" not in whole and not whole["refused"]


def test_a_reader_declared_to_take_a_folder_takes_many():
    """reader_takes_many reads the registration's declared input shape: the
    registered schema carries no parameter descriptions, so a reader that
    takes a folder by its body is known by its declaration only."""
    from core.evidence_depth import reader_takes_many
    schema = {"properties": {"sample_path": {"type": "string"}}, "required": ["sample_path"]}
    assert reader_takes_many("x.reader", [("x_reader", schema, "", {"input_shape": "either"})])
    assert not reader_takes_many("x.reader", [("x_reader", schema, "", {"input_shape": "file"})])
    assert not reader_takes_many("x.reader", [("x_reader", schema)])
    assert reader_takes_many("ez.pecmd")                   # the real registration: a .pf file or the folder


def test_a_tool_that_rewrites_its_input_reads_no_class():
    """A tool declared to rewrite its input for another reader (replayed
    hives) takes a folder but shows no content of it: never the one-call
    reader of a class, never the folder reader a refusal names, and the
    leave door credits no member to a cited call of it."""
    from core.evidence_depth import reader_takes_many
    from tools.tool_capabilities import folder_reader, input_shape
    schema = {"properties": {"hive_path": {"type": "string"}}, "required": ["hive_path"]}
    assert not reader_takes_many("x.reader", [("x_reader", schema, "", {"input_shape": "either",
                                                                         "rewrites_input": True})])
    assert not reader_takes_many("ez.rla") and input_shape("ez.rla") == "either"   # its own call on a folder stands
    with patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        assert folder_reader("ez_recmd_hive") != "ez.rla"
    members = {"ids": frozenset({("entry", 1)}), "paths": True, "rows": ()}
    rla = {"type": "tool_call", "success": True, "mcp_tool": "ez_ez_rla", "args": {"hive_path": "x::Windows"}}
    assert L._members_read("/nonexistent", rla, {"path": "x"}, members) == frozenset()


@pytest.mark.parametrize("beside", [0, 200 * 1024 * 1024])
def test_a_class_over_profiles_is_parsed_whole_only_while_the_copy_is_the_class(case, monkeypatch, beside):
    """A class spread over profiles has the profiles' root as its common
    folder: on an unmounted image the parse of it copies that tree whole
    (tsk.recover), so it is named only while the folder's files beyond the
    class come to at most one large input; else the files are named."""
    names = [f"Users/{u}/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/{k}a2b3c4d5e6f7a8b9."
             "automaticDestinations-ms" for k, u in enumerate(("jane.doe", "john.roe"))]
    ws03 = [_b(p, f"{330 + k}-128-1", T_NEW, 2048) for k, p in enumerate(names)]
    if beside:
        ws03.append(_b("Users/jane.doe/Downloads/disk.iso", "340-128-1", T_NEW, beside))
    led = _case(case, monkeypatch, ws03=ws03)
    jl = _cls(led, "corp-ws03.raw", "jump lists")
    with patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        said = L.leave_kinds(case, led, "class", jl, L._item_of(led, "class", jl))["kinds_after_a_read"][
            "unlikely_to_help"]
    if beside:
        assert said.startswith("read its 2 files (") and "parse" not in said and names[0] in said, said
    else:
        assert said.startswith(f"parse evidence/disk/corp-ws03.raw::Users {L._ONE_CALL} ez.jlecmd"), said


def test_the_read_act_of_a_prefetch_class_names_the_folder_parse(case, monkeypatch):
    """With the reader that takes the folder installed, the read an
    unlikely_to_help leave takes names the one-call parse of the folder
    holding the class: the next call needs no listing to find the files."""
    led = _case(case, monkeypatch, ws03=[_b(f"Windows/Prefetch/{n}-0A1B2C3D.pf", f"{320 + k}-128-1", T_NEW)
                                          for k, n in enumerate(("CMD.EXE", "UPD.EXE", "NOTEPAD.EXE"))])
    pf = _cls(led, "corp-ws03.raw", "execution")
    with patch("tools.tool_capabilities.is_installed", lambda *a, **k: True):
        act = L.leave_kinds(case, led, "class", pf, L._item_of(led, "class", pf))["kinds_after_a_read"]
    assert act["unlikely_to_help"].startswith(
        f"parse evidence/disk/corp-ws03.raw::Windows/Prefetch {L._ONE_CALL} ez.pecmd and leave this class")


def test_a_counts_tables_stand_beside_its_rows_for_the_by_name_step():
    """A count's rows are its groups (core.indicators._count_groups): the
    tables it counted reach the by-name step from its result_meta."""
    from core.indicators import rows_text
    out = {"success": True, "group_by": ["src"], "distinct_groups": 1, "offset": 0,
           "groups": [{"src": "10.0.0.5", "units": 1, "unit_names": ["CORP-WS01"], "rows": 2}],
           "sources": [{"source": "evidence/ws01/conn.csv", "unit": "CORP-WS01", "rows": 2}]}
    e = {"call_id": 1, "cmd": "<py>:table_table_pivot", "mcp_tool": "table_table_pivot", "success": True,
         "stdout_excerpt": json.dumps(out), "result_meta": {"sources": {"dir": "evidence/ws01", "names": ["conn.csv"]}}}
    assert "conn.csv" not in rows_text(e)
    assert "evidence/ws01/conn.csv" in L._rows_and_tables(e)
    assert "evidence/ws01/conn.csv" in L._shown_texts([e])[0]

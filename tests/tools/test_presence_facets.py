"""What a cited row shows, facet by facet (tools/_gates/citation_support):
a time bound to the statement's name when it names no entity, a block
record's time on the line after its name, the host label only where the
case holds more than one host, a registry key that is no account, the
not_shown line naming only what no row holds, an address with its port,
and mail dates written with a month name. Each facet has the binding it
must still refuse. Invented fixtures: CORP-WS01, CORP\\jane.doe,
203.0.113.x, example.com, dates in 2031."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core.entities import extract
from core.indicators import _found
from tools._gates import citation_support as cs

HOST = ["CORP-WS01"]


def _call(cid, lines, path="evidence/ws01/out.txt"):
    return {"type": "tool_call", "call_id": cid, "cmd": f"cat {path}", "success": True,
            "stdout_excerpt": "\n".join(lines)}


def _unshown(statement, calls, hosts=HOST):
    return cs.shown_values(statement, calls, hosts=hosts)["unshown"]


# a statement without an entity binds its time to a row with its name.

def test_a_time_beside_the_statements_name_is_shown():
    call = _call(1, ["adapter WL999-A key written 2031-03-04 10:31:44Z"])
    assert _unshown("Adapter WL999-A key was written at 2031-03-04 10:31", [call]) == []


def test_a_time_in_the_row_of_another_record_is_not_shown():
    call = _call(2, ["adapter WL777-B key written 2031-03-04 10:31:44Z",
                     "adapter WL999-A key written 2031-03-04 11:02:10Z"])
    assert _unshown("Adapter WL999-A key was written at 2031-03-04 10:31", [call]) == ["ts:2031-03-04 10:31"]


def test_a_statement_with_no_name_shows_a_time_its_cited_rows_hold():
    call = _call(3, ["system key written 2031-03-04 10:31:44Z"])
    assert _unshown("The system key was last written at 2031-03-04 10:31", [call]) == []
    assert _unshown("The system key was last written at 2031-03-04 12:00", [call]) == ["ts:2031-03-04 12:00"]


# a block record's time stands on the line after its name.

def test_the_time_on_the_line_after_the_name_is_shown():
    call = _call(4, ["UserAssist entry: dropper.exe", "  LastWrite 2031-03-04 09:12:44Z"])
    assert _unshown("dropper.exe ran at 2031-03-04 09:12", [call]) == []


def test_the_next_records_time_and_the_previous_line_are_never_borrowed():
    call = _call(5, ["entry: alpha.exe", "  2031-03-04 09:00:00Z", "entry: beta.exe", "  2031-03-04 10:00:00Z"])
    assert _unshown("alpha.exe ran at 2031-03-04 10:00", [call]) == ["ts:2031-03-04 10:00"]
    assert _unshown("beta.exe ran at 2031-03-04 09:00", [call]) == ["ts:2031-03-04 09:00"]


def test_a_row_with_its_own_time_borrows_none():
    call = _call(6, ["entry: alpha.exe 2031-03-04 08:00:00Z", "  2031-03-04 09:00:00Z"])
    assert _unshown("alpha.exe ran at 2031-03-04 09:00", [call]) == ["ts:2031-03-04 09:00"]


def test_the_row_test_borrows_the_next_line_the_same_way():
    stmt = "dropper.exe ran at 2031-03-04 09:12"
    block = _call(7, ["UserAssist entry: dropper.exe", "  LastWrite 2031-03-04 09:12:44Z"])
    other = _call(8, ["entry: dropper.exe", "entry: other.exe 2031-03-04 09:12:44Z"])
    assert cs.call_shows(cs.claim_terms(stmt, HOST), block) is not None
    assert cs.call_shows(cs.claim_terms(stmt, HOST), other) is not None   # known limit: the next line's time
    alone = _call(9, ["entry: dropper.exe 2031-03-04 08:00:00Z", "  2031-03-04 09:12:44Z"])
    assert cs.call_shows(cs.claim_terms(stmt, HOST), alone) is None


# the fallback's host label binds only where the case holds several hosts.

def _ledger(tmp_path, containers):
    case = tmp_path / "CASE-A"
    (case / ".atlas").mkdir(parents=True)
    units = {f"u{i}": {"id": f"u{i}", "path": f"evidence/img{i}.E01", "kind": "container"} for i in range(containers)}
    units["d0"] = {"id": "d0", "path": "evidence/notes.txt", "kind": "derived"}
    (case / ".atlas" / "coverage_ledger.json").write_text(json.dumps({"case": "CASE-A", "units": units}))
    return str(case)


@pytest.mark.parametrize("containers,cites", [(1, True), (2, False), (0, False)])
def test_without_links_the_ledger_says_whether_the_case_holds_one_host(tmp_path, monkeypatch, containers, cites):
    case = _ledger(tmp_path, containers)
    monkeypatch.setattr(cs, "_active_case_dir", lambda: case)
    stmt = "The task Updater-Sync ran on CORP-WS01 at 2031-03-04 09:12"
    terms = cs.claim_terms(stmt, [], host="CORP-WS01")
    row = "2031-03-04 09:12:03 Task Scheduler started Updater-Sync"
    assert (cs._lines_show(terms, [(row.lower(), None)]) is not None) is cites


def test_with_two_linked_hosts_the_label_is_still_required():
    stmt = "The task Updater-Sync ran on CORP-WS01 at 2031-03-04 09:12"
    row = "2031-03-04 09:12:03 Task Scheduler started Updater-Sync"
    line = [(row.lower(), None)]
    assert cs._lines_show(cs.claim_terms(stmt, ["CORP-WS01"]), line) is not None
    assert cs._lines_show(cs.claim_terms(stmt, ["CORP-WS01", "CORP-WS02"]), line) is None


# a registry key is no account.

def test_a_key_inside_a_registry_path_and_a_root_key_are_no_account():
    assert not [e for e in extract("Found key ControlSet001\\Control\\Windows and value ShutdownTime")
                if e.startswith("account:")]
    assert not [e for e in extract("HKLM\\Software and HKEY_LOCAL_MACHINE\\System") if e.startswith("account:")]
    assert "account:corp/jane.doe" in extract("logon by CORP\\jane.doe from 203.0.113.9")


# the not_shown line names what no row of the trace holds.

def test_the_line_names_only_the_value_no_row_holds():
    calls = [_call(10, ["2031-03-04 09:12:44 connect 203.0.113.9:443"])]
    res = cs.citation_split("Beacon to 203.0.113.9 at 2031-03-04 11:00", calls, calls, hosts=HOST)
    assert res["status"] == "not_shown" and res["detail"] == "no tool output in the trace shows 2031-03-04 11:00"


def test_values_each_shown_apart_are_named_together():
    from tools.misc import _not_shown_line
    calls = [_call(11, ["connect 203.0.113.9:443"]), _call(12, ["2031-03-04 11:00:02 logon jane.doe"])]
    log = SimpleNamespace(_entries=calls, case_dir=lambda: None)
    line = _not_shown_line(log, "Beacon to 203.0.113.9 at 2031-03-04 11:00")
    # Shown, each in its call: said as what the row check found, with nothing to leave out.
    assert line.startswith("tool output shows 203.0.113.9 (call 11), 2031-03-04 11:00 (call 12), in different "
                           "calls; Atlas's row check finds no one row or block holding them together")
    assert "leave" not in line
    gone = _not_shown_line(log, "Beacon to 203.0.113.77 at 2031-03-04 11:00")
    assert gone.startswith("no call in the trace shows 203.0.113.77;")


# an address with its port, as tcpdump prints it.

def test_an_address_with_its_port_is_the_address_and_a_longer_run_is_not():
    assert _found("ip", "203.0.113.5", "IP 203.0.113.5.80 > 203.0.113.9.1055: Flags [P.]")
    assert not _found("ip", "1.3.6.1", "oid 1.3.6.1.4.1.311.2.1.15")
    assert not _found("ip", "203.0.113.5", "203.0.113.55 replied")
    assert not _found("ip", "203.0.113.5", "version 203.0.113.5.80.12")


# mail dates written with a month name.

def test_mail_dates_are_read_as_their_minute():
    times = cs._row_times("from jane.doe@example.com tue mar  4 09:12:44 2031")
    assert "2031-03-04 09:12" in times
    assert cs._row_times("Date: Tue, 04 Mar 2031 09:12:44 -0400") == {"2031-03-04 09:12", "2031-03-04 13:12"}
    assert "2031-03-04 09:13" not in cs._row_times("Date: Tue, 04 Mar 2031 09:12:44 +0000")
    assert cs._row_times("issued 04 Mar 2031, no clock") == set()


# A Unix time count that is a whole value of a JSON record: the table view
# prints it as its moment, so the row holds that minute. 1931104400 is
# 2031-03-12 17:53:20 UTC.

def test_a_unix_time_value_of_a_record_is_read_as_its_minute():
    minute = {"2031-03-12 17:53"}
    for value in ('"1931104400"', "1931104400", "1931104400.25", '"1931104400123"', "1931104400123",
                  "1931104400123.5", '" 1931104400 "'):
        assert cs._row_times(f'{{"timestamp": {value}, "user": "jane.doe"}}') == minute, value
    assert cs._row_times('{"times": [1931104400, "1931000000"]}') == minute | {"2031-03-11 12:53"}


def test_a_count_inside_a_longer_value_or_a_text_line_is_no_minute():
    for row in ('{"sid": "s-1-5-21-1931104400-1234567890-1122334455-1001"}',
                '{"line": "seq 1931104400:1931104401, ack 1931104402"}',
                '{"line": "audit(1931104400.123:456): auid=1931104400"}',
                '{"line": "1931104400 jane.doe"}', '{"line": "ids 7, 1931104400, 8"}',
                '{"version": "1931104400.1.2"}', '{"md5": "ab1931104400cd"}', '{"size": 19311044001}',
                '{"counter": "0931104400"}', "seq 1931104400:1931104401, ack 1931104402",
                "audit(1931104400.123:456): auid=1931104400", "1931104400 jane.doe",
                "corp-ws01,1931104400,logon", "[1931104400] kernel: link up"):
        assert cs._row_times(row) == set(), row


def test_a_sid_line_still_borrows_the_next_lines_time():
    call = _call(10, ["SID : S-1-5-21-1931104400-1234567890-1122334455-1001", "LastWrite : 2031-03-04 10:16:00Z"])
    assert _unshown("Profile S-1-5-21-1931104400-1234567890-1122334455-1001 on CORP-WS01 was last written "
                    "at 2031-03-04 10:16", [call]) == []


def test_the_minute_the_view_printed_for_a_count_is_shown_in_its_row():
    rows = [{"timestamp": "1931104400", "user": "jane.doe", "address": "203.0.113.1"},
            {"timestamp": 1931000000, "user": "john.roe", "address": "203.0.113.2"}]
    call = {"type": "tool_call", "call_id": 11, "mcp_tool": "table_grep", "cmd": "<py>:table_table_grep",
            "success": True, "stdout_excerpt": json.dumps({"success": True, "path": "analysis/ws01/logons.csv",
                                                           "pattern": "x", "hits": rows, "hit_count": 2})}
    assert _unshown("jane.doe logged on from 203.0.113.1 at 2031-03-12 17:53", [call]) == []
    assert _unshown("jane.doe logged on from 203.0.113.1 at 2031-03-12 17:54", [call]) == ["ts:2031-03-12 17:54"]
    assert _unshown("john.roe logged on from 203.0.113.2 at 2031-03-12 17:53", [call]) == ["ts:2031-03-12 17:53"]
    terms = cs.claim_terms("jane.doe logged on from 203.0.113.1 at 2031-03-12 17:53", HOST)
    assert cs.call_shows(terms, call)["rows"] == [0]


# A cell holding a backslash, a quote or a newline makes the gate read the
# record decoded and walked, one key or scalar a line (core.entities.scan_text).

def test_a_record_holding_an_escape_shows_the_minute_the_view_printed():
    for i, (ts, extra) in enumerate((("1931104400", {"user": "CORP\\jane.doe"}),
                                     (1931104400, {"image": "C:\\Windows\\System32\\cmd.exe"}),
                                     ("1931104400123", {"cmdline": 'sh -c "id"'}),
                                     (1931104400.5, {"body": "line one\nline two"}))):
        row = {"timestamp": ts, "user": "jane.doe", "address": "203.0.113.1", **extra}
        call = {"type": "tool_call", "call_id": 30 + i, "mcp_tool": "table_grep", "cmd": "<py>:table_table_grep",
                "success": True, "stdout_excerpt": json.dumps({"success": True, "path": "analysis/ws01/p.csv",
                                                               "pattern": "x", "hits": [row], "hit_count": 1})}
        assert _unshown("jane.doe logged on from 203.0.113.1 at 2031-03-12 17:53", [call]) == [], extra
        assert _unshown("jane.doe logged on from 203.0.113.1 at 2031-03-12 17:54", [call]) == [
            "ts:2031-03-12 17:54"], extra


def test_a_walked_record_reads_a_count_only_as_a_whole_value():
    from core.indicators import _row_text
    for rec in ({"sid": "S-1-5-21-1931104400-1234567890-1122334455-1001"}, {"line": "1931104400 jane.doe"},
                {"line": "seq 1931104400:1931104401, ack 1931104402"}, {"version": "1931104400.1.2"},
                {"size": 19311044001}, {"counter": "0931104400"}, {"ids": "7, 1931104400, 8"}):
        walked = _row_text({**rec, "path": "C:\\x"})
        assert "\n" in walked and cs._row_times(walked) == set(), rec

# one host: the machines among the delivered items decide (_one_host).

EVF = b"EVF\x09\x0d\x0a\xff\x00" + bytes(600)
HIVE = b"regf" + bytes(4092)
MEM = bytes(4096)
PCAP = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000") + bytes(64)
TASK = "The task Updater-Sync ran on CORP-WS01 at 2031-03-04 09:12"
TASK_ROW = [("2031-03-04 09:12:03 task scheduler started updater-sync", None)]


def _kape(prefix, names=("C/Windows/System32/config/SYSTEM", "C/Windows/System32/config/SOFTWARE",
                         "C/Users/jane.doe/NTUSER.DAT")):
    return {f"{prefix}/{n}": HIVE for n in names}


def _ws01(path, kind="disk"):
    return [{"label": "CORP-WS01", "path": path, "kind": kind}]


def _laid(root, files, links=None):
    """A case as an intake leaves it: the files under evidence/, the links
    (written, or derived from the layout when None), the coverage ledger."""
    from core import coverage_ledger as cl
    from core.evidence_links import sync_evidence_links
    (root / ".atlas").mkdir(parents=True)
    for rel, data in files.items():
        p = root / "evidence" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    if links is None:
        sync_evidence_links(root, persist=True)
    else:
        (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
            {"entries": links, "hosts": sorted({e["label"] for e in links})}))
    cl.build_coverage_ledger(root)
    return root


def _one(monkeypatch, root):
    monkeypatch.setattr(cs, "_active_case_dir", lambda: str(root))
    return cs._lines_show(cs.claim_terms(TASK, host="CORP-WS01"), TASK_ROW) is not None


LAYOUTS = {
    # another machine beside the labelled one: the label must stand in the row
    "A": ({"CORP-WS01/x.E01": EVF, **_kape("ws02-kape")}, _ws01("evidence/CORP-WS01", "folder"), False),
    "F": ({"x.E01": EVF, "y.E01": EVF}, _ws01("evidence/x.E01"), False),
    "M": ({"x.E01": EVF, "mem/memdump.vmem": MEM}, _ws01("evidence/x.E01"), False),
    "D": ({"a.vmem": MEM, "b.vmem": MEM}, None, False),
    "H": ({"hosts/WS01/a.E01": EVF, **_kape("hosts/WS02/kape")}, _ws01("evidence/hosts/WS01", "folder"), False),
    "H0": ({"hosts/WS01/a.E01": EVF, **_kape("hosts/WS02/kape")}, None, False),
    "N": ({"evtx/Security.evtx": bytes(64), "y.E01": EVF}, _ws01("evidence/evtx", "folder"), False),
    "T1": ({"CORP-WS01/x.E01": EVF, "ws02-kape/C/Windows/System32/config/SYSTEM": HIVE},
           _ws01("evidence/CORP-WS01", "folder"), False),
    "T2": ({"CORP-WS01/x.E01": EVF, **_kape("ws02", [f"C/Windows/System32/config/{n}" for n in ("SYSTEM", "SAM")])},
           _ws01("evidence/CORP-WS01", "folder"), False),
    "T3": ({"CORP-WS01/x.E01": EVF, "ws02/mem.vmem": MEM}, _ws01("evidence/CORP-WS01", "folder"), False),
    # a top-level collected tree beside a file-linked image is a unit of its
    # own, as derive_hosts makes it a host of its own (known limit)
    "T6": ({"x.E01": EVF, **_kape("kape")}, _ws01("evidence/x.E01"), False),
    "U6": ({"a.E01": EVF, "b.E01": EVF}, _ws01(""), False),
    "U7": ({"disk.E01": EVF, **_kape("ws02")}, _ws01(""), False),
    # one tree item above a folder per host (build_items makes one of
    # evidence/triage/): each folder is a unit, as derive_hosts splits it
    "W1": ({**_kape("triage/WS01"), **_kape("triage/WS02")}, _ws01("evidence/triage/WS01", "folder"), False),
    "W2": ({**_kape("triage/WS01"), **_kape("triage/WS02")}, _ws01(""), False),
    "W3": ({"triage/WS01/x.E01": EVF, **_kape("triage/WS02"), **_kape("triage/WS03")},
           _ws01("evidence/triage/WS01", "folder"), False),
    "W4": ({**_kape("hosts/WS01"), **_kape("hosts/WS02"), **_kape("hosts/WS03")},
           _ws01("evidence/hosts/WS01", "folder"), False),
    # a capture or an archive named after the labelled host lends its unit's
    # installation no host: only another machine of the unit does
    "P1": ({"CORP-WS01/x.E01": EVF, **_kape("WS02/kape"), "WS02/corp-ws01-span.pcap": PCAP},
           _ws01("evidence/CORP-WS01", "folder"), False),
    "P2": ({"CORP-WS01/x.E01": EVF, **_kape("WS02/kape"), "WS02/CORP-WS01_logs.zip": b"PK\x03\x04" + bytes(64)},
           _ws01("evidence/CORP-WS01", "folder"), False),
    # one machine, or no machine beside the labelled one
    "B": ({"x.E01": EVF, "exports/evtx/Security.evtx": bytes(64)}, _ws01("evidence/x.E01"), True),
    "I": ({"x.E01": EVF, "x.E01.txt": b"log\n"}, _ws01("evidence/x.E01"), True),
    "C": ({"host.vmem": MEM, "host.vmem.sha256": b"ab\n"}, None, True),
    "G": ({"ws01.E01": EVF, "exports/x.csv": b"a\n"}, None, True),
    # the layout joins a folder that holds no machine to the host of the one
    # image beside it, so the evtx folder is CORP-WS01's: this case pins the
    # join's current result, one host
    "E": ({"CORP-WS01/disk.E01": EVF, "evtx/Security.evtx": bytes(64)}, None, True),
    "J": ({"host.vmem": MEM, **_kape("ws02-kape")}, None, True),
    "J2": ({"host.vmem": MEM, **_kape("ws02-kape")}, [{"label": "ws02-kape", "path": "evidence/ws02-kape",
                                                       "kind": "folder"}], True),
    "K": ({"case/x.E01": EVF, "case/x.E01.txt": b"log\n", "case/hashes.md5": b"h\n"},
          _ws01("evidence/case/x.E01"), True),
    "L": ({"case/x.E01": EVF, "case/x.E01.txt": b"log\n", "case/hashes.md5": b"h\n"}, None, True),
    "O": ({"x.E01": EVF, "memdump.vmem": MEM}, _ws01("evidence/x.E01"), True),
    "O2": ({"x.E01": EVF, "memdump.vmem": MEM}, None, True),
    "O3": ({"x/x.E01": EVF, "x/memdump.vmem": MEM}, _ws01("evidence/x/x.E01"), True),
    "Q": ({"CORP-WS01/x.E01": EVF, **_kape("CORP-WS01/kape")}, _ws01("evidence/CORP-WS01", "folder"), True),
    "R": ({"CORP-WS01/x.E01": EVF, **_kape("CORP-WS01/kape")}, _ws01("evidence/CORP-WS01/x.E01"), True),
    "R2": ({"x/x.E01": EVF, **_kape("x/kape")}, _ws01("evidence/x/x.E01"), True),
    "Z": ({"x.E01": EVF, "ws02-triage.zip": b"PK\x03\x04" + bytes(64)}, _ws01("evidence/x.E01"), True),
    "W0": ({"hosts/WS01/x.E01": EVF, **_kape("hosts/WS01/kape")}, _ws01("evidence/hosts/WS01", "folder"), True),
    # a label that names no delivered item by its path stands for one machine
    "U1": ({"disk.E01": EVF}, _ws01(""), True),
    "U2": ({"disk.E01": EVF}, _ws01("/srv/store/disk.E01"), True),
    "U3": ({"disk.E01": EVF}, _ws01("evidence/CORP-WS01/disk.E01"), True),
    "U4": ({"case/disk.E01": EVF, **_kape("case/kape")}, _ws01(""), True),
    "U5": ({"disk.E01": EVF, "CORP-WS01-notes.txt": b"n\n"}, _ws01(""), True),
}


@pytest.mark.parametrize("arm", sorted(LAYOUTS))
def test_the_machines_of_the_delivered_items_decide_whether_a_row_needs_the_host(tmp_path, monkeypatch, arm):
    files, links, cites = LAYOUTS[arm]
    assert _one(monkeypatch, _laid(tmp_path / "CASE-A", files, links)) is cites


def test_a_machine_withheld_under_a_handling_stop_is_not_counted(tmp_path, monkeypatch):
    from core import evidence_items as ei
    files, links, _ = LAYOUTS["A"]
    root = _laid(tmp_path / "CASE-A", files, links)
    monkeypatch.setattr(ei, "withheld_test", lambda _c: lambda item: "ws02-kape" in str(item.get("path")))
    assert _one(monkeypatch, root) is True


def test_a_host_an_item_stored_at_the_ledger_build_is_not_read(tmp_path, monkeypatch):
    from core import coverage_ledger as cl
    root = _laid(tmp_path / "CASE-A", {"x.E01": EVF, "y.E01": EVF}, _ws01("evidence/x.E01"))
    ledger = cl.load_ledger(root)
    for item in ledger["items"].values():
        item["host"] = "CORP-WS01"
    cl.save_ledger(root, ledger)
    assert _one(monkeypatch, root) is False


@pytest.mark.parametrize("arm", [a for a, (_f, links, cites) in sorted(LAYOUTS.items()) if links is None and cites])
def test_naming_the_layouts_one_host_never_makes_it_two(tmp_path, monkeypatch, arm):
    """Monotone: a case one host without links stays one when the operator
    writes the derived rows, links the derived image or folder by path, or
    names the host with no path or a path outside the case."""
    from core.evidence_links import load_evidence_links
    files = LAYOUTS[arm][0]
    rows = load_evidence_links(_laid(tmp_path / "derived", files)).get("derived") or []
    variants = [_ws01(""), _ws01("/srv/store/disk.E01")]
    if rows:
        variants.append([{"label": r["label"], "path": r["path"], "kind": r["kind"]} for r in rows])
        first = [r for r in rows if r["kind"] == "disk"] or [r for r in rows if r["kind"] == "folder"]
        variants.append(_ws01(first[0]["path"], first[0]["kind"]))
    for n, links in enumerate(variants):
        assert _one(monkeypatch, _laid(tmp_path / f"v{n}", files, links)) is True, (arm, links)


def test_reads_of_the_labelled_image_keep_their_host_when_the_case_holds_two(tmp_path, monkeypatch):
    """A tsk read of the linked image, a read through its mount and a parser
    output made from it name the image's host in their provenance, so their
    rows show the claim without the label; a read of the unlinked tree does
    not."""
    from unittest.mock import patch
    from core import provenance as P
    from core.execution_log import ExecutionLog
    files, links, _ = LAYOUTS["A"]
    root = tmp_path / "CASE-A"
    (root / "mnt" / "ws01" / "fs" / "Windows").mkdir(parents=True)
    (root / "mnt" / "ws01" / "fs" / "Windows" / "a.log").write_text("x")
    _laid(root, files, links)
    (root / "analysis").mkdir()
    (root / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"schema_version": 1, "images": [
        {"path": "evidence/CORP-WS01/x.E01", "mount_result": {"mount_point": str(root / "mnt" / "ws01" / "fs")}}]}))
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(cs, "_active_case_dir", lambda: str(root))
    P.reset_cache()
    row = "2031-03-04 09:12:03 Task Scheduler started Updater-Sync"

    def entry(cmd, out=row):
        cid = log.record_tool_call(cmd, True, False, 0, 0, stdout_excerpt=out)
        return log.index().by_call_id[cid]
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        terms = cs.claim_terms(TASK, host="CORP-WS01")
        assert terms["one_host"] is False
        tsk = entry("icat evidence/CORP-WS01/x.E01 1234")
        mount = entry("cat mnt/ws01/fs/Windows/a.log")
        before = P.output_snapshot(root)
        parser = entry("MFTECmd -f evidence/CORP-WS01/x.E01 --csv analysis/mft", out="done")
        (root / "analysis" / "mft").mkdir()
        (root / "analysis" / "mft" / "out.csv").write_text("t,n\n" + row + "\n")
        P.record_outputs(root, parser, before, P.output_snapshot(root))
        derived = entry("cat analysis/mft/out.csv")
        other = entry("cat evidence/ws02-kape/C/Users/jane.doe/NTUSER.DAT")
        assert [bool(cs.call_records(terms, e)) for e in (tsk, mount, derived, other)] == [True, True, True, False]


# A quotation is words and a time any host's output can print, and the
# complete search behind an absence caveat grounds the caveat, not the
# positive sentence or clause beside it: either binds a claim's host only
# where the name test would (_quotation_rows, _positive_part), judged on the
# terms and record of what a row could show.
QUOTE_ROW = "2031-03-04 09:12:03 Task Scheduler started the updater"
QUOTE_CLAIM = 'The scheduler on CORP-WS01 logged "Task Scheduler started the updater" at 2031-03-04 09:12.'
TASK_LINE = "2031-03-04 09:12:03 Task Scheduler started Updater-Sync"
MIXED = "The task Updater-Sync started at 2031-03-04 09:12 on CORP-WS01. No other task is recorded in the file."
MIXED_ENTITY = MIXED.replace("No other task", "No connection to 203.0.113.5")
CLAUSE_AND = MIXED.replace(". No other", ", and no other")
CLAUSE_ONLY = MIXED.replace(". No other task is", " and is the only task")
NO_FILE = "No file named upd.exe is present in the folder evidence/ws02-kape/C/Users/jane.doe."
HOST_ROW_APART = TASK_LINE + "\nAuthor CORP-WS01\\jane.doe created Other-Task"
TREE_READ = "cat evidence/ws02-kape/C/Users/jane.doe/NTUSER.DAT"
LISTED = (TREE_READ, ("ls -la evidence/ws02-kape/C/Users/jane.doe",
                      "-rw-r--r-- 1 root root 4096 Mar  4  2031 NTUSER.DAT"))
TREE_LINKED = [{"label": "CORP-WS01", "path": "evidence/ws02-kape", "kind": "folder"}]


@pytest.mark.parametrize("extra, cmd, row, claim, host, cited", [
    ([], TREE_READ, QUOTE_ROW, QUOTE_CLAIM, "CORP-WS01", False),
    ([], TREE_READ, "CORP-WS01 " + QUOTE_ROW, QUOTE_CLAIM, "CORP-WS01", True),
    ([], "icat evidence/CORP-WS01/x.E01 1234", QUOTE_ROW, QUOTE_CLAIM, "CORP-WS01", True),
    ([], TREE_READ, QUOTE_ROW, QUOTE_CLAIM.replace(" on CORP-WS01", ""), "", True),
    (TREE_LINKED, TREE_READ, QUOTE_ROW, QUOTE_CLAIM, "CORP-WS01", True),
    ([], TREE_READ, TASK_LINE, MIXED, "CORP-WS01", False),
    ([], TREE_READ, TASK_LINE, MIXED_ENTITY, "CORP-WS01", False),
    ([], TREE_READ, HOST_ROW_APART, MIXED, "CORP-WS01", False),
    ([], TREE_READ, "CORP-WS01 " + TASK_LINE, MIXED, "CORP-WS01", True),
    ([], TREE_READ, TASK_LINE, MIXED.replace(" on CORP-WS01", ""), "", True),
    (TREE_LINKED, TREE_READ, TASK_LINE, MIXED, "CORP-WS01", True),
    ([], TREE_READ, TASK_LINE, "No task other than Updater-Sync is recorded on CORP-WS01.", "CORP-WS01", True),
    ([], TREE_READ, TASK_LINE, TASK + ".", "CORP-WS01", False),
    ([], TREE_READ, TASK_LINE, CLAUSE_AND, "CORP-WS01", False),
    ([], TREE_READ, TASK_LINE, CLAUSE_ONLY, "CORP-WS01", False),
    ([], TREE_READ, "CORP-WS01 " + TASK_LINE, CLAUSE_AND, "CORP-WS01", True),
    ([], LISTED, TASK_LINE, "The Tasks folder of the tree was listed. " + NO_FILE, "CORP-WS01", True),
    ([], LISTED, TASK_LINE, "On CORP-WS01 the folder was listed. " + NO_FILE, "CORP-WS01", True),
    ([], LISTED, TASK_LINE, NO_FILE, "CORP-WS01", True),
], ids=["unlinked-tree", "row-names-host", "linked-image", "no-host-claimed", "one-host",
        "caveat-unlinked-tree", "caveat-entity-only-in-absence", "caveat-host-in-another-row",
        "caveat-row-names-host", "caveat-no-host-claimed", "caveat-one-host", "absence-only", "name-time",
        "caveat-clause", "caveat-only-clause", "caveat-clause-row-names-host",
        "plain-context", "plain-context-named", "absence-alone"])
def test_a_quotation_or_caveat_binds_the_claims_host_only_where_the_name_test_would(
        tmp_path, monkeypatch, extra, cmd, row, claim, host, cited):
    """On a case of two machines a claim that names a host and is sighted by
    a quotation, or by the search behind an absence caveat, is cited and
    passes the CONFIRMED presence check only by a read of that host's
    evidence or a row of its record naming it; an entity that only the
    absence sentence names, or a row of another record naming the host, does
    not bind the positive sentence, and a sighting the caveat holds in its
    own sentence (", and no other ...", "the only ...") binds as one in a
    sentence apart. A claim naming no host, a case of one host or a
    statement of absences only is judged as before, also with a sentence
    beside it that states nothing a row could show (host-free like the
    absence alone: the tier hangs only on what a row could show). Every
    lowered claim here is shown but for its host, and its line names the
    call, what it prints (the quotation as quoted) and that the same calls
    keep a finding naming the host at LIKELY, with no advice to record a
    sentence of it apart at CONFIRMED (the host holds for every sentence)."""
    from unittest.mock import patch
    from core import provenance as P
    from core.execution_log import ExecutionLog
    from tools.misc import _confirmed_presence
    files, links, _ = LAYOUTS["A"]
    root = _laid(tmp_path / "CASE-A", files, links + extra)
    (root / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (root / "analysis").mkdir()
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(cs, "_active_case_dir", lambda: str(root))
    P.reset_cache()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        assert cs.claim_terms(QUOTE_CLAIM, host="CORP-WS01")["one_host"] is bool(extra)
        reads = [(cmd, row)] if isinstance(cmd, str) else [(cmd[0], row), *cmd[1:]]
        ids = [log.record_tool_call(c, True, False, 0, 0, stdout_excerpt=out) for c, out in reads]
        cid = ids[0]
        calls = [e for e in log._entries if e.get("type") == "tool_call"]
        result = cs.citation_result(claim, [log.index().by_call_id[c] for c in ids], [], host, calls,
                                    hosts=["CORP-WS01"], case_dir=str(root))
        assert (result["status"] == "cited") is cited
        lowered = _confirmed_presence(log, claim, host, ids, [], "")
        assert (lowered is None) is cited
        if lowered is not None:
            line = lowered["citation"]
            what = '"Task Scheduler started the updater"' if '"' in claim else "updater-sync"
            assert f"call {cid} prints {what} with 2031-03-04 09:12 in a row that does not name CORP-WS01" in line
            assert "a finding that names CORP-WS01 stays LIKELY" in line
            assert "names no entity" not in line and "do not show it" not in line
            assert "can be CONFIRMED on their own" not in line


TREE_OF_WS02 = [{"label": "CORP-WS02", "path": "evidence/ws02-kape", "kind": "folder"}]


@pytest.mark.parametrize("hosts", [["CORP-WS01", "CORP-WS02"], []], ids=["hosts-given", "case-hosts"])
@pytest.mark.parametrize("claim, host, cited", [
    (MIXED, "CORP-WS01", False),
    (CLAUSE_AND, "CORP-WS01", False),
    (CLAUSE_ONLY, "CORP-WS01", False),
    ("No task other than Updater-Sync started after 2031-03-04 09:12 on CORP-WS01.", "CORP-WS01", False),
    (CLAUSE_AND.replace("CORP-WS01", "CORP-WS02"), "CORP-WS02", True),
    (CLAUSE_ONLY.replace("CORP-WS01", "CORP-WS02"), "CORP-WS02", True),
], ids=["sentence", "clause", "only-clause", "anchor-absence", "own-host-clause", "own-host-only-clause"])
def test_a_sighting_read_from_another_hosts_tree_never_confirms_the_claims_host(
        tmp_path, monkeypatch, claim, host, cited, hosts):
    """On a case whose tree the Evidence Links tie to CORP-WS02, a sighting
    the cited read of that tree holds, written of CORP-WS01, is lowered in a
    sentence apart and inside a flagged sentence alike (", and no other
    ...", "the only ...", an absence anchored on it), with no host value in
    its line and the cited-hosts line naming the attribution; written of
    CORP-WS02 it is cited. Without hosts given the case's own are read."""
    from unittest.mock import patch

    from core import provenance as P
    from core.execution_log import ExecutionLog
    from tools.misc import _cited_hosts_line, _confirmed_presence
    files, links, _ = LAYOUTS["A"]
    root = _laid(tmp_path / "CASE-A", files, links + TREE_OF_WS02)
    (root / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (root / "analysis").mkdir()
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    monkeypatch.setattr(cs, "_active_case_dir", lambda: str(root))
    P.reset_cache()
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        cid = log.record_tool_call(TREE_READ, True, False, 0, 0, stdout_excerpt=TASK_LINE)
        entry = log.index().by_call_id[cid]
        calls = [e for e in log._entries if e.get("type") == "tool_call"]
        result = cs.citation_result(claim, [entry], [], host, calls, hosts=hosts, case_dir=str(root))
        assert (result["status"] == "cited") is cited
        lowered = _confirmed_presence(log, claim, host, [cid], [], "")
        assert (lowered is None) is cited
        line, _ = _cited_hosts_line(log, claim, host, [cid], [], cs.call_read_hosts([entry], str(root)), 0)
        if cited:
            assert not line
        else:
            assert "in a row that does not name" not in lowered["citation"]
            assert f"No cited call read evidence of CORP-WS01: call {cid} read evidence of CORP-WS02" in line

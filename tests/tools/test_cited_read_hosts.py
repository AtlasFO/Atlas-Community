"""A cited read keeps its own host: the hosts each cited call read
(citation_support.call_read_hosts) travel with the claim node (call_hosts),
decide the fold (claim_graph._hosts_meet), the auto-fill's borrowing, the
record result's cited_hosts line and the report's host of a record. Invented
fixtures only."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from unittest.mock import patch

import pytest

from core.claim_graph import load_graph
from core.execution_log import ExecutionLog
from tools._gates import citation_support as cs

HOSTS = ["CORP-DC01", "CORP-BK01", "CORP-FS02"]
DC_ROW = {"TimeCreated": "2031-03-04 09:12:49", "Computer": "CORP-DC01", "EventId": 4624,
          "TargetUserName": "jane.doe", "IpAddress": "10.0.0.51"}
BK_ROW = {"TimeCreated": "2031-03-04 09:12:49", "Computer": "CORP-BK01", "EventId": 4624,
          "TargetUserName": "jane.doe", "IpAddress": "10.0.0.51"}
OTHER_ROW = {"TimeCreated": "2031-03-05 10:00:00", "Computer": "CORP-DC01", "Message": "notepad.exe"}
DC_CLAIM = "CORP-DC01 accepted a logon of jane.doe from 10.0.0.51 at 2031-03-04 09:12"
FREE_CLAIM = "jane.doe logged on from 10.0.0.51 at 2031-03-04 09:12"


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setattr(cs, "_ROW_CACHE", {})
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        yield


def _links(case, labels):
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": h, "path": f"evidence/{h.split('-')[1].lower()}", "kind": "folder"} for h in labels],
        "hosts": list(labels)}))


@pytest.fixture
def case(tmp_path):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "analysis", "evidence/dc01", "evidence/bk01", "evidence/fs02"):
        (case / sub).mkdir(parents=True)
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    _links(case, HOSTS)
    return case


@pytest.fixture
def log(case):
    from core import provenance
    lg = ExecutionLog()
    lg.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
    lg.record_dair_call("Analyze", "", False, "", "", "stay", "")
    provenance.reset_cache()
    return lg


def _grep(log, rows, where="dc01", pattern="10.0.0.51", name="sec.csv"):
    path = f"evidence/{where}/{name}"
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0,
                               stdout_excerpt=json.dumps({"success": True, "path": path, "pattern": pattern,
                                                          "hits": rows, "hit_count": len(rows), "max_hits": 50,
                                                          "hit_cap_reached": False}),
                               evidence_ref=path)
    log.annotate_tool_call(cid, args=json.dumps({"path": path, "pattern": pattern}))
    return cid


def _multi_grep(log, rows, pattern="10.0.0.51"):
    """One grep over two hosts' evidence."""
    paths = ["evidence/dc01/sec.csv", "evidence/bk01/sec.csv"]
    cid = log.record_tool_call(f"rg {pattern} {' '.join(paths)}", True, False, 0, 0,
                               stdout_excerpt="\n".join(rows))
    log.annotate_tool_call(cid, args=json.dumps({"paths": paths, "pattern": pattern}))
    return cid


def _hit(cid, snippet, host=None):
    h = {"call_id": cid, "tool": "table_table_grep", "source_path": "", "line_start": 1, "line_end": 1,
         "event_time": "2031-03-04T09:12:49", "snippet": snippet}
    if host is not None:
        h["host"] = host
    return h


def _search_entry(cid, hits, *, excerpt=None):
    text = excerpt if excerpt is not None else json.dumps(
        {"success": True, "query": "10.0.0.51", "results": hits, "result_count": len(hits),
         "hit_cap_reached": False})
    return {"type": "tool_call", "call_id": cid, "cmd": "<py>:search_search_evidence", "success": True,
            "stdout_excerpt": text, "args": json.dumps({"query": "10.0.0.51"})}


def _search(log, hits):
    cid = log.record_tool_call("<py>:search_search_evidence", True, False, 0, 0,
                               stdout_excerpt=json.dumps({"success": True, "query": "10.0.0.51", "results": hits,
                                                          "result_count": len(hits), "hit_cap_reached": False}))
    log.annotate_tool_call(cid, args=json.dumps({"query": "10.0.0.51"}))
    return cid


def _node(case, claim_id):
    return load_graph(case)["nodes"][claim_id]


def _claims(case):
    return [n for n in load_graph(case)["nodes"].values() if n.get("kind") == "claim"]


# 1 -- auto-fill borrows only from a call of a host the claim names

def test_auto_fill_borrows_no_value_from_another_hosts_call(case, log):
    from tools.misc import _auto_fill_supporting_evidence
    other = _grep(log, [OTHER_ROW], pattern="notepad")
    bk = _grep(log, [{"TimeCreated": "2031-03-04 09:12:49", "IpAddress": "10.0.0.51"}], where="bk01")
    with patch("core.execution_log.log", log):
        ev, filled = _auto_fill_supporting_evidence(description=DC_CLAIM, supporting_evidence="",
                                                    input_call_ids=[other], linked_call_id=other, log=log,
                                                    host="CORP-DC01")
        assert bk not in filled and "10.0.0.51" not in ev
        _ev, filled = _auto_fill_supporting_evidence(description=FREE_CLAIM, supporting_evidence="",
                                                     input_call_ids=[other], linked_call_id=other, log=log)
        assert bk in filled
        dc = _grep(log, [{"TimeCreated": "2031-03-04 09:12:49", "IpAddress": "10.0.0.51"}], name="sys.csv")
        _ev, filled = _auto_fill_supporting_evidence(description=DC_CLAIM, supporting_evidence="",
                                                     input_call_ids=[other], linked_call_id=other, log=log,
                                                     host="CORP-DC01")
        assert dc in filled and bk not in filled


def test_auto_fill_takes_a_trace_search_hit_only_of_a_named_host_or_without_the_key(case, log):
    from tools.misc import _auto_fill_supporting_evidence
    other = _grep(log, [OTHER_ROW], pattern="notepad")
    bk_only = _search(log, [_hit(7, "logon from 10.0.0.51 at 2031-03-04 09:12:49", "CORP-BK01")])
    with patch("core.execution_log.log", log):
        ev, filled = _auto_fill_supporting_evidence(description=DC_CLAIM, supporting_evidence="",
                                                    input_call_ids=[other], linked_call_id=other, log=log,
                                                    host="CORP-DC01")
        assert bk_only not in filled and "10.0.0.51" not in ev
        keyless = _search(log, [_hit(8, "logon from 10.0.0.51 at 2031-03-04 09:12:49")])
        _ev, filled = _auto_fill_supporting_evidence(description=DC_CLAIM, supporting_evidence="",
                                                     input_call_ids=[other], linked_call_id=other, log=log,
                                                     host="CORP-DC01")
        assert keyless in filled and bk_only not in filled


# 2 -- call_read_hosts

def test_call_read_hosts_names_case_labels_search_keys_and_drops_stale_labels(case, log):
    dc = _grep(log, [DC_ROW])
    other = log.record_tool_call("echo hello", True, False, 0, 0, stdout_excerpt="hello")
    by = log.index().by_call_id
    search = _search_entry(90, [_hit(dc, "a", "CORP-BK01"), _hit(dc, "b", "CORP-DC01"),
                                _hit(dc, "c", "CORP-OLD"), _hit(dc, "d")])
    out = cs.call_read_hosts([by[dc], by[other], search], str(case))
    assert out == {dc: ["CORP-DC01"], 90: ["CORP-BK01", "CORP-DC01"]}


# 3 -- claim_hosts

def test_claim_hosts_take_the_own_host_and_single_host_stamps_only():
    from core.claim_graph import claim_hosts
    node = {"host": "CORP-DC01", "statement": "a logon on CORP-FS02",
            "call_hosts": {"1": ["CORP-DC01"], "2": ["CORP-BK01"], "3": ["CORP-BK01", "CORP-FS02"]}}
    assert claim_hosts(node) == {"corp-dc01", "corp-bk01"}
    assert claim_hosts(node, ["CORP-DC01", "CORP-FS02"]) == {"corp-dc01", "corp-fs02"}
    assert claim_hosts({"host": "", "call_hosts": {"3": ["CORP-BK01", "CORP-FS02"]}}, HOSTS) == set()


# 4 -- the fold

def _up(case, statement, host="", call_hosts=None, cid=0, **kw):
    from core.claim_graph import upsert_claim_from_finding
    return upsert_claim_from_finding(case, statement=statement, confidence="LIKELY", host=host,
                                     finding_call_id=cid, input_call_ids=[cid] if cid else None,
                                     call_hosts=call_hosts, **kw)


S_A = "jane.doe logged on from 10.0.0.51 at 2031-03-04 09:12:49"
S_B = "jane.doe logged on from 10.0.0.51 at 2031-03-04 09:12:49 over a remote session"


def test_two_claims_of_one_host_fold_and_merge_their_stamps(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    b = _up(case, S_B, "CORP-DC01", {"11": ["CORP-DC01"]}, cid=11)
    assert b["claim_id"] == a["claim_id"]
    assert _node(case, a["claim_id"])["call_hosts"] == {"10": ["CORP-DC01"], "11": ["CORP-DC01"]}


def test_a_hostless_twin_read_from_another_host_gets_its_own_unlinked_node(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    b = _up(case, S_B, "", {"12": ["CORP-BK01"]}, cid=12)
    assert b["created"] and b["claim_id"] != a["claim_id"]
    node_a, node_b = _node(case, a["claim_id"]), _node(case, b["claim_id"])
    assert node_a["input_call_ids"] == [10] and node_a["host"] == "CORP-DC01"
    assert "refines" not in node_b and not load_graph(case).get("edges")


def test_an_unstamped_hostless_twin_folds_and_the_node_keeps_its_host(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    b = _up(case, S_B, "", None, cid=12)
    assert b["claim_id"] == a["claim_id"] and _node(case, a["claim_id"])["host"] == "CORP-DC01"


def test_a_twin_that_read_both_hosts_folds_into_the_one_host_node_with_its_stamps(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    b = _up(case, S_B, "", {"12": ["CORP-DC01"], "13": ["CORP-BK01"]}, cid=12)
    node = _node(case, a["claim_id"])
    assert b["claim_id"] == a["claim_id"] and node["host"] == "CORP-DC01"
    assert node["call_hosts"] == {"10": ["CORP-DC01"], "12": ["CORP-DC01"], "13": ["CORP-BK01"]}


def test_a_stamp_of_a_host_no_longer_in_the_case_is_dropped(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    b = _up(case, S_B, "", {"12": ["CORP-OLD"]}, cid=12)
    assert b["claim_id"] == a["claim_id"]


def test_stamps_never_bridge_two_own_hosts(case):
    """A DC claim that cited a BK call and a BK claim that read BK stay two
    claims, in the upsert and in the report's fold; the DC host stands."""
    from core.report_assemble import _fold_twins
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"], "15": ["CORP-BK01"]}, cid=10)
    b = _up(case, S_B, "CORP-BK01", {"16": ["CORP-BK01"]}, cid=16)
    assert b["claim_id"] != a["claim_id"] and _node(case, a["claim_id"])["host"] == "CORP-DC01"
    kept = _fold_twins([dict(_node(case, a["claim_id"]), finding_id="F-001"),
                        dict(_node(case, b["claim_id"]), finding_id="F-002")], HOSTS)
    assert [k["host"] for k in kept] == ["CORP-DC01", "CORP-BK01"]


def test_a_foreign_stamp_on_an_own_host_claim_bridges_no_hostless_twin(case):
    """An own host stands for its claim: the stamp of a call of another
    host it cited lets no hostless twin that read only that host fold in,
    in the upsert and in the report's fold. Two hostless claims still meet
    on the hosts they read."""
    from core.claim_graph import _hosts_meet
    from core.report_assemble import _fold_twins
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"], "15": ["CORP-BK01"]}, cid=10)
    b = _up(case, S_B, "", {"16": ["CORP-BK01"]}, cid=16)
    assert b["created"] and b["claim_id"] != a["claim_id"]
    assert _node(case, a["claim_id"])["input_call_ids"] == [10]
    kept = _fold_twins([dict(_node(case, a["claim_id"]), finding_id="F-001"),
                        dict(_node(case, b["claim_id"]), finding_id="F-002")], HOSTS)
    assert [k["host"] for k in kept] == ["CORP-DC01", ""]
    both = {"host": "", "call_hosts": {"1": ["CORP-DC01"], "2": ["CORP-BK01"]}}
    assert _hosts_meet(both, {"host": "", "call_hosts": {"3": ["CORP-BK01"]}}, HOSTS)
    assert _hosts_meet({"host": "CORP-BK01"}, both, HOSTS) and _hosts_meet(both, {"host": "CORP-DC01"}, HOSTS)


OBSERVED = "CORP-BK01 (10.0.0.51) resolved files.example.com at 2031-03-04 11:40:05, recorded in the DNS log of CORP-DC01"
OBSERVED_BARE = "10.0.0.51 resolved files.example.com at 2031-03-04 11:40:05"


@pytest.mark.parametrize("bare_first", [False, True])
def test_a_stamp_the_statement_names_bridges_its_hostless_twin(case, bare_first):
    """A BK claim that names the DC log it was read from stands for BK and
    that DC stamp: its hostless twin read from the same log folds in, in
    either order, in the upsert and in the report's fold."""
    from core.report_assemble import _fold_twins
    ups = [(OBSERVED, "CORP-BK01", {"20": ["CORP-DC01"]}, 20), (OBSERVED_BARE, "", {"21": ["CORP-DC01"]}, 21)]
    a, b = (_up(case, s, h, m, cid=c) for s, h, m, c in (ups[::-1] if bare_first else ups))
    assert b["claim_id"] == a["claim_id"]
    node = _node(case, a["claim_id"])
    assert node["host"] == "CORP-BK01" and node["call_hosts"] == {"20": ["CORP-DC01"], "21": ["CORP-DC01"]}
    obs = {"id": "C0001", "statement": OBSERVED, "host": "CORP-BK01", "confidence": "LIKELY",
           "call_hosts": {"20": ["CORP-DC01"]}, "finding_id": "F-001"}
    bare = {"id": "C0002", "statement": OBSERVED_BARE, "host": "", "confidence": "LIKELY",
            "call_hosts": {"21": ["CORP-DC01"]}, "finding_id": "F-002"}
    assert len(_fold_twins([obs, bare], HOSTS)) == 1
    unnamed = dict(obs, statement=OBSERVED.split(", recorded")[0])
    assert [k["id"] for k in _fold_twins([unnamed, bare], HOSTS)] == ["C0001", "C0002"]
    assert len(_fold_twins([obs, bare], None)) == 2      # no case labels: the own host alone


def test_the_three_fold_sites_judge_hosts_alike():
    from core.claim_graph import _twins_to_fold, find_claim_by_anchors
    from core.report_assemble import _fold_twins
    dc = {"id": "C0001", "kind": "claim", "status": "new", "statement": S_A, "host": "CORP-DC01",
          "confidence": "LIKELY", "call_hosts": {"10": ["CORP-DC01"]}}
    bare = {"id": "C0002", "kind": "claim", "status": "new", "statement": S_B, "host": "", "confidence": "LIKELY"}
    away = dict(bare, id="C0003", call_hosts={"12": ["CORP-BK01"]})
    for twin, folds in ((bare, True), (away, False)):
        graph = {"nodes": {"C0001": dc, twin["id"]: twin}}
        assert (find_claim_by_anchors({"nodes": {"C0001": dc}}, twin["statement"], twin["host"],
                                      call_hosts=twin.get("call_hosts"), known=HOSTS) is dc) is folds
        assert (_twins_to_fold(graph, dc, S_A, HOSTS) == [twin]) is folds
        assert (len(_fold_twins([dict(dc, finding_id="F-001"), dict(twin, finding_id="F-002")], HOSTS)) == 1) \
            is folds


# 5 -- the node map on a re-upsert

def test_a_re_upsert_without_a_map_keeps_it_and_one_with_a_map_replaces_it(case):
    a = _up(case, S_A, "CORP-DC01", {"10": ["CORP-DC01"]}, cid=10)
    _up(case, S_A + " (re-read)", "CORP-DC01", None, cid=10)
    assert _node(case, a["claim_id"])["call_hosts"] == {"10": ["CORP-DC01"]}
    _up(case, S_A, "CORP-DC01", {"11": ["CORP-DC01"]}, cid=10)
    assert _node(case, a["claim_id"])["call_hosts"] == {"11": ["CORP-DC01"]}


# 6 -- the pair lint

def test_the_pair_lint_skips_two_claims_that_read_different_hosts():
    from tools.misc import standing_duplicate_pairs
    old = {"id": "C0001", "kind": "claim", "status": "new", "statement": S_A, "host": "", "confidence": "LIKELY"}
    new = dict(old, id="C0002", statement=S_A + ".")
    assert standing_duplicate_pairs({"C0001": old, "C0002": new})
    assert standing_duplicate_pairs({"C0001": dict(old, call_hosts={"1": ["CORP-DC01"]}),
                                     "C0002": dict(new, call_hosts={"2": ["CORP-BK01"]})}) == []


# 7 -- a trace search is judged per hit

def _shown(statement, entry, host=""):
    return cs.citation_supports(statement, [entry], tool_calls=[entry], hosts=HOSTS, host=host)


SHOWS = "2031-03-04 09:12:49 logon jane.doe from 10.0.0.51"


def test_a_search_hit_of_another_host_does_not_show_the_claim():
    mixed = _search_entry(30, [_hit(5, "2031-03-05 10:00:00 notepad.exe", "CORP-DC01"),
                               _hit(6, SHOWS, "CORP-BK01")])
    assert _shown(DC_CLAIM, mixed) is False
    assert _shown(FREE_CLAIM, mixed) is True
    assert _shown(DC_CLAIM, _search_entry(31, [_hit(5, SHOWS, "CORP-DC01"), _hit(6, SHOWS, "CORP-BK01")])) is True
    assert _shown(DC_CLAIM, _search_entry(32, [_hit(5, "2031-03-05 10:00:00 notepad.exe", "CORP-DC01"),
                                               _hit(6, SHOWS)])) is True


def test_the_hit_host_is_read_from_the_record_not_from_its_printed_text():
    path = SHOWS + " C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"
    win = _search_entry(33, [_hit(5, "2031-03-05 10:00:00 notepad.exe", "CORP-DC01"), _hit(6, path, "CORP-BK01")])
    assert cs.call_row_hosts(win) == ["CORP-DC01", "CORP-BK01"] and _shown(DC_CLAIM, win) is False
    inner = _search_entry(34, [_hit(6, '{"host": "CORP-FS02", "msg": "' + SHOWS + '"}')])
    assert cs.call_row_hosts(inner) == [] and _shown(DC_CLAIM, inner) is True
    full = json.dumps({"success": True, "query": "10.0.0.51", "results": [_hit(6, SHOWS, "CORP-BK01")]})
    cut = _search_entry(35, [], excerpt=full[:-3])
    assert cs.call_row_hosts(cut) == []


# 8 -- record_finding: the cited_hosts line

def _record(log, description, cited, host="CORP-DC01", **kw):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log):
        return record_finding(description, "SUSPECTED", "evtx", host=host, linked_call_id=cited[0],
                              input_call_ids=list(cited), **kw)


def _claim_of(case, result):
    return _node(case, result["claim_id"])


def test_line_a_names_the_foreign_call_and_the_call_that_read_the_host(case, log):
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [BK_ROW], where="bk01")
    r = _record(log, DC_CLAIM, [dc, bk])
    assert r["success"] is True and "host_consistency_warning" not in r, r
    fcid = r["_atlas_call_id"]
    assert r["cited_hosts"] == (
        f"Call {bk} read evidence of CORP-BK01, not of CORP-DC01, so it does not show this finding; call {dc} "
        f"read CORP-DC01. The report leaves call {bk}'s records out of this finding's cited records. If the "
        f"finding states a record of CORP-BK01, record it again with that host named in the description and "
        f"supersedes={fcid}; otherwise nothing to do.")
    assert _claim_of(case, r)["call_hosts"] == {str(dc): ["CORP-DC01"], str(bk): ["CORP-BK01"]}
    again = _record(log, DC_CLAIM + " and on CORP-BK01", [dc, bk], supersedes=str(fcid))
    assert "cited_hosts" not in again


def test_line_b_leads_with_the_host_route_and_drops_the_values_line(case, log):
    bk = _grep(log, [BK_ROW], where="bk01")
    r = _record(log, "CORP-DC01 accepted a logon of jane.doe from 10.0.0.51 at 2031-03-04 11:40", [bk])
    assert r["success"] is True and "host_consistency_warning" not in r and "citation" not in r, r
    assert [e for e in log._entries if e.get("type") == "finding"][-1]["citation_status"] == "not_shown"
    fcid = r["_atlas_call_id"]
    assert r["cited_hosts"] == (
        f"No cited call read evidence of CORP-DC01: call {bk} read evidence of CORP-BK01. Verify the "
        f"attribution: if the finding is about CORP-BK01, record it again with host=CORP-BK01 and "
        f"supersedes={fcid}; if call {bk}'s records show it on CORP-DC01 (one host's log recording another "
        f"host), record it again with the host unchanged, CORP-BK01 named in the description and "
        f"supersedes={fcid}; otherwise cite the call that read CORP-DC01's evidence.")
    # The host route converges: the re-record on the host its call read
    # replaces the misattributed finding and gets no line.
    again = _record(log, "jane.doe logged on from 10.0.0.51 at 2031-03-04 11:40", [bk], host="CORP-BK01",
                    supersedes=str(fcid))
    assert again["success"] is True and "cited_hosts" not in again, again
    assert again.get("superseded_claim_id") == r["claim_id"]


def test_line_b_names_a_located_call_that_read_the_host(case, log):
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [{"TimeCreated": "2031-03-05 10:00:00", "Computer": "CORP-BK01", "Message": "notepad.exe"}],
               where="bk01")
    r = _record(log, DC_CLAIM, [bk])
    assert r["lineage"]["located_by_atlas"] == [dc] and "Nothing to do" in r["lineage"]["note"]
    fcid = r["_atlas_call_id"]
    assert r["cited_hosts"] == (
        f"No call you cited read evidence of CORP-DC01: call {bk} read evidence of CORP-BK01. Call {dc}, "
        f"located by Atlas, read CORP-DC01 and shows the finding: the report cites it and leaves call {bk}'s "
        f"records out of this finding's cited records. If the finding is about CORP-BK01 instead, record it "
        f"again with host=CORP-BK01 and supersedes={fcid}; if call {bk}'s records show it on CORP-DC01 (one "
        f"host's log recording another host), record it again with the host unchanged, CORP-BK01 named in "
        f"the description and supersedes={fcid}; otherwise nothing to do.")


def test_line_b_keeps_the_host_of_a_finding_another_hosts_log_recorded(case, log):
    """One host's log recording another host: the description route of
    line b names the recording host, the finding keeps its host, its
    record is cited and the line is not sent again."""
    seen = {"TimeCreated": "2031-03-04 11:40:05", "Computer": "CORP-BK01", "ClientName": "CORP-DC01",
            "ClientIP": "10.0.0.51", "QueryName": "files.example.com"}
    bk = _grep(log, [seen], where="bk01", name="dns.csv")
    claim = "CORP-DC01 (10.0.0.51) resolved files.example.com at 2031-03-04 11:40"
    r = _record(log, claim, [bk])
    fcid = r["_atlas_call_id"]
    assert (f"if call {bk}'s records show it on CORP-DC01 (one host's log recording another host), record it "
            f"again with the host unchanged, CORP-BK01 named in the description and supersedes={fcid}; "
            f"otherwise cite") in r["cited_hosts"]
    again = _record(log, claim + ", recorded in the DNS log of CORP-BK01", [bk], supersedes=str(fcid))
    assert again["success"] is True and "cited_hosts" not in again, again
    assert again.get("superseded_claim_id") == r["claim_id"] and _claim_of(case, again)["host"] == "CORP-DC01"
    assert [e for e in log._entries if e.get("type") == "finding"][-1]["citation_status"] == "cited"


def test_a_host_move_is_refused_when_a_cited_call_read_the_named_host(case, log):
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [BK_ROW], where="bk01")
    r = _record(log, DC_CLAIM, [dc, bk])
    moved = _record(log, "jane.doe logged on from 10.0.0.51 at 2031-03-04 09:12", [bk], host="CORP-BK01",
                    supersedes=str(r["_atlas_call_id"]))
    assert moved["success"] is False and moved["gate"] == "supersedes_target"


@pytest.mark.parametrize("keep_flagged", [False, True])
def test_a_narrowing_to_the_calls_left_without_the_flagged_ones_replaces_the_finding(case, log, keep_flagged):
    """Line a's split: the finding re-recorded on its host citing the calls
    left when the flagged ones are dropped replaces it, whatever its words
    add; a record that keeps a flagged call is judged by its words and
    stands beside it."""
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [dict(BK_ROW, TimeCreated="2031-03-04 11:40:05")], where="bk01")
    r = _record(log, "CORP-DC01 accepted logons of jane.doe from 10.0.0.51 at 2031-03-04 09:12 and 11:40", [dc, bk])
    assert r["cited_hosts"].startswith(f"Call {bk} read evidence of CORP-BK01")
    narrowed = _record(log, "CORP-DC01 accepted a network logon (LogonType 3, EventId 4624) of jane.doe from "
                            "10.0.0.51 at 2031-03-04 09:12:49", [dc, bk] if keep_flagged else [dc],
                       supersedes=r["claim_id"])
    assert narrowed["success"] is True, narrowed
    if keep_flagged:
        assert "superseded_claim_id" not in narrowed and narrowed["supersedes_not_applied"]
        assert _node(case, r["claim_id"])["status"] != "superseded"
    else:
        assert narrowed["superseded_claim_id"] == r["claim_id"] and "supersedes_not_applied" not in narrowed
        assert _node(case, r["claim_id"])["status"] == "superseded"


def test_the_host_route_is_open_when_only_a_call_atlas_added_read_the_named_host(case, log):
    """The supersedes gate reads the calls the line reads, the analyst's:
    a call the auto-fill added that read the named host does not close the
    host route the line offers."""
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [{"TimeCreated": "2031-03-04 09:12:49", "Computer": "CORP-BK01", "TargetUserName": "jane.doe"}],
               where="bk01", pattern="jane.doe")
    r = _record(log, DC_CLAIM, [bk])
    entry = [e for e in log._entries if e.get("type") == "finding"][-1]
    assert dc in entry["input_call_ids"] and entry["located_call_ids"] == [dc]
    assert f"with host=CORP-BK01 and supersedes={r['_atlas_call_id']}" in r["cited_hosts"]
    moved = _record(log, "jane.doe logged on at 2031-03-04 09:12", [bk], host="CORP-BK01",
                    supersedes=str(r["_atlas_call_id"]))
    assert moved["success"] is True and moved.get("gate") != "supersedes_target", moved


def test_a_call_the_retry_before_a_downgrade_fills_is_located_too(case, log, monkeypatch):
    """The auto-fill's second pass (before a tier is lowered) records the
    calls it adds as located, as the first pass does: the host route the
    line offers stays open. The lineage step locates nothing here, so the
    filled call is located by that pass alone."""
    from tools import misc
    real, passes = misc._auto_fill_supporting_evidence, []

    def second_pass_only(**kw):
        passes.append(1)
        return real(**kw) if len(passes) > 1 else (kw.get("supporting_evidence") or "", [])
    monkeypatch.setattr(misc, "_auto_fill_supporting_evidence", second_pass_only)
    monkeypatch.setattr(misc, "_locate_for", lambda *a, **k: [])
    dc = _grep(log, [DC_ROW])
    bk = _grep(log, [{"TimeCreated": "2031-03-04 09:12:49", "Computer": "CORP-BK01", "TargetUserName": "jane.doe"}],
               where="bk01", pattern="jane.doe")
    from tools.misc import record_finding
    with patch("core.execution_log.log", log):
        r = record_finding(DC_CLAIM, "LIKELY", "evtx", host="CORP-DC01", linked_call_id=bk, input_call_ids=[bk])
    entry = [e for e in log._entries if e.get("type") == "finding"][-1]
    assert len(passes) == 2 and entry["input_call_ids"] == [bk, dc] and entry["located_call_ids"] == [dc]
    assert f"with host=CORP-BK01 and supersedes={r['_atlas_call_id']}" in r["cited_hosts"]
    monkeypatch.setattr(misc, "_auto_fill_supporting_evidence", real)
    moved = _record(log, "jane.doe logged on at 2031-03-04 09:12", [bk], host="CORP-BK01",
                    supersedes=str(r["_atlas_call_id"]))
    assert moved["success"] is True and moved.get("gate") != "supersedes_target", moved


def test_a_corrective_re_record_without_supersedes_stays_its_own_claim(case, log):
    bk = _grep(log, [BK_ROW], where="bk01")
    first = _record(log, DC_CLAIM, [bk])
    second = _record(log, "jane.doe logged on from 10.0.0.51 at 2031-03-04 09:12", [bk], host="CORP-BK01")
    assert second["claim_id"] != first["claim_id"] and "cited_hosts" not in second
    assert _claim_of(case, first)["host"] == "CORP-DC01"


def test_no_line_for_a_hostless_claim_a_one_host_finding_or_atlas_added_calls(case, log):
    multi = _multi_grep(log, ["2031-03-04 09:12:49 jane.doe 10.0.0.51"])
    r = _record(log, FREE_CLAIM, [multi], host="")
    assert "cited_hosts" not in r
    from core.claim_graph import claim_hosts
    node = _claim_of(case, r)
    assert node["call_hosts"] == {str(multi): ["CORP-BK01", "CORP-DC01"]} and claim_hosts(node, HOSTS) == set()
    dc = _grep(log, [DC_ROW], name="b.csv")
    assert "cited_hosts" not in _record(log, DC_CLAIM, [dc])
    # Only the analyst's own calls are named: a call Atlas located or
    # auto-filled is not one of them.
    from tools.misc import _cited_hosts_line
    with patch("core.execution_log.log", log):
        assert _cited_hosts_line(log, DC_CLAIM, "CORP-DC01", [dc], [77], {dc: ["CORP-DC01"], 77: ["CORP-BK01"]},
                                 50) == ("", False)


def test_the_text_lint_is_not_sent_when_every_cited_call_has_its_read_hosts(case, log):
    from core.coverage_ledger import load_ledger, save_ledger
    from tools.misc import _host_consistency_warning
    led = load_ledger(case)
    led["units"] = {f"u{i}": {"path": f"evidence/{h.split('-')[1].lower()}/{h}-Security.evtx", "status": "unseen"}
                    for i, h in enumerate(HOSTS)}
    save_ledger(case, led)
    row = {k: v for k, v in DC_ROW.items() if k != "Computer"} | {"WorkstationName": "CORP-BK01"}
    dc = _grep(log, [row])
    with patch("core.execution_log.log", log):
        assert _host_consistency_warning(description=DC_CLAIM, host="CORP-DC01", supporting_evidence="",
                                         input_call_ids=[dc], linked_call_id=dc, log=log)
    r = _record(log, DC_CLAIM, [dc])
    assert r["success"] is True and "host_consistency_warning" not in r and "cited_hosts" not in r


# 9 -- the report: a record's host, and a record of another host is a bystander

def _index(case, windows):
    db = case / "analysis" / "evidence_index.db"
    conn = sqlite3.connect(str(db))
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS sources (
        source_id INTEGER PRIMARY KEY, call_id INTEGER, tool TEXT,
        source_path TEXT, source_hash TEXT, line_count INTEGER,
        byte_count INTEGER, truncated INTEGER, ingested_at TEXT);
    CREATE TABLE IF NOT EXISTS windows (
        window_id INTEGER PRIMARY KEY, source_id INTEGER,
        line_start INTEGER, line_end INTEGER, event_time TEXT, raw_text TEXT);
    """)
    for i, (cid, tool, raw) in enumerate(windows, 1):
        conn.execute("INSERT INTO sources VALUES (?, ?, ?, '', 'h', 1, 100, 0, 't')", (i, cid, tool))
        conn.execute("INSERT INTO windows VALUES (?, ?, 1, 1, '', ?)", (i, i, raw))
    conn.commit()
    conn.close()


DC_LINE = "2031-03-04 09:12:49,CORP-DC01,4624,jane.doe,10.0.0.51"
BK_LINE = "2031-03-04 09:12:49,4624,jane.doe,10.0.0.51,logon to CORP-BK01 from CORP-DC01"


def _claim_node(statement, host, stamps, ids=None):
    ids = ids or [int(c) for c in stamps]
    return {"id": "C0001", "statement": statement, "host": host, "input_call_ids": ids,
            "evidence": [{"artifact": "trace_call", "locator": f"call_id={c}", "call_id": c} for c in ids],
            "call_hosts": stamps}


def test_line_a_says_what_the_render_does(case):
    from core.evidence_resolver import resolve_claim_evidence
    from tools.misc import _cited_hosts_line
    _index(case, [(12, "table_table_grep", DC_LINE), (15, "table_table_grep", BK_LINE)])
    node = _claim_node(DC_CLAIM, "CORP-DC01", {"12": ["CORP-DC01"], "15": ["CORP-BK01"]})
    pack = resolve_claim_evidence(case, node)
    assert pack.selection_mode != "correlated" and {e.call_id for e in pack.events} == {12}

    class _Log:
        def case_dir(self):
            return str(case)
    line, b = _cited_hosts_line(_Log(), DC_CLAIM, "CORP-DC01", [12, 15], [],
                                {12: ["CORP-DC01"], 15: ["CORP-BK01"]}, 40)
    assert not b and "The report leaves call 15's records out of this finding's cited records." in line


def test_another_hosts_records_are_correlated_with_the_host_reason(case):
    from core.evidence_resolver import resolve_claim_evidence
    _index(case, [(15, "table_table_grep", BK_LINE)])
    pack = resolve_claim_evidence(case, _claim_node(DC_CLAIM, "CORP-DC01", {"15": ["CORP-BK01"]}))
    assert pack.selection_mode == "correlated" and all(e.provenance == "correlated" for e in pack.events)
    assert "No cited record shares an identifier" not in pack.unresolved_note
    assert "read from evidence of CORP-BK01, not of CORP-DC01" in pack.unresolved_note


def test_a_mixed_correlated_pack_leads_with_the_host_reason(case):
    """Records of another host beside records of the claim's host that
    hold one of its values unbound: the note says of each kind what was
    tested on it, and never that a record of the other host shares no
    identifier."""
    from core.evidence_resolver import resolve_claim_evidence
    _index(case, [(15, "table_table_grep", BK_LINE),
                  (12, "table_table_grep", "2031-03-05 10:00:00,CORP-DC01,5156,10.0.0.51")])
    pack = resolve_claim_evidence(case, _claim_node(DC_CLAIM, "CORP-DC01",
                                                    {"15": ["CORP-BK01"], "12": ["CORP-DC01"]}))
    assert pack.selection_mode == "correlated" and sorted(e.call_id for e in pack.events) == [12, 15]
    assert pack.unresolved_note == (
        "Records read from evidence of CORP-BK01, not of CORP-DC01, the host this claim names, are labelled "
        "*correlated*; they are not direct supporting evidence. The other records hold a value, a name or quoted "
        "text of this claim but do not show the claim; they are labelled *correlated* too.")


def test_a_two_host_claim_shows_each_record_under_its_own_host(case):
    from core.evidence_resolver import resolve_claim_evidence
    from core.forensic_citation import record_host
    _index(case, [(15, "table_table_grep", BK_LINE)])
    stmt = "jane.doe moved from CORP-DC01 to CORP-BK01 with a logon from 10.0.0.51 at 2031-03-04 09:12"
    pack = resolve_claim_evidence(case, _claim_node(stmt, "CORP-DC01", {"15": ["CORP-BK01"]}))
    assert pack.events and pack.events[0].provenance == "direct"
    assert record_host(asdict(pack.events[0]), HOSTS, case) == "CORP-BK01"
    # A claim naming no host demotes nothing.
    pack = resolve_claim_evidence(case, _claim_node(FREE_CLAIM, "", {"15": ["CORP-BK01"]}))
    assert pack.events and pack.events[0].provenance == "direct"


def test_a_search_hit_of_another_host_is_a_bystander_and_carries_its_host(case):
    from core.evidence_resolver import resolve_claim_evidence
    env = json.dumps({"success": True, "query": "10.0.0.51", "results": [
        _hit(5, "2031-03-04 09:12:49 4624 jane.doe 10.0.0.51", "CORP-BK01")]})
    _index(case, [(30, "search_search_evidence", env)])
    pack = resolve_claim_evidence(case, _claim_node(DC_CLAIM, "CORP-DC01", {}, [30]))
    assert pack.selection_mode == "correlated" and pack.events[0].host == "CORP-BK01"
    pack = resolve_claim_evidence(case, _claim_node(FREE_CLAIM, "", {}, [30]))
    assert pack.events[0].provenance == "direct" and pack.events[0].host == "CORP-BK01"


def test_the_timeline_falls_back_to_the_one_host_the_claim_read():
    from core.report_assemble import _build_attack_timeline_rows
    ev = {"text": "2031-03-10T17:00:00Z\t17\t1\tRecent/000.lnk opened\tlnk\t0",
          "timestamp": "2031-03-10T17:00:00Z", "host": "", "provenance": "direct", "relevance": 3,
          "source": "evidence_index call_id=12", "line": 1}

    def host_of(**f):
        rows = _build_attack_timeline_rows([dict({"id": "C1", "finding_id": "F-001", "statement": "x"}, **f)],
                                           {"C1": {"selection_mode": "exact", "events": [dict(ev)]}},
                                           known_hosts=HOSTS)
        return rows[0]["host"]
    # A host the record does not state is the claim's, and the cell says so.
    assert host_of(host="", call_hosts={"12": ["CORP-BK01"]}) == "CORP-BK01 (finding)"
    assert host_of(host="", call_hosts={"12": ["CORP-BK01"], "13": ["CORP-DC01"]}) not in HOSTS
    assert host_of(host="CORP-DC01", call_hosts={"12": ["CORP-BK01"]}) == "CORP-DC01 (finding)"


# 10 -- the search hit's host key

def test_a_search_hit_names_the_one_host_its_call_read(case, log):
    from tools import search_tools
    dc = _grep(log, [DC_ROW])
    multi = _multi_grep(log, ["x"])
    hits = [{"call_id": dc}, {"call_id": multi}, {"call_id": 999}]
    with patch("core.execution_log.log", log):
        search_tools._hit_hosts(hits)
    assert hits == [{"call_id": dc, "host": "CORP-DC01"}, {"call_id": multi}, {"call_id": 999}]
    fn = getattr(search_tools.search_evidence, "fn", search_tools.search_evidence)
    assert ("A hit's host is the case host whose evidence that call read, absent when it is not one host."
            in " ".join(fn.__doc__.split()))


def test_a_sighting_on_a_search_hit_takes_the_hits_host(case, log):
    from core import indicators as I
    sid = _search(log, [_hit(5, "beacon to 203.0.113.9 at 2031-03-04 09:12:49", "CORP-BK01")])
    entry = log.index().by_call_id[sid]
    s = I._sighting("ip", "203.0.113.9", sid, entry, cited=True, claim_host="CORP-DC01", case_dir=str(case))
    assert s is not None and s.get("host") == "CORP-BK01", s


@pytest.mark.parametrize("environment", [True, False])
def test_a_host_label_under_an_environment_domain_is_no_domain_of_the_case(tmp_path, monkeypatch, environment):
    """A name under the owner's domain is a machine name, never "a domain
    the case's sources state": the cover answers with its own type, so the
    label is settled as it would be without the row."""
    import tools.misc as misc
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(
        "# Case: X\n\n**System owner:** victim\n\n" + ("## Environment\n\n| Kind | Value | Notes |\n|---|---|---|\n"
                                                        "| domain | corp.example.com | |\n" if environment else ""),
        encoding="utf-8")
    log = type("Log", (), {"_entries": []})()
    monkeypatch.setattr(misc, "_row_names_label", lambda label, entries: True)
    assert misc._settle_unknown_host("ws07.corp.example.com", "", set(), [], ["CORP-WS01"], log, str(case)) == (
        "ws07.corp.example.com", "")
    monkeypatch.setattr(misc, "_row_names_label", lambda label, entries: False)
    host, note = misc._settle_unknown_host("ws07.corp.example.com", "", set(), [], ["CORP-WS01"], log, str(case))
    assert host == "" and "state it as" not in note

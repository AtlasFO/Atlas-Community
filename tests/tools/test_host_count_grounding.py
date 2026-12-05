"""A sentence that counts machines rests on one sighting per counted host
(tools._gates.host_count_grounding): the count grammar, the sightings, the
refusal and its remedy, the counted hosts on the claim and the conclusion
door. Invented fixtures only (CASE-A, CORP-DC01/BK01/FS02/WS04/WS05,
jane.doe, 10.0.0.x, 203.0.113.x, 2031)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core import claim_graph as G
from core.execution_log import ExecutionLog
from tools._gates import citation_support as cs
from tools._gates import host_count_grounding as hc

HOSTS = ["CORP-DC01", "CORP-BK01", "CORP-FS02", "CORP-WS04", "CORP-WS05"]
FOLDER = {h: h.split("-")[1].lower() for h in HOSTS}
TERM = "evil.exe"
ALL_FIVE = "evil.exe ran on all five hosts."


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
    monkeypatch.setattr(cs, "_ROW_CACHE", {})
    monkeypatch.setattr(hc, "_INSTRUMENT", {})
    with patch("tools.misc.tool_program", side_effect=lambda name, *rest: f"/usr/local/bin/{name}"):
        yield


def _make_case(tmp_path, labels=HOSTS):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "analysis", *(f"evidence/{FOLDER.get(h, h.lower())}" for h in labels)):
        (case / sub).mkdir(parents=True, exist_ok=True)
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}))
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": h, "path": f"evidence/{FOLDER.get(h, h.lower())}", "kind": "folder"} for h in labels],
        "hosts": list(labels)}))
    return case


@pytest.fixture
def case(tmp_path):
    return _make_case(tmp_path)


def _log_for(case):
    from core import provenance
    lg = ExecutionLog()
    lg.configure("CASE-A", str(case / "analysis" / "trace.json"), save_session=False)
    lg.record_dair_call("Analyze", "", False, "", "", "stay", "")
    provenance.reset_cache()
    return lg


@pytest.fixture
def log(case):
    return _log_for(case)


def _grep(log, rows, where="dc01", pattern=TERM, name="sec.csv", path=""):
    path = path or f"evidence/{where}/{name}"
    cid = log.record_tool_call("<py>:table_table_grep", True, False, 0, 0,
                               stdout_excerpt=json.dumps({"success": True, "path": path, "pattern": pattern,
                                                          "hits": rows, "hit_count": len(rows), "max_hits": 50,
                                                          "hit_cap_reached": False}),
                               evidence_ref=path)
    log.annotate_tool_call(cid, args=json.dumps({"path": path, "pattern": pattern}))
    return cid


def _row(host, text=TERM, when="2031-03-04 10:12:00"):
    return {"TimeCreated": when, "Computer": host, "Message": text}


def _reads(log, hosts=HOSTS, text=TERM):
    return [_grep(log, [_row(h, text)], where=FOLDER[h]) for h in hosts]


def _hit(cid, snippet, host):
    return {"call_id": cid, "tool": "table_table_grep", "source_path": "", "line_start": 1, "line_end": 1,
            "event_time": "2031-03-04T10:12:00", "snippet": snippet, "host": host}


def _search(log, hits, query=TERM):
    cid = log.record_tool_call("<py>:search_search_evidence", True, False, 0, 0,
                               stdout_excerpt=json.dumps({"success": True, "query": query, "results": hits,
                                                          "result_count": len(hits), "hit_cap_reached": False}))
    log.annotate_tool_call(cid, args=json.dumps({"query": query}))
    return cid


def _record(log, description, cited, host="", tier="SUSPECTED"):
    from tools.misc import record_finding
    with patch("core.execution_log.log", log):
        return record_finding(description, tier, "evtx", host=host, linked_call_id=cited[0],
                              input_call_ids=list(cited))


def _node(case, result):
    return G.load_graph(case)["nodes"][result["claim_id"]]


# 1 -- the count grammar

@pytest.mark.parametrize("sentence,n", [
    ("Ransomware encryption ran on all five hosts.", 5),
    ("The service was installed on all hosts.", 5),
    ("The service was installed on all hosts in the case.", 5),
    ("Every host shows the service.", 5),
    ("All of the hosts show it.", 5),
    ("Each of the five hosts shows it.", 5),
    ("Two of the five hosts show the service.", 2),
    ("Three of the hosts show the service.", 3),
    ("Lateral movement reached multiple hosts.", 2),
    ("The worm reached both hosts.", 2),
    ("At least three hosts ran it.", 3),
    ("More than two hosts ran it.", 3),
    ("4 additional hosts showed it.", 4),
    ("Both domain controllers logged it.", 2),
    ("Mehrere Server zeigten den Dienst.", 2),
    ("Auf allen fünf Rechnern lief der Dienst.", 5),
    ("Auf beiden Systemen wurde das Konto genutzt.", 2),
    ("Auf jedem Rechner lief der Dienst.", 5),
    ("Encryption ran on all five hosts, but no ransom note was found.", 5),     # absence in another clause
    ("Encryption might have reached three workstations.", 3),                    # modal: judged
    # not judged
    ("The service was installed on all hosts in the DMZ.", None),               # restriction tail
    ("Every host the attacker reached ran the tool.", None),                    # reduced relative
    ("All hosts examined by jane.doe showed it.", None),                        # agent tail
    ("All compromised hosts showed it.", None),                                 # restricted universal
    ("Two USB devices were connected to CORP-WS04.", None),                     # class modifier
    ("Several backup servers held copies.", None),
    ("Three external hosts (203.0.113.7) received connections.", None),         # outside modifier
    ("Both the domain controller and the file server logged it.", None),        # correlative
    ("The lease went to 10.0.0.4 via DHCP server.", None),                      # octet
    ("Multiple host entries were seen.", None),                                 # singular head
    ("Up to four hosts ran it.", None),                                         # bound
    ("jane.doe logged on from 40 workstations.", None),                         # above the labels
    ("None of the five hosts shows the service.", None),                        # absence in the count clause
    ("All hosts must be reimaged before they rejoin the network.", None),       # prescription
    ("Auf allen Rechnern mit Windows lief der Dienst.", None),                  # German restriction
    # a negation or an absence in the count's clause
    ("evil.exe ran on CORP-WS04; the other four hosts lack it.", None),
    ("evil.exe is absent from the other four hosts.", None),
    ("The other four hosts do not have the key.", None),
    ("The key is missing from the other four hosts.", None),
    ("The disks of three hosts could not be read.", None),
    ("Atlas did not reach three hosts.", None),
    ("evil.exe ran without errors on two hosts.", 2),                           # "without" is no negation
    # the total a sentence restricts
    ("Of the five hosts, only CORP-WS04 shows evil.exe.", None),
    ("Out of the five hosts, only CORP-WS04 shows evil.exe.", None),
    ("Among the five hosts, the task exists only on CORP-WS04.", None),
    ("A search across all five hosts found the task only on CORP-WS04.", None),
    ("Searched all five hosts; only CORP-WS04 has the file.", None),
    ("Of the five hosts, only two hosts show the task.", 2),                    # the restricted count
    ("Only two hosts ran the binary.", 2),
    ("evil.exe spread across all five hosts.", 5),                              # no restriction
    # a search's coverage, restriction word or none
    ("We searched all five hosts.", None),
    ("All five hosts were searched for evil.exe.", None),
    ("All five hosts have been scanned.", None),
    ("All five hosts had been searched for evil.exe.", None),
    ("Alle fünf Rechner wurden auf evil.exe durchsucht.", None),
    ("All five hosts have queried evil.example.com.", 5),                      # active perfect: the actors
    ("Five hosts have checked in to the C2 server.", 5),
    ("Three hosts have scanned the subnet.", 3),
    # the scope of a search verb across its particle and object
    ("upd.ps1 was searched for on all five hosts; only CORP-WS04 holds it.", None),
    ("We searched for upd.ps1 on all five hosts.", None),
    ("upd.ps1 was checked for on all five hosts.", None),
    # queried/checked without "for": the hosts are where the act happened
    ("The C2 domain evil.example.com was queried on all five hosts.", 5),
    ("evil.example.com was queried on five hosts.", 5),
    ("The implant checked in on all five hosts.", 5),
    ("evil.example.com was queried by three hosts.", 3),                        # agent, not scope
    ("evil.example.com was queried from three hosts.", 3),                      # source, not scope
    ("The file we checked persists on all five hosts.", 5),                     # another verb between
    ("The scanned evil.exe on all five hosts is signed.", 5),                   # a modifier, no predicate
    ("We searched for and found upd.ps1 on all five hosts.", 5),                # a second verb
    ("We searched the registry of all five hosts.", 5),                         # a plain noun between
    # a bracket after the head is the count's apposition
    ("All five hosts (CORP-DC01, CORP-WS04, CORP-FS02, CORP-BK01, CORP-WS05) were searched for upd.ps1.", None),
    ("The other four hosts (CORP-DC01, CORP-FS02, CORP-BK01, CORP-WS05) lack it.", None),
    ("evil.exe ran on all five hosts (CORP-DC01, CORP-BK01, CORP-FS02, CORP-WS04, CORP-WS05).", 5),
    ("All five hosts (CORP-DC01, CORP-WS04, CORP-FS02, CORP-BK01, CORP-WS05) ran evil.exe.", 5),
    ("All hosts (five) in the DMZ ran it.", None),                              # restriction after the bracket
    ("All five hosts - CORP-DC01, CORP-WS04, CORP-FS02, CORP-BK01 and CORP-WS05 - were searched for upd.ps1.", None),
    ("The task is on CORP-WS04, and the other four hosts - CORP-DC01, CORP-FS02, CORP-BK01 and CORP-WS05 - lack it.",
     None),
    ("All five hosts, CORP-DC01, CORP-WS04, CORP-FS02, CORP-BK01 and CORP-WS05, were searched for upd.ps1.", None),
    ("The other four hosts, CORP-DC01, CORP-FS02, CORP-BK01 and CORP-WS05, lack it.", None),
    ("evil.exe ran on all five hosts - CORP-DC01, CORP-BK01, CORP-FS02, CORP-WS04 and CORP-WS05 - at 10:12.", 5),
    ("On both hosts, CORP-WS04 and CORP-WS05, evil.exe ran.", 2),
    ("Two hosts, CORP-WS04 and CORP-WS05 ran it.", 2),                          # a run no comma closes
    # a parenthetical anywhere in the clause splits it nowhere and carries no negation of it
    ("The four hosts other than CORP-WS04 - CORP-DC01, CORP-FS02, CORP-BK01 and CORP-WS05 - lack the task.", None),
    ("The other four hosts searched (CORP-DC01, CORP-FS02, CORP-BK01, CORP-WS05) show no such task.", None),
    ("evil.exe ran on all five hosts at 10:12 (rows 3, 4 and 5 show no errors).", 5),
    ("evil.exe ran on all five hosts (no errors logged).", 5),
    ("evil.exe ran on CORP-WS04 - not on the DC - and on two other hosts.", 2),
    # a count inside a parenthetical is read in it, its own clause, unless it is an apposition
    ("CORP-WS04 holds evil.exe (the other four hosts lack it).", None),
    ("evil.exe ran on CORP-WS04 - not on the other four hosts - at 10:12.", None),
    ("CORP-WS04 holds evil.exe (none of the other four hosts holds it).", None),
    ("evil.exe ran on CORP-WS04 (not on the other four hosts).", None),
    ("upd.ps1 ran on CORP-WS04 (and later on all five hosts).", 5),
    ("evil.exe is absent on CORP-DC01 (present on the other four hosts).", 4),
    ("evil.exe is missing on the other machines (four hosts).", None),          # apposition: the outer clause
    # a parenthetical of function words only continues the clause around it and takes its polarity
    ("evil.exe is absent from CORP-DC01 - and from the other four hosts - per the search.", None),
    ("evil.exe was not found on CORP-DC01 (or on the other four hosts).", None),
    ("evil.exe was not present (all five hosts).", None),
    ("evil.exe fehlt auf CORP-DC01 (und auf den anderen vier Rechnern).", None),
    ("evil.exe is absent from CORP-DC01 - and from the other four hosts (as the search shows) - here.", None),
    ("evil.exe ran on CORP-WS04 (and on all five hosts).", 5),
    # a polarity switch or a predicate makes it its own clause; the innermost one holding the count is read
    ("evil.exe was not found on CORP-DC01 (only on the other four hosts).", 4),
    ("evil.exe was not found on CORP-DC01 (compromised on the other four hosts).", 4),
    # a negated focus word denies the restriction, not the predicate; an absence word beside it still negates
    ("evil.exe was not limited to CORP-WS04 (also on the other four hosts).", 4),
    ("evil.exe didn't only run on CORP-WS04 (also on the other four hosts).", 4),
    ("Not just CORP-WS04 executed evil.exe (the other four hosts too).", 4),
    ("evil.exe wurde nicht nur auf CORP-WS04 gefunden (auch auf den anderen vier Rechnern).", 4),
    ("The task is not only missing on CORP-DC01 (also on the other four hosts).", None),
    ("evil.exe was not only not found on CORP-DC01 (also not on the other four hosts).", None),
    ("RDP was not restricted on the other four hosts.", None),
    ("evil.exe ran on CORP-WS04 - at 10:12 (the other four hosts lack it) - and was removed.", None),
    # a partitive fronted at its clause's start frames the total
    ("The task is on CORP-WS04, and of the five hosts searched the other four have no such task.", None),
    ("The task is on CORP-WS04; of the five hosts, only CORP-WS04 has it.", None),
    ("evil.exe reached CORP-WS04 and spread across all five hosts.", 5),
    # a partitive without a determiner counts its part
    ("evil.exe ran on three of five hosts.", 3),
    ("evil.exe ran on 3 of 5 hosts.", 3),
    ("evil.exe ran on three out of five hosts.", 3),
    ("evil.exe ran on 3 out of the 5 hosts.", 3),
    ("evil.exe lief auf drei von fünf Rechnern.", 3),
    ("evil.exe lief auf 3 von 5 Rechnern.", 3),
    ("evil.exe ran on one of five hosts.", None),
    ("evil.exe ran on at most 3 of 5 hosts.", None),
    ("evil.exe ran on more than 3 of 5 hosts.", 4),
    ("Ereignis 4624 von 5 Rechnern.", 5),                                       # a larger first number
])
def test_the_count_grammar(sentence, n):
    hit = hc.judged_count(sentence, 5)
    assert (hit[0] if hit else None) == n


@pytest.mark.parametrize("sentence,n", [
    ("CORP-WS04 and CORP-WS05 are Windows 10 workstations.", None),
    ("All Windows 10 machines ran the update.", None),
    ("The installer ran on Windows 11 workstations.", None),
    ("Ubuntu 22 servers ran the cron job.", None),
    ("The update reached the Windows Server 2019 hosts.", None),
    ("Of the 30 hosts, only six show the task.", None),
    ("evil.exe ran on CORP-WS04 and 3 other hosts.", 3),
    ("Die 3 Rechner zeigten den Dienst.", 3),
    ("On 12 hosts the task exists.", 12),
])
def test_a_number_inside_a_name_is_no_count(sentence, n):
    hit = hc.judged_count(sentence, 30)
    assert (hit[0] if hit else None) == n


def test_a_case_of_one_label_judges_no_count():
    assert hc.judged_count("evil.exe ran on both hosts.", 1) is None


# 2 -- record_finding

def test_one_read_of_five_hosts_is_refused_with_the_remedy_in_the_first_400_characters(case, log):
    dc = _grep(log, [_row("CORP-DC01")])
    r = _record(log, ALL_FIVE, [dc])
    assert r["success"] is False and r["gate"] == "host_count_grounding"
    assert "Cite in input_call_ids" in r["error"][:400]
    assert r["count"] == 5 and r["hosts_shown"] == ["CORP-DC01"]
    assert "Not sighted: CORP-BK01, CORP-FS02, CORP-WS04, CORP-WS05" in r["error"]
    step = next(s["step"] for s in r["gate_steps"] if s["gate"] == "host_count_grounding")
    assert step.startswith("Cite in input_call_ids") and ALL_FIVE not in step


def test_five_single_host_reads_pass_and_stamp_the_counted_hosts(case, log):
    r = _record(log, ALL_FIVE, _reads(log))
    assert r["success"] is True, r.get("error")
    node = _node(case, r)
    assert node["counted_hosts"] == sorted(HOSTS)
    graph = G.load_graph(case)
    assert G.belief_hosts(node, graph, HOSTS) == {h.lower() for h in HOSTS}


def test_a_trace_search_with_hits_on_five_hosts_passes(case, log):
    _reads(log)
    sid = _search(log, [_hit(2 + i, f'{{"Computer": "{h}", "Message": "{TERM}"}}', h) for i, h in enumerate(HOSTS)])
    r = _record(log, ALL_FIVE, [sid])
    assert r["success"] is True, r.get("error")
    node = _node(case, r)
    assert node["counted_hosts"] == sorted(HOSTS) and not G.claim_hosts(node, HOSTS)
    from core.report_assemble import _set_report_hosts
    finding = dict(node)
    _set_report_hosts(case, [finding], HOSTS)
    assert sorted(finding["report_hosts"]) == sorted(HOSTS)


def test_a_dc_listing_that_names_five_hosts_in_unbound_rows_is_refused(case, log):
    dc = _grep(log, [_row("CORP-DC01"), *(_row(h, "logon of jane.doe") for h in HOSTS)], pattern="logon")
    r = _record(log, ALL_FIVE, [dc])
    assert r["success"] is False and r["gate"] == "host_count_grounding"
    # the same rows holding the sentence's term sight the hosts they name
    dc2 = _grep(log, [_row(h) for h in HOSTS])
    assert _record(log, ALL_FIVE, [dc2])["success"] is True


def test_an_unrelated_pattern_over_a_multi_host_timeline_whose_path_holds_a_sentence_word_is_refused(case, log):
    rows = [_row("CORP-DC01"), *(_row(h, "notepad.exe") for h in HOSTS)]
    unrelated = _grep(log, rows, pattern="notepad.exe", name="evil_timeline.csv")
    assert _record(log, ALL_FIVE, [unrelated])["success"] is False
    count_word = _grep(log, rows, pattern="hosts", name="timeline.csv")
    assert _record(log, ALL_FIVE, [count_word])["success"] is False
    # a pattern that holds the sentence's term selects rows that are about it
    about = _grep(log, [{"TimeCreated": "2031-03-04 10:12:00", "Computer": h} for h in HOSTS],
                  pattern=TERM, name="timeline.csv")
    assert _record(log, ALL_FIVE, [about])["success"] is True


def test_row_spelled_workstations_and_enumerated_addresses_count(case, log):
    wks = _grep(log, [_row(n) for n in ("WKS-0114", "WKS-0115", "WKS-0116")])
    r = _record(log, "evil.exe ran on three workstations: WKS-0114, WKS-0115 and WKS-0116.", [wks])
    assert r["success"] is True, r.get("error")
    addr = _grep(log, [{"TimeCreated": "2031-03-04 10:12:00", "Dst": f"10.0.0.{i}", "Message": "scan"}
                       for i in range(11, 16)], pattern="scan")
    r = _record(log, "The scanner reached five hosts: 10.0.0.11, 10.0.0.12, 10.0.0.13, 10.0.0.14 and "
                     "10.0.0.15.", [addr])
    assert r["success"] is True, r.get("error")
    # names no cited row spells do not count
    other = _grep(log, [_row("WKS-0114")])
    assert _record(log, "evil.exe ran on three workstations: WKS-0114, WKS-0117 and WKS-0118.",
                   [other])["success"] is False


def test_a_demonstrative_count_counts_the_machines_named_before_it(case, log):
    wks = _grep(log, [_row("CORP-DC01", f"{TERM} installed on {n}") for n in ("WKS-0114", "WKS-0115", "WKS-0116")])
    named = "The DC log records evil.exe installed on WKS-0114, WKS-0115 and WKS-0116. "
    r = _record(log, named + "Its rows name those three workstations.", [wks])
    assert r["success"] is True, r.get("error")
    # the demonstrative points back; a plain count does not, and names no row spells add nothing
    assert _record(log, named + "Its rows name three workstations.", [wks])["success"] is False
    other = _grep(log, [_row("CORP-DC01", f"{TERM} installed on WKS-0114")])
    assert _record(log, "The DC log records evil.exe installed on WKS-0114, WKS-0117 and WKS-0118. Its rows "
                        "name those three workstations.", [other])["success"] is False
    # its referent is a run of exactly N machines named together, not every machine named before
    peers = _grep(log, [_row("CORP-WS04", f"{TERM} connected to 10.0.0.50 and 10.0.0.51")], where="ws04")
    assert _record(log, f"{TERM} connected to 10.0.0.50 and 10.0.0.51 from CORP-WS04. These three hosts ran "
                        f"{TERM}.", [peers])["success"] is False


def test_a_named_label_without_a_sighting_is_refused_and_named(case, log):
    reads = _reads(log, HOSTS[:3])
    r = _record(log, "evil.exe ran on three hosts including CORP-WS04.", reads)
    assert r["success"] is False and r["gate"] == "host_count_grounding"
    assert "Not sighted: CORP-WS04" in r["error"]


def test_only_the_hosts_the_count_lists_must_be_sighted(case, log):
    # a listed host stays demanded when the count is met by another one; the head says so
    ws4b = _grep(log, [_row("CORP-WS04")], where="ws04")
    fs2 = _grep(log, [_row("CORP-FS02")], where="fs02")
    for sentence in ("evil.exe ran on two hosts, CORP-WS04 and CORP-WS05.",
                     "CORP-WS04 and CORP-WS05 are the two hosts that ran evil.exe."):
        r = _record(log, sentence, [ws4b, fs2])
        assert r["success"] is False and r["gate"] == "host_count_grounding", (sentence, r)
        assert "names CORP-WS05, which no cited record sights." in r["error"]
        assert "Not sighted: CORP-WS05." in r["error"] and "only 2 of them" not in r["error"]
    # a destination named beside the count demands nothing
    ws4 = _grep(log, [_row("CORP-WS04", "mstsc to CORP-DC01")], where="ws04", pattern="mstsc")
    ws5 = _grep(log, [_row("CORP-WS05", "mstsc to CORP-DC01")], where="ws05", pattern="mstsc")
    r = _record(log, "RDP sessions from two hosts, CORP-WS04 and CORP-WS05, reached CORP-DC01.", [ws4, ws5])
    assert r["success"] is True, r.get("error")
    # nor does the own host named as the source
    fs = _grep(log, [_row("CORP-FS02", "4624 jane.doe from CORP-WS04")], where="fs02", pattern="jane.doe")
    bk = _grep(log, [_row("CORP-BK01", "4624 jane.doe from CORP-WS04")], where="bk01", pattern="jane.doe")
    r = _record(log, "jane.doe logged on from CORP-WS04 to two servers, CORP-FS02 and CORP-BK01.", [fs, bk],
                host="CORP-WS04")
    assert r["success"] is True, r.get("error")
    # the own host listed with the count is demanded, and a term row naming it sights it
    dc = _grep(log, [_row("CORP-DC01", "4769 jane.doe to CORP-WS04"), _row("CORP-DC01", "4769 jane.doe to CORP-FS02")],
               pattern="jane.doe")
    r = _record(log, "jane.doe logged on to two hosts, CORP-WS04 and CORP-FS02.", [dc], host="CORP-WS04")
    assert r["success"] is True, r.get("error")


def test_a_partial_count_gets_candidates_on_every_unsighted_host(case, log):
    ws4 = _grep(log, [_row("CORP-WS04")], where="ws04")
    ws5 = _grep(log, [_row("CORP-WS05")], where="ws05")
    fs2 = _grep(log, [_row("CORP-FS02")], where="fs02")
    r = _record(log, "evil.exe ran on three hosts.", [ws4])
    assert r["success"] is False and "2 more counted hosts not sighted." in r["error"]
    assert f"CORP-WS05: call {ws5}" in r["error"] and f"CORP-FS02: call {fs2}" in r["error"]


def test_a_partitive_without_a_determiner_counts_and_stamps_its_part(case, log):
    r = _record(log, "evil.exe ran on 3 of 5 hosts.", _reads(log, ["CORP-WS04", "CORP-WS05", "CORP-FS02"]))
    assert r["success"] is True, r.get("error")
    assert _node(case, r)["counted_hosts"] == ["CORP-FS02", "CORP-WS04", "CORP-WS05"]


@pytest.mark.parametrize("description", [
    "We searched all five hosts; only CORP-WS04 has evil.exe.",
    "All five hosts were searched; only CORP-WS04 shows evil.exe.",
    "A search across all five hosts returned one hit; only CORP-WS04 has evil.exe.",
    "evil.exe was searched for on all five hosts; only CORP-WS04 holds it.",
    ("All five hosts (CORP-DC01, CORP-WS04, CORP-FS02, CORP-BK01, CORP-WS05) were searched for evil.exe; only "
     "CORP-WS04 holds it."),
    "Only CORP-WS04 holds evil.exe; the other four hosts (CORP-DC01, CORP-FS02, CORP-BK01, CORP-WS05) lack it.",
    "Only CORP-WS04 holds evil.exe (the other four hosts lack it).",
    "evil.exe ran on CORP-WS04 - not on the other four hosts - at 10:12.",
    "evil.exe is absent from CORP-DC01 - and from the other four hosts - per the search.",
    "evil.exe was not found on CORP-DC01 (or on the other four hosts).",
])
def test_a_search_coverage_is_no_count_across_a_semicolon(case, log, description):
    s = _search(log, [_hit(1, f"{TERM} started", "CORP-WS04")])
    a = _grep(log, [_row("CORP-WS04")], where="ws04")
    assert _record(log, description, [s, a])["success"] is True


@pytest.mark.parametrize("description", [
    "evil.exe spread across all five hosts.",
    "All five hosts have queried evil.exe.",                                     # active perfect, no coverage
    "The C2 domain evil.example.com was queried on all five hosts.",            # host-side senses
    "The implant checked in on all five hosts.",
    "evil.exe is absent on CORP-DC01 (present on the other four hosts).",       # the bracket's own clause
    "evil.exe was not limited to CORP-WS04 (also on the other four hosts).",    # a negated focus word
])
def test_a_spread_across_all_hosts_citing_one_read_is_still_refused(case, log, description):
    r = _record(log, description, [_grep(log, [_row("CORP-WS04")], where="ws04")])
    assert r["success"] is False and r["gate"] == "host_count_grounding"


def test_the_own_host_is_no_sighting_by_its_label(case, log):
    dc = _grep(log, [_row("CORP-WS04")])
    entries = [log.index().by_call_id[dc]]
    own = hc.sightings("evil.exe ran on both hosts.", entries, HOSTS, own="CORP-WS04", case_dir=str(case))
    other = hc.sightings("evil.exe ran on both hosts.", entries, HOSTS, own="", case_dir=str(case))
    assert own["sighted"] == {"corp-dc01"} and other["sighted"] == {"corp-dc01", "corp-ws04"}


def test_a_minute_alone_and_the_calls_own_read_file_bind_no_row(case, log):
    minute = _grep(log, [_row(h, "logon of jane.doe") for h in HOSTS], pattern="logon")
    e = [log.index().by_call_id[minute]]
    assert hc.sightings("A logon at 2031-03-04 10:12 reached all five hosts.", e, HOSTS,
                        case_dir=str(case))["sighted"] == {"corp-dc01"}
    assert hc.sightings("A logon of jane.doe at 2031-03-04 10:12 reached all five hosts.", e, HOSTS,
                        case_dir=str(case))["sighted"] == {h.lower() for h in HOSTS}
    read = _grep(log, [_row(h, "payload.ps1") for h in HOSTS], pattern="copy", name="payload.ps1")
    e = [log.index().by_call_id[read]]
    assert hc.sightings("payload.ps1 was copied to all five hosts.", e, HOSTS,
                        case_dir=str(case))["sighted"] == {"corp-dc01"}


def test_more_hosts_than_labels_one_label_and_a_blind_instrument_are_not_judged(tmp_path):
    case = _make_case(tmp_path / "a")
    log = _log_for(case)
    dc = _grep(log, [_row("CORP-DC01")])
    assert _record(log, "evil.exe ran on 40 workstations.", [dc])["success"] is True
    one = _make_case(tmp_path / "b", ["CORP-DC01"])
    log = _log_for(one)
    assert _record(log, ALL_FIVE, [_grep(log, [_row("CORP-DC01")])])["success"] is True
    blind = _make_case(tmp_path / "c")
    log = _log_for(blind)
    (blind / "evidence" / "loose").mkdir()
    outside = _grep(log, [_row("CORP-DC01")], where="loose")
    assert _record(log, ALL_FIVE, [outside])["success"] is True


@pytest.mark.parametrize("index", ["0", "1"])
def test_an_extracted_copy_is_judged_only_where_the_contents_index_places_it(tmp_path, monkeypatch, index):
    from core import contents_index as ci
    from core import provenance
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", index)
    case = _make_case(tmp_path)
    log = _log_for(case)
    _reads(log, HOSTS[1:])                      # other hosts' direct reads: the instrument sees
    rel = "analysis/extracted/CORP-DC01/sec.csv"
    (case / rel).parent.mkdir(parents=True)
    (case / rel).write_text("x")
    if index == "1":
        image = "evidence/dc01/disk.raw"
        con = ci._connect(case, create=True)
        ci._insert_entries(con, "CORP-DC01", image, [{"path": "Windows/sec.csv", "name": "sec.csv",
                                                      "inode": "5-128-1", "volume": 2048}], "image")
        ci._meta_set(con, f"image:{image}", {"listed": 1, "complete": 1, "host": "CORP-DC01", "volumes": [2048]})
        con.commit()
        entry_id = con.execute("SELECT id FROM entries").fetchone()[0]
        con.close()
        ci.record_copy(case, str(case / rel), entry_id, 1, 1)
    copy = _grep(log, [_row("CORP-DC01")], path=rel)
    provenance.reset_cache()
    placed = cs._read_paths(log.index().by_call_id[copy], str(case))[1]
    assert placed == (frozenset({"corp-dc01"}) if index == "1" else frozenset())
    r = _record(log, ALL_FIVE, [copy])
    assert r["success"] is (index == "0"), r.get("error")


def test_the_refusal_is_not_downgraded(case, log):
    dc = _grep(log, [_row("CORP-DC01")])
    for tier in ("LIKELY", "SUSPECTED"):
        r = _record(log, ALL_FIVE, [dc], tier=tier)
        assert r["success"] is False and r["gate"] == "host_count_grounding"
        assert "tier_auto_downgraded_to" not in r


def test_the_counted_hosts_follow_the_call_hosts_write_rule(case):
    def up(**kw):
        return G.upsert_claim_from_finding(case, statement=ALL_FIVE, confidence="LIKELY", finding_call_id=77,
                                           input_call_ids=[1], **kw)
    cid = up(counted_hosts=["CORP-WS04", "CORP-WS05"])["claim_id"]
    up()                                          # a demotion passes none: kept
    assert G.load_graph(case)["nodes"][cid]["counted_hosts"] == ["CORP-WS04", "CORP-WS05"]
    up(counted_hosts=[])                          # a re-record that judged no count: dropped
    assert "counted_hosts" not in G.load_graph(case)["nodes"][cid]


def test_a_re_record_without_the_count_drops_the_counted_hosts(case, log):
    reads = _reads(log)
    first = _record(log, ALL_FIVE, reads)
    assert _node(case, first)["counted_hosts"]
    from tools.misc import record_finding
    with patch("core.execution_log.log", log):
        second = record_finding("evil.exe ran on CORP-DC01.", "SUSPECTED", "evtx", host="CORP-DC01",
                                linked_call_id=reads[0], input_call_ids=[reads[0]],
                                supersedes=first["claim_id"])
    assert second["success"] is True, second.get("error")
    assert "counted_hosts" not in _node(case, second)


def test_the_host_report_holds_a_claim_by_its_counted_hosts():
    node = {"id": "C0001", "kind": "claim", "status": "new", "host": "", "counted_hosts": ["CORP-WS04"]}
    graph = {"nodes": {"C0001": node}}
    assert G.node_in_report_scope(node, "host", "CORP-WS04", graph, HOSTS)
    assert not G.node_in_report_scope(node, "host", "CORP-WS05", graph, HOSTS)
    assert G.sighted_hosts({"host": "CORP-WS05", "counted_hosts": ["CORP-WS04"]}, HOSTS) == {"corp-ws04"}


# 3 -- the refusal text

def test_long_host_lists_are_bounded_so_the_remedy_stays_in_the_first_400_characters():
    labels = [f"CORP-WORKSTATION-{i:03d}" for i in range(15)]
    assert all(len(h) == 20 for h in labels)
    sentence = ("x" * 80 + " ran on all 15 hosts here")[:100]
    ctx = SimpleNamespace(confidence="LIKELY")
    for door, remedy in ((False, "Cite in input_call_ids"), (True, "Add to basis_ids")):
        r = hc._refusal(ctx, sentence, sentence, 15, labels[:6], [], missing=labels[6:], short=9, total=True,
                        cands=[], door=door)
        assert remedy in r["error"][:400] and "and 3 more" in r["error"]
        # as a second gate record_finding keeps error[:400]; the door joins it whole
        assert remedy in (r["error"])[:400]
        # the count met, listed hosts unsighted: the head names two of them
        met = hc._refusal(ctx, sentence, sentence, 2, labels[:2], [], missing=labels[2:], short=0, total=False,
                          cands=[], door=door)
        assert remedy in met["error"][:400] and "and 11 more, which" in met["error"]
    none = hc._refusal(ctx, ALL_FIVE, ALL_FIVE, 5, [], [], missing=[], short=5, total=False, cands=[], door=False)
    assert "sight none of the counted hosts" in none["error"] and ": ." not in none["error"]
    assert "5 more counted hosts not sighted." in none["error"] and "Not sighted" not in none["error"]


def test_the_remedy_names_uncited_calls_that_show_the_term_on_a_missing_host(case, log):
    dc = _grep(log, [_row("CORP-DC01")])
    ws4 = _grep(log, [_row("CORP-WS04")], where="ws04")
    _grep(log, [_row("CORP-WS05", "notepad.exe")], where="ws05", pattern="notepad")     # bare read: no term
    r = _record(log, ALL_FIVE, [dc])
    assert f"CORP-WS04: call {ws4}" in r["error"] and "CORP-WS05: call" not in r["error"]
    # a sentence with no binding term gets no candidates
    r = _record(log, "Encryption ran on all five hosts.", [dc])
    assert r["success"] is False and "Uncited calls" not in r["error"]


def test_the_number_words_sit_inside_both_number_regexes():
    from core.answer_synthesis import _NUMBER_WORD_RE
    from core.answer_values import _NUMBER_RE, NUMBER_WORDS
    for word in NUMBER_WORDS:
        assert _NUMBER_RE.fullmatch(word) and _NUMBER_WORD_RE.fullmatch(word)
    assert NUMBER_WORDS["null"] == 0 and NUMBER_WORDS["zwölf"] == 12
    assert not _NUMBER_RE.search("1234567") and _NUMBER_WORD_RE.fullmatch("1234567")
    assert not _NUMBER_RE.fullmatch("no") and _NUMBER_WORD_RE.fullmatch("no")
    for word in ("keine", "null"):
        assert _NUMBER_RE.fullmatch(word) and _NUMBER_WORD_RE.fullmatch(word)


def test_the_refused_finding_stays_on_the_open_work_line():
    from core.work_order import _grounding_gate
    assert _grounding_gate("host_count_grounding")


# 4 -- the conclusion door

@pytest.fixture
def door(case, log, monkeypatch):
    monkeypatch.setattr("core.execution_log.log", log)
    return case, log


def _claim(case, statement, cid, host="", stamp=None):
    hosts = {str(cid): [stamp]} if stamp else None
    r = G.upsert_claim_from_finding(case, statement=statement, confidence="LIKELY", host=host,
                                    finding_call_id=cid + 100_000, linked_call_id=cid, input_call_ids=[cid],
                                    analyst_call_ids=[cid], call_hosts=hosts, fresh=True)
    return r["claim_id"]


def _promote(case, **kw):
    from tools.claim_tools import promote_conclusion
    fn = getattr(promote_conclusion, "fn", promote_conclusion)
    return fn(case_dir=str(case), **kw)


def test_one_basis_counting_five_hosts_is_refused_and_five_bases_pass(door):
    case, log = door
    reads = _reads(log)
    ids = [_claim(case, f"evil.exe ran on {h}.", c, host=h, stamp=h) for h, c in zip(HOSTS, reads)]
    stmt = "The intruder ran evil.exe on all five hosts."
    r = _promote(case, basis_ids=ids[0], statement=stmt)
    assert r["success"] is False and "host_count_grounding" in (r.get("gates") or [r["gate"]])
    assert "Add to basis_ids" in r["error"] and ids[1] in r["error"]           # a candidate claim
    ok = _promote(case, basis_ids=",".join(ids), statement=stmt)
    assert ok["success"] is True, ok.get("error")
    # a conclusion on that conclusion counts its bases' hosts
    again = _promote(case, basis_ids=ok["node_id"], statement="evil.exe reached all five hosts of the case.")
    assert again["success"] is True, again.get("error")


def test_five_claims_under_five_labels_citing_one_dc_read_are_refused(door):
    case, log = door
    dc = _grep(log, [_row("CORP-DC01", "logon")], pattern="logon")
    ids = [_claim(case, f"evil.exe ran on {h}.", dc, host=h, stamp="CORP-DC01") for h in HOSTS]
    r = _promote(case, basis_ids=",".join(ids), statement="The intruder ran evil.exe on all five hosts.")
    assert r["success"] is False and "host_count_grounding" in (r.get("gates") or [r["gate"]])


def test_a_superseded_basis_leaves_the_conclusion_with_four_hosts(door):
    case, log = door
    reads = _reads(log)
    ids = [_claim(case, f"evil.exe ran on {h}.", c, stamp=h) for h, c in zip(HOSTS, reads)]
    ok = _promote(case, basis_ids=",".join(ids), statement="The intruder ran evil.exe on all five hosts.")
    assert ok["success"] is True, ok.get("error")
    assert "counted_hosts" not in G.load_graph(case)["nodes"][ok["node_id"]]
    G.supersede(case, ids[4], ids[0], reason="test")
    graph = G.load_graph(case)
    assert G.belief_hosts(graph["nodes"][ok["node_id"]], graph, HOSTS) == {h.lower() for h in HOSTS[:4]}


def test_a_withdrawn_basis_of_a_basis_sights_nothing_at_the_door(door):
    case, log = door
    reads = _reads(log)
    ids = [_claim(case, f"evil.exe ran on {h}.", c, stamp=h) for h, c in zip(HOSTS, reads)]
    ok = _promote(case, basis_ids=",".join(ids), statement="The intruder ran evil.exe on all five hosts.")
    assert ok["success"] is True, ok.get("error")
    graph = G.load_graph(case)
    graph["nodes"][ids[4]]["status"] = "withdrawn"
    G.save_graph(case, graph)
    r = _promote(case, basis_ids=ok["node_id"], statement="evil.exe reached all five hosts of the case.")
    assert r["success"] is False and "host_count_grounding" in (r.get("gates") or [r["gate"]])


def test_an_absence_sentence_meets_the_scope_rule_only(door):
    case, log = door
    dc = _grep(log, [_row("CORP-DC01")])
    cid = _claim(case, "evil.exe ran on CORP-DC01.", dc, stamp="CORP-DC01")
    r = _promote(case, basis_ids=cid, statement="None of the five hosts shows a ransom note.")
    assert r["success"] is False
    assert "host_count_grounding" not in (r.get("gates") or [r["gate"]])

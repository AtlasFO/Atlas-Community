"""What the curated timeline keeps and how it folds it
(plugins.timeline_builder.curate, aggregate), the labels and fields the
mappers give an event, and the seed's share between a table's source groups.

Every fixture is written here from scratch: hosts CORP-WS01 / CORP-DC01,
account jane.doe, address 203.0.113.7, dates in 2031."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from plugins.timeline_builder import seed as S
from plugins.timeline_builder.aggregate import aggregate_storms, is_summary_title
from plugins.timeline_builder.builder import TimelineBuilder
from plugins.timeline_builder.collapse import collapse_event_chains, is_critical
from plugins.timeline_builder.config import TimelineConfig
from plugins.timeline_builder.curate import Principals, curate_relevant_events, focus_sets_from_claims, score_event
from plugins.timeline_builder.mapper.forensic import MapContext, map_record
from plugins.timeline_builder.mapper.readers import EvtxCsvReader, source_group
from plugins.timeline_builder.models import NormalizedTimelineEvent
from plugins.timeline_builder.taxonomy import (
    CORROBORATIVE_EVENT_TYPES,
    VOLUME_EVENT_TYPES,
    EvidenceClass,
    classify_event,
)

HEADER = ["TimeCreated", "EventId", "Channel", "Computer", "MapDescription", "UserName", "RemoteHost",
          "PayloadData1", "PayloadData2", "PayloadData3"]
SID = " (S-1-5-21-1111111111-2222222222-3333333333-1105)"
START = "2031-03-10T08:00:00"


def _row(time, eid, target="", user="-\\-", remote="", channel="Security", host="CORP-WS01", p2="", p3="",
         desc=""):
    return dict(zip(HEADER, [time, str(eid), channel, host, desc, user, remote,
                             f"Target: {target}" if target else "", p2, p3]))


def _event(row, place=1, table="analysis/sec_evtx.csv", **facts) -> NormalizedTimelineEvent:
    ev = map_record(EvtxCsvReader.record(row, place, table), MapContext(original_tool="timeline_seed"),
                    TimelineConfig())
    ev.facts = {**ev.facts, "table": table, "row": place, "group": source_group(row, "windows_event"), **facts}
    return ev


def _at(seconds: int, day: str = "2031-03-10", hour: int = 9) -> str:
    return f"{day} {hour + seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


def _curated(events, **kw):
    """The order finalize runs: rows a call returned go around the chain
    collapse, then score, promotion and fold."""
    pinned = [e for e in events if e.facts.get("pinned")]
    rest, _ = collapse_event_chains([e for e in events if not e.facts.get("pinned")],
                                    bulk_types=kw.get("bulk_types"))
    kw.setdefault("asserted_classes", set())
    return curate_relevant_events(sorted(rest + pinned, key=lambda e: (e.timestamp, e.host, e.event_type)), **kw)


def _summaries(rows):
    return [e for e in rows if e.facts.get("aggregated")]


# -- the fold --------------------------------------------------------------

def test_a_claimed_accounts_bookkeeping_folds_and_what_matters_stays_whole():
    """2,000 logon, privilege and logoff records, most of them the claimed
    account's own: they hold its name, and they are reduced all the same
    (the chain collapse takes a steady run, the fold what it leaves). The
    three events that are acts (an account created, a service, a task) and
    the five rows a call returned stay rows of their own, no row is there
    without a claim value, and the counts account for every record."""
    events, place = [], 0
    for i in range(600):
        for eid, kw in ((4624, {"target": "CORP\\jane.doe", "p2": "LogonType 3"}),
                        (4672, {"user": "CORP\\jane.doe" + SID}), (4634, {"target": "CORP\\jane.doe"})):
            place += 1
            events.append(_event(_row(_at(i * 40 + eid % 7), eid, **kw), place))
    for i in range(200):
        place += 1
        events.append(_event(_row(_at(i * 90), 4624, target="NT AUTHORITY\\SYSTEM", p2="LogonType 5"), place))
    acts = [(4720, "A user account was created", "Target: CORP\\svc-backup"),
            (7045, "A service was installed", "Name: UpdaterSvc"), (4698, "Scheduled task created", "Task: \\Upd")]
    for n, (eid, desc, payload) in enumerate(acts):
        place += 1
        row = _row(_at(3600 + n), eid, user="CORP\\jane.doe" + SID, desc=desc)
        row["PayloadData2"] = payload
        events.append(_event(row, place))
    for i in range(5):
        place += 1
        events.append(_event(_row(_at(7200 + i), 4624, target="CORP\\jane.doe", p2="LogonType 10"), place,
                             pinned=True, calls=[7]))
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, focus_principals={"account:CORP\\jane.doe"})
    chains = [e for e in kept if e.event_type == "event_chain_summary"]
    whole = [e for e in kept if not e.facts.get("aggregated") and e not in chains]
    assert {e.facts["event_id"] for e in whole} >= {4720, 7045, 4698}
    assert sum(1 for e in whole if e.facts.get("pinned")) == 5
    assert len(kept) <= 30
    # No row of the timeline is there without a claim value: the SYSTEM
    # logons hold none and no window keeps them.
    held = Principals({"account:CORP\\jane.doe"}).held
    assert sum(1 for e in whole if not held(e)) == 0
    assert not any("SYSTEM" in e.description for e in kept)
    assert len(whole) + sum(e.facts["omitted"] for e in chains) \
        + sum(e.facts["aggregated_count"] for e in _summaries(kept)) == 1800 + 3 + 5


def test_a_summary_names_an_outside_address_with_its_count_and_one_act_stays_whole():
    events = [_event(_row(_at(i * 20), 4624, target="CORP\\jane.doe", remote="CORP-DC01 (10.0.0.5)"), i + 1)
              for i in range(1970)]
    events += [_event(_row(_at(i * 61 + 7), 4624, target="CORP\\jane.doe", remote="- (203.0.113.7)"), 3000 + i)
               for i in range(30)]
    events.append(_event(_row(_at(5000), 4720, user="CORP\\jane.doe" + SID, desc="A user account was created"), 5000))
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, focus_principals={"account:CORP\\jane.doe"})
    text = " ".join(e.description for e in _summaries(kept))
    assert "203.0.113.7 (30)" in text and "Claim values: account:jane.doe." in text
    # (Outside addresses are listed before the site's own.)
    listed = next(e.description for e in _summaries(kept) if "203.0.113.7" in e.description)
    assert listed.index("203.0.113.7") < listed.index("10.0.0.5")
    assert [e.facts["event_id"] for e in kept if not e.facts.get("aggregated")
            and e.event_type != "event_chain_summary"] == [4720]
    assert sum(e.facts["aggregated_count"] for e in _summaries(kept)) == 2000 and len(kept) <= 6


def test_three_thousand_addresses_give_a_few_rows_not_one_each():
    """No address is part of a fold key: a host scanned from 3,000 outside
    addresses gives summaries that list them, never a row per address."""
    events = [_event(_row(_at(i * 9), 4625, target=f"CORP\\user{i % 50}",
                          remote=f"- (203.0.{113 + i // 250}.{i % 250 + 1})"), i + 1) for i in range(3000)]
    kept, _ = _curated(events)
    assert len(kept) <= 5 and sum(e.facts["aggregated_count"] for e in kept) == 3000
    assert "more" in kept[0].description and "203.0.113.1 (1)" in kept[0].description


def test_a_group_of_twenty_gives_two_summaries_and_no_loose_row():
    events = [_event(_row(_at(i * 60), 4625, target=f"CORP\\user{i}"), i + 1) for i in range(20)]
    out, stats = aggregate_storms(events, min_group_size=8)
    assert [e.facts.get("aggregated_count") for e in out] == [10, 10]
    assert stats["storms_aggregated"] == 1 and stats["events_collapsed"] == 18


def test_a_summary_carries_no_members_reference_and_a_chain_summary_passes_unchanged(tmp_path):
    from plugins.timeline_builder.export import write_master_timeline
    events = [_event(_row(_at(i * 60), 4625, target="CORP\\jane.doe"), i + 1) for i in range(9)]
    chain = NormalizedTimelineEvent(
        timestamp=_at(9000), host="CORP-WS01", user="", event_type="event_chain_summary",
        title="~40 more events in this eventchain", description="Collapsed 40 similar rows",
        source_artifact="Timeline Builder (collapsed chain)", source_identifier="chain:x", facts={"omitted": 40})
    out, _ = aggregate_storms([*events, chain], min_group_size=8)
    assert chain in out and len(out) == 2
    summary = next(e for e in out if e is not chain)
    assert summary.record_ref == "" and summary.evidence_reference == ""
    assert not {"line", "fields", "row", "table"} & set(summary.facts)
    assert "Sample refs: analysis/sec_evtx.csv:1:4625" in summary.description
    write_master_timeline(out, tmp_path / "t.tsv")
    with open(tmp_path / "t.tsv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
    assert [(r["Line"], r["RecordRef"]) for r in rows if is_summary_title(r["Event"])] == [("", ""), ("", "")]


def test_a_summary_of_acts_names_what_tells_them_apart():
    """Nine services installed on one host and day, none claimed: one
    summary, and it names all nine (the first field in which they differ)."""
    events = []
    for i in range(9):
        row = _row(_at(i * 60), 7045, channel="System", desc="A service was installed")
        row["PayloadData1"] = f"Name: Svc{i}"
        events.append(_event(row, i + 1))
    out, _ = aggregate_storms(events, min_group_size=8)
    assert len(out) == 1 and all(f"Name: Svc{i}" in out[0].description for i in range(9))
    assert "persistence_service" not in VOLUME_EVENT_TYPES


# -- principals ------------------------------------------------------------

def _claims(tmp_path: Path, nodes: dict) -> Path:
    (tmp_path / ".atlas").mkdir(exist_ok=True)
    (tmp_path / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
    return tmp_path


def test_a_locator_naming_its_log_or_a_guid_adds_no_principal(tmp_path):
    case = _claims(tmp_path, {"C0001": {
        "kind": "claim", "status": "new", "host": "CORP-WS01", "statement": "A logon happened on CORP-WS01.",
        "evidence": [{"artifact": "Security.evtx", "locator": "Security.evtx EventRecordID 4711 PayloadData1 "
                      "RemoteHost C:\\Windows\\System32\\winevt {4B1A7C2D-1111-2222-3333-444455556666}"}]}})
    hosts, principals = focus_sets_from_claims(case)
    assert hosts == {"CORP-WS01"} and principals == set()
    events = [_event({**_row(_at(i), 4624, target="CORP\\jane.doe"), "SourceFile": "C:\\evidence\\Security.evtx"},
                     i + 1) for i in range(3)]
    assert "Source file: Security.evtx" in events[0].description
    held = Principals(principals).held
    assert not any(held(e) for e in events)


def test_an_account_meets_its_other_spelling_by_key_and_no_longer_name():
    held = Principals({"account:corp/jane.doe"}).held
    assert held(_event(_row(_at(1), 4624, target="CORP\\jane.doe"))) == {"account:jane.doe"}
    assert held(_event(_row(_at(1), 4672, user="CORP\\jane.doe" + SID))) == {"account:jane.doe"}
    assert not held(_event(_row(_at(1), 4624, target="CORP\\jane.doe1")))
    # A column name the mapper writes into the description is no value.
    assert not Principals({"account:RemoteHost", "account:PayloadData1"}).held(
        _event(_row(_at(1), 4624, target="CORP\\other", remote="CORP-DC01 (10.0.0.5)")))


def test_an_event_without_fields_is_asked_by_its_text_whichever_spelling_was_read_first():
    """A summary row has no fields: its text is asked by the key, so two
    spellings of one account give one answer in either order."""
    chain = NormalizedTimelineEvent(
        timestamp=_at(1), host="CORP-WS01", user="", event_type="event_chain_summary",
        title="~40 more events in this eventchain", description="Collapsed 40 similar events on CORP-WS01 as "
        "CORP\\jane.doe (source/peer 203.0.113.7)", source_artifact="Timeline Builder (collapsed chain)",
        source_identifier="chain:x")
    spellings = ["account:corp/jane.doe", "account:CORP\\jane.doe", "account:jane.doe"]
    for values in (spellings, spellings[::-1]):
        assert Principals(values).held(chain) == {"account:jane.doe"}
    assert Principals(["ip:203.0.113.7"]).held(chain) == {"ip:203.0.113.7"}
    assert not Principals(["account:jane.doe1", "ip:203.0.113.70"]).held(chain)


def test_a_path_indicator_meets_its_own_path_and_not_its_file_name_elsewhere():
    held = Principals({"path:C:\\Users\\Public\\svchost.exe"}).held

    def proc(image):
        row = _row(_at(1), 1, channel="Microsoft-Windows-Sysmon/Operational", desc="Process creation")
        row["PayloadData1"] = f"Image: {image}"
        return _event(row)
    assert held(proc(".\\Users\\Public\\svchost.exe")) and held(proc("C:\\Users\\Public\\svchost.exe"))
    assert not held(proc("C:\\Windows\\System32\\svchost.exe"))
    # A file indicator is the bare name and meets both.
    assert Principals({"file:svchost.exe"}).held(proc("C:\\Windows\\System32\\svchost.exe"))


def test_a_withdrawn_claim_names_no_principal(tmp_path):
    rows = [{"type": "account", "value": "CORP\\jane.doe", "side": "attacker"}]
    case = _claims(tmp_path, {
        "C0001": {"kind": "claim", "status": "withdrawn", "host": "CORP-DC01", "statement": "x", "indicators": rows},
        "C0002": {"kind": "claim", "status": "superseded", "host": "CORP-DC01", "statement": "x", "indicators": rows},
        "C0003": {"kind": "claim", "status": "updated", "host": "CORP-WS01", "statement": "y",
                  "indicators": [{"type": "ip", "value": "203.0.113.7", "side": "attacker"}]}})
    assert focus_sets_from_claims(case) == ({"CORP-WS01"}, {"ip:203.0.113.7"})


def test_an_identity_of_the_operating_system_is_no_principal(tmp_path):
    """A claim's text says a service ran as SYSTEM, and its typed rows
    name SYSTEM by name, by authority and by SID: none is a principal, so
    the SYSTEM logons of hosts no claim names, before any start, are not
    kept. The issued account the same claim names still is."""
    from core.indicators import account_is_os_identity
    for value in ("NT AUTHORITY\\SYSTEM", "authority/system", "authority/local", "SYSTEM", "Local Service",
                  "NT-AUTORIT\u00c4T\\SYSTEM", "Window Manager\\DWM-2", "manager/dwm-2", "Font Driver Host\\UMFD-0",
                  "ANONYMOUS LOGON", "S-1-5-18", "NT AUTHORITY\\SYSTEM (S-1-5-18)", "S-1-5-90-0-1",
                  "LocalSystem", "Local System", "LocalService", "NetworkService", ".\\LocalSystem"):
        assert account_is_os_identity(value), value
    for value in ("CORP\\jane.doe", "jane.doe", "CORP\\jane.doe (S-1-5-21-1111111111-2222222222-3333333333-1105)",
                  "S-1-5-21-1111111111-2222222222-3333333333-500", "MANAGER\\jane.doe", "HOST\\jane.doe",
                  "CORP\\system (S-1-5-21-1111111111-2222222222-3333333333-1105)", "svc-system", "systemd",
                  "NT SERVICE\\MSSQLSERVER", "NT SERVICE\\examplesvc S-1-5-80-1-2",
                  "IIS APPPOOL\\examplepool (S-1-5-82-1-2)", "S-1-5-83-1-2-3", "S-1-5-87-1-2",
                  "localsystems", "system service", ""):
        assert not account_is_os_identity(value), value
    case = _claims(tmp_path, {"C0001": {
        "kind": "claim", "status": "new", "host": "CORP-WS01",
        "statement": "The service ran as NT AUTHORITY\\SYSTEM, a task as NT AUTHORITY\\LOCAL SERVICE; Window "
                     "Manager\\DWM-1 logged on; CORP\\jane.doe installed it.",
        "indicators": [{"type": "account", "value": "SYSTEM", "side": "attacker"},
                       {"type": "account", "value": "NT AUTHORITY\\NETWORK SERVICE", "side": "attacker"},
                       {"type": "account", "value": "S-1-5-18", "side": "attacker"},
                       {"type": "account", "value": "LocalSystem", "side": "attacker"}]}})
    hosts, stated = focus_sets_from_claims(case)
    assert "account:authority/system" in stated and "account:LocalSystem" in stated
    assert Principals(stated).labels() == ["account:jane.doe"]
    events, place = [], 0
    for host in ("CORP-WS02", "CORP-WS03", "CORP-SRV01"):
        for day in range(10):
            for i in range(5):
                for eid in (4624, 4672):
                    place += 1
                    events.append(_event(_row(f"2031-02-{10 + day:02d} 09:{i:02d}:00", eid,
                                              target="NT AUTHORITY\\SYSTEM", host=host), place))
            # a service installed under the system's account, as the service's account field spells it
            place += 1
            install = _event(_row(f"2031-02-{10 + day:02d} 09:30:00", 7045, channel="System", host=host,
                                  p2=f"Name: svc{place}", p3="Account: LocalSystem"), place)
            install.facts["fields"] = {**install.facts.get("fields", {}), "AccountName": "LocalSystem"}
            events.append(install)
    own = [_event(_row(f"2031-02-{10 + day:02d} 10:00:00", 4624, target="CORP\\jane.doe", host="CORP-WS02"),
                  9000 + day) for day in range(3)]
    kept, _ = _curated(events + own, focus_hosts=hosts, focus_principals=stated,
                       host_starts={"CORP-WS01": START})
    assert sorted(kept, key=id) == sorted(own, key=id)


def test_a_bare_account_name_is_read_in_an_account_column_only():
    """A claimed account called like a common word: a cell that is just
    that word names the account in a column of accounts and nothing in a
    task, provider or product column; written with its domain it is the
    account in any cell."""
    held = Principals({"account:update"}).held

    def ev(**fields):
        return NormalizedTimelineEvent(
            timestamp=_at(1), host="CORP-WS01", user="", event_type="windows_event", title="x", description="x",
            source_artifact="x", source_identifier="EID-1", facts={"fields": fields})
    assert held(ev(TargetUserName="update")) == {"account:update"}
    assert held(ev(TaskName="Update", RunAs="CORP\\update")) == {"account:update"}
    assert not held(ev(TaskName="Update")) and not held(ev(Provider="update", ProductName="Update"))
    assert held(_event(_row(_at(1), 4624, user="update"))) == {"account:update"}


# -- labels ----------------------------------------------------------------

def test_sysmon_ids_are_named_as_the_vendor_names_them():
    sysmon = "Microsoft-Windows-Sysmon/Operational"
    by_id = {eid: _event(_row(_at(eid), eid, channel=sysmon, desc=f"map text {eid}")) for eid in (1, 3, 11, 13, 22, 255)}
    assert [by_id[e].event_type for e in (1, 3, 11, 13, 22, 255)] == [
        "process_execution", "network_connection", "file_created", "registry_change", "dns_query", "windows_event"]
    assert by_id[255].title == "map text 255"
    reg = by_id[13]
    assert not is_critical(reg) and reg.event_type in VOLUME_EVENT_TYPES
    assert classify_event(reg.event_type, source_identifier=reg.source_identifier,
                          source_artifact=reg.source_artifact, title=reg.title)[0] != EvidenceClass.PERSISTENCE
    created = by_id[11]
    assert classify_event(created.event_type, source_identifier=created.source_identifier,
                          source_artifact=created.source_artifact, title=created.title)[1] != "sysmon_1"
    one = by_id[1]
    assert classify_event(one.event_type, source_identifier=one.source_identifier,
                          source_artifact=one.source_artifact, title=one.title)[1] == "sysmon_1"
    # Twenty registry writes of one process collapse like any chain.
    writes = [_event(_row(_at(i), 13, channel=sysmon), i + 1) for i in range(20)]
    assert len(collapse_event_chains(writes)[0]) < 20


def test_security_ids_carry_microsofts_meaning():
    types = {eid: _event(_row(_at(1), eid)).event_type for eid in (4634, 4648, 4672, 4720)}
    assert types == {4634: "user_logoff", 4648: "explicit_credential_logon", 4672: "special_privileges",
                     4720: "windows_event"}
    assert not is_critical(_event(_row(_at(1), 4672)))


def test_volume_types_are_never_corroborative_and_need_a_value_before_the_start():
    assert not VOLUME_EVENT_TYPES & CORROBORATIVE_EVENT_TYPES
    assert {"network_connection", "registry_change", "image_loaded", "dns_query", "windows_event",
            "special_privileges", "user_logoff"} <= VOLUME_EVENT_TYPES
    conns = [_event(_row(f"2031-03-10 07:{i:02d}:00", 3, channel="Microsoft-Windows-Sysmon/Operational",
                         remote="10.0.0.9"), i + 1) for i in range(50)]
    assert score_event(conns[0], host_hit=True, principal_hit=False, asserted={EvidenceClass.NETWORK},
                       focus=True, in_window=False) == 0
    # Fifty connections on a claimed host before its start, the class
    # asserted: only the coverage samples of the class reach the timeline.
    kept, stats = curate_relevant_events(conns, focus_hosts={"CORP-WS01"}, asserted_classes={EvidenceClass.NETWORK},
                                         host_starts={"CORP-WS01": START}, aggregate=False)
    assert len(kept) == stats["coverage_promoted"] == 3


# -- fields ----------------------------------------------------------------

def test_an_event_carries_its_fields_and_twin_records_differ_in_their_description():
    a = _event(_row(_at(1), 4624, target="CORP\\jane.doe", p2="LogonType 3", p3="LogonId: 0x1A2B"))
    b = _event(_row(_at(1), 4624, target="CORP\\jane.doe", p2="LogonType 3", p3="LogonId: 0x3C4D"))
    assert a.facts["fields"]["PayloadData3"] == "LogonId: 0x1A2B" and a.user == "CORP\\jane.doe"
    assert a.description != b.description and "PayloadData3: LogonId: 0x3C4D" in b.description
    long = _event(_row(_at(1), 4688, p2="x" * 900))
    assert len(long.facts["fields"]["PayloadData2"]) == 300


def test_an_empty_include_list_admits_and_a_case_list_still_filters(tmp_path):
    cfg = TimelineConfig.load(tmp_path)
    assert cfg.include_eids == frozenset() and cfg.include_event_types == frozenset() and not cfg.mft_extensions
    assert cfg.passes_filter("windows_event", 4720) and not cfg.passes_filter("windows_event", 0)
    (tmp_path / "timeline_config.yaml").write_text("include_event_types: [successful_logon]\n", encoding="utf-8")
    narrowed = TimelineConfig.load(tmp_path)
    assert narrowed.passes_filter("successful_logon", 4624) and not narrowed.passes_filter("user_logoff", 4634)


# -- the window: what is new on a host and what is routine ------------------

def _firsts(**groups):
    """{group: (first time, rows)} of CORP-WS01's Security channel."""
    return {("corp-ws01", g.split("|")[0], g): [S._secs(first), rows] for g, (first, rows) in groups.items()}


def test_routine_volume_is_one_row_and_a_first_seen_act_stays_whole():
    events = [_event(_row(_at(i * 30), 4624, target="NT AUTHORITY\\SYSTEM", remote="- (203.0.113.7)" if i < 3 else ""),
                     i + 1) for i in range(400)]
    events += [_event(_row(_at(i * 45), 4634, target="NT AUTHORITY\\SYSTEM"), 1000 + i) for i in range(300)]
    events.append(_event(_row(_at(5000), 4720, desc="A user account was created"), 2000))
    events.append(_event(_row(_at(5100), 7045, channel="System", desc="A service was installed"), 2001))
    firsts = {**_firsts(**{"Security|4624": ("2031-01-02 00:00:00", 9000), "Security|4634": ("2031-01-02 00:00:00", 9000),
                           "Security|4720": ("2031-03-10 10:23:20", 1)}),
              ("corp-ws01", "System", "System|7045"): [S._secs("2031-03-10 10:25:00"), 1],
              ("corp-ws01", "System", "System|6005"): [S._secs("2031-01-02 00:00:00"), 40]}
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, host_starts={"CORP-WS01": START}, group_firsts=firsts)
    whole = [e for e in kept if not e.facts.get("aggregated")]
    assert sorted(e.facts["event_id"] for e in whole) == [4720, 7045]
    routine = [e for e in kept if e.facts.get("routine")]
    assert sorted((e.event_type, e.facts["aggregated_count"]) for e in routine) == [
        ("successful_logon", 400), ("user_logoff", 300)]
    logons = next(e for e in routine if e.event_type == "successful_logon")
    assert "Security|4624 User logged on (400)" in logons.description and "203.0.113.7 (3)" in logons.description
    assert "2031-03-10 (400)" in logons.description and len(kept) == 4
    # The basis the row states is the one that held: the kinds show before the start.
    assert logons.facts["routine"] == "before" and logons.title == "Routine: 400\u00d7 User logged on"
    assert ", of kinds this host's records show before the incident began. Per day:" in logons.description
    assert "or more rows" not in logons.description


def test_a_collapsed_chains_count_stays_beside_its_rows_or_goes_into_their_summary():
    """Twelve account creations in a minute, first seen after the start:
    the chain collapse keeps four and counts eight. The count is shown
    beside the four, although it holds no claim value; when a fold takes
    the chain's rows, the fold's count is the whole chain and the chain's
    own count row is gone."""
    events = [_event(_row(_at(i * 5), 4720, user="CORP\\admin" + SID, desc="A user account was created"), i + 1)
              for i in range(12)]
    firsts = _firsts(**{"Security|4720": ("2031-03-10 09:00:00", 12), "Security|4624": ("2031-01-02 00:00:00", 900)})
    kw = {"focus_hosts": {"CORP-WS01"}, "host_starts": {"CORP-WS01": START}, "group_firsts": firsts}
    kept, _ = _curated(events, **kw)
    assert [e.event_type for e in kept].count("event_chain_summary") == 1 and len(kept) == 5
    assert next(e for e in kept if e.event_type == "event_chain_summary").facts["omitted"] == 8
    more = events + [_event(_row(_at(600 + i * 7200), 4720, user=f"CORP\\other{i}" + SID), 50 + i) for i in range(4)]
    kept, stats = _curated(more, **kw)
    assert [(e.event_type, e.facts.get("aggregated_count")) for e in kept] == [("windows_event", 16)]
    assert stats["aggregate"]["chains_counted"] == 1


def test_thirty_days_of_one_routine_type_are_one_row():
    events = [_event(_row(f"2031-03-{10 + d:02d} 09:{i:02d}:00", 4624, target="NT AUTHORITY\\SYSTEM"), d * 100 + i)
              for d in range(21) for i in range(20)]
    events += [_event(_row(f"2031-04-{1 + d:02d} 09:{i:02d}:00", 4624, target="NT AUTHORITY\\SYSTEM"), 5000 + d * 100 + i)
               for d in range(9) for i in range(20)]
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, host_starts={"CORP-WS01": START},
                       group_firsts=_firsts(**{"Security|4624": ("2031-01-02 00:00:00", 9000)}))
    assert len(kept) == 1 and kept[0].facts["aggregated_count"] == 600
    assert "2031-03-10 (20)" in kept[0].description and "2031-04-09 (20)" in kept[0].description


def test_in_a_log_that_begins_after_the_start_a_large_group_is_routine_and_a_single_act_is_new():
    """A Security log rolled over since the incident began: none of its
    groups shows before the start, so the count decides."""
    events = [_event(_row(_at(i * 30), 4624, target="NT AUTHORITY\\SYSTEM"), i + 1) for i in range(500)]
    events.append(_event(_row(_at(9000), 4720, desc="A user account was created"), 900))
    firsts = _firsts(**{"Security|4624": ("2031-03-10 09:00:00", 500), "Security|4720": ("2031-03-10 11:30:00", 1)})
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, host_starts={"CORP-WS01": START}, group_firsts=firsts)
    assert [(e.facts.get("event_id"), e.facts.get("aggregated_count")) for e in kept] == [(None, 500), (4720, None)]
    # No record before the start was read, and the row does not say one was.
    assert kept[0].facts.get("routine") == "count"
    assert (", of kinds with 8 or more rows in a log that begins after the incident began on this host. Per day:"
            in kept[0].description)
    assert "before the incident began" not in kept[0].description


def test_one_tables_routine_rows_of_two_bases_do_not_share_a_row():
    """One table, one event type, two channels: one reaches back before
    the start, the other begins after it. Each basis has its own row and
    its own text."""
    events = [_event(_row(_at(i * 30), 5158, desc="Bind permitted"), i + 1) for i in range(20)]
    events += [_event(_row(_at(i * 30 + 7), 7036, channel="System", desc="Service state change"), 100 + i)
               for i in range(20)]
    assert {e.event_type for e in events} == {"windows_event"}
    firsts = {**_firsts(**{"Security|5158": ("2031-01-02 00:00:00", 900)}),
              ("corp-ws01", "System", "System|7036"): [S._secs("2031-03-10 09:00:07"), 20]}
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, host_starts={"CORP-WS01": START}, group_firsts=firsts)
    assert sorted((e.facts["routine"], e.title) for e in kept) == [
        ("before", "Routine: 20\u00d7 Bind permitted"), ("count", "Routine: 20\u00d7 Service state change")]


def test_a_summary_names_its_claim_values_its_ipv6_source_and_its_users_with_counts():
    """Forty runs of a claimed file under many accounts, and forty failed
    logons from a claimed IPv6 address: every summary says which claim
    value its rows hold, lists the address, and counts each user."""
    runs = [_event(_row(_at(i * 60), 4688, user=f"CORP\\svc{i % 20:02d}", p2=f"C:\\Users\\Public\\tool.exe -arg {i}",
                        desc="A new process has been created"), i + 1) for i in range(40)]
    kept, _ = _curated(runs, focus_hosts={"CORP-WS01"}, focus_principals={"file:tool.exe"})
    assert len(kept) == 5 and all("Claim values: file:tool.exe." in e.description for e in kept)
    assert all(e.title == "Summary: 8\u00d7 Process executed" for e in kept)
    assert "Users: CORP\\svc00 (1), CORP\\svc01 (1)," in kept[0].description
    logons = [_event(_row(_at(i * 9), 4625, target=f"CORP\\user{i % 4}", remote="- (2001:DB8::5)"), i + 1)
              for i in range(40)]
    kept, _ = _curated(logons, focus_hosts={"CORP-WS01"}, focus_principals={"ip:2001:db8::5"})
    text = " ".join(e.description for e in _summaries(kept))
    assert "Claim values: ip:2001:db8::5." in text and "Addresses: 2001:db8::5 (" in text
    counted = sum(e.facts["aggregated_count"] for e in _summaries(kept)) \
        + sum(1 for e in kept if not e.facts.get("aggregated") and e.event_type != "event_chain_summary") \
        + sum(e.facts["omitted"] for e in kept if e.event_type == "event_chain_summary")
    assert counted == 40
    part = aggregate_storms([_event(_row(_at(i * 61), 4625, target="CORP\\svc01" if i % 4 == 0 else "CORP\\jane.doe"),
                                    i + 1) for i in range(8)])[0]
    assert len(part) == 1 and "Users: CORP\\jane.doe (6), CORP\\svc01 (2)." in part[0].description


def test_a_summary_of_acts_names_what_differs_beyond_the_users_and_addresses_it_lists():
    """Nine services installed by three accounts from one address: the
    summary lists the users and the address, and tells its rows apart by
    the first field that is neither (the services' names)."""
    events = []
    for i in range(9):
        row = _row(_at(i * 400), 7045, channel="System", user=f"CORP\\adm{i % 3}" + SID, remote="- (203.0.113.7)",
                   desc="A service was installed")
        row["PayloadData1"] = f"Name: Svc{i}"
        events.append(_event(row, i + 1))
    summary = aggregate_storms(events)[0]
    assert len(summary) == 1 and "PayloadData1: Name: Svc0, Name: Svc1," in summary[0].description
    assert "UserName:" not in summary[0].description and "RemoteHost:" not in summary[0].description
    assert "Users: CORP\\adm0 (3), CORP\\adm1 (3), CORP\\adm2 (3)." in summary[0].description


def test_a_novel_event_no_map_names_is_titled_by_its_rows_own_title():
    events = [_event(_row(_at(i * 60), 4720, target=f"CORP\\new{i}", desc="A user account was created"), i + 1)
              for i in range(9)]
    firsts = _firsts(**{"Security|4720": ("2031-03-10 09:00:00", 9), "Security|4624": ("2031-01-01 00:00:00", 9)})
    kept, _ = _curated(events, focus_hosts={"CORP-WS01"}, host_starts={"CORP-WS01": START}, group_firsts=firsts)
    assert [e.title for e in kept] == ["Summary: 9\u00d7 A user account was created"]


def test_a_case_files_bulk_list_keeps_the_chain_counts(tmp_path):
    """A case file that names its own bulk types makes the default bulk
    type an actor's chain at the collapse. The curation asks the chain
    key with the same list, so the chain's count is still shown beside
    its rows; with the default list the count would be dropped."""
    (tmp_path / "timeline_config.yaml").write_text("collapse:\n  bulk_event_types: [network_connection]\n",
                                                   encoding="utf-8")
    bulk = TimelineConfig.load(tmp_path).collapse_bulk_event_types
    assert bulk == {"network_connection"}
    events = [NormalizedTimelineEvent(
        timestamp=_at(i * 5), host="CORP-WS01", user="CORP\\jane.doe", event_type="session_activity",
        title="Session opened", description=f"session {i}", source_artifact="sessions.csv",
        source_identifier=f"call_id=7:line={i}", facts={"table": "analysis/sessions.csv", "row": i})
        for i in range(12)]
    kw = {"focus_hosts": {"CORP-WS01"}, "host_starts": {"CORP-WS01": START}}
    kept, _ = _curated(events, bulk_types=bulk, **kw)
    chains = [e for e in kept if e.event_type == "event_chain_summary"]
    assert len(chains) == 1 and chains[0].facts["chain_key"][0] == "fine"
    assert len(kept) - 1 + chains[0].facts["omitted"] == 12


def test_the_curation_and_the_seed_ask_one_start():
    """A log that names its host in full takes the start of the case's
    label, and a host no claim names takes the estate's: the seed's rule,
    asked through the seed's function."""
    window = {"hosts": {"CORP-WS01": [(START, "C0001")]}, "estate": (START, "C0001")}
    full = _event(_row(_at(60), 4720, host="corp-ws01.corp.example"))
    other = _event(_row(_at(60), 4720, host="CORP-DC01"))
    early = _event(_row("2031-03-10 07:00:00", 4720, host="CORP-DC01"))
    kept, _ = curate_relevant_events([full, other, early], focus_hosts={"CORP-WS01"}, asserted_classes=set(),
                                     window=window)
    assert kept == [other, full] or kept == [full, other]
    assert S.window_start(window, "corp-ws01.corp.example") == START == S.window_start(window, "CORP-DC01")


# -- the seed: a table's share between its source groups --------------------

EVTX = ["TimeCreated", "EventId", "Computer", "UserName", "Channel"]


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    for sub in ("analysis", "reports", "exports", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID**: CASE-A\n", encoding="utf-8")
    from core import provenance
    provenance.reset_cache()
    monkeypatch.setattr(S, "case_window", lambda _root: {"hosts": {}, "estate": None})
    return root


def _window(monkeypatch, **starts):
    hosts = {h.replace("_", "-"): [(t, "C0001")] for h, t in starts.items()}
    monkeypatch.setattr(S, "case_window", lambda _root: {
        "hosts": hosts, "estate": min((s[0] for s in hosts.values()), default=None)})


def _table(path: Path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def _bound(case, n, extra=""):
    (case / "timeline_config.yaml").write_text(f"max_store_events: {n}\n{extra}", encoding="utf-8")


def _events(case):
    return TimelineBuilder.for_case(case).all_events()


def _tsv(case):
    with open(case / "reports" / "master_timeline.tsv", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def test_one_account_creation_hours_after_a_dense_first_hour_is_in_the_store_and_the_timeline(case, monkeypatch):
    from plugins.timeline_builder.finalize import finalize_timeline
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    _bound(case, 10000)
    rows = [[f"2031-05-17 08:{i // 1000:02d}:{i % 60:02d}", "4624", "CORP-WS01", "jane.doe", "Security"]
            for i in range(50000)]
    rows.append(["2031-05-17 11:00:00", "4720", "CORP-WS01", "jane.doe", "Security"])
    _table(case / "analysis" / "sec_evtx.csv", EVTX, rows)
    _claims(case, {"C0001": {"kind": "claim", "status": "new", "host": "CORP-WS01", "statement": "x"}})
    finalize_timeline(case_dir=case)
    stored = _events(case)
    assert sum(1 for e in stored if e.facts["event_id"] == 4720) == 1 and len(stored) == 10000
    state = json.loads((case / "reports" / ".timeline_build" / "seeded.json").read_text())
    firsts = state["tables"]["analysis/sec_evtx.csv"]["firsts"]["CORP-WS01"]
    assert firsts["Security|4624"][1] == 50000 and firsts["Security|4720"] == [S._secs("2031-05-17 11:00:00"), 1]
    tsv = _tsv(case)
    assert [r["Event"] for r in tsv if r["Timestamp"] == "2031-05-17 11:00:00"] == ["Windows event 4720"]
    # The log begins at the start: the 9,999 logons kept are its routine, one row.
    assert len(tsv) == 2 and tsv[0]["Event"].startswith("Routine: 9999")


def test_in_a_table_of_two_hosts_a_dense_host_does_not_take_the_other_hosts_part(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00", CORP_DC01="2031-05-17T06:00:00")
    _bound(case, 10000)
    rows = [[f"2031-05-17 08:{i // 400:02d}:{i % 60:02d}", "4624", "CORP-WS01", "jane.doe", "Security"]
            for i in range(20000)]
    rows += [[f"2031-05-17 09:00:{i:02d}", "4624", "CORP-DC01", "jane.doe", "Security"] for i in range(50)]
    _table(case / "analysis" / "all_evtx.csv", EVTX, rows)
    S.seed_case_timeline(case)
    stored = _events(case)
    assert sum(1 for e in stored if e.host == "CORP-DC01") == 50
    assert sum(1 for e in stored if e.host == "CORP-WS01") == 9950


def test_no_list_decides_what_enters_and_a_case_list_is_applied_before_a_row_takes_a_place(case, monkeypatch):
    _window(monkeypatch, CORP_WS01="2031-05-17T08:00:00")
    evtx = [["2031-05-17 08:01:00", "4720", "CORP-WS01", "jane.doe", "Security"],
            ["2031-05-17 08:02:00", "4104", "CORP-WS01", "jane.doe", "Microsoft-Windows-PowerShell/Operational"],
            ["2031-05-17 08:03:00", "1", "CORP-WS01", "jane.doe", "Microsoft-Windows-Sysmon/Operational"]]
    _table(case / "analysis" / "sec_evtx.csv", EVTX, evtx)
    mft = ["EntryNumber", "ParentPath", "FileName", "Extension", "IsDirectory", "FileSize", "Created0x10",
           "LastModified0x10"]
    _table(case / "analysis" / "ws01_mft.csv", mft, [
        ["41", ".\\Users\\jane.doe", "README_RESTORE.txt", ".txt", "False", "1200", "2031-05-17 08:05:00", ""],
        ["42", ".\\Users", "jane.doe", "", "True", "0", "2031-05-17 08:05:00", ""]])
    S.seed_case_timeline(case)
    stored = _events(case)
    assert sorted(e.event_type for e in stored) == ["file_created", "process_execution", "windows_event",
                                                    "windows_event"]
    assert next(e for e in stored if e.event_type == "file_created").facts["fields"]["Path"].endswith(
        "README_RESTORE.txt")
    with open(case / "reports" / "master_timeline.coverage.tsv", encoding="utf-8") as fh:
        cov = {r["Table"]: r for r in csv.DictReader(fh, delimiter="\t")}
    assert cov["analysis/ws01_mft.csv"]["NotAdmitted"] == "1" and cov["analysis/sec_evtx.csv"]["NotAdmitted"] == "0"
    # A case's own list: the excluded id, 500 rows nearest the start, takes
    # none of the log's two places.
    _bound(case, 3, "exclude_eids: [4720]\n")
    _table(case / "analysis" / "sec_evtx.csv", EVTX, [evtx[0]] * 500 + evtx[1:])
    S.seed_case_timeline(case)
    assert sorted(e.facts.get("event_id", 0) for e in _events(case)) == [0, 1, 4104]

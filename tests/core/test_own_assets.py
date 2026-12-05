"""The own-asset set is built from sources that state identity, never from
a relation: appositions bind, prose across a clause or a comma does not,
and a value the clause assigns to the other side never joins."""
import json

import pytest

from core import own_assets as oa

HOSTS = ["HOST-A", "HOST-B"]

_BINDS = [
    ("HOST-A (192.0.2.10) and HOST-B (192.0.2.11) were in scope.",
     [("HOST-A", "192.0.2.10"), ("HOST-B", "192.0.2.11")]),
    ("192.0.2.11 (HOST-B) opened sessions to 198.51.100.7.", [("HOST-B", "192.0.2.11")]),
    ("HOST-A at 192.0.2.10 is the file server.", [("HOST-A", "192.0.2.10")]),
    ("The IP of HOST-A is 192.0.2.10.", [("HOST-A", "192.0.2.10")]),
    ("HOST-A hat die Adresse 192.0.2.10.", [("HOST-A", "192.0.2.10")]),
    ("HOST-A (IP 192.0.2.10) holds the share.", [("HOST-A", "192.0.2.10")]),
    ("HOST-A's IP address is 192.0.2.10.", [("HOST-A", "192.0.2.10")]),
    # a clause end between the two halves binds nothing
    ("The relay is 198.51.100.7. HOST-B (192.0.2.11) talks to it.", [("HOST-B", "192.0.2.11")]),
    ("Source 198.51.100.7; HOST-A was reached first.", []),
    # an enumeration is not an apposition
    ("In scope: HOST-A, HOST-B, 198.51.100.7, updater.exe.", []),
    ("HOST-A, 192.0.2.10", []),
    # a provenance parenthetical names where a value was seen, not whose it is
    ("Sessions from external IP 198.51.100.7 (HOST-A event 4625) were logged.", []),
    ("Logons from remote address 198.51.100.7 (HOST-A).", []),
    ("Source IP 198.51.100.7 (HOST-A event 4625) failed 300 times.", []),
    # a time is not an address
    ("HOST-A at 10:42 contacted 198.51.100.7.", []),
]


@pytest.mark.parametrize("statement, want", _BINDS)
def test_only_closed_appositions_bind(statement, want):
    assert oa.bind_appositions(statement, HOSTS) == sorted(want), statement


def _case(tmp_path, brief="", nodes=(), links=None):
    d = tmp_path / "case"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text(brief or "# Case: X\n\n**Case ID:** X\n", encoding="utf-8")
    graph = {"nodes": {}, "edges": []}
    for i, n in enumerate(nodes, start=1):
        graph["nodes"][f"C{i:04d}"] = {"id": f"C{i:04d}", "kind": "claim", "status": "new",
                                       "confidence": "LIKELY", **n}
    (d / ".atlas" / "claim_graph.json").write_text(json.dumps(graph), encoding="utf-8")
    if links is not None:
        (d / ".atlas" / "evidence_links.json").write_text(json.dumps(links), encoding="utf-8")
    return d


def test_claim_hosts_and_their_appositions_join_the_set(tmp_path):
    d = _case(tmp_path, nodes=[
        {"host": "HOST-A", "statement": "HOST-A (192.0.2.10) served the share."},
        {"host": "HOST-B", "statement": "HOST-B (192.0.2.11) opened sessions to 198.51.100.7, "
                                        "the remote address."},
    ])
    a = oa.own_assets(d)
    assert a["hosts"] == ["HOST-A", "HOST-B"]
    assert oa.lookup(a, "192.0.2.10")["host"] == "HOST-A"
    assert oa.lookup(a, "192.0.2.11")["host"] == "HOST-B"
    assert oa.lookup(a, "198.51.100.7") is None
    assert "claim_apposition" in oa.lookup(a, "192.0.2.10", "ip")["sources"]


def test_a_directory_name_is_an_own_domain_and_matches_as_host_or_domain(tmp_path):
    d = _case(tmp_path, nodes=[{"host": "HOST-A", "statement":
                                "HOST-A joined the domain CORP.LOCAL as CORP.LOCAL\\svc-backup."}])
    a = oa.own_assets(d)
    assert oa.lookup(a, "corp.local")["type"] == "domain"
    assert oa.lookup(a, "CORP.LOCAL", "domain")
    assert oa.lookup(a, "corp.local", "host")


def test_brief_tables_are_read_under_estate_sections_only(tmp_path):
    brief = (
        "# Case: X\n\n**Case ID:** X\n\n"
        "## Target Systems (from the request)\n\n"
        "| | Type | OS | Identifier |\n|---|---|---|---|\n"
        "| **PC** | workstation | Windows 7 | IP `192.0.2.20` |\n"
        "| **USB#1** | USB stick | exFAT | Serial `7A210098760543212345` |\n"
        "| **USB#2** | USB stick | FAT32 | imaged with tool 3.3.0.5 |\n\n"
        "## What you already know\n\n"
        "| Side | Address |\n|---|---|\n| other | IP 198.51.100.7 |\n"
    )
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert oa.lookup(a, "192.0.2.20")["host"] == "PC"
    assert oa.lookup(a, "7a210098760543212345", "serial")["host"] == "USB#1"
    assert oa.lookup(a, "3.3.0.5") is None
    assert oa.lookup(a, "198.51.100.7") is None
    assert "other" not in a["hosts"]


def test_a_header_column_binds_bare_addresses(tmp_path):
    brief = ("# Case: X\n\n## Hosts\n\n| Host | IP address | Role |\n|---|---|---|\n"
             "| SRV-1 | 192.0.2.30 | mail |\n")
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert oa.lookup(a, "192.0.2.30")["host"] == "SRV-1"


def test_evidence_links_give_hosts_aliases_and_principals(tmp_path):
    links = {"entries": [
        {"label": "FS01", "kind": "disk", "path": "evidence/fs01.E01"},
        {"label": "fileserver01", "kind": "alias", "alias_of": "FS01"},
        {"label": "j.doe", "kind": "principal"},
        {"label": "GP/MDE", "kind": "tabular", "path": "evidence/"},
    ]}
    a = oa.own_assets(_case(tmp_path, links=links))
    assert set(a["hosts"]) == {"FS01", "fileserver01"}
    assert oa.lookup(a, "CORP\\j.doe", "account")["type"] == "account"
    assert oa.lookup(a, "GP/MDE") is None


def test_a_baseline_profile_is_read_when_present(tmp_path):
    d = _case(tmp_path)
    folder = d / "analysis" / "baseline"
    folder.mkdir(parents=True)
    (folder / "vol1.json").write_text(json.dumps({
        "identity": {"computer_name": "WS-7", "domain": "corp.local"},
        "interfaces": [{"ip": "192.0.2.40"}], "accounts": [{"name": "alice"}],
        "usb": [{"serial": "AA11BB22CC33"}]}), encoding="utf-8")
    a = oa.own_assets(d)
    assert oa.lookup(a, "192.0.2.40")["host"] == "WS-7"
    assert oa.lookup(a, "alice", "account") and oa.lookup(a, "aa11bb22cc33", "serial")
    assert oa.lookup(a, "CORP.LOCAL")["sources"] == ["baseline"]


def test_a_missing_case_yields_an_empty_set(tmp_path):
    a = oa.own_assets(tmp_path / "nowhere")
    assert a == {"values": {}, "hosts": []}


def test_a_baseline_profile_yields_its_registry_named_addresses(tmp_path):
    d = _case(tmp_path)
    folder = d / "analysis" / "baseline"
    folder.mkdir(parents=True)
    (folder / "ws01.json").write_text(json.dumps({
        "installation": "ws01", "identity": {"computer_name": "WS01"},
        "interfaces": [{"guid": "{1}", "IPAddress": ["192.0.2.10"], "DhcpIPAddress": "0.0.0.0"},
                       {"guid": "{2}", "DhcpIPAddress": "198.51.100.7"}]}), encoding="utf-8")
    a = oa.own_assets(d)
    assert oa.lookup(a, "192.0.2.10", "ip")["host"] == "WS01"
    assert oa.lookup(a, "198.51.100.7", "ip") and not oa.lookup(a, "0.0.0.0", "ip")


# ── a host written by the short name it calls itself ─────────────────────

def test_a_short_name_with_a_digit_binds_for_its_label():
    assert oa.bind_appositions("WS01 (203.0.113.5) logged the session.", ["CASE-WS01"]) == [
        ("CASE-WS01", "203.0.113.5")]


def test_a_bare_word_short_name_never_binds():
    assert oa.bind_appositions("Mail went out via mail (203.0.113.9).", ["CORP-MAIL"]) == []
    assert oa.bind_appositions("The relay gateway (198.51.100.7) answered.", ["CORP-GATEWAY"]) == []


def test_a_short_name_inside_another_name_or_shared_by_two_labels_never_binds():
    # The attacker's machine may end in the same short name.
    assert oa.bind_appositions("EVIL-WS01 (203.0.113.9) connected.", ["CASE-WS01"]) == []
    assert oa.bind_appositions("WS01 (203.0.113.5) logged it.", ["SITEA-WS01", "SITEB-WS01"]) == []


def test_no_case_identifiers_are_baked_into_the_module():
    import pathlib
    import re
    src = pathlib.Path("core/own_assets.py").read_text()
    code = re.sub(r'"""(?:.|\n)*?"""', "", src)
    code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#")).lower()
    for token in ("case-ws01", "corp-mail", "ws01", "evil", "host-a", "jane.doe", "203.0.113", "198.51.100",
                  "192.0.2"):
        assert token not in code


# ── the Environment table and the brief reader ───────────────────────────

_ENV = ("# Case: X\n\n**Case ID:** X\n\n## Environment\n\nListed values are the owner's.\n\n"
        "<!-- | range | 192.0.2.0/24 | commented example | -->\n"
        "| Kind | Value | Notes |\n|------|-------|-------|\n"
        "| organisation | Example Corp | |\n| site | head office | |\n"
        "| range | 10.0.0.0/16 | all sites |\n| range | 10.0.0.0/24 | office |\n"
        "| range | 10.0.5.9 | printer |\n| range | 2001:db8:10::/48 | v6 |\n"
        "| domain | corp.example.com | AD |\n| domain | CORP | NetBIOS |\n"
        "| colour | blue | |\n| range | <cidr> | |\n\n"
        "```\n| range | 192.0.2.0/24 | fenced |\n```\n\n"
        "## What you already know\n\n| Kind | Value | Notes |\n|---|---|---|\n| range | 198.51.100.0/24 | other heading |\n")


def test_environment_rows_are_read_from_the_live_table_only():
    rows = oa.environment_rows(_ENV)
    assert [(r["kind"], r["value"]) for r in rows] == [
        ("organisation", "Example Corp"), ("site", "head office"), ("range", "10.0.0.0/16"),
        ("range", "10.0.0.0/24"), ("range", "10.0.5.9"), ("range", "2001:db8:10::/48"),
        ("domain", "corp.example.com"), ("domain", "corp"), ("", "blue")]
    assert rows[-1]["reason"].startswith("unknown kind 'colour'") and not any(r["reason"] for r in rows[:-1])
    assert rows[2]["notes"] == "all sites"
    # the kind words a reader may write for the organisation row
    assert [oa.environment_value(k, "x")[0] for k in ("owner", "Organization", "**organisation**")] == [
        "organisation"] * 3


@pytest.mark.parametrize("value, reason", [
    ("10.0.0.0/7", "broader than /8"), ("0.0.0.0/0", "broader than /8"), ("2001:db8::/31", "broader than /32"),
    ("172.0.0.0/10", "overlaps the private block 172.16.0.0/12"), ("10.0.0.0/33", "not an address range"),
    ("10.0.0.1-10.0.0.9", "not an address range")])
def test_a_range_too_broad_across_a_private_edge_or_unparsed_binds_nothing(tmp_path, value, reason):
    kind, _v, why = oa.environment_value("range", value)
    assert kind == "range" and why.startswith(reason)
    brief = f"# Case: X\n\n## Environment\n\n| Kind | Value | Notes |\n|---|---|---|\n| range | {value} | |\n"
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert a["values"] == {} and "nets" not in a
    assert oa.lookup(a, "10.0.0.23", "ip") is None


def test_the_broadest_ranges_the_bound_allows_are_read():
    assert oa.environment_value("range", "10.0.0.0/8")[1:] == ("10.0.0.0/8", "")
    assert oa.environment_value("range", "10.1.2.3/24")[1:] == ("10.1.2.0/24", "")
    assert oa.environment_value("range", "2001:db8::/32")[1:] == ("2001:db8::/32", "")
    assert oa.environment_value("domain", "Corp.Example.com.")[1:] == ("corp.example.com", "")
    assert oa.environment_value("domain", "not a name")[2] == "not a domain name"


def test_an_address_in_a_range_is_own_by_the_narrowest_row_and_an_exact_entry_wins(tmp_path):
    links = {"entries": [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/ws01.E01"}]}
    brief = _ENV + "\n## Systems\n\n| Host | IP | Serial | Role |\n|---|---|---|---|\n| CORP-WS01 | 10.0.0.7 | | ws |\n"
    a = oa.own_assets(_case(tmp_path, brief=brief, links=links))
    assert a["nets"] == ["2001:db8:10::/48", "10.0.0.0/24", "10.0.0.0/16"]
    hit = oa.lookup(a, "10.0.0.23", "ip")
    assert (hit["type"], hit["value"], hit["host"]) == ("net", "10.0.0.0/24", "")
    assert oa.lookup(a, "10.0.7.1")["value"] == "10.0.0.0/16"
    assert oa.lookup(a, "10.0.0.7", "ip")["host"] == "CORP-WS01"
    assert oa.lookup(a, "2001:db8:10::5", "ip")["value"] == "2001:db8:10::/48"
    assert oa.lookup(a, "10.1.0.1", "ip") is None and oa.lookup(a, "203.0.113.9", "ip") is None
    bare = oa.lookup(a, "10.0.5.9", "ip")
    assert (bare["type"], bare["host"]) == ("ip", "")
    assert oa.binding_text(hit) == "network range 10.0.0.0/24 (the case brief's Environment table)"
    assert oa.binding_text(bare) == "10.0.5.9 (the case brief's Environment table)"
    # no host and no kind word becomes a host
    assert a["hosts"] == ["CORP-WS01"]
    assert oa.lookup(a, "range", "host") is None and oa.lookup(a, "Example Corp") is None
    assert oa.lookup(a, "head office") is None
    without = oa.own_assets(_case(tmp_path / "b", links=links))
    assert oa.lookup(without, "10.0.0.23", "ip") is None


def test_a_name_under_a_listed_dotted_domain_is_covered_and_nothing_else(tmp_path):
    a = oa.own_assets(_case(tmp_path, brief=_ENV))
    assert oa.lookup(a, "corp.example.com", "domain")["type"] == "domain"
    assert oa.lookup(a, "CORP", "domain")["type"] == "domain"
    hit = oa.lookup(a, "vpn.corp.example.com", "host")
    assert (hit["type"], hit["domain"], hit["value"]) == ("domain_member", "corp.example.com", "vpn.corp.example.com")
    assert oa.binding_text(hit) == "a name under corp.example.com (the case brief's Environment table)"
    assert oa.lookup(a, "a.b.corp.example.com", "domain")["type"] == "domain_member"
    # the label boundary, and a flat name covers nothing below it
    assert oa.lookup(a, "evilcorp.example.com", "host") is None
    assert oa.lookup(a, "example.com", "domain") is None and oa.lookup(a, "ws01.corp", "host") is None
    assert oa.lookup(oa.own_assets(_case(tmp_path / "b")), "vpn.corp.example.com", "host") is None


def test_a_domain_another_source_states_covers_only_itself(tmp_path):
    # An Evidence Links note naming the other side's domain, a baseline's
    # and a claim's directory name: each is an exact entry, never a cover.
    brief = ("# Case: X\n\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
             "| CORP-WS01 | disk | evidence/ws01.E01 | user opened a link to the phishing domain "
             "login-corp.example.net |\n")
    d = _case(tmp_path, brief=brief, nodes=[{"host": "CORP-WS01", "statement":
                                              "CORP-WS01 joined the domain corp.lan as corp.lan\\svc."}])
    (d / "analysis" / "baseline").mkdir(parents=True)
    (d / "analysis" / "baseline" / "ws.json").write_text(json.dumps({
        "identity": {"computer_name": "CORP-WS01", "domain": "ad.example.org"}}), encoding="utf-8")
    a = oa.own_assets(d)
    for domain in ("login-corp.example.net", "corp.lan", "ad.example.org"):
        assert oa.lookup(a, domain, "domain"), domain
        assert oa.lookup(a, "x." + domain, "host") is None, domain


def test_a_shared_edge_address_or_a_vendor_domain_is_never_covered(tmp_path, monkeypatch):
    from core import shared_infrastructure as si
    marks = {("ip", "10.0.0.99"): "shared_edge", ("domain", "corp.example.com"): "vendor_service",
             ("domain", "files.example.org"): "popular"}
    monkeypatch.setattr(si, "mark", lambda kind, value: (
        {"mark": marks[(kind, value)], "label": "X"} if (kind, value) in marks else None))
    brief = _ENV + "\n## Umgebung\n\n| Kind | Value | Notes |\n|---|---|---|\n| domain | example.org | |\n"
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert oa.lookup(a, "10.0.0.99", "ip") is None and oa.lookup(a, "10.0.0.98", "ip")["type"] == "net"
    assert oa.lookup(a, "vpn.corp.example.com", "host") is None
    assert oa.lookup(a, "files.example.org", "host") is None
    assert oa.lookup(a, "www.example.org", "host")["type"] == "domain_member"
    # exact entries stand
    assert oa.lookup(a, "corp.example.com", "domain")["type"] == "domain"


def test_the_shipped_template_states_no_own_asset():
    from pathlib import Path
    from agent.prompts import _case_file_text
    from core.case_autofill import ENVIRONMENT_SECTION
    from core.evidence_links import parse_evidence_links
    from core.investigation_tasks import parse_case_requests
    md = Path("case-template/CASE.md").read_text(encoding="utf-8")
    assert ENVIRONMENT_SECTION in md
    assert oa.environment_rows(md) == [] and parse_evidence_links(md)["entries"] == []
    assert parse_case_requests(md) == []
    # A section without a row is left out of the CASE FILE: the model reads
    # such a brief as one without the section.
    for shown in (True, False):
        text = _case_file_text(md, knowledge_shown=shown)
        assert "Systems" not in text and "## Environment" not in text and ENVIRONMENT_SECTION.splitlines()[2] not in text
        assert "## Investigation Requests" in text
    from core.case_autofill import splice_environment
    text = _case_file_text(splice_environment(md, [{"kind": "range", "value": "10.0.0.0/24"}]), knowledge_shown=False)
    assert "## Environment" in text and ENVIRONMENT_SECTION.splitlines()[2] in text and "| range | 10.0.0.0/24 |" in text


def test_the_shipped_template_yields_no_host_or_range(tmp_path):
    from pathlib import Path
    d = _case(tmp_path, brief=Path("case-template/CASE.md").read_text(encoding="utf-8"))
    a = oa.own_assets(d)
    assert a["hosts"] == [] and "nets" not in a and a["values"] == {}


def test_a_systems_table_binds_its_columns_and_skips_examples(tmp_path):
    brief = ("# Case: X\n\n## Systems\n\n<!--\n| Host | IP | Serial | Role |\n| <HOST> | 10.0.0.1 | | |\n-->\n"
             "| Host | IP | Serial | Role |\n|---|---|---|---|\n"
             "| CORP-WS01 | 10.0.0.7 | SN12345678 | user |\n| <HOST> | 10.0.0.8 | | |\n"
             "| 10.0.0.9 | | | printer |\n\n```\n| Host | IP |\n|---|---|\n| FENCED01 | 10.0.0.10 |\n```\n")
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert a["hosts"] == ["CORP-WS01"]
    assert oa.lookup(a, "10.0.0.7", "ip")["host"] == "CORP-WS01"
    assert oa.lookup(a, "sn12345678", "serial")["host"] == "CORP-WS01"
    printer = oa.lookup(a, "10.0.0.9", "ip")
    assert printer["host"] == "" and oa.binding_text(printer) == "10.0.0.9 (the case brief)"
    assert oa.lookup(a, "10.0.0.8") is None and oa.lookup(a, "10.0.0.10") is None
    assert oa.lookup(a, "10.0.0.1") is None


def test_a_cue_the_clause_gives_the_other_side_binds_nothing(tmp_path):
    brief = ("# Case: X\n\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
             "| CORP-WS01 | disk | evidence/ws01.E01 | beacons to the attacker C2 at IP 203.0.113.9 |\n"
             "| CORP-WS02 | disk | evidence/ws02.E01 | IP 10.0.0.7 |\n")
    a = oa.own_assets(_case(tmp_path, brief=brief))
    assert oa.lookup(a, "203.0.113.9") is None
    assert oa.lookup(a, "10.0.0.7", "ip")["host"] == "CORP-WS02"


def test_a_principal_row_is_no_host_even_in_bold(tmp_path):
    brief = ("# Case: X\n\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
             "| **jane.doe** | principal | | account, IP 10.0.0.77 |\n"
             "| EDR-WS01 | alias | CORP-WS01 | IP 10.0.0.7 |\n")
    links = {"entries": [{"label": "jane.doe", "kind": "principal"},
                         {"label": "EDR-WS01", "kind": "alias", "alias_of": "CORP-WS01"}]}
    a = oa.own_assets(_case(tmp_path, brief=brief, links=links))
    assert "jane.doe" not in {h.casefold() for h in a["hosts"]} and oa.lookup(a, "10.0.0.77") is None
    assert oa.lookup(a, "jane.doe", "account")
    assert oa.lookup(a, "10.0.0.7", "ip")["host"] == "CORP-WS01"


def test_a_bullet_under_environment_is_no_request():
    from core.investigation_tasks import parse_case_requests
    assert parse_case_requests("# Case: X\n\n## Environment\n\n- 10.0.0.0/24 is the office network\n") == []
    assert parse_case_requests("# Case: X\n\n## Umgebung\n\n- corp.example.com\n\n## Notes\n\n- What ran?\n") == [
        "What ran?"]


def test_a_table_typed_without_a_header_keeps_its_first_row():
    md = "# Case: X\n\n## Environment\n\n| range | 10.0.0.0/24 | office |\n| domain | corp.example.com | |\n"
    assert [(r["kind"], r["value"], r["notes"]) for r in oa.environment_rows(md)] == [
        ("range", "10.0.0.0/24", "office"), ("domain", "corp.example.com", "")]
    # a header line with no separator under it is a row, listed as binding nothing
    rows = oa.environment_rows("## Environment\n\n| Kind | Value | Notes |\n| range | 10.0.0.0/24 | |\n")
    assert [r["value"] for r in rows] == ["Value", "10.0.0.0/24"] and rows[0]["reason"].startswith("unknown kind 'Kind'")


def test_a_brief_with_an_empty_environment_table_reads_as_one_without_the_section():
    from agent.prompts import _case_file_text
    from core.case_autofill import ENVIRONMENT_SECTION
    md = "# Case: X\n\n**System owner:** victim\n\n## Investigation Requests\n- What happened?\n"
    assert _case_file_text(md + "\n" + ENVIRONMENT_SECTION, knowledge_shown=False) == _case_file_text(
        md, knowledge_shown=False)


def test_prose_in_an_environment_section_without_a_row_reaches_the_case_file():
    from agent.prompts import _case_file_text
    from core.case_autofill import ENVIRONMENT_CAPTION, ENVIRONMENT_SECTION
    head = "# Case: X\n\n## Investigation Requests\n- What happened?\n\n"
    prose = "The VPN pool 10.8.0.0/16 is the owner's; jump host 203.0.113.9 is the vendor's."
    # Prose only: kept as written.
    text = _case_file_text(head + f"## Environment\n\n{prose}\n", knowledge_shown=False)
    assert text.endswith(f"## Environment\n\n{prose}")
    # Prose above the template's empty table: the prose stays, the caption and the table go.
    md = head + ENVIRONMENT_SECTION.replace(ENVIRONMENT_CAPTION, f"{ENVIRONMENT_CAPTION}\n\n{prose}")
    text = _case_file_text(md, knowledge_shown=False)
    assert f"## Environment\n\n{prose}" in text
    assert ENVIRONMENT_CAPTION not in text and "| Kind |" not in text and "|---" not in text
    # A German heading is the same section.
    text = _case_file_text(head + "## Umgebung\n\nBuero-Netz 192.168.10.0/24.\n", knowledge_shown=False)
    assert text.endswith("## Umgebung\n\nBuero-Netz 192.168.10.0/24.")
    # A fenced block in such a section is prose, kept with its '|' lines.
    fence = "```\n| a | b |\n```"
    assert fence in _case_file_text(head + f"## Environment\n\n{fence}\n", knowledge_shown=False)

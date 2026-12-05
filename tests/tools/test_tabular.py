"""Tests for tools/tabular.py — typed xlsx/csv/jsonl evidence access."""
import io
import json

import pytest

from tools.tabular import (table_grep, table_pivot, table_query, table_schema)


def _fn(tool):
    return getattr(tool, "fn", tool)


def test_a_row_with_a_very_large_field_is_readable(tmp_path):
    """A Prefetch row lists every file the program loaded; a field of a
    few hundred kilobytes is ordinary parsed evidence. The csv module's
    default limit refused it from every table tool at once."""
    p = tmp_path / "prefetch.csv"
    loaded = ",".join(f"\\VOLUME\\WINDOWS\\SYSTEM32\\DLL{i:06d}.DLL" for i in range(9000))
    assert len(loaded) > 131072
    p.write_text("ExecutableName,RunCount,FilesLoaded\n"
                 f"EVIL.EXE,3,\"{loaded}\"\n", encoding="utf-8")
    schema = _fn(table_schema)(str(p))
    assert schema["success"] is True, schema
    r = _fn(table_query)(str(p), where=["ExecutableName=EVIL.EXE"])
    assert r["success"] is True, r
    assert r["matched_rows"] == 1


def test_a_result_that_does_not_show_every_matching_row_says_so(tmp_path):
    """hit_cap_reached means the result does not show every row that matched:
    the scan stopped at max_hits (decided before rows are dropped to fit the
    output), or the scan ran to the end and rows were dropped to fit it."""
    p = tmp_path / "timeline.csv"
    wide = "x" * 500
    p.write_text("host,a,b,c,d\n" + "".join(f"CORP-WS01,{wide},{wide},{wide},{wide}\n"
                                           for _ in range(80)), encoding="utf-8")
    stopped = _fn(table_grep)(str(p), "CORP-WS01", max_hits=50)
    assert stopped["success"] and stopped["hit_count"] < 50
    assert stopped["hit_cap_reached"] is True and stopped["payload_capped"] is True
    small = _fn(table_grep)(str(p), "CORP-WS01", max_hits=5)
    assert small["hit_cap_reached"] is True and small["payload_capped"] is False
    p.write_text("host,a,b,c,d\n" + "".join(f"CORP-WS01,{wide},{wide},{wide},{wide}\n"
                                           for _ in range(30)), encoding="utf-8")
    dropped = _fn(table_grep)(str(p), "CORP-WS01", max_hits=50)
    assert dropped["hit_count"] < 30 and dropped["payload_capped"] is True
    assert dropped["hit_cap_reached"] is True
    p.write_text("host,a\nCORP-WS01,1\nCORP-WS02,2\n", encoding="utf-8")
    whole = _fn(table_grep)(str(p), "CORP-WS01", max_hits=50)
    assert whole["hit_cap_reached"] is False and whole["payload_capped"] is False


@pytest.mark.parametrize("with_grep", [True, False])
def test_a_capped_search_says_which_of_its_alternatives_occur_in_the_file(tmp_path, monkeypatch,
                                                                         with_grep):
    """A frequent alternative fills the hit cap in the first rows; the scan
    goes on for the others and the result says, for each, whether any row of
    the whole file matches it: through grep where it can stand in for the row
    loop, through the row loop where it cannot, with the same answer."""
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")  # the search before the count pass
    import tools.tabular as tabular
    if not with_grep:
        monkeypatch.setattr(tabular.shutil, "which", lambda _name: None)
    p = tmp_path / "timeline.csv"
    rows = [f"CORP-WS01,C:\\Windows\\System32\\svchost.exe,{n}\n" for n in range(300)]
    rows.insert(250, "CORP-WS01,C:\\ProgramData\\updater.exe,250\n")
    p.write_text("host,path,n\n" + "".join(rows), encoding="utf-8")
    r = _fn(table_grep)(str(p), r"svchost\.exe|updater\.exe|helper\.dll", max_hits=5)
    assert r["hit_cap_reached"] is True and r["hit_count"] == 5
    assert r["alternatives"]["matched"] == [r"svchost\.exe", r"updater\.exe"]
    assert r["alternatives"]["unmatched"] == [r"helper\.dll"]
    assert r["rows_scanned"] == (6 if with_grep else 301)
    # Ahead of the rows, so a result cut at its tail still carries it.
    assert list(r).index("alternatives") < list(r).index("hits")
    # Every alternative seen: the scan stops there, nothing is unmatched.
    seen = _fn(table_grep)(str(p), r"svchost\.exe|updater\.exe", max_hits=5)
    assert seen["alternatives"]["unmatched"] == []
    assert seen["rows_scanned"] == (6 if with_grep else 251)
    # One alternative, or a search that showed every match: unchanged.
    one = _fn(table_grep)(str(p), r"svchost\.exe", max_hits=5)
    assert "alternatives" not in one and one["rows_scanned"] == 5
    whole = _fn(table_grep)(str(p), r"updater\.exe|helper\.dll", max_hits=5)
    assert whole["hit_cap_reached"] is False and "alternatives" not in whole


def test_grep_stands_in_only_where_it_reads_the_same_text(tmp_path, monkeypatch):
    """UTF-16 bytes, a quoted alternative, or a grep match that no
    alternative claims: the row loop settles them instead."""
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")  # the search before the count pass
    import tools.tabular as tabular
    calls = []
    real_popen = tabular.subprocess.Popen

    def counting_popen(*a, **kw):
        calls.append(a[0])
        return real_popen(*a, **kw)
    monkeypatch.setattr(tabular.subprocess, "Popen", counting_popen)
    rows = "".join(f"CORP-WS01,svchost.exe {n}\n" for n in range(40)) + "CORP-WS01,updater.exe\n"
    wide = tmp_path / "wide.csv"
    wide.write_bytes(("host,proc\n" + rows).encode("utf-16"))
    r = _fn(table_grep)(str(wide), r"svchost\.exe|updater\.exe|helper\.dll", max_hits=5)
    assert calls == [] and r["alternatives"]["unmatched"] == [r"helper\.dll"]
    plain = tmp_path / "plain.csv"
    plain.write_text("host,proc\n" + rows, encoding="utf-8")
    quoted = _fn(table_grep)(str(plain), r'svchost\.exe|"updater|helper\.dll', max_hits=5)
    assert calls == [] and quoted["alternatives"]["matched"] == [r"svchost\.exe"]

    class Stray:
        stdout = io.BytesIO(b"unclaimed\n")

        def poll(self):
            return 0

        def kill(self):
            pass

        def wait(self):
            return 0
    monkeypatch.setattr(tabular.subprocess, "Popen", lambda *a, **kw: Stray())
    stray = _fn(table_grep)(str(plain), r"svchost\.exe|updater\.exe|helper\.dll", max_hits=5)
    assert stray["alternatives"]["matched"] == [r"svchost\.exe", r"updater\.exe"]
    assert stray["alternatives"]["unmatched"] == [r"helper\.dll"] and stray["rows_scanned"] == 41


def test_an_alternative_a_line_reads_differently_takes_the_row_loop(tmp_path, monkeypatch):
    """An anchor (a cell ends inside the line) or a whitespace class (a quoted
    cell can hold a line break) is settled by the row loop, never by grep:
    each is present only past the cap and must read as matched."""
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")  # the search before the count pass
    import tools.tabular as tabular
    calls = []
    monkeypatch.setattr(tabular.subprocess, "Popen", lambda *a, **kw: calls.append(a) or 1 / 0)
    rows = "".join(f"CORP-WS01,svchost.exe {n},x\n" for n in range(40))
    rows += '4624,"run.exe\n-enc AAAA",x\n'
    p = tmp_path / "t.csv"
    p.write_text("eid,cmd,z\n" + rows, encoding="utf-8")
    r = _fn(table_grep)(str(p), r"svchost\.exe|^4624$|run\.exe\s+-enc", max_hits=5)
    assert calls == []
    assert r["alternatives"]["matched"] == [r"svchost\.exe", r"^4624$", r"run\.exe\s+-enc"]
    assert r["alternatives"]["unmatched"] == [] and r["rows_scanned"] == 41


def test_an_alternative_past_the_row_bound_is_not_called_unmatched(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")  # the search before the count pass
    import tools.tabular as tabular
    monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 50)
    p = tmp_path / "timeline.csv"
    p.write_text("host,proc\n" + "".join(f"CORP-WS01,svchost.exe {n}\n" for n in range(100)),
                 encoding="utf-8")
    r = _fn(table_grep)(str(p), r"svchost\.exe|helper\.dll", max_hits=5)
    assert r["scan_capped"] is True
    assert r["alternatives"]["matched"] == [r"svchost\.exe"]
    assert r["alternatives"]["unresolved"] == 1 and "unmatched" not in r["alternatives"]


def test_alternatives_split_only_at_the_top_level():
    from tools.tabular import _alternatives
    split = _alternatives(r"a|b(c|d)|[|x]|e\|f|[]|]z", 0)
    assert [s for s, _ in split] == ["a", "b(c|d)", "[|x]", r"e\|f", "[]|]z"]
    flagged = _alternatives("(?i)ALPHA|beta", 0)
    assert [s for s, _ in flagged] == ["ALPHA", "beta"] and flagged[1][1].search("BETA")
    assert _alternatives("single(alt|ernation)", 0) is None
    assert _alternatives("(?x)a | b  # c|d", 0) is None
    assert _alternatives(r"(a)|\1", 0) is None
    assert _alternatives(r"(a)|(b)\2", 0) is None


def test_zero_match_with_a_doubled_backslash_names_the_cause(tmp_path):
    """A pattern that arrived double-escaped matches nothing; the zero stays
    honest and the result says why, so the retry is the right one."""
    p = tmp_path / "t.csv"
    p.write_text("ip,n\n10.0.0.1,1\n", encoding="utf-8")
    doubled = _fn(table_query)(path=str(p), where=["ip~^\\\\d+"], limit=5)
    assert doubled["success"] and doubled["matched_rows"] == 0
    assert "doubled backslash" in doubled["hint"]
    single = _fn(table_query)(path=str(p), where=["ip~^\\d+"], limit=5)
    assert single["matched_rows"] == 1 and "doubled" not in single["hint"]


@pytest.fixture()
def siem_xlsx(tmp_path):
    """Two-sheet workbook shaped like a SIEM export."""
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Alerts"
    ws.append(["timestamp", "src_ip", "dst_ip", "severity", "rule"])
    ws.append(["2031-02-04 10:00:00", "10.0.0.5", "203.0.113.9", "high",
               "beacon detected"])
    ws.append(["2031-02-04 10:05:00", "10.0.0.5", "203.0.113.9", "high",
               "beacon detected"])
    ws.append(["2031-02-04 11:00:00", "10.0.0.7", "198.51.100.2", "low",
               "dns anomaly"])
    ws2 = wb.create_sheet("Assets")
    ws2.append(["host", "owner"])
    ws2.append(["PC01", "j.doe"])
    p = tmp_path / "siem_export.xlsx"
    wb.save(p)
    return str(p)


@pytest.fixture()
def events_csv(tmp_path):
    p = tmp_path / "events.csv"
    p.write_text(
        "user,host,event_id\n"
        "j.doe,PC01,4624\n"
        "j.doe,PC01,4624\n"
        "svc.backup01,FILESRV02,4672\n")
    return str(p)


@pytest.fixture()
def cloud_jsonl(tmp_path):
    p = tmp_path / "cloudtrail.jsonl"
    lines = [
        {"eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.9",
         "userIdentity": "admin"},
        {"eventName": "RunInstances", "sourceIPAddress": "10.0.0.5",
         "userIdentity": "dev"},
    ]
    p.write_text("\n".join(json.dumps(x) for x in lines))
    return str(p)


class TestSchema:
    def test_xlsx_sheets_columns_rows(self, siem_xlsx):
        r = _fn(table_schema)(siem_xlsx)
        assert r["success"] is True
        assert set(r["sheets"]) == {"Alerts", "Assets"}
        assert r["sheets"]["Alerts"]["columns"] == [
            "timestamp", "src_ip", "dst_ip", "severity", "rule"]
        assert r["sheets"]["Alerts"]["rows"] == 3
        assert r["sheets"]["Alerts"]["examples"]["src_ip"] == "10.0.0.5"

    def test_csv(self, events_csv):
        r = _fn(table_schema)(events_csv)
        assert r["sheets"]["-"]["columns"] == ["user", "host", "event_id"]
        assert r["sheets"]["-"]["rows"] == 3

    def test_jsonl(self, cloud_jsonl):
        r = _fn(table_schema)(cloud_jsonl)
        assert "eventName" in r["sheets"]["-"]["columns"]

    def test_missing_file(self):
        assert _fn(table_schema)("/nope.xlsx")["success"] is False

    def test_unsupported_extension(self, tmp_path):
        p = tmp_path / "image.e01"
        p.write_bytes(b"\x00")
        r = _fn(table_schema)(str(p))
        assert r["success"] is False
        assert r.get("gate") == "wrong_input_kind"
        assert "tabular export" in r["error"].lower()


class TestElasticExportQuirks:
    """Shapes of SIEM exports:
    Kibana xlsx puts each record's whole CSV line into one cell, and leaves
    the human-readable timestamp unquoted so its comma shifts every field."""

    @pytest.fixture()
    def kibana_xlsx(self, tmp_path):
        import openpyxl
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "in"
        ws.append(['@timestamp,"user.name","event.action","host.name"'])
        ws.append(['Feb 4, 2031 @ 12:00:01.000,svc_reader,session-created,node-02'])
        ws.append(['Feb 4, 2031 @ 12:05:00.000,"admin_svc",logout,node-02'])
        p = tmp_path / "kibana.xlsx"
        wb.save(p)
        return str(p)

    def test_embedded_csv_header_and_rows_align(self, kibana_xlsx):
        r = _fn(table_schema)(kibana_xlsx)
        assert r["sheets"]["in"]["columns"] == [
            "@timestamp", "user.name", "event.action", "host.name"]
        q = _fn(table_query)(kibana_xlsx, where=["user.name=svc_reader"])
        assert q["matched_rows"] == 1
        row = q["rows"][0]
        assert row["event.action"] == "session-created"
        assert row["host.name"] == "node-02"
        assert row["@timestamp"].startswith("Feb 4, 2031")


class TestQuery:
    def test_equals_and_columns(self, siem_xlsx):
        r = _fn(table_query)(siem_xlsx, sheet="Alerts",
                             where=["severity=HIGH"],
                             columns=["src_ip", "rule"])
        assert r["matched_rows"] == 2
        assert {k: v for k, v in r["rows"][0].items() if not k.startswith("_")} == {
            "src_ip": "10.0.0.5", "rule": "beacon detected"}

    def test_regex_and_negation(self, siem_xlsx):
        r = _fn(table_query)(siem_xlsx, sheet="Alerts",
                             where=["rule~beacon|dns", "severity!=high"])
        assert r["matched_rows"] == 1
        assert r["rows"][0]["severity"] == "low"

    def test_numeric_comparison(self, events_csv):
        r = _fn(table_query)(events_csv, where=["event_id>4624"])
        assert r["matched_rows"] == 1
        assert r["rows"][0]["event_id"] == "4672"

    def test_sort_and_limit(self, siem_xlsx):
        r = _fn(table_query)(siem_xlsx, sheet="Alerts", sort_by="timestamp",
                             descending=True, limit=1)
        assert r["returned_rows"] == 1
        assert r["rows"][0]["timestamp"].startswith("2031-02-04 11")
        assert r["matched_rows"] == 3  # caller sees there is more than the window

    def test_bad_predicate_is_an_error(self, events_csv):
        r = _fn(table_query)(events_csv, where=["no-operator-here"])
        assert r["success"] is False
        assert "unparseable predicate" in r["error"]

    def test_unknown_columns_refused(self, events_csv):
        # Truly unbound names (not in synonym groups) exhaust after auto-peek.
        r = _fn(table_query)(
            events_csv,
            columns=["user", "not_a_real_column"],
            where=["not_a_real_column=user01"],
        )
        assert r["success"] is False
        assert r.get("gate") == "schema_columns_absent"
        assert "not_a_real_column" in r.get("unknown_columns", [])
        assert r.get("schema_columns")

    def test_unambiguous_synonym_rewritten(self, events_csv):
        # username → user (singular identity column); eid → event_id
        r = _fn(table_query)(
            events_csv,
            columns=["username", "hostname", "eid"],
            where=["username=j.doe"],
        )
        assert r["success"] is True
        assert r["matched_rows"] == 2
        assert r.get("columns_rewritten", {}).get("username") == "user"
        assert r["columns_rewritten"].get("hostname") == "host"
        assert r["columns_rewritten"].get("eid") == "event_id"
        assert "user" in r["rows"][0]

    def test_ambiguous_synonym_refused(self, tmp_path):
        # Two user-like headers → refuse free-form `user` (no guessing).
        p = tmp_path / "dual_user.csv"
        p.write_text(
            "SubjectUserName,TargetUserName,host\n"
            "j.doe,user01,PC01\n"
        )
        r = _fn(table_query)(str(p), where=["user=j.doe"])
        assert r["success"] is False
        assert r.get("gate") == "schema_columns_absent"
        assert "user" in r.get("unknown_columns", [])
        assert r.get("schema_columns")

    def test_timestamp_prefers_receive_time_when_ambiguous(self, tmp_path):
        # Firewall-export dual time columns: Timestamp → Receive Time (not refuse).
        p = tmp_path / "vpn.csv"
        p.write_text(
            "#Domain,Receive Time,Generate Time,Source User\n"
            "x,2031-02-04 12:00:00,2031-02-04 12:00:01,admin\n"
        )
        r = _fn(table_query)(
            str(p), columns=["Timestamp", "Source User"],
        )
        assert r["success"] is True
        assert r.get("columns_rewritten", {}).get("Timestamp") == "Receive Time"
        assert "Source User" in r["rows"][0] or "source user" in {
            k.lower() for k in r["rows"][0]
        }

    def test_source_ip_synonym_with_dual_ip_headers(self, siem_xlsx):
        # src_ip + dst_ip present: sourceip binds; bare destinationip binds.
        r = _fn(table_query)(
            siem_xlsx, sheet="Alerts", where=["sourceip=10.0.0.5"],
        )
        assert r["success"] is True
        assert r["matched_rows"] == 2
        assert r.get("columns_rewritten", {}).get("sourceip") == "src_ip"
        r2 = _fn(table_query)(
            siem_xlsx, sheet="Alerts", where=["destinationip=203.0.113.9"],
        )
        assert r2["success"] is True
        assert r2["matched_rows"] == 2

    def test_schema_cache_persists_under_case(self, tmp_path):
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis").mkdir()
        (case / ".atlas").mkdir()
        p = case / "evidence" / "events.csv"
        p.write_text("user,host,event_id\nj.doe,PC01,4624\n")
        schema = _fn(table_schema)(str(p))
        assert schema["success"] is True
        cache = case / ".atlas" / "tabular_schema_cache.json"
        assert cache.is_file()
        # Query after schema uses cached headers (rewrite still works).
        r = _fn(table_query)(str(p), where=["username=j.doe"])
        assert r["success"] is True
        assert r["matched_rows"] == 1

    def test_casefold_column_canonicalized(self, events_csv):
        # headers are user,host,event_id — accept USER=
        r = _fn(table_query)(events_csv, where=["USER=j.doe"])
        assert r["success"] is True
        assert r["matched_rows"] == 2

    def test_backtick_column_names_accepted(self, events_csv):
        # Models emit SQL-style `user`='j.doe' — must not unknown_columns
        r = _fn(table_query)(events_csv, where=["`user`='j.doe'"])
        assert r["success"] is True
        assert r["matched_rows"] == 2
        r2 = _fn(table_query)(
            events_csv, columns=["`user`", "`host`"], where=["user=j.doe"],
        )
        assert r2["success"] is True
        assert "user" in r2["rows"][0]

    def test_sql_or_tree_refused(self, events_csv):
        r = _fn(table_query)(
            events_csv,
            where=["`user`='j.doe' OR `user`='admin'"],
        )
        assert r["success"] is False
        assert r.get("gate") == "unsupported_where_dialect"
        assert r.get("rewrite_hint")
        assert "two table.table_query" in r["rewrite_hint"]

    def test_auto_peek_exhausts_invented_columns(self, tmp_path):
        """A peek establishes the schema source of truth — invented columns exhaust in-band."""
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis").mkdir()
        (case / ".atlas").mkdir()
        p = case / "evidence" / "firewall.csv"
        p.write_text(
            "#Domain,Receive Time,Source User,Device\n"
            "corp,2031-02-04 12:00:00,admin,fw01\n"
        )
        bad = _fn(table_query)(
            str(p), where=["SourceIP=203.0.113.4", "SessionName=x"],
        )
        assert bad.get("gate") == "schema_columns_absent"
        assert bad.get("schema_columns")
        assert "Receive Time" in (bad.get("schema_columns") or [])
        # Valid query proceeds without a mandatory table_schema hop.
        ok = _fn(table_query)(
            str(p),
            columns=["Timestamp", "Source User", "Device", "Domain"],
            where=["Source User=admin"],
        )
        assert ok["success"] is True
        assert ok["matched_rows"] == 1
        assert ok.get("columns_rewritten", {}).get("Timestamp") == "Receive Time"
        assert ok.get("columns_rewritten", {}).get("Domain") == "#Domain"
        assert ok.get("schema_columns")
        invent = _fn(table_query)(
            str(p), where=["LogonType=3", "FailureReason=x"],
        )
        assert invent.get("gate") == "schema_columns_absent"
        assert invent.get("schema_columns")
        assert invent.get("closest_columns") is not None

    def test_edr_destination_synonyms_bind_to_remote(self, tmp_path):
        """Destination* product names → Remote* when unique in file."""
        p = tmp_path / "edr_logons.csv"
        p.write_text(
            "TimeGenerated,RemoteDeviceName,RemoteIP,RemotePort,AccountName\n"
            "2031-02-04T12:00:00Z,host02,10.0.0.101,445,user01\n",
            encoding="utf-8",
        )
        r = _fn(table_query)(
            str(p),
            columns=[
                "DestinationDeviceName",
                "DestinationIPAddress",
                "DestinationPort",
            ],
            where=["DestinationIPAddress=10.0.0.101"],
        )
        assert r["success"] is True, r
        assert r.get("columns_rewritten", {}).get(
            "DestinationDeviceName"
        ) == "RemoteDeviceName"
        assert r.get("columns_rewritten", {}).get(
            "DestinationIPAddress"
        ) == "RemoteIP"
        assert r.get("columns_rewritten", {}).get(
            "DestinationPort"
        ) == "RemotePort"
        assert r["matched_rows"] == 1
        assert "RemoteDeviceName" in (r.get("schema_columns") or [])

    def test_device_synonym_binds_to_host_like_header(self, tmp_path):
        p = tmp_path / "edr.csv"
        p.write_text(
            "TimeGenerated,DeviceName,AccountName\n"
            "2031-02-04T12:00:00Z,host01,j.doe\n"
        )
        r = _fn(table_query)(
            str(p), columns=["Timestamp", "Device", "user"],
        )
        assert r["success"] is True
        assert r.get("columns_rewritten", {}).get("Device") == "DeviceName"
        assert r.get("columns_rewritten", {}).get("Timestamp") == "TimeGenerated"
        assert r.get("columns_rewritten", {}).get("user") == "AccountName"

    def test_non_numeric_compare_refused(self, events_csv):
        r = _fn(table_query)(
            events_csv,
            where=["event_id>='Feb 4, 2031'"],
        )
        assert r["success"] is False
        assert r.get("gate") == "non_numeric_compare"

    def test_valid_zero_still_success(self, events_csv):
        r = _fn(table_query)(events_csv, where=["user=nobody"])
        assert r["success"] is True
        assert r["matched_rows"] == 0
        assert r.get("valid_zero") is True

    def test_output_csv_spills_all_matches(self, siem_xlsx, tmp_path):
        out = tmp_path / "analysis" / "high.csv"
        r = _fn(table_query)(siem_xlsx, sheet="Alerts",
                             where=["severity=high"], limit=1,
                             output_csv=str(out))
        assert r["output_csv"] == str(out)
        content = out.read_text().splitlines()
        assert len(content) == 3  # header + 2 matches (uncapped)

    def test_output_csv_skips_zero_match_spill(self, events_csv, tmp_path):
        """Zero matches must not create a 2-byte \\r\\n headerless file."""
        out = tmp_path / "analysis" / "nobody.csv"
        r = _fn(table_query)(events_csv, where=["user=nobody"],
                             output_csv=str(out))
        assert r["success"] is True
        assert r["matched_rows"] == 0
        assert r.get("output_csv") in (None, "")
        assert not out.exists()

    def test_refuses_empty_tabular_spill(self, tmp_path):
        empty = tmp_path / "analysis" / "empty.csv"
        empty.parent.mkdir(parents=True)
        empty.write_bytes(b"\r\n")
        r = _fn(table_query)(str(empty), where=["user=x"])
        assert r["success"] is False
        assert r.get("gate") == "empty_tabular"

    def test_output_csv_refuses_evidence_path(self, siem_xlsx):
        with pytest.raises(ValueError):
            _fn(table_query)(siem_xlsx, sheet="Alerts",
                             output_csv="/mnt/host01/out.csv")


class TestPivot:
    def test_group_counts(self, siem_xlsx):
        r = _fn(table_pivot)(siem_xlsx, group_by=["src_ip", "dst_ip"],
                             sheet="Alerts")
        assert r["groups"][0] == {"src_ip": "10.0.0.5",
                                  "dst_ip": "203.0.113.9", "count": 2}
        assert r["distinct_groups"] == 2

    def test_pivot_with_where(self, events_csv):
        r = _fn(table_pivot)(events_csv, group_by=["user"],
                             where=["event_id=4624"])
        assert r["groups"] == [{"user": "j.doe", "count": 2}]


class TestGrep:
    def test_ioc_sweep_across_sheets(self, siem_xlsx):
        r = _fn(table_grep)(siem_xlsx, r"203\.0\.113\.9")
        assert r["hit_count"] == 2
        assert all("dst_ip" in h["_matched_columns"] for h in r["hits"])
        assert r["hits"][0]["_sheet"] == "Alerts"

    def test_jsonl_grep(self, cloud_jsonl):
        r = _fn(table_grep)(cloud_jsonl, "ConsoleLogin")
        assert r["hit_count"] == 1
        assert r["hits"][0]["userIdentity"] == "admin"

    def test_bad_regex(self, events_csv):
        r = _fn(table_grep)(events_csv, "[unclosed")
        assert r["success"] is False


class TestScanBound:
    """A scan reads every row unless an operator bounds it; a bounded scan
    says how far it read, and finding nothing before the bound is
    inconclusive, not a negative."""

    @pytest.fixture()
    def timeline(self, tmp_path):
        p = tmp_path / "CORP-DC01-timeline.csv"
        rows = [f"2031-01-0{1 + i % 9} 10:00:{i:02d},logon,user{i:02d},{i}" for i in range(12)]
        rows[10] = "2031-01-09 10:00:10,logon,jane.doe,10"
        p.write_text("time,event,user,n\n" + "\n".join(rows) + "\n", encoding="utf-8")
        return str(p)

    def test_the_whole_file_is_scanned_by_default(self, timeline):
        r = _fn(table_grep)(timeline, "jane\\.doe")
        assert r["hit_count"] == 1 and r["scan_capped"] is False
        assert r["scanned_rows"] == 12 and "inconclusive" not in r

    def test_a_bounded_scan_that_found_nothing_is_inconclusive(self, timeline, monkeypatch):
        import tools.tabular as tabular
        monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 5)
        r = _fn(table_grep)(timeline, "jane\\.doe")
        assert r["hit_count"] == 0 and r["scan_capped"] is True and r["scanned_rows"] == 5
        assert r["inconclusive"] is True and "first 5 rows" in r["note"]
        _fn(table_schema)(timeline)
        q = _fn(table_query)(timeline, where=["user=jane.doe"])
        assert q["matched_rows"] == 0 and q["valid_zero"] is False and q["inconclusive"] is True

    def test_a_query_holds_only_its_window_and_counts_every_match(self, timeline):
        _fn(table_schema)(timeline)
        r = _fn(table_query)(timeline, sort_by="n", descending=True, limit=3, offset=2)
        assert r["matched_rows"] == 12
        assert [row["n"] for row in r["rows"]] == ["9", "8", "7"]
        r = _fn(table_query)(timeline, limit=2, offset=1)
        assert r["matched_rows"] == 12 and [row["n"] for row in r["rows"]] == ["1", "2"]


def test_a_matched_cell_longer_than_the_cap_keeps_its_head_and_the_match(tmp_path, monkeypatch):
    """The trace then holds the matched text, and the view can show why the
    row matched; with the switch off the cell keeps its head."""
    p = tmp_path / "t.csv"
    long = "[4688 / 0x1250] A new process has been created " + "y" * 900 + " updater-task.exe /scheduled" + "z" * 100
    p.write_text("host,desc\nCORP-WS01," + long + "\nCORP-WS01,quiet\n", encoding="utf-8")
    r = _fn(table_grep)(str(p), r"updater-task\.exe", max_hits=5)
    cell = r["hits"][0]["desc"]
    assert cell.startswith("[4688 / 0x1250] A new process has been created") and "updater-task.exe /scheduled" in cell
    assert " … " in cell and len(cell) < 600
    monkeypatch.setenv("ATLAS_TABLE_CLIP_AT_MATCH", "0")
    r = _fn(table_grep)(str(p), r"updater-task\.exe", max_hits=5)
    assert r["hits"][0]["desc"] == long[:512] + "…"


def test_ragged_rows_are_counted_and_said_a_clean_file_says_nothing(tmp_path):
    """An export whose records carry their own field sets binds by
    position: the schema, a query and a pivot say how many rows differ
    from the header and that their columns may be misnamed. A file whose
    every row fits the header says nothing about it."""
    ragged = tmp_path / "ragged.csv"
    ragged.write_text(
        "num,date,time,action,src,dst\n"
        "1,2031-03-10,10:00:00,accept,10.0.0.5,203.0.113.9\n"
        "2,2031-03-10,10:00:01,accept\n"                       # two fields short
        "3,2031-03-10,10:00:02,drop,rule7,inzone,10.0.0.6,203.0.113.9\n"  # two fields long
        "4,2031-03-10,10:00:03,accept,10.0.0.7,203.0.113.9\n", encoding="utf-8")
    schema = table_schema(str(ragged))
    assert schema["success"] and schema["ragged_rows"] == 2 and schema["ragged_share"] == 0.5
    assert "bound to columns by position" in schema["ragged_note"] and "col<N>" in schema["ragged_note"]
    assert "read a few raw rows" in schema["ragged_note"]
    q = table_query(str(ragged), where=["action=accept"])
    assert q["success"] and q["ragged_rows"] == 2
    piv = table_pivot(str(ragged), group_by=["action"])
    assert piv["success"] and piv["ragged_rows"] == 2
    clean = tmp_path / "clean.csv"
    clean.write_text("num,date,action\n1,2031-03-10,accept\n2,2031-03-10,drop\n", encoding="utf-8")
    assert "ragged_rows" not in table_schema(str(clean))
    assert "ragged_rows" not in table_query(str(clean), where=["action=drop"])


def _ragged_log(path, rows=40, every=4):
    """An invented export: each ``every``-th record carries one field more
    than the header, so its later values sit one column to the right
    (``every`` 0: no such record). Two records per day of twenty days."""
    lines = ["time,host,action,src,dst,msg"]
    for i in range(rows):
        cells = [f"2031-03-{1 + i % 20:02d} 10:{i % 60:02d}:00", f"CORP-FW{i % 3:02d}", "accept",
                 f"10.0.0.{1 + i % 200}", "203.0.113.9", f"session {i} closed"]
        if every and i % every == 0:
            cells.insert(3, "rule7")
        lines.append(",".join(cells))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_the_ragged_note_leads_with_its_warning():
    """The note's first sentence is the whole warning with its step and fits
    the 120 characters a shrunk row view keeps of a string; the counts are
    the keys beside it, and the note names no place for the header (a
    format may carry it elsewhere than in the first row)."""
    from tools.tabular import _ragged_fields
    fields = _ragged_fields({"rows": 4, "ragged": 1})
    note = fields["ragged_note"]
    warning = note[:note.index(". ") + 1]
    assert len(warning) <= 119 and "bound to columns by position" in warning and "wrong name" in warning
    assert "read a few raw rows" in warning and "Ragged rows" in warning
    assert "more or fewer fields than the header" in note and "col<N>" in note and "first row" not in note
    assert (fields["ragged_rows"], fields["ragged_share"]) == (1, 0.25)


@pytest.mark.parametrize("survey", ["1", "0"])
def test_a_search_says_how_its_ragged_rows_were_bound(tmp_path, monkeypatch, survey):
    """table_grep on an export with ragged rows among its matches reports
    their count and share like the other table tools, on the counted route
    and on the capped scan, and under a time window or a page: those narrow
    the matches, not how the file's rows were bound. A file whose every row
    fits the header says nothing."""
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", survey)
    p = _ragged_log(tmp_path / "fw.csv")
    for kw in ({}, {"time_start": "2031-03-01", "time_end": "2031-03-05"}, {"order": "desc"}, {"offset": 0}):
        r = _fn(table_grep)(p, r"203\.0\.113\.9", **kw)
        assert r["success"] and (r["ragged_rows"], r["ragged_share"]) == (10, 0.25), kw
        assert "bound to columns by position" in r["ragged_note"], kw
    windowed = _fn(table_grep)(p, r"203\.0\.113\.9", time_start="2031-03-01", time_end="2031-03-05")
    assert (windowed["matched_rows"], windowed["matched_rows_all"]) == (10, 40)
    clean = _ragged_log(tmp_path / "clean.csv", every=0)
    for kw in ({}, {"time_start": "2031-03-01", "time_end": "2031-03-05"}):
        assert "ragged_rows" not in _fn(table_grep)(clean, r"203\.0\.113\.9", **kw), kw


def test_a_recount_keeps_the_window_and_the_page(tmp_path, monkeypatch):
    """Above the parse bound the matches are counted by line and the shown
    rows read back; a ragged one among them sends the count to the row loop.
    That recount is narrowed like the first count: a window returns its own
    matches beside the file's, a page the rows at its offset in time order."""
    monkeypatch.setenv("ATLAS_TABLE_FULL_PARSE_LINES", "5")
    clean = _ragged_log(tmp_path / "clean.csv", rows=200, every=0)
    assert _fn(table_grep)(clean, r"203\.0\.113\.9", offset=0, max_hits=5)["count_path"] == "grep-lines"
    p = _ragged_log(tmp_path / "fw.csv", rows=200)
    w = _fn(table_grep)(p, r"203\.0\.113\.9", time_start="2031-03-01", time_end="2031-03-02")
    assert w["count_path"] == "rows" and (w["matched_rows"], w["matched_rows_all"]) == (20, 200)
    assert w["selection"] == "all" and {h["time"][:10] for h in w["hits"]} == {"2031-03-01", "2031-03-02"}
    assert w["ragged_rows"] == 50
    page = _fn(table_grep)(p, r"203\.0\.113\.9", offset=0, max_hits=5)
    assert page["count_path"] == "rows" and page["selection"] == "page" and page["matched_rows"] == 200
    assert [h["_n"] for h in page["hits"]] == [1, 2, 3, 4, 5]
    assert {h["time"][:10] for h in page["hits"]} == {"2031-03-01"}


_RAGGED = ("num;date;time;action;src;dst\n"
           "1;2031-03-10;10:00:00;accept;10.0.0.5;203.0.113.9\n"
           "2;2031-03-10;10:00:01;accept\n"                                  # two fields short
           "3;2031-03-10;10:00:02;drop;rule7;inzone;10.0.0.6;203.0.113.9\n"  # two fields long
           "4;2031-03-10;10:00:03;accept;10.0.0.7;203.0.113.9\n")


@pytest.mark.parametrize("sep", [";", "\t", "|"])
def test_a_ragged_table_of_another_separator_binds_its_columns(tmp_path, monkeypatch, sep):
    """Records that leave fields out or append some agree on no count of
    their separator. The header's separator still splits them, and the row
    loop, the search and the estate count read the same columns."""
    import tools.tabular as tabular
    p = tmp_path / "ragged.csv"
    p.write_text(_RAGGED.replace(";", sep), encoding="utf-8")
    schema = table_schema(str(p))
    sheet = schema["sheets"]["-"]
    assert sheet["columns"] == ["num", "date", "time", "action", "src", "dst"]
    assert sheet["time_columns"] == ["date", "time"]
    assert schema["ragged_rows"] == 2 and schema["ragged_share"] == 0.5
    q = table_query(str(p), where=["action=accept"])
    assert q["success"] and q["matched_rows"] == 3
    g = table_grep(str(p), "accept")
    assert [h["_row"] for h in g["hits"]] == [r["_row"] for r in q["rows"]] == [1, 2, 4]
    took = []
    real = tabular._count_native
    monkeypatch.setattr(tabular, "_count_native", lambda path, plan: took.append(real(path, plan)) or took[-1])
    counted = tabular.count_indicators(str(tmp_path), ["ip:203.0.113.9"], ["ragged.csv"])
    assert took and took[0] is not None                      # counted by the native pass, not declined
    assert counted["counts"]["ip:203.0.113.9"]["ragged.csv"] == {
        "full": 3, "name": 0, "first": "2031-03-10 10:00:00", "last": "2031-03-10 10:00:03"}


class TestCsvDialect:
    """The one separator rule every delimited reader shares."""

    @staticmethod
    def _dialect(sample):
        from core.input_kind import csv_dialect
        return csv_dialect(sample)

    def test_records_that_agree_on_no_count_take_the_headers_separator(self):
        assert self._dialect(_RAGGED).delimiter == ";"

    def test_a_character_once_per_record_that_the_header_lacks_is_not_the_separator(self):
        sample = "num;date;time;action;src\n" + "".join(
            f"{i};2031-03-10;10:00:{i:02d},120;accept{';10.0.0.5' * (i % 3)}\n" for i in range(24))
        assert self._dialect(sample).delimiter == ";"

    def test_a_separator_no_later_line_carries_changes_nothing(self):
        import csv
        sample = "http://example.com/a;b\n" + "".join(f"http://example.com/p{i}\n" for i in range(6))
        assert self._dialect(sample) is csv.excel

    def test_a_blank_after_every_separator_is_skipped(self):
        d = self._dialect("a; b; c\n1; 2; 3\n4; 5\n6; 7; 8; 9\n1; 2; 3\n")
        assert d.delimiter == ";" and d.skipinitialspace is True
        assert self._dialect(_RAGGED).skipinitialspace is False

    def test_a_table_that_reads_right_keeps_its_found_dialect(self):
        d = self._dialect("name;'note'\n'a; b';'x'\n'c';'y; z'\n'd';'w'\n")
        assert (d.delimiter, d.quotechar) == (";", "'")

    def test_an_exact_tie_keeps_the_comma(self):
        # Two of each on the first line, each in every later line: the
        # same count and the same share, so nothing argues for a change.
        sample = "seen; first, last; count, note\n" + "".join(
            (f"10.0.0.{i}; a, b\n" if i % 2 else f"10.0.0.{i}, a; b; c\n") for i in range(8))
        assert self._dialect(sample).delimiter == ","

    def test_a_title_line_does_not_outvote_the_records(self):
        # The records agree on ";" and carry decimal commas; the title
        # holds one comma, fewer than the records hold separators.
        import csv
        import io
        sample = "Report, generated 2031-03-10\n" + "".join(
            f"{i};2031-03-10;0,5;{'1,5' if i % 3 else 'n/a'}\n" for i in range(30))
        d = self._dialect(sample)
        assert d.delimiter == ";"
        assert len(list(csv.reader(io.StringIO(sample), d))[1]) == 4


def test_headers_cached_under_an_earlier_header_rule_are_read_again(tmp_path):
    """The schema cache key names the rule the columns were read by: an
    entry written under another rule is not this file's columns, so a query
    by column reads the header again and is not refused on the stale one."""
    import os
    import tools.tabular as tabular
    case = tmp_path / "case"
    for d in ("evidence", "analysis", ".atlas"):
        (case / d).mkdir(parents=True)
    p = case / "evidence" / "ragged.csv"
    p.write_text(_RAGGED, encoding="utf-8")
    st = os.stat(p)
    earlier = f"{os.path.abspath(p)}|{int(st.st_mtime_ns)}:{st.st_size}|"
    assert tabular._schema_cache_key(str(p), None) == f"{earlier}|{tabular._HEADER_RULE}"
    stale = {"columns": ["num;date;time;action;src;dst"], "path": os.path.abspath(p), "sheet": None}
    (case / ".atlas" / "tabular_schema_cache.json").write_text(json.dumps({earlier: stale}), encoding="utf-8")
    assert tabular._peek_headers(str(p)) == ["num", "date", "time", "action", "src", "dst"]
    q = table_query(str(p), where=["action=accept"])
    assert q["success"] and q["matched_rows"] == 3


# W3C extended and Zeek logs name their columns in a fields directive, after
# other "#" lines and never on line 1. Fixtures written for these tests.
_IIS_FIELDS = "date time s-ip cs-method cs-uri-stem c-ip sc-status"
_IIS_HEAD = ("#Software: Microsoft Internet Information Services 10.0\r\n"
             "#Version: 1.0\r\n"
             "#Date: 2031-01-01 00:00:00\r\n"
             f"#Fields: {_IIS_FIELDS}\r\n")
_IIS = (_IIS_HEAD
        + "2031-01-01 00:00:01 10.0.0.5 GET /index.htm 203.0.113.7 200\r\n"
          "2031-01-01 00:00:02 10.0.0.5 POST /app/upload.aspx 203.0.113.9 200\r\n"
        + _IIS_HEAD.replace("00:00:00", "06:00:00")          # the service restarted
        + "2031-01-01 06:00:03 10.0.0.5 GET /login.aspx 203.0.113.7 404\r\n")


class TestDirectiveLogs:
    def test_an_iis_log_reads_its_records_under_the_directive_names(self, tmp_path):
        p = tmp_path / "u_ex310101.log"
        p.write_bytes(_IIS.encode("utf-8"))
        schema = table_schema(str(p))
        assert schema["success"] and schema["format"] == "csv", schema
        sheet = schema["sheets"]["-"]
        assert sheet["columns"] == _IIS_FIELDS.split() and sheet["rows"] == 3
        assert sheet["time_columns"] == ["date", "time"]
        assert sheet["time_span"] == {"first": "2031-01-01 00:00:01", "last": "2031-01-01 06:00:03"}
        assert schema["directives"] == _IIS_HEAD.splitlines()
        assert "ragged_rows" not in schema
        q = table_query(str(p), where=["c-ip=203.0.113.9"])
        assert q["matched_rows"] == 1 and q["rows"][0]["cs-uri-stem"] == "/app/upload.aspx"
        # A word only directive lines hold matches no row.
        assert table_grep(str(p), "Microsoft")["hit_count"] == 0
        # The search numbers records as the query does: a directive line is
        # no record, so the row after the restart block is the third.
        g = table_grep(str(p), r"203\.0\.113\.7")
        assert g["count_path"] == "rows" and g["matched_rows"] == 2
        assert [h["_row"] for h in g["hits"]] == [1, 3]
        assert [r["_row"] for r in table_query(str(p), where=["c-ip=203.0.113.7"])["rows"]] == [1, 3]

    def test_a_later_fields_directive_names_the_columns_after_it(self, tmp_path):
        (tmp_path / ".atlas").mkdir()               # a case: table_schema caches the header for the bind gate
        p = tmp_path / "u_ex310102.log"
        p.write_text(_IIS_HEAD
                     + "2031-01-02 00:00:01 10.0.0.5 GET /index.htm 203.0.113.7 200\n"
                     + f"#Fields: {_IIS_FIELDS} cs-host\n"
                     + "2031-01-02 00:00:02 10.0.0.5 GET /index.htm 203.0.113.9 200 www.example.com\n",
                     encoding="utf-8")
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["columns"] == _IIS_FIELDS.split() + ["cs-host"]
        assert "ragged_rows" not in schema
        q = table_query(str(p), where=["cs-host=www.example.com"])
        assert q["success"] and q["matched_rows"] == 1, q
        assert q["rows"][0]["c-ip"] == "203.0.113.9" and q["rows"][0]["_row"] == 2
        first = table_query(str(p), where=["c-ip=203.0.113.7"])["rows"][0]
        assert "cs-host" not in first and first["sc-status"] == "200"

    def test_a_log_with_no_record_yet_still_names_its_columns(self, tmp_path):
        p = tmp_path / "u_ex310103.log"
        p.write_text(_IIS_HEAD, encoding="utf-8")
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["columns"] == _IIS_FIELDS.split() and schema["sheets"]["-"]["rows"] == 0

    def test_a_tracking_log_keeps_a_quoted_comma_in_one_field(self, tmp_path):
        p = tmp_path / "MSGTRK2031010100-1.LOG"
        p.write_text("#Software: Microsoft Exchange Server\n"
                     "#Version: 15.02.1118.040\n"
                     "#Log-type: Message Tracking Log\n"
                     "#Date: 2031-01-01T00:00:00.000Z\n"
                     "#Fields: date-time,client-ip,server-hostname,event-id,recipient-address,message-subject\n"
                     '2031-01-01T00:00:01.123Z,10.0.0.8,CORP-MX01,RECEIVE,jane.doe@example.com,"Invoice, January"\n'
                     "2031-01-01T00:00:02.456Z,10.0.0.2,CORP-MX01,DELIVER,jane.doe@example.com,Minutes\n",
                     encoding="utf-8")
        schema = table_schema(str(p))
        sheet = schema["sheets"]["-"]
        assert sheet["rows"] == 2 and sheet["time_columns"] == ["date-time"] and "ragged_rows" not in schema
        q = table_query(str(p), where=["event-id=RECEIVE"])
        assert q["rows"][0]["message-subject"] == "Invoice, January"

    def test_a_zeek_log_reads_tab_records_and_no_directive_as_a_row(self, tmp_path):
        p = tmp_path / "http.log"
        p.write_text("#separator \\x09\n"
                     "#set_separator\t,\n"
                     "#path\thttp\n"
                     "#open\t2031-01-01-00-00-00\n"
                     "#fields\tts\tuid\tid.orig_h\tuser_agent\tstatus_code\n"
                     "#types\ttime\tstring\taddr\tstring\tcount\n"
                     "1924992001.000000\tC1\t10.0.0.5\tcurl/8.0\t200\n"
                     # A value that opens with a quote: a tab writer quotes nothing.
                     '1924992002.000000\tC2\t10.0.0.6\t"><script>x</script>\t404\n'
                     "#close\t2031-01-01-01-00-00\n", encoding="utf-8")
        schema = table_schema(str(p))
        sheet = schema["sheets"]["-"]
        assert sheet["columns"] == ["ts", "uid", "id.orig_h", "user_agent", "status_code"]
        assert sheet["rows"] == 2 and "ragged_rows" not in schema
        assert schema["directives"][-1].startswith("#types") and len(schema["directives"]) == 6
        row = table_query(str(p), where=["uid=C2"])["rows"][0]
        assert row["user_agent"] == '"><script>x</script>' and row["status_code"] == "404"

    def test_a_firewall_log_with_a_blank_line_after_its_fields(self, tmp_path):
        p = tmp_path / "pfirewall.log"
        p.write_text("#Version: 1.5\n"
                     "#Software: Microsoft Windows Firewall\n"
                     "#Time Format: Local\n"
                     "#Fields: date time action protocol src-ip dst-ip src-port dst-port\n"
                     "\n"
                     "2031-01-01 00:00:01 DROP TCP 203.0.113.7 10.0.0.5 51515 3389\n"
                     "2031-01-01 00:00:02 ALLOW UDP 10.0.0.5 10.0.0.1 53000 53\n", encoding="utf-8")
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["rows"] == 2 and "#Time Format: Local" in schema["directives"]
        q = table_query(str(p), where=["dst-port=3389"])
        assert q["matched_rows"] == 1 and q["rows"][0]["action"] == "DROP"

    def test_a_space_separated_value_that_opens_with_a_quote_stays_as_written(self, tmp_path):
        p = tmp_path / "u_ex310104.log"
        p.write_text(_IIS_HEAD
                     + '2031-01-04 00:00:01 10.0.0.5 GET /"><script> 203.0.113.7 400\n'
                     + '2031-01-04 00:00:02 10.0.0.5 GET "><script> 203.0.113.8 400\n'
                     + "2031-01-04 00:00:03 10.0.0.5 GET /index.htm 203.0.113.9 200\n", encoding="utf-8")
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["rows"] == 3 and "ragged_rows" not in schema
        rows = table_query(str(p), where=["s-ip=10.0.0.5"])["rows"]
        assert [r["cs-uri-stem"] for r in rows] == ['/"><script>', '"><script>', "/index.htm"]
        assert [r["c-ip"] for r in rows] == ["203.0.113.7", "203.0.113.8", "203.0.113.9"]

    def test_a_space_separated_log_that_quotes_its_strings_reads_them_whole(self, tmp_path):
        p = tmp_path / "proxy.log"
        p.write_text("#Software: Example Proxy 7.3\n"
                     "#Version: 1.0\n"
                     "#Fields: date time c-ip cs(User-Agent) cs-categories sc-status\n"
                     '2031-01-01 00:00:01 10.0.0.5 "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" '
                     '"Technology/Internet" 200\n'
                     '2031-01-01 00:00:02 10.0.0.6 "curl/8.0" "Technology/Internet" 200\n', encoding="utf-8")
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["rows"] == 2 and "ragged_rows" not in schema
        rows = table_query(str(p), where=["sc-status=200"])["rows"]
        assert rows[0]["cs(User-Agent)"] == "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        assert rows[0]["cs-categories"] == "Technology/Internet" and rows[0]["sc-status"] == "200"
        assert rows[1]["cs(User-Agent)"] == "curl/8.0" and rows[1]["c-ip"] == "10.0.0.6"

    def test_a_capped_search_settles_no_alternative_on_a_directive_line(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATLAS_TABLE_SURVEY", "0")  # the search before the count pass
        p = tmp_path / "u_ex310105.log"
        p.write_bytes(_IIS.encode("utf-8"))
        r = table_grep(str(p), r"Microsoft|203\.0\.113\.7", max_hits=1)
        assert r["hit_cap_reached"] is True and r["hit_count"] == 1
        assert r["alternatives"]["matched"] == [r"203\.0\.113\.7"]
        assert r["alternatives"]["unmatched"] == ["Microsoft"]

    def test_the_estate_count_reads_a_directive_log_natively(self, tmp_path, monkeypatch):
        import tools.tabular as tabular
        (tmp_path / "u_ex310106.log").write_bytes(_IIS.encode("utf-8"))
        took = []
        real = tabular._count_native
        monkeypatch.setattr(tabular, "_count_native", lambda path, plan: took.append(real(path, plan)) or took[-1])
        iocs = ["ip:203.0.113.7", "domain:Microsoft", "ip:203.0.113.9"]
        native = tabular.count_indicators(str(tmp_path), iocs, ["u_ex310106.log"])
        assert took and took[0] is not None                  # counted by the native pass, not declined
        assert native["counts"]["ip:203.0.113.7"]["u_ex310106.log"] == {
            "full": 2, "name": 0, "first": "2031-01-01 00:00:01", "last": "2031-01-01 06:00:03"}
        assert native["counts"]["domain:Microsoft"] == {}    # held by directive lines only
        monkeypatch.setenv("ATLAS_ESTATE_COUNT_NATIVE", "0")
        assert tabular.count_indicators(str(tmp_path), iocs, ["u_ex310106.log"]) == native

    def test_the_native_count_skips_a_first_directive_behind_a_byte_order_mark(self, tmp_path):
        import tools.tabular as tabular
        p = tmp_path / "MSGTRK2031010200-1.LOG"
        p.write_bytes(b"\xef\xbb\xbf" + (
            "#Software: Microsoft Exchange Server\r\n"
            "#Version: 15.02.1118.040\r\n"
            "#Fields: date-time,client-ip,event-id,recipient-address\r\n"
            "2031-01-02T00:00:01.123Z,10.0.0.8,RECEIVE,jane.doe@example.com\r\n"
            "2031-01-02T00:00:02.456Z,10.0.0.8,DELIVER,jane.doe@example.com\r\n").encode("utf-8"))
        plan = [("x", "full", ["microsoft"]), ("y", "full", ["jane.doe@example.com"])]
        out = tabular._count_native(str(p), plan)
        assert out is not None and out[0]["rows"] == 0
        assert out[1] == {"rows": 2, "first": "2031-01-02 00:00:01", "last": "2031-01-02 00:00:02"}

    def test_a_later_block_column_binds_before_any_schema_call(self, tmp_path):
        import tools.tabular as tabular
        (tmp_path / ".atlas").mkdir()               # a case: the first bind caches the header
        p = tmp_path / "u_ex310107.log"
        p.write_text(_IIS_HEAD
                     + "2031-01-02 00:00:01 10.0.0.5 GET /index.htm 203.0.113.7 200\n"
                     + f"#Fields: {_IIS_FIELDS} cs-host\n"
                     + "2031-01-02 00:00:02 10.0.0.5 GET /index.htm 203.0.113.9 200 www.example.com\n",
                     encoding="utf-8")
        assert table_query(str(p), where=["c-ip=203.0.113.7"])["matched_rows"] == 1
        assert tabular._peek_headers(str(p)) == _IIS_FIELDS.split() + ["cs-host"]
        q = table_query(str(p), where=["cs-host=www.example.com"])
        assert q["success"] and q["matched_rows"] == 1 and q["rows"][0]["_row"] == 2, q

    def test_logs_joined_with_their_byte_order_marks_read_each_directive_as_one(self, tmp_path, monkeypatch):
        import tools.tabular as tabular
        bom = b"\xef\xbb\xbf"
        head = "#Software: Microsoft Exchange Server\r\n#Version: 15.02.1118.040\r\n"
        p = tmp_path / "MSGTRK20310103-joined.LOG"
        p.write_bytes(
            bom + (head + "#Fields: date-time,client-ip,event-id,recipient-address\r\n"
                   "2031-01-03T00:00:01.123Z,10.0.0.8,RECEIVE,jane.doe@example.com\r\n").encode("utf-8")
            + bom + (head + "#Fields: date-time,client-ip,event-id,recipient-address,message-subject\r\n"
                     "2031-01-03T00:00:02.456Z,10.0.0.8,DELIVER,jane.doe@example.com,Invoice\r\n").encode("utf-8"))
        schema = table_schema(str(p))
        assert schema["sheets"]["-"]["rows"] == 2 and "ragged_rows" not in schema, schema
        assert schema["sheets"]["-"]["columns"][-1] == "message-subject"
        assert table_query(str(p), where=["message-subject=Invoice"])["matched_rows"] == 1
        assert table_grep(str(p), "Exchange")["hit_count"] == 0
        iocs = ["domain:Microsoft", "email:jane.doe@example.com"]
        native = tabular.count_indicators(str(tmp_path), iocs, [p.name])
        assert native["counts"]["domain:Microsoft"] == {}
        assert native["counts"]["email:jane.doe@example.com"][p.name]["full"] == 2
        monkeypatch.setenv("ATLAS_ESTATE_COUNT_NATIVE", "0")
        assert tabular.count_indicators(str(tmp_path), iocs, [p.name]) == native


# ── a published format's column definitions come with its schema ───────────

MFTECMD_HEADER = ("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,"
                  "Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,"
                  "SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,"
                  "LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,"
                  "SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents")
MFTECMD_ROW = ("71,3,True,5,5,.\\Users\\jane.doe\\Downloads,invoice.exe,.exe,4096,1,,False,False,False,False,False,"
               "False,Archive,DosWindows,2031-03-01 08:00:00.1234567,,2031-03-02 07:45:00.0000000,,"
               "2031-03-02 07:45:00.0000000,,2031-03-03 09:30:00.0000000,,1024,2048,270,,,")
EVTXECMD_HEADER = ("RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,"
                   "Computer,ChunkNumber,UserId,MapDescription,UserName,RemoteHost,PayloadData1,PayloadData2,"
                   "PayloadData3,PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,"
                   "Keywords,ExtraDataOffset,Payload")
EVTXECMD_ROW = ("1,1,2031-03-04 10:15:00.0000000,4624,LogAlways,Microsoft-Windows-Security-Auditing,Security,4,8,"
                "CORP-DC01.example.com,0,,Successful logon,EXAMPLE\\jane.doe,10.0.0.5,Target: jane.doe,,,,,,,False,"
                "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx,Audit success,0,{}")
L2T_HEADER = "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra"
L2T_ROW = ("03/04/2031,10:15:00,UTC,M...,FILE,NTFS Creation Time,Content Modification Time,-,CORP-DC01,invoice.exe,"
           "invoice.exe,2,/Users/jane.doe/Downloads/invoice.exe,71,-,filestat,-")


@pytest.mark.parametrize("fmt,header,row", [
    ("mftecmd", MFTECMD_HEADER, MFTECMD_ROW), ("evtxecmd", EVTXECMD_HEADER, EVTXECMD_ROW),
    ("l2tcsv", L2T_HEADER, L2T_ROW)])
def test_a_published_formats_schema_carries_its_column_definitions(tmp_path, fmt, header, row):
    from core.contents_index import FORMAT_NOTES
    p = tmp_path / f"{fmt}.csv"
    p.write_text(header + "\n" + row + "\n", encoding="utf-8")
    schema = table_schema(str(p))
    assert schema["success"] and schema["format_notes"] == {fmt: FORMAT_NOTES[fmt]}
    keys = list(schema)
    assert keys.index("format_notes") == keys.index("format") + 1 < keys.index("sheets")


def test_a_header_of_no_published_format_gets_no_notes_and_a_workbook_sheet_gets_its_own(tmp_path):
    plain = tmp_path / "plain.csv"
    plain.write_text("num,date,time,action\n1,2031-03-10,10:00:00,accept\n", encoding="utf-8")
    assert "format_notes" not in table_schema(str(plain))
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "events"
    ws.append(EVTXECMD_HEADER.split(","))
    ws.append(EVTXECMD_ROW.split(","))
    other = wb.create_sheet("notes")
    other.append(["who", "what"])
    other.append(["jane.doe", "exported the log"])
    book = tmp_path / "export.xlsx"
    wb.save(book)
    assert list(table_schema(str(book))["format_notes"]) == ["evtxecmd"]


def test_a_header_with_a_byte_order_mark_is_still_its_format(tmp_path):
    from core.contents_index import _sniff, published_format
    p = tmp_path / "mft_bom.csv"
    p.write_bytes(b"\xef\xbb\xbf" + (MFTECMD_HEADER + "\n" + MFTECMD_ROW + "\n").encode("utf-8"))
    assert list(table_schema(str(p))["format_notes"]) == ["mftecmd"]
    assert published_format(["\ufeffEntryNumber", " ParentPath ", "FILENAME", "FileSize"]) == "mftecmd"
    assert published_format(["EntryNumber", "ParentPath"]) == "" and published_format(None) == ""
    assert _sniff(p)[0] == "mftecmd"


def test_the_notes_are_definitions_and_short():
    """What a column means, never what a value suggests: no verdict words,
    and each note short enough to sit in the head of a small output."""
    import re
    from core.contents_index import FORMAT_NOTES
    assert set(FORMAT_NOTES) == {"l2tcsv", "evtxecmd", "mftecmd"}
    for fmt, note in FORMAT_NOTES.items():
        assert not re.search(r"(?i)suspicious|timestomp|indicat|malicious|attacker|anomal", note), fmt
        assert len(note) <= 620, (fmt, len(note))


def test_the_format_notes_and_the_ragged_note_both_survive_the_smallest_output_cut(tmp_path):
    """The schema of a wide, ragged table of a published format, rendered as
    the model gets it and cut at the smallest limit a session's window
    gives: the format's definitions (the head) and the ragged-row note (the
    tail) are both whole."""
    from agent.toolbox import _truncate
    from core.contents_index import FORMAT_NOTES
    from core.llm_check import MIN_SENSIBLE_WINDOW, limits_for_window
    smallest = limits_for_window(MIN_SENSIBLE_WINDOW // 2).tool_output_chars
    assert smallest == min(limits_for_window(w).tool_output_chars for w in (8_000, 64_000, 200_000, 1_000_000))
    p = tmp_path / "analysis_exports_corp-dc01_mft_output_listing.csv"
    short = ",".join(MFTECMD_ROW.split(",")[:20])                    # fewer fields than the header
    p.write_text(MFTECMD_HEADER + "\n" + "\n".join([MFTECMD_ROW] * 3 + [short] * 2) + "\n", encoding="utf-8")
    schema = table_schema(str(p))
    assert schema["ragged_rows"] == 2
    rendered = json.dumps({"_atlas_call_id": 4711, **schema}, indent=2, ensure_ascii=False)
    assert len(rendered) > smallest
    cut = _truncate(rendered, smallest)
    assert "characters omitted" in cut
    assert json.dumps(FORMAT_NOTES["mftecmd"], ensure_ascii=False) in cut
    assert json.dumps(schema["ragged_note"], ensure_ascii=False) in cut
    assert '"ragged_rows": 2' in cut

"""The recurring-indicator scan and its report gate (core.ioc_pivots,
tools.reasoning.reason_pre_report_check): the blocker asks for a ruling (a
finding for what bears on the case, a disposition for the rest), the
report's Limitations list what only a disposition ruled out, and the scan
reads no value that is not an indicator: a command line, the head of an
OID or a version string, the case's own image digests, a URL cut short
beside its whole. Each rule has the demand it must still make. Invented
fixtures only (CORP-WS01, 203.0.113.x, example.com, dates in 2031)."""
from __future__ import annotations

import hashlib
import json
from unittest.mock import patch

from core.entities import extract
from core.indicators import _found
from core.ioc_pivots import ruled_out_without_finding, unrecorded_evidence_indicators


def _tc(cid, text, cmd=""):
    return {"type": "tool_call", "call_id": cid, "success": True, "cmd": cmd, "stdout_excerpt": text}


def _vals(entries, case_dir=None):
    return {d["value"] for d in unrecorded_evidence_indicators(entries, case_dir, min_calls=3)}


# the blocker asks for a ruling, and a disposition is one.

def _check(tmp_path, texts, extra=(), cite=True):
    from core.execution_log import ExecutionLog
    from tools.reasoning import reason_pre_report_check
    inst = ExecutionLog()
    inst.configure("GATE", str(tmp_path / "trace.json"))
    inst.record_dair_call("Triage", "", False, "", "", "stay", "")
    for name in ("reason_plan", "reason_hypothesize", "reason_synthesize"):
        inst.record_reason_call(name, True, "ok", {})
    cids = [inst.record_tool_call("tshark -r capture", True, False, 0, 0, stdout_excerpt=t) for t in texts]
    for content in extra:
        inst.record_agent_message(content, cids[:1] if cite else [], kind="disposition", rules_out=_listing(content))
    with patch("core.execution_log.log", inst), patch.object(inst, "case_dir", return_value=str(tmp_path)), \
            patch("core.coverage_ledger.ready_for_degraded_exit", return_value=True):
        return [i for i in reason_pre_report_check()["blocking_issues"] if "Indicators recur" in i]


def test_the_blocker_names_the_disposition_route_and_one_disposition_clears_it(tmp_path):
    texts = ["beacon to update.example.com from 203.0.113.9"] * 3
    (issue,) = _check(tmp_path, texts)
    assert "Rule the rest out in one disposition" in issue and "rules them benign" not in issue
    assert "Record a finding for each that bears on the case" in issue
    said = "203.0.113.9 and update.example.com are the vendor's update service: no indicator"
    (tmp_path / "b").mkdir()
    assert not _check(tmp_path / "b", texts, extra=[said])
    # Cited no call that showed them, it rules on nothing, and the blocker
    # says so for each value, with a call that does show it.
    (tmp_path / "c").mkdir()
    (blind,) = _check(tmp_path / "c", texts, extra=[said], cite=False)
    assert "203.0.113.9 (ip; disposition call 8 cites no call that showed or searched it; call 5 shows it)" in blind
    assert "citing in input_call_ids the calls that showed or searched it" in blind


def test_the_limitations_list_what_only_a_disposition_ruled_out():
    seen = [_tc(i, "logon from 203.0.113.9 and 203.0.113.44") for i in (1, 2, 3)]
    ruled = _rd(9, "203.0.113.9 is the site's own VPN gateway: no indicator", [2])
    finding = {"type": "finding", "call_id": 10, "description": "The intruder logged on from 203.0.113.44."}
    out = ruled_out_without_finding(seen + [ruled, finding])
    assert out == [{"value": "203.0.113.9", "kind": "ip", "calls": 3, "disposition": 9,
                    "reason": "203.0.113.9 is the site's own VPN gateway: no indicator",
                    "grounded": True, "rests_on": []}]


def test_the_report_states_the_line(tmp_path, monkeypatch):
    from core.investigation_exit import open_limit_lines
    entries = [_tc(i, "logon from 203.0.113.9") for i in (1, 2, 3)] + [
        _rd(9, "203.0.113.9 is the site's own VPN gateway", [1])]
    monkeypatch.setattr("core.execution_log.trace_entries", lambda case_dir: entries)
    lines = [x for x in open_limit_lines(tmp_path) if x.startswith("Recurring values ruled out")]
    assert lines == ["Recurring values ruled out without a finding (1): 203.0.113.9 (ip) - disposition call 9: "
                     "203.0.113.9 is the site's own VPN gateway"]


def test_the_line_says_a_clause_once_for_every_value_it_rules_out(tmp_path, monkeypatch):
    from core.investigation_exit import open_limit_lines
    entries = [_tc(i, "logon from 203.0.113.9 and 203.0.113.44, then 203.0.113.80") for i in (1, 2, 3)] + [
        _rd(9, "203.0.113.9 and 203.0.113.44 are the site's own VPN gateways. 203.0.113.80 is the scanner.", [1]),
        _rd(11, "203.0.113.80: benign", [2])]
    monkeypatch.setattr("core.execution_log.trace_entries", lambda case_dir: entries)
    (line,) = [x for x in open_limit_lines(tmp_path) if x.startswith("Recurring values ruled out")]
    head, body = line.split(": ", 1)
    assert head == "Recurring values ruled out without a finding (3)"
    groups = dict(g.split(" - disposition call 9: ") for g in body.split("; "))       # the first ruling of each value
    assert {frozenset(values.split(", ")): clause for values, clause in groups.items()} == {
        frozenset({"203.0.113.9 (ip)", "203.0.113.44 (ip)"}): "203.0.113.9 and 203.0.113.44 are the site's own VPN gateways.",
        frozenset({"203.0.113.80 (ip)"}): "203.0.113.80 is the scanner."}


def test_a_long_clause_is_cut_at_a_word_end_and_never_down_to_nothing():
    from core.investigation_exit import RULED_OUT_CLAUSE_CHARS, _ruled_out_line
    head = "Recurring values ruled out without a finding (1): "
    prose = "203.0.113.9 is the gateway of the branch office " + "and carries its backup traffic " * 12
    row = {"value": "203.0.113.9", "kind": "ip", "calls": 3, "disposition": 9, "reason": prose.strip()}
    clause = _ruled_out_line([row]).removeprefix(head + "203.0.113.9 (ip) - disposition call 9: ")
    assert clause.endswith(" ...") and len(clause) <= RULED_OUT_CLAUSE_CHARS
    assert prose.startswith(clause[:-4] + " ")                                 # a whole word before the cut
    # A clause that is one word longer than the room (a URL) keeps its head.
    url = "https://files.example.com/" + "a" * 200
    for reason in (url, f"see {url} for the vendor's notice"):
        line = _ruled_out_line([{"value": url, "kind": "url", "calls": 3, "disposition": 9, "reason": reason}])
        clause = line.removeprefix(head + f"{url} (url) - disposition call 9: ")
        assert "https://files.example.com/aaaa" in clause and clause.endswith("a...")
        assert len(clause) <= RULED_OUT_CLAUSE_CHARS


# the head of an OID or a version string is no address; ip.port is.

def test_an_oid_or_a_version_string_is_no_address_and_an_address_with_its_port_is():
    for oid in ("1.3.6.1.4.1.311.2.1.15", "1.3.14.3.2.26", "{*.8086.3595.0.0.0.0}"):
        assert not [e for e in extract(oid) if e.startswith("ip:")], oid
    row = "IP 203.0.113.7.443 > 10.0.0.9.1055: Flags [P.]"
    assert {"ip:203.0.113.7", "ip:10.0.0.9"} <= extract(row)       # the shared pair with the row sighting:
    assert _found("ip", "203.0.113.7", row)                         # core.indicators._found reads it alike
    assert "203.0.113.7" in _vals([_tc(i, row) for i in (1, 2, 3)])


def test_a_network_identifier_is_no_indicator_but_its_hosts_are():
    rows = [_tc(i, "RuntimeVersion 15.0.0.0 then 15.0.0.7") for i in (1, 2, 3)]
    assert _vals(rows) == {"15.0.0.7"}


# the case's own image digests are no indicator; a plain evidence file's are.

def test_an_images_acquisition_digest_is_not_demanded_a_sample_files_digest_is(tmp_path):
    image = hashlib.md5(b"r2c image").hexdigest()
    sample = hashlib.sha256(b"r2c sample").hexdigest()
    (tmp_path / ".atlas").mkdir()
    (tmp_path / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": "evidence/corp-ws01.E01", "hash_preflight": {"success": True, "acquisition_hashes": {"md5": image}}}]}))
    (tmp_path / ".atlas" / "evidence_catalog.json").write_text(json.dumps({"units": {
        "u1": {"path": "evidence/payload.exe", "content_sha256": sample, "fingerprint_mode": "full"}}}))
    memory = hashlib.sha256(b"r2c memory").hexdigest()
    (tmp_path / ".atlas" / "coverage_ledger.json").write_text(json.dumps({"units": {
        "m1": {"id": "m1", "path": "evidence/corp-ws01.mem", "kind": "container"}}}))
    catalog = json.loads((tmp_path / ".atlas" / "evidence_catalog.json").read_text())
    catalog["units"]["m1"] = {"path": "evidence/corp-ws01.mem", "content_sha256": memory, "fingerprint_mode": "full"}
    (tmp_path / ".atlas" / "evidence_catalog.json").write_text(json.dumps(catalog))
    rows = [_tc(i, f"MD5: {image}\nSHA256 of the sample: {sample}\nSHA256 of the memory image: {memory}")
            for i in (1, 2, 3)]
    vals = _vals(rows, tmp_path)
    assert image not in vals and memory not in vals and sample in vals


# the command line is the run's own words.

def test_a_value_only_in_the_command_line_is_not_demanded():
    cmd = "rip.pl -r evidence/corp-ws01/NTUSER.DAT -p userassist --bn /opt/tools/baseline.reb"
    assert "baseline.reb" not in _vals([_tc(i, "UserAssist rows", cmd) for i in (1, 2, 3)])
    assert "baseline.reb" in _vals([_tc(i, "loaded /opt/tools/baseline.reb") for i in (1, 2, 3)])


# a URL cut short beside its whole in the same output.

def test_a_cut_url_beside_its_whole_is_dropped_and_apart_both_stay():
    same = [_tc(i, "https://www.ex https://www.example.com/a https://intranet/") for i in (1, 2, 3)]
    assert _vals(same) == {"https://www.example.com/a", "https://intranet/"}
    apart = [_tc(i, "https://www.ex") for i in (1, 2, 3)] + [_tc(i, "https://www.example.com/a") for i in (4, 5, 6)]
    assert {"https://www.ex", "https://www.example.com/a"} <= _vals(apart)


# a URL named without its query or its trailing slash is named.

def test_a_url_named_without_its_query_or_slash_is_ruled_on_a_deeper_path_is_not():
    rows = [_tc(i, "visited https://shop.example.com/p?id=1 and https://news.example.com/") for i in (1, 2, 3)]
    named = {"type": "finding", "call_id": 9,
             "description": "The user visited https://shop.example.com/p and https://news.example.com."}
    assert _vals(rows + [named]) == set()
    deeper = {"type": "finding", "call_id": 9, "description": "The user read https://news.example.com/x."}
    assert "https://news.example.com/" in _vals(rows + [deeper])


def test_a_large_spill_swept_by_bytes_reads_no_oid_head_and_keeps_an_address(tmp_path):
    from core.indicators import SPILL_READ_CHARS
    rows = []
    for i in (1, 2, 3):
        spill = tmp_path / f"strings{i}.txt"
        spill.write_text("1.3.6.1.4.1.311.2.1.15\n1.3.14.3.2.26\nconnect 203.0.113.9\n" + "x" * (SPILL_READ_CHARS + 10))
        rows.append(dict(_tc(i, "strings output, see the retained file"), stdout_file=str(spill)))
    vals = _vals(rows)
    assert "203.0.113.9" in vals and not {"1.3.6.1", "1.3.14.3", "4.1.311.2"} & vals


# The review's cut: only a value of a kind with an investigative handle blocks.

def test_a_file_name_or_a_private_address_is_mentioned_never_demanded():
    from core.ioc_pivots import describe_unrecorded_bulk, unrecorded_demand
    rows = [_tc(i, "svchost.exe and payload.dll ran; vpn 10.0.0.7; beacon to 203.0.113.9") for i in (1, 2, 3)]
    demand, bulk = unrecorded_demand(unrecorded_evidence_indicators(rows, None, min_calls=3))
    assert {d["value"] for d in demand} == {"203.0.113.9"}
    line = describe_unrecorded_bulk(bulk)
    assert all(v in line for v in ("svchost.exe (file)", "payload.dll (file)", "10.0.0.7 (ip)"))


def test_the_audit_lists_only_demandable_kinds_with_the_clause_that_names_each():
    rows = [_tc(i, "svchost.exe beacon to 203.0.113.77") for i in (1, 2, 3)]
    reason = "svchost.exe is the Windows service host. 203.0.113.77 is the scanner the site runs; " + "x" * 200
    ruled = _rd(9, reason)
    out = ruled_out_without_finding(rows + [ruled])
    assert [d["value"] for d in out] == ["203.0.113.77"]
    assert out[0]["reason"].startswith("203.0.113.77 is the scanner the site runs;") and len(out[0]["reason"]) <= 160


def test_one_extraction_serves_a_trace_version_and_a_new_call_reads_again(tmp_path):
    from core.ioc_pivots import _extracted_by_calls
    rows = [_tc(i, "beacon to 203.0.113.9") for i in (1, 2, 3)]
    first = _extracted_by_calls(rows, tmp_path)
    assert _extracted_by_calls(list(rows), tmp_path) is first
    assert _extracted_by_calls(rows + [_tc(4, "beacon to 203.0.113.10")], tmp_path) is not first


def test_private_addresses_never_hide_an_outside_one():
    from core.ioc_pivots import unrecorded_demand
    private = " ".join(f"10.0.0.{n}" for n in range(1, 16))
    rows = [_tc(i, f"hosts {private}; beacon to 203.0.113.9") for i in (1, 2, 3)]
    demand, bulk = unrecorded_demand(unrecorded_evidence_indicators(rows, None, min_calls=3))
    assert [d["value"] for d in demand] == ["203.0.113.9"] and len(bulk) == 15
    only_low = [_tc(i, "hosts 10.0.0.1 10.0.0.2") for i in (1, 2, 3)]
    assert unrecorded_demand(unrecorded_evidence_indicators(only_low, None, min_calls=3))[0] == []


# what the case holds changes without a tool call; an unchanged trace reads it again.

def test_a_mount_plan_digest_added_after_the_first_scan_is_dropped(tmp_path):
    image = hashlib.md5(b"plan image").hexdigest()
    (tmp_path / ".atlas").mkdir()
    plan = tmp_path / ".atlas" / "mount_plan.json"
    plan.write_text(json.dumps({"images": []}))
    rows = [_tc(i, f"MD5: {image}") for i in (1, 2, 3)]
    assert image in _vals(rows, tmp_path)
    plan.write_text(json.dumps({"images": [
        {"path": "evidence/corp-ws01.E01", "hash_preflight": {"success": True, "acquisition_hashes": {"md5": image}}}]}))
    assert image not in _vals(rows, tmp_path)


def test_a_container_the_ledger_takes_in_after_the_first_scan_loses_its_digest(tmp_path):
    memory = hashlib.sha256(b"ledger image").hexdigest()
    (tmp_path / ".atlas").mkdir()
    (tmp_path / ".atlas" / "evidence_catalog.json").write_text(json.dumps({"units": {
        "m1": {"path": "evidence/corp-ws01.mem", "content_sha256": memory, "fingerprint_mode": "full"}}}))
    rows = [_tc(i, f"SHA256: {memory}") for i in (1, 2, 3)]
    assert memory in _vals(rows, tmp_path)
    (tmp_path / ".atlas" / "coverage_ledger.json").write_text(json.dumps({"units": {
        "m1": {"id": "m1", "path": "evidence/corp-ws01.mem", "kind": "container"}}}))
    assert memory not in _vals(rows, tmp_path)


def test_a_case_file_written_after_the_first_scan_is_dropped(tmp_path):
    from core.ioc_pivots import _seen_by_calls
    rows = [_tc(i, "stager.dll beacon to 203.0.113.9") for i in (1, 2, 3)]
    assert "file:stager.dll" in _seen_by_calls(rows, tmp_path)
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "stager.dll").write_bytes(b"MZ")
    assert set(_seen_by_calls(rows, tmp_path)) == {"ip:203.0.113.9"}


def test_the_own_dashboard_url_written_after_the_first_scan_is_dropped(tmp_path):
    from core.ioc_pivots import _seen_by_calls
    url = "https://dash.example.com/case/CASE-A"
    rows = [_tc(i, f"open {url} then beacon to 203.0.113.9") for i in (1, 2, 3)]
    assert url.casefold() in _vals(rows, tmp_path)
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "dashboard.url").write_text(url + "\n")
    assert set(_seen_by_calls(rows, tmp_path)) == {"ip:203.0.113.9"}


def test_the_same_rows_in_two_cases_drop_a_case_file_only_where_it_is_one(tmp_path):
    from core.ioc_pivots import _seen_by_calls
    held, other = tmp_path / "case-a", tmp_path / "case-b"
    (held / "evidence").mkdir(parents=True)
    other.mkdir()
    (held / "evidence" / "stager.dll").write_bytes(b"MZ")
    rows = [_tc(i, "stager.dll beacon to 203.0.113.9") for i in (1, 2, 3)]
    assert "file:stager.dll" not in _seen_by_calls(rows, held)
    assert "file:stager.dll" in _seen_by_calls(rows, other)
    assert "file:stager.dll" not in _seen_by_calls(rows, held)


# ── grounded rulings, their marks, and the findings a ruled row sits beside ──

def _listing(content):
    """A disposition's rules_out listing every value its text names: these
    fixtures rule out what they name (the listing itself is pinned in
    test_unrecorded_indicators)."""
    from core.ioc_pivots import ioc_value
    return [{"value": ioc_value(e), "side": "third_party"} for e in sorted(extract(content))]


def _rd(cid, content, cites=()):
    return {"type": "investigation_narration", "kind": "disposition", "call_id": cid,
            "content": content, "input_call_ids": list(cites), "rules_out": _listing(content)}


def test_the_limitations_row_prefers_a_grounded_ruling_and_says_when_none_is():
    seen = [_tc(i, "logon from 203.0.113.9") for i in (1, 2, 3)]
    blind, cited = _rd(9, "203.0.113.9 is the site's VPN gateway"), _rd(11, "203.0.113.9: the VPN gateway", [3])
    (row,) = ruled_out_without_finding(seen + [blind, cited])
    assert (row["disposition"], row["grounded"], row["reason"]) == (11, True, "203.0.113.9: the VPN gateway")
    (row,) = ruled_out_without_finding(seen + [blind])
    assert (row["disposition"], row["grounded"]) == (9, False)
    # The ungrounded value stays demanded, so the blocker still asks for it.
    assert "203.0.113.9" in _vals(seen + [blind]) and "203.0.113.9" not in _vals(seen + [cited])


def test_the_line_marks_each_value_its_ruling_did_not_ground():
    from core.investigation_exit import _ruled_out_line
    rows = [_tc(1, "logon from 203.0.113.9"), _tc(2, "logon from 203.0.113.9"),
            _tc(3, "logon from 203.0.113.9 and 203.0.113.44"), _tc(4, "203.0.113.44 seen"), _tc(5, "203.0.113.44 again")]
    said = "203.0.113.9 and 203.0.113.44 are the site's VPN gateways."
    # One clause, one value its cited call shows and one it does not: two groups.
    line = _ruled_out_line(ruled_out_without_finding(rows + [_rd(9, said, [1])]))
    assert line == ("Recurring values ruled out without a finding (2): 203.0.113.9 (ip) - disposition call 9: "
                    f"{said}; 203.0.113.44 (ip) - disposition call 9: {said} (cites no call that showed or searched it)")
    two = _ruled_out_line(ruled_out_without_finding(rows + [_rd(9, said)]))
    assert two.endswith(f"203.0.113.44 (ip) - disposition call 9: {said} (cites no call that showed or searched them)")


def test_a_ruled_value_on_a_row_a_finding_rests_on_is_said_never_blocked():
    rows = [_tc(1, "logon from 203.0.113.9 ran C:\\Temp\\evil.exe"), _tc(2, "203.0.113.9 vpn"),
            _tc(3, "203.0.113.9 vpn")]
    finding = {"type": "finding", "call_id": 10, "claim_id": "C0007", "input_call_ids": [1],
               "description": "The intruder ran C:\\Temp\\evil.exe on CORP-WS01."}
    ruling = _rd(9, "203.0.113.9 is the site's VPN gateway", [2])
    (row,) = ruled_out_without_finding(rows + [finding, ruling])
    assert row["rests_on"] == ["C0007"]
    from core.investigation_exit import _ruled_out_line
    assert "203.0.113.9 (ip; rows C0007 cites hold it) - disposition call 9:" in _ruled_out_line([row])
    # The values in different rows of the cited call: no conflict.
    apart = [_tc(1, "ran C:\\Temp\\evil.exe\nvpn session from 203.0.113.9")] + rows[1:]
    assert ruled_out_without_finding(apart + [finding, ruling])[0]["rests_on"] == []
    # Never a demand: the ruling still clears the blocker.
    assert "203.0.113.9" not in _vals(rows + [finding, ruling])


# a DOMAIN\user-shaped pair inside a path cell names folders, never an account.

_FRAG = "Kestrel Field Notes\\fieldwork"     # a folder with a space, then a subfolder
_FRAG_ACCOUNT = "account:notes/fieldwork"


def _seen3(record_or_text):
    from core.ioc_pivots import _seen_by_calls
    text = record_or_text if isinstance(record_or_text, str) else json.dumps(record_or_text)
    return {k: len(v) for k, v in _seen_by_calls([_tc(i, text) for i in (1, 2, 3)]).items()}


def test_a_path_cell_yields_no_account_and_the_records_account_column_does():
    seen = _seen3({"CommonPath": _FRAG, "UserName": "CORP\\jane.doe"})
    assert seen.get("account:corp/jane.doe") == 3 and _FRAG_ACCOUNT not in seen
    seen = _seen3({"columns": ["Path", "User"], "rows": [[_FRAG, "CORP\\jdoe"]]})
    assert seen.get("account:corp/jdoe") == 3 and _FRAG_ACCOUNT not in seen
    assert _FRAG_ACCOUNT not in _seen3({"Event": {"ParentPath": _FRAG}})
    for key in ("TargetFilename", "WorkingDirectory"):
        assert _FRAG_ACCOUNT not in _seen3({key: _FRAG}), key
    assert _FRAG_ACCOUNT not in _seen3({"FilesLoaded": [_FRAG, "C:\\Windows\\System32\\kernel32.dll"]})


def test_a_path_cells_other_values_stay():
    seen = _seen3({"Path": "http://203.0.113.7/" + _FRAG})
    assert seen.get("url:http://203.0.113.7/kestrel") == 3 and _FRAG_ACCOUNT not in seen
    for name in ("report.docx", "kupdate.exe"):
        seen = _seen3({"FullPath": "C:\\Program Files\\Kestrel Tools\\" + name})
        assert seen.get("file:" + name) == 3, name


def test_a_column_that_is_no_path_column_keeps_its_account():
    for record in ({"FileOwner": "CORP\\jdoe"}, {"Direction": "CORP\\jdoe"}, {"Profile": "CORP\\jdoe"},
                   {"FileAuthor": "CORP\\jdoe"}, {"FileCreator": "CORP\\jdoe"}, {"FILE-SRV02": "logon by CORP\\jdoe"}, {"C:\\Users\\Public\\notes.txt": "CORP\\jdoe"}):
        assert _seen3(record).get("account:corp/jdoe") == 3, record
    assert _seen3({"PayloadData1": "Target: CORP\\svc_backup"}).get("account:corp/svc_backup") == 3


def test_a_cut_excerpts_last_record_is_read_as_a_record():
    from core.execution_log import TRACE_EXCERPT_CHARS
    from core.indicators import CutRow, _rows_of
    recs = [{"CommonPath": _FRAG, "UserName": "CORP\\jane.doe"} for _ in range(60)]
    base = json.dumps({"note": "", "results": recs})
    assert len(base) > TRACE_EXCERPT_CHARS
    at = base.rfind('"UserName"', 0, TRACE_EXCERPT_CHARS - 40) + len('"UserName": "CORP\\\\ja')
    text = json.dumps({"note": "x" * (TRACE_EXCERPT_CHARS - at), "results": recs})[:TRACE_EXCERPT_CHARS]
    rows, _ = _rows_of(_tc(1, text), text, windowed=True)
    assert isinstance(rows[-1], CutRow) and "fieldwork" in rows[-1] and "jane.doe" not in rows[-1]
    seen = _seen3(text)
    assert seen.get("account:corp/jane.doe") == 3 and _FRAG_ACCOUNT not in seen


def test_a_path_labelled_text_line_loses_the_pair_a_prose_line_keeps_its_account():
    """Ceiling: a path-labelled line also loses an account its value names
    in prose; prose that names a path ("Found key <path>") keeps shape typing."""
    seen = _seen3({"lines": ["Common path: " + _FRAG, "logon by CORP\\jdoe",
                             "Kestrel Notes/files: logon by CORP\\svc_scan"]})
    assert seen.get("account:corp/jdoe") == 3 and _FRAG_ACCOUNT not in seen
    # A grep line "<dir>/<file>: text" is no label: its account stays.
    assert seen.get("account:corp/svc_scan") == 3


def test_an_own_line_inside_a_list_member_is_left_out_and_the_other_line_read():
    from core.indicators import rows_text, scan_rows_text
    from core.ioc_pivots import _call_entities
    text = json.dumps({"lines": ["Scan by CORP\\svc_scan\nWorking directory: " + _FRAG
                                 + "\nlogon by CORP\\jane.doe"]})
    e = _tc(1, text)
    drop = frozenset({"Scan by CORP\\svc_scan"})
    printed, edited = scan_rows_text(e, text, drop=drop)
    assert printed == rows_text(e, text=text, windowed=True)
    assert edited is not None and "svc_scan" not in edited and edited.startswith("Working directory:")
    # Own line out, path line edited, other line read.
    assert {x for x in _call_entities(e, drop) if x.startswith("account:")} == {"account:corp/jane.doe"}


def test_path_fragments_never_make_the_account_kind_dense():
    from core.ioc_pivots import unrecorded_demand
    recs = [{"Path": f"Kestrel Shelf{c}\\fieldwork"} for c in "abcdefghijklm"] + [{"UserName": "CORP\\jane.doe"}]
    rows = [_tc(i, json.dumps({"results": recs})) for i in (1, 2, 3)]
    demand, _bulk = unrecorded_demand(unrecorded_evidence_indicators(rows, None, min_calls=3))
    assert [d["value"] for d in demand] == ["corp/jane.doe"]


def test_calls_with_no_path_role_pair_are_read_as_before():
    from core.indicators import scan_rows_text
    texts = [json.dumps({"UserName": "CORP\\jdoe", "SourceAddress": "203.0.113.9",
                         "Image": "C:\\Windows\\System32\\cmd.exe"}),
             "logon by CORP\\jdoe from 203.0.113.9"]
    assert all(scan_rows_text(_tc(1, t), t)[1] is None for t in texts)
    from core.ioc_pivots import _seen_by_calls
    rows = [_tc(i, t) for i, t in enumerate(texts * 3, 1)]
    assert {k: len(v) for k, v in _seen_by_calls(rows).items()} == {
        "account:corp/jdoe": 6, "ip:203.0.113.9": 6, "file:cmd.exe": 3}

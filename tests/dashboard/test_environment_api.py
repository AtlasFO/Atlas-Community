"""The Environment table through the dashboard: a case created with rows
holds them in its brief (a range as its canonical CIDR), a row that would
bind nothing refuses the create before any folder is made, the Autofill
proposal lists baseline candidates and writes nothing, and the preview
splices only the rows it is sent. Invented cases on a scratch server."""
from __future__ import annotations

import json
import os

import pytest

from core.own_assets import environment_rows
from dashboard import case_admin
from tests.dashboard.test_brief_versions_api import _call, _read
from tests.tools.test_dashboard import standalone_server  # noqa: F401


def test_create_case_writes_the_rows_and_refuses_a_bad_one_before_copying(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()
    d = case_admin.create_case(str(root), "CASE-A", environment=[
        {"kind": "range", "value": "10.0.0.7/24"}, {"kind": "domain", "value": "Corp.Example.com"},
        {"kind": "organisation", "value": "Example Corp"}])
    rows = environment_rows((d / "CASE.md").read_text(encoding="utf-8"))
    assert [(r["kind"], r["value"]) for r in rows] == [
        ("range", "10.0.0.0/24"), ("domain", "corp.example.com"), ("organisation", "Example Corp")]
    for bad in ({"kind": "range", "value": "10.0.0.0/2"}, {"kind": "colour", "value": "blue"},
                {"kind": "site", "value": "a|b"}, {"kind": "organisation", "value": "<name>"}):
        with pytest.raises(case_admin.CaseAdminError, match="Environment row 1"):
            case_admin.create_case(str(root), "CASE-B", environment=[bad])
    # A request that leaves a code block open would hide the table the rows
    # go into: refused before the copy, like a bad row.
    with pytest.raises(case_admin.CaseAdminError, match="would not read its Environment rows"):
        case_admin.create_case(str(root), "CASE-B", requests=["What ran on CORP-DC01?\n```\npasted line"],
                               environment=[{"kind": "range", "value": "10.0.0.0/24"}])
    assert sorted(os.listdir(root)) == ["CASE-A"]


def test_the_api_creates_with_rows_shows_them_back_and_refuses_a_bad_kind(standalone_server):
    status, data = _call(standalone_server, "POST", "case/create", {
        "case_id": "CASE-E", "environment": [{"kind": "range", "value": "10.0.0.9/24"}]})
    assert status == 200 and data["environment"] == [{"kind": "range", "value": "10.0.0.0/24"}]
    status, data = _call(standalone_server, "POST", "case/create", {
        "case_id": "CASE-F", "environment": [{"kind": "colour", "value": "blue"}]})
    assert status == 400 and "unknown kind" in data["error"]
    assert not (standalone_server["cases_root"] / "CASE-F").exists()
    status, _ = _call(standalone_server, "POST", "case/create", {"case_id": "CASE-G", "environment": "10.0.0.0/24"})
    assert status == 400


def test_propose_lists_baseline_candidates_and_preview_splices_only_what_is_sent(standalone_server):
    assert _call(standalone_server, "POST", "case/create", {"case_id": "CASE-P"})[0] == 200
    case = standalone_server["cases_root"] / "CASE-P"
    folder = case / "analysis" / "baseline"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ws01.json").write_text(json.dumps({
        "installation": "ws01", "identity": {"computer_name": "CORP-WS01", "domain": "CORP",
                                             "domain_sid": "S-1-5-21-1-2-3", "dns_suffix": "corp.example.com"},
        "interfaces": [{"guid": "{1}", "IPAddress": "10.0.0.7", "SubnetMask": "255.255.255.0"}]}), encoding="utf-8")
    before = (case / "CASE.md").read_bytes()
    status, p = _call(standalone_server, "POST", "case/case_md/autofill_propose", {"case": "CASE-P"})
    assert status == 200, p
    assert [(c["kind"], c["value"]) for c in p["environment"]] == [
        ("range", "10.0.0.0/24"), ("domain", "corp"), ("domain", "corp.example.com")]
    assert p["environment_unread"] == [] and p["environment_note"] == ""
    assert (case / "CASE.md").read_bytes() == before
    kept = p["environment"][0]
    status, out = _call(standalone_server, "POST", "case/case_md/autofill_preview", {
        "case": "CASE-P", "rows": [], "version": p["version"],
        "environment": [{"kind": kept["kind"], "value": kept["value"], "notes": kept["basis"]}]})
    assert status == 200, out
    rows = environment_rows(out["content"])
    assert [(r["kind"], r["value"]) for r in rows] == [("range", "10.0.0.0/24")]
    assert rows[0]["notes"].startswith("CORP-WS01 adapter 10.0.0.7, static")
    assert (case / "CASE.md").read_bytes() == before and _read(standalone_server, "CASE-P")["version"] == p["version"]
    status, out = _call(standalone_server, "POST", "case/case_md/autofill_preview", {
        "case": "CASE-P", "rows": [], "version": p["version"], "environment": [{"kind": "range", "value": "x"}]})
    assert status == 400 and "Environment row 1" in out["error"]


def test_propose_without_a_baseline_says_when_candidates_appear(standalone_server):
    assert _call(standalone_server, "POST", "case/create", {"case_id": "CASE-Q"})[0] == 200
    status, p = _call(standalone_server, "POST", "case/case_md/autofill_propose", {"case": "CASE-Q"})
    assert status == 200 and p["environment"] == []
    assert "after the first run's evidence scan" in p["environment_note"]


def test_propose_reports_an_unclosed_block_and_preview_refuses_naming_its_line(standalone_server):
    """A code block that never closes hides the requests and the Evidence
    Links table after it from every parser: propose says where it opens, and
    a preview that finds no table to extend names that line and changes
    nothing."""
    assert _call(standalone_server, "POST", "case/create", {"case_id": "CASE-R"})[0] == 200
    case = standalone_server["cases_root"] / "CASE-R"
    closed = ("# Case CASE-R\n\n## Scope\n\n```\npasted line\n```\n\n"
              "## Investigation Requests\n\n- Which account logged on to CORP-DC01?\n\n"
              "## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
              "| CORP-DC01 | disk | evidence/dc01.E01 | |\n")
    propose = ("POST", "case/case_md/autofill_propose", {"case": "CASE-R"})
    (case / "CASE.md").write_text(closed, encoding="utf-8")
    status, p = _call(standalone_server, *propose)
    assert status == 200 and p["unclosed_fence"] is None, p
    (case / "CASE.md").write_text(closed.replace("pasted line\n```\n", "pasted line\n"), encoding="utf-8")
    before = (case / "CASE.md").read_bytes()
    status, p = _call(standalone_server, *propose)
    assert status == 200, p
    assert p["unclosed_fence"]["line"] == 5 and p["unclosed_fence"]["hidden_requests"] == 1
    assert p["investigation_requests_empty"] is False
    status, out = _call(standalone_server, "POST", "case/case_md/autofill_preview", {
        "case": "CASE-R", "version": p["version"],
        "rows": [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/ws01.E01", "notes": ""}]})
    assert status == 400 and "content" not in out, out
    assert "line 5 opens a code block that is never closed" in out["error"]
    status, out = _call(standalone_server, "POST", "case/case_md/autofill_preview", {
        "case": "CASE-R", "version": p["version"], "rows": [],
        "environment": [{"kind": "range", "value": "10.0.0.0/24"}]})
    assert status == 400 and "content" not in out, out
    assert "line 5 opens a code block that is never closed" in out["error"]
    assert (case / "CASE.md").read_bytes() == before


def test_preview_refuses_rows_under_a_block_left_open_inside_the_environment_section(standalone_server):
    """A block that never closes inside a live Environment section keeps the
    heading and would take the new rows: the preview answers 400 naming its
    line instead of a brief whose rows no parser reads, and changes nothing."""
    assert _call(standalone_server, "POST", "case/create", {"case_id": "CASE-S"})[0] == 200
    case = standalone_server["cases_root"] / "CASE-S"
    (case / "CASE.md").write_text(
        "# Case CASE-S\n\n## Environment\n\n```\npasted line\n\n| Kind | Value | Notes |\n|---|---|---|\n"
        "| range | 10.1.0.0/16 | lab |\n\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n",
        encoding="utf-8")
    before = (case / "CASE.md").read_bytes()
    status, out = _call(standalone_server, "POST", "case/case_md/autofill_preview", {
        "case": "CASE-S", "version": _read(standalone_server, "CASE-S")["version"], "rows": [],
        "environment": [{"kind": "range", "value": "10.0.0.0/24"}]})
    assert status == 400 and "content" not in out, out
    assert "line 5 opens a code block that is never closed, so Environment rows added after it" in out["error"]
    assert (case / "CASE.md").read_bytes() == before


def test_create_case_states_the_chosen_system_owner_and_engagement(tmp_path, standalone_server):
    from core.case_config import parse_engagement, parse_system_owner
    from core.indicators import frame_for
    root = tmp_path / "made"
    root.mkdir()
    d = case_admin.create_case(str(root), "CASE-A", system_owner="suspect", engagement="examination")
    md = (d / "CASE.md").read_text(encoding="utf-8")
    assert parse_system_owner(md) == "suspect" and parse_engagement(md) == "examination"
    assert frame_for(d) == "subject"
    kept = (case_admin.create_case(str(root), "CASE-B") / "CASE.md").read_text(encoding="utf-8")
    assert parse_system_owner(kept) == "victim" and parse_engagement(kept) == "incident-response"
    with pytest.raises(case_admin.CaseAdminError, match="unsupported system owner"):
        case_admin.create_case(str(root), "CASE-C", system_owner="owner")
    assert sorted(os.listdir(root)) == ["CASE-A", "CASE-B"]
    status, _ = _call(standalone_server, "POST", "case/create", {"case_id": "CASE-H", "system_owner": "unknown"})
    assert status == 200
    assert parse_system_owner((standalone_server["cases_root"] / "CASE-H" / "CASE.md").read_text()) == "unknown"
    status, data = _call(standalone_server, "POST", "case/create", {"case_id": "CASE-I", "engagement": "audit"})
    assert status == 400 and "unsupported engagement" in data["error"]

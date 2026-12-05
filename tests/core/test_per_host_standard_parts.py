"""An umbrella request's per-host standard parts follow the hosts the
evidence links name: the operator's rows of a computer's kind, or the
layout's machines when the brief names none. The run's intake syncs the
links before the reconcile and re-scopes a settled task; a read path keeps
it as stored. Invented fixtures only (CASE-A, CORP-WS01, CORP-DC01,
CORP-WS02, NET-CAP)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.evidence_depth import host_wide, scope_hosts
from core.evidence_links import sync_evidence_links
from core.incremental import plane_a_scan
from core.investigation_tasks import load_tasks, reconcile_case_md

REQUEST = "What happened on the hosts?"


def _case(tmp_path: Path, rows: list[tuple[str, str, str]] = (), machines: list[str] = (),
          files: list[str] = ()) -> Path:
    case = tmp_path / "CASE-A"
    (case / "evidence").mkdir(parents=True)
    md = f"# CASE-A\n\n## Investigation Requests\n\n- {REQUEST}\n\n"
    if rows:
        md += "## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
        md += "".join(f"| {label} | {kind} | {path} | |\n" for label, kind, path in rows)
        files = list(files) + [path for _, _, path in rows]
    (case / "CASE.md").write_text(md, encoding="utf-8")
    for host in machines:
        cfg = case / "evidence" / host / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        (cfg / "SYSTEM").write_bytes(b"regf" + b"\0" * 64)
    for rel in files:
        p = case / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists():
            p.write_bytes(b"EVTX-v1" if rel.endswith(".evtx") else b"\0" * 512)
    return case


def _standard(case: Path) -> list[dict]:
    task = next(t for t in load_tasks(case)["tasks"] if t["text"] == REQUEST)
    return [p for p in task["parts"] if p["kind"] == "standard"]


def _hosts(parts: list[dict]) -> set[str]:
    return {p["host"] for p in parts if p.get("host")}


def test_the_operators_computer_rows_give_per_host_parts_and_a_capture_none(tmp_path):
    case = _case(tmp_path, [("CORP-WS01", "disk", "evidence/CORP-WS01.img"),
                            ("CORP-DC01", "memory", "evidence/CORP-DC01.mem"),
                            ("NET-CAP", "pcap", "evidence/capture.pcap")])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    std = _standard(case)
    assert _hosts(std) == {"CORP-WS01", "CORP-DC01"}
    assert len(std) == 12 and not any(p["host"] == "" for p in std)


def test_an_autofill_shaped_table_of_event_logs_gives_per_host_parts(tmp_path):
    case = _case(tmp_path, [("CORP-WS01", "evtx", "evidence/CORP-WS01/Security.evtx"),
                            ("CORP-WS01", "evtx", "evidence/CORP-WS01/System.evtx"),
                            ("CORP-DC01", "evtx", "evidence/CORP-DC01/Security.evtx"),
                            ("CORP-DC01", "tabular", "evidence/CORP-DC01/processes.csv")])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    assert _hosts(_standard(case)) == {"CORP-WS01", "CORP-DC01"}


def test_a_mixed_table_gives_parts_for_every_host_and_keeps_the_question_host_wide(tmp_path):
    case = _case(tmp_path, [("CORP-WS01", "disk", "evidence/CORP-WS01.img"),
                            ("CORP-DC01", "evtx", "evidence/CORP-DC01/Security.evtx"),
                            ("CORP-WS02", "evtx", "evidence/CORP-WS02/Security.evtx")])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    task = next(t for t in load_tasks(case)["tasks"] if t["text"] == REQUEST)
    assert _hosts(_standard(case)) == {"CORP-WS01", "CORP-DC01", "CORP-WS02"}
    assert sorted(scope_hosts(case, task)) == ["CORP-DC01", "CORP-WS01", "CORP-WS02"]
    assert host_wide(case, task)


def test_a_brief_naming_no_host_gets_the_layouts_machines(tmp_path):
    case = _case(tmp_path, machines=["CORP-WS01", "CORP-DC01"], files=["evidence/capture.pcap"])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    assert _hosts(_standard(case)) == {"CORP-WS01", "CORP-DC01"}


def test_the_intake_gives_per_host_parts_at_the_first_run_and_never_two_ids(tmp_path, monkeypatch):
    from dashboard.case_admin import create_case
    case = create_case(str(tmp_path), "CASE-A", requests=[REQUEST])
    std = _standard(case)
    assert std and not _hosts(std)
    for host in ("CORP-WS01", "CORP-DC01"):
        cfg = case / "evidence" / host / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        (cfg / "SYSTEM").write_bytes(b"regf" + b"\0" * 64)
    r = plane_a_scan(case, persist=True)
    assert "evidence_links" in r["task_reconcile"]
    std = _standard(case)
    assert _hosts(std) == {"CORP-WS01", "CORP-DC01"}
    assert all(p["host"] for p in std if p["status"] == "open")
    ids = [p["id"] for p in std]
    assert len(ids) == len(set(ids)) == 12
    stamp = (case / ".atlas" / "investigation_tasks.json").read_text(encoding="utf-8")
    plane_a_scan(case, persist=True)
    assert (case / ".atlas" / "investigation_tasks.json").read_text(encoding="utf-8") == stamp


def test_a_failed_links_sync_leaves_the_parts_as_stored(tmp_path, monkeypatch):
    case = _case(tmp_path, machines=["CORP-WS01", "CORP-DC01"])
    plane_a_scan(case, persist=True)
    before = _standard(case)
    assert _hosts(before) == {"CORP-WS01", "CORP-DC01"}

    def boom(*a, **k):
        raise OSError("table unreadable")
    monkeypatch.setattr("core.evidence_links.sync_evidence_links", boom)
    r = plane_a_scan(case, persist=True)
    assert "evidence_links_error" in r["task_reconcile"] and "evidence_links" not in r["task_reconcile"]
    assert _standard(case) == before


def test_a_read_path_keeps_a_settled_task_as_stored_and_the_intake_rescopes_it(tmp_path):
    case = _case(tmp_path, machines=["CORP-WS01"])
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    task = next(t for t in store["tasks"] if t["text"] == REQUEST)
    assert not _hosts([p for p in task["parts"] if p["kind"] == "standard"])
    for p in task["parts"]:
        p["status"] = "answered"; p["claim_ids"] = ["C1"]
    task["status"] = "answered"
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps(store), encoding="utf-8")
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    task = next(t for t in load_tasks(case)["tasks"] if t["text"] == REQUEST)
    assert task["status"] == "answered" and not _hosts(task["parts"])
    reconcile_case_md(case, persist=True, rescope_settled=True)
    task = next(t for t in load_tasks(case)["tasks"] if t["text"] == REQUEST)
    assert _hosts(task["parts"]) == {"CORP-WS01"} and task["status"] == "partial"
    assert [p["status"] for p in task["parts"] if p["kind"] == "standard" and not p["host"]] == ["answered"] * 6


def test_loose_event_log_exports_labelled_by_their_stem_name_no_host(tmp_path):
    case = _case(tmp_path, [("Security", "evtx", "evidence/Security.evtx"),
                            ("System", "evtx", "evidence/System.evtx"),
                            ("Application", "evtx", "evidence/Application.evtx")])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    std = _standard(case)
    assert not _hosts(std) and len(std) == 6


def test_a_host_folder_of_event_logs_labelled_by_its_name_names_the_host(tmp_path):
    case = _case(tmp_path, [("CORP-WS01", "evtx", "evidence/CORP-WS01"),
                            ("CORP-WS02", "evtx", "evidence/CORP-WS02/")],
                 files=["evidence/CORP-WS01/Security.evtx", "evidence/CORP-WS02/Security.evtx"])
    sync_evidence_links(case, persist=True)
    reconcile_case_md(case, persist=True)
    assert _hosts(_standard(case)) == {"CORP-WS01", "CORP-WS02"}


def test_a_host_of_tables_alone_stays_in_the_depth_scope(tmp_path):
    from core.coverage_ledger import save_ledger
    from core.evidence_links import host_of_path
    rows = [("CORP-WS01", "evtx", "evidence/CORP-WS01/Security.evtx"),
            ("CORP-SRV01", "tabular", "evidence/CORP-SRV01/auth.csv")]
    case = _case(tmp_path, rows)
    sync_evidence_links(case, persist=True)
    save_ledger(case, {"units": {}, "items": {f"i{n}": {"path": p, "host": host_of_path(case, p), "state": "pending"}
                                              for n, (_l, _k, p) in enumerate(rows)}})
    reconcile_case_md(case, persist=True)
    task = next(t for t in load_tasks(case)["tasks"] if t["text"] == REQUEST)
    assert _hosts(_standard(case)) == {"CORP-WS01"}
    assert scope_hosts(case, task) == ["CORP-WS01", "CORP-SRV01"] and host_wide(case, task)

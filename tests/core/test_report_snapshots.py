"""Immutable report snapshots: migrate, promote, cumulative diff."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.analyst_context import add_context
from core.claim_graph import (
    add_claim,
    add_conflict,
    load_graph,
    save_graph,
    supersede,
)
from core.incremental import plane_a_scan
from core.report_snapshots import (
    diff_investigation_state,
    ensure_initial_report_layout,
    finalize_rerun_reports,
    investigation_fingerprint,
    list_rerun_dirs,
    material_change,
    prior_fingerprint,
    promote_rerun_snapshot,
    resolve_latest_report_dir,
    run_id_to_rerun_dirname,
)


def _case(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "reports").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID** SnapTest\n", encoding="utf-8")
    (case / "evidence" / "Security.evtx").write_bytes(b"EVTX-v1")
    return case


def _seed_flat_reports(case: Path) -> None:
    (case / "reports" / "SnapTest_report.md").write_text(
        "# Initial report\n", encoding="utf-8",
    )
    (case / "reports" / "SnapTest_estate_report.md").write_text(
        "# Estate\n", encoding="utf-8",
    )


def test_run_id_to_rerun_dirname():
    assert run_id_to_rerun_dirname("run-0001") == "rerun_0001"
    assert run_id_to_rerun_dirname("run-12") == "rerun_0012"


def test_migrate_flat_to_initial_report(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    _seed_flat_reports(case)
    fp = investigation_fingerprint(case)
    mig = ensure_initial_report_layout(case, fingerprint=fp)
    assert mig["migrated"] is True
    init = case / "reports" / "initial_report"
    assert init.is_dir()
    assert (init / "SnapTest_report.md").is_file()
    assert (init / "SnapTest_estate_report.md").is_file()
    assert (init / "investigation_fingerprint.json").is_file()
    assert (case / "reports" / "diff_report.md").is_file()
    assert not (case / "reports" / "SnapTest_report.md").exists()
    latest = case / "reports" / "latest"
    assert latest.is_symlink() or latest.is_dir()
    assert resolve_latest_report_dir(case).resolve() == init.resolve()
    mig2 = ensure_initial_report_layout(case)
    assert mig2["already_initialized"] is True
    assert (init / "SnapTest_report.md").read_text(encoding="utf-8") == (
        "# Initial report\n"
    )


def test_promote_rerun_0001_and_0002_immutable(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    _seed_flat_reports(case)
    fp0 = investigation_fingerprint(case)
    ensure_initial_report_layout(case, fingerprint=fp0)

    c1 = add_claim(
        case,
        "Suspicious auth from 10.1.1.1",
        confidence="LIKELY",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "4624"}],
    )
    assert c1.get("success")
    (case / "reports" / "SnapTest_report.md").write_text(
        "# After rerun 1\n", encoding="utf-8",
    )
    r1 = promote_rerun_snapshot(
        case,
        run_id="run-0001",
        plane_a={"run_id": "run-0001", "why_summary": ["claim added"]},
        fp_before=fp0,
        trigger="test",
    )
    assert r1["snapshot_created"] is True
    d1 = case / "reports" / "rerun_0001"
    assert d1.is_dir()
    assert (d1 / "SnapTest_report.md").read_text(encoding="utf-8") == (
        "# After rerun 1\n"
    )
    assert not (case / "reports" / "SnapTest_report.md").exists()

    g = load_graph(case)
    g["nodes"][c1["node_id"]]["confidence"] = "CONFIRMED"
    save_graph(case, g)
    (case / "reports" / "SnapTest_report.md").write_text(
        "# After rerun 2\n", encoding="utf-8",
    )
    r2 = promote_rerun_snapshot(
        case,
        run_id="run-0002",
        plane_a={"run_id": "run-0002"},
        fp_before=prior_fingerprint(case),
        trigger="test",
    )
    assert r2["snapshot_created"] is True
    d2 = case / "reports" / "rerun_0002"
    assert d2.is_dir()
    assert (d1 / "SnapTest_report.md").read_text(encoding="utf-8") == (
        "# After rerun 1\n"
    )
    assert (d2 / "SnapTest_report.md").read_text(encoding="utf-8") == (
        "# After rerun 2\n"
    )
    assert list_rerun_dirs(case) == [d1, d2]
    assert resolve_latest_report_dir(case).resolve() == d2.resolve()

    root_names = {p.name for p in (case / "reports").iterdir()}
    assert "initial_report" in root_names
    assert "rerun_0001" in root_names
    assert "rerun_0002" in root_names
    assert "diff_report.md" in root_names
    assert "SnapTest_report.md" not in root_names


def test_cumulative_diff_report(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    _seed_flat_reports(case)
    fp0 = investigation_fingerprint(case)
    ensure_initial_report_layout(case, fingerprint=fp0)
    add_claim(
        case,
        "Finding alpha about host DC01",
        confidence="LIKELY",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "a"}],
    )
    (case / "reports" / "r.md").write_text("r1\n", encoding="utf-8")
    promote_rerun_snapshot(
        case, run_id="run-0001", plane_a={"run_id": "run-0001"}, fp_before=fp0,
    )
    add_claim(
        case,
        "Finding beta about host DC02",
        confidence="SUSPECTED",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "b"}],
    )
    (case / "reports" / "r.md").write_text("r2\n", encoding="utf-8")
    promote_rerun_snapshot(
        case, run_id="run-0002",
        plane_a={"run_id": "run-0002"},
        fp_before=prior_fingerprint(case),
    )
    text = (case / "reports" / "diff_report.md").read_text(encoding="utf-8")
    assert "## Rerun 0001" in text
    assert "## Rerun 0002" in text
    assert "New Findings" in text


def test_structured_diff_categories(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    before = investigation_fingerprint(case)

    c = add_claim(
        case,
        "Old claim about lateral movement",
        confidence="LIKELY",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "x"}],
    )
    assert c.get("success")
    mid = investigation_fingerprint(case)
    d_new = diff_investigation_state(before, mid)
    assert material_change(d_new)
    assert any(x["id"] == c["node_id"] for x in d_new["new_findings"])

    g = load_graph(case)
    g["nodes"][c["node_id"]]["confidence"] = "CONFIRMED"
    save_graph(case, g)
    after_conf = investigation_fingerprint(case)
    d_conf = diff_investigation_state(mid, after_conf)
    assert d_conf["confidence_changes"]
    assert d_conf["confidence_changes"][0]["from"] == "LIKELY"
    assert d_conf["confidence_changes"][0]["to"] == "CONFIRMED"

    c2 = add_claim(
        case,
        "Replacement claim about lateral movement",
        confidence="CONFIRMED",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "y"}],
    )
    supersede(case, c["node_id"], c2["node_id"], reason="corrected")
    after_sup = investigation_fingerprint(case)
    d_sup = diff_investigation_state(after_conf, after_sup)
    assert d_sup["withdrawn_or_superseded"] or d_sup["new_findings"]

    c3 = add_claim(
        case,
        "Competing claim for conflict test",
        confidence="LIKELY",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "z"}],
    )
    before_cf = investigation_fingerprint(case)
    add_conflict(
        case,
        "Conflict between interpretations of same event",
        claim_ids=[c2["node_id"], c3["node_id"]],
    )
    g = load_graph(case)
    conflict_ids = [
        nid for nid, n in g["nodes"].items()
        if n.get("kind") == "conflict" and n.get("status") == "conflict"
    ]
    mid_cf = investigation_fingerprint(case)
    d_cf = diff_investigation_state(before_cf, mid_cf)
    assert d_cf["new_conflicts"] or d_cf["new_findings"]

    if conflict_ids:
        g["nodes"][conflict_ids[0]]["status"] = "superseded"
        save_graph(case, g)
        after_res = investigation_fingerprint(case)
        d_res = diff_investigation_state(mid_cf, after_res)
        assert d_res["resolved_conflicts"] or d_res["withdrawn_or_superseded"]


def test_analyst_context_in_diff(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    before = investigation_fingerprint(case)
    add_context(case, "IP 10.10.10.5 is a legitimate admin IP")
    after = investigation_fingerprint(case)
    d = diff_investigation_state(before, after)
    assert d["analyst_context_added"]
    assert material_change(d)


def test_no_material_change_skips_snapshot(tmp_path: Path):
    case = _case(tmp_path)
    plane_a_scan(case, persist=True)
    _seed_flat_reports(case)
    fp0 = investigation_fingerprint(case)
    ensure_initial_report_layout(case, fingerprint=fp0)
    (case / "reports" / "SnapTest_report.md").write_text(
        "# Reworded only\n", encoding="utf-8",
    )
    r = promote_rerun_snapshot(
        case,
        run_id="run-0001",
        plane_a={"run_id": "run-0001"},
        fp_before=fp0,
    )
    assert r["material"] is False
    assert r["snapshot_created"] is False
    assert not (case / "reports" / "rerun_0001").exists()
    text = (case / "reports" / "diff_report.md").read_text(encoding="utf-8")
    assert "No material investigation-state changes" in text
    assert (case / "reports" / "SnapTest_report.md").is_file()


def test_finalize_after_plane_a_no_agent(tmp_path: Path):
    case = _case(tmp_path)
    _seed_flat_reports(case)
    fp0 = investigation_fingerprint(case)
    ensure_initial_report_layout(case, fingerprint=fp0)
    add_claim(
        case,
        "Traffic from 192.0.2.1 looks malicious",
        confidence="LIKELY",
        evidence=[{"artifact": "evidence/Security.evtx", "locator": "z"}],
    )
    result2 = plane_a_scan(
        case,
        persist=True,
        analyst_feedback="user admin-jd is legitimate domain admin",
    )
    snap = finalize_rerun_reports(
        case,
        plane_a=result2,
        trigger="no-agent",
        fp_before=fp0,
        migrate=False,
    )
    assert snap["success"]
    assert (case / "reports" / "diff_report.md").is_file()


def test_flat_layout_before_rerun(tmp_path: Path):
    case = _case(tmp_path)
    _seed_flat_reports(case)
    assert (case / "reports" / "SnapTest_report.md").is_file()
    assert not (case / "reports" / "initial_report").exists()
    assert resolve_latest_report_dir(case) == case / "reports"


# ── the manifest's deliverable record follows its file into a snapshot ──────

def _named_case(tmp_path: Path, named: str) -> tuple[Path, Path]:
    """A case with three reports in reports/ and a manifest naming one."""
    from core.report_projection import save_manifest
    case = tmp_path / "CASE-A"
    (case / "evidence").mkdir(parents=True)
    (case / "reports").mkdir()
    (case / "CASE.md").write_text("**Case ID** CASE-A\n", encoding="utf-8")
    for name in ("CASE-A_report.md", "estate_report.md", "host_CORP-DC01_report.md"):
        (case / "reports" / name).write_text(f"# {name}\n" + "x" * 80, encoding="utf-8")
    path = case / "reports" / named
    save_manifest(case, {"last_assembled_path": str(path), "last_assembled_at": "2031-03-16T10:00:00+00:00",
                         "last_deliverable_source": "close_out", "report_stage": "complete",
                         "report_stage_path": str(path)})
    return case, path


def _freeze(case: Path, mover: str) -> Path:
    if mover == "migration":
        ensure_initial_report_layout(case)
        return case / "reports" / "initial_report"
    promote_rerun_snapshot(case, run_id="run-0002", force_snapshot=True)
    return case / "reports" / "rerun_0002"



@pytest.mark.parametrize("mover", ["migration", "promotion"])
@pytest.mark.parametrize("named", ["estate_report.md", "CASE-A_report.md", "host_CORP-DC01_report.md"])
def test_the_deliverable_record_follows_the_file_it_named_into_the_snapshot(tmp_path, mover, named):
    """The record names one file. A move of that file re-points the record
    to the moved copy, whatever the file is called: never to another report
    picked by its name, and the time of the write stays."""
    from core.report_projection import load_manifest
    case, _path = _named_case(tmp_path, named)
    dest = _freeze(case, mover)
    man = load_manifest(case)
    assert man["last_assembled_path"] == str((dest / named).resolve())
    assert man["report_stage_path"] == man["last_assembled_path"]
    assert (dest / named).is_file() and not (case / "reports" / named).exists()
    assert man["last_assembled_at"] == "2031-03-16T10:00:00+00:00"


@pytest.mark.parametrize("mover", ["migration", "promotion"])
def test_a_record_naming_no_moved_file_is_left_as_it_is(tmp_path, mover):
    from core.report_projection import load_manifest, save_manifest
    case, _path = _named_case(tmp_path, "estate_report.md")
    elsewhere = str(tmp_path / "elsewhere" / "estate_report.md")
    man = load_manifest(case)
    man["last_assembled_path"] = elsewhere
    save_manifest(case, man)
    dest = _freeze(case, mover)
    man = load_manifest(case)
    assert man["last_assembled_path"] == elsewhere
    assert man["report_stage_path"] == str((dest / "estate_report.md").resolve())


def test_a_case_without_a_manifest_gets_none_from_a_move(tmp_path):
    from core.report_projection import manifest_path
    case, _path = _named_case(tmp_path, "estate_report.md")
    manifest_path(case).unlink()
    _freeze(case, "migration")
    _freeze(case, "promotion")
    assert not manifest_path(case).exists()


def test_a_snapshot_is_told_by_its_resolved_folder_never_by_the_text_of_the_path(tmp_path):
    from core.report_snapshots import is_snapshot_path, same_file
    case, _path = _named_case(tmp_path / "rerun_0001" / "initial_report", "estate_report.md")
    reports = case / "reports"
    assert not is_snapshot_path(reports / "estate_report.md", case)      # the case sits under such names
    (reports / "rerun_0001_notes").mkdir()
    assert not is_snapshot_path(reports / "rerun_0001_notes" / "a.md", case)
    assert not is_snapshot_path(reports / "rerun_001" / "a.md", case)
    assert not is_snapshot_path(reports / "rerun_0001" / "deep" / "a.md", case)
    assert not is_snapshot_path("", case)
    dest = _freeze(case, "migration")
    assert is_snapshot_path(dest / "estate_report.md", case)
    assert is_snapshot_path(reports / "rerun_0007" / "not_written_yet.md", case)
    # Through the latest link and through a linked case folder it is the same file.
    assert is_snapshot_path(reports / "latest" / "estate_report.md", case)
    link = tmp_path / "linked"
    link.symlink_to(case, target_is_directory=True)
    assert is_snapshot_path(link / "reports" / "initial_report" / "estate_report.md", case)
    assert is_snapshot_path(dest / "estate_report.md", link)
    assert same_file(link / "reports" / "latest" / "estate_report.md", dest / "estate_report.md")
    assert not same_file("", "") and not same_file(dest / "estate_report.md", dest / "CASE-A_report.md")


@pytest.mark.parametrize("mover", ["migration", "promotion"])
@pytest.mark.parametrize("recorded_through", ["link", "real"])
def test_the_record_follows_its_file_under_a_linked_case_folder(tmp_path, mover, recorded_through):
    """The record's path and the folder the move is given need not be
    spelled alike: one through a link, the other resolved."""
    from core.report_projection import load_manifest, save_manifest
    from core.report_snapshots import is_snapshot_path
    case, _path = _named_case(tmp_path / "real", "estate_report.md")
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    linked = tmp_path / "link" / "CASE-A"
    record_case, move_case = (linked, case) if recorded_through == "link" else (case, linked)
    man = load_manifest(case)
    man["last_assembled_path"] = man["report_stage_path"] = str(record_case / "reports" / "estate_report.md")
    save_manifest(case, man)
    dest = _freeze(move_case, mover)
    man = load_manifest(case)
    assert Path(man["last_assembled_path"]).resolve() == (dest / "estate_report.md").resolve()
    assert man["report_stage_path"] == man["last_assembled_path"]
    assert is_snapshot_path(man["last_assembled_path"], linked) and is_snapshot_path(man["last_assembled_path"], case)

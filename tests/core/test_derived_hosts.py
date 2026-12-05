"""Hosts from the evidence layout when the brief's Evidence Links name none
(core.evidence_links.derive_hosts), and the names a host argument may give a
host (case_host_for). Invented fixtures only (CORP-WS01, jane.doe, 2031)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core import evidence_links as EL
from core.forensic_citation import known_case_hosts

BRIEF = "# Case: CASE-A\n\n**Case ID:** CASE-A\n\n## Investigation Requests\n- What happened?\n"


def _case(tmp_path: Path, files: dict[str, bytes], brief: str = BRIEF) -> Path:
    root = tmp_path / "CASE-A"
    (root / ".atlas").mkdir(parents=True)
    (root / "CASE.md").write_text(brief, encoding="utf-8")
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def test_each_evidence_folder_is_a_host_and_its_files_are_that_hosts(tmp_path):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/CORP-WS01/corp-ws01.mem": bytes(64),
                            "evidence/CORP-WS01/autoruns.csv": b"a,b\n1,2\n",
                            "evidence/CORP-DC01/disk/dc01.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/net/capture.pcap": bytes(64),
                            "evidence/.gitkeep": b""})
    data = EL.sync_evidence_links(root, persist=True)
    # A folder of captures holds no machine: with two machines it stays hostless.
    assert data["entries"] == [] and [r["label"] for r in data["derived"]] == ["CORP-DC01", "CORP-WS01"]
    assert EL.host_for_image("evidence/CORP-WS01/corp-ws01.E01", root) == "CORP-WS01"
    assert EL.host_for_image("evidence/CORP-WS01/corp-ws01.mem", root) == "CORP-WS01"
    assert EL.host_for_image("evidence/CORP-DC01/disk/dc01.E01", root) == "CORP-DC01"
    assert EL.host_for_image("evidence/net/capture.pcap", root) == ""
    assert set(known_case_hosts(root)) == {"CORP-DC01", "CORP-WS01"}
    assert "CORP-WS01" in EL.linked_hosts(root) and "net" not in EL.linked_hosts(root)


def test_a_loose_disk_image_is_its_stem_and_a_loose_other_file_joins_the_one_host(tmp_path):
    root = _case(tmp_path, {"evidence/jane-laptop.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/jane-laptop.E02": bytes(64),
                            "evidence/memdump.mem": bytes(64),
                            "evidence/pagefile.sys": bytes(64)})
    data = EL.sync_evidence_links(root, persist=True)
    assert {r["label"] for r in data["derived"]} == {"jane-laptop"}
    assert EL.host_for_image("evidence/memdump.mem", root) == "jane-laptop"
    assert known_case_hosts(root) == ["jane-laptop"]


def test_two_loose_disk_images_leave_a_loose_memory_image_hostless(tmp_path):
    root = _case(tmp_path, {"evidence/ws01.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/ws02.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/memdump.mem": bytes(64)})
    EL.sync_evidence_links(root, persist=True)
    assert EL.host_for_image("evidence/memdump.mem", root) == ""
    assert set(known_case_hosts(root)) == {"ws01", "ws02"}


def test_a_table_with_one_host_row_derives_nothing_and_declared_kinds_ignore_derived_rows(tmp_path):
    brief = BRIEF + ("\n## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n"
                     "| CORP-WS01 | disk | evidence/CORP-WS01/corp-ws01.E01 | |\n")
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": bytes(64),
                            "evidence/other/x.mem": bytes(64)}, brief)
    data = EL.sync_evidence_links(root, persist=True)
    assert data["derived"] == [] and EL.host_for_image("evidence/other/x.mem", root) == ""
    from core.evidence_profile import declared_kinds
    bare = _case(tmp_path / "b", {"evidence/CORP-WS02/a.csv": b"a\n"})
    EL.sync_evidence_links(bare, persist=True)
    assert declared_kinds(bare) == {}


def test_a_host_argument_resolves_by_label_image_name_stem_mount_folder_and_computer_name(tmp_path):
    root = _case(tmp_path, {"evidence/laptop/Jane Doe Laptop.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)})
    EL.sync_evidence_links(root, persist=True)
    img = str(root / "evidence/laptop/Jane Doe Laptop.E01")
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [{"path": img}]}), encoding="utf-8")
    (root / "analysis" / "baseline").mkdir(parents=True)
    (root / "analysis" / "baseline" / "Jane_Doe_Laptop.json").write_text(json.dumps({
        "installation": "C", "image": "evidence/laptop/Jane Doe Laptop.E01",
        "identity": {"computer_name": "CORP-WS01", "hostname": "corp-ws01"}}), encoding="utf-8")
    for name in ("laptop", "LAPTOP", "Jane Doe Laptop.E01", "Jane Doe Laptop", "Jane_Doe_Laptop",
                 "evidence/laptop/Jane Doe Laptop.E01", "CORP-WS01", "corp-ws01"):
        assert EL.case_host_for(root, name) == "laptop", name
    assert EL.case_host_for(root, "CORP-WS09") == ""
    # Argument names stay out of the labels free text is matched against.
    assert "CORP-WS01" not in known_case_hosts(root) and "Jane Doe Laptop" not in EL.linked_hosts(root)


def test_the_brief_block_prints_the_derived_hosts(tmp_path):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": bytes(64)})
    lines = EL.format_links_for_brief(EL.sync_evidence_links(root, persist=True))
    text = "\n".join(lines)
    assert "derived from the evidence folders" in text and "**CORP-WS01**" in text and "add a `## Evidence Links`" not in text


def test_a_folder_grouping_item_folders_gives_one_host_per_item_folder(tmp_path):
    """A folder holding no file of its own and several folders of files
    groups items (evidence/hosts/<HOST>/...): each item folder is a host; a
    host folder whose image sits in its own subfolder stays one host."""
    root = _case(tmp_path, {"evidence/hosts/CORP-WS01/disk.dd": bytes(64),
                            "evidence/hosts/CORP-WS02/disk.dd": bytes(64),
                            "evidence/CORP-DC01/E01/dc01.E01": bytes(64),
                            "evidence/CORP-DC01/dc01.mem": bytes(64)})
    data = EL.sync_evidence_links(root, persist=True)
    assert sorted(r["label"] for r in data["derived"]) == ["CORP-DC01", "CORP-WS01", "CORP-WS02"]
    assert EL.host_for_image("evidence/hosts/CORP-WS02/disk.dd", root) == "CORP-WS02"
    assert EL.host_for_image("evidence/CORP-DC01/E01/dc01.E01", root) == "CORP-DC01"


def test_one_machine_with_a_captures_folder_stays_a_one_host_case(tmp_path):
    """A folder of captures or exports is no machine: on a case with one
    machine its files join that machine, so the case keeps one label (the
    one-host fallbacks hold, the case report is not an estate's) and the
    folder's name never becomes a host matched in free text."""
    from core.report_exit import case_report_path
    from core.work_order import _only_host
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": b"EVF\x09\x0d\x0a\xff\x00" + bytes(64),
                            "evidence/network/capture.pcap": bytes(64),
                            "evidence/exports/autoruns.csv": b"a,b\n1,2\n"})
    data = EL.sync_evidence_links(root, persist=True)
    assert EL.case_host_labels(root) == ["CORP-WS01"] and _only_host(str(root)) == "CORP-WS01"
    assert EL.host_for_image("evidence/network/capture.pcap", root) == "CORP-WS01"
    assert EL.host_for_image("evidence/exports/autoruns.csv", root) == "CORP-WS01"
    assert known_case_hosts(root) == ["CORP-WS01"] and "network" not in EL.linked_hosts(root)
    assert case_report_path(root, "estate").name.endswith("_investigation_report.md")
    assert {r["kind"] for r in data["derived"]} == {"folder"}


def test_a_collected_installation_is_a_machine_without_an_image(tmp_path):
    """A collected Windows tree (a config folder holding a SYSTEM hive) is a
    machine's evidence though it holds no image."""
    root = _case(tmp_path, {"evidence/CORP-WS02/C/Windows/System32/config/SYSTEM": bytes(64),
                            "evidence/CORP-WS02/C/Users/jane.doe/NTUSER.DAT": bytes(64),
                            "evidence/tables/logons.csv": b"a\n"})
    data = EL.sync_evidence_links(root, persist=True)
    assert [r["label"] for r in data["derived"] if r["kind"] == "folder" and r["path"] == "evidence/CORP-WS02"] \
        == ["CORP-WS02"]
    assert EL.host_for_image("evidence/tables/logons.csv", root) == "CORP-WS02"

EWF = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)

def test_a_machine_image_added_deep_in_a_folder_is_seen_by_the_next_sync(tmp_path):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": EWF,
                            "evidence/CORP-WS02/collection/notes/readme.txt": b"collected by jane.doe\n"})
    (root / "evidence/CORP-WS02/collection/disk").mkdir()
    first = EL.sync_evidence_links(root, persist=True)["derived"]
    # One machine: the folder without an image joins it.
    assert [(r["label"], r["path"]) for r in first] == [("CORP-WS01", "evidence/CORP-WS01"),
                                                         ("CORP-WS01", "evidence/CORP-WS02")]
    (root / "evidence/CORP-WS02/collection/disk/corp-ws02.E01").write_bytes(EWF)
    later = EL.sync_evidence_links(root, persist=True)["derived"]
    assert [r["label"] for r in later] == ["CORP-WS01", "CORP-WS02"]
    assert EL.host_for_image("evidence/CORP-WS02/collection/disk/corp-ws02.E01", root) == "CORP-WS02"

def test_the_plan_reads_the_operators_rows_and_never_derives(tmp_path, monkeypatch):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": EWF,
                            "evidence/CORP-WS02/corp-ws02.E01": EWF})
    EL.sync_evidence_links(root, persist=True)                 # the intake writes the derived rows
    calls: list = []
    real = EL.derive_hosts
    monkeypatch.setattr(EL, "derive_hosts", lambda d: calls.append(d) or real(d))
    from core.investigation_plan import build_investigation_plan
    for persist in (False, True):                              # a turn's rebuild, the intake's plan
        build_investigation_plan(root, {"case_id": "CASE-A"}, persist=persist)
    assert calls == []
    assert [r["label"] for r in EL.load_evidence_links(root)["derived"]] == ["CORP-WS01", "CORP-WS02"]

def test_one_intake_derives_the_layout_once(tmp_path, monkeypatch):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": EWF,
                            "evidence/CORP-WS02/corp-ws02.E01": EWF})
    walked: list = []
    real = EL._derive
    monkeypatch.setattr(EL, "_derive", lambda r, e: walked.append(1) or real(r, e))
    from core.incremental import plane_a_scan
    result = plane_a_scan(root, persist=True)
    assert len(walked) == 1
    brief = result.get("rerun_brief_text") or ""
    assert "**CORP-WS01**" in brief and "**CORP-WS02**" in brief

def test_a_links_file_written_without_derived_rows_is_synced_by_the_brief(tmp_path):
    root = _case(tmp_path, {"evidence/CORP-WS01/corp-ws01.E01": EWF,
                            "evidence/CORP-WS02/corp-ws02.E01": EWF})
    EL.links_path(root).write_text(json.dumps(                 # the shape a sync without derivation left
        {"entries": [], "hosts": [], "paths": [], "aliases": {}}), encoding="utf-8")
    from core.rerun_brief import build_rerun_brief
    text = build_rerun_brief(root, {"case_id": "CASE-A"}).get("text") or ""
    assert "**CORP-WS01**" in text and "**CORP-WS02**" in text
    assert [r["label"] for r in EL.load_evidence_links(root)["derived"]] == ["CORP-WS01", "CORP-WS02"]

def _typed(tmp_path: Path, rows: list[dict], aliases: dict | None = None) -> Path:
    """A case whose brief table names the hosts (entries written straight)."""
    root = _case(tmp_path, {str(r["path"]): bytes(64) for r in rows})
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"entries": rows, "aliases": aliases or {}}), encoding="utf-8")
    return root


def test_a_name_two_hosts_claim_names_neither_but_a_label_or_alias_keeps_its_host(tmp_path):
    from core.work_order import _named_host
    root = _typed(tmp_path, [
        {"label": "CORP-WS01", "path": "evidence/a/disk.raw"},
        {"label": "CORP-WS02", "path": "evidence/b/disk.raw"},
        {"label": "CORP-WS03", "path": "evidence/c/corp-ws01.raw"},      # a stem that is another host's label
        {"label": "CORP-WS03", "path": "evidence/c/corp-ws01.mem"},      # one host claiming a name twice
        {"label": "CORP-WS04", "path": "evidence/d/box.E01"}],
        aliases={"box": "CORP-WS02"})                                    # the operator's alias on a shared name
    for shared in ("disk", "disk.raw", "DISK"):
        assert EL.case_host_for(root, shared) == "", shared
    assert EL.case_host_for(root, "evidence/a/disk.raw") == "CORP-WS01"
    assert EL.case_host_for(root, "evidence/b/disk.raw") == "CORP-WS02"
    assert EL.case_host_for(root, "corp-ws01") == "CORP-WS01"             # the label wins over the stem
    assert EL.case_host_for(root, "evidence/c/corp-ws01.raw") == "CORP-WS03"
    assert EL.case_host_for(root, "corp-ws01.mem") == "CORP-WS03"
    assert EL.case_host_for(root, "box") == "CORP-WS02"                   # the alias wins over the stem
    assert EL.case_host_for(root, "box.E01") == "CORP-WS04"
    assert _named_host(root, "the Prefetch folder of disk") == ""
    assert _named_host(root, "the Prefetch folder of evidence/b/disk.raw") == "CORP-WS02"


def test_a_computer_name_two_images_share_names_neither_and_find_target_refuses_the_shared_stem(tmp_path):
    from core.contents_index import find_target
    from core.work_order import _named_host
    ewf = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)
    root = _case(tmp_path, {"evidence/CORP-WS01/img.E01": ewf, "evidence/CORP-WS02/img.E01": ewf})
    EL.sync_evidence_links(root, persist=True)
    (root / ".atlas" / "mount_plan.json").write_text(json.dumps({"images": [
        {"path": str(root / "evidence/CORP-WS01/img.E01")}, {"path": str(root / "evidence/CORP-WS02/img.E01")}]}),
        encoding="utf-8")
    (root / "analysis" / "baseline").mkdir(parents=True)
    for host in ("CORP-WS01", "CORP-WS02"):
        (root / "analysis" / "baseline" / f"{host}.json").write_text(json.dumps({
            "installation": "C", "image": f"evidence/{host}/img.E01",
            "identity": {"computer_name": "WORKSTATION", "hostname": "workstation"}}), encoding="utf-8")
    assert known_case_hosts(root) == ["CORP-WS01", "CORP-WS02"]
    for shared in ("img", "img.E01", "WORKSTATION", "workstation"):
        assert EL.case_host_for(root, shared) == "", shared
    assert EL.case_host_for(root, "evidence/CORP-WS01/img.E01") == "CORP-WS01"
    assert EL.case_host_for(root, "evidence/CORP-WS02/img.E01") == "CORP-WS02"
    assert EL.case_host_for(root, "corp-ws02") == "CORP-WS02"
    value, why = find_target(root, "img")
    assert value == "" and "CORP-WS01" in why and "CORP-WS02" in why and "names no host or image" in why
    assert _named_host(root, "the WORKSTATION img") == ""


def test_an_unknown_host_argument_is_refused_naming_the_hosts_within_every_consumer_cut(tmp_path):
    ewf = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)
    root = _case(tmp_path, {"evidence/CORP-WS01/a.E01": ewf, "evidence/CORP-WS02/b.E01": ewf})
    EL.sync_evidence_links(root, persist=True)
    assert EL.host_argument(root, "corp-ws02") == ("CORP-WS02", "")
    assert EL.host_argument(root, "CORP-WS09") == (
        "", "host CORP-WS09 is not a host of this case; its hosts: CORP-WS01, CORP-WS02")
    assert EL.host_argument(root, "") == ("", "host (none) is not a host of this case; its hosts: CORP-WS01, CORP-WS02")
    # A case naming no host takes no host argument.
    bare = _case(tmp_path / "bare", {"evidence/notes.txt": b"x"})
    assert EL.host_argument(bare, "CORP-WS09") == ("", "")
    # Thirty labels and a long name: every consumer cut (the ruling entry
    # with a 7-digit id, a plan's why, the frontier's dropped proposal
    # behind its 93-character prefix) keeps the list whole with its count.
    labels = [f"CORP-WORKSTATION-{n:02d}" for n in range(1, 31)]
    wide = _typed(tmp_path / "wide", [{"label": h, "path": f"evidence/{h.lower()}.raw"} for h in labels])
    label, why = EL.host_argument(wide, "x" * 500)
    assert label == "" and why.endswith(" more)")
    shown = why.split("its hosts: ", 1)[1].rsplit(" (+", 1)[0].split(", ")
    more = int(why.rsplit("(+", 1)[1].split(" ")[0])
    assert shown == labels[:len(shown)] and len(shown) + more == 30 and len(shown) >= 1
    assert len(f"ruling promote #1234567: {why}") <= 300
    assert len(f"proposal {'w' * 80!r}: {why}") <= 300


def test_the_frontier_drops_a_proposal_on_an_unknown_host_with_the_hosts_whole(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import patch

    from agent.frontier import SubmitApplier
    labels = [f"CORP-WORKSTATION-{n:02d}" for n in range(1, 31)]
    root = _typed(tmp_path, [{"label": h, "path": f"evidence/{h.lower()}.raw"} for h in labels])
    ap = SubmitApplier(SimpleNamespace(), str(root), None, {"call_id": 3, "task_ids": ["task-0001"]}, "synthesis")
    with patch("core.question_plan.reading_tools", return_value=[("table.table_grep", "search tables")]):
        ap._lead({"tool": "table.table_grep", "host": "x" * 500, "source": "evidence/x.csv", "pattern": "a",
                  "why": "w" * 80}, proposal=True)
    (dropped,) = ap.out["proposals_dropped"]
    assert dropped.startswith(f"proposal {'w' * 80!r}: host {'x' * 40} is not a host of this case; its hosts: ")
    assert dropped.endswith(" more)") and len(dropped) <= 300
    shown = dropped.split("its hosts: ", 1)[1].rsplit(" (+", 1)[0].split(", ")
    assert shown and all(h in labels for h in shown)


def test_a_compound_folder_label_names_its_host_by_its_whole_name(tmp_path):
    """A folder named name-word (jane-laptop) binds as a whole: the word
    alone in prose names no host, so a sentence about another host stays
    that host's."""
    from core.claim_graph import infer_host_from_text
    from core.forensic_citation import host_mentioned
    ewf = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)
    root = _case(tmp_path, {"evidence/CORP-SRV01/srv01.E01": ewf, "evidence/jane-laptop/disk.E01": ewf})
    EL.sync_evidence_links(root, persist=True)
    assert sorted(known_case_hosts(root)) == ["CORP-SRV01", "jane-laptop"]
    sentence = "No logon from the attacker's laptop was recorded on CORP-SRV01."
    assert infer_host_from_text(root, sentence) == ("CORP-SRV01", ["CORP-SRV01"])
    assert host_mentioned("jane-laptop", "jane-laptop")
    assert host_mentioned("jane-laptop", "evidence/jane-laptop/disk.E01")


def test_a_whole_label_binds_as_written(tmp_path):
    """A machine folder named with one word (laptop) is that machine's
    name in the brief and the operator's questions: the word in prose
    names the host."""
    from core.claim_graph import infer_host_from_text
    ewf = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)
    root = _case(tmp_path, {"evidence/laptop/l.E01": ewf, "evidence/CORP-SRV01/srv01.E01": ewf})
    EL.sync_evidence_links(root, persist=True)
    assert infer_host_from_text(root, "On the laptop, jane.doe ran the installer.") == ("laptop", ["laptop"])

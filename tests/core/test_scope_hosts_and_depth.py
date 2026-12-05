"""The report's scope statements agree with the item table below them.

The estate host list names the hosts of the delivered items first, so a
host whose evidence produced no finding is still named, then the hosts
only beliefs name, marked so (core.report_assemble._scope_hosts). The
coverage headline counts contact and carries, beside it, the depth its
rows print (core.evidence_items.report_lines). The legend's folder
sentence says what the status prints. Invented fixtures only (CASE-A,
CORP-WS01, CORP-DC01, CORP-FS01, EXT-HOST9, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import coverage_ledger as cl
from core import evidence_items as ei
from core.claim_graph import add_claim
from core.execution_log import ExecutionLog
from core.report_assemble import _scope_hosts, assemble_client_report

IMAGES = {"CORP-WS01": "evidence/corp-ws01.E01", "CORP-DC01": "evidence/corp-dc01.E01",
          "CORP-FS01": "evidence/corp-fs01.E01"}
SUFFIX = " (from findings; no delivered item is labelled with it)"
LOGS = "evidence/corp-ws01/C/Windows/System32/winevt/Logs"


@pytest.fixture
def estate(tmp_path):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "evidence", "analysis", "reports"):
        (case / sub).mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID** CASE-A\n", encoding="utf-8")
    for rel in IMAGES.values():
        (case / rel).write_bytes(b"x" * 16)
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": label, "path": rel} for label, rel in IMAGES.items()]}), encoding="utf-8")
    cl.build_coverage_ledger(case)
    return case


# 1 ── the hosts ───────────────────────────────────────────────────────────

def test_the_host_list_names_every_delivered_host_once_and_marks_a_host_only_findings_name(estate):
    assert ei.delivered_hosts(estate) == ["CORP-DC01", "CORP-FS01", "CORP-WS01"]       # the table's path order
    # A short written form is its item's host; a host no item is labelled with comes after, in belief order.
    findings = [{"host": "ws01"}, {"host": "EXT-HOST9"}, {"host": "ws01"}, {"host": ""}]
    assert _scope_hosts(estate, findings) == [("CORP-DC01", True), ("CORP-FS01", True), ("CORP-WS01", True),
                                              ("EXT-HOST9", False)]
    assert _scope_hosts(estate, []) == [("CORP-DC01", True), ("CORP-FS01", True), ("CORP-WS01", True)]


def test_the_report_lists_a_delivered_host_without_a_finding_and_the_summary_names_the_same_hosts(estate):
    add_claim(estate, "A network logon reached the workstation T1021", confidence="LIKELY", host="ws01")
    add_claim(estate, "An outside system received the archive T1041", confidence="LIKELY", host="EXT-HOST9")
    text = assemble_client_report(estate, report_scope="estate", compose=False)
    assert ("**Hosts (delivered evidence and current beliefs):**\n\n- `CORP-DC01`\n- `CORP-FS01`\n- `CORP-WS01`\n"
            f"- `EXT-HOST9`{SUFFIX}\n") in text
    assert "Analyzed hosts (from current beliefs)" not in text
    assert " spanning CORP-DC01, CORP-FS01, CORP-WS01, EXT-HOST9. " in text


def test_with_no_item_labelled_with_a_host_the_belief_hosts_keep_their_heading(tmp_path):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "evidence", "analysis", "reports"):
        (case / sub).mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID** CASE-A\n", encoding="utf-8")
    (case / "evidence" / "disk.E01").write_bytes(b"x" * 16)
    cl.build_coverage_ledger(case)
    add_claim(case, "A network logon reached the workstation T1021", confidence="LIKELY", host="CORP-WS01")
    assert ei.delivered_hosts(case) == [] and _scope_hosts(case, [{"host": "CORP-WS01"}]) == [("CORP-WS01", False)]
    text = assemble_client_report(case, report_scope="estate", compose=False)
    assert "**Analyzed hosts (from current beliefs):**\n\n- `CORP-WS01`\n" in text
    assert "delivered evidence and current beliefs" not in text and SUFFIX not in text


def test_an_item_withheld_under_a_handover_adds_no_host(estate, monkeypatch):
    from core import handling_stop as hs
    monkeypatch.setattr(hs, "state", lambda _c: {"class": "csam", "frame": "incident", "device": "CORP-FS01"})
    monkeypatch.setattr(hs, "device_paths", lambda _c, _d: [str(estate / IMAGES["CORP-FS01"])])
    assert ei.delivered_hosts(estate) == ["CORP-DC01", "CORP-WS01"]
    # The handed-over device's host appears only when a belief names it.
    assert _scope_hosts(estate, [{"host": "CORP-FS01"}])[-1] == ("CORP-FS01", False)


def test_the_item_hosts_are_resolved_over_one_load_of_the_case_hosts(estate, monkeypatch):
    import core.forensic_citation as fc
    loads: list[int] = []
    real = fc.known_case_hosts
    monkeypatch.setattr(fc, "known_case_hosts", lambda c: loads.append(1) or real(c))
    # No link names these paths: the host is the label the path carries.
    (estate / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": label, "path": f"evidence/elsewhere/{label}.raw"} for label in IMAGES]}), encoding="utf-8")
    assert ei.delivered_hosts(estate) == ["CORP-DC01", "CORP-FS01", "CORP-WS01"] and loads == [1]


def test_an_archive_extracted_to_nested_folders_counts_each_file_once(tmp_path):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "evidence", "exports/tools/bin"):
        (case / sub).mkdir(parents=True)
    (case / "evidence" / "tools.zip").write_bytes(b"PK\x03\x04" + b"\0" * 16)
    for rel in ("readme.txt", "bin/a.exe", "bin/b.dll"):
        (case / "exports" / "tools" / rel).write_bytes(b"x")
    cl.build_coverage_ledger(case)
    # One call registers its output folder and the folder of a file it reports.
    assert cl.register_derived_outputs(
        case, tool_name="archive_zip_extract",
        arguments={"archive_path": "evidence/tools.zip", "output_dir": "exports/tools"},
        result_text=json.dumps({"success": True, "artifact_paths": ["exports/tools/bin/a.exe"]}),
    ) == ["exports/tools", "exports/tools/bin"]
    row = next(r for r in ei.rows(case) if r["path"] == "evidence/tools.zip")
    assert row["files"] == 3


# 2 ── the headline and the legend ─────────────────────────────────────────

def _index(monkeypatch, per_image):
    import core.contents_index as ci
    monkeypatch.setattr(ci, "index_status_on", lambda: True)
    monkeypatch.setattr(ci, "inside_counts", lambda _c: {"per_image": per_image})


def test_the_headline_carries_the_sum_of_the_inside_counts_its_rows_print(estate, monkeypatch):
    plain_en, plain_de = ei.report_lines(estate, [], "en")[0], ei.report_lines(estate, [], "de")[0]
    assert plain_en == "**Evidence coverage:** 0 of 3 delivered items examined, 0 blocked, 3 not examined."
    assert plain_de == ("**Auswertung der Beweismittel:** 0 von 3 gelieferten Beweismitteln ausgewertet, "
                        "0 blockiert, 3 nicht ausgewertet.")
    _index(monkeypatch, {IMAGES["CORP-WS01"]: {"high_value": 40, "read": 3},
                         IMAGES["CORP-DC01"]: {"high_value": 12, "read": 0},
                         "evidence/not-an-item.E01": {"high_value": 9, "read": 9}})
    en = ei.report_lines(estate, [], "en")
    assert en[0] == plain_en[:-1] + "; inside the images 3 of 52 high-value files read."
    rows = "\n".join(en)
    assert "; 3 of 40 high-value files read inside |" in rows and "; 0 of 12 high-value files read inside |" in rows
    assert ei.report_lines(estate, [], "de")[0] == plain_de[:-1] + "; in den Abbildern 3 von 52 wertvollen Dateien gelesen."
    # An index that lists no high-value file of an item: the headline as it was.
    _index(monkeypatch, {"evidence/not-an-item.E01": {"high_value": 9, "read": 9}})
    assert ei.report_lines(estate, [], "en")[0] == plain_en
    _index(monkeypatch, {IMAGES["CORP-WS01"]: {"high_value": 0, "read": 0}})
    assert ei.report_lines(estate, [], "en")[0] == plain_en


@pytest.fixture
def folder(tmp_path, monkeypatch):
    case = tmp_path / "CASE-A"
    for sub in (".atlas", "analysis"):
        (case / sub).mkdir(parents=True)
    for name in ("Security.evtx", "System.evtx"):
        (case / LOGS).mkdir(parents=True, exist_ok=True)
        (case / LOGS / name).write_bytes(b"x" * 16)
    log = ExecutionLog()
    log.configure("CASE-A", str(case / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    cl.build_coverage_ledger(case)
    args = {"evtx_path": f"{LOGS}/Security.evtx"}
    cid = log.record_tool_call("<py>:evtx_evtx_parse", True, False, 0, 0, stdout_excerpt="logon rows")
    log.annotate_tool_call(cid, args=json.dumps(args), mcp_tool="evtx_evtx_parse")
    cl.observe_tool_paths(case, tool_name="evtx_evtx_parse", cmd_or_args=json.dumps(args), success=True,
                          result_text=json.dumps({"success": True, "_atlas_call_id": cid}))
    return case


def test_the_legend_says_what_the_status_of_a_folder_prints(folder, monkeypatch):
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "1")
    en, de = ei.report_lines(folder, [], "en"), ei.report_lines(folder, [], "de")
    assert "| folder | read: evtx_evtx_parse (call " in en[-1]
    assert en[2] == ei._T["en"]["legend_read"] and de[2] == ei._T["de"]["legend_read"]
    assert en[2].endswith("For a folder or an extracted archive the status names the first call that read a file "
                          "of it (or that only listed it), not how much of it was read: Evidence Gaps list its "
                          "high-value files no call read, by file or by content class.")
    assert de[2].endswith("nicht wie viel davon gelesen wurde: die Beweislücken führen seine wertvollen Dateien, "
                          "die kein Aufruf gelesen hat, je Datei oder je Inhaltsklasse.")
    # A row that prints the count of named files keeps the sentence about the count.
    led = cl.load_ledger(folder)
    for item in led["items"].values():
        item.pop("read_by", None)
        item.pop("listed_by", None)
    cl.save_ledger(folder, led)
    en = ei.report_lines(folder, [], "en")
    assert "| folder | examined: named 1 of 2 files" in en[-1] and en[2] == ei._T["en"]["legend"]
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "0")
    assert ei.report_lines(folder, [], "en")[2] == ei._T["en"]["legend"]
    assert ei.report_lines(folder, [], "de")[2] == ei._T["de"]["legend"]


@pytest.mark.parametrize("disposition", ["0", "1"])
def test_an_unread_high_value_file_of_a_read_folder_has_the_gap_line_the_legend_names(folder, monkeypatch,
                                                                                    disposition):
    monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "1")
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", disposition)
    assert "read: evtx_evtx_parse" in ei.report_lines(folder, [], "en")[-1] and ei.gap_lines(folder, "en") == []
    if disposition == "0":
        # by file
        from core.artifact_value import gap_lines
        gaps = gap_lines(folder, "en")
        assert any(g.startswith("- Not opened: `System.evtx`") for g in gaps)
        assert not any("`Security.evtx`" in g for g in gaps)
    else:
        # by content class, under the item's path
        from core.evidence_disposition import report_lines
        lines = report_lines(folder, "en")
        start = lines.index("### Evidence not decided")
        assert any(ln.startswith(f"- {LOGS}: ") for ln in lines[start:])

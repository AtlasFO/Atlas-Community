"""Every reference a report prints to a belief goes through one resolver: a
superseded id names its successor once, a retired number prints only with
its retire word, a finding of another report says so, no graph id and no
"call ?" is printed, and a line of the analyst's evidence text carries a
call's label only when that call holds it. Invented fixtures only
(CORP-WS01, CORP-DC01, jane.doe, 203.0.113.x, dates in 2031)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from core import claim_graph as cg
from core.finding_index import (
    _QUOTED_RE, RETIRE_WORDS, ensure_finding_ids, load_index, node_ref_re, ref_label, refs_in_text,
)
from core.report_i18n import t

LOGON = "jane.doe logged on to CORP-WS01 from 203.0.113.7 at 2031-03-01 10:22:13 UTC"


# ── the resolver's ends ────────────────────────────────────────────────────

def _n(status="new", kind="claim", **kw):
    return {"kind": kind, "status": status, **kw}


def test_a_reference_resolves_to_what_stands_at_the_end_of_its_chain():
    nodes = {
        "C0001": _n("superseded", superseded_by="C0002"), "C0002": _n("superseded", superseded_by="C0003"),
        "C0003": _n("updated"),
        "C0004": _n("withdrawn"),
        "C0005": _n("superseded", superseded_by="C0006"), "C0006": _n("conflict"),
        "C0007": _n("superseded", superseded_by="O0008"), "O0008": _n(kind="observation"),
        "C0009": _n("superseded", superseded_by="C0010"), "C0010": _n("superseded", superseded_by="C0009"),
        "C0011": _n("superseded", superseded_by="C0099"),
        "C0012": _n("superseded"),
        "C10000": _n("needs_review"),
        "H0013": _n(kind="hypothesis"),
        "C0014": _n("new"),
        "C0015": _n("superseded", superseded_by="C0003"),
    }
    by = {n: f"F-{int(n[1:]):03d}" for n in nodes if n[0] == "C" and n not in ("C0014", "C0015")}
    shown = {"C0003": "F-003", "C10000": "F-10000"}
    ref = lambda nid, s=shown: ref_label(nodes, by, nid, s)  # noqa: E731
    assert ref("C0001") == ref("C0002") == ref("C0003") == ("F-003", "")
    assert ref("C0004") == ("F-004", "ref_withdrawn")
    assert ref("C0005") == ("F-005", "ref_conflict") and ref("C0006") == ("F-006", "ref_conflict")
    # Nothing stands behind it: an observation, a cycle, a successor the graph lacks, none named.
    for nid in ("C0007", "C0009", "C0010", "C0011", "C0012"):
        assert ref(nid) == (by[nid], "ref_superseded"), nid
    assert ref("C10000") == ("F-10000", "")
    assert ref("O0008") == ("", "ref_observation")
    assert ref("H0013") is None and ref("C0777") is None and ref("C0014") is None
    # A finding that stands outside the document: a host report naming another host's.
    assert ref_label(nodes, by, "C0001", {"C10000": "F-10000"}) == ("F-003", "ref_case_report")
    # No document given: the case as a whole.
    assert ref_label(nodes, by, "C0001") == ("F-003", "")
    # Free text speaks of the reference itself: its own number, anchored at the end (``replaces``);
    # the end's only when it has none. Retired and standing references print as in a list.
    w = lambda nid, s=shown: ref_label(nodes, by, nid, s, written=True)  # noqa: E731
    assert (w("C0001"), w("C0002"), w("C0003"), w("C0015")) == (
        ("F-001", ""), ("F-002", ""), ("F-003", ""), ("F-003", ""))
    assert ref_label(nodes, by, "C0001", {"C10000": "F-10000"}, written=True) == ("F-001", "ref_case_report")
    assert ref_label(nodes, by, "C0001", written=True) == ("F-001", "")
    assert all(w(n) == ref(n) for n in ("C0004", "C0005", "C0007", "C0009", "C0012", "C10000", "O0008"))
    assert node_ref_re().findall("C0001 N0002 C10000 O0008 X0001 C001") == ["C0001", "N0002", "C10000"]


# ── a case with every kind of reference ───────────────────────────────────

def _case_dir(tmp_path: Path) -> Path:
    case = tmp_path / "CASE-A"
    for d in (".atlas", "evidence", "analysis", "reports"):
        (case / d).mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID** CASE-A\n", encoding="utf-8")
    return case


def _claim(case: Path, text: str, host: str = "CORP-WS01", conf: str = "LIKELY") -> str:
    r = cg.add_claim(case, text, confidence=conf, host=host)
    assert r["success"], r
    ensure_finding_ids(case)        # numbered when recorded, as the record path does
    return r["node_id"]


@pytest.fixture
def case(tmp_path):
    """C1 -> C2 -> C3 (a two-step chain); C4 withdrawn, the basis of a step;
    C5 on another host; C6 -> C7, C7 folded under its conclusion; C8 under
    review; C9 -> C10 in conflict; a closed question that still links the
    old ids; a step whose rationale names C1."""
    case = _case_dir(tmp_path)
    ids = {}
    ids["c1"] = _claim(case, LOGON + ".")
    ids["c2"] = _claim(case, LOGON + " over RDP (logon type 10).")
    ids["c3"] = _claim(case, LOGON + " over RDP, session 4.")
    ids["c4"] = _claim(case, "svc-backup was created on CORP-WS01 at 2031-03-01 10:40:02 UTC by jane.doe.")
    ids["c5"] = _claim(case, "The scheduled task Updater ran tool.exe on CORP-DC01 at 2031-03-01 11:05:44 UTC.",
                       host="CORP-DC01")
    ids["c6"] = _claim(case, "tool.exe was written to C:/Users/jane.doe/AppData/Local/Temp at 2031-03-01 10:31:02 UTC.")
    ids["c7"] = _claim(case, "tool.exe (4096 bytes) was written to the Temp folder "
                             "of jane.doe on CORP-WS01 at 2031-03-01 10:31:02 UTC.")
    ids["c8"] = _claim(case, "The share \\\\CORP-FS01\\finance was listed from CORP-WS01 at 2031-03-01 10:50:09 UTC.")
    ids["c9"] = _claim(case, "The Security log of CORP-WS01 was cleared at 2031-03-01 11:20:31 UTC.")
    ids["c10"] = _claim(case, "The Security log of CORP-WS01 was cleared at 2031-03-01 11:20:31 UTC by svc-backup.")
    for key, action, phase, basis, why in (
            ("r1", "Reset the password of jane.doe", "contain", "c1", "credential use indicated by {c1}"),
            ("r2", "Disable the account svc-backup", "eradicate", "c4", "the account named by {c4}")):
        r = cg.add_recommendation(case, action=action, phase=phase, basis_ids=[ids[basis]],
                                  rationale=why.format(**ids), hosts=["CORP-WS01"])
        assert r["success"], r
        ids[key] = r["node_id"]
    assert cg.supersede(case, ids["c1"], ids["c2"], reason="the logon type is named")["success"]
    assert cg.supersede(case, ids["c2"], ids["c3"], reason="the session is named")["success"]
    assert cg.supersede(case, ids["c6"], ids["c7"], reason="the hash is named")["success"]
    assert cg.supersede(case, ids["c9"], ids["c10"], reason="the account is named")["success"]
    assert cg.supersede(case, ids["c4"], reason="shown wrong: the account predates the logon")["success"]
    r = cg.promote_conclusion(case, ids["c7"])
    assert r["success"], r
    ids["n1"] = r["node_id"]
    g = cg.load_graph(case)
    g["nodes"][ids["c8"]]["status"] = "needs_review"
    g["nodes"][ids["c10"]]["status"] = "conflict"
    cg.save_graph(case, g)
    ensure_finding_ids(case)
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [{
        "id": "task-0001", "status": "answered", "text": "Which account logged on to CORP-WS01, and what did it do?",
        "related_claim_ids": [ids[k] for k in ("c1", "c2", "c3", "c4", "c5", "c6", "c9")],
        "parts": [
            {"id": "p1", "text": "the account", "type": "account", "status": "answered", "value": "jane.doe",
             "claim_ids": [ids["c1"], ids["c3"]]},
            {"id": "p2", "text": "the account it created", "type": "account", "status": "answered",
             "value": "svc-backup", "claim_ids": [ids["c4"]]},
            {"id": "p3", "text": "the tool it dropped", "type": "file", "status": "answered", "value": "",
             "bound_by": "analyst", "closed_by": "analyst", "claim_ids": [ids["c6"]]}]}]}), encoding="utf-8")
    return case, ids


def _fid(case: Path, nid: str) -> str:
    return load_index(case)["by_node_id"][nid]


def _report(case: Path, lang: str = "en", **kw) -> str:
    from core.report_assemble import assemble_client_report
    with patch("core.case_config.get_report_language", return_value=lang):
        return assemble_client_report(case, compose=False, **kw)


# ── answers ───────────────────────────────────────────────────────────────

def test_an_answer_names_each_finding_once_and_no_belief_that_is_gone(case):
    case, ids = case
    f3, f4, f5 = (_fid(case, ids[k]) for k in ("c3", "c4", "c5"))
    n1 = _fid(case, ids["n1"])
    md = _report(case)
    # Two ids of one finding print one number; a withdrawn link supports nothing.
    assert f"- the account: answered ({f3})" in md
    support = next(ln for ln in md.splitlines() if ln.startswith("Supported by"))
    assert support.count(f3) == 1 and f4 not in support and _fid(case, ids["c1"]) not in support
    assert f5 in support and _fid(case, ids["c9"]) not in support
    # A part whose every reference is retired says what became of it, never a bare "answered".
    assert f"- the account it created: answered ({f4} withdrawn)" in md
    # A superseded claim folded under its conclusion prints the conclusion's number.
    assert f"({n1})" in next(ln for ln in md.splitlines() if ln.startswith("- the tool it dropped"))
    de = _report(case, "de")
    assert f"({f4} zurückgezogen)" in de


def test_a_composed_answer_maps_dedupes_and_leaves_what_it_does_not_know(case):
    from core.report_assemble import _Refs, _composed_answer_lines, _composed_text_lines, printed_findings
    case, ids = case
    findings, open_q = printed_findings(case)
    refs = _Refs(case, [*findings, *open_q], "en")
    f3, f4 = _fid(case, ids["c3"]), _fid(case, ids["c4"])
    obs = cg.add_observation(case, "A logon row for jane.doe.", host="CORP-WS01")["node_id"]
    refs = _Refs(case, [*findings, *open_q], "en")
    composed = {"sheet": {"beliefs": [(ids["c1"], "linked"), (ids["c3"], "linked")]}, "lead_tier": "LIKELY",
                "sentences": [
                    {"text": f"jane.doe logged on, as {ids['c1']} and C0999 show.", "none": False,
                     "ids": [ids["c1"], ids["c3"]]},
                    {"text": "The account it created is no longer asserted.", "ids": [ids["c4"]], "none": False},
                    {"text": "A logon row was seen.", "ids": [obs], "none": False},
                    {"text": "Nothing else is known.", "ids": ["C0999"], "none": False}]}
    line = _composed_text_lines(composed, refs, "en")
    f1 = _fid(case, ids["c1"])
    assert f"jane.doe logged on, as {f1} and C0999 show [{f3}]." in line          # mapped, once; unknown left
    assert f"is no longer asserted [{f4} withdrawn]." in line
    assert "A logon row was seen [an observation]." in line
    assert "Nothing else is known [not established]." in line and "[]" not in line
    task = {"id": "task-0001", "status": "answered", "related_claim_ids": [ids["c1"], ids["c2"], ids["c3"], ids["c4"]]}
    text = "\n".join(_composed_answer_lines(1, "Who logged on?", task, {}, composed, refs, "en"))
    support = next(ln for ln in text.splitlines() if ln.startswith("Supported by"))
    assert support == f"Supported by {f3} · an observation"
    # Cited beside the analyst's links: the observation alone (the withdrawn and the unknown id print nowhere).
    assert [ln for ln in text.splitlines() if ln.startswith("Also cited")] == [
        "Also cited, not linked to this question by the analyst: an observation"]


# ── the findings' footers ─────────────────────────────────────────────────

def test_a_retired_number_is_anchored_at_the_finding_that_replaced_it(case):
    case, ids = case
    f1, f2, f3, f6 = (_fid(case, ids[k]) for k in ("c1", "c2", "c3", "c6"))
    n1 = _fid(case, ids["n1"])
    md = _report(case)
    block = md[md.index(f'<a id="{f3.lower()}"></a>'):md.index(f"### {f3} ")]
    assert f'<a id="{f1.lower()}"></a>' in block and f'<a id="{f2.lower()}"></a>' in block
    assert f"replaces {f1}, {f2}" in md
    # Moved with the fold: the conclusion carries what its claim replaced.
    head = md[md.index(f'<a id="{n1.lower()}"></a>'):md.index(f"### {n1} ")]
    assert f'<a id="{f6.lower()}"></a>' in head
    assert f"ersetzt {f1}, {f2}" in _report(case, "de")


def test_a_refinement_follows_its_base_through_a_supersede(tmp_path):
    from tests.core.test_refinements import EVENT, _case, _claim as claim
    case = _case(tmp_path)
    a = claim(case, EVENT + ".", "CONFIRMED", 1)
    b = claim(case, EVENT + ", pushed from 198.51.100.23 by CORP\\operator.", "SUSPECTED", 2)
    ensure_finding_ids(case)
    r = cg.add_claim(case, "The service PSEXESVC was installed on WS-EXAMPLE at 2031-02-04 12:06:28 UTC by setup.",
                     confidence="CONFIRMED", host="WS-EXAMPLE")
    assert cg.supersede(case, a, r["node_id"], reason="the installer is named")["success"]
    assert cg.load_graph(case)["nodes"][b]["refines"] == a
    md = _report(case, report_scope="estate")
    succ = _fid(case, r["node_id"])
    assert f"Refines {succ} [CONFIRMED]" in md and f"Refined by {_fid(case, b)} [SUSPECTED]" in md


# ── the response plan ─────────────────────────────────────────────────────

@pytest.mark.parametrize("lang,word", [("en", "withdrawn"), ("de", "zurückgezogen")])
def test_a_step_names_its_basis_by_the_number_that_stands(case, lang, word):
    from core.recommendations import build_catalog, render_markdown
    case, ids = case
    f3, f4 = _fid(case, ids["c3"]), _fid(case, ids["c4"])
    cat = build_catalog(case)
    rows = {r["id"]: r for r in cat["recommendations"]}
    # The basis was swapped on supersede; its number comes from the index.
    assert [b["finding_id"] for b in rows[ids["r1"]]["basis"]] == [f3]
    assert rows[ids["r1"]]["rationale"].endswith(ids["c1"])           # stored text unchanged
    text = "\n".join(render_markdown(cat, lang))
    step = next(ln for ln in text.splitlines() if "jane.doe" in ln)
    assert f": {f3} [LIKELY] · {ids['r1']}" in step
    assert f"  - credential use indicated by {f3}" in text
    lost = text[text.index(f"### {t('response_basis_lost', lang)}"):]
    assert f"{f4} {word} · {ids['r2']}" in lost and f"  - the account named by {f4} {word}" in lost
    assert f"  - {f4} {word}: " in lost
    assert not node_ref_re().search(text)
    # The summary's next steps cite ids the section prints.
    md = _report(case, lang)
    # In the report the rationale names the id it was written with by its own number (anchored at F-003).
    assert f"  - credential use indicated by {_fid(case, ids['c1'])}" in md
    cited = re.findall(r" — (R\d{4,})$", md, flags=re.M)
    assert cited and all(f" · {r}" in md for r in cited)


@pytest.mark.parametrize("lang,word", [("en", "withdrawn"), ("de", "zurückgezogen")])
def test_a_step_prints_its_basis_by_the_reports_one_rule(case, lang, word):
    from core.recommendations import build_catalog, render_markdown
    case, ids = case
    f4 = _fid(case, ids["c4"])
    cat = build_catalog(case)
    lost_head = f"### {t('response_basis_lost', lang)}"
    # A basis retired before it was numbered: its word alone, no graph id, no tier.
    cat["refs"][ids["c4"]] = ["", "ref_withdrawn"]
    for r in cat["recommendations"]:
        for b in r["basis"]:
            b["finding_id"] = "" if b["id"] == ids["c4"] else b["finding_id"]
    lost = "\n".join(render_markdown(cat, lang)).split(lost_head, 1)[1]
    step = next(ln for ln in lost.splitlines() if "svc-backup" in ln)
    assert step.endswith(f": {word} · {ids['r2']}") and f"  - {word}: " in lost
    # No resolver at all: the number the row carries, its status in the report's language.
    cat.pop("refs")
    for r in cat["recommendations"]:
        for b in r["basis"]:
            b["finding_id"] = f4 if b["id"] == ids["c4"] else b["finding_id"]
    lost = "\n".join(render_markdown(cat, lang)).split(lost_head, 1)[1]
    assert f"  - {f4} {word}: " in lost


def test_the_diff_report_names_a_successor_by_its_number(case):
    from core.report_snapshots import _format_item_list
    case, ids = case
    line, = _format_item_list([{"id": ids["c1"], "superseded_by": ids["c2"]}], case_dir=case)
    assert line == f"- **{_fid(case, ids['c1'])}** (`{ids['c1']}`) → **{_fid(case, ids['c2'])}** (`{ids['c2']}`)"


# ── read marks ────────────────────────────────────────────────────────────

def test_a_mark_without_a_call_gives_way_only_to_a_read_as_far():
    from core.evidence_items import first_mark, read_mark
    part = {"from": [0, 0], "to": [1, 1]}
    far = {"from": [0, 0], "to": [2, 3]}
    whole_blank = {"call_id": "", "tool": "tsk_icat"}
    part_blank = {"call_id": "", "tool": "evtx_filter", "scanned": [[0, 0], [1, 1]], "end": False}
    assert read_mark(whole_blank, "12", "tsk_icat") == {"call_id": "12", "tool": "tsk_icat"}
    assert read_mark(whole_blank, "12", "evtx_filter", part) is None          # a nearer read never replaces it
    assert read_mark(part_blank, "12", "evtx_filter", part)["call_id"] == "12"
    assert read_mark(part_blank, "12", "evtx_filter", far)["call_id"] == "12"
    assert read_mark({**part_blank, "scanned": [[0, 0], [2, 3]]}, "12", "evtx_filter", part) is None
    assert read_mark({"call_id": "7", "tool": "tsk_icat"}, "12", "tsk_icat") is None
    assert read_mark(whole_blank, "", "tsk_icat") is None
    assert first_mark({"call_id": "", "tool": "fs_list_dir"}, "9", "fs_list_dir") == {"call_id": "9",
                                                                                     "tool": "fs_list_dir"}
    assert first_mark({"call_id": "4", "tool": "fs_list_dir"}, "9", "fs_list_dir") is None
    assert first_mark(None, "", "fs_list_dir") == {"call_id": "", "tool": "fs_list_dir"}


@pytest.mark.parametrize("lang", ["en", "de"])
def test_a_mark_without_a_call_prints_no_question_mark(lang, monkeypatch):
    from core import evidence_items as EI
    monkeypatch.setattr(EI, "_honest", lambda: True)
    tx = EI._tx(lang)
    blank = EI._status({"status": "examined", "read_by": {"call_id": "", "tool": "tsk_icat"}}, tx)
    named = EI._status({"status": "examined", "read_by": {"call_id": "12", "tool": "tsk_icat"}}, tx)
    listed = EI._status({"status": "examined", "listed_by": {"call_id": "", "tool": "fs_list_dir"}}, tx)
    assert "?" not in blank + listed and blank.endswith("tsk_icat") and listed.endswith("fs_list_dir")
    assert named == blank + tx["call_ref"].format(id="12") and "12)" in named


def test_the_ledger_unit_and_the_item_fill_a_listing_mark_alike(tmp_path):
    from core import coverage_ledger as L
    from core import evidence_items as EI
    case = _case_dir(tmp_path)
    img = "evidence/corp-ws01.raw"
    (case / img).write_bytes(b"\0" * 4096)
    (case / ".atlas" / "evidence_inventory.json").write_text(json.dumps({"complete": True, "summary": {}}),
                                                             encoding="utf-8")
    L.build_coverage_ledger(case)

    def marks():
        led = L.load_ledger(case)
        unit = next(u for u in led["units"].values() if u["path"] == img)
        return unit.get("listed_by"), EI.find(led, img).get("listed_by"), EI.find(led, img).get("examined_by")
    L.mark_paths(case, [img], tool="tsk_fls", call_id="", content=False)
    assert marks() == ({"call_id": "", "tool": "tsk_fls"},) * 3
    L.mark_paths(case, [img], tool="tsk_fls", call_id="20", content=False)
    assert marks() == ({"call_id": "20", "tool": "tsk_fls"},) * 3
    L.mark_paths(case, [img], tool="tsk_istat", call_id="30", content=False)
    assert marks() == ({"call_id": "20", "tool": "tsk_fls"},) * 3        # the first call that has an id stands


# ── the analyst's evidence text ───────────────────────────────────────────

EVTX = ("RecordNumber,TimeCreated,EventId,Computer,UserName\n"
        "501,2031-03-01 10:22:13,4624,CORP-WS01,jane.doe\n"
        "502,2031-03-01 10:25:40,4634,CORP-WS01,jane.doe\n")
MFT = ("path,modified\n"
       "C:/Users/jane.doe/AppData/Local/Temp/tool.exe,2031-03-01 10:31:02\n")
HOSTS = ["CORP-WS01", "CORP-DC01"]


@pytest.fixture
def traced(tmp_path):
    case = _case_dir(tmp_path)
    (case / "analysis" / "CASE-A_trace.json").write_text(json.dumps({"entries": [
        {"type": "tool_call", "call_id": 11, "cmd": "<py>:table_table_query", "success": True,
         "args": json.dumps({"path": "analysis/evtx/CORP-WS01_Security_evtx.csv"}), "stdout_excerpt": EVTX},
        {"type": "tool_call", "call_id": 12, "cmd": "<py>:table_table_query", "success": True,
         "args": json.dumps({"path": "analysis/mft/CORP-WS01_mft.csv"}), "stdout_excerpt": MFT}]}), encoding="utf-8")
    return case


def test_a_line_carries_a_call_only_when_that_call_holds_it(traced):
    from core.evidence_resolver import _prose_call
    held = lambda text: _prose_call(traced, text, [11, 12], HOSTS)  # noqa: E731
    # Every field of the line in one call: the file it read, the host, the minute and the event id in one row.
    assert held("CORP-WS01 Security.evtx: EventID 4624 for jane.doe at 2031-03-01 10:22:13") == 11
    # The time of one call beside a file only the other printed: no call holds the line.
    assert held("jane.doe dropped tool.exe (CORP-WS01_mft.csv) at 2031-03-01 10:22:13") is None
    # The event id of one row with the minute of another: two records are no one record.
    assert held("EventID 4634 for jane.doe at 2031-03-01 10:22:13 in Security.evtx") is None
    # A host the call never read.
    assert held("CORP-DC01 Security.evtx EventID 4624 at 2031-03-01 10:22:13") is None
    # Where the call ran is no record of it: a line whose only fields are the
    # host or the file the call read is the analyst's reading, a note.
    assert held("CORP-WS01 was the first host the intruder compromised in the estate") is None
    assert held("Security.evtx proves the domain admin moved laterally to the file server") is None
    assert held("CORP-WS01 Security.evtx: the intruder escalated to domain admin here") is None
    # No field to check and not printed: a note. Printed whole: that call.
    assert held("the account was then used to move laterally to the file server") is None
    assert held("C:/Users/jane.doe/AppData/Local/Temp/tool.exe,2031-03-01 10:31:02") == 12
    assert held("501,2031-03-01 10:22:13,4624,CORP-WS01,jane.doe") == 11


@pytest.mark.parametrize("lang,label", [("en", "analyst's note"), ("de", "Anmerkung des Analysten")])
def test_a_note_is_quoted_with_no_field_from_its_words(traced, lang, label, monkeypatch):
    from core import evidence_resolver as ER
    from core.forensic_citation import MACHINE_CITATION_MARK, citation_from_event, render_citations
    monkeypatch.setattr("core.forensic_citation.known_case_hosts", lambda _c: HOSTS)
    mixed = "jane.doe dropped tool.exe (CORP-WS01_mft.csv) at 2031-03-01 10:22:13"
    node = {"id": "C0001", "host": "CORP-WS01", "input_call_ids": [11, 12], "evidence": [{
        "artifact": "supporting_evidence", "call_id": 11,
        "locator": f"CORP-WS01 Security.evtx: EventID 4624 for jane.doe at 2031-03-01 10:22:13; {mixed}; "
                   f"{MACHINE_CITATION_MARK} 203.0.113.7 :: a line no call printed, 2031-03-01 12:00:00"}]}
    loads = []
    real = ER._trace_paths
    monkeypatch.setattr(ER, "_trace_paths", lambda c: loads.append(1) or real(c))
    reads = []
    real_read = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (
        reads.append(self.name) if self.name.endswith("_trace.json") else None) or real_read(self, *a, **k))
    ER._TRACE_CALLS.clear()
    events = [ER._supporting_evidence_prose_events(node, case_dir=traced) for _ in range(3)][-1]
    assert reads == ["CASE-A_trace.json"]            # every line and every finding against one load
    assert [(e.call_id, e.provenance) for e in events] == [(11, "direct"), (None, "analyst_note"),
                                                           (None, "analyst_note")]
    text = render_citations([e.to_dict() for e in events], known_hosts=HOSTS, case_dir=traced, language=lang)
    first, second, third = [ln for ln in text.splitlines() if ln.startswith("- ")]
    assert first.startswith("- CORP-WS01 · Windows Event Log Security.evtx · Event 4624") and "call_id=11" in text
    assert second == f'- {label} — "{mixed}"' and third.startswith(f"- {label} — ")
    assert text.count("call_id=") == 1 and "analyst_note" not in text
    # No host of the claim stands in, and the rendered form names the label.
    cite = citation_from_event(events[1].to_dict(), known_hosts=HOSTS, claim_host="CORP-WS01", case_dir=traced)
    assert (cite.host, cite.artifact, cite.kind, cite.record, cite.timestamp, cite.call_id) == ("", "", "", "", "", None)
    assert cite.to_dict()["rendered"].startswith("analyst's note — ")
    from core.forensic_citation import Citation
    assert Citation(artifact="a.csv", provenance="correlated").render(language="de") == "a.csv (korreliert)"


def test_a_note_keeps_its_timeline_row_under_the_claims_host(traced):
    from core.report_assemble import _build_attack_timeline_rows
    finding = {"id": "C0001", "finding_id": "F-001", "host": "CORP-WS01", "confidence": "LIKELY",
               "statement": "jane.doe dropped tool.exe on CORP-WS01."}
    note = {"text": "CORP-DC01 shows jane.doe dropping tool.exe at 2031-03-01 10:22:13", "source": "supporting_evidence",
            "provenance": "analyst_note", "call_id": None}
    for lang, label, mark in (("en", "analyst's note", "finding"), ("de", "Anmerkung des Analysten", "Befund")):
        rows = _build_attack_timeline_rows([finding], {"C0001": {"events": [note]}}, known_hosts=HOSTS,
                                           case_dir=traced, language=lang)
        assert len(rows) == 1                               # the row stands, marked as a note
        assert rows[0]["host"] == f"CORP-WS01 ({mark})" and rows[0]["provenance"] == label
    direct = dict(note, provenance="direct")
    rows = _build_attack_timeline_rows([finding], {"C0001": {"events": [direct]}}, known_hosts=HOSTS, case_dir=traced)
    assert rows[0]["host"] == "CORP-DC01"                   # a verified line is filed by its record


# ── the invariant over an assembled report ────────────────────────────────

def _unresolved(md: str, lang: str) -> list[str]:
    """What a reader could not resolve. The exemptions, all of them: an HTML
    comment (tooling); a quote or backtick span that holds more than an id
    (the resolver's own rule, finding_index._QUOTED_RE: rewriting a quote
    falsifies it); a graph id after "Claim" in a finding's footer and
    in backticks beside its number in the Withdrawn findings list, the two
    places that define an id; a token the graph does not hold."""
    body = re.sub(r"<!--.*?-->", "", md, flags=re.S)
    anchors = {a.lower() for a in re.findall(r'<a id="(f-\d{3,})"></a>', body)}
    words = [t(k, lang) for k in (*RETIRE_WORDS, "ref_case_report")]
    bad = []
    for m in re.finditer(r"F-\d{3,}", body):
        if m.group(0).lower() in anchors or any(body.startswith(" " + w, m.end()) for w in words):
            continue
        bad.append("no anchor: " + body[max(0, m.start() - 40):m.end() + 20])
    plain = _QUOTED_RE.sub(lambda m: m.group(0) if node_ref_re().fullmatch(m.group(0)[1:-1].strip()) else '""', body)
    plain = re.sub(r"Claim [CN]\d{4,}|\(`[CN]\d{4,}`\)", "", plain)
    bad += ["graph id: " + plain[max(0, m.start() - 40):m.end() + 20] for m in node_ref_re().finditer(plain)]
    bad += ["call ?: " + ln for ln in body.splitlines() if re.search(r"(call|Aufruf) \?", ln)]
    cited = re.findall(r" — (R\d{4,})$", body, flags=re.M)
    bad += [f"step {r} not in the plan" for r in cited if f" · {r}" not in body]
    return bad


@pytest.mark.parametrize("lang", ["en", "de"])
@pytest.mark.parametrize("scope", [{}, {"report_scope": "host", "report_host": "CORP-WS01"}])
def test_every_reference_of_an_assembled_report_resolves(case, lang, scope):
    from core.report_projection import _save_section_body
    case, ids = case
    # A numbered belief replaced by an open question, on the report's host and
    # on another: the open question prints under Evidence Gaps, not as a finding.
    for key, host, said, asked in (
            ("q", "CORP-WS01", "jane.doe logged on to CORP-WS01 interactively at 2031-03-01 10:22:13 UTC.",
             "Whether jane.doe logged on to CORP-WS01 interactively could not be determined."),
            ("d", "CORP-DC01", "tool.exe was copied to CORP-DC01 at 2031-03-01 11:01:12 UTC.",
             "Whether tool.exe reached CORP-DC01 could not be determined.")):
        ids[key] = _claim(case, said, host=host)
        ids[key + "q"] = _claim(case, asked, host=host, conf="UNCONFIRMED")
        assert cg.supersede(case, ids[key], ids[key + "q"], reason="the record is missing")["success"]
    ensure_finding_ids(case)
    f1, f3, f4, fq, fd = (_fid(case, ids[k]) for k in ("c1", "c3", "c4", "q", "d"))
    word = t("ref_withdrawn", lang)
    # The section bodies as a model writes them: the graph ids of a standing,
    # a replaced, a withdrawn and a conflicted belief and of two replaced by an
    # open question; an id alone in backticks (formatting) and ids inside a
    # quote, a „…“ quote and a backticked command (their source's words); a
    # status written beside its id.
    _save_section_body(case, "exec_summary", f"The logon ({ids['c3']}) is established; {ids['c1']} was replaced "
                                             f"and {ids['c4']} no longer stands. The log names \"task {ids['c5']} "
                                             f"started\"; per `{ids['c3']}` the operator ran `net user {ids['c4']} /add`"
                                             f" and the note reads „{ids['c5']} ran“. {ids['q']} was revised and "
                                             f"{ids['d']} was revised.")
    _save_section_body(case, "gaps", f"- {ids['c9']} is open; {ids['c8']} is under review; {ids['c4']} {word} "
                                     f"stays out; {ids['q']} was replaced; {ids['d']} was replaced.")
    _save_section_body(case, "detailed_findings", f"### {f3} · RDP logon\n**Summary:** follows {ids['c1']}.\n"
                                                  f"**Assessment:** {ids['c4']} does not bear on it.\n")
    md = _report(case, lang, **scope)
    assert _unresolved(md, lang) == []
    # A replaced id in a sentence keeps its own number: F-003 is the finding that stands.
    assert f"The logon ({f3}) is established; {f1} was replaced" in md and f"follows {f1}." in md
    assert f"{f4} {word} does not bear" in md
    assert f"{f4} {word} stays out" in md and f"{word} {word}" not in md
    assert f"per `{f3}` the operator ran `net user {ids['c4']} /add`" in md
    assert f'"task {ids["c5"]} started"' in md and f"„{ids['c5']} ran“" in md   # a quote stays as written
    f5 = _fid(case, ids["c5"])
    if scope:
        # Another host's finding is named as the case report's, never as a bare number.
        assert f"{f5} {t('ref_case_report', lang)}" in md and f'<a id="{f5.lower()}"></a>' not in md
    else:
        assert f"### {f5} " in md
    # A number replaced by an open question prints as written and is anchored
    # where the open question prints (the case report for another host's).
    assert f"{fq} was revised" in md and f"{fq} was replaced" in md and f'<a id="{fq.lower()}"></a>' in md
    if scope:
        assert f"{fd} {t('ref_case_report', lang)} was revised" in md and f'<a id="{fd.lower()}"></a>' not in md
    else:
        assert f"{fd} was revised" in md and f'<a id="{fd.lower()}"></a>' in md
    # The fixture reaches every form: a retire word, a replaced number, an under-review finding.
    assert f"{_fid(case, ids['c4'])} {t('ref_withdrawn', lang)}" in md
    assert f'<a id="{_fid(case, ids["c1"]).lower()}"></a>' in md and f"### {_fid(case, ids['c8'])} " in md


@pytest.mark.parametrize("lang", ["en", "de"])
def test_free_text_names_an_id_alone_in_quotes_and_keeps_a_quote_that_says_more(lang):
    from core.report_assemble import _usable_title
    refs = {"C0001": ("F-001", ""), "C0004": ("F-004", "ref_withdrawn"), "C0005": ("F-005", "ref_case_report")}
    w, cr = t("ref_withdrawn", lang), t("ref_case_report", lang)
    say = lambda text: refs_in_text(text, refs.get, lang)  # noqa: E731
    assert say("per `C0001`, “C0001” and „ C0001 “") == "per `F-001`, “F-001” and „ F-001 “"
    kept = 'ran `net user C0001 /add`; "C0001 ran"; „C0004 ran“; C0009 and `C0009`'
    assert say(kept) == kept
    # A status written beside the id is not printed twice.
    assert say(f"C0004 {w}; `C0004` ({w.upper()}); C0004.") == f"F-004 {w}; `F-004` ({w.upper()}); F-004 {w}."
    assert say(f"C0005 {cr}; C0005") == f"F-005 {cr}; F-005 {cr}"
    # A title naming a finding is resolved for one scope: never a title.
    assert not _usable_title(f"Logon behind F-005 {cr}", "x") and not _usable_title("Logon behind C0005", "x")
    assert _usable_title("RDP logon of jane.doe", "x")


def test_the_check_itself_sees_a_reference_left_unresolved():
    md = ('<a id="f-001"></a>\n### F-001 · x [LIKELY]\n*Claim C0001*\nSupported by F-002 · F-003 withdrawn\n'
          "- as C0002 shows\n- read: tsk_icat (call ?)\n- Reset it (Contain, soon) — R0009\n")
    bad = _unresolved(md, "en")
    assert len(bad) == 4 and bad[0].startswith("no anchor") and "F-002" in bad[0]
    assert any(b.startswith("graph id") and "C0002" in b for b in bad)
    assert any(b.startswith("call ?") for b in bad) and "step R0009 not in the plan" in bad

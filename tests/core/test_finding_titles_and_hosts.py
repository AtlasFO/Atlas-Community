"""A finding's name, hosts and place in the report.

The title the report role writes for a finding is kept beside the section
that held it and is bound to the statement it was written for, so a later
report whose section holds none (a declined call, the stub, another scope)
still names the finding and never with a title of other words. A headline
made by code keeps a phrase label when the facts would be cut and leaves an
identifier's case alone. The report lists its findings in one stated order,
conclusions apart with the findings they rest on, and names every host a
finding is about. Invented fixtures only (CASE-A, CORP-WS01, CORP-DC01,
CORP-BK01, CORP-FS02, jane.doe, 203.0.113.9, dates in 2031)."""
from __future__ import annotations

import json
import re

import pytest

import core.report_projection as rp
from agent import llm
from core import claim_graph as cg
from core import providers
from core.answer_synthesis import _is_phrase, _plain_headline, headline
from core.case_config import set_report_language
from core.execution_log import ExecutionLog
from core.incremental import plane_a_scan
from core.investigation_state import project_report_from_state
from core.report_assemble import (
    _fold_twins,
    _host_cell,
    _hosts_from_nodes,
    _short_title,
    assemble_client_report,
    parse_finding_narratives,
    printed_findings,
)

HOSTS = ("CORP-WS01", "CORP-DC01", "CORP-BK01", "CORP-FS02")
TAIL = (" at 2031-03-04 10:21 UTC and ran a command that fetched a second stage from 203.0.113.9 and wrote it under the "
        "profile of the account before the session ended.")


# ── the headline code makes of a statement ──────────────────────────────────

def test_a_phrase_label_is_the_name_when_the_facts_would_be_cut():
    stmt = "Initial access was a phishing mail: jane.doe received the forwarded message" + TAIL
    assert headline(stmt, limit=110) == "Initial access was a phishing mail"
    # A label in another script's letters is a phrase all the same.
    assert headline("Übertragung der Daten nach außen: rclone.exe kopierte D:\\Finance von CORP-FS02 nach 203.0.113.9 "
                    "am 2031-03-04 zwischen 12:00 und 12:40 UTC in einer einzigen Sitzung.",
                    limit=110) == "Übertragung der Daten nach außen"
    # Facts that fit are the name, label or not.
    assert headline("Initial access was a phishing mail: jane.doe opened it at 2031-03-04 09:36 UTC and "
                    "the stager ran on CORP-WS01 a minute later, as the process record shows it.",
                    limit=70) == "Initial access was a phishing mail"
    fits = ("Initial access was a phishing mail: jane.doe opened it on CORP-WS01 at 2031-03-04 09:36 UTC and the "
            "stager ran a minute later.")
    assert len(fits) > 110 and headline(fits, limit=110) == fits.split(": ", 1)[1].rstrip(".")


def test_a_label_made_of_names_and_dates_yields_and_one_written_in_words_is_kept():
    # A citation used as a label: no phrase, the facts are the name.
    assert headline("capture2.log (2031-03-04): the workstation CORP-WS01 sent 4.2 GB to 203.0.113.9 over port 443 "
                    "between 12:00 and 12:40 UTC in one long session.", limit=110).startswith("the workstation CORP-WS01 sent")
    # A source named in words counts as a phrase: the word count cannot
    # tell it from a topic, and the label is the name (pinned on purpose).
    assert headline("Security log of CORP-DC01 for 2031-03-04: the account svc_bk logged on from 203.0.113.9 at 11:02 UTC "
                    "and was added to a privileged group one minute later.",
                    limit=110) == "Security log of CORP-DC01 for 2031-03-04"


def test_a_one_letter_word_and_a_caseless_script_count_as_plain_words():
    assert _is_phrase("A mail opened") and _is_phrase("Logon as I")
    assert _is_phrase("بريد تصيد احتيالي")
    # An upper-case run is a name, not a plain word.
    assert not _is_phrase("CORP UTC log")


@pytest.mark.parametrize("facts", [
    "net user svc_bk /add was run on CORP-DC01",
    "jdoe logged on to CORP-FS02 from CORP-WS01",
    "the attacker created the scheduled task Updater on CORP-FS02",
    "rclone.exe copied D:\\Finance from CORP-FS02",
])
def test_a_name_never_changes_the_case_of_the_facts(facts):
    # The label is too short to be a name, so the facts are, as written.
    name = headline(f"Activity: {facts}{TAIL}", limit=110)
    assert name.startswith(facts[:40]) and name[0] == facts[0]


def test_text_that_stands_for_a_sentence_capitalises_a_plain_word_only():
    def said(facts):
        return headline(f"Activity: {facts}{TAIL}", limit=140, label_only=False)
    assert said("the attacker created a task on CORP-FS02").startswith("The attacker created")
    for ident in ("jane.doe received the message on CORP-WS01", "rclone.exe copied D:\\Finance from CORP-FS02",
                  "svc_sql logged on to CORP-DC01"):
        assert said(ident).startswith(ident.split()[0])
    assert _plain_headline(f"Activity: jane.doe received the message on CORP-WS01{TAIL}").startswith("jane.doe received")


# ── the case ────────────────────────────────────────────────────────────────

class _Provider:
    name = "stub"
    model = "stub-model"
    api_key = "k"
    key_missing = False
    base_url = "http://stub.invalid/v1"


def _block(fid: str, title: str = "") -> str:
    return (f"### {fid}" + (f" — {title}" if title else "") + f"\n\n**Summary**\n\nSummary written for {fid}.\n\n"
            f"**Assessment**\n\nAssessment written for {fid}.\n\n**Confidence:** LIKELY\n")


class Role:
    """The report role, scripted: ``detailed(fids)`` gives the Detailed
    Findings reply for the findings a call asks for (text, or an exception
    to raise); every other section gets plain prose."""

    def __init__(self, detailed):
        self.detailed = detailed

    def __call__(self, client, messages, **kw):
        user = messages[-1]["content"]
        out = "Plain prose for the section."
        if user.startswith("Section: Detailed Findings"):
            out = self.detailed(tuple(dict.fromkeys(re.findall(r'"finding_id": "(F-\d+)"', user))))
        if isinstance(out, BaseException):
            raise out
        return llm.ChatResponse(content=out, finish_reason="stop", output_tokens=9)


def titled(titles: dict) -> Role:
    return Role(lambda fids: "\n".join(_block(f, titles.get(f, "")) for f in fids))


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for d in (".atlas", "evidence", "reports", "analysis"):
        (root / d).mkdir(parents=True)
    (root / "CASE.md").write_text("# Case: CASE-A\n\n**Case ID:** CASE-A\n", encoding="utf-8")
    for h in HOSTS:                                 # the layout names the hosts: evidence/<HOST>/<image>
        (root / "evidence" / h).mkdir()
        (root / "evidence" / h / "disk.E01").write_bytes(b"x" * 16)
    plane_a_scan(root, persist=True)
    monkeypatch.setattr(providers, "resolve", lambda name="": _Provider())
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"))
    monkeypatch.setattr("core.execution_log.log", log)
    return root


def _claim(case, statement, host="", **kw) -> str:
    return cg.add_claim(case, statement, host=host, enforce_validation=False, **kw)["node_id"]


def _conclusion(case, statement, host, basis) -> str:
    return cg.add_node(case, kind="conclusion", statement=statement, confidence="LIKELY", host=host,
                       parent_ids=basis, extra={"basis_ids": list(basis)})["node_id"]


def _edit(case, nid, **fields) -> None:
    graph = cg.load_graph(case)
    graph["nodes"][nid].update(fields)
    cg.save_graph(case, graph)


def _project(case, role, monkeypatch, **kw):
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    r = project_report_from_state(case, regenerate_stale=True, **kw)
    assert r["success"], r
    return r["markdown"]


def _titles(case) -> dict:
    path = rp.projection_dir(case) / "finding_titles.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def _fid(case, nid) -> str:
    return next(f["finding_id"] for f in printed_findings(case)[0] if f["id"] == nid)


def _heading(md: str, fid: str) -> str:
    return re.search(rf"(?m)^### {fid} · (.*)$", md).group(1)


def _row(md: str, fid: str) -> list[str]:
    line = re.search(rf"(?m)^\| \[{fid}\]\(#[^)]*\) \|.*$", md).group(0)
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _block_of(md: str, fid: str) -> str:
    return re.search(rf"(?ms)^### {fid} · .*?(?=^##)", md).group(0)


def _toc(md: str, fid: str) -> str:
    return re.search(rf"(?m)^  - \[{fid} · ([^\]]*)\]", md).group(1)


@pytest.fixture
def two(case):
    """Two findings on two hosts, each of a statement long enough that its
    headline is a cut."""
    ws = _claim(case, "Initial access was a phishing mail: jane.doe received the forwarded message on CORP-WS01" + TAIL,
                "CORP-WS01")
    dc = _claim(case, "A service named updsvc was installed on CORP-DC01 on 2031-03-04 at 11:05 UTC by the session that "
                      "had logged on from CORP-WS01 a few minutes before, as the service record states it.", "CORP-DC01")
    return {"case": case, "ws": ws, "dc": dc}


# ── the title the model wrote is kept and bound to its statement ────────────

def test_a_title_written_for_one_report_names_the_finding_in_the_next_that_holds_none(two, monkeypatch):
    case, ws, dc = two["case"], two["ws"], two["dc"]
    f_ws, f_dc = _fid(case, ws), _fid(case, dc)
    _project(case, titled({f_ws: "Phishing mail opened by jane.doe"}), monkeypatch,
             report_scope="host", report_host="CORP-WS01")
    _project(case, titled({f_dc: "Service updsvc installed"}), monkeypatch, report_scope="host", report_host="CORP-DC01")
    kept = _titles(case)
    # Each host's projection adds its own; neither drops the other's.
    assert {nid: row["title"] for nid, row in kept.items()} == {
        ws: "Phishing mail opened by jane.doe", dc: "Service updsvc installed"}
    assert kept[ws]["statement_sha256"] == rp.statement_digest(cg.load_graph(case)["nodes"][ws]["statement"])
    assert kept[ws]["language"] == "en"
    # The case report's call is not answered: the stub stands in, and its
    # headings (headlines made by code) are no titles.
    md = _project(case, Role(lambda fids: RuntimeError("no route to the provider")), monkeypatch)
    assert rp.load_manifest(case)["sections"]["detailed_findings"]["generator"] == "deterministic_fallback"
    for fid, title, host in ((f_ws, "Phishing mail opened by jane.doe", "CORP-WS01"),
                             (f_dc, "Service updsvc installed", "CORP-DC01")):
        # One name in the contents, the table and the heading.
        assert _toc(md, fid) == _heading(md, fid).rsplit(" [", 1)[0] == f"{title} — {host}"
        assert _row(md, fid)[1] == title
    assert _titles(case) == kept


def test_a_title_is_neither_shown_nor_kept_for_a_statement_it_was_not_written_for(two, monkeypatch):
    case, ws = two["case"], two["ws"]
    f_ws = _fid(case, ws)
    monkeypatch.setattr("agent.llm.one_answer_chat", titled({f_ws: "Phishing mail opened by jane.doe"}))
    rp.bind_claims_to_sections(case)
    assert rp.regenerate_sections(case, section_ids=["detailed_findings"])["regenerated"] == ["detailed_findings"]
    body = rp._load_section_body(case, "detailed_findings")
    assert body["statement_digests"][ws] == rp.statement_digest(cg.load_graph(case)["nodes"][ws]["statement"])
    # The statement is rewritten in place: the binding (ids) is unchanged,
    # so the section stays current and still holds the old title.
    written = cg.load_graph(case)["nodes"][ws]["statement"]
    changed = "The stager on CORP-WS01 was started by a scheduled task, not by a mail" + TAIL
    _edit(case, ws, statement=changed)
    md = assemble_client_report(case, compose=False)
    assert rp.load_manifest(case)["sections"]["detailed_findings"]["status"] == "current"
    assert "Phishing mail opened" not in md and ws not in _titles(case)
    assert _row(md, f_ws)[1] == headline(changed, limit=110)
    # Nor the block's words: the finding prints its statement, counted not
    # asked; the other finding keeps the block written for it.
    block = _block_of(md, f_ws)
    assert f"written for {f_ws}" not in block and changed.split(",")[0] in block
    assert f"{f_ws}: not asked" in md and f"Summary written for {_fid(case, two['dc'])}." in md
    # The record keeps the gap for the run's disclosure, marked stale: no
    # later write asks for it again, so the analyst's note, which says one
    # does, leaves it out.
    record = rp.narrative_record(case)
    assert record["unwritten"][f_ws]["stale"] is True and rp.narrative_gap_note(record) == ""
    # The statement it was written for again (whitespace aside): shown and kept.
    _edit(case, ws, statement="  " + written.replace(" ", "  ", 3))
    md = assemble_client_report(case, compose=False)
    assert _row(md, f_ws)[1] == "Phishing mail opened by jane.doe"
    assert f"Summary written for {f_ws}." in _block_of(md, f_ws) and "not asked" not in md
    assert _titles(case)[ws]["title"] == "Phishing mail opened by jane.doe"


def test_a_kept_title_is_for_its_statement_and_its_language_only(two, monkeypatch):
    case, ws = two["case"], two["ws"]
    f_ws = _fid(case, ws)
    _project(case, titled({f_ws: "Phishing mail opened by jane.doe"}), monkeypatch)
    assert _titles(case)[ws]["title"] == "Phishing mail opened by jane.doe"
    stub = Role(lambda fids: RuntimeError("no route to the provider"))
    # Another language: the kept title is not that report's.
    set_report_language(case, "de")
    rp.mark_stale_sections(case, force_all=True)
    assert "Phishing mail opened" not in _project(case, stub, monkeypatch)
    set_report_language(case, "en")
    rp.mark_stale_sections(case, force_all=True)
    assert _row(_project(case, stub, monkeypatch), f_ws)[1] == "Phishing mail opened by jane.doe"
    # Another statement: nor that one's.
    _edit(case, ws, statement="The stager on CORP-WS01 was started by a scheduled task" + TAIL)
    assert "Phishing mail opened" not in assemble_client_report(case, compose=False)


def test_an_open_question_listed_under_the_gaps_carries_the_same_name(case, monkeypatch):
    nid = _claim(case, "It could not be determined whether data left CORP-FS02 on 2031-03-04.", "CORP-FS02")
    fid = _fid(case, nid)
    _project(case, titled({fid: "Data leaving CORP-FS02 undecided"}), monkeypatch)
    assert _titles(case)[nid]["title"] == "Data leaving CORP-FS02 undecided"
    # Now an open question: printed under the gaps, no narrative of its own.
    _edit(case, nid, confidence="UNCONFIRMED")
    findings, questions = printed_findings(case)
    assert not findings and [q["id"] for q in questions] == [nid]
    md = assemble_client_report(case, compose=False)
    assert f"- **{fid}**: Data leaving CORP-FS02 undecided\n" in md.split("## 6.", 1)[1]


def test_only_what_the_manifest_says_the_model_wrote_is_kept(two, monkeypatch):
    case, ws = two["case"], two["ws"]
    f_ws = _fid(case, ws)
    prose = _block(f_ws, "Phishing mail opened by jane.doe") + _block(_fid(case, two["dc"]))
    rp.bind_claims_to_sections(case)
    # A generator that sets no flag (an old manifest has none either): the
    # title is shown as before and not kept.
    rp.regenerate_sections(case, section_ids=["detailed_findings"], generator=lambda ctx, sec: prose)
    assert "generator" not in rp.load_manifest(case)["sections"]["detailed_findings"]
    assert _row(assemble_client_report(case, compose=False), f_ws)[1] == "Phishing mail opened by jane.doe"
    assert _titles(case) == {}
    # A body that does not say what its blocks were written for: shown,
    # never kept, whatever the flag.
    man = rp.load_manifest(case)
    man["sections"]["detailed_findings"]["generator"] = "llm"
    rp.save_manifest(case, man)
    rp._save_section_body(case, "detailed_findings", prose)
    assert "statement_digests" not in rp._load_section_body(case, "detailed_findings")
    assert _row(assemble_client_report(case, compose=False), f_ws)[1] == "Phishing mail opened by jane.doe"
    assert _titles(case) == {}


def test_with_nothing_kept_the_stub_gives_the_statements_headline(two, monkeypatch):
    case, ws = two["case"], two["ws"]
    md = _project(case, Role(lambda fids: RuntimeError("no route to the provider")), monkeypatch)
    stmt = cg.load_graph(case)["nodes"][ws]["statement"]
    # The phrase label, not the stub heading read back and not a cut of the facts.
    assert _row(md, _fid(case, ws))[1] == headline(stmt, limit=110) == "Initial access was a phishing mail"
    assert _titles(case) == {}


def test_a_block_asked_alone_is_headed_without_a_title_and_keeps_the_one_given_before():
    node = {"finding_id": "F-002", "statement": "A service named updsvc was installed on CORP-DC01."}
    alone = "**Summary**\n\nWritten alone.\n"
    assert rp._unit_block(node, alone)[0] == "### F-002\n\n**Summary**\n\nWritten alone.\n"
    assert rp._unit_block(node, "### F-002 — Its own title\n\n" + alone)[0].startswith("### F-002 — Its own title\n")
    whole = "### F-001 — First\n\n**Summary**\n\nOne.\n\n### F-002 — Service installed\n\nNo block here.\n\n"
    nar = parse_finding_narratives(whole + rp._unit_block(node, alone)[0])
    assert nar["F-002"] == {"summary": "Written alone.", "assessment": "", "title": "Service installed"}
    assert set(nar) == {"F-001", "F-002"}
    # A later part with less (a title only) blanks nothing; the first title stands.
    nar = parse_finding_narratives("### F-003 — First title\n\n**Summary**\n\nKept.\n\n### F-003 — Later title\n\nNone.\n")
    assert nar["F-003"] == {"summary": "Kept.", "assessment": "", "title": "First title"}


def test_a_body_completed_from_stored_prose_keeps_what_each_block_was_written_for(two):
    case, ws, dc = two["case"], two["ws"], two["dc"]
    rp.bind_claims_to_sections(case)
    ctx = rp.section_context(case, "detailed_findings")
    f_ws = next(n["finding_id"] for n in ctx["claims"] if n["id"] == ws)
    first = rp._save_section_body(case, "detailed_findings", _block(f_ws, "A title"), context=ctx)["statement_digests"]
    # Both statements change; the next body reuses the stored block of the
    # one finding and gets a new block for the other.
    for nid in (ws, dc):
        _edit(case, nid, statement="Rewritten: " + cg.load_graph(case)["nodes"][nid]["statement"])
    ctx = {**rp.section_context(case, "detailed_findings"), "stored_prose": _block(f_ws, "A title")}
    again = rp._save_section_body(case, "detailed_findings", "x", context=ctx)["statement_digests"]
    now = {n["id"]: rp.statement_digest(n["statement"]) for n in ctx["claims"]}
    assert again[ws] == first[ws] != now[ws] and again[dc] == now[dc] != first[dc]
    # No belief in the context, or another section: nothing is recorded.
    assert "statement_digests" not in rp._save_section_body(case, "gaps", "x", context=ctx)


def test_a_body_stored_with_no_digests_keeps_its_blocks_when_completed(two, monkeypatch):
    case, ws, dc = two["case"], two["ws"], two["dc"]
    f_ws, f_dc = _fid(case, ws), _fid(case, dc)
    phase = {"n": 1}
    # The first reply writes one finding's block: the section is incomplete.
    monkeypatch.setattr("agent.llm.one_answer_chat", Role(
        lambda fids: "\n".join(_block(f) for f in fids if phase["n"] == 2 or f != f_dc) or "nothing here"))
    rp.bind_claims_to_sections(case)
    rp.regenerate_sections(case, section_ids=["detailed_findings"])
    assert rp.load_manifest(case)["sections"]["detailed_findings"]["status"] == "incomplete"
    # A body saved before digests were kept records none.
    path = rp.sections_dir(case) / "detailed_findings.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    body.pop("statement_digests")
    path.write_text(json.dumps(body), encoding="utf-8")
    # Completed from its stored prose: the carried block counts as written
    # for the statement of now, and the new one for its own.
    phase["n"] = 2
    rp.regenerate_sections(case, section_ids=["detailed_findings"], only_stale=True)
    assert rp.load_manifest(case)["sections"]["detailed_findings"]["status"] == "current"
    nodes = cg.load_graph(case)["nodes"]
    assert rp._load_section_body(case, "detailed_findings")["statement_digests"] == {
        nid: rp.statement_digest(nodes[nid]["statement"]) for nid in (ws, dc)}
    md = assemble_client_report(case, compose=False)
    assert f"Summary written for {f_ws}." in _block_of(md, f_ws)
    assert f"Summary written for {f_dc}." in _block_of(md, f_dc)
    assert "not asked" not in md and rp.narrative_gap_note(rp.narrative_record(case)) == ""


# ── one order, two groups ───────────────────────────────────────────────────

@pytest.fixture
def chain(case):
    """Claims recorded out of the order of their times, one that states no
    time, a conclusion over two of them and one that only restates one."""
    late = _claim(case, "The backup catalog on CORP-BK01 was deleted at 2031-03-04 12:40 UTC.", "CORP-BK01")
    undated = _claim(case, "The share on CORP-FS02 holds an archive named out.7z.", "CORP-FS02")
    early = _claim(case, "jane.doe logged on to CORP-WS01 at 2031-03-04 09:50 UTC.", "CORP-WS01")
    mid = _claim(case, "Service updsvc was installed on CORP-DC01 at 2031-03-04 11:05 UTC.", "CORP-DC01")
    day = _claim(case, "A new local account appeared on CORP-DC01 on 2031-03-03.", "CORP-DC01")
    con = _conclusion(case, "The service installed on CORP-DC01 preceded the deletion on CORP-BK01.", "CORP-WS01",
                      [mid, late])
    same = cg.promote_conclusion(case, early)["node_id"]
    return {"case": case, "late": late, "undated": undated, "early": early, "mid": mid, "day": day, "con": con,
            "same": same}


def test_the_report_lists_conclusions_first_then_findings_by_the_time_they_state(chain):
    case = chain["case"]
    order = [f["id"] for f in printed_findings(case)[0]]
    # The restated claim is printed once, under its conclusion.
    assert order == [chain["con"], chain["same"], chain["day"], chain["mid"], chain["late"], chain["undated"]]
    md = assemble_client_report(case, compose=False)
    fids = [f["finding_id"] for f in printed_findings(case)[0]]
    assert re.findall(r"(?m)^  - \[(F-\d+) · ", md) == fids                    # contents
    assert re.findall(r"(?m)^\| \[(F-\d+)\]\(#", md) == fids                   # key findings
    assert re.findall(r"(?m)^### (F-\d+) · ", md) == fids                      # detailed findings
    # The order is the When column's, as the line above the group says.
    assert [_row(md, f)[3] for f in fids[2:]] == ["2031-03-03", "2031-03-04 11:05 UTC", "2031-03-04 12:40 UTC", "—"]


def test_the_table_sets_conclusions_apart_and_names_what_each_rests_on(chain):
    case = chain["case"]
    md = assemble_client_report(case, compose=False)
    table = md.split("## 3.", 1)[1].split("## 4.", 1)[0]
    first, second = table.index("*Conclusions drawn from the findings"), table.index("*Findings, ordered by the When column")
    assert first < table.index("| ID | Finding | Host | When | Confidence | Rests on |") < second
    assert second < table.rindex("| ID | Finding | Host | When | Confidence |")
    f_mid, f_late = _fid(case, chain["mid"]), _fid(case, chain["late"])
    row = _row(md, _fid(case, chain["con"]))
    assert row[-1] == f"[{f_mid}](#{f_mid.lower()}), [{f_late}](#{f_late.lower()})"
    # A conclusion that only restates a claim stands for it: no basis beside it.
    assert _row(md, _fid(case, chain["same"]))[-1] == "—" and len(_row(md, f_mid)) == 5
    # A basis printed under another finding (the claim a conclusion restates) is that finding.
    via = _conclusion(case, "The logon to CORP-WS01 came before the service on CORP-DC01.", "CORP-WS01",
                      [chain["early"], chain["mid"]])
    f_same = _fid(case, chain["same"])
    assert _row(assemble_client_report(case, compose=False), _fid(case, via))[-1] == (
        f"[{f_same}](#{f_same.lower()}), [{f_mid}](#{f_mid.lower()})")
    # A basis that no longer stands is none; one outside this report is named with its word.
    _edit(case, chain["late"], status="withdrawn")
    assert _row(assemble_client_report(case, compose=False), _fid(case, chain["con"]))[-1] == f"[{f_mid}](#{f_mid.lower()})"
    _edit(case, chain["late"], status="new")
    host_md = assemble_client_report(case, report_scope="host", report_host="CORP-DC01", compose=False)
    assert _row(host_md, _fid(case, chain["con"]))[-1] == f"[{f_mid}](#{f_mid.lower()}), {f_late} (case report)"
    de = "Schlussfolgerungen aus den Befunden"
    set_report_language(case, "de")
    german = assemble_client_report(case, compose=False)
    assert de in german and "| ID | Befund | Host | Wann | Konfidenz | Beruht auf |" in german


def test_a_conclusion_resting_on_an_observation_names_it_with_its_word(case):
    obs = cg.add_node(case, kind="observation", statement="The share on CORP-FS02 lists out.7z.",
                      host="CORP-FS02")["node_id"]
    con = _conclusion(case, "The archive on CORP-FS02 was staged for transfer.", "CORP-FS02", [obs])
    assert _row(assemble_client_report(case, compose=False), _fid(case, con))[-1] == "an observation"


def test_a_group_with_no_row_prints_no_line_and_no_header(two):
    md = assemble_client_report(two["case"], compose=False)
    assert "Conclusions drawn from" not in md and "Rests on" not in md
    assert md.count("| ID | Finding | Host | When | Confidence |") == 1 and "*Findings, ordered by the When column" in md


# ── every host a finding is about ───────────────────────────────────────────

def test_a_conclusion_names_the_hosts_it_rests_on_and_a_finding_of_one_host_reads_as_before(chain):
    case = chain["case"]
    md = assemble_client_report(case, compose=False)
    f_con, f_mid = _fid(case, chain["con"]), _fid(case, chain["mid"])
    # Filed under CORP-WS01, drawn from CORP-DC01 and CORP-BK01: about three.
    assert _row(md, f_con)[2] == "CORP-WS01, CORP-BK01, CORP-DC01"
    assert not _heading(md, f_con).rsplit(" [", 1)[0].endswith("CORP-WS01")
    assert f"### {f_con} · {_heading(md, f_con)}\n\n**Hosts.** CORP-WS01, CORP-BK01, CORP-DC01\n" in md
    assert _row(md, f_mid)[2] == "CORP-DC01" and md.count("**Hosts.**") == 1
    # The host is in the name of a one-host finding that does not state it.
    one = next(f for f in printed_findings(case)[0] if f["id"] == chain["mid"])
    assert _short_title({**one, "report_title": "Service installed"}, {}) == "Service installed — CORP-DC01"
    assert _short_title({**one, "report_title": "Service installed", "report_hosts": ["CORP-DC01", "CORP-BK01"]},
                        {}) == "Service installed"


def test_above_three_hosts_the_cell_counts_them_and_the_finding_lists_them(chain):
    case = chain["case"]
    wide = _conclusion(case, "One account was used on every server that day.", "CORP-WS01",
                       [chain["mid"], chain["late"], chain["undated"]])
    md = assemble_client_report(case, compose=False)
    f = _fid(case, wide)
    assert _row(md, f)[2] == "4 hosts"
    assert f"### {f} · {_heading(md, f)}\n\n**Hosts.** CORP-WS01, CORP-BK01, CORP-DC01, CORP-FS02\n" in md
    assert _host_cell({"report_hosts": ["A", "B", "C", "D"]}, "de") == "4 Hosts"


def test_the_host_read_from_the_statement_and_the_one_a_cited_read_names_both_count(case):
    # Recorded without a host; its statement names one of the case's.
    told = _claim(case, "The scheduled task Updater was registered on CORP-FS02 on 2031-03-04.")
    # Filed under one host, with a cited read stamped with another's evidence.
    read = _claim(case, "jane.doe's profile on CORP-WS01 holds the tool on 2031-03-05.", "CORP-WS01")
    _edit(case, read, call_hosts={"7": ["CORP-DC01"], "8": ["CORP-BK01", "CORP-FS02"]})
    hosts = {f["id"]: f["report_hosts"] for f in printed_findings(case)[0]}
    assert cg.load_graph(case)["nodes"][told].get("host", "") == ""
    # A read of two hosts' evidence says nothing of either.
    assert hosts == {told: ["CORP-FS02"], read: ["CORP-WS01", "CORP-DC01"]}
    md = assemble_client_report(case, compose=False)
    assert _row(md, _fid(case, read))[2] == "CORP-WS01, CORP-DC01"
    assert md.count("**Hosts.**") == 1 and "\n\n**Hosts.** CORP-WS01, CORP-DC01\n\n**What happened.**" in md
    # The scope lines read the same set as the table.
    assert _hosts_from_nodes([{"host": "A", "report_hosts": ["A", "B"]}, {"host": "C"}, {"host": ""}]) == ["A", "B", "C"]


def test_one_machine_is_spelled_one_way_in_the_whole_report(case):
    low = _claim(case, "The stager was written on the workstation on 2031-03-04.", "CORP-WS01")
    up = _claim(case, "jane.doe logged on to the workstation on 2031-03-05.", "CORP-WS01")
    _edit(case, low, host="corp-ws01")
    findings = printed_findings(case)[0]
    spelled = {f["id"]: f["report_hosts"] for f in findings}
    assert spelled[low] == spelled[up] and len(spelled[low]) == 1
    assert _hosts_from_nodes(findings) == spelled[low]
    assert _hosts_from_nodes([{"host": "corp-ws01"}, {"host": "CORP-WS01"}]) == ["corp-ws01"]


def test_no_host_prints_the_scope_word_of_an_estate_finding_else_a_dash():
    assert _host_cell({"report_hosts": [], "scope": "estate"}, "en") == "estate-wide"
    assert _host_cell({"report_hosts": [], "scope": "estate"}, "de") == "gesamte Umgebung"
    assert _host_cell({"report_hosts": []}, "en") == "—" == _host_cell({"host": ""}, "en")
    assert _host_cell({"host": "CORP-DC01"}, "en") == "CORP-DC01"


def test_a_folded_twin_gives_its_hosts_to_the_finding_that_stands():
    said = "A logon from 203.0.113.9 as jane.doe at 2031-03-04 10:21:30 UTC"
    strong = {"id": "c1", "finding_id": "F-001", "statement": said + " was recorded.", "confidence": "CONFIRMED",
              "host": "CORP-WS01", "report_hosts": ["CORP-WS01"]}
    weak = {"id": "c2", "finding_id": "F-002", "statement": said + " is in the log.", "confidence": "LIKELY",
            "host": "", "report_hosts": ["CORP-DC01", "corp-ws01"]}
    (kept,) = _fold_twins([weak, strong], list(HOSTS))
    assert kept["id"] == "c1" and kept["also_recorded_as"] == ["F-002"]
    assert kept["report_hosts"] == ["CORP-WS01", "CORP-DC01"]
    # Without the key (a caller that reads no graph) the fold adds none.
    (plain,) = _fold_twins([{k: v for k, v in weak.items() if k != "report_hosts"},
                            {k: v for k, v in strong.items() if k != "report_hosts"}], list(HOSTS))
    assert "report_hosts" not in plain

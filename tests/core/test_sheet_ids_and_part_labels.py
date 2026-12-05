"""The ids a composer's sheet carries are one table (SHEET_ID_FORMS) the
citation grammar, the report and the dashboard read, and the binder binds a
part's value only where the wording ties the part to it. Invented fixtures
only (CORP-*, jane.doe, 10.0.0.x, 203.0.113.x, EXAMPLE, 2031); no model is
called."""
from __future__ import annotations

import json
import re

import pytest

import core.execution_log as elog
from core import answer_synthesis as A
from core import answer_values as av
from core import claim_graph as CG
from core import request_parts as rp
from tests.core.test_answer_compose import GRAPH, LEX, _answers, _Client, _task

FROM_TO = "Lateral movement from CORP-WS01 to CORP-FS01 over SMB."
C2 = "C2 channel from HOST-A (10.0.0.5) to 203.0.113.9:80."
BEGAN = "Activity began 2031-03-01 16:25:34 UTC on CORP-WS01; the last activity was at 18:44:24 on CORP-FS01."
LOGON = "2031-03-01 16:25:34 UTC"


# ── the sheet's ids ───────────────────────────────────────────────────────

@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "1")
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    for d in (".atlas", "analysis", "reports"):
        (tmp_path / d).mkdir()
    (tmp_path / ".atlas" / "evidence_links.json").write_text(json.dumps({"links": [
        {"label": "CORP-WS01", "path": "evidence/corp-ws01.raw"},
        {"label": "CORP-FS01", "path": "evidence/corp-fs01.raw"}]}), encoding="utf-8")
    elog.log.configure("CASE-A", str(tmp_path / "analysis" / "CASE-A_trace.json"), save_session=False)
    return tmp_path


def _full_sheet(case):
    """A sheet with every block a sheet can carry: the request's own part
    and its standard parts, a read, typed values, window lines and the rows
    of a declared view (one per host the beliefs label)."""
    from core import incident_map as IM
    ids = []
    for host, when in (("CORP-WS01", "2031-03-10 14:02:00"), ("CORP-FS01", "2031-03-11 09:00:00")):
        cid = CG.add_claim(case, f"svc_kit.exe ran on {host} at {when} UTC and reached 203.0.113.7.",
                           confidence="LIKELY", host=host, enforce_validation=False)["node_id"]
        CG.set_claim_indicators(case, cid, [
            {"type": "host", "value": host, "side": "victim", "attacker_from": when},
            {"type": "ip", "value": "203.0.113.7", "side": "attacker"},
            {"type": "file", "value": "svc_kit.exe", "side": "attacker"}])
        ids.append(cid)
    task = {"id": "task-0001", "text": "What happened on the hosts?", "status": "open", "related_claim_ids": ids}
    rp.ensure_parts(task, None)
    rp.ensure_standard_parts(task, [])
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": [task]}), encoding="utf-8")
    assert IM.open(case).declare_view("task-0001", "p1", {
        "over": "host", "where": {"label": "attacker"}, "columns": ["first_attacker_event.time", "inbound.src"]})["ok"]
    elog.log.add_work_item("plan", ["task-0001"], "table_table_grep",
                           {"path": "evidence/proxy.csv", "pattern": "203.0.113.7"}, "the proxy log")
    graph = CG.load_graph(case)
    return A.answer_sheet(task, graph, [], case_dir=str(case)), graph, ids[0]


def _sheet_ids(sheet):
    """Every id a sheet line carries, read from the sheet itself: each list
    whose entries carry an id. A block added to the sheet is read too."""
    return [str(x["id"]) for v in sheet.values() if isinstance(v, list) and v
            and all(isinstance(x, dict) and "id" in x for x in v) for x in v if x["id"]]


def test_every_id_a_built_sheet_carries_is_a_citation_the_check_accepts(case):
    sheet, graph, belief = _full_sheet(case)
    ids = list(dict.fromkeys(_sheet_ids(sheet)))
    # The fixture fills every block: each form of the table is on the sheet.
    assert {i[0] for i in ids} == set(A.SHEET_ID_FORMS)
    assert {A.sheet_id_kind(i) for i in ids} == {kind for kind, _digits in A.SHEET_ID_FORMS.values()}
    for sid in ids:
        for group in (f"[{sid}, {belief}]", f"[{sid}: {belief}]", f"[{sid.upper()}, {belief}]"):
            sentences = A.parse_composed(f"This is stated there {group}.")
            assert [s["ids"] for s in sentences] == [[sid, belief]], group
            checked, _open = A.check_composed(sentences, sheet, graph, frozenset())
            assert not [r for r in checked[0]["reasons"] if "cites" in r or "citation" in r], (group, checked)


def test_a_technique_or_software_id_in_prose_is_no_citation():
    for text, kept in (("Mimikatz (S0002) ran on CORP-WS01 [C0003].", "(S0002)"),
                       ("PowerShell (T1059) ran on CORP-WS01 [C0003].", "(T1059)"),
                       ("The tool (S1060) started at (10:30) [C0003].", "(10:30)")):
        (s,) = A.parse_composed(text)
        assert s["ids"] == ["C0003"] and kept in s["text"]
    assert A.sheet_id_kind("s1") == "part" and A.sheet_id_kind("S999") == "part"
    assert not A.sheet_id_kind("s0") and not A.sheet_id_kind("S0002") and not A.sheet_id_kind("t1059")
    assert not A.sheet_id_kind("C0001") and not A.sheet_id_kind("r0") and not A.sheet_id_kind("x1")


def test_a_standard_part_cited_on_a_sheet_without_parts_is_told_to_cite_beliefs():
    sheet = A.answer_sheet(_task(parts=[]), GRAPH, [])
    checked, _open = A.check_composed(A.parse_composed("jane.doe ran tool.exe [s1, C0001]."), sheet, GRAPH, LEX)
    assert any("cites s1, but this question lists no parts" in r for r in checked[0]["reasons"])


def test_a_bracket_with_an_id_the_grammar_cannot_read_is_named_never_cites_no_belief():
    sheet = A.answer_sheet(_task(), GRAPH, [])

    def reasons(text):
        checked, _open = A.check_composed(A.parse_composed(text), sheet, GRAPH, LEX)
        return [r for c in checked for r in c["reasons"]]

    alone = reasons("jane.doe ran tool.exe [C0001 and C0002].")
    assert alone == [('"[C0001 and C0002]" is no citation the rules read ("and" is no id): write the ids alone, '
                      "comma separated, like [C0001, C0002]")]
    # Beside a group that parsed: the bracket would print raw.
    beside = reasons("jane.doe ran tool.exe [C0001 and C0002] on CORP-WS01 [C0001].")
    assert any(r.startswith('"[C0001 and C0002]" is no citation') for r in beside)
    assert reasons("jane.doe ran tool.exe [p1 C0001].") == [
        '"[p1 C0001]" is no citation the rules read: write the ids alone, comma separated, like [p1, C0001]']
    # A bracket with no id in it is prose.
    prose = reasons("jane.doe ran tool.exe in [System Process].")
    assert "cites no belief" in prose and not any("citation" in r for r in prose)


def test_view_rows_are_bounded_to_the_ids_the_grammar_reads(case, monkeypatch):
    assert A.sheet_id_kind(f"r{A._VIEWS_SHOWN}") == "view" and not A.sheet_id_kind(f"r{A._VIEWS_SHOWN + 1}")
    monkeypatch.setattr(A, "_VIEWS_SHOWN", 1)
    sheet, _graph, _belief = _full_sheet(case)
    assert [r["id"] for r in sheet["views"]] == ["r1", ""] and sheet["views"][1]["text"] == "+1 more row(s)"
    assert "\n- +1 more row(s)\n" in sheet["text"]


def test_window_lines_are_bounded_to_the_ids_the_grammar_reads(case, monkeypatch):
    assert A.sheet_id_kind(f"t{A._VIEWS_SHOWN}") == "window" and not A.sheet_id_kind(f"t{A._VIEWS_SHOWN + 1}")
    monkeypatch.setattr(A, "_VIEWS_SHOWN", 1)
    sheet, _graph, _belief = _full_sheet(case)
    assert [w["id"] for w in sheet["window"]] == ["t1", ""]
    assert re.search(r"\n- \+\d+ more line\(s\)\n", sheet["text"])


def test_the_rules_cite_only_part_ids_the_sheet_shows():
    def examples(shown):
        prompt = A.compose_prompt({"shown_parts": [{"id": i} for i in shown], "answering": {shown[0]: ["C0001"]}})
        return {tok for group in re.findall(r"\[([^\]]+)\]", prompt) for tok in re.split(r",\s*", group)
                if A.sheet_id_kind(tok) == "part"}

    with __import__("unittest.mock").mock.patch.object(A, "_structural_parts", lambda: True):
        assert examples(["s1", "s2", "s3", "s4"]) == {"s1", "s2"}
        assert examples(["p1", "s1", "s2"]) == {"p1", "s1"}
        assert examples(["p1"]) == {"p1"}
        assert examples(["p1", "p2", "p3"]) == {"p1", "p2"}
    # An id that is no part id leaves the rules as written.
    assert A.compose_prompt({"shown_parts": [{"id": "-"}]}) == A.COMPOSE_SYSTEM_PROMPT


# ── the report and the dashboard ──────────────────────────────────────────

def test_the_report_prints_a_standard_part_as_a_part_and_a_view_row_as_the_view():
    from core.report_assemble import _composed_answer_lines, _composed_text_lines
    composed = {"sheet": {"beliefs": [("C0001", "linked")]}, "lead_tier": "LIKELY",
                "sentences": [{"text": "CORP-WS01 was affected.", "ids": ["s1", "C0001"], "none": False},
                              {"text": "How CORP-FS01 was reached is not established.", "ids": ["r2"], "none": False},
                              {"text": "The tool ran in the window.", "ids": ["C0001", "r1", "t2"], "none": False},
                              {"text": "Persistence is not established.", "ids": ["s4"], "none": False}]}
    line = _composed_text_lines(composed, {"C0001": "F-001"}, "en")
    assert "CORP-WS01 was affected [s1, F-001]." in line
    assert "is not established [incident map view]." in line
    assert "The tool ran in the window [incident window, incident map view, F-001]." in line
    assert "Persistence is not established [analyst's note, s4]." in line
    assert "[Ansicht der Vorfallskarte]" in _composed_text_lines(composed, {"C0001": "F-001"}, "de")
    task = {"id": "task-0001", "status": "answered", "related_claim_ids": ["C0001"]}
    text = "\n".join(_composed_answer_lines(1, "What happened?", task, {}, composed, {"C0001": "F-001"}, "en"))
    support = [ln for ln in text.splitlines() if ln.startswith(("Supported by", "Also cited"))]
    assert support and all(not re.search(r"\b(?:s1|s4|r1|r2|t2)\b", ln) for ln in support)


def test_the_dashboard_lists_only_beliefs_as_support(tmp_path, monkeypatch):
    import dashboard.read_models as rm
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "1")
    (tmp_path / ".atlas").mkdir()
    hit = {"text": "tool.exe connected to 203.0.113.7.",
           "sentences": [{"text": "tool.exe connected to 203.0.113.7.", "none": False,
                          "ids": ["p1", "s1", "w812", "v2", "t1", "r1", "C0002"]}]}
    monkeypatch.setattr(A, "cached_composed", lambda *a, **k: hit)
    answer = rm.derive_task_answer(_task(), {**GRAPH, "_case_dir": str(tmp_path)})
    assert answer["composed"] and answer["citations"][0]["ids"] == hit["sentences"][0]["ids"]
    assert all(re.fullmatch(r"C\d{4}", n["id"]) for n in answer["supporting"])
    assert answer["supporting"][0]["id"] == "C0002"


def test_a_fallback_under_compose_prints_no_binder_value(case, monkeypatch):
    from agent.llm import LLMTransportError
    from core.report_assemble import _part_lines
    text, stats = _answers(case, monkeypatch, _Client(LLMTransportError("down")), [_task()])
    assert stats["fallback"] == 1 and "- who ran tool.exe: answered (F-001)" in text
    assert "answered jane.doe" not in text
    # Without the composer the part line keeps the value it always printed.
    assert "- who ran tool.exe: answered jane.doe (F-001)" in "\n".join(_part_lines(_task(), {"C0001": "F-001"}, "en"))


# ── the binder ────────────────────────────────────────────────────────────

def _both(part, kind, statement, **kw):
    return av.bind(part, kind, statement, explicit=True, **kw)[0], av.bind(part, kind, statement, **kw)[0]


def _left(part, kind, statement, *, explicit):
    found, why = [], []
    assert av.bind(part, kind, statement, explicit=explicit, candidates=found, why=why)[0] is None
    return found, why


@pytest.mark.parametrize("explicit", [True, False])
def test_two_parties_of_one_relation_bind_neither_and_are_named(explicit):
    assert _left("lateral movement to another host", "host", FROM_TO, explicit=explicit) == (
        ["CORP-WS01", "CORP-FS01"], ["untied"])
    assert _left("the C2 IP", "ip", C2, explicit=explicit) == (["10.0.0.5", "203.0.113.9"], ["untied"])
    assert _left("the compromised host", "host", "The compromised host whose peer was CORP-FS01 talked to CORP-WS01.",
                 explicit=explicit) == (["CORP-FS01", "CORP-WS01"], ["untied"])
    # The value the belief types is the one it is about.
    assert av.bind("the C2 IP", "ip", C2, explicit=explicit, prefer=["203.0.113.9"])[0] == "203.0.113.9"


@pytest.mark.parametrize("part, kind, statement, want", [
    # the part's word, then only kind nouns, an article, a copula or a label preposition
    ("the source IP", "ip", "The source IP 10.0.0.5 connected to 10.0.0.9.", "10.0.0.5"),
    ("the C2 IP", "ip", "The C2 IP is 203.0.113.9 and the victim is 10.0.0.5.", "203.0.113.9"),
    ("the C2 IP", "ip", "The beacon went from 10.0.0.5 to the C2 at 203.0.113.9.", "203.0.113.9"),
    ("the logon time", "datetime", f"Logon at {LOGON}, session ended at 2031-03-01 17:02:10 UTC.", LOGON),
    # the part's own words join its label: "to" comes from the part
    ("lateral movement to another host", "host", "Lateral movement to CORP-FS01 from CORP-WS01 via PsExec.",
     "CORP-FS01"),
    ("lateral movement to another host", "host", "CORP-WS01 was the origin of lateral movement to CORP-FS01.",
     "CORP-FS01"),
    # a label before a colon, whatever follows its value
    ("last activity", "datetime", "Last activity on CORP-WS01: 2031-03-01 18:44:24 UTC, session duration 02:19:00.",
     "2031-03-01 18:44:24 UTC"),
    # a bracket stays in the label segment; the comma still ends it
    ("last activity", "datetime", "Last activity: 2031-03-01 18:44:24 UTC (logoff), session duration 02:19:00.",
     "2031-03-01 18:44:24 UTC"),
    # a relative clause that opens on the part's own noun phrase states its value
    ("the C2 IP", "ip", "The C2 server which was 10.0.0.5 beaconed to 203.0.113.9 every 60 s.", "10.0.0.5"),
    ("the C2 IP", "ip", "The C2 server that was 203.0.113.9 received beacons from 10.0.0.5.", "203.0.113.9"),
])
def test_a_value_the_wording_labels_is_bound_on_both_paths(part, kind, statement, want):
    assert _both(part, kind, statement) == (want, want)


@pytest.mark.parametrize("statement", [
    # a function word between the part's word and a value names a second party
    "Traffic between the C2 and 10.0.0.5 was relayed through 203.0.113.9.",
    "The implant paired the C2 with 10.0.0.5 and relayed its traffic through 203.0.113.9.",
    # a copula after a relative clause speaks of the clause's subject
    "The host that beaconed to the C2 was 10.0.0.5, which reached 203.0.113.9 over HTTPS.",
    # a copula after a relative word between them speaks of the noun before it
    "The C2 contacted the internal host which was 10.0.0.5 and was relayed through 203.0.113.9.",
    # "whose" and "where" open on another noun than the part's
    "The C2 whose resolver was 10.0.0.53 answered from 203.0.113.9.",
    "The C2 where the beacon source was 10.0.0.5 resolved to 203.0.113.9.",
])
def test_a_function_word_or_a_relative_clause_labels_nothing(statement):
    assert _both("the C2 IP", "ip", statement) == (None, None)
    assert _both("the C2 IP", "ip", statement, prefer=["203.0.113.9"]) == ("203.0.113.9", "203.0.113.9")


LM = "lateral movement to another host"


@pytest.mark.parametrize("explicit", [True, False])
@pytest.mark.parametrize("part, kind, statement, named", [
    (LM, "host", "Lateral movement: CORP-WS01 -> CORP-FS01 via PsExec.", ["CORP-WS01", "CORP-FS01"]),
    (LM, "host", "Lateral movement: CORP-WS01 to CORP-FS01 via RDP.", ["CORP-WS01", "CORP-FS01"]),
    (LM, "host", "Lateral movement (RDP): CORP-WS01 to CORP-FS01.", ["CORP-WS01", "CORP-FS01"]),
    ("the C2 IP", "ip", "C2: 10.0.0.5 beaconed to 203.0.113.9 every 60 s.", ["10.0.0.5", "203.0.113.9"]),
    # a bracket after the first value does not hide the second party
    (LM, "host", "Lateral movement: CORP-WS01 (10.0.0.5) -> CORP-FS01 (10.0.0.9) via PsExec.",
     ["CORP-WS01", "CORP-FS01"]),
    ("the C2 IP", "ip", "C2: 10.0.0.5 (CORP-WS01) beaconed to 203.0.113.9 every 60 s.", ["10.0.0.5", "203.0.113.9"]),
    # right by word order only: the label colon still labels no single value
    ("the source address", "ip", "Source address: 203.0.113.7 to 10.0.0.9 (RDP).", ["203.0.113.7", "10.0.0.9"]),
])
def test_a_label_colon_over_two_parties_binds_neither(part, kind, statement, named, explicit):
    assert _left(part, kind, statement, explicit=explicit) == (named, ["untied"])


T1, T2 = "2031-03-01 18:44:24 UTC", "2031-03-01 18:40:00 UTC"


@pytest.mark.parametrize("part, statement", [
    ("initial activity", f"Initial activity on CORP-WS01 began at {T1} when jane.doe opened invoice.doc, and the "
                         f"payload ran at {T2}."),
    ("initial activity", f"The initial activity occurred at {T1}, followed by a second logon at {T2}."),
    ("last activity", f"The last activity on CORP-WS01 was a logoff at {T1} after the attacker had deleted logs at {T2}."),
    ("last activity", f"Last attacker activity was observed at {T1}, 4 hours after the logon at {T2}."),
    ("when the data left", f"The data left the network at {T1} after staging at {T2}."),
    # a path's drive colon is no label colon
    ("initial activity", f"The initial activity in C:\\Users\\Public\\x.exe started at {T1} and the cleanup ran at {T2}."),
])
def test_a_time_a_placing_preposition_gives_the_parts_event_is_bound(part, statement):
    assert _both(part, "datetime", statement) == (T1, T1)


@pytest.mark.parametrize("explicit", [True, False])
@pytest.mark.parametrize("part, statement", [
    ("initial activity", f"Initial activity was traced back from the alert at {T1} to a logon at {T2}."),
    ("last activity", f"The last activity before the logoff at {T1} was a deletion at {T2}."),
    ("initial activity", f"Initial activity since the reboot at {T1} was a logon at {T2}."),
    ("initial activity", f"Initial activity: phishing mail opened at {T1}, payload ran at {T2}."),
])
def test_a_time_set_in_relation_to_another_binds_neither(part, statement, explicit):
    assert _left(part, "datetime", statement, explicit=explicit) == ([T1, T2], ["untied"])


def test_a_copula_binds_the_value_it_states_of_the_part():
    statement = "The main and last user account on the notebook is Mr. Smith, SID S-1-5-21-1-2-3-1003."
    assert av.bind("the main and last user", "account", statement)[0].startswith("Mr. Smith")


@pytest.mark.parametrize("explicit", [True, False])
def test_a_clock_with_no_date_is_a_second_time_and_never_bound(explicit):
    # The clause that carries the part's words gives only a clock: no other
    # clause's dated time answers, and the clock is what is named.
    assert _left("last activity", "datetime", BEGAN, explicit=explicit) == (["18:44:24"], ["clock"])
    assert _left("the logoff time", "datetime", "The logoff was at 17:02:10.", explicit=explicit) == (
        ["17:02:10"], ["clock"])
    # A zone word does not make a clock a dated time.
    assert _left("the session end", "datetime", f"Logon at {LOGON}, session end at 17:02:10 UTC.",
                 explicit=explicit) == ([LOGON, "17:02:10 UTC"], ["untied"])
    # No part word, no first-sentence value: nothing is bound, nothing named.
    assert _left("when", "datetime", "Session closed at 17:02:10 UTC.", explicit=explicit) == ([], [])


def test_a_clock_no_clause_names_keeps_a_lone_dated_time_unbound():
    found, why = _left("the logoff time", "datetime", f"Logon at {LOGON}; the session closed at 17:02:10.",
                       explicit=True)
    assert found == [LOGON, "17:02:10"] and why == []


@pytest.mark.parametrize("statement, want", [
    (f"The logon was at {LOGON} (17:25:34 local).", LOGON),                       # its twin in another zone
    (f"Logon {LOGON} / 17:25:34 local, logoff later.", LOGON),
    ("Logon on 1 March 2031 at 16:25:34 UTC.", "1 March 2031"),                   # the date's own time
    ("Logon at 16:25 UTC on 2031-03-01.", "2031-03-01"),
])
def test_a_clock_that_belongs_to_a_dated_time_is_no_second_time(statement, want):
    assert _both("the logon time", "datetime", statement) == (want, want)
    assert av.is_bare_clock("16:25:34 UTC") and not av.is_bare_clock(LOGON) and not av.is_bare_clock("10.0.0.5")


# ── the parts, the gate and the candidates ────────────────────────────────

def _node(cid, statement):
    return {"id": cid, "kind": "claim", "status": "current", "confidence": "LIKELY", "host": "CORP-WS01",
            "statement": statement, "evidence": []}


def test_a_standard_part_stays_open_at_record_time_and_answers_on_the_named_link():
    task = {"id": "task-0001", "text": "What happened on the hosts?", "status": "open", "related_claim_ids": ["C0001"]}
    rp.ensure_parts(task, None)
    rp.ensure_standard_parts(task, [])
    nodes = {"C0001": _node("C0001", FROM_TO)}
    s5 = next(p for p in task["parts"] if p["text"] == "lateral movement to another host")
    rp.assign(task, nodes, ["C0001"])
    assert s5["status"] == "open" and not s5.get("value")
    assert rp.assign(task, nodes, ["C0001"], explicit={s5["id"]: ["C0001"]}, lenient=True, only={s5["id"]}) == [s5["id"]]
    assert (s5["status"], s5["value"], s5["bound_by"]) == ("answered", "", "analyst")


def _gate_case(tmp_path, request, *statements):
    from core.investigation_tasks import empty_tasks, load_tasks, save_tasks
    case = tmp_path / "CASE"
    (case / ".atlas").mkdir(parents=True)
    task = {"id": "task-0001", "text": request, "status": "open", "related_claim_ids": []}
    rp.ensure_parts(task, None)
    rp.ensure_standard_parts(task, [])
    store = empty_tasks("CASE")
    store["tasks"] = [task]
    save_tasks(case, store)
    ids = [CG.add_claim(case, s, confidence="LIKELY", host="CORP-WS01", enforce_validation=False)["node_id"]
           for s in statements]
    return case, load_tasks(case)["tasks"][0], ids


def _refusal(tmp_path, request, part_text, statement):
    from core.investigation_tasks import update_task
    case, task, ids = _gate_case(tmp_path, request, statement)
    pid = next(p["id"] for p in task["parts"] if p["text"] == part_text)
    r = update_task(case, task["id"], parts={pid: {"claim_ids": ids}})
    assert not r["success"] and r["gate"] == "task_part_unsupported"
    return r["error"]


ACCESS = "How did the attacker gain access?"


def test_the_value_gate_names_the_candidates_of_a_standard_part_and_its_case(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    none = _refusal(tmp_path / "a", ACCESS, "the source address", "The RDP logon went from 10.0.0.5 to 10.0.0.9.")
    assert "it states 2 ip values (10.0.0.5, 10.0.0.9) and no clause names the part's words, so which" in none
    assert "claim.add_indicators" in none
    assert "record a belief whose clause states only the value meant beside the part's words and link it" in none
    untied = _refusal(tmp_path / "b", ACCESS, "the source address",
                      "The source address reached 10.0.0.9 from 10.0.0.5 over RDP.")
    assert ("it states 2 ip values (10.0.0.9, 10.0.0.5) and the clause that names the part's words ties them to "
            "no single one of them, so which") in untied
    assert "no clause names the part's words" not in untied


def test_the_value_gate_advises_no_typing_for_a_kind_no_indicator_types(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    error = _refusal(tmp_path, ACCESS, "when access was gained",
                     "The service was installed at 2031-03-01 16:25:34 UTC and removed at 2031-03-01 16:40:00 UTC.")
    assert "it states 2 datetime values (2031-03-01 16:25:34 UTC, 2031-03-01 16:40:00 UTC)" in error
    assert "add_indicators" not in error
    assert "not stated: record a belief whose clause states only the value meant beside the part's words" in error


def test_the_value_gate_names_a_time_with_no_date(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
    only = _refusal(tmp_path / "a", "What happened on the hosts?", "last activity",
                    "The activity stopped at 18:44:24 on CORP-FS01.")
    assert "gives only a time with no date (18:44:24), and no date is guessed for it" in only
    assert "carries a datetime value" not in only and "add_indicators" not in only
    beside = _refusal(tmp_path / "b", "What happened on the hosts?", "initial activity",
                      "Activity on CORP-FS01 was seen at 09:12 and at 2031-03-01 10:00:00 UTC.")
    assert "(2031-03-01 10:00:00 UTC, 09:12 (a time with no date))" in beside


def test_a_belief_the_binder_abstained_on_is_offered_first(tmp_path):
    from core.investigation_tasks import answer_candidates
    for i, (part, statement) in enumerate((("lateral movement to another host", FROM_TO), ("last activity", BEGAN))):
        case, task, _ids = _gate_case(tmp_path / str(i), "What happened on the hosts?")
        for n in range(9):
            CG.add_claim(case, f"Claim {n} about CORP-WS01 was established by evidence.", confidence="CONFIRMED",
                         host="CORP-WS01", enforce_validation=False)
        mine = CG.add_claim(case, statement, confidence="SUSPECTED", host="CORP-WS01",
                            enforce_validation=False)["node_id"]
        parts = [p for p in task["parts"] if p["text"] == part]
        assert answer_candidates(case, parts=parts)[0].startswith(mine + " ")

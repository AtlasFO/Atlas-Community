"""A host report is about its host.

Its summary prompt carries no question of the brief and asks for no ruling
on the case; its findings and its plan are chosen by every host a belief or
a step is about (core.claim_graph.belief_hosts; a step's stored hosts and those
of its current bases, core.recommendations.build_catalog), not by the one
host it was filed under; and each deliverable is stamped with the state it
was written from, so an ending projects a host report again once that state
moved, with no model call for a section whose request did not change.
Invented fixtures only (CASE-A, CORP-WS01, CORP-DC01, CORP-BK01, CORP-FS02,
jane.doe, dates in 2031)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import core.report_projection as rp
from agent import llm
from core import claim_graph as cg
from core import providers, report_exit
from core.execution_log import ExecutionLog
from core.finding_index import nodes_for_report
from core.forensic_citation import known_case_hosts
from core.incremental import plane_a_scan
from core.investigation_state import project_report_from_state, record_deliverable
from core.recommendations import applies_to_host, build_catalog, render_markdown
from core.report_assemble import assemble_client_report

HOSTS = ("CORP-WS01", "CORP-DC01", "CORP-BK01", "CORP-FS02")
QUESTION = "How did the intrusion begin and did data leave the network?"
REQUEST = "Which accounts did the intruder use?"


class _Provider:
    name = "stub"
    model = "stub-model"
    api_key = "k"
    key_missing = False
    base_url = "http://stub.invalid/v1"


class Role:
    """The report role, scripted: ``answer(user)`` gives the reply text or
    an exception to raise. ``asked`` are the narrative section requests (the
    answers' composer shares the transport and is not counted)."""

    def __init__(self, answer=lambda user: "Plain prose for the section."):
        self.answer, self.asked = answer, []

    def __call__(self, client, messages, **kw):
        if messages[-1]["content"].startswith(("Write the ", "Section: ")):
            self.asked.append(messages[-1]["content"])
        out = self.answer(messages[-1]["content"])
        if isinstance(out, BaseException):
            raise out
        return llm.ChatResponse(content=out, finish_reason="stop", output_tokens=9)


def _narratives(user: str) -> str:
    """A reply every section accepts: a block per finding asked for."""
    import re
    fids = list(dict.fromkeys(re.findall(r'"finding_id": "(F-\d+)"', user)))
    if not user.startswith("Section: Detailed Findings"):
        return "Plain prose for the section."
    return "\n".join(f"### {f} — A title\n\n**Summary**\n\nSummary for {f}.\n\n**Assessment**\n\nAssessment for {f}.\n\n"
                     "**Confidence:** LIKELY\n" for f in fids)


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for d in (".atlas", "evidence", "reports", "analysis"):
        (root / d).mkdir(parents=True)
    (root / "CASE.md").write_text(
        f"# Case: CASE-A\n\n**Case ID:** CASE-A\n\n## Investigation Requests\n- {QUESTION}\n- {REQUEST}\n",
        encoding="utf-8")
    for h in HOSTS:                                 # the layout names the hosts: evidence/<HOST>/<image>
        (root / "evidence" / h).mkdir()
        (root / "evidence" / h / "disk.E01").write_bytes(b"x" * 16)
    plane_a_scan(root, persist=True)
    assert known_case_hosts(root) == sorted(HOSTS)
    monkeypatch.setattr(providers, "resolve", lambda name="": _Provider())
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: pytest.fail("an addon ran for a host report"))
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "trace.json"))
    monkeypatch.setattr("core.execution_log.log", log)
    return root


def _claim(case, statement, host="", **kw) -> str:
    return cg.add_claim(case, statement, host=host, enforce_validation=False, **kw)["node_id"]


def _conclusion(case, statement, host, basis, **kw) -> str:
    return cg.add_node(case, kind="conclusion", statement=statement, confidence="LIKELY", host=host,
                       parent_ids=basis, extra={"basis_ids": list(basis)}, **kw)["node_id"]


def _node(case, nid) -> dict:
    return cg.load_graph(case)["nodes"][nid]


@pytest.fixture
def three_hosts(case):
    """A claim on each of three hosts and a conclusion filed under the
    first that rests on the other two."""
    ws = _claim(case, "jane.doe logged on to CORP-WS01 on 2031-03-02 at 09:50 UTC.", "CORP-WS01")
    dc = _claim(case, "Service updsvc was installed on CORP-DC01 on 2031-03-02 at 10:05 UTC.", "CORP-DC01")
    bk = _claim(case, "The backup catalog on CORP-BK01 was deleted on 2031-03-02 at 10:40 UTC.", "CORP-BK01")
    con = _conclusion(case, "The service installed on CORP-DC01 preceded the deletion on CORP-BK01.", "CORP-WS01",
                      [dc, bk])
    return {"case": case, "ws": ws, "dc": dc, "bk": bk, "con": con}


# 1 -- what the model is asked ---------------------------------------------------------

def _request(case, sid, scope, host=""):
    """(the user text one section is asked with, its context). The binding
    is the whole case's, as a scan leaves it: the context takes the slice."""
    rp.bind_claims_to_sections(case)
    ctx = rp.section_context(case, sid, report_scope=scope, report_host=host)
    return rp._section_request(ctx)[1], ctx


def test_the_host_summary_prompt_carries_no_question_of_the_brief_and_asks_for_no_ruling(three_hosts):
    case = three_hosts["case"]
    host, _ = _request(case, "exec_summary", "host", "CORP-DC01")
    whole, _ = _request(case, "exec_summary", "estate")
    assert QUESTION in whole and REQUEST in whole and "otherwise say that it is not established" in whole
    assert QUESTION not in host and REQUEST not in host
    assert "The brief's question:" not in host and "The brief's requests:" not in host
    assert host.startswith("Write the summary of the HOST report for CORP-DC01")
    assert "say that it is not established" not in host and "otherwise leave it out" in host
    assert "Name another host only as a finding listed below states it." in host
    # The engagement and the owner stay stated field by field, and the plan stays code's.
    assert "Engagement" in host and "System owner" in host and "Write no next steps and no recommendations" in host
    # The slice: the host's claim and the conclusion that rests on it, not the other hosts' claims.
    assert "updsvc" in host and "preceded the deletion" in host and "jane.doe logged on" not in host


def test_the_gaps_style_of_a_host_report_asks_for_no_recommendation_and_names_its_slice(three_hosts):
    case = three_hosts["case"]
    host = _request(case, "gaps", "host", "CORP-DC01")[1]["style"]
    estate = _request(case, "gaps", "estate")[1]["style"]
    whole = _request(case, "gaps", "case")[1]["style"]
    assert "This is a HOST report for host=CORP-DC01." in host
    assert "Write no recommendations and no next steps" in host and "never about the case as a whole" in host
    assert "You are shown the findings recorded for this host:" in host
    for words in ("krbtgt", "host-scoped", "estate-wide", "Estate Report"):
        assert words not in host
    assert "This is an ESTATE report. Include cross-host synthesis when" in estate and "recommendations when" not in estate
    for style in (estate, whole):
        assert "You are shown every current finding so you can see the state of the case:" in style

def test_the_gaps_request_of_every_scope_leaves_what_to_do_about_a_gap_to_code(three_hosts):
    """The clause sits in the request body, not only in the host scope's style:
    the estate and case gaps requests carry it too."""
    case = three_hosts["case"]
    for scope, host in (("case", ""), ("estate", ""), ("host", "CORP-DC01")):
        user = _request(case, "gaps", scope, host)[0]
        assert "what is to be done about a gap is listed by code in the Recommendations section" in user
        assert "never as a step to take or as what should be done" in user


def test_both_fallbacks_speak_of_the_host_not_of_the_investigation(three_hosts):
    case = three_hosts["case"]
    text = rp.deterministic_section_generator(_request(case, "exec_summary", "host", "CORP-DC01")[1], {})
    assert "On CORP-DC01, 1 finding(s) are recorded" in text and "What they state, in brief:" in text
    assert "The investigation" not in text
    whole = rp.deterministic_section_generator(_request(case, "exec_summary", "estate")[1], {})
    assert "The investigation covered" in whole and "What happened, in brief:" in whole
    # The assembler's own paragraph, which stands in when the slice is empty.
    empty = assemble_client_report(case, report_scope="host", report_host="CORP-FS02", compose=False)
    assert "No current finding is recorded for host `CORP-FS02` in case `CASE-A`." in empty
    assert "This investigation examined" not in empty


def test_a_host_report_opens_with_its_host_its_count_and_where_the_case_is_answered(three_hosts):
    case = three_hosts["case"]
    md = assemble_client_report(case, report_scope="host", report_host="CORP-DC01", compose=False)
    assert ("This report covers host `CORP-DC01`: 2 finding(s) are recorded for it (2 LIKELY). The questions of the "
            "case are answered from the findings of every host under \"Answers to the Investigation Questions\" "
            "below and in the case report (`estate_report.md`).") in md
    assert md.index("This report covers host") < md.index("**Next steps**")
    # The hosts its beliefs were filed under are no list of what it analyzed.
    assert "Analyzed hosts (from current beliefs)" not in md and "**Investigation scope:** host `CORP-DC01`." in md
    assert "This report covers host" not in assemble_client_report(case, report_scope="estate", compose=False)


# 2 -- which beliefs a host report holds ----------------------------------------------------

def test_a_conclusion_is_in_the_report_of_every_host_it_rests_on(three_hosts):
    case, graph = three_hosts["case"], cg.load_graph(three_hosts["case"])
    con, bk = graph["nodes"][three_hosts["con"]], graph["nodes"][three_hosts["bk"]]
    assert cg.belief_hosts(con, graph) == {"corp-ws01", "corp-dc01", "corp-bk01"}
    for host in ("CORP-WS01", "CORP-DC01", "CORP-BK01", "corp-dc01.corp.example", "dc01"):
        assert cg.node_in_report_scope(con, "host", host, graph), host
    assert not cg.node_in_report_scope(con, "host", "CORP-FS02", graph)
    assert not cg.node_in_report_scope(bk, "host", "CORP-WS01", graph)
    # Without the graph a belief is its own host's alone.
    assert not cg.node_in_report_scope(con, "host", "CORP-DC01")
    shown = {h: {n["id"] for n in nodes_for_report(case, scope="host", host=h)} for h in HOSTS}
    assert shown == {"CORP-WS01": {three_hosts["ws"], three_hosts["con"]},
                     "CORP-DC01": {three_hosts["dc"], three_hosts["con"]},
                     "CORP-BK01": {three_hosts["bk"], three_hosts["con"]}, "CORP-FS02": set()}


def test_a_belief_with_no_host_stays_in_and_an_estate_belief_follows_its_hosts(case):
    bare = _claim(case, "A password spray ran against the directory on 2031-03-01.")
    wide = _claim(case, "The same ransom note was written across the estate.", scope="estate")
    on_dc = _claim(case, "The ransom note was first written on CORP-DC01 and spread from there.", "CORP-DC01",
                   scope="estate")
    graph = cg.load_graph(case)
    in_dc = cg.report_membership(graph, "host", "CORP-DC01", case)
    in_ws = cg.report_membership(graph, "host", "CORP-WS01", case)
    assert in_dc(graph["nodes"][bare]) and in_ws(graph["nodes"][bare])
    assert not in_dc(graph["nodes"][wide]) and not in_ws(graph["nodes"][wide])
    assert in_dc(graph["nodes"][on_dc]) and not in_ws(graph["nodes"][on_dc])


def test_only_a_current_basis_counts_and_a_conflict_is_about_both_sides(three_hosts):
    case = three_hosts["case"]
    graph = cg.load_graph(case)
    graph["nodes"][three_hosts["bk"]]["status"] = "withdrawn"
    cg.save_graph(case, graph)
    assert cg.belief_hosts(_node(case, three_hosts["con"]), cg.load_graph(case)) == {"corp-ws01", "corp-dc01"}
    conflict = cg.add_conflict(case, "The two records disagree on the order.",
                               claim_ids=[three_hosts["ws"], three_hosts["dc"]])["node_id"]
    graph = cg.load_graph(case)
    assert cg.belief_hosts(graph["nodes"][conflict], graph) == {"corp-ws01", "corp-dc01"}
    # A conclusion that rests on a conclusion, and a cycle, end.
    graph["nodes"][three_hosts["con"]]["basis_ids"].append(conflict)
    graph["nodes"][conflict]["basis_ids"] = [three_hosts["con"]]
    assert cg.belief_hosts(graph["nodes"][three_hosts["con"]], graph) == {"corp-ws01", "corp-dc01"}


def test_the_labels_are_read_once_for_all_the_beliefs_of_a_deliverable(three_hosts, monkeypatch):
    import core.forensic_citation as fc
    case, reads = three_hosts["case"], []
    real = fc.known_case_hosts
    monkeypatch.setattr(fc, "known_case_hosts", lambda cd: reads.append(1) or real(cd))
    graph = cg.load_graph(case)
    include = cg.report_membership(graph, "host", "CORP-DC01", case)
    for _ in range(3):
        assert [include(n) for n in graph["nodes"].values() if n.get("kind") in ("claim", "conclusion")] == [
            False, True, False, True]
    assert len(reads) == 1


# 3 -- which steps a host report lists ------------------------------------------------------

def _rows(case, host):
    return [r["id"] for r in build_catalog(case)["recommendations"] if applies_to_host(r, host)]


def test_a_step_a_second_hosts_finding_folds_into_is_that_hosts_too(three_hosts):
    case = three_hosts["case"]
    first = cg.add_recommendation(case, action="Isolate the affected systems", phase="contain",
                                  basis_ids=[three_hosts["ws"]])
    again = cg.add_recommendation(case, action="Isolate the affected systems", phase="contain",
                                  basis_ids=[three_hosts["dc"]], hosts=["CORP-DC01"])
    row = _node(case, first["node_id"])
    assert again["duplicate"] and again["node_id"] == first["node_id"]
    assert row["hosts"] == ["CORP-DC01", "CORP-WS01"] and row["host"] == ""
    # The same call again changes nothing (the row is not rewritten at every ending).
    stamp = row["updated_at"]
    cg.add_recommendation(case, action="Isolate the affected systems", phase="contain",
                          basis_ids=[three_hosts["dc"]], hosts=["CORP-DC01"])
    assert _node(case, first["node_id"])["updated_at"] == stamp
    for host in ("CORP-WS01", "CORP-DC01"):
        md = assemble_client_report(case, report_scope="host", report_host=host, compose=False)
        assert md.count("Isolate the affected systems") == 2, host      # next steps and the plan
    assert "Isolate the affected systems" not in assemble_client_report(
        case, report_scope="host", report_host="CORP-BK01", compose=False)


def test_a_step_resting_on_a_two_host_conclusion_is_listed_for_every_host_it_rests_on(three_hosts):
    case = three_hosts["case"]
    r = cg.add_recommendation(case, action="Review the service accounts", phase="investigate",
                              basis_ids=[three_hosts["con"]])["node_id"]
    # Stored: the host it was offered for (the conclusion's own); the hosts the
    # conclusion rests on are read from the current bases at every listing.
    assert _node(case, r)["hosts"] == ["CORP-WS01"]
    row = next(x for x in build_catalog(case)["recommendations"] if x["id"] == r)
    assert row["basis_hosts"] == ["corp-bk01", "corp-dc01", "corp-ws01"]
    assert all(r in _rows(case, h) for h in ("CORP-WS01", "CORP-DC01", "CORP-BK01")) and r not in _rows(case, "CORP-FS02")


def test_a_basis_withdrawn_takes_the_hosts_it_read_out_of_the_steps_reports(three_hosts):
    case = three_hosts["case"]
    graph = cg.load_graph(case)
    graph["nodes"][three_hosts["bk"]]["host"] = ""                  # a finding filed under no host
    graph["nodes"][three_hosts["bk"]]["call_hosts"] = {"c-7": ["CORP-BK01"]}   # that read CORP-BK01's log
    cg.save_graph(case, graph)
    r = cg.add_recommendation(case, action="Preserve the logs", phase="investigate",
                              basis_ids=[three_hosts["dc"], three_hosts["bk"]])["node_id"]
    assert _node(case, r)["hosts"] == ["CORP-DC01"] and r in _rows(case, "CORP-BK01")
    graph = cg.load_graph(case)
    graph["nodes"][three_hosts["bk"]]["status"] = "withdrawn"
    cg.save_graph(case, graph)
    assert r not in _rows(case, "CORP-BK01") and r in _rows(case, "CORP-DC01")


def test_a_done_step_is_not_reopened_by_a_read_of_another_hosts_log(three_hosts):
    case = three_hosts["case"]
    kw = {"action": "Isolate CORP-WS01", "phase": "contain", "indicators": ["CORP-WS01"], "fingerprint_action": "Isolate"}
    first = cg.add_recommendation(case, basis_ids=[three_hosts["ws"]], **kw)["node_id"]
    cg.set_recommendation_state(case, first, "done", note="isolated on 2031-03-03", actor="analyst")
    second = _claim(case, "jane.doe logged on to CORP-WS01 from CORP-DC01 on 2031-03-02 at 09:52 UTC.", "CORP-WS01")
    graph = cg.load_graph(case)
    graph["nodes"][second]["call_hosts"] = {"c-9": ["CORP-DC01"]}  # the logon was read in CORP-DC01's log
    cg.save_graph(case, graph)
    again = cg.add_recommendation(case, basis_ids=[second], **kw)
    assert again["duplicate"] and again["node_id"] == first
    assert _node(case, first)["hosts"] == ["CORP-WS01"]


def test_a_done_step_on_a_host_operand_holds_for_a_finding_filed_under_another_host(three_hosts):
    case = three_hosts["case"]
    kw = {"action": "Isolate CORP-WS01", "phase": "contain", "indicators": ["CORP-WS01"], "fingerprint_action": "Isolate"}
    first = cg.add_recommendation(case, basis_ids=[three_hosts["ws"]], **kw)["node_id"]
    cg.set_recommendation_state(case, first, "done", note="isolated on 2031-03-03", actor="analyst")
    second = _claim(case, "A logon from CORP-WS01 as jane.doe was recorded on CORP-DC01 on 2031-03-02 at 09:52 UTC.",
                    "CORP-DC01")
    again = cg.add_recommendation(case, basis_ids=[second], **kw)
    assert again["duplicate"] and again["node_id"] == first
    assert _node(case, first)["hosts"] == ["CORP-WS01"] and _node(case, first)["response_state"] == "done"
    # The same step without the host operand acts on the host it is offered for.
    blk = {"action": "Block 203.0.113.7", "phase": "contain", "source": "derived", "fingerprint_action": "Block"}
    done = cg.add_recommendation(case, basis_ids=[three_hosts["ws"]], indicators=["203.0.113.7", "CORP-WS01"],
                                 **blk)["node_id"]
    cg.set_recommendation_state(case, done, "done", note="blocked on 2031-03-03", actor="analyst")
    other = cg.add_recommendation(case, basis_ids=[three_hosts["dc"]], indicators=["203.0.113.7"], **blk)
    assert other["node_id"] != done and not other.get("duplicate")
    assert _node(case, other["node_id"])["hosts"] == ["CORP-DC01"]


def test_a_done_host_step_offered_another_host_opens_a_new_row_and_a_network_step_does_not(three_hosts):
    case = three_hosts["case"]
    for scope in ("host", "network"):
        kw = {"action": f"Block 203.0.113.7 ({scope})", "phase": "contain", "scope": scope, "source": "derived",
              "indicators": ["203.0.113.7"], "fingerprint_action": f"Block at the {scope}"}
        first = cg.add_recommendation(case, basis_ids=[three_hosts["ws"]], **kw)["node_id"]
        cg.set_recommendation_state(case, first, "done", note="blocked on 2031-03-03", actor="analyst")
        second = cg.add_recommendation(case, basis_ids=[three_hosts["dc"]], **kw)
        if scope == "host":
            assert second["node_id"] != first and not second.get("duplicate")
            assert _node(case, second["node_id"])["hosts"] == ["CORP-DC01"]
        else:
            assert second["node_id"] == first and second["duplicate"]
        assert _node(case, first)["hosts"] == ["CORP-WS01"]         # a closed row is never extended


def test_an_estate_step_is_listed_for_the_hosts_it_names_with_its_scope_label(three_hosts):
    case = three_hosts["case"]
    wide = cg.add_recommendation(case, action="Rotate the service account passwords", phase="eradicate",
                                 scope="estate", basis_ids=[three_hosts["dc"], three_hosts["bk"]])["node_id"]
    assert _node(case, wide)["hosts"] == ["CORP-BK01", "CORP-DC01"]
    assert wide in _rows(case, "CORP-DC01") and wide in _rows(case, "CORP-BK01") and wide not in _rows(case, "CORP-FS02")
    text = "\n".join(render_markdown(build_catalog(case), "en", host="CORP-DC01", report_scope="host"))
    assert "**Rotate the service account passwords** (estate, " in text
    assert text.rstrip().endswith("Steps for other hosts and for the case as a whole are in the case report (`estate_report.md`).")


def test_a_typed_host_object_makes_the_step_that_hosts_and_a_file_named_like_one_does_not(case):
    fs = _claim(case, "A session from CORP-FS02 reached two systems on 2031-03-02.", "CORP-FS02")
    graph = cg.load_graph(case)
    graph["nodes"][fs]["indicators"] = [{"type": "host", "side": "victim", "value": "corp-ws01"},
                                        {"type": "host", "side": "victim", "value": "CORP-DC01"},
                                        {"type": "file", "side": "attacker", "value": "bk01.zip"}]
    cg.save_graph(case, graph)
    r = cg.add_recommendation(case, action="Isolate CORP-FS02, corp-ws01, CORP-DC01 and remove bk01.zip",
                              phase="contain", basis_ids=[fs], hosts=["CORP-FS02"],
                              indicators=["CORP-FS02", "corp-ws01", "CORP-DC01", "bk01.zip"],
                              fingerprint_action="Isolate")
    assert _node(case, r["node_id"])["hosts"] == ["CORP-DC01", "CORP-FS02", "corp-ws01"]
    for host in ("CORP-WS01", "CORP-DC01", "CORP-FS02"):
        assert r["node_id"] in _rows(case, host)
    assert r["node_id"] not in _rows(case, "CORP-BK01")


def test_the_plan_filter_knows_a_host_by_its_short_and_full_names():
    row = {"scope": "host", "hosts": ["CORP-DC01"]}
    for name in ("CORP-DC01", "corp-dc01", "dc01", "corp-dc01.corp.example"):
        assert applies_to_host(row, name), name
    assert not applies_to_host(row, "CORP-WS01")
    assert applies_to_host({"scope": "host", "hosts": []}, "CORP-WS01")
    assert not applies_to_host({"scope": "estate", "hosts": []}, "CORP-WS01")
    assert not applies_to_host({"scope": "network", "hosts": []}, "CORP-WS01")


def test_the_host_rule_of_the_lints_is_for_prose_not_for_the_projected_plan(three_hosts):
    from tools.misc import _report_lint
    case = three_hosts["case"]
    _claim(case, "Domain-wide credential theft followed from CORP-DC01.", "CORP-DC01", scope="estate")
    cg.add_recommendation(case, action="Isolate CORP-DC01 and rotate krbtgt domain-wide", phase="contain",
                          scope="estate", basis_ids=[three_hosts["dc"], three_hosts["bk"]])
    md = assemble_client_report(case, report_scope="host", report_host="CORP-DC01", compose=False)
    path = str(case / "reports" / "host_CORP-DC01_report.md")
    assert "rotate krbtgt domain-wide" in md

    # A plan row a writer put under the Recommendations head, beside the assembled report.
    prose = "# Report\n\n## Recommendations\n\n- Isolate CORP-DC01 and rotate krbtgt domain-wide\n"

    def host_rules(projected):
        found = _report_lint(prose, path, projected=projected) + cg.lint_report_against_graph(
            md, case, output_path=path, projected=projected)
        return [w.split(":")[0] for w in found if w.startswith("host_vs_estate")]
    assert host_rules(True) == []
    assert host_rules(False) == ["host_vs_estate_recommendations", "host_vs_estate_projection"]
    # The pointer line a host plan ends with trips neither rule by itself.
    line = "## Recommendations\n\nSteps for other hosts and for the case as a whole are in the case report (`estate_report.md`).\n"
    assert _report_lint(line, path) == []
    assert not [w for w in cg.lint_report_against_graph(line, case, output_path=path) if w.startswith("host_vs")]


# 4 -- a host report that fell behind ---------------------------------------------------------

def _stub(calls=None, fallbacks=()):
    def project(root, **kw):
        if calls is not None:
            calls.append(Path(kw["output_path"]).name)
        steps = sorted(r["action"] for r in build_catalog(root)["recommendations"])
        return {"success": True, "regenerate": {"fallbacks": list(fallbacks)},
                "markdown": f"# Report\n\nbody for {Path(kw['output_path']).name}; steps: {steps}\n"}
    return project


def _stamps(case) -> dict:
    return rp.load_manifest(case).get("deliverables") or {}


_ADDONS = report_exit._run_report_addons            # the case fixture replaces it


def test_the_close_out_projects_a_host_report_again_once_the_state_moved(three_hosts, monkeypatch):
    import core.investigation_state as inv
    case, calls = three_hosts["case"], []
    monkeypatch.setattr(inv, "project_report_from_state", _stub(calls))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    first = report_exit.close_out_reports(case, reason="gate_ready")
    names = ["host_CORP-WS01_report.md", "host_CORP-DC01_report.md", "host_CORP-BK01_report.md", "estate_report.md"]
    assert [Path(p).name for p in first["written"]] == names and calls == names
    assert set(_stamps(case)) == set(names)
    assert all(s["source"] == "close_out" and s["state_digest"] and not s.get("stale") for s in _stamps(case).values())
    # Nothing moved: no host report is written again.
    del calls[:]
    assert [Path(p).name for p in report_exit.close_out_reports(case, reason="gate_ready")["written"]] == [
        "estate_report.md"]
    # A step recorded after the reports: each stamped host report is behind and is written with it.
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    del calls[:]
    again = report_exit.close_out_reports(case, reason="gate_ready")
    assert [Path(p).name for p in again["written"]] == names
    dc = (case / "reports" / "host_CORP-DC01_report.md").read_text(encoding="utf-8")
    assert "Preserve the memory of CORP-DC01" in dc and "Closed out by Atlas (gate_ready)" in dc
    assert rp.load_manifest(case)["last_assembled_path"].endswith("estate_report.md")


def test_a_host_report_a_person_wrote_or_changed_is_never_projected_over(three_hosts, monkeypatch, capsys):
    """Their bytes stay, and the ending says of each stamped one that it is
    behind the state: in its stamp, in the close-out's errors and on the
    console. An addon's write after the person's does not make the file
    Atlas's again."""
    import core.investigation_state as inv
    from plugins.timeline_builder.export import put_snippet_in_report
    case = three_hosts["case"]
    monkeypatch.setattr(inv, "project_report_from_state", _stub())
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    by_hand = case / "reports" / "host_CORP-WS01_report.md"
    by_hand.write_text("# Written by the analyst\n" + "x" * 80, encoding="utf-8")
    record_deliverable(case, str(by_hand), source="write_final_report", content=by_hand.read_text(encoding="utf-8"))
    unstamped = case / "reports" / "host_CORP-BK01_report.md"
    unstamped.write_text("# No stamp\n" + "x" * 80, encoding="utf-8")
    report_exit.close_out_reports(case, reason="gate_ready")           # writes and stamps CORP-DC01's
    edited = case / "reports" / "host_CORP-DC01_report.md"
    edited.write_text(edited.read_text(encoding="utf-8") + "\nA line the analyst added.\n", encoding="utf-8")
    with report_exit.addon_writes_followed(case):                       # as core runs a hook
        assert put_snippet_in_report(edited, "\n\n## Master Timeline\n\nA note.\n")
    kept = {p: p.read_bytes() for p in (by_hand, unstamped, edited)}
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    capsys.readouterr()
    res = report_exit.close_out_reports(case, reason="gate_ready")
    assert [Path(p).name for p in res["written"]] == ["estate_report.md"]
    assert all(p.read_bytes() == was for p, was in kept.items())
    behind = report_exit.host_reports_behind(case)
    assert set(behind) == {by_hand.name, edited.name}                   # the unstamped file is not known
    assert "its text was changed after it was written" in behind[edited.name]
    assert "written by the analyst" in behind[by_hand.name]
    assert {p: e for p, e in res["errors"].items() if "behind the recorded state" in e}.keys() == {
        str(by_hand), str(edited)}
    assert f"the host report {edited.name} is behind the recorded state" in capsys.readouterr().err


def test_every_ending_refreshes_the_host_reports_whether_or_not_the_case_has_its_report(three_hosts, monkeypatch,
                                                                                         capsys):
    """The last deliverable is a host report and the case has no report yet:
    the ending (write_exit_report) projects the stamped host report that
    fell behind again before it writes the case's floor; the stage and the
    last deliverable are the floor's, never the host file's."""
    import core.investigation_state as inv
    case, calls = three_hosts["case"], []
    monkeypatch.setattr(inv, "project_report_from_state", _stub(calls))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    out = case / "reports" / "host_CORP-DC01_report.md"
    out.write_text("# Report\n\nfirst projection\n", encoding="utf-8")
    report_exit._prepare_inputs(case)           # as the projection does before it renders
    record_deliverable(case, str(out), source="write_projected_final_report", content=out.read_text(encoding="utf-8"))
    assert not report_exit.official_report_exists(case)
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert out.name not in calls and out.read_text(encoding="utf-8").endswith("first projection\n")   # current
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    # No model call at this ending: the text stands, the file and its stamp say that it is not current,
    # and the run's status record names it; the floor is still written.
    del calls[:]
    assert report_exit.write_exit_report(case, "stopped", allow_llm=False)["written"] and calls == []
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Report\n\n> **Not current.** ") and text.endswith("\n\nfirst projection\n")
    assert "no model call at this ending" in text
    moved = "the recorded state changed after it was written"
    assert _stamps(case)[out.name]["stale"] == moved
    assert _stamps(case)[out.name]["not_projected"] == "stopped: no model call at this ending"
    report_exit.write_exit_report(case, "stopped", allow_llm=False)     # a second such ending says it once
    assert out.read_text(encoding="utf-8") == text
    from agent.cli import _persist_run_status
    status = case / ".atlas" / "run_status.json"
    _persist_run_status(case, {"finish_status": "interrupted"})
    assert json.loads(status.read_text(encoding="utf-8"))["host_reports_behind"] == {
        out.name: f"{moved}; not projected again (stopped: no model call at this ending)"}
    # The note did not make the file a stranger's: the next ending with a model replaces it.
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    text = out.read_text(encoding="utf-8")
    assert calls[0] == out.name and "Preserve the memory of CORP-DC01" in text and "Not current" not in text
    assert not _stamps(case)[out.name].get("stale") and "not_projected" not in _stamps(case)[out.name]
    _persist_run_status(case, {"finish_status": "complete"})
    assert "host_reports_behind" not in json.loads(status.read_text(encoding="utf-8"))
    man = rp.load_manifest(case)
    assert Path(man["last_assembled_path"]).name != out.name and Path(man["report_stage_path"]).name != out.name
    assert "projected 1 host report(s) again" in capsys.readouterr().err


def test_a_report_the_model_did_not_write_in_full_is_never_said_to_be_behind_the_state(three_hosts, monkeypatch,
                                                                                         capsys):
    """A host report stamped stale at its writing (a section left to the
    recorded text) while nothing was recorded after it: an ending that
    cannot write it again says that in the file, on the console and in its
    stamp, never that findings changed after it, and the stamp keeps the
    first cause beside the ending's. Once the state does move, the report
    is behind it too and the first cause still stands."""
    import core.investigation_state as inv
    case = three_hosts["case"]
    monkeypatch.setattr(inv, "project_report_from_state", _stub(fallbacks=[{"section_id": "exec_summary"}]))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    report_exit.close_out_reports(case, reason="gate_ready")
    out = case / "reports" / "host_CORP-DC01_report.md"
    cause, moved = "1 section(s) not written by the model", "the recorded state changed after it was written"
    assert _stamps(case)[out.name]["stale"] == cause and "> **Not " not in out.read_text(encoding="utf-8")
    capsys.readouterr()
    report_exit.write_exit_report(case, "llm_error", allow_llm=False)
    text = out.read_text(encoding="utf-8")
    assert "> **Not written in full.** " in text and cause in text and "no model call at this ending" in text
    assert "Not current" not in text and "changed after" not in text
    assert _stamps(case)[out.name]["stale"] == cause
    assert _stamps(case)[out.name]["not_projected"] == "llm_error: no model call at this ending"
    err = capsys.readouterr().err
    assert f"the host report {out.name} is not written in full ({cause})" in err
    assert "behind the recorded state" not in err
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    res = report_exit.close_out_reports(case, reason="gate_ready")       # a section is left to the record again
    assert res["errors"][str(out)] == f"behind the recorded state, not projected again ({cause})"
    assert _stamps(case)[out.name]["stale"] == f"{cause}; {moved}"
    text = out.read_text(encoding="utf-8")
    assert text.count("> **Not ") == 1 and "> **Not current.** " in text
    report_exit.close_out_reports(case, reason="gate_ready")             # said again: the cause is not repeated
    assert _stamps(case)[out.name]["stale"] == f"{cause}; {moved}" and out.read_text(encoding="utf-8") == text
    monkeypatch.setattr(inv, "project_report_from_state", _stub())
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert "> **Not " not in out.read_text(encoding="utf-8") and not _stamps(case)[out.name].get("stale")
    assert report_exit.host_reports_behind(case) == {}


def test_the_case_report_goes_stale_by_the_state_it_was_stamped_with_as_the_host_reports_do(three_hosts,
                                                                                            monkeypatch):
    """A step's state set where no trace entry names it (the dashboard):
    the next ending projects the host reports and the case report again."""
    import core.investigation_state as inv
    case, calls = three_hosts["case"], []
    monkeypatch.setattr(inv, "project_report_from_state", _stub(calls))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    step = cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                                 basis_ids=[three_hosts["dc"]])["node_id"]
    report_exit.close_out_reports(case, reason="gate_ready")
    del calls[:]
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert calls == []                                                          # nothing moved
    cg.set_recommendation_state(case, step, "done", note="imaged on 2031-03-03", actor="analyst")
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert calls == ["host_CORP-WS01_report.md", "host_CORP-DC01_report.md", "host_CORP-BK01_report.md",
                     "estate_report.md"]
    assert not _stamps(case)["estate_report.md"].get("stale")
    del calls[:]
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert calls == []                                                          # stamped again: current


def test_a_host_report_owed_at_a_close_out_without_a_model_is_that_hosts(three_hosts, monkeypatch):
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    report_exit.close_out_reports(three_hosts["case"], reason="gate_ready", allow_llm=False)
    reports = three_hosts["case"] / "reports"
    dc = (reports / "host_CORP-DC01_report.md").read_text(encoding="utf-8")
    assert "This report covers host `CORP-DC01`" in dc and "Service updsvc was installed on CORP-DC01" in dc
    assert "backup catalog on CORP-BK01 was deleted" not in dc and "jane.doe logged on to CORP-WS01" not in dc
    case_md = (reports / "estate_report.md").read_text(encoding="utf-8")
    assert "This report covers host" not in case_md and "backup catalog on CORP-BK01 was deleted" in case_md
    assert "written without a model call" in _stamps(three_hosts["case"])["host_CORP-DC01_report.md"]["stale"]


def test_a_projection_the_model_did_not_write_in_full_never_replaces_a_host_report(three_hosts, monkeypatch):
    import core.investigation_state as inv
    case = three_hosts["case"]
    out = case / "reports" / "host_CORP-DC01_report.md"
    out.write_text("# Report\n\nwritten in full\n", encoding="utf-8")
    record_deliverable(case, str(out), source="write_projected_final_report", content=out.read_text(encoding="utf-8"))
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    monkeypatch.setattr(inv, "project_report_from_state", _stub(fallbacks=[{"section_id": "exec_summary"}]))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert out.read_text(encoding="utf-8").endswith("written in full\n")
    assert _stamps(case)[out.name]["not_projected"] == "finished: 1 section(s) not written by the model"
    # A host report that did not exist is written, and its stamp says what it lacks.
    res = report_exit.close_out_reports(case, reason="gate_ready")
    assert "host_CORP-WS01_report.md" in [Path(p).name for p in res["written"]]
    assert out.name not in [Path(p).name for p in res["written"]]
    assert "not written by the model" in _stamps(case)["host_CORP-WS01_report.md"]["stale"]


def test_a_report_an_addon_wrote_into_is_still_the_one_atlas_wrote(three_hosts, monkeypatch):
    """The report tool stamps a host report and an addon then puts a
    section of its own into the file: the stamp follows the text on disk,
    so an ending projects the report again once the state moved (a stamp of
    the text before the addon's write made it read as a person's and it
    was never written again), and runs the addons for it as the first
    write did."""
    import hashlib

    import core.investigation_state as inv
    from tools import misc
    case, calls = three_hosts["case"], []
    monkeypatch.setattr(inv, "project_report_from_state", _stub(calls))
    monkeypatch.setattr(report_exit, "_run_report_addons", _ADDONS)
    out = case / "reports" / "host_CORP-DC01_report.md"

    def on_disk() -> bool:
        return _stamps(case)[out.name]["content_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    report_exit._prepare_inputs(case)           # as the projection does before it renders
    res = misc._commit_final_report(str(out), "# Report\n\nfirst projection\n",
                                    source="write_projected_final_report", degraded=True)
    assert res["success"] and "## Master Timeline" in out.read_text(encoding="utf-8")
    assert on_disk() and _stamps(case)[out.name][report_exit.STAMP_ADDON_TEXT] is True
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert out.name not in calls and "first projection" in out.read_text(encoding="utf-8")       # current
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    del calls[:]
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    text = out.read_text(encoding="utf-8")
    assert calls[0] == out.name and "Preserve the memory of CORP-DC01" in text and "## Master Timeline" in text
    assert on_disk() and not _stamps(case)[out.name].get("stale") and report_exit.host_reports_behind(case) == {}
    del calls[:]
    report_exit.write_exit_report(case, "finished", allow_llm=True)
    assert out.name not in calls                                                                # stamped: current


def test_what_a_hook_writes_into_a_report_is_followed_without_the_addon_saying_so(three_hosts):
    """An after-tool-call hook puts a section into two stamped reports and
    tells core nothing. The one that held its stamped text is followed:
    its stamp is the text on disk, with the addons' mark. The one the tool
    call itself changed before the hooks ran (the analyst's edit) is not:
    it stays a changed file."""
    import asyncio
    import hashlib
    from types import SimpleNamespace

    from core.addons.sdk import _Bound, _build_hook_middleware
    case = three_hosts["case"]
    own, edited = (case / "reports" / f"host_{h}_report.md" for h in ("CORP-DC01", "CORP-WS01"))
    report_exit._prepare_inputs(case)           # as the projection does before it renders
    for path in (own, edited):
        path.write_text("# Report\n\nfirst projection\n", encoding="utf-8")
        record_deliverable(case, str(path), source="write_projected_final_report",
                           content=path.read_text(encoding="utf-8"))

    def add(path, line):
        path.write_text(path.read_text(encoding="utf-8") + line, encoding="utf-8")

    async def tool(_context):
        add(edited, "\nA line the analyst added.\n")
        return {"success": True}

    def hook(_tool_name, _args, _result):
        for path in (own, edited):
            add(path, "\n## A section of the addon\n")
    middleware = _build_hook_middleware("stub_addon", [_Bound("hook", hook)])
    context = SimpleNamespace(message=SimpleNamespace(name="misc_any_tool", arguments={}))
    assert asyncio.run(middleware.on_call_tool(context, tool)) == {"success": True}

    def on_disk(path) -> bool:
        return _stamps(case)[path.name]["content_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert on_disk(own) and _stamps(case)[own.name][report_exit.STAMP_ADDON_TEXT] is True
    assert not on_disk(edited) and report_exit.STAMP_ADDON_TEXT not in _stamps(case)[edited.name]
    assert [(p.name, held) for p, _st, held, _moved in report_exit._stale_host_reports(case)] == []
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])
    assert {p.name: held for p, _st, held, _moved in report_exit._stale_host_reports(case)} == {
        own.name: "", edited.name: "its text was changed after it was written"}


def test_an_interrupt_ends_the_refresh_s_model_calls_and_no_report_stays_behind_unsaid(three_hosts, monkeypatch,
                                                                                       capsys):
    """The interrupt reaches the caller once the reports not yet written
    are marked, so a stop is not answered with the remaining projections.
    A report whose projection is on disk is written, whatever an interrupt
    cuts after it."""
    import core.investigation_state as inv
    case, calls = three_hosts["case"], []
    monkeypatch.setattr(inv, "project_report_from_state", _stub())
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: None)
    report_exit.close_out_reports(case, reason="gate_ready")
    cg.add_recommendation(case, action="Preserve the memory of CORP-DC01", phase="investigate",
                          basis_ids=[three_hosts["dc"]])

    def interrupted(root, **kw):
        calls.append(kw["output_path"])
        raise KeyboardInterrupt
    monkeypatch.setattr(inv, "project_report_from_state", interrupted)
    with pytest.raises(KeyboardInterrupt):
        report_exit.close_out_reports(case, reason="gate_ready")
    assert len(calls) == 1                                    # no host report after it, and no case report
    behind = report_exit.host_reports_behind(case)
    assert len(behind) == 3 and all(why.endswith("(gate_ready: interrupted)") for why in behind.values())
    # Cut in the addons of a report whose projection is on disk: that report is current and keeps the mark
    # that runs the addons for it at its next projection; the others are marked.
    hosts = [case / "reports" / name for name in behind]
    for path in hosts:
        text = path.read_text(encoding="utf-8")
        assert report_exit.restamp_content(case, path, text, text, mark=report_exit.STAMP_ADDON_TEXT)
    del calls[:]
    monkeypatch.setattr(inv, "project_report_from_state", _stub(calls))
    monkeypatch.setattr(report_exit, "_run_report_addons", lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        report_exit._refresh_host_reports(case, "finished", allow_llm=True)
    assert len(calls) == 1 and "> **Not " not in (case / "reports" / calls[0]).read_text(encoding="utf-8")
    stamp = _stamps(case)[calls[0]]
    assert not stamp.get("stale") and stamp[report_exit.STAMP_ADDON_TEXT] is True
    assert set(report_exit.host_reports_behind(case)) == {p.name for p in hosts} - {calls[0]}
    # The check itself failing is said too, never taken as "nothing is behind": a manifest that cannot be
    # read (load_manifest hands back an empty one for it).
    manifest = rp.manifest_path(case)
    kept = manifest.read_text(encoding="utf-8")
    manifest.write_text("{ cut off", encoding="utf-8")
    res = report_exit._refresh_host_reports(case, "finished", allow_llm=True)
    manifest.write_text(kept, encoding="utf-8")
    assert "not checked against the recorded state" in res["behind"][str(case / "reports")]
    assert "not checked against the recorded state" in capsys.readouterr().err


def test_a_close_out_that_wrote_no_case_report_records_no_stage_and_runs_no_addon(three_hosts, monkeypatch):
    import core.investigation_state as inv
    case = three_hosts["case"]

    def only_hosts(root, **kw):
        if "host_" not in kw["output_path"]:
            return {"success": False, "error": "the case report could not be projected"}
        return _stub()(root, **kw)
    monkeypatch.setattr(inv, "project_report_from_state", only_hosts)
    res = report_exit.close_out_reports(case, reason="gate_ready")           # the fixture fails on any addon run
    assert len(res["written"]) == 3 and list(res["errors"]) == [str(case / "reports" / "estate_report.md")]
    man = rp.load_manifest(case)
    assert not man.get("report_stage") and not man.get("last_assembled_path")
    assert not report_exit.official_report_exists(case)


# 5 -- a section whose request did not change is not asked again -----------------------

def _project(case, role, monkeypatch, name, **kw):
    monkeypatch.setattr("agent.llm.one_answer_chat", role)
    r = project_report_from_state(case, regenerate_stale=True, output_path=str(case / "reports" / name), **kw)
    assert r["success"], r
    return r


def test_writing_the_reports_of_several_hosts_asks_each_unchanged_section_once(three_hosts, monkeypatch):
    case, role = three_hosts["case"], Role(_narratives)
    for name in ("host_CORP-DC01_report.md", "host_CORP-BK01_report.md", "estate_report.md"):
        _project(case, role, monkeypatch, name)
    asked = len(role.asked)
    assert asked == 9                                           # three model sections per deliverable
    # Every deliverable again, nothing moved: the scope switch restales every section, none is asked.
    for name in ("host_CORP-DC01_report.md", "host_CORP-BK01_report.md", "estate_report.md"):
        r = _project(case, role, monkeypatch, name)
        assert r["regenerate"]["fallbacks"] == [] and r["regenerate"]["regenerated"]
    assert len(role.asked) == asked
    assert "Summary for F-" in (rp.sections_dir(case) / "detailed_findings.json").read_text(encoding="utf-8")
    # A claim on one host moves that host's requests and the case's, not the other host's.
    _claim(case, "A scheduled task named updtask was created on CORP-BK01 on 2031-03-02.", "CORP-BK01")
    _project(case, role, monkeypatch, "host_CORP-DC01_report.md")
    assert len(role.asked) == asked
    _project(case, role, monkeypatch, "host_CORP-BK01_report.md")
    assert len(role.asked) == asked + 3
    # A forced regeneration asks whatever is kept.
    _project(case, role, monkeypatch, "host_CORP-DC01_report.md", force_regenerate_all=True)
    assert len(role.asked) == asked + 6


def test_a_kept_narrative_is_keyed_on_the_request_and_only_model_text_is_kept(three_hosts, monkeypatch):
    case = three_hosts["case"]
    down = Role(lambda user: RuntimeError("connection refused"))
    r = _project(case, down, monkeypatch, "host_CORP-DC01_report.md")
    assert {f["section_id"] for f in r["regenerate"]["fallbacks"]} == {"exec_summary", "detailed_findings", "gaps"}
    assert not (rp.projection_dir(case) / "narratives").exists()          # the recorded text is not kept as prose
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    role = Role(_narratives)
    _project(case, role, monkeypatch, "host_CORP-DC01_report.md")
    assert len(role.asked) == 3
    kept = sorted(p.name for p in (rp.projection_dir(case) / "narratives").iterdir())
    assert kept == ["host__CORP-DC01__detailed_findings.json", "host__CORP-DC01__exec_summary.json",
                    "host__CORP-DC01__gaps.json"]
    # A stopping run and a provider in its cooldown still get the kept text, with no call.
    rp.HURRY.set()
    try:
        monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [float("inf")])
        r = _project(case, role, monkeypatch, "host_CORP-DC01_report.md")
    finally:
        rp.HURRY.clear()
    assert len(role.asked) == 3 and r["regenerate"]["fallbacks"] == []
    sections = rp.load_manifest(case)["sections"]
    assert all(sections[s]["generator"] == "llm" and not sections[s].get("generator_error")
               for s in ("exec_summary", "detailed_findings", "gaps"))
    monkeypatch.setattr(rp, "_PROVIDER_DOWN_UNTIL", [0.0])
    # Another model is another request: what the first model wrote is not its text.
    ctx = rp.section_context(case, "gaps", report_scope="host", report_host="CORP-DC01")
    key = rp._request_key(ctx)
    other = type("Other", (_Provider,), {"model": "another-model"})
    monkeypatch.setattr(providers, "resolve", lambda name="": other())
    assert key and rp._request_key(ctx) not in ("", key)
    _project(case, role, monkeypatch, "host_CORP-BK01_report.md")       # another deliverable restales the sections
    _project(case, role, monkeypatch, "host_CORP-DC01_report.md")
    assert len(role.asked) == 9


@pytest.mark.parametrize("source, projected", [("write_projected_final_report", True), ("close_out", True),
                                                 ("write_final_report", False), ("projected_on_exit", False)])
def test_the_writer_tells_the_lints_a_projection_by_its_source(case, monkeypatch, source, projected):
    """Membership in PROJECTED_SOURCES, not a word in the source's name."""
    from tools import misc
    seen = {}
    monkeypatch.setattr(misc, "_report_lint", lambda content, path, **kw: seen.update(lint=kw) or [])
    monkeypatch.setattr(cg, "lint_report_against_graph", lambda content, cd, **kw: seen.update(graph=kw) or [])
    out = case / "reports" / "host_CORP-DC01_report.md"
    res = misc._commit_final_report(str(out), "# Report\n\n" + "x" * 80, source=source, degraded=True)
    assert res["success"] and out.is_file()
    assert seen["lint"] == {"projected": projected} and seen["graph"]["projected"] is projected
    assert _stamps(case)[out.name]["source"] == source

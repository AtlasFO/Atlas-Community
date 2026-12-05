"""A close is not trapped by what the recognisers cannot read: parts may
arrive as JSON text, a belief id given as a limitation's basis is read as
the link, a belief the analyst links to a part answers it when it carries
what the part asks about (marked, and shown as such in the report), and a
yes/no part is answered by what it asks about, never by its verb or by the
request's topic alone."""
import json

import pytest

from core import claim_graph as cg
from core import request_parts as rp
from core.investigation_tasks import PARTS_EXAMPLE, load_tasks, reconcile_case_md, update_task


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "C"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text("**Case ID:** C\n\n## Investigation Requests\n"
                               "- Chat client — the chat user settings and the logged channels.\n",
                               encoding="utf-8")
    reconcile_case_md(d)
    return d


def _claim(case, text, confidence="LIKELY"):
    r = cg.add_claim(case, statement=text, confidence=confidence, host="WS01")
    assert r["success"], r
    return r["node_id"]


def _task(case):
    return load_tasks(case)["tasks"][0]


def _node(nid, statement, kind="claim"):
    return {"id": nid, "kind": kind, "status": "new", "statement": statement, "host": "", "confidence": "LIKELY"}


class TestForgivingArguments:
    def test_parts_as_json_text_close_like_the_object(self, case):
        from tools.misc import update_investigation_task
        c = _claim(case, "The chat client's settings file names the nick zed, the alternate nick zed2 and the ident zz.")
        tid = _task(case)["id"]
        r = update_investigation_task(tid, case_dir=str(case), parts=json.dumps({"p1": {"claim_ids": [c]}}))
        assert r["success"], r
        p1 = next(p for p in r["task"]["parts"] if p["id"] == "p1")
        assert p1["status"] == "answered" and p1["bound_by"] == "analyst"
        bad = update_investigation_task(tid, case_dir=str(case), parts="p1 is answered by the settings claim")
        assert not bad["success"] and PARTS_EXAMPLE in bad["error"]

    def test_a_belief_id_in_the_basis_is_read_as_the_link(self, case):
        c = _claim(case, "The chat client's settings file names the nick zed and the ident zz.")
        tid = _task(case)["id"]
        r = update_task(case, tid, parts={"p1": {"limitation": {"basis": c, "reason": "see the settings claim"}}})
        assert r["success"], r
        assert next(p for p in r["task"]["parts"] if p["id"] == "p1")["status"] == "answered"
        assert any("read as the part's link" in n for n in r["notes"])
        bad = update_task(case, tid, parts={"p2": {"limitation": {"basis": "C9999", "reason": "an id that is not a belief"}}})
        assert not bad["success"] and bad["gate"] == "task_part_limitation"


class TestTheAnalystsLink:
    def test_a_value_the_binder_cannot_read_is_answered_by_the_link_and_marked(self, case):
        c = _claim(case, "The chat client's user settings: nick=zed, ident=zz, full name Some One.")
        tid = _task(case)["id"]
        r = update_task(case, tid, parts={"p1": {"claim_ids": [c]}})
        p1 = next(p for p in r["task"]["parts"] if p["id"] == "p1")
        assert p1["status"] == "answered" and p1["value"] == "" and p1["bound_by"] == "analyst"
        assert any("analyst link, no typed value" in line for line in r["parts"])

    def test_a_link_to_a_belief_about_something_else_or_an_absence_is_refused(self, case, monkeypatch):
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")   # the lexical gate's path
        other = _claim(case, "The notebook's shell history shows a network scanner run at logon.")
        absent = _claim(case, "No chat user settings were found in the profile.")
        tid = _task(case)["id"]
        for cid in (other, absent):
            r = update_task(case, tid, parts={"p1": {"claim_ids": [cid]}})
            assert not r["success"] and r["gate"] == "task_part_unsupported"
            assert "chat, settings" in r["error"] and PARTS_EXAMPLE in r["error"]

    def test_a_successor_that_states_a_value_replaces_the_link(self, case):
        t = {"text": "Accounts — the local accounts.", "parts": rp.split_request("Accounts — the local accounts.")}
        nodes = {"C1": _node("C1", "The local accounts list shows three entries of the kind a workstation keeps.")}
        rp.assign(t, nodes, ["C1"], explicit={"p1": ["C1"]}, lenient=True)
        assert t["parts"][0]["bound_by"] == "analyst"
        nodes["C2"] = _node("C2", "The local accounts are CORP\\alice and CORP\\bob.")
        rp.carry(t, "C1", "C2", nodes)
        assert t["parts"][0]["status"] == "answered" and "bound_by" not in t["parts"][0] and t["parts"][0]["value"]


class TestYesNoParts:
    Q = "Malware — whether the machine carries viruses."

    def _t(self, text=Q):
        return {"text": text, "parts": rp.split_request(text)}

    @pytest.mark.parametrize("statement,answers", [
        ("The notebook carries a wireless-hacking toolset of scanners and sniffers.", False),   # the verb alone
        ("No anti-virus software is installed on the notebook.", False),                          # tooling, not a member
        ("ClamAV detected Win.Trojan.Example-1 in helper.dll on the notebook.", True),             # a member of the class
        ("A scan of the whole image found no virus.", True),                                       # the word itself, a "no"
        ("No anti-virus product is installed: a search for virus, antivirus returned 0 hits.", False),  # a search term
    ])
    def test_a_yes_no_part_is_answered_by_what_it_asks_about(self, statement, answers):
        t = self._t()
        done = rp.assign(t, {"C1": _node("C1", statement)}, ["C1"], lenient=True)
        assert (done == ["p1"]) is answers

    def test_a_named_belief_is_read_whole(self):
        t = self._t()
        scan = _node("C1", "The scanner read 12,000 files of the image: no virus or other malware was detected.")
        assert rp.assign(t, {"C1": scan}, ["C1"], lenient=True) == []                     # not in its headline
        assert rp.assign(t, {"C1": scan}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == ["p1"]

    def test_a_part_with_no_words_of_its_own_reads_the_request(self):
        t = {"text": "Data — was anything uploaded? if so", "parts": [
            rp._part("p1", "if so", "yes_no", "value", "question")]}
        done = rp.assign(t, {"C1": _node("C1", "Data was uploaded over FTP to an outside server.")}, ["C1"], lenient=True)
        assert done == ["p1"]


class TestVerdictAnswers:
    """The only part of a yes/no request is answered by a belief tied to it
    that opens with a verdict, in other words than the question's; a
    determiner "No" is no verdict, and a task-level link cannot say which
    of several parts a verdict answers."""
    ONE = "Did data exfiltration occur?"
    YES = "Yes — data left via HTTPS to a rented virtual server."

    def _t(self, text):
        return {"text": text, "parts": rp.split_request(text)}

    def test_a_verdict_linked_to_the_only_part_answers_it(self):
        assert rp.assign(self._t(self.ONE), {"C1": _node("C1", self.YES)}, ["C1"], lenient=True) == ["p1"]

    def test_a_verdict_named_for_the_only_part_answers_it(self):
        done = rp.assign(self._t(self.ONE), {"C1": _node("C1", self.YES)}, ["C1"],
                         explicit={"p1": ["C1"]}, lenient=True)
        assert done == ["p1"]

    def test_a_determiner_no_is_no_verdict(self):
        t = self._t("Malware — whether the machine carries viruses.")
        node = _node("C1", "No anti-virus software is installed on the notebook.")
        assert rp.assign(t, {"C1": node}, ["C1"], lenient=True) == []

    def test_a_task_level_verdict_does_not_pick_one_of_several_parts(self):
        t = self._t("Exfiltration — whether data left the network, and which accounts were used.")
        yes_no = [p["id"] for p in t["parts"] if p["type"] == "yes_no"]
        assert len(t["parts"]) > 1 and yes_no
        done = rp.assign(t, {"C1": _node("C1", "Yes, over HTTPS to a rented virtual server.")}, ["C1"],
                         lenient=True)
        assert not set(done) & set(yes_no)


def test_a_one_part_answer_taken_on_a_link_is_itemised_in_the_report():
    from core.report_assemble import _part_lines
    task = {"parts": [{"id": "p1", "text": "the chat user settings", "type": "account", "status": "answered",
                       "claim_ids": ["C1"], "value": "", "bound_by": "analyst"}]}
    lines = _part_lines(task, {"C1": "F-004"}, "en")
    assert any("answered through the linked finding" in x and "F-004" in x for x in lines)
    task["parts"][0].pop("bound_by")
    assert _part_lines(task, {"C1": "F-004"}, "en") == []


def test_a_belief_stating_two_values_of_the_kind_is_refused_with_both_until_one_is_typed(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")   # the lexical gate's path
    d = tmp_path / "N"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text("**Case ID:** N\n\n## Investigation Requests\n- Network — the C2 IP.\n",
                               encoding="utf-8")
    reconcile_case_md(d)
    tid = load_tasks(d)["tasks"][0]["id"]
    cid = _claim(d, "Beacon traffic left 10.0.0.5 for 203.0.113.9 every 60 s.")
    r = update_task(d, tid, parts={"p1": {"claim_ids": [cid]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported"
    assert "2 ip values (10.0.0.5, 203.0.113.9)" in r["error"] and "claim.add_indicators" in r["error"]
    cg.set_claim_indicators(d, cid, [{"type": "ip", "value": "203.0.113.9", "side": "attacker"}])
    r = update_task(d, tid, parts={"p1": {"claim_ids": [cid]}})
    assert r["success"], r
    assert next(p for p in r["task"]["parts"] if p["id"] == "p1")["value"] == "203.0.113.9"


def test_a_belief_typing_every_value_it_states_is_not_told_to_type_one(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")   # the lexical gate's path
    d = tmp_path / "N"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text("**Case ID:** N\n\n## Investigation Requests\n- Network — the C2 IP.\n",
                               encoding="utf-8")
    reconcile_case_md(d)
    tid = load_tasks(d)["tasks"][0]["id"]
    cid = _claim(d, "Beacon traffic left 10.0.0.5 for 203.0.113.9 every 60 s.")
    cg.set_claim_indicators(d, cid, [{"type": "ip", "value": "10.0.0.5", "side": "victim"},
                                     {"type": "ip", "value": "203.0.113.9", "side": "attacker"}])
    r = update_task(d, tid, parts={"p1": {"claim_ids": [cid]}})
    assert not r["success"] and "already typed" in r["error"] and "claim.add_indicators" not in r["error"]


def _yes_no_case(tmp_path):
    d = tmp_path / "Y"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text("**Case ID:** Y\n\n## Investigation Requests\n"
                               "- Is there evidence that the event logs were cleared on CORP-WS01?\n"
                               "- Which IP address did the attacker connect from?\n", encoding="utf-8")
    reconcile_case_md(d)
    return d, [t["id"] for t in load_tasks(d)["tasks"]]


def test_the_structural_gate_accepts_a_stating_belief_whatever_its_words(tmp_path):
    d, (yes_no, how) = _yes_no_case(tmp_path)
    c = cg.add_claim(d, statement="The Security log of CORP-WS01 was cleared at 2031-01-04 09:12 by jane.doe.",
                     confidence="LIKELY", host="CORP-WS01")["node_id"]
    r = update_task(d, yes_no, parts={"p1": {"claim_ids": [c]}})
    assert r["success"], r
    p1 = r["task"]["parts"][0]
    assert p1["status"] == "answered" and p1["closed_by"] == "analyst" and p1["bound_by"] == "analyst"
    v = cg.add_claim(d, statement="jane.doe logged on over RDP with a phished password.",
                     confidence="LIKELY", host="CORP-WS01")["node_id"]
    assert update_task(d, how, parts={"p1": {"claim_ids": [v]}})["success"]     # no address: the reviewer judges


def test_a_gap_is_no_answer_and_an_absence_answers_only_yes_no(tmp_path):
    d, (yes_no, how) = _yes_no_case(tmp_path)
    gap = cg.add_claim(d, statement="Whether the logs were cleared could not be determined: the log is unreadable.",
                       confidence="SUSPECTED", host="CORP-WS01")["node_id"]
    absent = cg.add_claim(d, statement="No log clearing was found on CORP-WS01.",
                          confidence="LIKELY", host="CORP-WS01")["node_id"]
    r = update_task(d, yes_no, parts={"p1": {"claim_ids": [gap]}})
    assert not r["success"] and r["gate"] == "task_part_unsupported"
    assert update_task(d, yes_no, parts={"p1": {"claim_ids": [absent]}})["success"]
    r = update_task(d, how, parts={"p1": {"claim_ids": [absent]}})
    assert not r["success"] and "an absence" in r["error"]


def test_under_the_structural_gate_only_the_beliefs_a_call_names_answer_a_part(tmp_path):
    """A stored or record-time link answers no part on an update; a close of
    a one-part task naming a belief binds it to that part by structure."""
    from core.investigation_tasks import link_claim_to_tasks
    d, (yes_no, how) = _yes_no_case(tmp_path)
    text = "The Security log of CORP-WS01 was cleared at 2031-01-04 09:12 by jane.doe."
    c = cg.add_claim(d, statement=text, confidence="LIKELY", host="CORP-WS01")["node_id"]
    link_claim_to_tasks(d, c, statement=text, host="CORP-WS01")
    r = update_task(d, yes_no, status="answered")
    assert not r["success"] and r["gate"] == "task_parts_open"
    r = update_task(d, yes_no, status="answered", related_claim_ids=[c])
    assert r["success"], r
    p1 = r["task"]["parts"][0]
    assert p1["status"] == "answered" and p1["bound_by"] == "analyst" and p1["claim_ids"] == [c]


def _hosts_case(tmp_path):
    d = tmp_path / "H"
    (d / ".atlas").mkdir(parents=True)
    (d / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": "ws01.E01"}, {"label": "CORP-WS02", "path": "ws02.E01"}]}))
    (d / "CASE.md").write_text(
        "**Case ID:** H\n\n## Investigation Requests\n"
        "- Was any host reached over RDP?\n- Was CORP-WS01 reached over RDP?\n", encoding="utf-8")
    reconcile_case_md(d)
    return d, [t["id"] for t in load_tasks(d)["tasks"]]


def test_an_absence_answers_a_yes_no_part_only_over_the_hosts_it_asks_about(tmp_path, monkeypatch):
    from core.conclusion_door import _case_hosts
    d, (estate, one) = _hosts_case(tmp_path)
    assert _case_hosts(d) == ["CORP-WS01", "CORP-WS02"]
    ws01 = cg.add_claim(d, statement="No RDP logon was found on CORP-WS01.", confidence="LIKELY",
                        host="CORP-WS01")["node_id"]
    r = update_task(d, estate, parts={"p1": {"claim_ids": [ws01]}})
    assert not r["success"] and "CORP-WS02" in r["error"] and "fewer hosts" in r["error"]
    assert update_task(d, one, parts={"p1": {"claim_ids": [ws01]}})["success"]
    both = cg.add_claim(d, statement="No RDP logon was found on CORP-WS01 or CORP-WS02.",
                        confidence="LIKELY", host="")["node_id"]
    assert update_task(d, estate, parts={"p1": {"claim_ids": [both]}})["success"]


# ── parts typed by the phrase they ask for ─────────────────────────────

def _one_request(tmp_path, request):
    d = tmp_path / "T"
    (d / ".atlas").mkdir(parents=True)
    (d / "CASE.md").write_text(f"**Case ID:** T\n\n## Investigation Requests\n- {request}\n", encoding="utf-8")
    reconcile_case_md(d)
    return d, load_tasks(d)["tasks"][0]["id"]


def _p1(reply):
    return next(p for p in reply["task"]["parts"] if p["id"] == "p1")


def test_a_part_asking_for_several_is_answered_with_the_values_listed_together(tmp_path):
    d, tid = _one_request(tmp_path, "Network — which IP addresses did the intruder use.")
    c = _claim(d, "The intruder used the IP addresses 203.0.113.5 and 203.0.113.9 for RDP.")
    r = update_task(d, tid, parts={"p1": {"claim_ids": [c]}})
    assert r["success"], r
    assert _p1(r)["value"] == "203.0.113.5, 203.0.113.9" and "bound_by" not in _p1(r)
    assert any("answered: 203.0.113.5, 203.0.113.9" in line for line in r["parts"])


@pytest.mark.parametrize("request_line, statement", [
    ("C2 — which C2 domains were contacted.", "Beacons went to a.example.com and b.example.net."),
    ("Theft — which files were taken.", "The intruder took a.docx, b.xlsx and c.pdf."),
])
def test_several_values_no_clause_names_the_part_beside_answer_a_plural_part_by_the_link(
        tmp_path, monkeypatch, request_line, statement):
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")   # the lexical gate's path
    d, tid = _one_request(tmp_path, request_line)
    r = update_task(d, tid, parts={"p1": {"claim_ids": [_claim(d, statement)]}})
    assert r["success"], r
    assert (_p1(r)["status"], _p1(r)["value"], _p1(r)["bound_by"]) == ("answered", "", "analyst")


def test_a_kind_word_that_only_modifies_prints_no_value_of_that_kind(tmp_path):
    d, tid = _one_request(tmp_path, "Review — which account lockouts left traces.")
    c = _claim(d, "Account lockouts for CORP\\jane.doe left traces in the Security log of CORP-DC01.")
    r = update_task(d, tid, parts={"p1": {"claim_ids": [c]}})
    assert r["success"], r
    assert (_p1(r)["type"], _p1(r)["status"], _p1(r)["value"]) == ("list", "answered", "")
    assert not any("jane.doe" in line for line in r["parts"])


def test_a_where_part_stays_answered_when_its_belief_is_sharpened_without_a_path():
    text = "Staging — where was the archive staged."
    t = {"text": text, "parts": rp.split_request(text)}
    nodes = {"C1": _node("C1", "The archive was staged at C:\\Users\\Public\\stage\\out.7z on CORP-WS01.")}
    assert rp.assign(t, nodes, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == ["p1"]
    assert t["parts"][0]["value"] == ""           # a place is no one kind: no value is printed
    nodes["C2"] = _node("C2", "The archive was staged on the public share of CORP-WS01.")
    rp.carry(t, "C1", "C2", nodes)
    assert (t["parts"][0]["status"], t["parts"][0]["claim_ids"]) == ("answered", ["C2"])


def test_a_re_type_of_an_older_split_closes_no_open_part(tmp_path):
    from core.investigation_tasks import save_tasks
    d, _tid = _one_request(tmp_path, "Review — which account lockouts left traces; whether the backup server "
                                     "was reached.")
    c1 = _claim(d, "Account lockouts for CORP\\jane.doe left traces in the Security log of CORP-DC01.")
    c2 = _claim(d, "The backup server was reached from CORP-WS01 over SMB.")
    store = load_tasks(d)
    task = store["tasks"][0]
    # The store as an older split version left it: p1 typed by its modifier and
    # answered with a value of that kind, p2 open beside a record-time link.
    task["parts"][0].update(type="account", typed_by="table", status="answered", claim_ids=[c1],
                            value="CORP\\jane.doe", closed_by="analyst")
    task.update(status="partial", related_claim_ids=[c1, c2], parts_version="det-1")
    save_tasks(d, store)
    # The assignment that runs for freshly written parts would close p2 on that link.
    probe = json.loads(json.dumps(task))
    assert "p2" in rp.assign(probe, cg.load_graph(d)["nodes"], [c1, c2], lenient=True)
    reconcile_case_md(d)
    task = load_tasks(d)["tasks"][0]
    p1, p2 = task["parts"]
    assert task["parts_version"] == "det-2" and task["status"] == "partial"
    assert (p1["type"], p1["value"], p1["status"], p1["claim_ids"], p1["closed_by"]) == (
        "list", "", "answered", [c1], "analyst")
    assert (p2["status"], p2["claim_ids"]) == ("open", [])
    reconcile_case_md(d)
    assert load_tasks(d)["tasks"][0] == task      # a second pass changes nothing



# ── a close that names beliefs for the question, under the structural gate ──

TWO_PARTS = "Network — the C2 IP and the attacker's account."
BEACON = "Beacon traffic of CORP-WS01 went to 203.0.113.9 every 60 s."
LOGON = "The intruder logged on to CORP-WS01 as CORP\\svc.backup over RDP."
CLEARED = "The Security log of CORP-WS01 was cleared at 2031-01-04 09:12 by jane.doe."


def _stored(d, tid):
    t = next(t for t in load_tasks(d)["tasks"] if t["id"] == tid)
    return {k: t[k] for k in ("status", "related_claim_ids", "parts")}


@pytest.mark.parametrize("structural", ["1", "0"])
def test_a_close_of_several_parts_by_related_ids_is_asked_for_the_mapping(tmp_path, monkeypatch, structural):
    """The gate cannot know which belief answers which part. A close that
    names its beliefs for the question only is refused with the open parts,
    the beliefs that hold no part and the shape of parts; the same beliefs
    named for their parts close the request. The lexical gate keeps its text."""
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
    d, tid = _one_request(tmp_path, TWO_PARTS)
    c1, c2 = _claim(d, BEACON), _claim(d, LOGON)
    r = update_task(d, tid, status="answered", related_claim_ids=[c1, c2])
    assert not r["success"] and r["gate"] == "task_parts_open" and PARTS_EXAMPLE in r["error"]
    kept = _stored(d, tid)
    assert [p["status"] for p in kept["parts"]] == ["open", "open"] and kept["related_claim_ids"] == [c1, c2]
    # The open parts are counted in the error and listed once under parts,
    # each with its kind.
    assert ("and 2 are open (the first 2 lines under parts; when parts is cut, "
            "parts_not_shown counts the lines left out and a later reply lists them once those before them "
            "are answered or limited). ") in r["error"]
    assert r["parts"] == ["p1 the C2 IP (ip) open", "p2 the attacker's account (account) open"]
    if structural == "1":
        assert (f"The beliefs this call names that answer no part ({c1}, {c2}) are linked to the question, "
                "not to a part: name in parts the belief that answers each open part and record none of "
                "them again; for a part none of them answers, record the belief that states it first, or "
                "limit it when the evidence cannot answer it; pass parts as a JSON object") in r["error"]
        assert "carries what the part asks about" not in r["error"] and "needs a value of kind" not in r["error"]
        text = json.dumps(r)
        assert len(text) < 1500 and '"gate"' in text[:600]
    else:
        assert "needs a value of kind" not in r["error"]
        assert ("the first 2 lines under parts; when parts is cut, parts_not_shown counts the lines left out and a "
                "later reply lists "
                "them once those before them are answered or limited). Link the belief that answers each open "
                "part (it is accepted when it carries "
                "what the part asks about, even where no value can be read from it; an ip, mac, email, hash "
                "or domain part needs a belief that states the value), limit a part the evidence cannot "
                "answer, or record the belief that states it first; pass parts as a JSON object") in r["error"]
        assert "answer no part" not in r["error"]
    done = update_task(d, tid, status="answered", related_claim_ids=[c1, c2],
                       parts={"p1": {"claim_ids": [c1]}, "p2": {"claim_ids": [c2]}})
    assert done["success"] and done["task"]["status"] == "answered"
    assert [(p["claim_ids"], p["closed_by"]) for p in done["task"]["parts"]] == [([c1], "analyst"), ([c2], "analyst")]


def test_the_open_part_refusal_names_only_the_beliefs_that_hold_no_part(tmp_path):
    """A belief the typed test placed in the same call is not called
    unplaced, an id that is no current belief is not offered for a part, and
    with every named belief placed the clause is left out."""
    d, tid = _one_request(tmp_path, TWO_PARTS)
    c1, c2 = _claim(d, "The C2 IP of the beacon is 203.0.113.9."), _claim(d, LOGON)
    r = update_task(d, tid, status="answered", related_claim_ids=[c1, c2, "C9999"])
    assert r["gate"] == "task_parts_open" and f"saved by this call: p1 answered: 203.0.113.9 by {c1}" in r["error"]
    assert "and 1 is open (" in r["error"] and r["parts"][0] == "p2 the attacker's account (account) open"
    assert f"The beliefs this call names that answer no part ({c2}) are linked to the question, not to a part" in r["error"]
    r = update_task(d, tid, status="answered", related_claim_ids=[c1])
    assert r["gate"] == "task_parts_open" and "answer no part" not in r["error"]
    assert "Name in parts the belief that answers each open part, limit a part the evidence cannot answer" in r["error"]


def test_a_part_no_named_belief_answers_keeps_the_way_through_its_own_belief(tmp_path):
    """A close that names the belief of one part only leaves a part no named
    belief answers: beside "record none of them again" the reply keeps the
    two ways that part has (its belief recorded first, or a limitation), so
    the named belief is not the only thing offered for it."""
    d, tid = _one_request(tmp_path, TWO_PARTS)
    c1 = _claim(d, BEACON)
    r = update_task(d, tid, status="answered", related_claim_ids=[c1])
    assert r["gate"] == "task_parts_open" and f"that answer no part ({c1}) are linked" in r["error"]
    assert ("record none of them again; for a part none of them answers, record the belief that states it "
            "first, or limit it when the evidence cannot answer it; pass parts as a JSON object") in r["error"]
    c2 = _claim(d, LOGON)
    done = update_task(d, tid, status="answered", related_claim_ids=[c1, c2],
                       parts={"p1": {"claim_ids": [c1]}, "p2": {"claim_ids": [c2]}})
    assert done["success"] and done["task"]["status"] == "answered"


def test_partial_with_links_closes_a_one_part_question_only_by_the_typed_test(tmp_path):
    """'partial' or 'blocked_missing_evidence' naming beliefs says the
    question is not answered yet: the links are stored and the beliefs are
    not named for the only part, as a close names them. A link whose value
    the typed test reads beside the part's words still answers the part, and
    the reply says under which label the request is stored."""
    d, (yes_no, how) = _yes_no_case(tmp_path)
    c = _claim(d, CLEARED)
    r = update_task(d, yes_no, status="partial", related_claim_ids=[c])
    assert r["success"] and "notes" not in r
    assert _stored(d, yes_no) == {"status": "in_progress", "related_claim_ids": [c], "parts": r["task"]["parts"]}
    assert r["task"]["parts"][0]["status"] == "open"
    r = update_task(d, yes_no, status="blocked_missing_evidence", related_claim_ids=[c])
    assert not r["success"] and r["gate"] == "task_parts_open"
    assert "limit it when the evidence cannot answer it" in r["error"] and _stored(d, yes_no)["parts"][0]["status"] == "open"
    r = update_task(d, yes_no, status="answered", related_claim_ids=[c])
    assert r["success"] and r["task"]["status"] == "answered" and r["task"]["parts"][0]["closed_by"] == "analyst"
    v = _claim(d, "The attacker connected from the IP address 203.0.113.7 over RDP.")
    r = update_task(d, how, status="partial", related_claim_ids=[v])
    assert r["success"] and r["task"]["status"] == "answered" and r["task"]["parts"][0]["value"] == "203.0.113.7"
    assert len(r["notes"]) == 1 and r["notes"][0].startswith(
        "the parts give 'answered', not 'partial': no part is open (1 answered, 0 limited)")


def test_a_held_close_of_a_one_part_question_stores_what_naming_its_part_stores(tmp_path, monkeypatch):
    """A close refused after the parts are read stores what the same call
    stores without its status and with its beliefs named for the only part:
    the part answered by the analyst, the request partial under the hold.
    'partial' with the same beliefs names them for no part."""
    monkeypatch.setattr("core.evidence_depth.task_depth", lambda c, task: (False, "CORP-WS01: read 1, open 3"))

    def run(name, **call):
        d, (yes_no, _how) = _yes_no_case(tmp_path / name)
        assert _claim(d, CLEARED) == "C0001"
        return update_task(d, yes_no, **call), _stored(d, yes_no)

    held, kept = run("close", status="answered", related_claim_ids=["C0001"])
    assert not held["success"] and held["gate"] == "task_depth_hold"
    named, same = run("named", related_claim_ids=["C0001"], parts={"p1": {"claim_ids": ["C0001"]}})
    assert named["success"] and kept == same and kept["status"] == "partial"
    assert (kept["parts"][0]["status"], kept["parts"][0]["closed_by"]) == ("answered", "analyst")
    partial, left = run("partial", status="partial", related_claim_ids=["C0001"])
    assert partial["success"] and left["status"] == "in_progress" and left["parts"][0]["status"] == "open"


def test_a_gap_named_for_the_question_closes_no_one_part_question(tmp_path):
    d, (yes_no, _how) = _yes_no_case(tmp_path)
    gap = _claim(d, "Whether the event logs were cleared on CORP-WS01 could not be determined: the log is unreadable.")
    r = update_task(d, yes_no, status="answered", related_claim_ids=[gap])
    assert not r["success"] and r["gate"] == "task_part_unsupported"
    assert _stored(d, yes_no)["parts"][0]["status"] == "open"
    # Named for the only part by the close and refused there with its own
    # text: not listed as a belief that waits to be named for a part.
    assert "a gap is no answer" in r["error"] and "answer no part" not in r["error"]


def test_the_open_part_refusal_of_an_umbrella_keeps_gate_and_mapping_clause_in_the_readers_view(tmp_path):
    """The longest open list a request without hosts gives (the umbrella
    and its standard parts) and two named beliefs: the gate stands in the
    head of the reply and the mapping clause inside the cut a model reads."""
    d, tid = _one_request(tmp_path, "What happened on the hosts?")
    a, b = _claim(d, "A ransom note was dropped on CORP-WS01 at 2031-02-04 10:00 UTC."), _claim(
        d, "Files on CORP-WS01 were encrypted by a scheduled task.")
    r = update_task(d, tid, status="answered", related_claim_ids=[a, b])
    assert r["gate"] == "task_parts_open" and "and 6 are open (" in r["error"]
    assert "s6 last activity (datetime) open" in r["parts"] and r["parts"][-1].startswith("p1 ")   # umbrella last
    for text in (json.dumps(r), json.dumps(r, indent=2)):
        assert '"gate"' in text[:600]
        clause = text.index(f"that answer no part ({a}, {b})")
        assert clause < text.index("record none of them again") < text.index("call_ids") < 1500
